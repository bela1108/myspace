# SPDX-License-Identifier: CC0-1.0
# This contribution is dedicated to the public domain (CC0 1.0).
"""封存审批的领域模型与服务层。

本模块不依赖 Bottle，可直接在单元测试、并发脚本或其他 WSGI 框架中使用。

业务不变量（与任务说明逐条对应）:

1. 两次提交: 第一张业务表单只登记材料编号（可带名义所有者），不接触附件;
   附件先上传为“临时附件”，第二张业务表单只引用临时编号 ``temp_id``。
2. 服务端在同一材料单上维护三方绑定: 接收者 ``receiver``（登记的接手人）、
   名义所有者 ``nominal_owner``、附件阶段 ``attachment_stage``；后续表单
   不能改写这些绑定。
3. 并发接手在全局锁内完成“先到先得”的原子状态迁移，恰好一个接收者胜出;
   正常续交（登记接收者确认临时附件）进入 ``sealed`` 终态，撤回进入
   ``withdrawn`` 终态，重复/越权操作得到确定的错误结果。
4. 临时附件带 TTL；过期后不可确认、不可读取。存储与索引一律使用不透明的
   ``temp_id``，原始文件名只作展示元数据，因此同名附件在过期替换或跨材料
   场景下也不会混档。
5. 同一临时编号被两个经办人续交时，只有 ``case.receiver`` 能确认；其他
   经办人收到 403，错误体不含任何附件内容，且任何失败路径都不修改附件
   归属与材料状态。
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

# -- 材料单状态 -----------------------------------------------------------
ST_REGISTERED = "registered"   # 第一张表单已登记材料编号
ST_CLAIMED = "claimed"         # 已有登记的接手接收者
ST_SEALED = "sealed"           # 第二张表单已确认附件，封存完成（终态）
ST_WITHDRAWN = "withdrawn"     # 撤回（终态）

CASE_STATES = (ST_REGISTERED, ST_CLAIMED, ST_SEALED, ST_WITHDRAWN)
TERMINAL_STATES = frozenset((ST_SEALED, ST_WITHDRAWN))

# -- 附件阶段 ------------------------------------------------------------
STAGE_NONE = "none"                # 尚无附件
STAGE_TEMPORARY = "temporary"      # 已有临时附件暂存，尚未被第二张表单引用
STAGE_CONFIRMED = "confirmed"       # 临时附件已被登记接收者确认并正式绑定

DEFAULT_TEMP_TTL_SECONDS = 300.0


class SealError(Exception):
    """所有可预期业务错误的基类，携带稳定的 HTTP 状态码与错误码。"""

    def __init__(
        self,
        message: str = "业务处理失败",
        code: str = "seal_error",
        status: int = 400,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "ok": False,
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class InvalidRequest(SealError):
    def __init__(self, message: str = "请求参数无效", code: str = "invalid_request",
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message, code=code, status=400, details=details)


class NotFound(SealError):
    def __init__(self, message: str = "资源不存在", code: str = "not_found",
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message, code=code, status=404, details=details)


class Conflict(SealError):
    def __init__(self, message: str = "状态冲突", code: str = "conflict",
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message, code=code, status=409, details=details)


class Forbidden(SealError):
    def __init__(self, message: str = "无权执行该操作", code: str = "forbidden",
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message, code=code, status=403, details=details)


class Expired(SealError):
    def __init__(self, message: str = "临时附件已过期", code: str = "attachment_expired",
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message, code=code, status=410, details=details)


def safe_filename(filename: Optional[str]) -> str:
    """把上传文件名收敛为安全的展示名；绝不作为存储键使用。"""
    if not filename:
        return "attachment"
    name = unicodedata.normalize("NFC", str(filename))
    name = name.replace("\\", "/").split("/")[-1]
    cleaned = []
    for ch in name:
        if ch in "\r\n\t":
            cleaned.append("-")
        elif ord(ch) >= 32 and ch not in '<>"/:|?*':
            cleaned.append(ch)
    name = "".join(cleaned).strip().strip(".")
    if not name:
        return "attachment"
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        if dot and len(ext) <= 20:
            name = stem[: 200 - len(ext) - 1] + "." + ext
        else:
            name = name[:200]
    return name


def normalize_identifier(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


@dataclass
class FormalAttachment:
    """第二张表单确认后，正式绑定到材料单的附件元数据（不含字节）。"""

    temp_id: str
    filename: str
    content_type: str
    size: int
    sha256: str
    bound_at: float
    bound_by: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "temp_id": self.temp_id,
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
            "bound_at": self.bound_at,
            "bound_by": self.bound_by,
        }


@dataclass
class TempAttachment:
    """临时暂存附件。``blob`` 只保存在服务端，序列化输出永远不含内容。"""

    temp_id: str
    material_no: str
    filename: str
    content_type: str
    size: int
    sha256: str
    created_at: float
    expires_at: float
    uploader: Optional[str]
    blob: bytes = field(repr=False, compare=False)
    consumed: bool = False

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at


@dataclass
class CaseRecord:
    """一份封存审批材料单，持有接收者、名义所有者与附件阶段三方绑定。"""

    material_no: str
    nominal_owner: Optional[str]
    created_by: Optional[str]
    created_at: float
    updated_at: float
    status: str = ST_REGISTERED
    receiver: Optional[str] = None
    claimed_at: Optional[float] = None
    attachment_stage: str = STAGE_NONE
    temp_ids: List[str] = field(default_factory=list)
    attachment: Optional[FormalAttachment] = None
    withdrawn_by: Optional[str] = None
    withdrawn_at: Optional[float] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    claim_attempts: List[Dict[str, Any]] = field(default_factory=list)


def case_to_dict(case: CaseRecord) -> Dict[str, Any]:
    """材料单的对外表示：扁平字段，便于常见 HTTP 测试直接按 key 断言。"""
    return {
        "material_no": case.material_no,
        "nominal_owner": case.nominal_owner,
        "owner": case.nominal_owner,
        "created_by": case.created_by,
        "status": case.status,
        "state": case.status,
        "terminal": case.status in TERMINAL_STATES,
        "receiver": case.receiver,
        "registered_receiver": case.receiver,
        "claimed_at": case.claimed_at,
        "attachment_stage": case.attachment_stage,
        "temp_ids": list(case.temp_ids),
        "attachment": case.attachment.to_dict() if case.attachment else None,
        "withdrawn_by": case.withdrawn_by,
        "withdrawn_at": case.withdrawn_at,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
        "claim_attempts": list(case.claim_attempts),
        "events": list(case.events),
    }


def temp_to_dict(temp: TempAttachment, now: Optional[float] = None) -> Dict[str, Any]:
    current = time.time() if now is None else now
    expired = temp.is_expired(current)
    return {
        "temp_id": temp.temp_id,
        "material_no": temp.material_no,
        "filename": temp.filename,
        "content_type": temp.content_type,
        "size": temp.size,
        "sha256": temp.sha256,
        "created_at": temp.created_at,
        "expires_at": temp.expires_at,
        "expired": expired,
        "ttl_remaining": max(0.0, temp.expires_at - current),
        "uploader": temp.uploader,
        "stage": "temporary",
        "consumed": temp.consumed,
        "download_url": "/api/temp-attachments/%s/content" % temp.temp_id,
    }


class SealFlowService:
    """线程安全的封存审批服务；默认内存存储，可注入时钟与落盘目录。"""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_TEMP_TTL_SECONDS,
        clock: Optional[Callable[[], float]] = None,
        storage_dir: Optional[str] = None,
    ) -> None:
        if ttl_seconds is None or float(ttl_seconds) <= 0:
            raise InvalidRequest("临时附件 TTL 必须为正数", code="bad_ttl")
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._cases: Dict[str, CaseRecord] = {}
        self._case_index: Dict[str, str] = {}  # casefold(material_no) -> 规范键
        self._temps: Dict[str, TempAttachment] = {}
        self._storage_dir: Optional[str] = None
        if storage_dir:
            self._storage_dir = os.path.abspath(storage_dir)
            os.makedirs(os.path.join(self._storage_dir, "temp"), exist_ok=True)

    # -- 基础工具 ---------------------------------------------------------
    def now(self) -> float:
        return float(self._clock())

    @staticmethod
    def _require_operator(operator: Optional[str]) -> str:
        value = normalize_identifier(operator)
        if not value:
            raise InvalidRequest("必须提供经办人标识 operator", code="operator_required")
        return value

    def _add_event(
        self,
        case: CaseRecord,
        action: str,
        operator: Optional[str] = None,
        **detail: Any,
    ) -> None:
        event: Dict[str, Any] = {"at": self.now(), "action": action}
        if operator is not None:
            event["operator"] = operator
        event.update(detail)
        case.events.append(event)
        case.updated_at = event["at"]

    def _find_case(self, material_no: str) -> CaseRecord:
        key = normalize_identifier(material_no)
        if not key:
            raise InvalidRequest("材料编号不能为空", code="material_no_required")
        case = self._cases.get(key)
        if case is None:
            canonical = self._case_index.get(key.casefold())
            if canonical is not None:
                case = self._cases.get(canonical)
        if case is None:
            raise NotFound(
                "材料编号 %r 尚未登记" % key,
                code="material_not_found",
                details={"material_no": key},
            )
        return case

    def get_case(self, material_no: str) -> CaseRecord:
        with self._lock:
            return self._find_case(material_no)

    def list_cases(self) -> List[CaseRecord]:
        with self._lock:
            return [self._cases[key] for key in sorted(self._cases)]

    def _find_temp(self, temp_id: str) -> TempAttachment:
        key = normalize_identifier(temp_id)
        if not key:
            raise InvalidRequest("临时附件编号不能为空", code="temp_id_required")
        temp = self._temps.get(key)
        if temp is None:
            raise NotFound(
                "临时附件 %r 不存在" % key,
                code="temp_not_found",
                details={"temp_id": key},
            )
        return temp

    # -- 第一张表单：材料登记 --------------------------------------------
    def register_material(
        self,
        material_no: Optional[str],
        nominal_owner: Optional[str] = None,
        operator: Optional[str] = None,
    ) -> CaseRecord:
        key = normalize_identifier(material_no)
        if not key:
            raise InvalidRequest("第一张表单必须登记材料编号 material_no",
                                 code="material_no_required")
        if len(key) > 128 or any(ch in key for ch in "/\\\r\n") or ord(key[0]) < 32:
            raise InvalidRequest("材料编号格式不合法", code="material_no_invalid")
        owner = normalize_identifier(nominal_owner)
        registrar = normalize_identifier(operator)
        timestamp = self.now()
        with self._lock:
            if key in self._cases or key.casefold() in self._case_index:
                raise Conflict(
                    "材料编号 %r 已登记，不能重复登记" % key,
                    code="material_exists",
                    details={"material_no": key},
                )
            case = CaseRecord(
                material_no=key,
                nominal_owner=owner,
                created_by=registrar,
                created_at=timestamp,
                updated_at=timestamp,
            )
            self._cases[key] = case
            self._case_index[key.casefold()] = key
            self._add_event(case, "registered", operator=registrar,
                            nominal_owner=owner)
            return case

    # -- 并发接手：登记唯一接收者 ----------------------------------------
    def claim(self, material_no: str, operator: Optional[str]) -> CaseRecord:
        handler = self._require_operator(operator)
        with self._lock:
            case = self._find_case(material_no)
            if case.status == ST_WITHDRAWN:
                raise Conflict("材料单已撤回，不能接手", code="case_withdrawn",
                               details={"material_no": case.material_no})
            if case.status == ST_SEALED:
                raise Conflict("材料单已封存，不能接手", code="case_sealed",
                               details={"material_no": case.material_no})
            if case.status == ST_CLAIMED:
                if case.receiver == handler:
                    self._add_event(case, "claim_repeated", operator=handler)
                    return case
                case.claim_attempts.append(
                    {"at": self.now(), "operator": handler, "outcome": "rejected",
                     "reason": "already_claimed", "winner": case.receiver})
                raise Conflict(
                    "该材料已由接收者 %r 登记接手" % case.receiver,
                    code="already_claimed",
                    details={"material_no": case.material_no,
                             "receiver": case.receiver, "operator": handler},
                )
            # status == registered：原子地产生唯一赢家
            case.status = ST_CLAIMED
            case.receiver = handler
            case.claimed_at = self.now()
            case.claim_attempts.append(
                {"at": case.claimed_at, "operator": handler, "outcome": "won"})
            self._add_event(case, "claimed", operator=handler,
                            receiver=handler)
            return case

    # -- 临时附件上传（第二张表单之前的暂存步骤） ------------------------
    def upload_temp(
        self,
        material_no: str,
        filename: Optional[str],
        content: bytes,
        content_type: Optional[str] = None,
        operator: Optional[str] = None,
        ttl_seconds: Optional[float] = None,
    ) -> TempAttachment:
        if content is None:
            content = b""
        if not isinstance(content, (bytes, bytearray)):
            raise InvalidRequest("附件内容必须是字节流", code="bad_content")
        data = bytes(content)
        display_name = safe_filename(filename)
        ctype = normalize_identifier(content_type) \
            or mimetypes.guess_type(display_name)[0] \
            or "application/octet-stream"
        ttl = float(ttl_seconds) if ttl_seconds is not None else self.ttl_seconds
        if ttl <= 0:
            raise InvalidRequest("临时附件 TTL 必须为正数", code="bad_ttl")
        uploader = normalize_identifier(operator)
        timestamp = self.now()
        temp_id = "TMP-" + secrets.token_hex(12).upper()
        with self._lock:
            case = self._find_case(material_no)
            if case.status == ST_WITHDRAWN:
                raise Conflict("材料单已撤回，不能上传附件", code="case_withdrawn")
            if case.status == ST_SEALED:
                raise Conflict("材料单已封存，不能再上传临时附件", code="case_sealed")
            digest = hashlib.sha256(data).hexdigest()
            temp = TempAttachment(
                temp_id=temp_id,
                material_no=case.material_no,
                filename=display_name,
                content_type=ctype,
                size=len(data),
                sha256=digest,
                created_at=timestamp,
                expires_at=timestamp + ttl,
                uploader=uploader,
                blob=data,
            )
            self._temps[temp_id] = temp
            case.temp_ids.append(temp_id)
            if case.attachment_stage == STAGE_NONE:
                case.attachment_stage = STAGE_TEMPORARY
            self._add_event(
                case, "temp_uploaded", operator=uploader,
                temp_id=temp_id, filename=display_name, size=temp.size,
                sha256=digest, expires_at=temp.expires_at,
            )
            if self._storage_dir is not None:
                blob_path = os.path.join(self._storage_dir, "temp", temp_id + ".bin")
                with open(blob_path, "wb") as handle:
                    handle.write(data)
            return temp

    def _authorize_temp_read(self, temp: TempAttachment, operator: str) -> CaseRecord:
        case = self._cases.get(temp.material_no)
        allowed = (
            temp.uploader == operator
            or (case is not None and (
                case.receiver == operator
                or case.nominal_owner == operator
                or case.created_by == operator
            ))
        )
        if not allowed:
            raise Forbidden(
                "经办人 %r 与该临时附件的材料绑定无关，不能读取临时内容" % operator,
                code="not_authorized_for_attachment",
                details={"temp_id": temp.temp_id, "material_no": temp.material_no},
            )
        if temp.is_expired(self.now()):
            raise Expired(
                "临时附件 %s 已过期，内容已不可用" % temp.temp_id,
                details={"temp_id": temp.temp_id, "expires_at": temp.expires_at},
            )
        return case  # type: ignore[return-value]

    def get_temp_metadata(self, temp_id: str, operator: Optional[str] = None) -> TempAttachment:
        handler = self._require_operator(operator)
        with self._lock:
            temp = self._find_temp(temp_id)
            self._authorize_temp_read(temp, handler)
            return temp

    def read_temp_content(
        self, temp_id: str, operator: Optional[str]
    ) -> Tuple[TempAttachment, bytes]:
        handler = self._require_operator(operator)
        with self._lock:
            temp = self._find_temp(temp_id)
            self._authorize_temp_read(temp, handler)
            return temp, temp.blob

    # -- 第二张表单：引用临时编号并确认 ----------------------------------
    def confirm_attachment(
        self,
        material_no: str,
        temp_id: str,
        operator: Optional[str],
    ) -> CaseRecord:
        handler = self._require_operator(operator)
        ref = normalize_identifier(temp_id)
        if not ref:
            raise InvalidRequest("第二张表单必须引用临时附件编号 temp_id",
                                 code="temp_id_required")
        with self._lock:
            case = self._find_case(material_no)
            temp = self._temps.get(ref)
            if temp is None:
                raise NotFound(
                    "临时附件 %r 不存在" % ref,
                    code="temp_not_found",
                    details={"temp_id": ref},
                )
            # 跨材料硬隔离: 临时编号在创建时就绑定到唯一材料。
            if temp.material_no != case.material_no:
                raise Conflict(
                    "临时附件 %s 属于材料 %r，不能引用到材料 %r"
                    % (temp.temp_id, temp.material_no, case.material_no),
                    code="temp_material_mismatch",
                    details={"temp_id": temp.temp_id,
                             "temp_material_no": temp.material_no,
                             "case_material_no": case.material_no},
                )
            # 授权先于一切状态/过期判断: 被拒绝的经办人得到稳定 403，
            # 且在任何情况下都不会触发写入。
            if case.receiver is None:
                raise Conflict(
                    "材料尚未登记接手接收者，请先完成并发接手",
                    code="not_claimed",
                    details={"material_no": case.material_no},
                )
            if case.receiver != handler:
                raise Forbidden(
                    "只有登记的接手接收者 %r 可以确认该临时附件"
                    % case.receiver,
                    code="not_registered_receiver",
                    details={"material_no": case.material_no,
                             "registered_receiver": case.receiver,
                             "operator": handler,
                             "temp_id": temp.temp_id},
                )
            # 到这里操作者就是登记接收者。
            if case.status == ST_WITHDRAWN:
                raise Conflict("材料单已撤回，不能确认附件", code="case_withdrawn")
            if case.status == ST_SEALED:
                if case.attachment is not None and case.attachment.temp_id == temp.temp_id:
                    self._add_event(case, "confirm_replayed", operator=handler,
                                    temp_id=temp.temp_id)
                    return case
                raise Conflict("材料单已封存，不能替换已确认的附件",
                               code="case_sealed")
            if temp.is_expired(self.now()):
                raise Expired(
                    "临时附件 %s 已过期，请重新上传替换后再续交"
                    % temp.temp_id,
                    details={"temp_id": temp.temp_id,
                             "expires_at": temp.expires_at},
                )
            attachment = FormalAttachment(
                temp_id=temp.temp_id,
                filename=temp.filename,
                content_type=temp.content_type,
                size=temp.size,
                sha256=temp.sha256,
                bound_at=self.now(),
                bound_by=handler,
            )
            case.attachment = attachment
            case.attachment_stage = STAGE_CONFIRMED
            case.status = ST_SEALED
            temp.consumed = True
            self._add_event(
                case, "attachment_confirmed", operator=handler,
                temp_id=temp.temp_id, filename=temp.filename,
                size=temp.size, sha256=temp.sha256)
            return case

    # -- 撤回：确定终态 ---------------------------------------------------
    def withdraw(
        self, material_no: str, operator: Optional[str], reason: Optional[str] = None
    ) -> CaseRecord:
        handler = self._require_operator(operator)
        with self._lock:
            case = self._find_case(material_no)
            if case.status == ST_WITHDRAWN:
                raise Conflict("材料单已撤回", code="already_withdrawn")
            if case.status == ST_SEALED:
                raise Conflict("材料单已封存，不能撤回", code="case_sealed")
            bound_parties = {case.nominal_owner, case.receiver, case.created_by}
            is_bound_party = handler in bound_parties and handler is not None
            unbound = not bound_parties.difference({None})
            if not is_bound_party and not unbound:
                raise Forbidden(
                    "只有名义所有者、登记接收者或登记经办人可以撤回",
                    code="not_allowed_to_withdraw",
                    details={"material_no": case.material_no,
                             "operator": handler},
                )
            case.status = ST_WITHDRAWN
            case.withdrawn_by = handler
            case.withdrawn_at = self.now()
            self._add_event(case, "withdrawn", operator=handler,
                            reason=normalize_identifier(reason))
            return case

    # -- 正式附件下载 -----------------------------------------------------
    def read_formal_attachment(
        self, material_no: str, operator: Optional[str]
    ) -> Tuple[FormalAttachment, bytes]:
        handler = self._require_operator(operator)
        with self._lock:
            case = self._find_case(material_no)
            if case.attachment is None:
                raise NotFound("材料尚未确认附件", code="attachment_not_bound")
            allowed = handler in {
                case.receiver, case.nominal_owner, case.created_by,
            }
            if not allowed:
                raise Forbidden(
                    "经办人 %r 无权下载该材料的正式附件" % handler,
                    code="not_authorized_for_attachment",
                )
            temp = self._temps.get(case.attachment.temp_id)
            if temp is None:
                raise NotFound("附件存储缺失", code="attachment_missing")
            return case.attachment, temp.blob
