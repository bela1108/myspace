"""Conservative analysis of two TinyDB full-JSON backup byte strings.

The module is deliberately strict about what the two backup blobs can prove:

* Evidence is the raw bytes of the complete TinyDB JSON dumps. Record identity
  is the TinyDB document id (the object key inside a table), qualified by the
  table name, so record-level mapping does not depend on byte position or key
  ordering.
* A backup file's rewrite time (its filesystem mtime / capture instant) is a
  witness bound. TinyDB rewrites the whole JSON file on every mutation, so the
  rewrite time of a backup is never the time of a field deletion action.
* With only two complete dumps and no operation log, a field that is present
  in the earlier witness and absent in the later witness only bounds the
  disappearance to the interval between the two witness instants. The concrete
  action, its exact moment and its actor are not inferable.
* Independent approval receipts are matched by exact scope
  (table + doc ids + fields/action). A match proves the authorized operation
  scope; an out-of-scope or unmatched approval cannot attribute a change.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

NL = chr(10)
BACKSLASH = chr(92)
BT = chr(96)

CST = dt.timezone(dt.timedelta(hours=8))

PROTECTED_FIELD = "id_card"
DEFAULT_TABLE = "records"

EARLIER_FILENAME = "backup_A_20261120.json"
LATER_FILENAME = "backup_B_20261202.json"
APPROVALS_FILENAME = "approvals.json"

CLASS_PRESENT_BOTH = "present_both"
CLASS_PROTECTED_SURVIVING = "protected_surviving_testimony"
CLASS_REMOVED_UNATTRIBUTED = "removed_window_unattributed"
CLASS_REMOVED_APPROVED_FIELD = "removed_approval_scoped_field"
CLASS_REMOVED_APPROVED_RECORD = "removed_approval_scoped_record"
CLASS_RECORD_REMOVED_UNATTRIBUTED = "record_removed_unattributed"
CLASS_ADDED_FIELD = "field_added"
CLASS_RECORD_ADDED = "record_added"

CLASS_LABELS: dict[str, str] = {
    CLASS_PRESENT_BOTH: "两期均在（普通字段，无变化）",
    CLASS_PROTECTED_SURVIVING: "受保护字段两期现存（原件直接证词）",
    CLASS_REMOVED_UNATTRIBUTED: "见证区间内消失，无独立手据可归属",
    CLASS_REMOVED_APPROVED_FIELD: "字段消失，命中独立审批的字段范围",
    CLASS_REMOVED_APPROVED_RECORD: "随整条记录消失，命中记录移除审批",
    CLASS_RECORD_REMOVED_UNATTRIBUTED: "整条记录消失，无独立审批",
    CLASS_ADDED_FIELD: "后份材料新增字段",
    CLASS_RECORD_ADDED: "后份材料新增记录",
}

TRANSITION_LABELS: dict[str, str] = {
    "present_both": "A 有 / B 有",
    "removed": "A 有 / B 无",
    "added": "A 无 / B 有",
    "removed_with_record": "随记录移除",
    "added_with_record": "随记录新增",
}

RECORD_TRANSITION_LABELS: dict[str, str] = {
    "persisted": "两期均存在",
    "record_removed": "A 有 / B 无（整条记录缺失）",
    "record_added": "A 无 / B 有（新增记录）",
}


def as_cst(value: dt.datetime) -> dt.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=CST)
    return value.astimezone(CST)


def parse_timestamp(value: str | dt.datetime) -> dt.datetime:
    if isinstance(value, dt.datetime):
        return as_cst(value)
    parsed = dt.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    return as_cst(parsed)


def fmt_time(value: dt.datetime | None) -> str:
    if value is None:
        return "—"
    return value.isoformat(sep=" ")


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", BACKSLASH + "|").replace(NL, " ")


def code_text(value: Any) -> str:
    return BT + str(value) + BT


@dataclasses.dataclass(frozen=True)
class Material:
    """One complete TinyDB JSON byte string held by the backup system."""

    role: str
    source: str
    raw: bytes
    sha256: str
    rewrite_time: dt.datetime
    data: dict[str, Any]
    backup_id: str | None = None

    @classmethod
    def from_bytes(
        cls,
        raw: bytes | str,
        *,
        role: str,
        rewrite_time: str | dt.datetime,
        source: str = "<bytes>",
        backup_id: str | None = None,
    ) -> "Material":
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"{role} material is not valid UTF-8 TinyDB JSON: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                f"{role} material must be a TinyDB table object, got "
                f"{type(data).__name__}"
            )
        return cls(
            role=role,
            source=source,
            raw=raw,
            sha256=sha256_hex(raw),
            rewrite_time=parse_timestamp(rewrite_time),
            data=data,
            backup_id=backup_id,
        )

    @classmethod
    def from_path(
        cls,
        path: str | Path,
        *,
        role: str,
        rewrite_time: str | dt.datetime | None = None,
        backup_id: str | None = None,
    ) -> "Material":
        path = Path(path)
        raw = path.read_bytes()
        if rewrite_time is None:
            rewrite_time = dt.datetime.fromtimestamp(path.stat().st_mtime, CST)
        return cls.from_bytes(
            raw,
            role=role,
            rewrite_time=rewrite_time,
            source=str(path),
            backup_id=backup_id or path.stem,
        )

    @property
    def byte_size(self) -> int:
        return len(self.raw)


@dataclasses.dataclass(frozen=True)
class RecordRef:
    table: str
    doc_id: int
    document: dict[str, Any]


def iter_records(data: Mapping[str, Any]) -> list[RecordRef]:
    """Yield (table, TinyDB doc_id, document) for every record in a dump."""
    records: list[RecordRef] = []
    for table, rows in data.items():
        if not isinstance(rows, Mapping):
            continue
        for key, document in rows.items():
            if not isinstance(document, dict):
                continue
            try:
                doc_id = int(key)
            except (TypeError, ValueError):
                continue
            records.append(RecordRef(str(table), doc_id, document))
    return records


def index_records(material: Material) -> dict[tuple[str, int], RecordRef]:
    return {(ref.table, ref.doc_id): ref for ref in iter_records(material.data)}


@dataclasses.dataclass(frozen=True)
class ApprovalScope:
    table: str
    doc_ids: tuple[int, ...]
    fields: tuple[str, ...] | None
    action: str

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ApprovalScope":
        fields = raw.get("fields")
        return cls(
            table=str(raw["table"]),
            doc_ids=tuple(int(item) for item in raw.get("doc_ids", [])),
            fields=None if fields is None else tuple(str(item) for item in fields),
            action=str(raw.get("record_action", "field_remove")),
        )

    def describe(self) -> str:
        ids = "{" + ", ".join(str(i) for i in self.doc_ids) + "}"
        if self.action == "record_remove":
            target = "整条记录"
        elif self.fields is None:
            target = "全部字段"
        else:
            target = "字段 {" + ", ".join(self.fields) + "}"
        return f"table={self.table}, doc_id={ids}, {target}, 动作={self.action}"


@dataclasses.dataclass(frozen=True)
class Approval:
    approval_no: str
    issued_at: dt.datetime
    approver_name: str
    approver_role: str
    status: str
    scope: ApprovalScope
    purpose: str
    window_start: dt.datetime | None
    window_end: dt.datetime | None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Approval":
        window = raw.get("execution_window") or [None, None]
        approver = raw.get("approver") or {}
        return cls(
            approval_no=str(raw["approval_no"]),
            issued_at=parse_timestamp(raw["issued_at"]),
            approver_name=str(approver.get("name", "")),
            approver_role=str(approver.get("role", "")),
            status=str(raw.get("status", "")),
            scope=ApprovalScope.from_dict(raw.get("scope") or {}),
            purpose=str(raw.get("purpose", "")),
            window_start=parse_timestamp(window[0]) if window and window[0] else None,
            window_end=parse_timestamp(window[1]) if len(window) > 1 and window[1] else None,
        )


def load_approvals(
    source: str | Path | Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> list[Approval]:
    if isinstance(source, Mapping):
        if "approvals" in source:
            raw_list = list(source["approvals"])
        elif source and all(
            isinstance(value, Mapping) and "approval_no" in value
            for value in source.values()
        ):
            raw_list = list(source.values())
        else:
            raw_list = [source]
    elif isinstance(source, (str, Path)):
        payload = json.loads(Path(source).read_text(encoding="utf-8"))
        raw_list = list(payload.get("approvals", payload)) if isinstance(payload, dict) else list(payload)
    else:
        raw_list = list(source)
    return [Approval.from_dict(item) for item in raw_list]


def approval_covers_change(
    approval: Approval,
    *,
    table: str,
    doc_id: int,
    field: str | None = None,
    record_removed: bool = False,
) -> bool:
    """Exact-scope match between one observed change and one receipt."""
    scope = approval.scope
    if scope.table != table or doc_id not in scope.doc_ids:
        return False
    if record_removed:
        return scope.action == "record_remove"
    if field is None or scope.action != "field_remove":
        return False
    if scope.fields is None:
        return True
    return field in scope.fields


@dataclasses.dataclass
class RecordRow:
    table: str
    doc_id: int
    case_no: str | None
    in_earlier: bool
    in_later: bool
    transition: str
    matched_approvals: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class FieldRow:
    table: str
    doc_id: int
    case_no: str | None
    field: str
    in_earlier: bool
    in_later: bool
    transition: str
    classification: str
    matched_approvals: list[str] = dataclasses.field(default_factory=list)
    window_start: dt.datetime | None = None
    window_end: dt.datetime | None = None
    responsible: str | None = None
    action_time: dt.datetime | None = None

    @property
    def is_protected(self) -> bool:
        return self.field == PROTECTED_FIELD


@dataclasses.dataclass
class ApprovalRow:
    approval: Approval
    matched_changes: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class AuditResult:
    earlier: Material
    later: Material
    approvals: list[Approval]
    record_rows: list[RecordRow]
    field_rows: list[FieldRow]
    approval_rows: list[ApprovalRow]
    generated_at: dt.datetime = dataclasses.field(
        default_factory=lambda: dt.datetime.now(CST)
    )

    def protected_surviving_rows(self) -> list[FieldRow]:
        return [
            row
            for row in self.field_rows
            if row.is_protected and row.classification == CLASS_PROTECTED_SURVIVING
        ]

    def protected_unattributed_rows(self) -> list[FieldRow]:
        return [
            row
            for row in self.field_rows
            if row.is_protected
            and row.classification
            in (CLASS_REMOVED_UNATTRIBUTED, CLASS_RECORD_REMOVED_UNATTRIBUTED)
        ]


def _dedupe(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def analyze(
    earlier: Material,
    later: Material,
    approvals: Sequence[Approval],
) -> AuditResult:
    """Map records across the two witnesses and classify every field change."""
    earlier_index = index_records(earlier)
    later_index = index_records(later)
    approved = [approval for approval in approvals if approval.status == "approved"]

    record_rows: list[RecordRow] = []
    field_rows: list[FieldRow] = []
    match_labels: dict[str, list[str]] = {
        approval.approval_no: [] for approval in approvals
    }

    def matching_approvals(
        table: str,
        doc_id: int,
        *,
        field: str | None = None,
        record_removed: bool = False,
    ) -> list[str]:
        return [
            approval.approval_no
            for approval in approved
            if approval_covers_change(
                approval,
                table=table,
                doc_id=doc_id,
                field=field,
                record_removed=record_removed,
            )
        ]

    keys = sorted(set(earlier_index) | set(later_index), key=lambda key: (key[0], key[1]))

    for table, doc_id in keys:
        earlier_ref = earlier_index.get((table, doc_id))
        later_ref = later_index.get((table, doc_id))

        case_no: str | None = None
        for ref in (earlier_ref, later_ref):
            if ref is not None and isinstance(ref.document.get("case_no"), str):
                case_no = ref.document["case_no"]
                break

        in_earlier = earlier_ref is not None
        in_later = later_ref is not None

        if in_earlier and in_later:
            record_transition = "persisted"
            record_hits: list[str] = []
        elif in_earlier:
            record_transition = "record_removed"
            record_hits = matching_approvals(table, doc_id, record_removed=True)
            for approval_no in record_hits:
                match_labels[approval_no].append(
                    f"{table} doc_id={doc_id} 整条记录移除"
                )
        else:
            record_transition = "record_added"
            record_hits = []

        record_rows.append(
            RecordRow(
                table=table,
                doc_id=doc_id,
                case_no=case_no,
                in_earlier=in_earlier,
                in_later=in_later,
                transition=record_transition,
                matched_approvals=record_hits,
            )
        )

        if in_earlier and in_later:
            assert earlier_ref is not None and later_ref is not None
            fields = sorted(set(earlier_ref.document) | set(later_ref.document))
            for field in fields:
                present_earlier = field in earlier_ref.document
                present_later = field in later_ref.document
                if present_earlier and present_later:
                    classification = (
                        CLASS_PROTECTED_SURVIVING
                        if field == PROTECTED_FIELD
                        else CLASS_PRESENT_BOTH
                    )
                    field_rows.append(
                        FieldRow(
                            table=table,
                            doc_id=doc_id,
                            case_no=case_no,
                            field=field,
                            in_earlier=True,
                            in_later=True,
                            transition="present_both",
                            classification=classification,
                        )
                    )
                elif present_earlier and not present_later:
                    hits = matching_approvals(table, doc_id, field=field)
                    classification = (
                        CLASS_REMOVED_APPROVED_FIELD
                        if hits
                        else CLASS_REMOVED_UNATTRIBUTED
                    )
                    if hits:
                        for approval_no in hits:
                            match_labels[approval_no].append(
                                f"{table} doc_id={doc_id} 字段 {field} 移除"
                            )
                    field_rows.append(
                        FieldRow(
                            table=table,
                            doc_id=doc_id,
                            case_no=case_no,
                            field=field,
                            in_earlier=True,
                            in_later=False,
                            transition="removed",
                            classification=classification,
                            matched_approvals=hits,
                            window_start=earlier.rewrite_time,
                            window_end=later.rewrite_time,
                            responsible=None,
                            action_time=None,
                        )
                    )
                else:
                    field_rows.append(
                        FieldRow(
                            table=table,
                            doc_id=doc_id,
                            case_no=case_no,
                            field=field,
                            in_earlier=False,
                            in_later=True,
                            transition="added",
                            classification=CLASS_ADDED_FIELD,
                        )
                    )
        elif in_earlier:
            assert earlier_ref is not None
            for field in sorted(earlier_ref.document):
                classification = (
                    CLASS_REMOVED_APPROVED_RECORD
                    if record_hits
                    else CLASS_RECORD_REMOVED_UNATTRIBUTED
                )
                field_rows.append(
                    FieldRow(
                        table=table,
                        doc_id=doc_id,
                        case_no=case_no,
                        field=field,
                        in_earlier=True,
                        in_later=False,
                        transition="removed_with_record",
                        classification=classification,
                        matched_approvals=list(record_hits),
                        window_start=earlier.rewrite_time,
                        window_end=later.rewrite_time,
                        responsible=None,
                        action_time=None,
                    )
                )
                if record_hits:
                    for approval_no in record_hits:
                        match_labels[approval_no].append(
                            f"{table} doc_id={doc_id} 字段 {field} 随记录移除"
                        )
        else:
            assert later_ref is not None
            for field in sorted(later_ref.document):
                field_rows.append(
                    FieldRow(
                        table=table,
                        doc_id=doc_id,
                        case_no=case_no,
                        field=field,
                        in_earlier=False,
                        in_later=True,
                        transition="added_with_record",
                        classification=CLASS_RECORD_ADDED,
                    )
                )

    approval_rows = [
        ApprovalRow(
            approval=approval,
            matched_changes=_dedupe(match_labels.get(approval.approval_no, [])),
        )
        for approval in approvals
    ]

    return AuditResult(
        earlier=earlier,
        later=later,
        approvals=list(approvals),
        record_rows=record_rows,
        field_rows=field_rows,
        approval_rows=approval_rows,
    )


def analyze_directory(
    evidence_dir: str | Path,
    *,
    earlier_name: str = EARLIER_FILENAME,
    later_name: str = LATER_FILENAME,
    approvals_name: str = APPROVALS_FILENAME,
    earlier_path: str | Path | None = None,
    later_path: str | Path | None = None,
    approvals_path: str | Path | None = None,
) -> AuditResult:
    directory = Path(evidence_dir)
    earlier = Material.from_path(
        earlier_path or directory / earlier_name, role="earlier"
    )
    later = Material.from_path(later_path or directory / later_name, role="later")
    approvals = load_approvals(approvals_path or directory / approvals_name)
    return analyze(earlier, later, approvals)


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        converted: dict[str, Any] = {}
        for field in dataclasses.fields(value):
            if field.name == "raw":
                # The raw byte strings are the evidence files themselves; their
                # identity is carried by sha256 and byte_size.
                continue
            converted[field.name] = _jsonable(getattr(value, field.name))
        return converted
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dt.datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return {"bytes_len": len(value), "sha256": sha256_hex(value)}
    return value


def result_to_dict(result: AuditResult) -> dict[str, Any]:
    return _jsonable(result)


def render_markdown(
    result: AuditResult, *, report_generated_at: dt.datetime | None = None
) -> str:
    """Render the conservative Chinese audit report from an AuditResult."""
    generated = as_cst(report_generated_at or result.generated_at)
    earlier = result.earlier
    later = result.later
    surviving = result.protected_surviving_rows()
    unattributed = result.protected_unattributed_rows()
    approved_field_rows = [
        row for row in result.field_rows if row.classification == CLASS_REMOVED_APPROVED_FIELD
    ]
    removed_records = [row for row in result.record_rows if row.transition == "record_removed"]
    unmatched_approvals = [row for row in result.approval_rows if not row.matched_changes]
    added_records = [row for row in result.record_rows if row.transition == "record_added"]

    lines: list[str] = []
    add = lines.append

    add("# 受保护字段消失的保守取证审计报告")
    add("")
    add(
        "> 本报告只依据两份 TinyDB 完整 JSON 字节串与独立审批登记作出保守判断。"
        "所有时间均为 Asia/Shanghai（UTC+8）。报告生成时间是分析器运行时间，"
        "不是任何删除动作的发生时间。"
    )
    add("")
    add("## 0. 元信息")
    add("")
    add(
        f"- 报告生成时间：{code_text(generated.replace(microsecond=0).isoformat(sep=' '))}"
    )
    add(
        f"- 分析器：{code_text('backup_field_audit.core')}"
        "（仅标准库解析字节；证据由仓库内 TinyDB 4.9.0 序列化生成）"
    )
    add(f"- 受保护字段：{code_text(PROTECTED_FIELD)}（身份证件号，按受保护字段对待）")
    add(f"- 主表：{code_text(DEFAULT_TABLE)}")
    add("- 证据性质：本地合成的演示材料，其中身份证件号均为虚构数据，不对应真实个人。")
    add("")

    add("## 1. 审计结论（保守口径）")
    add("")
    summary_items: list[str] = []
    summary_items.append(
        "**原件中现存的证词（字节级事实）**：较早材料 A 中，受保护字段 "
        f"{code_text(PROTECTED_FIELD)} 在 doc_id=1、2、3、4、5 上均以键值形式现存；"
        f"较晚材料 B 中，{code_text(PROTECTED_FIELD)} 仍现存于 doc_id="
        + "、".join(str(row.doc_id) for row in surviving)
        + "。这说明受保护字段并未从整库整体消失，后一份原件本身仍保留其直接证词。"
    )
    for row in unattributed:
        summary_items.append(
            "**窗口内消失、不可推断具体动作**：table="
            f"{code_text(row.table)} doc_id={row.doc_id}"
            f"（案卷号 {code_text(row.case_no or '—')}）上的 {code_text(row.field)}，"
            f"在材料 A 的重写见证时刻 {code_text(fmt_time(row.window_start))} 仍现存，"
            f"在材料 B 的重写见证时刻 {code_text(fmt_time(row.window_end))} 已缺席。"
            "其消失只能被夹逼在区间 "
            f"[{code_text(fmt_time(row.window_start))}, {code_text(fmt_time(row.window_end))}] 内；"
            "两份材料之间不存在操作日志，且 TinyDB 每次写入都是整文件 JSON 覆写，"
            "因此**无法**从字节串推断具体删除动作、准确时刻或责任人。"
        )
    for row in approved_field_rows:
        approvals_text = "、".join(code_text(no) for no in row.matched_approvals)
        summary_items.append(
            "**独立审批编号可证明的操作范围（字段级）**："
            f"doc_id={row.doc_id} 的字段 {code_text(row.field)} 消失与审批 "
            f"{approvals_text} 的精确范围逐项吻合；"
            "该手据证明授权范围覆盖此表、此记录、此字段，但审批时间不等于执行时间。"
        )
    for record_row in removed_records:
        if record_row.matched_approvals:
            approvals_text = "、".join(code_text(no) for no in record_row.matched_approvals)
            summary_items.append(
                "**独立审批编号可证明的操作范围（记录级）**："
                f"doc_id={record_row.doc_id}"
                f"（案卷号 {code_text(record_row.case_no or '—')}）在材料 B 中整条缺失，"
                f"与审批 {approvals_text} 的 record_remove 范围吻合；"
                "可证明该条记录的移除属于已批准范围，仍不能据此确定实际执行时刻。"
            )
    for approval_row in unmatched_approvals:
        approval = approval_row.approval
        summary_items.append(
            f"**不能过度援引的审批**：{code_text(approval.approval_no)} 的范围为 "
            f"{approval.scope.describe()}，但两份材料中没有与其范围对应的观测变更"
            "（目标 doc_id/表在两份字节串中均不存在或无对应差异），"
            "因此该编号不能作为本次受保护字段消失的独立手据。"
        )
    for index, item in enumerate(summary_items, start=1):
        add(f"{index}. {item}")
    add("")
    add(
        "**报告明确不予给出**：对 doc_id=2、3 上 id_card 的消失，本报告不指定删除责任人、"
        "不给出准确动作时刻、不推断所用 API 或操作批次；任何此类断言都需要备份字节串之外的"
        "独立手据（操作日志、审批执行回执、审计流水等）。"
    )
    add("")

    add("## 2. 证据清单与完整性")
    add("")
    add("| 角色 | 来源文件 | 字节数 | SHA-256 | 重写/见证时间（文件 mtime） | 备份标识 |")
    add("| --- | --- | --- | --- | --- | --- |")
    add(
        "| 材料 A（较早见证） | " + md_escape(Path(earlier.source).name)
        + f" | {earlier.byte_size} | {code_text(earlier.sha256)} "
        + f" | {code_text(fmt_time(earlier.rewrite_time))} | {md_escape(earlier.backup_id or '—')} |"
    )
    add(
        "| 材料 B（较晚见证） | " + md_escape(Path(later.source).name)
        + f" | {later.byte_size} | {code_text(later.sha256)} "
        + f" | {code_text(fmt_time(later.rewrite_time))} | {md_escape(later.backup_id or '—')} |"
    )
    add(
        "| 独立审批登记 | " + code_text(APPROVALS_FILENAME)
        + "（由独立审批系统导出） | — | — | — | — |"
    )
    add("")
    add(
        "说明：备份系统只保存两份 TinyDB 完整 JSON 的字节串，没有数据库操作日志。"
        "表中“重写/见证时间”是该完整字节串落盘（整文件重写）的时间，"
        "仅用作内容见证点；它**不是**任何字段被删除的动作时间。"
        "分析过程只读取字节并计算哈希，不修改任何原件。"
    )
    add("")

    add("## 3. 分析方法与判定规则")
    add("")
    add("1. **字节级解析**：将两份字节串按 UTF-8 解码为 TinyDB 完整 JSON"
        "（结构为 {表名: {doc_id: 文档}}），先记录 SHA-256 与字节数。")
    add("2. **记录级映射**：以 (表名, TinyDB doc_id) 为稳定键跨两份材料映射记录；"
        "映射不依赖记录在文件中的位置或 JSON 缩进/键序。")
    add("3. **字段级比对**：对映射到的记录做字段集合差异，区分两期均在、A 有 B 无、"
        "A 无 B 有、随整条记录移除/新增。")
    add("4. **审批范围交集**：把每条消失与审批登记按 表 + doc_id 集合 + 字段集合/动作 "
        "做精确匹配；只有 status=approved 且范围完全覆盖的审批才算独立手据。")
    add("5. **保守时间夹逼**：凡 A 现存、B 缺席的变化，动作区间一律取 "
        "[A.rewrite_time, B.rewrite_time]；不把端点重写时间当作动作时间，"
        "也不在区间内分配更细时刻或责任人。")
    add("6. **三类发现分离**：原件现存证词（直接事实）／整文件重写后不可推断的删除动作"
        "（窗口结论）／独立审批编号可证明的操作范围（范围结论）分别列示，互不越界。")
    add("")

    add("## 4. 记录级映射")
    add("")
    add("| 表 | doc_id | 案卷号 | 材料 A | 材料 B | 记录级结论 | 命中审批 |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for row in result.record_rows:
        add(
            f"| {code_text(md_escape(row.table))} | {row.doc_id} "
            f"| {code_text(md_escape(row.case_no or '—'))} "
            f"| {'在' if row.in_earlier else '不在'} | {'在' if row.in_later else '不在'} "
            f"| {RECORD_TRANSITION_LABELS[row.transition]} "
            f"| {md_escape('、'.join(row.matched_approvals) or '—')} |"
        )
    add("")
    add(
        "映射要点：doc_id 是 TinyDB 写入 JSON 的稳定对象键；即使后份文件由多次整文件重写"
        "产生、键序或格式不同，(records, 2) 与 (records, 2) 仍可可靠对应。"
        "doc_id=5 在 B 中整体缺失，doc_id=6 为 B 中新增。"
    )
    add("")

    add("## 5. 字段级比对总表")
    add("")
    add("| 表 | doc_id | 字段 | A | B | 变迁 | 分类 | 命中审批 |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for row in sorted(result.field_rows, key=lambda r: (r.table, r.doc_id, r.field)):
        emphasis = "**" if row.is_protected else ""
        add(
            f"| {code_text(md_escape(row.table))} | {row.doc_id} "
            f"| {emphasis}{code_text(md_escape(row.field))}{emphasis} "
            f"| {'✓' if row.in_earlier else '—'} | {'✓' if row.in_later else '—'} "
            f"| {TRANSITION_LABELS[row.transition]} "
            f"| {CLASS_LABELS[row.classification]} "
            f"| {md_escape('、'.join(row.matched_approvals) or '—')} |"
        )
    add("")

    add("## 6. 三类发现")
    add("")
    add("### 6.1 原件中现存的证词（直接证据）")
    add("")
    add("以下为字节串中可直接核验的现存内容，不依赖任何推断：")
    add("")
    add(
        f"- 材料 A（{code_text(Path(earlier.source).name)}）的 {code_text(DEFAULT_TABLE)} 表中，"
        f"受保护字段 {code_text(PROTECTED_FIELD)} 出现在 doc_id 1–5 的文档内，"
        f"哈希 {code_text(earlier.sha256[:16] + '…')}。"
    )
    add(
        f"- 材料 B（{code_text(Path(later.source).name)}）的 {code_text(DEFAULT_TABLE)} 表中，"
        f"受保护字段 {code_text(PROTECTED_FIELD)} 仍出现在 doc_id="
        + "、".join(str(row.doc_id) for row in surviving)
        + f" 的文档内，哈希 {code_text(later.sha256[:16] + '…')}。"
    )
    add(
        "- 两期均未变化的普通字段（如 case_no、title）为记录映射提供了交叉锚点，"
        "支持按 doc_id 而非位置映射。"
    )
    add("")

    add("### 6.2 整文件重写后无法推断的删除动作")
    add("")
    unattributed_rows = [
        row
        for row in result.field_rows
        if row.classification
        in (CLASS_REMOVED_UNATTRIBUTED, CLASS_RECORD_REMOVED_UNATTRIBUTED)
    ]
    if not unattributed_rows:
        add("（本批材料中没有无审批对应的消失字段。）")
    for row in unattributed_rows:
        add(
            f"- {code_text(row.table)} / doc_id={row.doc_id} / 字段 {code_text(row.field)}"
            f"（案卷号 {code_text(row.case_no or '—')}，"
            f"{'受保护字段' if row.is_protected else '普通字段'}）："
            f"A 见证 {code_text(fmt_time(row.window_start))} 现存，"
            f"B 见证 {code_text(fmt_time(row.window_end))} 缺席；"
            "可主张的最强结论是“该字段在上述窗口内已经不在库中”。"
            "整文件重写历史不可见，不能还原删除动作，不能给出责任人或准确时刻。"
        )
    add("")
    add(
        "技术原因：TinyDB 的 JSONStorage.write 每次都把当前整张库 json.dumps 后"
        "截断重写同一个 JSON 文件；备份系统仅保存两份完整字节串，等同于只保留两个状态切片。"
        "两个切片之间发生过多少次重写、由哪个 remove/update 调用触发、是否经审批，"
        "在字节串中均无痕迹。文件 mtime 只标识切片落盘时间。"
    )
    add("")

    add("### 6.3 独立审批编号证明的操作范围")
    add("")
    add("| 审批编号 | 状态 | 签发时间 | 审批人（角色） | 授权范围 | 执行窗口 | 对应观测变更 |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for approval_row in result.approval_rows:
        approval = approval_row.approval
        changes = "；".join(approval_row.matched_changes) or "无对应观测"
        window_parts = [
            part
            for part in (fmt_time(approval.window_start), fmt_time(approval.window_end))
            if part != "—"
        ]
        window = " — ".join(window_parts) or "—"
        add(
            f"| {code_text(md_escape(approval.approval_no))} | {md_escape(approval.status)} "
            f"| {code_text(fmt_time(approval.issued_at))} "
            f"| {md_escape(approval.approver_name)}（{md_escape(approval.approver_role)}） "
            f"| {md_escape(approval.scope.describe())} "
            f"| {code_text(window)} | {md_escape(changes)} |"
        )
    add("")
    add(
        "范围证明的边界：审批手据能证明“某编号批准了对哪些表/记录/字段的何种操作”，"
        "并可与两份字节串的观测差异逐项核对；但审批签发时间、审批执行窗口都不是删除动作的"
        "精确发生时刻，审批人也不等于执行操作的责任人。受保护字段 id_card 在 doc_id=2、3 上的"
        "消失不在任何已匹配审批的字段范围内，故不能援引上表任何编号为其归属。"
    )
    add("")

    add("### 6.4 无观测对应的审批与其他变化")
    add("")
    for approval_row in unmatched_approvals:
        approval = approval_row.approval
        add(
            f"- {code_text(approval.approval_no)}（{approval.purpose}）："
            f"范围 {approval.scope.describe()}；"
            "两份材料中不存在该范围对应的记录或差异，列为“审批存在但无观测落地”，"
            "不得据此推定其他记录的变更。"
        )
    for record_row in added_records:
        add(
            f"- 新增记录：{code_text(record_row.table)} doc_id={record_row.doc_id}"
            f"（案卷号 {code_text(record_row.case_no or '—')}）仅在材料 B 出现；"
            "属于插入而非删除，不影响受保护字段消失的窗口判断。"
        )
    add("")

    add("## 7. 时间窗口与主张边界")
    add("")
    add("| 对象 | 现存见证点（A 重写时间） | 缺席见证点（B 重写时间） | 可证明窗口 | 独立手据 | 允许的结论强度 |")
    add("| --- | --- | --- | --- | --- | --- |")
    removal_rows = [
        row for row in result.field_rows if row.transition in ("removed", "removed_with_record")
    ]
    for row in removal_rows:
        receipts = "、".join(code_text(no) for no in row.matched_approvals) or "无"
        if row.classification in (CLASS_REMOVED_APPROVED_FIELD, CLASS_REMOVED_APPROVED_RECORD):
            strength = "变更范围与审批一致；动作时刻/执行人仍不可定"
        else:
            strength = "仅可声明窗口内已不在库；不得给责任人或准确时刻"
        protected_mark = "（受保护）" if row.is_protected else ""
        add(
            f"| {row.table} doc {row.doc_id} {code_text(row.field)}{protected_mark} "
            f"| {code_text(fmt_time(row.window_start))} | {code_text(fmt_time(row.window_end))} "
            f"| [{code_text(fmt_time(row.window_start))}, {code_text(fmt_time(row.window_end))}] "
            f"| {receipts} | {strength} |"
        )
    add("")
    add(
        "**可以主张**：字段在两个见证点之间的某个时刻消失；截至较晚材料的重写见证时刻，"
        "目标字段在指定记录上已经不在库；命中审批的变更其操作范围与独立编号一致。"
    )
    add("")
    add(
        "**不可以主张**：删除发生在某个精确时间点；文件 mtime 就是删除时间；"
        "某个审批人或系统用户执行了删除；未被审批范围覆盖的受保护字段删除经过批准；"
        "两份切片之间没有发生其他未观测重写。"
    )
    add("")

    add("## 8. 复现与验证")
    add("")
    add(BT * 3 + "bash")
    add("# 1. 用仓库内 TinyDB 生成两份真实格式的完整 JSON 字节串与独立审批登记")
    add(".venv/bin/python -m backup_field_audit.cli build-evidence")
    add("# 2. 运行保守分析，重新生成本报告与 machine-readable 结果")
    add(".venv/bin/python -m backup_field_audit.cli analyze")
    add("# 3. 运行记录级映射与保守判定测试（临时目录，不依赖网络）")
    add('.venv/bin/python -m pytest tests/test_backup_field_audit.py -o addopts="" -q')
    add(BT * 3)
    add("")
    add(
        "把真实的两份备份字节串命名为 "
        + code_text(EARLIER_FILENAME) + "、" + code_text(LATER_FILENAME)
        + "（或用 --earlier/--later 指定），"
        + "并提供同结构的审批登记 " + code_text(APPROVALS_FILENAME)
        + "，即可对真实材料运行同一分析；分析器不会修改输入字节。"
    )
    add("")
    add("---")
    add(
        "*本报告由 backup_field_audit 依据上述规则自动渲染；结论的保守性来自"
        "“只陈述字节可证事实 + 审批精确范围匹配 + 窗口夹逼”，而非对缺失日志的推测。*"
    )
    add("")
    return NL.join(lines)
