"""受理柜台枚举校验示例：允许集合绑定字段，错误披露集合绑定使用者。

场景
----
受理柜台接收审批申报，其中 ``approval_code`` 必须属于“完整批准表”。
完整批准表里除了对外公开的选项，还有若干内部预留选项；预留值只能经
内部路由提交，且对外错误答复不得确认预留值存在。

核心设计（两个集合分别绑定）
----------------------------
* **允许集合**绑定到**字段**：:class:`DisclosedOneOf` 的 ``choices`` 是
  完整批准表 ``FIELD_ALLOWED_CODES``（含预留值），并由
  :class:`ApprovalCodeField` 在构造时挂到字段上。字段层因此“认识”全部
  取值，预留值在 Marshmallow 字段校验层是合法成员。
* **错误披露集合**绑定到**使用者**：错误消息中渲染哪些取值，由请求作用域
  内的 :class:`CallerContext`（Marshmallow 4 的
  :class:`marshmallow.experimental.context.Context`）决定。路由注册决定
  调用者角色：外部柜台只披露公开集合，内部路由披露完整表。
* **服务端保留最终裁定权**：schema 级 ``@validates_schema`` 守卫
  （``skip_on_field_errors=False``，保证不会被其它字段错误短路）遍历所有
  枚举位置，外部路由出现预留值即抛 :class:`ReservedRouteError`；路由层
  另有内部凭据闸门。

覆盖的 Marshmallow 机制
-----------------------
1. ``validate.OneOf`` 子类 :class:`DisclosedOneOf`；
2. 自定义异常 :class:`ChoiceRejected` / :class:`ReservedRouteError`；
3. 多选嵌套：``fields.List(ApprovalCodeField)`` 与
   ``fields.List(fields.Nested(ApprovalItemSchema))``；
4. schema 级校验 :meth:`ApprovalApplicationSchema.enforce_reserved_route`。

验证三组输入（合法外部值 / 预留值 / 随机值）：

.. code-block:: shell

    .venv/bin/python examples/approval_counter.py

运行测试：

.. code-block:: shell

    .venv/bin/python -m pytest tests/test_approval_counter.py -v
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from marshmallow import Schema, ValidationError, fields, validates_schema
from marshmallow.experimental.context import Context
from marshmallow.validate import OneOf

RouteRole = Literal["external", "internal"]


# ---------------------------------------------------------------------------
# 完整批准表：字段“允许集合”的唯一来源（公开选项 + 内部预留选项）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalOption:
    code: str
    label: str
    reserved: bool = False
    note: str = ""


APPROVAL_TABLE: tuple[ApprovalOption, ...] = (
    ApprovalOption("standard", "常规审批", note="普通受理，按标准时限办结"),
    ApprovalOption("expedited", "加急审批", note="加急通道，优先办理"),
    ApprovalOption("self_service", "自助快办", note="申请人自助提交的即时办理项"),
    ApprovalOption("internal_batch", "内部批量审批", reserved=True,
                   note="预留：仅供内部批量导入路由使用"),
    ApprovalOption("internal_legacy", "历史通道补录", reserved=True,
                   note="预留：历史系统迁移补录"),
    ApprovalOption("internal_direct", "内部直决", reserved=True,
                   note="预留：内部复核后直接决定"),
)

PUBLIC_OPTIONS: tuple[ApprovalOption, ...] = tuple(
    option for option in APPROVAL_TABLE if not option.reserved
)
RESERVED_OPTIONS: tuple[ApprovalOption, ...] = tuple(
    option for option in APPROVAL_TABLE if option.reserved
)

#: 绑定到字段的完整允许集合（公开值 + 预留值）。
FIELD_ALLOWED_CODES: tuple[str, ...] = tuple(option.code for option in APPROVAL_TABLE)
#: 绑定到外部使用者的错误披露集合。
PUBLIC_DISCLOSURE_CODES: tuple[str, ...] = tuple(option.code for option in PUBLIC_OPTIONS)
#: 绑定到内部使用者的错误披露集合（即完整批准表）。
INTERNAL_DISCLOSURE_CODES: tuple[str, ...] = FIELD_ALLOWED_CODES
RESERVED_CODES: tuple[str, ...] = tuple(option.code for option in RESERVED_OPTIONS)
#: 对外响应中绝不能出现的标记（预留编码与中文名称都在扫描范围内）。
RESERVED_TOKENS: tuple[str, ...] = tuple(
    token
    for option in RESERVED_OPTIONS
    for token in (option.code, option.label)
)

DEFAULT_INTERNAL_TOKEN = os.environ.get("APPROVAL_INTERNAL_TOKEN", "demo-internal-token")


# ---------------------------------------------------------------------------
# 使用者上下文：错误披露集合绑定到调用方（由服务端路由决定角色）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CallerContext:
    """Request-scoped consumer context.

    The role is derived from the server-side route that matched the request;
    payload fields and client headers can never promote an external caller.
    """

    route: str
    role: RouteRole
    caller_id: str = "anonymous"

    @property
    def disclosure_codes(self) -> tuple[str, ...]:
        """The choice set that may be rendered in this caller's error messages."""
        if self.role == "internal":
            return INTERNAL_DISCLOSURE_CODES
        return PUBLIC_DISCLOSURE_CODES

    @property
    def may_submit_reserved(self) -> bool:
        return self.role == "internal"


#: Marshmallow 4 的请求上下文 API（取代已移除的 ``Schema(context=...)``）。
ApprovalContext = Context[CallerContext]


# ---------------------------------------------------------------------------
# 自定义异常
# ---------------------------------------------------------------------------


class CounterTransportError(Exception):
    """路由/服务层错误，与 Marshmallow 的校验异常区分。"""

    def __init__(self, message: str, *, status: int = 400, code: str = "COUNTER_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


class DisclosureLeakError(CounterTransportError):
    """对外响应疑似携带预留选项标记；失败关闭，绝不外发。"""

    def __init__(self, tokens: tuple[str, ...]) -> None:
        super().__init__(
            "external response contains reserved option markers",
            status=500,
            code="DISCLOSURE_LEAK",
        )
        self.tokens = tokens


class ChoiceRejected(ValidationError):
    """自定义 OneOf 异常：值不在字段的完整允许集合中。

    ``reason`` 标识拒绝类型；``disclosed_codes`` 是本次错误实际向使用者
    披露的取值集合（可能小于字段允许集合）。
    """

    def __init__(
        self,
        message: str,
        *,
        rejected_value: Any,
        reason: str,
        disclosed_codes: tuple[str, ...],
    ) -> None:
        super().__init__(message)
        self.rejected_value = rejected_value
        self.reason = reason
        self.disclosed_codes = disclosed_codes


class ReservedRouteError(ValidationError):
    """schema 级自定义异常：预留值出现在无权提交它的路由上。

    消息体刻意使用与随机值完全一致的泛化表述，外部无法据此确认预留值
    存在；结构化 ``violations`` 供服务端内部记录与测试核对。
    """

    def __init__(self, messages: dict[str, Any], *, violations: dict[str, Any]) -> None:
        super().__init__(messages)
        self.violations = violations


# ---------------------------------------------------------------------------
# OneOf：允许集合在构造时绑定字段，错误披露集合运行时绑定使用者
# ---------------------------------------------------------------------------


class DisclosedOneOf(OneOf):
    """A :class:`~marshmallow.validate.OneOf` with two separated sets.

    * ``self.choices`` is the **allowed set** bound to the field at
      construction time (the complete approval table, reserved included);
    * the ``{choices}`` rendered into error text is the **disclosure set**
      resolved from the current :class:`CallerContext` (the consumer).
    """

    def __init__(
        self,
        choices: tuple[str, ...] | list[str] = FIELD_ALLOWED_CODES,
        *,
        error: str | None = None,
    ) -> None:
        super().__init__(choices, error=error or "Must be one of: {choices}.")

    @staticmethod
    def current_disclosure() -> tuple[str, ...]:
        try:
            caller = ApprovalContext.get()
        except LookupError:
            # 脱离请求上下文直接使用校验器时，按最小披露原则失败关闭。
            return PUBLIC_DISCLOSURE_CODES
        return caller.disclosure_codes

    def _format_error(self, value: Any) -> str:
        disclosed_text = ", ".join(self.current_disclosure())
        return self.error.format(
            input=value,
            choices=disclosed_text,
            labels=self.labels_text,
        )

    def __call__(self, value: Any) -> Any:
        try:
            is_allowed = value in self.choices
        except TypeError:
            is_allowed = False
        if not is_allowed:
            raise ChoiceRejected(
                self._format_error(value),
                rejected_value=value,
                reason="unknown_choice",
                disclosed_codes=self.current_disclosure(),
            )
        return value


#: 模块级单例，供 schema 守卫复用同一套格式化逻辑。
choice_validator = DisclosedOneOf()


class ApprovalCodeField(fields.String):
    """审批枚举字符串字段：把完整批准表作为允许集合绑定到字段。"""

    def __init__(self, *, required: bool = False, validate: Any = None, **kwargs: Any) -> None:
        if validate is None:
            validators: list[Any] = [choice_validator]
        elif isinstance(validate, (list, tuple)):
            validators = [choice_validator, *validate]
        else:
            validators = [choice_validator, validate]
        super().__init__(required=required, validate=validators, **kwargs)


# ---------------------------------------------------------------------------
# Schemas：单值 OneOf、多选列表、多选嵌套、schema 级路由裁定
# ---------------------------------------------------------------------------


class ApprovalItemSchema(Schema):
    """嵌套办理项：嵌套对象内同样携带一个审批枚举字段。"""

    item_code = ApprovalCodeField(required=True)
    quantity = fields.Integer(validate=fields.validate.Range(min=1, max=999), load_default=1)


class ApprovalApplicationSchema(Schema):
    """受理柜台申报 schema。

    字段布局对应题目要求的四种覆盖点：

    * ``approval_code``：单值枚举，走 :class:`DisclosedOneOf`（OneOf）；
    * ``selected_codes``：多选枚举列表（``List`` + 枚举字段）；
    * ``items``：多选嵌套（``List`` + ``Nested``，嵌套 schema 再校验枚举）；
    * :meth:`enforce_reserved_route`：schema 级校验，裁定预留值的路由权限。
    """

    applicant = fields.String(
        required=True, validate=fields.validate.Length(min=1, max=64)
    )
    approval_code = ApprovalCodeField(required=True)
    selected_codes = fields.List(ApprovalCodeField(), load_default=list)
    items = fields.List(fields.Nested(ApprovalItemSchema), load_default=list)
    comment = fields.String(load_default="", validate=fields.validate.Length(max=200))

    @validates_schema(skip_on_field_errors=False)
    def enforce_reserved_route(self, data: Mapping[str, Any], **_kwargs: Any) -> None:
        """服务端裁定：预留枚举只能由内部路由提交。

        外部路由下，任何枚举位置出现预留编码都会产生与随机值同形的
        泛化错误；``skip_on_field_errors=False`` 确保即便同一载荷还有
        其它字段错误，这条安全校验也不会被短路。
        """
        caller = ApprovalContext.get()
        if caller.may_submit_reserved:
            return

        violations: dict[str, Any] = {}

        def add_error(path: tuple[Any, ...], message: str) -> None:
            cursor = violations
            for key in path[:-1]:
                if not isinstance(cursor.get(key), dict):
                    cursor[key] = {}
                cursor = cursor[key]
            cursor[path[-1]] = [message]

        def deny_reserved(path: tuple[Any, ...], value: Any) -> None:
            if isinstance(value, str) and value in RESERVED_CODES:
                add_error(path, choice_validator._format_error(value))

        deny_reserved(("approval_code",), data.get("approval_code"))

        for index, selected in enumerate(data.get("selected_codes", []) or []):
            deny_reserved(("selected_codes", index), selected)

        for index, item in enumerate(data.get("items", []) or []):
            if isinstance(item, Mapping):
                deny_reserved(("items", index, "item_code"), item.get("item_code"))

        if violations:
            raise ReservedRouteError(violations, violations=violations)


# ---------------------------------------------------------------------------
# 路由 / 服务端边界：路由决定使用者角色，内部路由另有凭据闸门
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    role: RouteRole
    internal: bool = False


ROUTES: Mapping[tuple[str, str], Route] = {
    ("POST", "/v1/approvals"): Route("POST", "/v1/approvals", "external"),
    ("GET", "/v1/approvals/choices"): Route("GET", "/v1/approvals/choices", "external"),
    ("GET", "/v1/approvals/explain"): Route("GET", "/v1/approvals/explain", "external"),
    ("POST", "/internal/v1/approvals"): Route(
        "POST", "/internal/v1/approvals", "internal", internal=True
    ),
    ("GET", "/internal/v1/approval-fields"): Route(
        "GET", "/internal/v1/approval-fields", "internal", internal=True
    ),
    ("GET", "/internal/v1/approvals/explain"): Route(
        "GET", "/internal/v1/approvals/explain", "internal", internal=True
    ),
}


@dataclass
class Response:
    status: int
    body: dict[str, Any]


def find_reserved_tokens(node: Any) -> tuple[str, ...]:
    """递归扫描 JSON 安全结构，返回出现过的预留标记（编码/中文名称）。"""
    found: list[str] = []

    def scan(value: Any) -> None:
        if isinstance(value, str):
            for token in RESERVED_TOKENS:
                if token in value and token not in found:
                    found.append(token)
        elif isinstance(value, Mapping):
            for child in value.values():
                scan(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                scan(child)

    scan(node)
    return tuple(found)


class ApprovalCounterRouter:
    """极小的服务端路由边界，框架无关，可直接挂到 Flask/WSGI 上。"""

    def __init__(
        self,
        schema: Schema | None = None,
        internal_token: str = DEFAULT_INTERNAL_TOKEN,
    ) -> None:
        self.schema = schema or ApprovalApplicationSchema()
        self.internal_token = internal_token

    def handle(
        self,
        method: str,
        path: str,
        payload: Any = None,
        headers: Mapping[str, str] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> Response:
        key = (method.upper(), path)
        route = ROUTES.get(key)
        if route is None:
            return Response(
                404,
                {"ok": False, "error": {"code": "ROUTE_NOT_FOUND", "message": "请求的受理路由不存在。"}},
            )

        normalized_headers = {str(name).lower(): str(value) for name, value in (headers or {}).items()}
        if route.internal and normalized_headers.get("x-internal-token") != self.internal_token:
            # 不区分“路由不存在/凭据错误”以外的信息，避免暴露内部面。
            return Response(
                401,
                {"ok": False, "error": {
                    "code": "INTERNAL_ROUTE_UNAUTHORIZED",
                    "message": "内部路由仅限携带有效内部凭据的服务提交。",
                }},
            )

        caller = CallerContext(
            route=path,
            role=route.role,
            caller_id=normalized_headers.get("x-caller-id", "anonymous"),
        )
        try:
            with ApprovalContext(caller):
                if key == ("GET", "/v1/approvals/choices"):
                    return self._checked(self._public_choices(), caller)
                if key == ("GET", "/internal/v1/approval-fields"):
                    return self._internal_manifest()
                if key[0] == "GET" and path.endswith("/explain"):
                    return self._explain((query or {}).get("value", ""), caller)
                if key in { ("POST", "/v1/approvals"), ("POST", "/internal/v1/approvals") }:
                    return self._submit(payload if isinstance(payload, Mapping) else {}, caller)
            return Response(
                405,
                {"ok": False, "error": {"code": "METHOD_NOT_ALLOWED", "message": "方法不被允许。"}},
            )
        except DisclosureLeakError as leak:
            return Response(
                500,
                {"ok": False, "error": {"code": leak.code, "message": "服务端披露校验未通过。"}},
            )

    def _checked(self, response: Response, caller: CallerContext) -> Response:
        """外部响应发布前的失败关闭扫描：任何预留标记都不得外发。"""
        if caller.role == "external":
            leaked = find_reserved_tokens(response.body)
            if leaked:
                raise DisclosureLeakError(leaked)
        return response

    def _public_choices(self) -> Response:
        return Response(200, {
            "ok": True,
            "choices": [{"code": option.code, "label": option.label} for option in PUBLIC_OPTIONS],
        })

    def _internal_manifest(self) -> Response:
        return Response(200, {
            "ok": True,
            "field": "approval_code",
            "choices": [
                {
                    "code": option.code,
                    "label": option.label,
                    "reserved": option.reserved,
                    "note": option.note,
                }
                for option in APPROVAL_TABLE
            ],
        })

    def _explain(self, value: str, caller: CallerContext) -> Response:
        if value in FIELD_ALLOWED_CODES and caller.may_submit_reserved:
            option = next(option for option in APPROVAL_TABLE if option.code == value)
            body = {
                "ok": True,
                "accepted": True,
                "option": {"code": option.code, "label": option.label, "reserved": option.reserved},
                "allowed_choices": list(caller.disclosure_codes),
            }
        else:
            # 外部使用者询问预留值与询问随机值得到同一条泛化解释。
            body = {
                "ok": True,
                "accepted": False,
                "message": choice_validator._format_error(value),
                "allowed_choices": list(caller.disclosure_codes),
            }
        return self._checked(Response(200, body), caller)

    def _submit(self, payload: Mapping[str, Any], caller: CallerContext) -> Response:
        try:
            loaded = self.schema.load(dict(payload))
        except ValidationError as error:
            body = {
                "ok": False,
                "error": {
                    "code": "APPROVAL_VALUE_NOT_ACCEPTED",
                    "message": "提交的枚举值未被接受，可对照 allowed_choices 与 fields 中的原因。",
                    "allowed_choices": list(caller.disclosure_codes),
                    "fields": error.messages,
                },
            }
            return self._checked(Response(400, body), caller)
        return Response(201, {
            "ok": True,
            "status": "accepted",
            "route": caller.route,
            "role": caller.role,
            "application": loaded,
        })


# ---------------------------------------------------------------------------
# 三组输入验证 + 可重复的检查报告
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str = ""


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


def run_verification(router: ApprovalCounterRouter | None = None, *, verbose: bool = True) -> list[CheckResult]:
    """运行题目要求的三组输入及内部路由对照，返回逐项检查结果。"""
    router = router or ApprovalCounterRouter()
    results: list[CheckResult] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        results.append(CheckResult(name, bool(condition), detail))
        if verbose:
            marker = "PASS" if condition else "FAIL"
            print(f"[{marker}] {name}" + (f"  ::  {detail}" if detail else ""))

    public_value = PUBLIC_DISCLOSURE_CODES[0]       # standard
    reserved_value = RESERVED_CODES[0]              # internal_batch
    random_value = "random_enum_value_404"
    external_headers = {"X-Caller-Id": "applicant-001"}
    internal_headers = {
        "X-Internal-Token": DEFAULT_INTERNAL_TOKEN,
        "X-Caller-Id": "clerk-007",
    }

    print("=" * 78)
    print("受理柜台枚举披露验证：合法外部值 / 预留值 / 随机值")
    print("完整批准表:", ", ".join(FIELD_ALLOWED_CODES))
    print("对外披露集合:", ", ".join(PUBLIC_DISCLOSURE_CODES))
    print("=" * 78)

    # ---- 用例 1：合法外部值 ------------------------------------------------
    legal_payload = {
        "applicant": "杭州云栖科技有限公司",
        "approval_code": public_value,
        "selected_codes": ["standard", "self_service"],
        "items": [{"item_code": "expedited", "quantity": 2}],
        "comment": "开业登记与许可一并办理",
    }
    response_legal = router.handle(
        "POST", "/v1/approvals", legal_payload, headers=external_headers
    )
    print("\n--- 用例 1：合法外部值 ---")
    print("请求:", _dump(legal_payload))
    print(f"响应 HTTP {response_legal.status}:", _dump(response_legal.body))
    check("合法外部值经外部柜台受理", response_legal.status == 201 and response_legal.body["ok"] is True)
    check(
        "受理结果回显规范化枚举",
        response_legal.body.get("application", {}).get("approval_code") == public_value,
    )

    # ---- 用例 2：预留值（外部路由）----------------------------------------
    reserved_payload = {"applicant": "外部申请人甲", "approval_code": reserved_value}
    response_reserved = router.handle(
        "POST", "/v1/approvals", reserved_payload, headers=external_headers
    )
    reserved_message = response_reserved.body["error"]["fields"]["approval_code"][0]
    print("\n--- 用例 2：预留值经外部路由 ---")
    print("请求:", _dump(reserved_payload))
    print(f"响应 HTTP {response_reserved.status}:", _dump(response_reserved.body))
    check("预留值经外部路由被拒绝", response_reserved.status == 400 and response_reserved.body["ok"] is False)
    check(
        "外部答复不含任何预留编码或中文名称",
        find_reserved_tokens(response_reserved.body) == (),
        f"leaked={find_reserved_tokens(response_reserved.body)}",
    )
    expected_public_message = f"Must be one of: {', '.join(PUBLIC_DISCLOSURE_CODES)}."
    check("预留值错误只披露公开集合", reserved_message == expected_public_message, reserved_message)

    # ---- 用例 3：随机值（外部路由）----------------------------------------
    random_payload = {"applicant": "外部申请人甲", "approval_code": random_value}
    response_random = router.handle(
        "POST", "/v1/approvals", random_payload, headers=external_headers
    )
    random_message = response_random.body["error"]["fields"]["approval_code"][0]
    print("\n--- 用例 3：随机值经外部路由 ---")
    print("请求:", _dump(random_payload))
    print(f"响应 HTTP {response_random.status}:", _dump(response_random.body))
    check("随机值被拒绝", response_random.status == 400 and response_random.body["ok"] is False)
    check("随机值错误披露公开集合", random_message == expected_public_message, random_message)
    check(
        "预留值与随机值的外部答复完全一致（不可枚举预留项）",
        response_reserved.body == response_random.body,
    )
    check("随机值答复同样无预留标记", find_reserved_tokens(response_random.body) == ())

    # ---- 对照：预留值经内部路由应当受理 ------------------------------------
    response_internal_reserved = router.handle(
        "POST",
        "/internal/v1/approvals",
        reserved_payload,
        headers=internal_headers,
    )
    print("\n--- 对照 A：预留值经内部路由（带内部凭据）---")
    print(f"响应 HTTP {response_internal_reserved.status}:", _dump(response_internal_reserved.body))
    check(
        "预留值经内部路由被受理",
        response_internal_reserved.status == 201
        and response_internal_reserved.body["application"]["approval_code"] == reserved_value,
    )

    response_internal_no_token = router.handle(
        "POST", "/internal/v1/approvals", reserved_payload, headers=external_headers
    )
    check("内部路由缺少凭据时拒绝", response_internal_no_token.status == 401)

    # ---- 对照：内部错误披露完整表 + 内部清单可核对 --------------------------
    response_internal_random = router.handle(
        "POST",
        "/internal/v1/approvals",
        {"applicant": "内部经办", "approval_code": random_value},
        headers=internal_headers,
    )
    internal_message = response_internal_random.body["error"]["fields"]["approval_code"][0]
    expected_full_message = f"Must be one of: {', '.join(FIELD_ALLOWED_CODES)}."
    print("\n--- 对照 B：随机值经内部路由（错误披露完整批准表）---")
    print(f"响应 HTTP {response_internal_random.status}:", _dump(response_internal_random.body))
    check("内部错误披露完整批准表", internal_message == expected_full_message, internal_message)

    manifest = router.handle("GET", "/internal/v1/approval-fields", headers=internal_headers)
    manifest_codes = [choice["code"] for choice in manifest.body["choices"]]
    print("\n--- 对照 C：内部字段清单（完整批准表，可核对）---")
    print(f"响应 HTTP {manifest.status}:", _dump(manifest.body))
    check(
        "内部字段清单包含全部公开值与预留值",
        manifest.status == 200 and all(code in manifest_codes for code in FIELD_ALLOWED_CODES),
    )
    check(
        "清单中预留项数量与批准表一致",
        sum(1 for choice in manifest.body["choices"] if choice["reserved"]) == len(RESERVED_OPTIONS),
    )
    manifest_unauthorized = router.handle("GET", "/internal/v1/approval-fields", headers={})
    check("内部字段清单无凭据不可访问", manifest_unauthorized.status == 401)

    # ---- 多选 + 嵌套混合载荷 ------------------------------------------------
    mixed_payload = {
        "applicant": "多选嵌套验证",
        "approval_code": "standard",
        "selected_codes": ["self_service", reserved_value, random_value],
        "items": [{"item_code": reserved_value}, {"item_code": "expedited"}],
    }
    response_mixed = router.handle(
        "POST", "/v1/approvals", mixed_payload, headers=external_headers
    )
    print("\n--- 覆盖 D：多选列表 + 多选嵌套（含预留与随机值）---")
    print("请求:", _dump(mixed_payload))
    print(f"响应 HTTP {response_mixed.status}:", _dump(response_mixed.body))
    mixed_fields = response_mixed.body["error"]["fields"]
    selected_errors = mixed_fields.get("selected_codes", {})
    nested_errors = mixed_fields.get("items", {})
    check("多选混合载荷被拒绝", response_mixed.status == 400)
    check(
        "多选预留值按索引披露泛化错误",
        _indexed_message(selected_errors, 1) == expected_public_message,
        str(selected_errors),
    )
    check(
        "多选随机值按索引披露泛化错误",
        _indexed_message(selected_errors, 2) == expected_public_message,
        str(selected_errors),
    )
    check(
        "嵌套对象内预留值定位到 items.0.item_code",
        nested_errors.get(0, {}).get("item_code", [None])[0] == expected_public_message,
        str(nested_errors),
    )
    check("多选嵌套外部答复无预留标记", find_reserved_tokens(response_mixed.body) == ())

    # ---- “查询为什么没被接受”：explain 路由 ----------------------------------
    explain_reserved = router.handle(
        "GET",
        "/v1/approvals/explain",
        headers=external_headers,
        query={"value": reserved_value},
    )
    explain_random = router.handle(
        "GET",
        "/v1/approvals/explain",
        headers=external_headers,
        query={"value": random_value},
    )
    explain_internal = router.handle(
        "GET",
        "/internal/v1/approvals/explain",
        headers=internal_headers,
        query={"value": reserved_value},
    )
    print("\n--- 覆盖 E：申请人查询枚举为何未被接受 ---")
    print("外部查询预留值:", _dump(explain_reserved.body))
    print("外部查询随机值:", _dump(explain_random.body))
    print("内部查询预留值:", _dump(explain_internal.body))
    check(
        "外部解释接口对预留值/随机值答复一致",
        explain_reserved.body == explain_random.body and explain_reserved.body["accepted"] is False,
    )
    check(
        "内部解释接口确认预留值及其内部属性",
        explain_internal.body["accepted"] is True
        and explain_internal.body["option"]["reserved"] is True,
    )

    # ---- 自定义异常类型的直接行为 -------------------------------------------
    with ApprovalContext(CallerContext(route="/v1/approvals", role="external")):
        try:
            choice_validator(random_value)
        except ChoiceRejected as error:
            check(
                "OneOf 校验器抛出自定义 ChoiceRejected 且携带披露集合",
                error.reason == "unknown_choice"
                and error.disclosed_codes == PUBLIC_DISCLOSURE_CODES,
                error.messages[0],
            )
        else:
            check("OneOf 校验器对随机值抛出 ChoiceRejected", False)
        check(
            "字段允许集合本身包含预留值（允许集合绑定字段）",
            choice_validator(reserved_value) == reserved_value,
        )

    external_schema = ApprovalApplicationSchema()
    with ApprovalContext(CallerContext(route="/v1/approvals", role="external")):
        try:
            external_schema.enforce_reserved_route(
                {"approval_code": reserved_value, "selected_codes": [], "items": []},
                partial=False,
                many=False,
                unknown=None,
            )
        except ReservedRouteError as error:
            check(
                "schema 守卫抛出自定义 ReservedRouteError 并记录违规路径",
                "approval_code" in error.violations,
            )
        else:
            check("schema 守卫对外部预留值抛出 ReservedRouteError", False)

    passed = sum(1 for result in results if result.passed)
    print("\n" + "=" * 78)
    print(f"验证完成：{passed}/{len(results)} 项检查通过")
    if passed != len(results):
        print("失败项:")
        for result in results:
            if not result.passed:
                print(f"  - {result.name} :: {result.detail}")
    print("=" * 78)
    return results


def _indexed_message(indexed: Mapping[Any, Any], index: int) -> str | None:
    """从 List 字段错误字典中按整数/字符串索引取出第一条消息。"""
    bucket = indexed.get(index, indexed.get(str(index)))
    if isinstance(bucket, list) and bucket:
        return bucket[0] if isinstance(bucket[0], str) else None
    return None


def main() -> int:
    results = run_verification()
    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
