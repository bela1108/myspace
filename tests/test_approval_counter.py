"""Tests for the disclosure-aware approval counter example.

These tests encode the task contract for
``examples/approval_counter.py``:

* the field-bound allowed set is the complete approval table (reserved
  options included);
* the consumer-bound disclosure set hides reserved options on external
  routes and reveals the full table on internal routes;
* ``OneOf``, custom exceptions, multi-select lists, nested schemas and
  schema-level validation all behave as specified;
* external replies for a reserved value and a random value are identical
  and never contain reserved markers;
* reserved values are accepted only through the credential-gated internal
  route, while the internal manifest stays fully checkable.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
from marshmallow import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

EXAMPLE_PATH = REPO_ROOT / "examples" / "approval_counter.py"
_spec = importlib.util.spec_from_file_location("approval_counter_example", EXAMPLE_PATH)
ac = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = ac
_spec.loader.exec_module(ac)

PUBLIC_VALUE = ac.PUBLIC_DISCLOSURE_CODES[0]
RESERVED_VALUE = ac.RESERVED_CODES[0]
RANDOM_VALUE = "random_enum_value_404"
PUBLIC_MESSAGE = "Must be one of: standard, expedited, self_service."
FULL_MESSAGE = f"Must be one of: {', '.join(ac.FIELD_ALLOWED_CODES)}."


@pytest.fixture
def router() -> ac.ApprovalCounterRouter:
    return ac.ApprovalCounterRouter()


@pytest.fixture
def external_headers() -> dict[str, str]:
    return {"X-Caller-Id": "applicant-001"}


@pytest.fixture
def internal_headers() -> dict[str, str]:
    return {
        "X-Internal-Token": ac.DEFAULT_INTERNAL_TOKEN,
        "X-Caller-Id": "clerk-007",
    }


# ---------------------------------------------------------------------------
# 表与绑定：允许集合 -> 字段；披露集合 -> 使用者
# ---------------------------------------------------------------------------


def test_complete_table_has_public_and_reserved_options() -> None:
    assert ac.FIELD_ALLOWED_CODES == (
        "standard",
        "expedited",
        "self_service",
        "internal_batch",
        "internal_legacy",
        "internal_direct",
    )
    assert ac.PUBLIC_DISCLOSURE_CODES == ("standard", "expedited", "self_service")
    assert set(ac.RESERVED_CODES) == {
        "internal_batch",
        "internal_legacy",
        "internal_direct",
    }
    assert len({option.code for option in ac.APPROVAL_TABLE}) == len(ac.APPROVAL_TABLE)
    assert all(option.label for option in ac.RESERVED_OPTIONS)


def test_allowed_set_is_bound_to_the_field() -> None:
    field = ac.ApprovalCodeField(required=True)
    oneof = field.validators[0]
    assert isinstance(oneof, ac.DisclosedOneOf)
    assert tuple(oneof.choices) == ac.FIELD_ALLOWED_CODES
    # The field-level allow set recognizes reserved values as members.
    assert oneof(RESERVED_VALUE) == RESERVED_VALUE
    assert oneof(PUBLIC_VALUE) == PUBLIC_VALUE


def test_oneof_external_error_discloses_only_public_set() -> None:
    with ac.ApprovalContext(
        ac.CallerContext(route="/v1/approvals", role="external")
    ):
        with pytest.raises(ac.ChoiceRejected) as exc_info:
            ac.choice_validator(RANDOM_VALUE)

    error = exc_info.value
    assert isinstance(error, ValidationError)
    assert error.reason == "unknown_choice"
    assert error.disclosed_codes == ac.PUBLIC_DISCLOSURE_CODES
    assert error.messages[0] == PUBLIC_MESSAGE
    assert ac.find_reserved_tokens(error.messages) == ()


def test_oneof_internal_error_discloses_full_table() -> None:
    with ac.ApprovalContext(
        ac.CallerContext(route="/internal/v1/approvals", role="internal")
    ):
        with pytest.raises(ac.ChoiceRejected) as exc_info:
            ac.choice_validator(RANDOM_VALUE)

    assert exc_info.value.messages[0] == FULL_MESSAGE


def test_oneof_without_context_fails_closed_to_public_disclosure() -> None:
    with pytest.raises(ac.ChoiceRejected) as exc_info:
        ac.choice_validator(RANDOM_VALUE)
    assert exc_info.value.disclosed_codes == ac.PUBLIC_DISCLOSURE_CODES
    assert exc_info.value.messages[0] == PUBLIC_MESSAGE


# ---------------------------------------------------------------------------
# 题目要求的三组输入
# ---------------------------------------------------------------------------


def test_headline_legal_external_value_is_accepted(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    payload = {
        "applicant": "杭州云栖科技有限公司",
        "approval_code": PUBLIC_VALUE,
        "selected_codes": ["standard", "self_service"],
        "items": [{"item_code": "expedited", "quantity": 2}],
    }
    response = router.handle("POST", "/v1/approvals", payload, headers=external_headers)
    assert response.status == 201
    assert response.body["ok"] is True
    assert response.body["application"]["approval_code"] == PUBLIC_VALUE
    assert response.body["application"]["selected_codes"] == ["standard", "self_service"]


def test_headline_reserved_value_external_is_rejected_without_leak(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    response = router.handle(
        "POST",
        "/v1/approvals",
        {"applicant": "外部申请人甲", "approval_code": RESERVED_VALUE},
        headers=external_headers,
    )
    assert response.status == 400
    assert response.body["ok"] is False
    assert response.body["error"]["fields"]["approval_code"][0] == PUBLIC_MESSAGE
    assert response.body["error"]["allowed_choices"] == list(ac.PUBLIC_DISCLOSURE_CODES)
    assert ac.find_reserved_tokens(response.body) == ()


def test_headline_random_value_external_is_rejected_with_public_choices(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    response = router.handle(
        "POST",
        "/v1/approvals",
        {"applicant": "外部申请人甲", "approval_code": RANDOM_VALUE},
        headers=external_headers,
    )
    assert response.status == 400
    assert response.body["error"]["fields"]["approval_code"][0] == PUBLIC_MESSAGE
    assert ac.find_reserved_tokens(response.body) == ()


def test_external_replies_for_reserved_and_random_are_identical(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    reserved = router.handle(
        "POST",
        "/v1/approvals",
        {"applicant": "外部申请人甲", "approval_code": RESERVED_VALUE},
        headers=external_headers,
    )
    random = router.handle(
        "POST",
        "/v1/approvals",
        {"applicant": "外部申请人甲", "approval_code": RANDOM_VALUE},
        headers=external_headers,
    )
    assert reserved.body == random.body


def test_client_cannot_elevate_role_through_headers(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    forged_headers = {
        **external_headers,
        "X-Role": "internal",
        "X-Internal-Token": ac.DEFAULT_INTERNAL_TOKEN,
    }
    response = router.handle(
        "POST",
        "/v1/approvals",
        {"applicant": "攻击者", "approval_code": RESERVED_VALUE},
        headers=forged_headers,
    )
    assert response.status == 400
    assert ac.find_reserved_tokens(response.body) == ()


# ---------------------------------------------------------------------------
# 服务端路由裁定：预留值只能走内部路由；内部清单可核对
# ---------------------------------------------------------------------------


def test_reserved_value_accepted_on_internal_route_with_token(
    router: ac.ApprovalCounterRouter, internal_headers: dict[str, str]
) -> None:
    response = router.handle(
        "POST",
        "/internal/v1/approvals",
        {"applicant": "内部经办", "approval_code": RESERVED_VALUE},
        headers=internal_headers,
    )
    assert response.status == 201
    assert response.body["ok"] is True
    assert response.body["application"]["approval_code"] == RESERVED_VALUE
    assert response.body["role"] == "internal"


def test_internal_route_requires_credential(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    response = router.handle(
        "POST",
        "/internal/v1/approvals",
        {"approval_code": RESERVED_VALUE},
        headers=external_headers,
    )
    assert response.status == 401
    assert response.body["error"]["code"] == "INTERNAL_ROUTE_UNAUTHORIZED"


def test_internal_random_error_lists_full_table(
    router: ac.ApprovalCounterRouter, internal_headers: dict[str, str]
) -> None:
    response = router.handle(
        "POST",
        "/internal/v1/approvals",
        {"applicant": "内部经办", "approval_code": RANDOM_VALUE},
        headers=internal_headers,
    )
    assert response.status == 400
    assert response.body["error"]["fields"]["approval_code"][0] == FULL_MESSAGE


def test_internal_manifest_lists_complete_field_table(
    router: ac.ApprovalCounterRouter, internal_headers: dict[str, str]
) -> None:
    response = router.handle("GET", "/internal/v1/approval-fields", headers=internal_headers)
    assert response.status == 200
    choices = response.body["choices"]
    codes = [choice["code"] for choice in choices]
    assert codes == list(ac.FIELD_ALLOWED_CODES)
    reserved_entries = [choice for choice in choices if choice["reserved"]]
    assert {choice["code"] for choice in reserved_entries} == set(ac.RESERVED_CODES)
    assert all(choice["label"] and choice["note"] for choice in reserved_entries)

    unauthorized = router.handle("GET", "/internal/v1/approval-fields", headers={})
    assert unauthorized.status == 401


# ---------------------------------------------------------------------------
# 多选嵌套与 schema 级校验
# ---------------------------------------------------------------------------


def test_multi_select_list_errors_are_indexed_and_disclosed_safely(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    payload = {
        "applicant": "多选验证",
        "approval_code": "standard",
        "selected_codes": ["self_service", RESERVED_VALUE, RANDOM_VALUE],
    }
    response = router.handle("POST", "/v1/approvals", payload, headers=external_headers)
    assert response.status == 400
    selected_errors = response.body["error"]["fields"]["selected_codes"]
    assert ac._indexed_message(selected_errors, 1) == PUBLIC_MESSAGE
    assert ac._indexed_message(selected_errors, 2) == PUBLIC_MESSAGE
    assert ac.find_reserved_tokens(response.body) == ()


def test_nested_list_schema_reserved_value_is_located_and_denied(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    payload = {
        "applicant": "嵌套验证",
        "approval_code": "standard",
        "items": [{"item_code": RESERVED_VALUE}, {"item_code": "expedited"}],
    }
    response = router.handle("POST", "/v1/approvals", payload, headers=external_headers)
    assert response.status == 400
    nested_errors = response.body["error"]["fields"]["items"]
    assert nested_errors[0]["item_code"] == [PUBLIC_MESSAGE]
    # The valid nested item must not produce an error entry.
    assert 1 not in nested_errors
    assert ac.find_reserved_tokens(response.body) == ()


def test_schema_guard_raises_custom_reserved_route_error() -> None:
    schema = ac.ApprovalApplicationSchema()
    guarded_payload = {
        "approval_code": RESERVED_VALUE,
        "selected_codes": [],
        "items": [],
    }
    with ac.ApprovalContext(
        ac.CallerContext(route="/v1/approvals", role="external")
    ):
        with pytest.raises(ac.ReservedRouteError) as exc_info:
            schema.enforce_reserved_route(
                guarded_payload, partial=False, many=False, unknown=None
            )
    assert "approval_code" in exc_info.value.violations
    assert isinstance(exc_info.value, ValidationError)

    with ac.ApprovalContext(
        ac.CallerContext(route="/internal/v1/approvals", role="internal")
    ):
        assert (
            schema.enforce_reserved_route(
                guarded_payload, partial=False, many=False, unknown=None
            )
            is None
        )


def test_schema_guard_runs_even_when_field_errors_exist(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    # Random main code creates a field error; skip_on_field_errors=False must
    # still run the reserved-route guard for the nested reserved value.
    payload = {
        "applicant": "短路验证",
        "approval_code": RANDOM_VALUE,
        "items": [{"item_code": RESERVED_VALUE}],
    }
    response = router.handle("POST", "/v1/approvals", payload, headers=external_headers)
    fields = response.body["error"]["fields"]
    assert fields["approval_code"][0] == PUBLIC_MESSAGE
    assert fields["items"][0]["item_code"] == [PUBLIC_MESSAGE]
    assert ac.find_reserved_tokens(response.body) == ()


# ---------------------------------------------------------------------------
# “查询为什么没被接受”的解释接口与整体验证脚本
# ---------------------------------------------------------------------------


def test_explain_endpoint_is_indistinguishable_for_reserved_and_random(
    router: ac.ApprovalCounterRouter, external_headers: dict[str, str]
) -> None:
    reserved = router.handle(
        "GET",
        "/v1/approvals/explain",
        headers=external_headers,
        query={"value": RESERVED_VALUE},
    )
    random = router.handle(
        "GET",
        "/v1/approvals/explain",
        headers=external_headers,
        query={"value": RANDOM_VALUE},
    )
    assert reserved.body == random.body
    assert reserved.body["accepted"] is False
    assert reserved.body["message"] == PUBLIC_MESSAGE
    assert ac.find_reserved_tokens(reserved.body) == ()

    internal = router.handle(
        "GET",
        "/internal/v1/approvals/explain",
        headers={"X-Internal-Token": ac.DEFAULT_INTERNAL_TOKEN},
        query={"value": RESERVED_VALUE},
    )
    assert internal.status == 200
    assert internal.body["accepted"] is True
    assert internal.body["option"]["reserved"] is True


def test_unknown_route_returns_404(router: ac.ApprovalCounterRouter) -> None:
    response = router.handle("POST", "/no/such/route", {})
    assert response.status == 404


def test_verification_runner_reports_all_checks_passing() -> None:
    results = ac.run_verification(verbose=False)
    assert len(results) == 25
    failed = [result for result in results if not result.passed]
    assert not failed, [(result.name, result.detail) for result in failed]


def test_example_script_executes_three_cases_and_exits_zero() -> None:
    process = subprocess.run(
        [sys.executable, str(EXAMPLE_PATH)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    assert "用例 1：合法外部值" in process.stdout
    assert "用例 2：预留值经外部路由" in process.stdout
    assert "用例 3：随机值经外部路由" in process.stdout
    assert "验证完成：25/25 项检查通过" in process.stdout
    assert "[FAIL]" not in process.stdout
    # The internal manifest evidence is printed by the script as well.
    assert "internal_batch" in process.stdout
