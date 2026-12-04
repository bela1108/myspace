from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from io import StringIO
from typing import Any

from django.core.management import call_command
from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings
from django.utils import timezone as django_timezone

import pytest

from csp.checks import check_exemption_grants
from csp.constants import HEADER, HEADER_REPORT_ONLY, SELF
from csp.decorators import csp_exemption
from csp.exceptions import CSPExemptionError, CSPExemptionIssuanceError
from csp.exemptions import (
    REASON_ACTIVE,
    REASON_EXPIRED,
    REASON_PENDING,
    ExemptionGrant,
    ExemptionRegistry,
    ExemptionState,
    FakeClock,
    exemption_registry,
    override_clock,
    set_clock,
)
from csp.middleware import CSPMiddleware

UTC = timezone.utc

# Fixed timeline for the customer-service callback page exemption (2026-12-05, Asia/Shanghai).
T_BEFORE_BASE = datetime(2026, 12, 5, 2, 0, 0, tzinfo=UTC)  # 10:00 +08
T_FROM = T_BEFORE_BASE + timedelta(minutes=10)  # 10:10 +08
T_UNTIL = T_FROM + timedelta(hours=1)  # 11:10 +08
T_BEFORE = T_BEFORE_BASE  # 10:00 +08 -> PENDING
T_DURING = T_FROM + timedelta(minutes=30)  # 10:40 +08 -> ACTIVE
T_AFTER = T_UNTIL + timedelta(minutes=10)  # 11:20 +08 -> EXPIRED

CALLBACK_PATH = "/support/callback/"
GRANT_ID = "CS-CALLBACK-20261205-01"
GRANT_REASON = "客服回访页第三方回拨脚本需在维护窗口内临时放行"

rf = RequestFactory()
mw = CSPMiddleware(lambda request: HttpResponse())


def make_grant(**overrides: Any) -> ExemptionGrant:
    defaults: dict[str, Any] = {
        "id": GRANT_ID,
        "reason": GRANT_REASON,
        "valid_from": T_FROM,
        "valid_until": T_UNTIL,
        "paths": [CALLBACK_PATH],
        "ticket": "OPS-20261205-07",
        "issued_by": "ops-oncall",
    }
    defaults.update(overrides)
    return ExemptionGrant(**defaults)


def grant_settings_dict(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": GRANT_ID,
        "reason": GRANT_REASON,
        "valid_from": "2026-12-05T10:10:00+08:00",
        "valid_until": "2026-12-05T11:10:00+08:00",
        "paths": [CALLBACK_PATH],
        "ticket": "OPS-20261205-07",
        "issued_by": "ops-oncall",
    }
    data.update(overrides)
    return data


@pytest.fixture(autouse=True)
def reset_exemption_state() -> Any:
    exemption_registry.clear()
    set_clock(None)
    yield
    exemption_registry.clear()
    set_clock(None)


def process_once(path: str = CALLBACK_PATH, clock_time: datetime = T_DURING, response: HttpResponse | None = None):
    """Run one request through the middleware with the fake clock installed."""
    clock = FakeClock(clock_time)
    with override_clock(clock):
        request = rf.get(path)
        mw.process_request(request)
        resp = response or HttpResponse()
        mw.process_response(request, resp)
        decisions = getattr(request, "_csp_exemption_decisions", {})
        decision = decisions.get("enforced")
        return request, resp, decision, clock


# ---------------------------------------------------------------------------
# State machine: states, clock boundaries, issuance rules and path scope
# ---------------------------------------------------------------------------


def test_state_timeline_uses_half_open_clock_boundaries() -> None:
    grant = make_grant()
    clock = FakeClock(T_BEFORE)

    assert grant.state_at(clock.now()) is ExemptionState.PENDING

    clock.set(T_FROM)  # Exactly valid_from -> already active (boundary inclusive).
    assert grant.state_at(clock.now()) is ExemptionState.ACTIVE

    clock.set(T_DURING)
    assert grant.state_at(clock.now()) is ExemptionState.ACTIVE

    clock.set(T_UNTIL)  # Exactly valid_until -> already expired (boundary exclusive).
    assert grant.state_at(clock.now()) is ExemptionState.EXPIRED

    clock.advance(minutes=10)
    assert grant.state_at(clock.now()) is ExemptionState.EXPIRED


@pytest.mark.parametrize(
    ("path", "prefix", "expected"),
    [
        ("/support/callback/", "/support/callback/", True),
        ("/support/callback", "/support/callback/", True),
        ("/support/callback/voice", "/support/callback/", True),
        ("/support/callback/voice/child", "/support/callback", True),
        ("/support/callback-evil", "/support/callback/", False),
        ("/support/callback2", "/support/callback", False),
        ("/support/other", "/support/callback/", False),
        ("/any/random/page", "/", True),
    ],
)
def test_path_scope_is_segment_aware(path: str, prefix: str, expected: bool) -> None:
    grant = make_grant(paths=[prefix])
    assert (grant.matched_scope(path) is not None) is expected


def test_trailing_slash_prefix_normalization() -> None:
    grant = make_grant(paths=["/support/callback/"])
    assert grant.paths == ("/support/callback",)
    assert grant.matched_scope("/support/callback/voice") == "/support/callback"


@pytest.mark.parametrize(
    ("overrides", "message_fragment"),
    [
        ({"id": "  "}, "non-empty 'id'"),
        ({"reason": ""}, "non-empty 'reason'"),
        ({"valid_until": T_FROM}, "strictly after valid_from"),
        ({"valid_until": T_FROM - timedelta(minutes=1)}, "strictly after valid_from"),
        ({"paths": ["relative/path/"]}, "must start with '/'"),
        ({"target": "sideways"}, "invalid target"),
        ({"valid_from": "not-a-timestamp"}, "Could not parse datetime"),
    ],
)
def test_issuance_rules_reject_invalid_grants(overrides: dict[str, Any], message_fragment: str) -> None:
    with pytest.raises(CSPExemptionIssuanceError, match=message_fragment):
        make_grant(**overrides)


def test_iso_strings_and_naive_datetimes_are_coerced() -> None:
    grant = ExemptionGrant(
        id="iso-grant",
        reason="r",
        valid_from="2026-12-05T10:10:00+08:00",
        valid_until="2026-12-05T11:10:00+08:00",
    )
    assert grant.valid_from == T_FROM
    assert grant.valid_until == T_UNTIL
    assert grant.state_at("2026-12-05T10:40:00+08:00") is ExemptionState.ACTIVE
    # A naive datetime is interpreted in the active Django timezone.
    django_timezone.activate("Asia/Shanghai")
    try:
        naive_active = datetime(2026, 12, 5, 10, 40)  # 10:40 +08 -> 02:40 UTC, in window
        assert grant.state_at(naive_active) is ExemptionState.ACTIVE
    finally:
        django_timezone.deactivate()


def test_registry_evaluate_records_decision_and_notifies_sinks() -> None:
    registry = ExemptionRegistry(clock=FakeClock(T_DURING))
    sink_calls: list[Any] = []
    registry.add_sink(lambda decision: sink_calls.append(decision))

    decision = registry.evaluate(CALLBACK_PATH, grants=[make_grant()])

    assert decision is not None
    assert decision.exempt is True
    assert decision.state is ExemptionState.ACTIVE
    assert decision.reason_code == REASON_ACTIVE
    assert decision.grant_id == GRANT_ID
    assert decision.source == "settings"
    assert decision.matched_prefix == "/support/callback"
    assert len(registry.records) == 1
    assert registry.records[0] is decision
    assert sink_calls == [decision]
    assert json.dumps(decision.as_dict(), ensure_ascii=False)


def test_registry_duplicate_ids_are_rejected_and_revocation_flips_state() -> None:
    registry = ExemptionRegistry()
    grant = make_grant()
    registry.add(grant)
    with pytest.raises(CSPExemptionIssuanceError, match="Duplicate exemption grant id"):
        registry.add(make_grant())

    revoked = registry.revoke(GRANT_ID, "告警核查发现异常，紧急收回")
    assert revoked.revoked is True
    decision = registry.evaluate(CALLBACK_PATH, now=T_DURING)
    assert decision is not None
    assert decision.exempt is False
    assert decision.state is ExemptionState.REVOKED
    assert decision.reason_code == "exemption_revoked"
    assert "紧急收回" in decision.reason

    with pytest.raises(CSPExemptionError, match="Unknown exemption grant"):
        registry.revoke("does-not-exist")


def test_no_matching_grant_returns_none_without_record() -> None:
    registry = ExemptionRegistry()
    assert registry.evaluate("/unrelated/page/", grants=[make_grant()]) is None
    assert registry.records == []


def test_active_grant_wins_and_most_specific_scope_selects_reason() -> None:
    registry = ExemptionRegistry(clock=FakeClock(T_DURING))
    broad = make_grant(id="broad-support", paths=["/support/"])
    specific = make_grant(id="specific-callback", paths=[CALLBACK_PATH])
    decision = registry.evaluate(CALLBACK_PATH, grants=[broad, specific])
    assert decision is not None
    assert decision.exempt is True
    assert decision.grant_id == "specific-callback"
    assert decision.matched_prefix == "/support/callback"


def test_decorator_source_has_precedence_over_settings_scope() -> None:
    registry = ExemptionRegistry(clock=FakeClock(T_DURING))
    settings_grant = make_grant(id="settings-grant")
    decorator_grant = make_grant(id="decorator-grant", source="decorator", paths=())
    decision = registry.evaluate(CALLBACK_PATH, grants=[settings_grant, decorator_grant])
    assert decision is not None
    assert decision.grant_id == "decorator-grant"
    assert decision.source == "decorator"


def test_override_clock_restores_previous_clock() -> None:
    clock = FakeClock(T_BEFORE)
    with override_clock(clock) as installed:
        assert installed is clock
        from csp.exemptions import clock_now

        assert clock_now() == T_BEFORE
    from csp.exemptions import clock_now

    assert clock_now() != T_BEFORE  # restored to the real system clock


# ---------------------------------------------------------------------------
# Middleware integration: settings-declared grants and the three phases
# ---------------------------------------------------------------------------


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXEMPTIONS": [grant_settings_dict()],
    }
)
@pytest.mark.parametrize(
    ("phase", "when", "state", "reason_code", "header_present"),
    [
        ("before", T_BEFORE, ExemptionState.PENDING, REASON_PENDING, True),
        ("active", T_DURING, ExemptionState.ACTIVE, REASON_ACTIVE, False),
        ("after", T_AFTER, ExemptionState.EXPIRED, REASON_EXPIRED, True),
    ],
    ids=["effective_before", "effective_during", "effective_after"],
)
def test_middleware_settings_grant_three_phases_correlate(
    phase: str,
    when: datetime,
    state: ExemptionState,
    reason_code: str,
    header_present: bool,
) -> None:
    request, response, decision, _clock = process_once(clock_time=when)

    assert decision is not None
    assert decision.state is state
    assert decision.reason_code == reason_code
    assert decision.exempt is (state is ExemptionState.ACTIVE)
    assert decision.grant_id == GRANT_ID
    assert decision.target == "enforced"

    assert (HEADER in response) is header_present
    # The headline correlation invariant: the header is present exactly when the
    # state machine did not grant the exemption.
    assert (HEADER in response) == (not decision.exempt)
    if header_present:
        assert response[HEADER] == "default-src 'self'"

    recorded = [record for record in exemption_registry.records if record.grant_id == GRANT_ID]
    assert len(recorded) == 1
    assert GRANT_ID in recorded[0].reason
    assert getattr(request, "_csp_exemption_decisions", {})["enforced"] is decision


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXEMPTIONS": [grant_settings_dict()],
    }
)
def test_middleware_records_all_three_phase_decisions_in_audit_trail() -> None:
    for when in (T_BEFORE, T_DURING, T_AFTER):
        process_once(clock_time=when)

    codes = [record.reason_code for record in exemption_registry.records]
    assert codes == [REASON_PENDING, REASON_ACTIVE, REASON_EXPIRED]
    states = [record.state for record in exemption_registry.records]
    assert states == [ExemptionState.PENDING, ExemptionState.ACTIVE, ExemptionState.EXPIRED]
    assert [record.exempt for record in exemption_registry.records] == [False, True, False]


# ---------------------------------------------------------------------------
# Decorator integration: @csp_exemption drives the same machine via middleware
# ---------------------------------------------------------------------------


def build_callback_view(**decorator_kwargs: Any):
    @csp_exemption(
        id=GRANT_ID,
        valid_from=T_FROM,
        valid_until=T_UNTIL,
        reason=GRANT_REASON,
        paths=[CALLBACK_PATH],
        ticket="OPS-20261205-07",
        issued_by="ops-oncall",
        **decorator_kwargs,
    )
    def callback_view(request: Any) -> HttpResponse:
        return HttpResponse("customer callback page")

    return callback_view


@pytest.mark.parametrize(
    ("when", "state", "reason_code", "header_present"),
    [
        (T_BEFORE, ExemptionState.PENDING, REASON_PENDING, True),
        (T_FROM, ExemptionState.ACTIVE, REASON_ACTIVE, False),  # exact start boundary
        (T_DURING, ExemptionState.ACTIVE, REASON_ACTIVE, False),
        (T_UNTIL, ExemptionState.EXPIRED, REASON_EXPIRED, True),  # exact end boundary
        (T_AFTER, ExemptionState.EXPIRED, REASON_EXPIRED, True),
    ],
    ids=["before", "at_start", "during", "at_end", "after"],
)
def test_decorator_grant_three_phases_with_boundaries(when: datetime, state: ExemptionState, reason_code: str, header_present: bool) -> None:
    view = build_callback_view()
    clock = FakeClock(when)
    with override_clock(clock):
        request = rf.get(CALLBACK_PATH)
        mw.process_request(request)
        response = view(request)
        mw.process_response(request, response)

    decision = getattr(request, "_csp_exemption_decisions", {})["enforced"]
    assert decision.state is state
    assert decision.reason_code == reason_code
    assert decision.source == "decorator"
    assert decision.exempt is (state is ExemptionState.ACTIVE)
    assert (HEADER in response) is header_present
    assert (HEADER in response) == (not decision.exempt)


def test_decorator_grant_without_paths_is_scoped_to_the_view() -> None:
    @csp_exemption(id="view-only", valid_from=T_FROM, valid_until=T_UNTIL, reason="view scoped")
    def view(request: Any) -> HttpResponse:
        return HttpResponse()

    with override_clock(FakeClock(T_DURING)):
        request = rf.get("/some/other/route/")
        mw.process_request(request)
        response = view(request)
        mw.process_response(request, response)

    decision = getattr(request, "_csp_exemption_decisions", {})["enforced"]
    assert decision is not None
    assert decision.exempt is True
    assert decision.matched_prefix == "/some/other/route/"
    assert HEADER not in response


def test_csp_exemption_requires_parameters() -> None:
    with pytest.raises(CSPExemptionIssuanceError, match="requires id, valid_from"):
        csp_exemption()(lambda request: HttpResponse())

    with pytest.raises(RuntimeError, match="must be parameterized"):

        @csp_exemption  # type: ignore[no-redef]
        def bare_view(request: Any) -> HttpResponse:
            return HttpResponse()


def test_csp_exemption_accepts_grant_mapping() -> None:
    decorator = csp_exemption(grant_settings_dict())

    @decorator
    def view(request: Any) -> HttpResponse:
        return HttpResponse()

    response = view(rf.get(CALLBACK_PATH))
    attached = getattr(response, "_csp_exemption")
    assert isinstance(attached, ExemptionGrant)
    assert attached.id == GRANT_ID
    assert attached.source == "decorator"


# ---------------------------------------------------------------------------
# Channel targeting and override order / backward compatibility
# ---------------------------------------------------------------------------


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXEMPTIONS": [grant_settings_dict(id="ro-grant", ticket="RO-1")],
    },
)
def test_report_only_exemption_does_not_touch_enforced_header() -> None:
    with override_clock(FakeClock(T_DURING)):
        request = rf.get(CALLBACK_PATH)
        mw.process_request(request)
        response = HttpResponse()
        mw.process_response(request, response)

    decisions = getattr(request, "_csp_exemption_decisions", {})
    assert "enforced" not in decisions
    assert decisions["report_only"].grant_id == "ro-grant"
    assert decisions["report_only"].exempt is True
    assert HEADER in response
    assert HEADER_REPORT_ONLY not in response


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXEMPTIONS": [grant_settings_dict(id="both-grant", target="both")],
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": [SELF]}},
)
def test_grant_target_both_withholds_both_headers() -> None:
    with override_clock(FakeClock(T_DURING)):
        request = rf.get(CALLBACK_PATH)
        mw.process_request(request)
        response = HttpResponse()
        mw.process_response(request, response)

    assert HEADER not in response
    assert HEADER_REPORT_ONLY not in response


def test_legacy_csp_exempt_marker_still_suppresses_even_when_grant_expired() -> None:
    response = HttpResponse()
    response._csp_exempt = True  # type: ignore[attr-defined]
    response._csp_exemption = make_grant()  # window ends before the fake now

    request, processed, decision, _clock = process_once(clock_time=T_AFTER, response=response)

    assert decision is not None
    assert decision.state is ExemptionState.EXPIRED
    assert decision.exempt is False
    # The legacy unconditional marker keeps its original behavior.
    assert HEADER not in processed


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXCLUDE_URL_PREFIXES": ["/support/callback"],
    }
)
def test_legacy_exclude_url_prefixes_continue_to_work() -> None:
    request = rf.get(CALLBACK_PATH)
    mw.process_request(request)
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER not in response
    assert getattr(request, "_csp_exemption_decisions", {}).get("enforced") is None


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF]},
        "EXEMPTIONS": [grant_settings_dict()],
    }
)
def test_manual_header_is_never_overwritten_during_active_exemption() -> None:
    response = HttpResponse()
    response[HEADER] = "default-src 'manual-policy'"
    _request, processed, decision, _clock = process_once(clock_time=T_DURING, response=response)

    assert decision is not None and decision.exempt is True
    assert processed[HEADER] == "default-src 'manual-policy'"


@override_settings(
    CONTENT_SECURITY_POLICY={"EXEMPTIONS": [{"id": "broken", "reason": "missing window"}]},
)
def test_malformed_settings_exemption_raises_at_request_time() -> None:
    request = rf.get(CALLBACK_PATH)
    with pytest.raises(CSPExemptionIssuanceError, match=r"EXEMPTIONS\[0\]"):
        mw.process_response(request, HttpResponse())


# ---------------------------------------------------------------------------
# Pre-deployment checks and the inspection command
# ---------------------------------------------------------------------------


@override_settings(
    CONTENT_SECURITY_POLICY={
        "EXEMPTIONS": [grant_settings_dict()],
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY={
        "EXEMPTIONS": [grant_settings_dict(id="ro-grant")],
    },
)
def test_check_accepts_well_formed_short_grants() -> None:
    assert check_exemption_grants(None) == []


@override_settings(
    CONTENT_SECURITY_POLICY={
        "EXEMPTIONS": [grant_settings_dict(valid_from="2026-12-05T11:10:00+08:00", valid_until="2026-12-05T10:10:00+08:00")],
    }
)
def test_check_reports_malformed_grant_as_e003() -> None:
    messages = check_exemption_grants(None)
    assert len(messages) == 1
    assert messages[0].id == "csp.E003"
    assert "invalid" in messages[0].msg


@override_settings(
    CONTENT_SECURITY_POLICY={
        "EXEMPTIONS": [
            grant_settings_dict(
                id="long-grant",
                valid_from="2026-12-01T10:00:00+08:00",
                valid_until="2026-12-31T10:00:00+08:00",
            )
        ],
    }
)
def test_check_warns_on_long_lived_grant_as_w003() -> None:
    messages = check_exemption_grants(None)
    assert len(messages) == 1
    assert messages[0].id == "csp.W003"
    assert "long" in messages[0].msg.lower()


@override_settings(
    CONTENT_SECURITY_POLICY={"EXEMPTIONS": [grant_settings_dict()]},
)
def test_management_command_json_reviews_states_and_path_filter() -> None:
    output = StringIO()
    call_command(
        "csp_exemptions",
        "--json",
        "--at",
        "2026-12-05T10:40:00+08:00",
        stdout=output,
    )
    payload = json.loads(output.getvalue())
    assert payload["at"] == "2026-12-05T02:40:00+00:00"
    assert len(payload["grants"]) == 1
    row = payload["grants"][0]
    assert row["id"] == GRANT_ID
    assert row["state"] == "active"
    assert row["exempt_now"] is True

    output_before = StringIO()
    call_command(
        "csp_exemptions",
        "--json",
        "--at",
        "2026-12-05T10:00:00+08:00",
        "--path",
        CALLBACK_PATH,
        stdout=output_before,
    )
    before_payload = json.loads(output_before.getvalue())
    assert before_payload["grants"][0]["state"] == "pending"

    output_miss = StringIO()
    call_command(
        "csp_exemptions",
        "--json",
        "--at",
        "2026-12-05T10:40:00+08:00",
        "--path",
        "/some/other/page/",
        stdout=output_miss,
    )
    assert json.loads(output_miss.getvalue())["grants"] == []


@override_settings(
    CONTENT_SECURITY_POLICY={"EXEMPTIONS": [grant_settings_dict()]},
)
def test_management_command_human_output_includes_reason() -> None:
    output = StringIO()
    call_command("csp_exemptions", "--at", "2026-12-05T11:20:00+08:00", stdout=output)
    text_output = output.getvalue()
    assert GRANT_ID in text_output
    assert "EXPIRED" in text_output
    assert GRANT_REASON in text_output
    assert "OPS-20261205-07" in text_output
