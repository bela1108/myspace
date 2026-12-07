from csp.local_canary_records import LOCAL_CANARY_RECORDS
from csp.rollout_coverage import (
    APPROVED,
    PENDING_FIX,
    PENDING_SAMPLING,
    CanaryRecord,
    ObservationWindow,
    SamplingEvent,
    evaluate_canary_coverage,
    evaluate_canary_dict,
)


def test_fully_covered_zero_alert_record_is_approved() -> None:
    evaluation = evaluate_canary_coverage(LOCAL_CANARY_RECORDS[0])

    assert evaluation.status == APPROVED
    assert evaluation.status_label == "可审批"
    assert evaluation.approval_decision == "approve"
    assert evaluation.zero_violation_observation is True
    assert evaluation.coverage_gaps == ()


def test_coverage_gap_zero_alert_record_is_pending_sampling() -> None:
    evaluation = evaluate_canary_coverage(LOCAL_CANARY_RECORDS[1])

    assert evaluation.status == PENDING_SAMPLING
    assert evaluation.status_label == "待采样"
    assert evaluation.approval_decision == "hold"
    assert evaluation.zero_violation_observation is False
    assert evaluation.coverage_gaps == (
        "policy_scope_not_observed",
        "excluded_routes_not_observed",
        "under_observed_route:/checkout/",
        "report_delivery_gap:/checkout/",
        "sampling_configuration_changed",
        "sampling_below_full_collection",
    )


def test_fully_covered_record_with_alerts_is_pending_fix() -> None:
    evaluation = evaluate_canary_coverage(LOCAL_CANARY_RECORDS[2])

    assert evaluation.status == PENDING_FIX
    assert evaluation.status_label == "待修复"
    assert evaluation.approval_decision == "hold"
    assert evaluation.zero_violation_observation is False
    assert evaluation.coverage_gaps == ()


def test_missing_report_only_policy_prevents_zero_violation_observation() -> None:
    record = CanaryRecord(
        record_id="missing-report-only",
        report_only=False,
        policy_scope_routes=(),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=0,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == PENDING_SAMPLING
    assert evaluation.zero_violation_observation is False
    assert evaluation.coverage_gaps == (
        "report_only_policy_missing",
        "observation_window_missing",
    )


def test_observation_window_reports_full_coverage() -> None:
    window = ObservationWindow(
        route="/",
        report_endpoint="/csp-report/",
        covered_requests=10,
        expected_requests=10,
        report_delivery_ok=True,
    )

    assert window.is_fully_covered is True


def test_canary_record_accepts_dictionary_payload() -> None:
    payload = {
        "record_id": "dict-payload",
        "report_only": True,
        "policy_scope_routes": ["/"],
        "excluded_routes": [],
        "observed_excluded_routes": [],
        "observation_windows": [
            {
                "route": "/",
                "report_endpoint": "/csp-report/",
                "covered_requests": 10,
                "expected_requests": 10,
                "report_delivery_ok": True,
            }
        ],
        "sampling": {
            "changed": False,
            "report_percentage": 100,
        },
        "violation_alerts": 0,
    }

    evaluation = evaluate_canary_dict(payload)

    assert evaluation.status == APPROVED
    assert evaluation.zero_violation_observation is True


def test_observed_excluded_routes_can_complete_coverage() -> None:
    record = CanaryRecord(
        record_id="observed-excluded-route",
        report_only=True,
        policy_scope_routes=("/", "/admin/legacy/"),
        excluded_routes=("/admin/legacy/",),
        observed_excluded_routes=("/admin/legacy/",),
        observation_windows=(
            ObservationWindow(
                route="/",
                report_endpoint="/csp-report/",
                covered_requests=10,
                expected_requests=10,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=0,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == APPROVED
    assert evaluation.zero_violation_observation is True


def test_invalid_observation_window_is_not_zero_violation_observation() -> None:
    record = CanaryRecord(
        record_id="invalid-window",
        report_only=True,
        policy_scope_routes=("/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/",
                report_endpoint="/csp-report/",
                covered_requests=0,
                expected_requests=0,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=0,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == PENDING_SAMPLING
    assert evaluation.zero_violation_observation is False
    assert "invalid_observation_window:/" in evaluation.coverage_gaps


def test_missing_report_endpoint_is_delivery_gap() -> None:
    record = CanaryRecord(
        record_id="missing-endpoint",
        report_only=True,
        policy_scope_routes=("/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/",
                report_endpoint="",
                covered_requests=10,
                expected_requests=10,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=0,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == PENDING_SAMPLING
    assert "report_endpoint_missing:/" in evaluation.coverage_gaps


def test_invalid_sampling_percentage_is_not_full_collection() -> None:
    record = CanaryRecord(
        record_id="invalid-sampling",
        report_only=True,
        policy_scope_routes=("/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/",
                report_endpoint="/csp-report/",
                covered_requests=10,
                expected_requests=10,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=101.0),
        violation_alerts=0,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == PENDING_SAMPLING
    assert "sampling_percentage_invalid" in evaluation.coverage_gaps
    assert "sampling_below_full_collection" in evaluation.coverage_gaps


def test_negative_violation_alert_count_is_invalid() -> None:
    record = CanaryRecord(
        record_id="negative-alerts",
        report_only=True,
        policy_scope_routes=("/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/",
                report_endpoint="/csp-report/",
                covered_requests=10,
                expected_requests=10,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=-1,
    )

    evaluation = evaluate_canary_coverage(record)

    assert evaluation.status == PENDING_FIX
    assert evaluation.zero_violation_observation is False
    assert "violation_alert_count_invalid" in evaluation.coverage_gaps
