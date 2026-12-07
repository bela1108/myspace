from __future__ import annotations

from csp.rollout_coverage import CanaryRecord, ObservationWindow, SamplingEvent


LOCAL_CANARY_RECORDS = (
    CanaryRecord(
        record_id="synthetic-covered-zero-alerts",
        report_only=True,
        policy_scope_routes=("/checkout/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/checkout/",
                report_endpoint="/csp-report/",
                covered_requests=1200,
                expected_requests=1200,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=0,
    ),
    CanaryRecord(
        record_id="synthetic-coverage-gap-zero-alerts",
        report_only=True,
        policy_scope_routes=("/checkout/", "/admin/legacy/"),
        excluded_routes=("/admin/legacy/",),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/checkout/",
                report_endpoint="/csp-report/",
                covered_requests=900,
                expected_requests=1200,
                report_delivery_ok=False,
            ),
        ),
        sampling=SamplingEvent(changed=True, report_percentage=25.0),
        violation_alerts=0,
    ),
    CanaryRecord(
        record_id="synthetic-covered-with-alerts",
        report_only=True,
        policy_scope_routes=("/checkout/",),
        excluded_routes=(),
        observed_excluded_routes=(),
        observation_windows=(
            ObservationWindow(
                route="/checkout/",
                report_endpoint="/csp-report/",
                covered_requests=1200,
                expected_requests=1200,
                report_delivery_ok=True,
            ),
        ),
        sampling=SamplingEvent(changed=False, report_percentage=100.0),
        violation_alerts=3,
    ),
)
