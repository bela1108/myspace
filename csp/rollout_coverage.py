from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


APPROVED = "approved"
PENDING_SAMPLING = "pending_sampling"
PENDING_FIX = "pending_fix"

STATUS_LABELS = {
    APPROVED: "可审批",
    PENDING_SAMPLING: "待采样",
    PENDING_FIX: "待修复",
}


@dataclass(frozen=True)
class ObservationWindow:
    route: str
    report_endpoint: str
    covered_requests: int
    expected_requests: int
    report_delivery_ok: bool

    @property
    def is_fully_covered(self) -> bool:
        return (
            self.expected_requests > 0
            and self.covered_requests == self.expected_requests
            and self.report_delivery_ok
        )

    @property
    def has_valid_request_counts(self) -> bool:
        return (
            self.expected_requests > 0
            and self.covered_requests >= 0
            and self.covered_requests <= self.expected_requests
        )


@dataclass(frozen=True)
class SamplingEvent:
    changed: bool
    report_percentage: float

    @property
    def is_full_collection(self) -> bool:
        return self.report_percentage == 100

    @property
    def has_valid_percentage(self) -> bool:
        return 0 <= self.report_percentage <= 100


@dataclass(frozen=True)
class CanaryRecord:
    record_id: str
    report_only: bool
    policy_scope_routes: tuple[str, ...]
    excluded_routes: tuple[str, ...]
    observed_excluded_routes: tuple[str, ...]
    observation_windows: tuple[ObservationWindow, ...]
    sampling: SamplingEvent
    violation_alerts: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CanaryRecord":
        return cls(
            record_id=str(data["record_id"]),
            report_only=bool(data["report_only"]),
            policy_scope_routes=tuple(data.get("policy_scope_routes", ())),
            excluded_routes=tuple(data.get("excluded_routes", ())),
            observed_excluded_routes=tuple(data.get("observed_excluded_routes", ())),
            observation_windows=tuple(
                ObservationWindow(
                    route=str(window["route"]),
                    report_endpoint=str(window.get("report_endpoint", "")),
                    covered_requests=int(window["covered_requests"]),
                    expected_requests=int(window["expected_requests"]),
                    report_delivery_ok=bool(window["report_delivery_ok"]),
                )
                for window in data.get("observation_windows", ())
            ),
            sampling=SamplingEvent(
                changed=bool(data["sampling"]["changed"]),
                report_percentage=float(data["sampling"]["report_percentage"]),
            ),
            violation_alerts=int(data["violation_alerts"]),
        )


@dataclass(frozen=True)
class CoverageEvaluation:
    record_id: str
    status: str
    status_label: str
    approval_decision: str
    zero_violation_observation: bool
    coverage_gaps: tuple[str, ...] = field(default_factory=tuple)


def evaluate_canary_coverage(record: CanaryRecord) -> CoverageEvaluation:
    gaps: list[str] = []

    if record.violation_alerts < 0:
        gaps.append("violation_alert_count_invalid")

    if not record.report_only:
        gaps.append("report_only_policy_missing")

    observed_routes = {window.route for window in record.observation_windows}
    observed_routes.update(record.observed_excluded_routes)
    missing_scope_routes = set(record.policy_scope_routes).difference(observed_routes)
    if missing_scope_routes:
        gaps.append("policy_scope_not_observed")

    unobserved_excluded_routes = set(record.excluded_routes).difference(record.observed_excluded_routes)
    if unobserved_excluded_routes:
        gaps.append("excluded_routes_not_observed")

    if not record.observation_windows:
        gaps.append("observation_window_missing")

    for window in record.observation_windows:
        if not window.report_endpoint:
            gaps.append(f"report_endpoint_missing:{window.route}")
        if not window.has_valid_request_counts:
            gaps.append(f"invalid_observation_window:{window.route}")
        if window.covered_requests < window.expected_requests:
            gaps.append(f"under_observed_route:{window.route}")
        if not window.report_delivery_ok:
            gaps.append(f"report_delivery_gap:{window.route}")

    if record.sampling.changed:
        gaps.append("sampling_configuration_changed")
    if not record.sampling.has_valid_percentage:
        gaps.append("sampling_percentage_invalid")
    if not record.sampling.is_full_collection:
        gaps.append("sampling_below_full_collection")

    coverage_gaps = tuple(dict.fromkeys(gaps))
    has_sufficient_coverage = not coverage_gaps and all(window.is_fully_covered for window in record.observation_windows)
    zero_violation_observation = has_sufficient_coverage and record.violation_alerts == 0

    if record.violation_alerts < 0 or record.violation_alerts > 0:
        status = PENDING_FIX
    elif has_sufficient_coverage:
        status = APPROVED
    else:
        status = PENDING_SAMPLING

    return CoverageEvaluation(
        record_id=record.record_id,
        status=status,
        status_label=STATUS_LABELS[status],
        approval_decision="approve" if status == APPROVED else "hold",
        zero_violation_observation=zero_violation_observation,
        coverage_gaps=coverage_gaps,
    )


def evaluate_canary_dict(data: dict[str, Any]) -> CoverageEvaluation:
    return evaluate_canary_coverage(CanaryRecord.from_dict(data))
