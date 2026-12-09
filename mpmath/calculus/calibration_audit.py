"""Evidence-based auditing for calibration intersection thresholds.

The usual ``findroot(f, x0)`` API is start-dependent: a low residual does not
show that the selected intersection is the only admissible one.  This module
instead performs a deterministic scan over the whole calibration range,
refines every sign-changing bracket, and separately checks flat/tangent
candidates.  The supplied starting reading is recorded for compatibility but
never selects a candidate.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

CalibrationRange = tuple[float, float]
CalibrationCurve = Callable[[float], float]

CONFIRMED_UNIQUE = "confirmed_unique"
MULTIPLE_AUTHORIZED_ROOTS = "multiple_authorized_roots"
TANGENT_EVIDENCE = "tangent_evidence"
NO_AUTHORIZED_ROOT = "no_authorized_root"
NO_ROOT = "no_root"
INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class FunctionEvaluationCounter:
    """Count every call made to the calibration curve."""

    def __init__(self, curve: CalibrationCurve):
        self.curve = curve
        self.calls = 0

    def __call__(self, x: float) -> float:
        self.calls += 1
        return self.curve(x)


@dataclass
class RootEvidence:
    x: float | None
    u: float | None
    residual: float | None
    bracket_x: list[float] | None
    method: str
    crossing: bool | None
    derivative_u: float | None = None
    curvature_u: float | None = None
    tangent: bool = False
    in_authorized: bool = False
    detail: str = ""


@dataclass
class CalibrationAudit:
    case_id: str
    status: str
    threshold: float | None
    calibration_range: list[float]
    authorized_range: list[float]
    roots: list[RootEvidence] = field(default_factory=list)
    function_evaluations: int = 0
    grid_points: int = 0
    log_scale: bool = True
    nonfinite_evaluations: int = 0
    failed_evaluations: int = 0
    budget_exhausted: bool = False
    initial_reading: float | None = None
    scan_complete: bool = True
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["roots"] = [asdict(root) for root in self.roots]
        return data


def _coordinate_bounds(
    calibration_range: CalibrationRange,
) -> tuple[float, float, bool]:
    low, high = float(calibration_range[0]), float(calibration_range[1])
    if not (math.isfinite(low) and math.isfinite(high)) or low >= high:
        raise ValueError("calibration_range must be a finite ordered interval")
    if low > 0.0:
        return math.log10(low), math.log10(high), True
    return low, high, False


def _to_x(u: float, log_scale: bool) -> float:
    return 10.0 ** u if log_scale else u


def _within_authorized(x: float, authorized_range: CalibrationRange) -> bool:
    low, high = map(float, authorized_range)
    low_tolerance = 1e-12 * max(abs(x), abs(low), 1e-300)
    high_tolerance = 1e-12 * max(abs(x), abs(high), 1e-300)
    return x >= low - low_tolerance and x <= high + high_tolerance


def _golden_minimum(
    evaluate_u: Callable[[float], float | None],
    left: float,
    right: float,
    iterations: int = 28,
) -> tuple[float, float | None]:
    golden = (math.sqrt(5.0) - 1.0) / 2.0
    c = right - golden * (right - left)
    d = left + golden * (right - left)
    fc = evaluate_u(c)
    fd = evaluate_u(d)
    for _ in range(iterations):
        if fc is None or fd is None:
            break
        if fc < fd:
            right = d
            d = c
            fd = fc
            c = right - golden * (right - left)
            fc = evaluate_u(c)
        else:
            left = c
            c = d
            fc = fd
            d = left + golden * (right - left)
            fd = evaluate_u(d)
    center = 0.5 * (left + right)
    return center, evaluate_u(center)


def _describe_local_shape(
    evaluate_u: Callable[[float], float | None],
    u: float,
    residual: float | None,
) -> tuple[float | None, float | None, bool | None, bool]:
    step = 1e-6 * max(1.0, abs(u))
    positive = evaluate_u(u + step)
    negative = evaluate_u(u - step)
    if positive is None or negative is None or residual is None:
        return None, None, None, False
    derivative = (positive - negative) / (2.0 * step)
    curvature = (positive - 2.0 * residual + negative) / (step * step)
    crosses = (positive < 0.0 < negative) or (negative < 0.0 < positive)
    same_side = (
        (positive >= 0.0 and negative >= 0.0)
        or (positive <= 0.0 and negative <= 0.0)
    )
    scale = max(abs(positive), abs(negative), abs(residual), 1e-300)
    slope_ratio = abs(derivative) * step / scale
    tangent = bool(same_side and slope_ratio < 1e-3 and abs(curvature) > 0.0)
    return derivative, curvature, crosses, tangent


def _cluster_roots(roots: list[RootEvidence]) -> list[RootEvidence]:
    simple = [root for root in roots if not root.tangent and root.u is not None]
    tangents = [root for root in roots if root.tangent]
    simple.sort(key=lambda root: root.u if root.u is not None else math.inf)
    clustered: list[RootEvidence] = []
    for root in simple:
        if clustered and root.u is not None and clustered[-1].u is not None:
            if abs(root.u - clustered[-1].u) <= 1e-10:
                previous = clustered[-1]
                if root.residual is not None and (
                    previous.residual is None
                    or abs(root.residual) < abs(previous.residual)
                ):
                    clustered[-1] = root
                continue
        clustered.append(root)
    return clustered + tangents


def audit_calibration_threshold(
    curve: CalibrationCurve,
    calibration_range: CalibrationRange,
    authorized_range: CalibrationRange | None = None,
    *,
    case_id: str = "calibration",
    initial_reading: float | None = None,
    grid_points: int = 129,
    bisection_iterations: int = 36,
    tangent_scan_points: int = 65,
    max_evaluations: int = 512,
) -> CalibrationAudit:
    """Audit one calibration curve and return an explicit admissibility status."

    The scan is deterministic and does not use ``initial_reading`` to choose a
    root.  A confirmed result requires exactly one robust crossing inside the
    authorized interval.  Multiple authorized crossings, tangent contacts,
    missing evaluations, or unresolved close candidates produce a non-issued
    status.
    """
    if grid_points < 5:
        raise ValueError("grid_points must be at least 5")
    if authorized_range is None:
        authorized_range = calibration_range

    counter = FunctionEvaluationCounter(curve)
    u_low, u_high, log_scale = _coordinate_bounds(calibration_range)
    result = CalibrationAudit(
        case_id=case_id,
        status=INSUFFICIENT_EVIDENCE,
        threshold=None,
        calibration_range=[float(calibration_range[0]), float(calibration_range[1])],
        authorized_range=[float(authorized_range[0]), float(authorized_range[1])],
        grid_points=grid_points,
        log_scale=log_scale,
        initial_reading=initial_reading,
    )
    budget_exhausted = False

    def evaluate_u(u: float) -> float | None:
        nonlocal budget_exhausted
        if counter.calls >= max_evaluations:
            budget_exhausted = True
            result.budget_exhausted = True
            result.scan_complete = False
            return None
        x = _to_x(u, log_scale)
        try:
            value = counter(x)
        except Exception as exc:  # a calibration item must not stop the batch
            result.failed_evaluations += 1
            result.warnings.append(f"curve_evaluation_failed:{type(exc).__name__}")
            return None
        try:
            number = float(value)
        except (TypeError, ValueError):
            result.failed_evaluations += 1
            result.warnings.append("curve_returned_non_numeric")
            return None
        if not math.isfinite(number):
            result.nonfinite_evaluations += 1
            return None
        return number

    def make_root(
        u: float,
        residual: float | None,
        bracket_u: tuple[float, float] | None,
        method: str,
        *,
        tangent: bool = False,
        detail: str = "",
    ) -> RootEvidence:
        derivative, curvature, crossing, local_tangent = _describe_local_shape(
            evaluate_u, u, residual
        )
        is_tangent = tangent or local_tangent
        x = _to_x(u, log_scale)
        bracket_x = None
        if bracket_u is not None:
            bracket_x = [_to_x(bracket_u[0], log_scale), _to_x(bracket_u[1], log_scale)]
        root = RootEvidence(
            x=x,
            u=u,
            residual=residual,
            bracket_x=bracket_x,
            method=method,
            crossing=crossing,
            derivative_u=derivative,
            curvature_u=curvature,
            tangent=is_tangent,
            in_authorized=_within_authorized(x, authorized_range),
            detail=detail,
        )
        return root

    def bisect_interval(
        left_index: int,
        right_index: int,
        us: list[float],
        values: list[float | None],
        iterations: int,
        method: str,
    ) -> RootEvidence | None:
        left_u, right_u = us[left_index], us[right_index]
        left_value, right_value = values[left_index], values[right_index]
        if left_value is None or right_value is None:
            return None
        for _ in range(iterations):
            middle_u = 0.5 * (left_u + right_u)
            middle_value = evaluate_u(middle_u)
            if middle_value is None:
                break
            if (left_value < 0.0) == (middle_value < 0.0):
                left_u, left_value = middle_u, middle_value
            else:
                right_u, right_value = middle_u, middle_value
        if abs(left_value) <= abs(right_value):
            u, residual = left_u, left_value
        else:
            u, residual = right_u, right_value
        return make_root(
            u,
            residual,
            (left_u, right_u),
            method,
            detail="bracketed_bisection",
        )

    us = [
        u_low + (u_high - u_low) * index / (grid_points - 1)
        for index in range(grid_points)
    ]
    values: list[float | None] = [evaluate_u(u) for u in us]

    roots: list[RootEvidence] = []
    sign_endpoint_indices: set[int] = set()
    for index in range(grid_points - 1):
        left_value = values[index]
        right_value = values[index + 1]
        if left_value is None or right_value is None:
            continue
        if left_value == 0.0:
            roots.append(
                make_root(
                    us[index],
                    left_value,
                    (us[index], us[index]),
                    "grid_zero",
                    detail="exact_grid_intersection",
                )
            )
            sign_endpoint_indices.add(index)
        elif right_value == 0.0:
            roots.append(
                make_root(
                    us[index + 1],
                    right_value,
                    (us[index + 1], us[index + 1]),
                    "grid_zero",
                    detail="exact_grid_intersection",
                )
            )
            sign_endpoint_indices.add(index + 1)
        if (left_value < 0.0) != (right_value < 0.0) and left_value != 0.0 and right_value != 0.0:
            sign_endpoint_indices.add(index)
            sign_endpoint_indices.add(index + 1)
            root = bisect_interval(
                index,
                index + 1,
                us,
                values,
                bisection_iterations,
                "log_grid_bisection",
            )
            if root is not None:
                roots.append(root)

    local_minima: list[int] = []
    for index in range(1, grid_points - 1):
        value = values[index]
        if value is None or index in sign_endpoint_indices:
            continue
        left_value = values[index - 1]
        right_value = values[index + 1]
        if left_value is None or right_value is None:
            continue
        local_scale = max(abs(left_value), abs(value), abs(right_value))
        is_local_minimum = (
            abs(value) <= abs(left_value) and abs(value) <= abs(right_value)
        )
        near_zero_local_drop = abs(value) <= 0.25 * local_scale
        if is_local_minimum and near_zero_local_drop:
            local_minima.append(index)

    for index in local_minima:
        def absolute_objective(u: float) -> float | None:
            value = evaluate_u(u)
            return None if value is None else abs(value)

        center_u, center_abs = _golden_minimum(
            absolute_objective, us[index - 1], us[index + 1], iterations=28
        )
        neighborhood_values = [
            value
            for value in values[index - 1 : index + 2]
            if value is not None
        ]
        neighborhood_scale = max((abs(value) for value in neighborhood_values), default=0.0)
        if center_abs is None or center_abs > 1e-5 * max(neighborhood_scale, 1e-300):
            continue
        center_value = evaluate_u(center_u)
        half_width = 1e-3
        scan_left = center_u - half_width
        scan_right = center_u + half_width
        local_us = [
            scan_left
            + (scan_right - scan_left) * point / (tangent_scan_points - 1)
            for point in range(tangent_scan_points)
        ]
        local_values = [evaluate_u(u) for u in local_us]
        local_sign_roots: list[RootEvidence] = []
        for point in range(tangent_scan_points - 1):
            left_value = local_values[point]
            right_value = local_values[point + 1]
            if left_value is None or right_value is None:
                continue
            if (left_value < 0.0) != (right_value < 0.0):
                root = bisect_interval(
                    point,
                    point + 1,
                    local_us,
                    local_values,
                    min(24, bisection_iterations),
                    "adaptive_local_bisection",
                )
                if root is not None:
                    local_sign_roots.append(root)
        if local_sign_roots:
            roots.extend(local_sign_roots)
            continue
        tangent_root = make_root(
            center_u,
            center_value,
            (scan_left, scan_right),
            "golden_flat_minimum",
            tangent=True,
            detail="constant_sign_local_minimum_or_tangent",
        )
        roots.append(tangent_root)

    roots = _cluster_roots(roots)
    for root in roots:
        root.in_authorized = _within_authorized(root.x, authorized_range)

    authorized_simple = [
        root for root in roots if root.in_authorized and not root.tangent
    ]
    authorized_tangents = [
        root for root in roots if root.in_authorized and root.tangent
    ]
    unresolved = [
        root
        for root in roots
        if root.in_authorized and root.residual is None
    ]

    result.roots = roots
    result.function_evaluations = counter.calls

    if result.failed_evaluations or result.nonfinite_evaluations:
        result.scan_complete = False
        result.reasons.append("nonfinite_or_failed_curve_evaluation")
    if budget_exhausted:
        result.reasons.append("evaluation_budget_exhausted")

    if unresolved or (budget_exhausted and not authorized_simple):
        result.status = INSUFFICIENT_EVIDENCE
        result.reasons.append("unresolved_candidate_or_scan_gap")
    elif authorized_tangents:
        result.status = TANGENT_EVIDENCE
        result.threshold = None
        result.reasons.append("tangent_or_even_multiplicity_contact_in_authorized_range")
    elif len(authorized_simple) >= 2:
        result.status = MULTIPLE_AUTHORIZED_ROOTS
        result.threshold = None
        result.reasons.append(
            f"{len(authorized_simple)}_distinct_authorized_crossings"
        )
    elif len(authorized_simple) == 1:
        confirmed = authorized_simple[0]
        if result.scan_complete and confirmed.residual is not None:
            result.status = CONFIRMED_UNIQUE
            result.threshold = confirmed.x
            result.reasons.append("exactly_one_robust_authorized_crossing")
            if len(roots) > 1:
                result.reasons.append("other_intersections_outside_authorized_range_or_merged")
        else:
            result.status = INSUFFICIENT_EVIDENCE
            result.reasons.append("confirmed_candidate_lacks_complete_scan_evidence")
    elif not result.scan_complete:
        result.status = INSUFFICIENT_EVIDENCE
        result.reasons.append("scan_gap_prevents_excluding_hidden_intersection")
    elif roots:
        result.status = NO_AUTHORIZED_ROOT
        result.reasons.append("intersections_found_but_none_in_authorized_range")
    else:
        result.status = NO_ROOT
        result.reasons.append("deterministic_scan_found_no_intersection")

    return result


def audit_batch(
    cases: list[tuple[str, CalibrationCurve, CalibrationRange, CalibrationRange | None]],
    **kwargs: Any,
) -> list[CalibrationAudit]:
    """Audit independent curves; one failure cannot stop adjacent curves."""
    reports: list[CalibrationAudit] = []
    for case_id, curve, calibration_range, authorized_range in cases:
        try:
            reports.append(
                audit_calibration_threshold(
                    curve,
                    calibration_range,
                    authorized_range,
                    case_id=case_id,
                    **kwargs,
                )
            )
        except Exception as exc:  # batch isolation is part of the contract
            reports.append(
                CalibrationAudit(
                    case_id=case_id,
                    status=INSUFFICIENT_EVIDENCE,
                    threshold=None,
                    calibration_range=[*calibration_range],
                    authorized_range=[*(authorized_range or calibration_range)],
                    reasons=[f"auditor_exception:{type(exc).__name__}:{exc}"],
                    warnings=["batch_item_failed_isolated"],
                )
            )
    return reports
