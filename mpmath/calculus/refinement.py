"""Order-stable and dependency-aware refinement certificates.

This module compares two risk-score estimates observed on the same ordered
measurement grid. A paired comparison retains the covariance induced by
shared observations: it forms left minus right at each common point before
estimating uncertainty. Independent measurements are handled by separate
moment estimates and a Welch standard error; no covariance is assumed.

The audit uses at most MAX_EVALUATION_LEVELS dyadic grid widths. Each grid
level produces an ordinary confidence interval over the grid cells. The
final certificate takes the conservative envelope over all grid levels and
requested record orders. A difference is automatically certified only when
that complete envelope is strictly on one side of the threshold and the
order/level decisions agree. Every other case remains pending.
"""

from __future__ import annotations

import hashlib
import json
import math
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any


__all__ = [
    "DEFAULT_GRID_WIDTHS",
    "MAX_EVALUATION_LEVELS",
    "RefinementCertificate",
    "RefinementDecision",
    "LevelEvidence",
    "OrderEvidence",
    "certify_independent_difference",
    "certify_paired_difference",
    "certify_refinement_difference",
    "student_t_critical",
]


MAX_EVALUATION_LEVELS = 6
DEFAULT_GRID_WIDTHS: tuple[int, ...] = (32, 16, 8, 4, 2, 1)
DEFAULT_CONFIDENCE = 0.95

_T_CRITICAL_TABLES: dict[float, tuple[tuple[float, float], ...]] = {
    0.90: (
        (1.0, 6.314),
        (2.0, 2.920),
        (3.0, 2.353),
        (4.0, 2.132),
        (5.0, 2.015),
        (6.0, 1.943),
        (7.0, 1.895),
        (8.0, 1.860),
        (9.0, 1.833),
        (10.0, 1.812),
        (15.0, 1.753),
        (20.0, 1.725),
        (30.0, 1.697),
        (40.0, 1.684),
        (60.0, 1.671),
        (120.0, 1.658),
    ),
    0.95: (
        (1.0, 12.706),
        (2.0, 4.303),
        (3.0, 3.182),
        (4.0, 2.776),
        (5.0, 2.571),
        (6.0, 2.447),
        (7.0, 2.365),
        (8.0, 2.306),
        (9.0, 2.262),
        (10.0, 2.228),
        (11.0, 2.201),
        (12.0, 2.179),
        (13.0, 2.160),
        (14.0, 2.145),
        (15.0, 2.131),
        (16.0, 2.120),
        (17.0, 2.110),
        (18.0, 2.101),
        (19.0, 2.093),
        (20.0, 2.086),
        (21.0, 2.080),
        (22.0, 2.074),
        (23.0, 2.069),
        (24.0, 2.064),
        (25.0, 2.060),
        (26.0, 2.056),
        (27.0, 2.052),
        (28.0, 2.048),
        (29.0, 2.045),
        (30.0, 2.042),
        (40.0, 2.021),
        (60.0, 2.000),
        (120.0, 1.980),
    ),
    0.99: (
        (1.0, 63.657),
        (2.0, 9.925),
        (3.0, 5.841),
        (4.0, 4.604),
        (5.0, 4.032),
        (6.0, 3.707),
        (7.0, 3.499),
        (8.0, 3.355),
        (9.0, 3.250),
        (10.0, 3.169),
        (15.0, 2.947),
        (20.0, 2.845),
        (30.0, 2.750),
        (40.0, 2.704),
        (60.0, 2.660),
        (120.0, 2.617),
    ),
}


class RefinementDecision(str, Enum):
    """Audit decision for a refined risk-score difference."""

    CONFIRMED_ABOVE = "confirmed_above"
    CONFIRMED_BELOW = "confirmed_below"
    PENDING = "pending"

    @property
    def certified(self) -> bool:
        return self is not RefinementDecision.PENDING


@dataclass(frozen=True, slots=True)
class LevelEvidence:
    """One grid level's point estimate and conservative interval."""

    level: int
    width: int
    order: str
    sample_count: int
    grid_cells: int
    estimate: float
    standard_error: float
    critical_value: float
    confidence_margin: float
    sampling_lower: float
    sampling_upper: float
    discretization_margin: float
    lower: float
    upper: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "width": self.width,
            "order": self.order,
            "sample_count": self.sample_count,
            "grid_cells": self.grid_cells,
            "estimate": self.estimate,
            "standard_error": self.standard_error,
            "critical_value": self.critical_value,
            "confidence_margin": self.confidence_margin,
            "sampling_interval": [self.sampling_lower, self.sampling_upper],
            "discretization_margin": self.discretization_margin,
            "interval": [self.lower, self.upper],
        }


@dataclass(frozen=True, slots=True)
class OrderEvidence:
    """All grid levels evaluated in one record order."""

    order: str
    levels: tuple[LevelEvidence, ...]
    lower: float
    upper: float
    decision: RefinementDecision
    fingerprint: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "interval": [self.lower, self.upper],
            "decision": self.decision.value,
            "fingerprint": self.fingerprint,
            "levels": [level.as_dict() for level in self.levels],
        }


@dataclass(frozen=True, slots=True)
class RefinementCertificate:
    """Complete multi-level, multi-order difference certificate."""

    decision: RefinementDecision
    threshold: float
    confidence: float
    dependence: str
    canonical_difference: float
    interval: tuple[float, float]
    sampling_interval: tuple[float, float]
    discretization_margin: float
    levels: tuple[LevelEvidence, ...]
    orders: tuple[OrderEvidence, ...]
    consistent: bool
    reasons: tuple[str, ...]
    fingerprint: str

    @property
    def evaluation_levels(self) -> int:
        return len(self.levels)

    @property
    def certified(self) -> bool:
        return self.decision.certified

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "threshold": self.threshold,
            "confidence": self.confidence,
            "dependence": self.dependence,
            "canonical_difference": self.canonical_difference,
            "interval": list(self.interval),
            "sampling_interval": list(self.sampling_interval),
            "discretization_margin": self.discretization_margin,
            "evaluation_levels": self.evaluation_levels,
            "consistent": self.consistent,
            "reasons": list(self.reasons),
            "fingerprint": self.fingerprint,
            "levels": [level.as_dict() for level in self.levels],
            "orders": [order.as_dict() for order in self.orders],
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.as_dict(), ensure_ascii=False, indent=indent)


@dataclass(frozen=True, slots=True)
class _GridSummary:
    estimate: float
    cells: int
    variance: float
    standard_error: float
    critical_value: float
    margin: float


class _GridStatistics:
    __slots__ = ("width", "records", "total", "block_sum", "block_count", "cells", "mean", "m2")

    def __init__(self, width: int) -> None:
        self.width = width
        self.records = 0
        self.total = 0.0
        self.block_sum = 0.0
        self.block_count = 0
        self.cells = 0
        self.mean = 0.0
        self.m2 = 0.0

    def add(self, value: float) -> None:
        self.records += 1
        self.total += value
        self.block_sum += value
        self.block_count += 1
        if self.block_count == self.width:
            self._close_block()

    def _close_block(self) -> None:
        cell_mean = self.block_sum / self.block_count
        self.cells += 1
        delta = cell_mean - self.mean
        self.mean += delta / self.cells
        self.m2 += delta * (cell_mean - self.mean)
        self.block_sum = 0.0
        self.block_count = 0

    def finish(self, confidence: float) -> _GridSummary:
        if self.block_count:
            self._close_block()
        estimate = self.total / self.records
        if self.cells < 2:
            return _GridSummary(estimate, self.cells, math.inf, math.inf, math.inf, math.inf)
        variance = max(0.0, self.m2 / (self.cells - 1))
        standard_error = math.sqrt(variance / self.cells)
        critical = student_t_critical(confidence, float(self.cells - 1))
        margin = critical * standard_error
        return _GridSummary(estimate, self.cells, variance, standard_error, critical, margin)


def student_t_critical(confidence: float, degrees_of_freedom: float) -> float:
    """Return a conservative ordinary two-sided Student-t critical value."""

    probability = float(confidence)
    df = float(degrees_of_freedom)
    if not 0.0 < probability < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    if not math.isfinite(df) or df <= 0.0:
        return math.inf

    table = _T_CRITICAL_TABLES.get(probability)
    if table is None:
        z = statistics.NormalDist().inv_cdf((1.0 + probability) / 2.0)
        return z * (1.0 + (z * z + 1.0) / (4.0 * df))

    if df <= table[0][0]:
        return table[0][1] + 0.001
    for (df_left, value_left), (df_right, value_right) in zip(table, table[1:]):
        if df_left <= df <= df_right:
            fraction = (df - df_left) / (df_right - df_left)
            interpolated = value_left + fraction * (value_right - value_left)
            return interpolated + 0.001
    return table[-1][1] + 0.001


def _as_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        result = float(value)
    else:
        try:
            result = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise TypeError(f"{name} must be numeric, got {type(value).__name__}") from exc
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite")
    return result


def _fingerprint(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _decision_for_interval(lower: float, upper: float, threshold: float) -> RefinementDecision:
    if not (math.isfinite(lower) and math.isfinite(upper)):
        return RefinementDecision.PENDING
    if lower > threshold:
        return RefinementDecision.CONFIRMED_ABOVE
    if upper < threshold:
        return RefinementDecision.CONFIRMED_BELOW
    return RefinementDecision.PENDING


def _outward_interval(lower: float, upper: float) -> tuple[float, float]:
    if math.isfinite(lower):
        lower = math.nextafter(lower, -math.inf)
    if math.isfinite(upper):
        upper = math.nextafter(upper, math.inf)
    return lower, upper


def _normalize_widths(length: int, max_levels: int, grid_widths: Sequence[int] | None) -> tuple[int, ...]:
    if isinstance(max_levels, bool) or not isinstance(max_levels, int):
        raise TypeError("max_levels must be an integer")
    if not 1 <= max_levels <= MAX_EVALUATION_LEVELS:
        raise ValueError(f"max_levels must be between 1 and {MAX_EVALUATION_LEVELS}")

    if grid_widths is None:
        widths: list[int] = []
        width = 1
        while len(widths) < max_levels and width <= length:
            widths.append(width)
            width *= 2
        if not widths:
            widths = [1]
        return tuple(reversed(widths))

    normalized = tuple(int(width) for width in grid_widths)
    if not normalized or any(width <= 0 for width in normalized):
        raise ValueError("grid_widths must contain positive integers")
    if len(normalized) > max_levels:
        raise ValueError(f"at most {max_levels} grid levels are allowed")
    return normalized


def _normalize_margins(grid_margins: Any, widths: Sequence[int]) -> tuple[float, ...]:
    if grid_margins is None:
        return tuple(0.0 for _ in widths)
    if isinstance(grid_margins, Mapping):
        margins = []
        for index, width in enumerate(widths):
            if width in grid_margins:
                margin = grid_margins[width]
            elif index in grid_margins:
                margin = grid_margins[index]
            else:
                margin = 0.0
            margins.append(_as_float(margin, "grid_margins"))
        return tuple(margins)
    if isinstance(grid_margins, Sequence) and not isinstance(grid_margins, (str, bytes)):
        if len(grid_margins) != len(widths):
            raise ValueError("grid_margins sequence must match grid_widths")
        return tuple(_as_float(value, "grid_margins") for value in grid_margins)
    margin = _as_float(grid_margins, "grid_margins")
    return tuple(margin for _ in widths)


def _ordered_values(sequence: Sequence[Any], order: str) -> Any:
    if order == "reverse":
        return reversed(sequence)
    return iter(sequence)


def _paired_deltas(order: str, pairs: Sequence[tuple[Any, Any]] | None, left: Sequence[Any] | None, right: Sequence[Any] | None) -> Any:
    if pairs is not None:
        for pair in _ordered_values(pairs, order):
            yield _as_float(pair[0], "left score") - _as_float(pair[1], "right score")
        return
    assert left is not None and right is not None
    for left_value, right_value in zip(_ordered_values(left, order), _ordered_values(right, order)):
        yield (_as_float(left_value, "left score") - _as_float(right_value, "right score"))


def _make_level(level: int, width: int, order: str, sample_count: int, summary: _GridSummary, margin: float) -> LevelEvidence:
    if math.isfinite(summary.margin):
        sampling_lower = summary.estimate - summary.margin
        sampling_upper = summary.estimate + summary.margin
        lower = sampling_lower - margin
        upper = sampling_upper + margin
    else:
        sampling_lower = -math.inf
        sampling_upper = math.inf
        lower = -math.inf
        upper = math.inf
    lower, upper = _outward_interval(lower, upper)
    return LevelEvidence(
        level=level,
        width=width,
        order=order,
        sample_count=sample_count,
        grid_cells=summary.cells,
        estimate=summary.estimate,
        standard_error=summary.standard_error,
        critical_value=summary.critical_value,
        confidence_margin=summary.margin,
        sampling_lower=sampling_lower,
        sampling_upper=sampling_upper,
        discretization_margin=margin,
        lower=lower,
        upper=upper,
    )


def _order_evidence(order: str, levels: Sequence[LevelEvidence], threshold: float) -> OrderEvidence:
    lower = min(level.lower for level in levels)
    upper = max(level.upper for level in levels)
    decision = _decision_for_interval(lower, upper, threshold)
    fingerprint = _fingerprint({
        "order": order,
        "interval": [lower, upper],
        "decision": decision.value,
        "levels": [(level.width, level.lower, level.upper) for level in levels],
    })
    return OrderEvidence(order, tuple(levels), lower, upper, decision, fingerprint)


def _evaluate_paired_order(
    order: str, pairs: Sequence[tuple[Any, Any]] | None, left: Sequence[Any] | None, right: Sequence[Any] | None, widths: Sequence[int], confidence: float, margins: Sequence[float], threshold: float
) -> OrderEvidence:
    statistics = [_GridStatistics(width) for width in widths]
    sample_count = 0
    for delta in _paired_deltas(order, pairs, left, right):
        sample_count += 1
        for statistic in statistics:
            statistic.add(delta)
    if sample_count == 0:
        raise ValueError("observation sequence must not be empty")
    summaries = [statistic.finish(confidence) for statistic in statistics]
    levels = [_make_level(index, width, order, sample_count, summary, margins[index]) for index, (width, summary) in enumerate(zip(widths, summaries))]
    return _order_evidence(order, levels, threshold)


def _evaluate_independent_order(order: str, left: Sequence[Any], right: Sequence[Any], widths: Sequence[int], confidence: float, margins: Sequence[float], threshold: float) -> OrderEvidence:
    left_statistics = [_GridStatistics(width) for width in widths]
    right_statistics = [_GridStatistics(width) for width in widths]
    left_count = 0
    right_count = 0

    for value in _ordered_values(left, order):
        numeric = _as_float(value, "left score")
        left_count += 1
        for statistic in left_statistics:
            statistic.add(numeric)
    for value in _ordered_values(right, order):
        numeric = _as_float(value, "right score")
        right_count += 1
        for statistic in right_statistics:
            statistic.add(numeric)
    if left_count == 0 or right_count == 0:
        raise ValueError("observation sequences must not be empty")

    left_summaries = [statistic.finish(confidence) for statistic in left_statistics]
    right_summaries = [statistic.finish(confidence) for statistic in right_statistics]
    levels: list[LevelEvidence] = []
    for index, width in enumerate(widths):
        left_summary = left_summaries[index]
        right_summary = right_summaries[index]
        estimate = left_summary.estimate - right_summary.estimate
        if left_summary.cells < 2 or right_summary.cells < 2:
            summary = _GridSummary(estimate, min(left_summary.cells, right_summary.cells), math.inf, math.inf, math.inf, math.inf)
        else:
            left_term = left_summary.variance / left_summary.cells
            right_term = right_summary.variance / right_summary.cells
            standard_error = math.sqrt(left_term + right_term)
            denominator = left_term**2 / (left_summary.cells - 1) + right_term**2 / (right_summary.cells - 1)
            if denominator == 0.0:
                degrees = float(min(left_summary.cells, right_summary.cells) - 1)
            else:
                degrees = (left_term + right_term) ** 2 / denominator
            critical = student_t_critical(confidence, degrees)
            summary = _GridSummary(estimate, min(left_summary.cells, right_summary.cells), math.inf, standard_error, critical, critical * standard_error)
        level = _make_level(index, width, order, left_count + right_count, summary, margins[index])
        levels.append(level)
    return _order_evidence(order, levels, threshold)


def certify_refinement_difference(
    left: Sequence[Any] | Sequence[tuple[Any, Any]] | None = None,
    right: Sequence[Any] | None = None,
    *,
    paired: bool = True,
    threshold: Any = 0.0,
    confidence: Any = DEFAULT_CONFIDENCE,
    max_levels: int = MAX_EVALUATION_LEVELS,
    grid_widths: Sequence[int] | None = None,
    check_orders: Sequence[str] = ("forward", "reverse"),
    grid_margins: Any = None,
    stability_tolerance: float = 1e-10,
) -> RefinementCertificate:
    """Certify a two-score difference across grid levels and record orders.

    With paired=True, left is either a sequence of (left, right) observation
    pairs or, when right is supplied, two aligned sequences. Shared
    observations are retained by subtracting aligned values before estimating
    uncertainty. With paired=False, left and right are independent measurement
    sequences and their covariance is not used.
    """

    cutoff = _as_float(threshold, "threshold")
    probability = _as_float(confidence, "confidence")
    if not 0.0 < probability < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    tolerance = _as_float(stability_tolerance, "stability_tolerance")
    if tolerance < 0.0:
        raise ValueError("stability_tolerance must be nonnegative")

    orders = tuple(check_orders)
    if not orders or any(order not in ("forward", "reverse") for order in orders):
        raise ValueError("check_orders must contain only forward and/or reverse")

    pair_source: Sequence[tuple[Any, Any]] | None = None
    left_source: Sequence[Any] | None = None
    right_source: Sequence[Any] | None = None

    if paired:
        if right is None:
            if left is None or not isinstance(left, Sequence):
                raise TypeError("paired comparison requires pairs or aligned sequences")
            pair_source = left
            length = len(pair_source)
        else:
            if left is None or not isinstance(left, Sequence) or not isinstance(right, Sequence):
                raise TypeError("paired comparison requires two sequences")
            if len(left) != len(right):
                raise ValueError("aligned paired sequences must have the same length")
            left_source = left
            right_source = right
            length = len(left)
    else:
        if left is None or right is None or not isinstance(left, Sequence) or not isinstance(right, Sequence):
            raise TypeError("independent comparison requires two sequences")
        left_source = left
        right_source = right
        length = min(len(left), len(right))

    widths = _normalize_widths(length, max_levels, grid_widths)
    margins = _normalize_margins(grid_margins, widths)

    order_evidence: list[OrderEvidence] = []
    for order in orders:
        if paired:
            evidence = _evaluate_paired_order(
                order,
                pair_source,
                left_source,
                right_source,
                widths,
                probability,
                margins,
                cutoff,
            )
        else:
            evidence = _evaluate_independent_order(
                order,
                left_source,
                right_source,
                widths,
                probability,
                margins,
                cutoff,
            )
        order_evidence.append(evidence)

    canonical_order = order_evidence[0]
    canonical_level = next(
        (level for level in canonical_order.levels if level.width == 1),
        canonical_order.levels[-1],
    )
    all_levels = tuple(level for order_evidence in order_evidence for level in order_evidence.levels)

    global_lower = min(order.lower for order in order_evidence)
    global_upper = max(order.upper for order in order_evidence)
    sampling_lower = min(level.sampling_lower for level in all_levels)
    sampling_upper = max(level.sampling_upper for level in all_levels)
    discretization_margin = max(level.discretization_margin for level in all_levels)

    decision = _decision_for_interval(global_lower, global_upper, cutoff)
    reasons: list[str] = []

    order_decisions = {order.decision for order in order_evidence}
    if len(order_decisions) != 1:
        reasons.append("record_order_decision_mismatch")

    estimate_drift = max(abs(level.estimate - canonical_level.estimate) for level in all_levels)
    drift_scale = max(1.0, abs(canonical_level.estimate), abs(cutoff))
    if estimate_drift > tolerance * drift_scale:
        reasons.append("estimate_drift_across_grid_or_order")

    if any(not math.isfinite(level.lower) or not math.isfinite(level.upper) for level in all_levels):
        reasons.append("insufficient_grid_cells_for_confidence_interval")

    consistent = not reasons
    if reasons:
        decision = RefinementDecision.PENDING
    elif decision == RefinementDecision.PENDING:
        reasons.append("conservative_envelope_crosses_threshold")

    fingerprint = _fingerprint({
        "decision": decision.value,
        "threshold": cutoff,
        "confidence": probability,
        "dependence": "paired" if paired else "independent",
        "canonical_difference": canonical_level.estimate,
        "interval": [global_lower, global_upper],
        "orders": [order.fingerprint for order in order_evidence],
        "levels": [(level.order, level.width, level.lower, level.upper) for level in canonical_order.levels],
    })

    return RefinementCertificate(
        decision=decision,
        threshold=cutoff,
        confidence=probability,
        dependence="paired" if paired else "independent",
        canonical_difference=canonical_level.estimate,
        interval=(global_lower, global_upper),
        sampling_interval=(sampling_lower, sampling_upper),
        discretization_margin=discretization_margin,
        levels=canonical_order.levels,
        orders=tuple(order_evidence),
        consistent=consistent,
        reasons=tuple(reasons),
        fingerprint=fingerprint,
    )


def certify_paired_difference(pairs: Sequence[tuple[Any, Any]], **kwargs: Any) -> RefinementCertificate:
    """Certify an aligned sequence of (left_score, right_score) pairs."""

    kwargs["paired"] = True
    return certify_refinement_difference(pairs, None, **kwargs)


def certify_independent_difference(left: Sequence[Any], right: Sequence[Any], **kwargs: Any) -> RefinementCertificate:
    """Certify a difference between two independent measurement sequences."""

    kwargs["paired"] = False
    return certify_refinement_difference(left, right, **kwargs)
