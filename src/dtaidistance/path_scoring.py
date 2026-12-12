# -*- coding: UTF-8 -*-
"""Scoring of aligned sample paths with sampling uncertainty intervals."""
from collections.abc import Mapping, Sequence
from math import sqrt
from typing import Any, Iterable, Iterator, NamedTuple, Optional, Tuple


STRICT = "strict"
LENIENT = "lenient"


class SampleInterval(NamedTuple):
    """A closed sample interval."""

    low: float
    high: float


class PointDifference(NamedTuple):
    """Point-level evidence for one aligned pair of samples."""

    index: int
    left: SampleInterval
    right: SampleInterval
    center_distance: float
    signed_gap: float

    @property
    def strict_distance(self) -> float:
        return self.center_distance

    @property
    def lenient_distance(self) -> float:
        return max(0.0, self.signed_gap)

    @property
    def overlaps(self) -> bool:
        return self.left.high > self.right.low and self.right.high > self.left.low

    @property
    def touches(self) -> bool:
        if self.signed_gap != 0.0:
            return False
        return not self.overlaps

    @property
    def separated(self) -> bool:
        return self.signed_gap > 0.0

    def distance(self, scoring: str = LENIENT) -> float:
        if scoring == STRICT:
            return self.strict_distance
        if scoring == LENIENT:
            return self.lenient_distance
        raise ValueError("scoring must be 'strict' or 'lenient'")


class ThresholdViolation:
    """A reported point whose selected point distance exceeds its threshold."""

    __slots__ = ("difference", "threshold", "excess")

    def __init__(self, difference: PointDifference, threshold: float, excess: float):
        self.difference = difference
        self.threshold = threshold
        self.excess = excess

    @property
    def index(self) -> int:
        return self.difference.index


class PathScore:
    """Aggregate evidence computed by streaming point differences."""

    __slots__ = (
        "scoring",
        "count",
        "total_distance",
        "sum_squared_distance",
        "maximum_distance",
        "violation_count",
        "violations",
    )

    def __init__(
        self,
        scoring: str,
        count: int,
        total_distance: float,
        sum_squared_distance: float,
        maximum_distance: float,
        violation_count: int = 0,
        violations: Iterable[ThresholdViolation] = (),
    ):
        self.scoring = scoring
        self.count = count
        self.total_distance = total_distance
        self.sum_squared_distance = sum_squared_distance
        self.maximum_distance = maximum_distance
        self.violations = tuple(violations)
        self.violation_count = violation_count

    @property
    def mean_distance(self) -> float:
        if self.count == 0:
            return 0.0
        return self.total_distance / self.count

    @property
    def rms_distance(self) -> float:
        if self.count == 0:
            return 0.0
        return sqrt(self.sum_squared_distance / self.count)

    @property
    def score(self) -> float:
        return self.rms_distance


def _as_interval(value: Any, position: str) -> SampleInterval:
    if isinstance(value, SampleInterval):
        interval = value
    elif isinstance(value, Mapping):
        low = value.get("low", value.get("min", value.get("lower")))
        high = value.get("high", value.get("max", value.get("upper")))
        interval = SampleInterval(float(low), float(high))
    elif hasattr(value, "low") and hasattr(value, "high"):
        interval = SampleInterval(float(value.low), float(value.high))
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        if len(value) == 1:
            endpoint = float(value[0])
            interval = SampleInterval(endpoint, endpoint)
        elif len(value) == 2:
            interval = SampleInterval(float(value[0]), float(value[1]))
        else:
            raise ValueError(f"{position} interval must contain exactly two endpoints")
    else:
        endpoint = float(value)
        interval = SampleInterval(endpoint, endpoint)
    if interval.low > interval.high:
        raise ValueError(f"{position} interval low cannot be greater than high")
    if interval.low != interval.low or interval.high != interval.high:
        raise ValueError(f"{position} interval cannot contain NaN")
    return interval


def _split_pair(pair: Any) -> Tuple[Any, Any]:
    if isinstance(pair, Mapping):
        if "left" in pair and "right" in pair:
            return pair["left"], pair["right"]
        if "reference" in pair and "candidate" in pair:
            return pair["reference"], pair["candidate"]
    if hasattr(pair, "left") and hasattr(pair, "right"):
        return pair.left, pair.right
    if (
        isinstance(pair, Sequence)
        and not isinstance(pair, (str, bytes))
        and len(pair) == 2
    ):
        return pair[0], pair[1]
    raise TypeError("each aligned pair must contain a left and right sample")


def iter_point_differences(aligned_samples: Iterable[Any]) -> Iterator[PointDifference]:
    """Yield one point-level difference at a time without retaining the path."""
    for index, pair in enumerate(aligned_samples):
        left_value, right_value = _split_pair(pair)
        left = _as_interval(left_value, "left sample")
        right = _as_interval(right_value, "right sample")
        left_center = (left.low + left.high) / 2.0
        right_center = (right.low + right.high) / 2.0
        signed_gap = max(left.low - right.high, right.low - left.high)
        yield PointDifference(
            index=index,
            left=left,
            right=right,
            center_distance=abs(left_center - right_center),
            signed_gap=signed_gap,
        )


def _validate_scoring(scoring: str) -> str:
    if scoring not in (STRICT, LENIENT):
        raise ValueError("scoring must be 'strict' or 'lenient'")
    return scoring


def _is_finite_threshold_stream(threshold: Any) -> bool:
    return (
        threshold is not None
        and not isinstance(threshold, (str, bytes))
        and isinstance(threshold, Iterable)
    )


def _threshold_stream(threshold: Any) -> Iterator[Optional[float]]:
    if threshold is None:
        while True:
            yield None
    if not _is_finite_threshold_stream(threshold):
        value = float(threshold)
        if value < 0.0:
            raise ValueError("threshold cannot be negative")
        while True:
            yield value
    for value in threshold:
        numeric_value = float(value)
        if numeric_value < 0.0:
            raise ValueError("threshold cannot be negative")
        yield numeric_value


_THRESHOLD_END = object()


def _next_threshold(stream: Iterator[Optional[float]], finite: bool) -> Optional[float]:
    try:
        return next(stream)
    except StopIteration:
        if finite:
            raise ValueError("threshold sequence is shorter than the aligned path")
        raise


def _check_threshold_length(
    thresholds: Iterator[Optional[float]], finite_thresholds: bool
) -> None:
    if finite_thresholds and next(thresholds, _THRESHOLD_END) is not _THRESHOLD_END:
        raise ValueError("threshold sequence is longer than the aligned path")


def _collect_differences(
    differences: Iterable[PointDifference],
    threshold: Any = None,
    scoring: str = LENIENT,
    include_violations: bool = False,
) -> Tuple[PathScore, Tuple[ThresholdViolation, ...]]:
    scoring = _validate_scoring(scoring)
    finite_thresholds = _is_finite_threshold_stream(threshold)
    thresholds = _threshold_stream(threshold)
    count = 0
    total_distance = 0.0
    sum_squared_distance = 0.0
    maximum_distance = 0.0
    violation_count = 0
    violations = []

    for difference in differences:
        point_threshold = _next_threshold(thresholds, finite_thresholds)
        distance = difference.distance(scoring)
        count += 1
        total_distance += distance
        sum_squared_distance += distance * distance
        maximum_distance = max(maximum_distance, distance)
        if point_threshold is not None and distance > point_threshold:
            violation_count += 1
            violation = ThresholdViolation(
                difference, point_threshold, distance - point_threshold
            )
            if include_violations:
                violations.append(violation)

    _check_threshold_length(thresholds, finite_thresholds)
    return PathScore(
        scoring=scoring,
        count=count,
        total_distance=total_distance,
        sum_squared_distance=sum_squared_distance,
        maximum_distance=maximum_distance,
        violation_count=violation_count,
        violations=violations,
    ), tuple(violations)


def score_differences(
    differences: Iterable[PointDifference],
    threshold: Any = None,
    scoring: str = LENIENT,
    include_violations: bool = False,
) -> PathScore:
    """Aggregate an existing stream of point-level differences."""
    score, _violations = _collect_differences(
        differences,
        threshold=threshold,
        scoring=scoring,
        include_violations=include_violations,
    )
    return score


def score_path(
    aligned_samples: Iterable[Any],
    threshold: Any = None,
    scoring: str = LENIENT,
    include_violations: bool = False,
) -> PathScore:
    """Compute the full-path score and optionally retain only threshold violations."""
    return score_differences(
        iter_point_differences(aligned_samples),
        threshold=threshold,
        scoring=scoring,
        include_violations=include_violations,
    )


def analyze_path(
    aligned_samples: Iterable[Any],
    threshold: Any = None,
    scoring: str = LENIENT,
    include_violations: bool = True,
) -> Tuple[PathScore, Tuple[ThresholdViolation, ...]]:
    """Return full-path aggregation and local evidence from one streaming pass."""
    return _collect_differences(
        iter_point_differences(aligned_samples),
        threshold=threshold,
        scoring=scoring,
        include_violations=include_violations,
    )


def violations_from_differences(
    differences: Iterable[PointDifference],
    threshold: Any,
    scoring: str = LENIENT,
) -> Tuple[ThresholdViolation, ...]:
    """Collect over-threshold evidence from an existing point-difference stream."""
    scoring = _validate_scoring(scoring)
    if threshold is None:
        raise ValueError("threshold is required for local threshold reporting")
    score, violations = _collect_differences(
        differences,
        threshold=threshold,
        scoring=scoring,
        include_violations=True,
    )
    if score.count == 0:
        raise ValueError("cannot report violations for an empty aligned path")
    return violations


def list_threshold_violations(
    aligned_samples: Iterable[Any],
    threshold: Any,
    scoring: str = LENIENT,
) -> Tuple[ThresholdViolation, ...]:
    """List local points exceeding a scalar or point-specific threshold."""
    return violations_from_differences(
        iter_point_differences(aligned_samples),
        threshold=threshold,
        scoring=scoring,
    )


def strict_path_score(
    aligned_samples: Iterable[Any],
    threshold: Any = None,
    include_violations: bool = False,
) -> PathScore:
    """Compute the legacy center-point strict score."""
    return score_path(
        aligned_samples,
        threshold=threshold,
        scoring=STRICT,
        include_violations=include_violations,
    )


def lenient_path_score(
    aligned_samples: Iterable[Any],
    threshold: Any = None,
    include_violations: bool = False,
) -> PathScore:
    """Compute the unified uncertainty-aware lenient score."""
    return score_path(
        aligned_samples,
        threshold=threshold,
        scoring=LENIENT,
        include_violations=include_violations,
    )


def strict_threshold_violations(
    aligned_samples: Iterable[Any], threshold: Any
) -> Tuple[ThresholdViolation, ...]:
    """List local threshold violations using center-point distance."""
    return list_threshold_violations(
        aligned_samples, threshold=threshold, scoring=STRICT
    )


def lenient_threshold_violations(
    aligned_samples: Iterable[Any], threshold: Any
) -> Tuple[ThresholdViolation, ...]:
    """List local threshold violations using interval-gap distance."""
    return list_threshold_violations(
        aligned_samples, threshold=threshold, scoring=LENIENT
    )


full_path_score = score_path
local_threshold_violations = list_threshold_violations
full_path_difference = score_path
local_threshold_statistics = list_threshold_violations
