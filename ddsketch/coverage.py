"""Coverage-aware aggregation for versioned offline shard summaries.

A count-only merge answers how many observations were received.  It cannot
answer whether those observations cover the original sample range, whether a
late full shard replaced an earlier partial copy, or whether overlapping
revisions describe the same material.  This module keeps a compact interval
ledger alongside ordinary :class:`BaseDDSketch` contributions and produces
segment reports with explicit coverage gaps and credible intervals.
"""

import copy
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import NamedTuple
from typing import Optional
from typing import Sequence
from typing import Tuple

from .ddsketch import BaseDDSketch

DEFAULT_SEGMENT = "default"


class CoverageError(ValueError):
    """Base class for coverage ledger errors."""


class CoverageCompatibilityError(CoverageError):
    """Raised when summaries use incompatible quantile mappings."""


class CoverageStatus(object):
    EMPTY = "empty"
    COMPLETE = "complete"
    PARTIAL = "partial"
    OVERLAPPING = "overlapping"


class RangeInterval(object):
    """A half-open coordinate interval ``[start, end)``."""

    __slots__ = ("start", "end")

    def __init__(self, start: float, end: float) -> None:
        start_value = float(start)
        end_value = float(end)
        if not (start_value == start_value and end_value == end_value):
            raise CoverageError("coverage interval endpoints must be finite")
        if end_value <= start_value:
            raise CoverageError(
                "coverage interval must have a positive length, got %r"
                % ((start, end),)
            )
        self.start = start_value
        self.end = end_value

    def __repr__(self) -> str:
        return "RangeInterval(%r, %r)" % (self.start, self.end)

    def __eq__(self, other: Any) -> bool:
        return (
            isinstance(other, RangeInterval)
            and self.start == other.start
            and self.end == other.end
        )

    def __hash__(self) -> int:
        return hash((self.start, self.end))

    @property
    def length(self) -> float:
        return self.end - self.start

    def contains(self, value: float) -> bool:
        return self.start <= value < self.end

    def overlaps(self, other: "RangeInterval") -> bool:
        return self.start < other.end and other.start < self.end

    def intersection(self, other: "RangeInterval") -> Optional["RangeInterval"]:
        start = max(self.start, other.start)
        end = min(self.end, other.end)
        if start < end:
            return RangeInterval(start, end)
        return None


class RangeOverlap(NamedTuple):
    left_id: str
    right_id: str
    interval: RangeInterval


class CoverageTile(NamedTuple):
    interval: RangeInterval
    owner_count: int
    owner_ids: Tuple[str, ...]


class ShardContribution(NamedTuple):
    segment: str
    contribution_id: str
    shard_id: str
    revision: Any
    interval: RangeInterval
    sketch: BaseDDSketch
    material_id: Optional[str]
    declared_range: Optional[RangeInterval]
    complete: bool
    priority: int


def as_interval(value: Any) -> RangeInterval:
    if isinstance(value, RangeInterval):
        return value
    if isinstance(value, (tuple, list)) and len(value) == 2:
        return RangeInterval(value[0], value[1])
    raise TypeError("coverage range must be a RangeInterval or a (start, end) pair")


def merge_intervals(intervals: Iterable[RangeInterval]) -> Tuple[RangeInterval, ...]:
    ordered = sorted(intervals, key=lambda interval: (interval.start, interval.end))
    merged: List[RangeInterval] = []
    for interval in ordered:
        if not merged or interval.start > merged[-1].end:
            merged.append(interval)
        elif interval.end > merged[-1].end:
            merged[-1] = RangeInterval(merged[-1].start, interval.end)
    return tuple(merged)


def complement_intervals(
    covered: Sequence[RangeInterval], bounds: RangeInterval
) -> Tuple[RangeInterval, ...]:
    inside: List[RangeInterval] = []
    for interval in covered:
        intersection = interval.intersection(bounds)
        if intersection is not None:
            inside.append(intersection)
    merged = merge_intervals(inside)
    gaps: List[RangeInterval] = []
    cursor = bounds.start
    for interval in merged:
        if interval.start > cursor:
            gaps.append(RangeInterval(cursor, interval.start))
        cursor = max(cursor, interval.end)
    if cursor < bounds.end:
        gaps.append(RangeInterval(cursor, bounds.end))
    return tuple(gaps)


def find_overlaps(
    contributions: Sequence[ShardContribution],
) -> Tuple[RangeOverlap, ...]:
    overlaps: List[RangeOverlap] = []
    for index, left in enumerate(contributions):
        for right in contributions[index + 1 :]:
            intersection = left.interval.intersection(right.interval)
            if intersection is not None:
                overlaps.append(
                    RangeOverlap(
                        left.contribution_id, right.contribution_id, intersection
                    )
                )
    return tuple(overlaps)


def coverage_tiles(
    intervals: Sequence[RangeInterval], owner_ids: Sequence[str]
) -> Tuple[CoverageTile, ...]:
    points = sorted(
        {point for interval in intervals for point in (interval.start, interval.end)}
    )
    tiles: List[CoverageTile] = []
    for start, end in zip(points, points[1:]):
        midpoint = (start + end) / 2.0
        owners = tuple(
            owner_id
            for interval, owner_id in zip(intervals, owner_ids)
            if interval.contains(midpoint)
        )
        if owners:
            tiles.append(CoverageTile(RangeInterval(start, end), len(owners), owners))
    return tuple(tiles)


def mapping_fingerprint(sketch: BaseDDSketch) -> Tuple[Any, ...]:
    mapping = sketch._mapping
    return (
        type(mapping).__module__,
        type(mapping).__name__,
        mapping.gamma,
        mapping._offset,
    )


def _version_key(revision: Any) -> Optional[Tuple[int, Any]]:
    if isinstance(revision, bool):
        return (0, float(revision))
    if isinstance(revision, (int, float)):
        return (0, float(revision))
    if isinstance(revision, str):
        return (1, revision)


def _version_less(left: Any, right: Any) -> bool:
    if left is None or right is None:
        return False
    left_key = _version_key(left)
    right_key = _version_key(right)
    if left_key is None or right_key is None or left_key[0] != right_key[0]:
        return False
    return left_key[1] < right_key[1]


def interval_dict(interval: Optional[RangeInterval]) -> Optional[Dict[str, float]]:
    if interval is None:
        return None
    return {"start": interval.start, "end": interval.end}


class CoverageReport(object):
    """Immutable-ish coverage and quantile evidence for one reporting segment."""

    def __init__(
        self,
        segment: str,
        expected_range: Optional[RangeInterval],
        contributions: Sequence[ShardContribution],
        sketch: Optional[BaseDDSketch],
    ) -> None:
        self.segment = segment
        self.expected_range = expected_range
        self.contributions = tuple(contributions)
        self._sketch = sketch
        self.count = float(sketch.count) if sketch is not None else 0.0

        intervals = [contribution.interval for contribution in self.contributions]
        owner_ids = [
            contribution.contribution_id for contribution in self.contributions
        ]
        self.covered_ranges = merge_intervals(intervals)
        self.gaps = (
            complement_intervals(self.covered_ranges, expected_range)
            if expected_range is not None
            else ()
        )
        self.overlaps = find_overlaps(self.contributions)
        tiles = coverage_tiles(intervals, owner_ids)
        unambiguous = [tile.interval for tile in tiles if tile.owner_count == 1]
        self.credible_ranges = merge_intervals(unambiguous)

        self.reasons: List[str] = []
        if not self.contributions:
            self.status = CoverageStatus.EMPTY
            self.reasons.append("no_contributions")
        elif self.overlaps:
            self.status = CoverageStatus.OVERLAPPING
            self.reasons.append("overlapping_ranges")
            if self.gaps:
                self.reasons.append("coverage_gaps")
                self.status = CoverageStatus.PARTIAL
        elif self.gaps:
            self.status = CoverageStatus.PARTIAL
            self.reasons.append("coverage_gaps")
        else:
            self.status = CoverageStatus.COMPLETE

        self.publishable = self.status == CoverageStatus.COMPLETE

    @property
    def sketch(self) -> Optional[BaseDDSketch]:
        return self._sketch

    def quantile(self, quantile: float) -> Optional[float]:
        if self._sketch is None:
            return None
        return self._sketch.get_quantile_value(quantile)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "segment": self.segment,
            "status": self.status,
            "publishable": self.publishable,
            "count": self.count,
            "expected_range": interval_dict(self.expected_range),
            "covered_ranges": [interval_dict(item) for item in self.covered_ranges],
            "gaps": [interval_dict(item) for item in self.gaps],
            "credible_ranges": [interval_dict(item) for item in self.credible_ranges],
            "overlaps": [
                {
                    "left": overlap.left_id,
                    "right": overlap.right_id,
                    "range": interval_dict(overlap.interval),
                }
                for overlap in self.overlaps
            ],
            "reasons": list(self.reasons),
            "contributions": [
                {
                    "id": contribution.contribution_id,
                    "shard_id": contribution.shard_id,
                    "revision": contribution.revision,
                    "range": interval_dict(contribution.interval),
                    "declared_range": interval_dict(contribution.declared_range),
                    "complete": contribution.complete,
                    "material_id": contribution.material_id,
                    "priority": contribution.priority,
                }
                for contribution in self.contributions
            ],
        }


class _SegmentState(object):
    __slots__ = (
        "expected_range",
        "contributions",
        "seen_ids",
        "report",
        "dirty",
        "complete_versions",
    )

    def __init__(self, expected_range: Optional[RangeInterval]) -> None:
        self.expected_range = expected_range
        self.contributions: Dict[str, ShardContribution] = {}
        self.seen_ids: set = set()
        self.report: Optional[CoverageReport] = None
        self.dirty = True
        self.complete_versions: Dict[str, Any] = {}


class CoverageBatch(object):
    """Collect versioned shard summaries and reconcile range coverage.

    Each segment is independent: a gap or overlap in one segment does not
    prevent another segment from producing a report.
    """

    def __init__(self, expected_ranges: Optional[Dict[str, Any]] = None) -> None:
        self._segments: Dict[str, _SegmentState] = {}
        self._expected_ranges = {
            segment: as_interval(expected_range)
            for segment, expected_range in (expected_ranges or {}).items()
        }

    def set_expected_range(self, segment: str, expected_range: Any) -> None:
        state = self._state(segment)
        state.expected_range = as_interval(expected_range)
        state.dirty = True
        state.report = None

    def submit(
        self,
        segment: str,
        shard_id: str,
        range: Any,
        sketch: BaseDDSketch,
        revision: Any = None,
        material_id: Optional[str] = None,
        declared_range: Any = None,
        complete: bool = False,
        replaces: Optional[Iterable[str]] = None,
        priority: int = 0,
    ) -> CoverageReport:
        if not isinstance(sketch, BaseDDSketch):
            raise TypeError("sketch must be a ddsketch BaseDDSketch instance")

        state = self._state(segment)
        interval = as_interval(range)
        declared = as_interval(declared_range) if declared_range is not None else None
        contribution_id = (
            str(material_id) if material_id is not None else f"{shard_id}:{revision}"
        )

        if contribution_id in state.seen_ids:
            return self.report(segment)

        if (
            revision is not None
            and shard_id in state.complete_versions
            and _version_less(revision, state.complete_versions[shard_id])
        ):
            return self.report(segment)

        contribution = ShardContribution(
            segment=segment,
            contribution_id=contribution_id,
            shard_id=str(shard_id),
            revision=revision,
            interval=interval,
            sketch=sketch,
            material_id=material_id,
            declared_range=declared,
            complete=bool(complete),
            priority=int(priority),
        )

        if complete:
            for old_id, old_contribution in list(state.contributions.items()):
                if old_contribution.shard_id == contribution.shard_id:
                    del state.contributions[old_id]
            if revision is not None:
                state.complete_versions[contribution.shard_id] = revision

        for old_id in replaces or ():
            old_id = str(old_id)
            if old_id in state.contributions:
                del state.contributions[old_id]

        state.contributions[contribution_id] = contribution
        state.seen_ids.add(contribution_id)
        state.dirty = True
        state.report = None
        return self.report(segment)

    def add_fragment(
        self,
        segment: str,
        shard_id: str,
        range: Any,
        sketch: BaseDDSketch,
        fragment_id: Any = None,
        material_id: Optional[str] = None,
        declared_range: Any = None,
    ) -> CoverageReport:
        return self.submit(
            segment,
            shard_id,
            range,
            sketch,
            revision=fragment_id,
            material_id=material_id,
            declared_range=declared_range,
            complete=False,
        )

    def replace_shard(
        self,
        segment: str,
        shard_id: str,
        range: Any,
        sketch: BaseDDSketch,
        revision: Any = None,
        material_id: Optional[str] = None,
        declared_range: Any = None,
        replaces: Optional[Iterable[str]] = None,
    ) -> CoverageReport:
        return self.submit(
            segment,
            shard_id,
            range,
            sketch,
            revision=revision,
            material_id=material_id,
            declared_range=declared_range,
            complete=True,
            replaces=replaces,
        )

    def report(self, segment: str = DEFAULT_SEGMENT) -> CoverageReport:
        state = self._state(segment)
        if state.report is None or state.dirty:
            state.report = self._build_report(segment, state)
            state.dirty = False
        return state.report

    def issue(self, segment: str = DEFAULT_SEGMENT) -> CoverageReport:
        """Return the independently issuable report for a segment."""
        return self.report(segment)

    def all_reports(self) -> Dict[str, CoverageReport]:
        return {segment: self.report(segment) for segment in self._segments}

    def publication_page(self) -> Dict[str, Any]:
        reports = self.all_reports()
        return {
            "segments": {
                segment: report.to_dict() for segment, report in reports.items()
            },
            "autopublishable_segments": [
                segment for segment, report in reports.items() if report.publishable
            ],
            "issuable_segments": list(reports.keys()),
        }

    def _state(self, segment: str) -> _SegmentState:
        state = self._segments.get(segment)
        if state is None:
            state = _SegmentState(self._expected_ranges.get(segment))
            self._segments[segment] = state
        return state

    def _build_report(self, segment: str, state: _SegmentState) -> CoverageReport:
        contributions = tuple(state.contributions.values())
        fingerprints = {
            mapping_fingerprint(contribution.sketch) for contribution in contributions
        }
        if len(fingerprints) > 1:
            raise CoverageCompatibilityError(
                "cannot aggregate shard summaries with different mapping coordinates: %r"
                % (sorted(fingerprints),)
            )

        expected_range = state.expected_range
        if expected_range is None and contributions:
            declared = [
                contribution.declared_range
                for contribution in contributions
                if contribution.declared_range is not None
            ]
            if declared:
                expected_range = RangeInterval(
                    min(interval.start for interval in declared),
                    max(interval.end for interval in declared),
                )
            else:
                expected_range = RangeInterval(
                    min(contribution.interval.start for contribution in contributions),
                    max(contribution.interval.end for contribution in contributions),
                )

        aggregate: Optional[BaseDDSketch] = None
        if contributions:
            aggregate = copy.deepcopy(contributions[0].sketch)
            for contribution in contributions[1:]:
                aggregate.merge(contribution.sketch)

        return CoverageReport(segment, expected_range, contributions, aggregate)
