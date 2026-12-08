'''Resolution-preserving audit for archives with different HDR precision.

A coarse HDR bucket represents an integer interval rather than the exact value
that produced its counter. Merging that bucket by its lower representative can
move a threshold decision even when the threshold lies inside the original
bucket. This module projects non-empty buckets to conservative interval masses
and adjudicates percentile ranks from the common integer value domain.

The ordinary HdrHistogram.add fast path remains unchanged for matching
histogram geometry. This audit layer supports rolling precision upgrades where
old and new legal archives must both remain evidence.
'''
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Optional

from hdrh.histogram import HdrHistogram

ALLOWED = 'allowed'
DENIED = 'denied'
UNCERTAIN = 'uncertain'
INSUFFICIENT_SAMPLES = 'insufficient_samples'


@dataclass(frozen=True)
class IntervalMass:
    '''One non-empty HDR bucket and the complete value interval it supports.'''

    low: int
    high: int
    count: int
    significant_figures: Optional[int] = None
    source: Optional[str] = None
    index: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PercentileInterval:
    '''Conservative interval for an HDR-compatible one-based rank.'''

    percentile: float
    rank: int
    lower: int
    upper: int
    total_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ThresholdEvidence:
    '''Counts partitioned by a fixed latency approval threshold.'''

    threshold: float
    total_count: int
    confirmed_allowed_count: int
    confirmed_denied_count: int
    uncertain_count: int
    crossing_masses: tuple[IntervalMass, ...]

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result['crossing_masses'] = [mass.to_dict() for mass in self.crossing_masses]
        return result


@dataclass(frozen=True)
class PermitDecision:
    '''Tri-state permit result with the evidence that supports it.'''

    status: str
    reason: str
    threshold: float
    percentile: float
    rank: Optional[int]
    total_count: int
    minimum_count: int
    interval: Optional[PercentileInterval]
    threshold_evidence: ThresholdEvidence

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        if self.interval is not None:
            result['interval'] = self.interval.to_dict()
        result['threshold_evidence'] = self.threshold_evidence.to_dict()
        return result


def target_rank(total_count: int, percentile: float) -> int:
    '''Return the one-based nearest rank used by HdrHistogram.'''
    if total_count <= 0:
        return 0
    return max(1, int((percentile * total_count / 100.0) + 0.5))


def _validate_percentile(percentile: float) -> None:
    if isinstance(percentile, bool) or not isinstance(percentile, (int, float)):
        raise TypeError('percentile must be a number')
    if not math.isfinite(float(percentile)) or not 0.0 <= float(percentile) <= 100.0:
        raise ValueError('percentile must be in [0.0, 100.0]')


def index_interval_bounds(histogram: HdrHistogram, index: int) -> tuple[int, int]:
    '''Return the inclusive integer interval represented by a counts index.'''

    half_count_magnitude = histogram.sub_bucket_half_count_magnitude
    half_count = histogram.sub_bucket_half_count
    sub_bucket_mask = half_count - 1
    unit_magnitude = histogram.unit_magnitude

    bucket_index = (index >> half_count_magnitude) - 1
    sub_bucket_index = (index & sub_bucket_mask) + half_count
    if bucket_index < 0:
        sub_bucket_index -= half_count
        bucket_index = 0

    shift = bucket_index + unit_magnitude
    lower = sub_bucket_index << shift
    width = 1 << shift
    return lower, lower + width - 1


def interval_masses(
    histogram: HdrHistogram,
    source: Optional[str] = None,
) -> tuple[IntervalMass, ...]:
    '''Extract all non-empty bucket intervals from one histogram.'''

    if not isinstance(histogram, HdrHistogram):
        raise TypeError('histogram must be an HdrHistogram instance')

    masses = []
    counts = histogram.counts
    for index in range(histogram.counts_len):
        count = int(counts[index])
        if count <= 0:
            continue
        lower, upper = index_interval_bounds(histogram, index)
        masses.append(
            IntervalMass(
                low=lower,
                high=upper,
                count=count,
                significant_figures=histogram.significant_figures,
                source=source,
                index=index,
            )
        )
    return tuple(masses)


def percentile_interval(
    masses: Iterable[IntervalMass],
    percentile: float,
) -> PercentileInterval:
    '''Bound the requested rank using bucket lower and upper endpoints.

    The lower envelope places unknown intra-bucket values at bucket lower
    bounds; the upper envelope places them at upper bounds. The true row-by-row
    rank must lie inside the returned interval.
    '''

    _validate_percentile(percentile)
    mass_tuple = tuple(masses)
    total_count = sum(mass.count for mass in mass_tuple)
    if total_count <= 0:
        raise ValueError('cannot calculate a percentile for empty evidence')

    rank = target_rank(total_count, float(percentile))

    def endpoint_at_rank(endpoint: str) -> int:
        ordered = sorted(mass_tuple, key=lambda mass: getattr(mass, endpoint))
        cumulative = 0
        for mass in ordered:
            cumulative += mass.count
            if cumulative >= rank:
                return getattr(mass, endpoint)
        raise IndexError('percentile rank is outside the interval masses')

    return PercentileInterval(
        percentile=float(percentile),
        rank=rank,
        lower=endpoint_at_rank('low'),
        upper=endpoint_at_rank('high'),
        total_count=total_count,
    )


def threshold_evidence(
    masses: Iterable[IntervalMass],
    threshold: float,
) -> ThresholdEvidence:
    '''Classify bucket mass relative to an inclusive latency threshold.'''

    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise TypeError('threshold must be a number')
    if not math.isfinite(float(threshold)):
        raise ValueError('threshold must be finite')

    mass_tuple = tuple(masses)
    allowed_count = 0
    denied_count = 0
    uncertain_count = 0
    crossing = []

    for mass in mass_tuple:
        if mass.high <= threshold:
            allowed_count += mass.count
        elif mass.low > threshold:
            denied_count += mass.count
        else:
            uncertain_count += mass.count
            crossing.append(mass)

    return ThresholdEvidence(
        threshold=float(threshold),
        total_count=sum(mass.count for mass in mass_tuple),
        confirmed_allowed_count=allowed_count,
        confirmed_denied_count=denied_count,
        uncertain_count=uncertain_count,
        crossing_masses=tuple(crossing),
    )


def evaluate_permit(
    masses: Iterable[IntervalMass],
    threshold: float,
    percentile: float = 99.0,
    minimum_count: int = 1,
) -> PermitDecision:
    '''Return allow, deny, or uncertain latency-permit decision.

    allowed means the conservative upper rank bound is at or below the
    inclusive threshold. denied means the conservative lower rank bound is
    above the threshold. A rank interval crossing the threshold remains
    uncertain instead of being resolved by a bucket representative.
    '''

    if not isinstance(minimum_count, int) or isinstance(minimum_count, bool):
        raise TypeError('minimum_count must be an integer')
    if minimum_count < 0:
        raise ValueError('minimum_count must be non-negative')

    mass_tuple = tuple(masses)
    evidence = threshold_evidence(mass_tuple, threshold)
    total_count = evidence.total_count

    if total_count < minimum_count:
        return PermitDecision(
            status=INSUFFICIENT_SAMPLES,
            reason='total sample count is below the required evidence minimum',
            threshold=float(threshold),
            percentile=float(percentile),
            rank=None,
            total_count=total_count,
            minimum_count=minimum_count,
            interval=None,
            threshold_evidence=evidence,
        )

    interval = percentile_interval(mass_tuple, percentile)
    if interval.upper <= threshold:
        status = ALLOWED
        reason = 'conservative percentile upper bound is within the threshold'
    elif interval.lower > threshold:
        status = DENIED
        reason = 'conservative percentile lower bound exceeds the threshold'
    else:
        status = UNCERTAIN
        reason = 'the percentile interval crosses the approval threshold'

    return PermitDecision(
        status=status,
        reason=reason,
        threshold=float(threshold),
        percentile=float(percentile),
        rank=interval.rank,
        total_count=total_count,
        minimum_count=minimum_count,
        interval=interval,
        threshold_evidence=evidence,
    )


def merge_interval_evidence(
    histograms: Iterable[HdrHistogram],
    source_names: Optional[Iterable[Optional[str]]] = None,
) -> tuple[tuple[IntervalMass, ...], int]:
    '''Combine resolution-preserving interval evidence from archives.'''

    histogram_tuple = tuple(histograms)
    names = tuple(source_names) if source_names is not None else None
    if names is not None and len(names) != len(histogram_tuple):
        raise ValueError('source_names must have one entry per histogram')

    merged_masses = []
    total_count = 0
    for position, histogram in enumerate(histogram_tuple):
        source = names[position] if names is not None else None
        if source is None:
            source = getattr(histogram, 'tag', None) or f'archive-{position + 1}'
        archive_total = int(histogram.get_total_count())
        masses = interval_masses(histogram, str(source))
        mass_count = sum(mass.count for mass in masses)
        if mass_count != archive_total:
            raise RuntimeError('histogram count is not conserved by interval evidence')
        merged_masses.extend(masses)
        total_count += archive_total

    return tuple(merged_masses), total_count


class PrecisionAuditor:
    '''Admit sealed archives and query their combined interval evidence.'''

    def __init__(self) -> None:
        self._archives: list[tuple[str, HdrHistogram]] = []
        self.total_count = 0

    def add_archive(self, histogram: HdrHistogram, source: Optional[str] = None) -> int:
        '''Admit one archive without collapsing its resolution boundaries.'''

        if not isinstance(histogram, HdrHistogram):
            raise TypeError('histogram must be an HdrHistogram instance')
        fallback_source = 'archive-%d' % (len(self._archives) + 1)
        source_name = source or getattr(histogram, 'tag', None) or fallback_source
        self._archives.append((str(source_name), histogram))
        self.total_count += int(histogram.get_total_count())
        return len(self._archives) - 1

    def masses(self) -> tuple[IntervalMass, ...]:
        '''Build the combined conservative interval mass ledger.'''

        return merge_interval_evidence(
            (histogram for _, histogram in self._archives),
            (source for source, _ in self._archives),
        )[0]

    def percentile_interval(self, percentile: float) -> PercentileInterval:
        return percentile_interval(self.masses(), percentile)

    def threshold_evidence(self, threshold: float) -> ThresholdEvidence:
        return threshold_evidence(self.masses(), threshold)

    def evaluate_permit(
        self,
        threshold: float,
        percentile: float = 99.0,
        minimum_count: int = 1,
    ) -> PermitDecision:
        return evaluate_permit(self.masses(), threshold, percentile, minimum_count)
