'''Coverage-aware latency distribution with explicit out-of-range uncertainty.

The stock HdrHistogram is a compact quantized histogram, but record_value()
returns False for observations outside its configured range.  A percentile
calculated from the histogram's reduced total count can then describe only the
observations that survived capacity enforcement and make a saturated tail look
better than the full distribution.

CoverageHistogram keeps the measurable interval in an ordinary HdrHistogram
and keeps observations outside that interval in separate below/above counters.
Percentile requests are adjudicated against the complete observation count.  A
rank covered by the measurable histogram returns a provable equivalent-value
interval; a rank in either separate tail returns an explicit unresolved verdict.
'''
from __future__ import annotations

import math
import random
import tracemalloc
from collections.abc import Iterable, Iterator
from numbers import Integral
from typing import NamedTuple, Optional

from hdrh.histogram import HdrHistogram

DEFAULT_LOWEST_TRACKABLE_VALUE = 1
DEFAULT_HIGHEST_TRACKABLE_VALUE = 1_000_000_000
DEFAULT_SIGNIFICANT_FIGURES = 4
DEFAULT_WORD_SIZE = 8

BENCHMARK_OBSERVATION_COUNT = 120_000
BENCHMARK_OVERFLOW_COUNT = 5
BENCHMARK_SEED = 20261209
BENCHMARK_OVERFLOW_SPACING = 1_000_000_000

RESOLVED = 'resolved'
UNRESOLVED_BELOW = 'unresolved_below_range'
UNRESOLVED_ABOVE = 'unresolved_above_range'
EMPTY = 'empty'

LOCATION_OBSERVABLE = 'observable'
LOCATION_BELOW = 'below_range'
LOCATION_ABOVE = 'above_range'


class QuantileVerdict(NamedTuple):
    '''A percentile decision with the rank and interval proving its coverage.'''

    percentile: float
    target_rank: int
    status: str
    decidable: bool
    lower_bound: Optional[int]
    upper_bound: Optional[int]
    estimate: Optional[int]
    observable_rank: Optional[int]
    bin_index: Optional[int]
    bin_count: Optional[int]
    cumulative_before: Optional[int]
    cumulative_at: Optional[int]
    total_count: int
    observable_count: int
    below_range_count: int
    above_range_count: int

    def as_dict(self) -> dict[str, object]:
        return self._asdict()


class CoverageBin(NamedTuple):
    '''One non-empty Hdr equivalent-value interval in the observable range.'''

    index: int
    lower_bound: int
    upper_bound: int
    count: int


def _as_integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, Integral):
        raise TypeError('%s must be an integer' % name)
    return int(value)


def _as_positive_count(value: object) -> int:
    count = _as_integer(value, 'count')
    if count <= 0:
        raise ValueError('count must be a positive integer')
    return count


def iter_benchmark_latencies(
    observation_count: int = BENCHMARK_OBSERVATION_COUNT,
    overflow_count: int = BENCHMARK_OVERFLOW_COUNT,
    seed: int = BENCHMARK_SEED,
    lowest_trackable_value: int = DEFAULT_LOWEST_TRACKABLE_VALUE,
    highest_trackable_value: int = DEFAULT_HIGHEST_TRACKABLE_VALUE,
) -> Iterator[int]:
    '''Yield the fixed 120,000-observation latency replay.

    Most values are deterministic integer latencies uniformly distributed in
    [1, 10**9].  A fixed, very small number of values is emitted above the
    observable upper bound so that tail ranks remain explicitly uncertain.
    The stream is yielded one value at a time and does not retain observations.
    '''
    total = _as_integer(observation_count, 'observation_count')
    overflow = _as_integer(overflow_count, 'overflow_count')
    low = _as_integer(lowest_trackable_value, 'lowest_trackable_value')
    high = _as_integer(highest_trackable_value, 'highest_trackable_value')
    if total <= 0:
        raise ValueError('observation_count must be positive')
    if overflow < 0 or overflow > total:
        raise ValueError('overflow_count must be between zero and observation_count')
    if low < 1 or high < low:
        raise ValueError('range must satisfy 1 <= lowest <= highest')

    rng = random.Random(seed)
    in_range_count = total - overflow
    for _ in range(in_range_count):
        yield rng.randint(low, high)
    for offset in range(overflow):
        yield high + 1 + offset * BENCHMARK_OVERFLOW_SPACING


class CoverageHistogram:
    '''A compact histogram with separate, mergeable out-of-range counters.'''

    def __init__(
        self,
        lowest_trackable_value: int = DEFAULT_LOWEST_TRACKABLE_VALUE,
        highest_trackable_value: int = DEFAULT_HIGHEST_TRACKABLE_VALUE,
        significant_figures: int = DEFAULT_SIGNIFICANT_FIGURES,
        word_size: int = DEFAULT_WORD_SIZE,
        histogram: Optional[HdrHistogram] = None,
    ):
        if histogram is not None:
            if not isinstance(histogram, HdrHistogram):
                raise TypeError('histogram must be an HdrHistogram instance')
            self._hist = histogram
            self.lowest_trackable_value = histogram.lowest_trackable_value
            self.highest_trackable_value = histogram.highest_trackable_value
            self.significant_figures = histogram.significant_figures
            self.word_size = histogram.word_size
        else:
            low = _as_integer(lowest_trackable_value, 'lowest_trackable_value')
            high = _as_integer(highest_trackable_value, 'highest_trackable_value')
            figures = _as_integer(significant_figures, 'significant_figures')
            word_size = _as_integer(word_size, 'word_size')
            if low < 1:
                raise ValueError('lowest_trackable_value must be >= 1')
            if high < 2 * low:
                raise ValueError(
                    'highest_trackable_value must be >= 2 * lowest_trackable_value'
                )
            if figures < 1 or figures > 5:
                raise ValueError('significant_figures must be between 1 and 5')
            if word_size not in (2, 4, 8):
                raise ValueError('word_size must be 2, 4, or 8')
            self.lowest_trackable_value = low
            self.highest_trackable_value = high
            self.significant_figures = figures
            self.word_size = word_size
            self._hist = HdrHistogram(low, high, figures, word_size=word_size)

        self._below_range_count = 0
        self._above_range_count = 0

    @property
    def histogram(self) -> HdrHistogram:
        return self._hist

    @property
    def hdr(self) -> HdrHistogram:
        return self._hist

    @property
    def observable_count(self) -> int:
        return self._hist.get_total_count()

    @property
    def below_range_count(self) -> int:
        return self._below_range_count

    @property
    def above_range_count(self) -> int:
        return self._above_range_count

    @property
    def total_count(self) -> int:
        return (
            self.observable_count
            + self._below_range_count
            + self._above_range_count
        )

    @property
    def coverage_fraction(self) -> float:
        total = self.total_count
        if total == 0:
            return 0.0
        return self.observable_count / total

    @property
    def counter_bytes(self) -> int:
        return self._hist.counts_len * self.word_size

    @staticmethod
    def target_rank(percentile: float, total_count: int) -> int:
        '''Return hdrh-compatible one-based nearest rank.'''
        level = float(percentile)
        if not math.isfinite(level) or not 0.0 <= level <= 100.0:
            raise ValueError('percentile must be in [0, 100]')
        if total_count <= 0:
            return 0
        return max(1, int(level * total_count / 100.0 + 0.5))

    def record_value(self, value: object, count: object = 1) -> str:
        '''Record one integer and route it to its coverage partition.

        Returns the partition name.  Out-of-range observations are counted in
        the uncertainty tail rather than discarded.
        '''
        latency = _as_integer(value, 'value')
        increment = _as_positive_count(count)
        if latency < self.lowest_trackable_value:
            self._below_range_count += increment
            return LOCATION_BELOW
        if latency > self.highest_trackable_value:
            self._above_range_count += increment
            return LOCATION_ABOVE

        if not self._hist.record_value(latency, increment):
            raise RuntimeError('observable value was rejected by HdrHistogram')
        return LOCATION_OBSERVABLE

    def record_many(self, values: Iterable[object]) -> CoverageHistogram:
        '''Stream an iterable of integer observations without retaining them.'''
        for value in values:
            self.record_value(value)
        return self

    def iter_bins(self) -> Iterator[CoverageBin]:
        '''Yield non-empty quantized intervals in ascending value order.'''
        for index in range(self._hist.counts_len):
            count = self._hist.get_count_at_index(index)
            if count <= 0:
                continue
            representative = self._hist.get_value_from_index(index)
            lower = self._hist.get_lowest_equivalent_value(representative)
            upper = self._hist.get_highest_equivalent_value(representative)
            lower = max(lower, self.lowest_trackable_value)
            upper = min(upper, self.highest_trackable_value)
            if lower <= upper:
                yield CoverageBin(index, lower, upper, count)

    def _locate_observable_rank(self, rank: int) -> tuple[int, int, int, int]:
        observable_total = self.observable_count
        if rank < 1 or rank > observable_total:
            raise IndexError('observable rank is outside the covered histogram')

        cumulative_before = 0
        cumulative = 0
        for index in range(self._hist.counts_len):
            count = self._hist.get_count_at_index(index)
            if count <= 0:
                continue
            cumulative_before = cumulative
            cumulative += count
            if cumulative >= rank:
                return index, count, cumulative_before, cumulative
        raise RuntimeError('histogram total does not match its counts')

    def assess_percentile(self, percentile: float) -> QuantileVerdict:
        '''Adjudicate one percentile using the complete observation coverage.'''
        total = self.total_count
        rank = self.target_rank(percentile, total)
        common = {
            'percentile': float(percentile),
            'target_rank': rank,
            'total_count': total,
            'observable_count': self.observable_count,
            'below_range_count': self.below_range_count,
            'above_range_count': self.above_range_count,
        }

        if total == 0:
            return QuantileVerdict(
                status=EMPTY,
                decidable=False,
                lower_bound=None,
                upper_bound=None,
                estimate=None,
                observable_rank=None,
                bin_index=None,
                bin_count=None,
                cumulative_before=None,
                cumulative_at=None,
                **common,
            )

        below_count = self.below_range_count
        if rank <= below_count:
            return QuantileVerdict(
                status=UNRESOLVED_BELOW,
                decidable=False,
                lower_bound=None,
                upper_bound=self.lowest_trackable_value - 1,
                estimate=None,
                observable_rank=None,
                bin_index=None,
                bin_count=None,
                cumulative_before=None,
                cumulative_at=None,
                **common,
            )

        observable_rank = rank - below_count
        if observable_rank <= self.observable_count:
            index, count, before, at = self._locate_observable_rank(observable_rank)
            representative = self._hist.get_value_from_index(index)
            lower = self._hist.get_lowest_equivalent_value(representative)
            upper = self._hist.get_highest_equivalent_value(representative)
            lower = max(lower, self.lowest_trackable_value)
            upper = min(upper, self.highest_trackable_value)
            return QuantileVerdict(
                status=RESOLVED,
                decidable=True,
                lower_bound=lower,
                upper_bound=upper,
                estimate=upper,
                observable_rank=observable_rank,
                bin_index=index,
                bin_count=count,
                cumulative_before=before,
                cumulative_at=at,
                **common,
            )

        return QuantileVerdict(
            status=UNRESOLVED_ABOVE,
            decidable=False,
            lower_bound=self.highest_trackable_value + 1,
            upper_bound=None,
            estimate=None,
            observable_rank=None,
            bin_index=None,
            bin_count=None,
            cumulative_before=None,
            cumulative_at=None,
            **common,
        )

    def assess_percentiles(
        self,
        percentiles: Iterable[float] = (50.0, 90.0, 95.0, 99.0, 99.9, 99.99,
                                          99.999, 100.0),
    ) -> list[QuantileVerdict]:
        return [self.assess_percentile(percentile) for percentile in percentiles]

    def summary(self) -> dict[str, object]:
        return {
            'lowest_trackable_value': self.lowest_trackable_value,
            'highest_trackable_value': self.highest_trackable_value,
            'significant_figures': self.significant_figures,
            'word_size': self.word_size,
            'total_count': self.total_count,
            'observable_count': self.observable_count,
            'below_range_count': self.below_range_count,
            'above_range_count': self.above_range_count,
            'coverage_fraction': self.coverage_fraction,
            'counter_bytes': self.counter_bytes,
            'counter_mib': self.counter_bytes / (1024 * 1024),
        }

    def merge(self, other: CoverageHistogram) -> CoverageHistogram:
        '''Merge another worker while keeping confirmed and uncertain tails split.'''
        if not isinstance(other, CoverageHistogram):
            raise TypeError('other must be a CoverageHistogram')

        same_geometry = (
            self._hist.bucket_count == other.histogram.bucket_count
            and self._hist.sub_bucket_count == other.histogram.sub_bucket_count
            and self._hist.unit_magnitude == other.histogram.unit_magnitude
            and self.word_size == other.word_size
        )
        if same_geometry:
            self._hist.add(other.histogram)
        else:
            for index in range(other.histogram.counts_len):
                count = other.histogram.get_count_at_index(index)
                if count > 0:
                    representative = other.histogram.get_value_from_index(index)
                    self.record_value(representative, count)

        self._below_range_count += other.below_range_count
        self._above_range_count += other.above_range_count
        return self

    def __iadd__(self, other: CoverageHistogram) -> CoverageHistogram:
        return self.merge(other)

    def __add__(self, other: CoverageHistogram) -> CoverageHistogram:
        merged = CoverageHistogram(
            self.lowest_trackable_value,
            self.highest_trackable_value,
            self.significant_figures,
            self.word_size,
        )
        merged.merge(self)
        merged.merge(other)
        return merged


def build_coverage_histogram(
    values: Iterable[object] = (),
    lowest_trackable_value: int = DEFAULT_LOWEST_TRACKABLE_VALUE,
    highest_trackable_value: int = DEFAULT_HIGHEST_TRACKABLE_VALUE,
    significant_figures: int = DEFAULT_SIGNIFICANT_FIGURES,
    word_size: int = DEFAULT_WORD_SIZE,
) -> CoverageHistogram:
    '''Build a coverage histogram and stream an optional observation iterable.'''
    histogram = CoverageHistogram(
        lowest_trackable_value,
        highest_trackable_value,
        significant_figures,
        word_size,
    )
    histogram.record_many(values)
    return histogram


def merge_coverage_histograms(
    histograms: Iterable[CoverageHistogram],
) -> CoverageHistogram:
    '''Merge worker histograms into a new aggregate without mutating inputs.'''
    worker_histograms = list(histograms)
    if not worker_histograms:
        raise ValueError('at least one CoverageHistogram is required')

    first = worker_histograms[0]
    merged = CoverageHistogram(
        first.lowest_trackable_value,
        first.highest_trackable_value,
        first.significant_figures,
        first.word_size,
    )
    for worker in worker_histograms:
        merged.merge(worker)
    return merged


def main() -> None:
    tracemalloc.start()
    histogram = build_coverage_histogram(iter_benchmark_latencies())
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print('Coverage latency replay')
    for key, value in histogram.summary().items():
        if key == 'counter_mib':
            print('  %s: %.3f MiB' % (key, value))
        elif key == 'coverage_fraction':
            print('  %s: %.6f' % (key, value))
        else:
            print('  %s: %s' % (key, value))
    print('  tracemalloc_peak_mib: %.3f' % (peak_bytes / (1024 * 1024)))
    for verdict in histogram.assess_percentiles():
        level = format(verdict.percentile, '.3f').rstrip('0').rstrip('.')
        print(
            '  P%-7s rank=%-6d %-28s interval=[%s, %s] estimate=%s'
            % (
                level,
                verdict.target_rank,
                verdict.status,
                verdict.lower_bound,
                verdict.upper_bound,
                verdict.estimate,
            )
        )


if __name__ == '__main__':
    main()
