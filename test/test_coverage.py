'''Tests for coverage-aware latency histograms and unresolved quantile rulings.'''

import random
import tracemalloc

import pytest

from hdrh.coverage import (
    BENCHMARK_OBSERVATION_COUNT,
    BENCHMARK_OVERFLOW_COUNT,
    DEFAULT_HIGHEST_TRACKABLE_VALUE,
    DEFAULT_LOWEST_TRACKABLE_VALUE,
    LOCATION_ABOVE,
    LOCATION_OBSERVABLE,
    RESOLVED,
    UNRESOLVED_ABOVE,
    UNRESOLVED_BELOW,
    CoverageHistogram,
    build_coverage_histogram,
    iter_benchmark_latencies,
    merge_coverage_histograms,
)
from hdrh.histogram import HdrHistogram

FOUR_MIB = 4 * 1024 * 1024
FIXED_PERCENTILES = (0.0, 1.0, 50.0, 90.0, 95.0, 99.0, 99.9, 99.99,
                     99.999, 100.0)


def test_out_of_range_samples_are_counted_separately_not_dropped():
    histogram = CoverageHistogram(1, 100, significant_figures=3)
    locations = [
        histogram.record_value(value)
        for value in (1, 2, 3, 4, 5, 101, 1000)
    ]

    assert locations == [LOCATION_OBSERVABLE] * 5 + [LOCATION_ABOVE] * 2
    assert histogram.total_count == 7
    assert histogram.observable_count == 5
    assert histogram.below_range_count == 0
    assert histogram.above_range_count == 2
    assert histogram.histogram.get_total_count() == 5
    assert histogram.counter_bytes == histogram.histogram.counts_len * 8


def test_quantile_verdict_uses_full_rank_and_interval_proof():
    histogram = CoverageHistogram(1, 100, significant_figures=3)
    histogram.record_many((1, 2, 3, 4, 5, 101, 1000))

    median = histogram.assess_percentile(50.0)
    assert (
        median.status,
        median.decidable,
        median.target_rank,
        median.lower_bound,
        median.upper_bound,
        median.estimate,
    ) == (RESOLVED, True, 4, 4, 4, 4)

    seventy = histogram.assess_percentile(70.0)
    assert seventy.target_rank == 5
    assert seventy.lower_bound == 5
    assert seventy.upper_bound == 5

    first_overflow = histogram.assess_percentile(80.0)
    assert first_overflow.status == UNRESOLVED_ABOVE
    assert first_overflow.decidable is False
    assert first_overflow.target_rank == 6
    assert first_overflow.lower_bound == 101
    assert first_overflow.upper_bound is None

    p99 = histogram.assess_percentile(99.0)
    assert p99.target_rank == 7
    assert p99.status == UNRESOLVED_ABOVE


def test_below_range_tail_is_isolated_and_low_percentile_remains_unresolved():
    histogram = CoverageHistogram(10, 100, significant_figures=3)
    histogram.record_many((1, 2, 10, 50, 100, 200))

    low = histogram.assess_percentile(10.0)
    assert low.status == UNRESOLVED_BELOW
    assert low.lower_bound is None
    assert low.upper_bound == 9

    median = histogram.assess_percentile(50.0)
    assert median.status == RESOLVED
    assert median.observable_rank == 1
    assert median.lower_bound == 10
    assert median.upper_bound == 15

    top_observable = histogram.assess_percentile(90.0)
    assert top_observable.status == RESOLVED
    assert top_observable.observable_rank == 3
    assert top_observable.lower_bound == 96
    assert top_observable.upper_bound == 100

    high_tail = histogram.assess_percentile(99.0)
    assert high_tail.status == UNRESOLVED_ABOVE
    assert high_tail.lower_bound == 101


def test_empty_histogram_returns_empty_verdict():
    verdict = CoverageHistogram().assess_percentile(99.0)
    assert verdict.status == 'empty'
    assert verdict.decidable is False
    assert verdict.target_rank == 0
    assert verdict.total_count == 0


@pytest.mark.parametrize('seed', [1, 2, 3])
def test_resolved_bounds_contain_independent_exact_order_statistics(seed):
    rng = random.Random(seed)
    low = 1
    high = 5_000
    values = [rng.randint(low, high) for _ in range(200)]
    values.extend((high + 1, high + 2, high + 10_000))

    histogram = CoverageHistogram(low, high, significant_figures=3)
    histogram.record_many(values)
    ordered = sorted(values)

    for percentile in (0.0, 1.0, 10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0):
        verdict = histogram.assess_percentile(percentile)
        rank = CoverageHistogram.target_rank(percentile, len(values))
        exact_value = ordered[rank - 1]
        assert verdict.target_rank == rank
        if verdict.decidable:
            assert verdict.status == RESOLVED
            assert verdict.lower_bound <= exact_value <= verdict.upper_bound
            assert verdict.estimate == verdict.upper_bound
        else:
            assert verdict.status == UNRESOLVED_ABOVE
            assert exact_value > high


def test_fixed_120000_replay_matches_exact_sorted_histogram_ranks():
    values = list(iter_benchmark_latencies())
    in_range_values = values[:-BENCHMARK_OVERFLOW_COUNT]
    overflow_values = values[-BENCHMARK_OVERFLOW_COUNT:]

    assert len(values) == BENCHMARK_OBSERVATION_COUNT
    assert all(
        DEFAULT_LOWEST_TRACKABLE_VALUE <= value <= DEFAULT_HIGHEST_TRACKABLE_VALUE
        for value in in_range_values
    )
    assert all(value > DEFAULT_HIGHEST_TRACKABLE_VALUE for value in overflow_values)

    histogram = build_coverage_histogram(values)
    assert histogram.total_count == BENCHMARK_OBSERVATION_COUNT
    assert histogram.observable_count == (
        BENCHMARK_OBSERVATION_COUNT - BENCHMARK_OVERFLOW_COUNT
    )
    assert histogram.above_range_count == BENCHMARK_OVERFLOW_COUNT

    ordered = sorted(values)
    for percentile in FIXED_PERCENTILES:
        verdict = histogram.assess_percentile(percentile)
        rank = CoverageHistogram.target_rank(percentile, len(values))
        exact_value = ordered[rank - 1]

        assert verdict.target_rank == rank
        if verdict.decidable:
            assert verdict.status == RESOLVED
            assert verdict.lower_bound <= exact_value <= verdict.upper_bound
        else:
            assert verdict.status == UNRESOLVED_ABOVE
            assert exact_value > DEFAULT_HIGHEST_TRACKABLE_VALUE
            assert verdict.lower_bound == DEFAULT_HIGHEST_TRACKABLE_VALUE + 1
            assert verdict.upper_bound is None

    p99 = histogram.assess_percentile(99.0)
    assert p99.target_rank == 118_800
    assert p99.decidable is True
    assert p99.lower_bound == 990_937_088
    assert p99.upper_bound == 990_969_855
    assert ordered[p99.target_rank - 1] == 990_952_206

    p99999 = histogram.assess_percentile(99.999)
    assert p99999.status == UNRESOLVED_ABOVE
    assert p99999.target_rank == 119_999


def test_fixed_replay_extra_peak_memory_is_under_four_mib():
    tracemalloc.start()
    histogram = CoverageHistogram()
    for value in iter_benchmark_latencies():
        histogram.record_value(value)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert histogram.total_count == BENCHMARK_OBSERVATION_COUNT
    assert histogram.counter_bytes == 2_228_224
    assert peak_bytes < FOUR_MIB


def test_worker_merge_keeps_confirmed_and_uncertain_intervals_split():
    workers = [CoverageHistogram() for _ in range(4)]
    direct = CoverageHistogram()

    for index, value in enumerate(iter_benchmark_latencies()):
        workers[index % len(workers)].record_value(value)
        direct.record_value(value)

    merged = merge_coverage_histograms(workers)
    assert merged is not workers[0]
    assert merged.total_count == BENCHMARK_OBSERVATION_COUNT
    assert merged.observable_count == (
        BENCHMARK_OBSERVATION_COUNT - BENCHMARK_OVERFLOW_COUNT
    )
    assert merged.above_range_count == BENCHMARK_OVERFLOW_COUNT
    assert [worker.total_count for worker in workers] == [30_000] * 4
    assert sum(worker.above_range_count for worker in workers) == (
        BENCHMARK_OVERFLOW_COUNT
    )

    for percentile in FIXED_PERCENTILES:
        assert merged.assess_percentile(percentile) == (
            direct.assess_percentile(percentile)
        )

    added = workers[0] + workers[1]
    assert added.total_count == workers[0].total_count + workers[1].total_count


def test_merge_requires_at_least_one_worker():
    with pytest.raises(ValueError):
        merge_coverage_histograms([])


def test_iter_bins_reports_nonempty_covered_intervals():
    histogram = CoverageHistogram(1, 100, significant_figures=3)
    histogram.record_many((1, 2, 2, 10, 100))

    bins = list(histogram.iter_bins())
    assert bins
    assert sum(bin_count.count for bin_count in bins) == 5
    assert all(bin_count.lower_bound <= bin_count.upper_bound for bin_count in bins)
    assert [bin_count.index for bin_count in bins] == sorted(
        bin_count.index for bin_count in bins
    )


def test_legacy_small_capacity_report_reproduces_false_p99_improvement():
    legacy = HdrHistogram(1, 100_000, significant_figures=3)
    coverage = CoverageHistogram(1, DEFAULT_HIGHEST_TRACKABLE_VALUE,
                                 significant_figures=4)
    rejected = 0

    for value in iter_benchmark_latencies():
        if legacy.record_value(value) is False:
            rejected += 1
        coverage.record_value(value)

    retained = legacy.get_total_count()
    assert 0 < retained < BENCHMARK_OBSERVATION_COUNT
    assert rejected == BENCHMARK_OBSERVATION_COUNT - retained

    legacy_p99 = legacy.get_value_at_percentile(99.0)
    coverage_p99 = coverage.assess_percentile(99.0)
    assert legacy_p99 < 200_000
    assert coverage_p99.decidable is True
    assert coverage_p99.lower_bound > 900_000_000
    assert coverage_p99.lower_bound > legacy_p99


@pytest.mark.parametrize(
    'kwargs',
    [
        {'lowest_trackable_value': 0},
        {'highest_trackable_value': 1},
        {'significant_figures': 0},
        {'significant_figures': 6},
        {'word_size': 3},
    ],
)
def test_invalid_configuration_is_rejected(kwargs):
    with pytest.raises(ValueError):
        CoverageHistogram(**kwargs)


def test_invalid_percentile_and_observation_types_are_rejected():
    histogram = CoverageHistogram()
    histogram.record_value(1)

    with pytest.raises(ValueError):
        histogram.assess_percentile(-0.1)
    with pytest.raises(ValueError):
        histogram.assess_percentile(100.1)
    with pytest.raises(TypeError):
        histogram.record_value(1.5)
    with pytest.raises(TypeError):
        histogram.record_value(True)
    with pytest.raises(ValueError):
        histogram.record_value(1, 0)
