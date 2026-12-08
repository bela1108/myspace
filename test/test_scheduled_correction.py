'''Tests for bulk coordinated-omission correction and scheduled gaps.'''
import random
import time
import tracemalloc

import pytest

from hdrh.histogram import HdrHistogram
from hdrh.correction import CorrectionLedger, IntervalSpan


def reference_corrected(histogram, value, expected_interval, count=1):
    '''Original one-at-a-time correction, kept as the exact reference.'''
    while True:
        if not histogram.record_value(value, count):
            return False
        if value <= expected_interval or expected_interval <= 0:
            return True
        value -= expected_interval


def assert_histograms_equal(actual, expected):
    assert actual.total_count == expected.total_count
    assert actual.min_value == expected.min_value
    assert actual.max_value == expected.max_value
    assert list(actual.counts) == list(expected.counts)


def test_bulk_correction_matches_reference():
    random.seed(1234)
    for high in (1000, 100000, 10**9):
        for significant in (1, 2, 3):
            for _ in range(40):
                value = random.randint(-2, min(high, 20000))
                interval = random.choice((0, 1, 2, 3, 5, 7, 10, 100, 1000))
                count = random.randint(1, 3)
                actual = HdrHistogram(1, high, significant)
                expected = HdrHistogram(1, high, significant)
                assert actual.record_corrected_value(value, interval, count) == \
                    reference_corrected(expected, value, interval, count)
                assert_histograms_equal(actual, expected)


def test_bounded_correction_series_matches_reference():
    histogram = HdrHistogram(1, 1000000, 3)
    expected = HdrHistogram(1, 1000000, 3)
    value = 100005
    interval = 5
    sample_count = 12345
    histogram.record_corrected_series(value, interval, sample_count, 2)
    current = value
    for _ in range(sample_count):
        expected.record_value(current, 2)
        current -= interval
    assert_histograms_equal(histogram, expected)

    with pytest.raises(ValueError):
        histogram.record_corrected_series(value, interval, -1)
    with pytest.raises(ValueError):
        histogram.record_corrected_series(value, interval,
                                          value // interval + 5)


def test_large_pause_does_not_scale_with_interval_count():
    short = HdrHistogram(1, 1000000, 3)
    long = HdrHistogram(1, 1000000, 3)

    start = time.perf_counter()
    short.record_corrected_value(1000, 5)
    short_elapsed = time.perf_counter() - start

    start = time.perf_counter()
    long.record_corrected_value(500000, 5)
    long_elapsed = time.perf_counter() - start

    assert short.get_total_count() == 200
    assert long.get_total_count() == 100000
    # Both paths aggregate over the bucket grid.  This is deliberately much
    # looser than the theoretical bound to avoid timing noise on shared hosts;
    # the old per-interval loop was about 50x slower on the long case.
    assert long_elapsed < max(0.25, short_elapsed * 20)


def test_ledger_separates_normal_missed_and_gap():
    ledger = CorrectionLedger(expected_interval=5)
    ledger.add_sample(0, 4)
    ledger.add_sample(5, 4)
    ledger.add_missed(10, 35)
    ledger.add_gap(35, 60)
    summary = ledger.summary()
    assert summary.normal_samples == 2
    assert summary.missed_planned_samples == 5
    assert summary.explicit_gap_slots == 5
    assert summary.missed_spans == (IntervalSpan(10, 35),)
    assert summary.gap_spans == (IntervalSpan(35, 60),)


def test_gap_overrides_missed_evidence():
    ledger = CorrectionLedger(expected_interval=1)
    ledger.add_missed(0, 10)
    ledger.add_gap(3, 7)
    summary = ledger.summary()
    assert summary.missed_planned_samples == 6
    assert summary.explicit_gap_slots == 4
    assert summary.missed_spans == (IntervalSpan(0, 3), IntervalSpan(7, 10))
    assert summary.rate_limit_ok(6)
    assert not summary.rate_limit_ok(5)

    other = CorrectionLedger(expected_interval=1)
    other.add_gap(3, 7)
    other.add_missed(0, 10)
    assert other.summary() == summary


def test_batch_split_in_middle_of_interval_is_additive():
    samples = ((0, 4), (5, 4), (10, 4), (15, 4))
    missed = ((20, 45), (45, 70))
    gaps = ((70, 95), (95, 100))

    whole = CorrectionLedger(expected_interval=5)
    whole.add_batch(0, 100, samples=samples, missed=missed, gaps=gaps)

    split = CorrectionLedger(expected_interval=5)
    split.split_add(0, 100, 37, samples=samples, missed=missed, gaps=gaps)

    whole_summary = whole.summary()
    split_summary = split.summary()
    assert whole_summary.normal_samples == split_summary.normal_samples == 4
    assert whole_summary.missed_planned_samples == \
        split_summary.missed_planned_samples
    assert whole_summary.explicit_gap_slots == \
        split_summary.explicit_gap_slots
    assert whole_summary.missed_spans == split_summary.missed_spans
    assert whole_summary.gap_spans == split_summary.gap_spans


def test_ledger_decision_matches_slot_by_slot_reference():
    interval = 3
    slots = 4096
    normal = set(range(0, slots, 5))
    gap = set(range(1000, 1300)) | set(range(3000, 3050))
    missed = set(range(200, 900)) | set(range(2000, 2100))
    missed -= gap

    ledger = CorrectionLedger(expected_interval=interval)
    for tick in normal:
        ledger.add_sample(tick * interval, 2)
    for start, end in ((200, 900), (2000, 2100)):
        ledger.add_missed(start * interval, end * interval)
    for start, end in ((1000, 1300), (3000, 3050)):
        ledger.add_gap(start * interval, end * interval)

    summary = ledger.summary()
    normal_slots = sum(1 for tick in range(slots) if tick in normal)
    gap_slots = len(gap)
    missed_slots = sum(1 for tick in range(slots)
                       if tick in missed and tick not in gap)
    assert summary.normal_samples == normal_slots
    assert summary.explicit_gap_slots == gap_slots
    assert summary.missed_planned_samples == missed_slots
    for threshold in (0, 1, 50, 100, missed_slots - 1, missed_slots,
                      missed_slots + 1, 1000):
        assert ledger.decision(threshold) == \
            ('allow' if missed_slots <= threshold else 'deny')


def test_apply_corrections_excludes_explicit_gaps():
    histogram = HdrHistogram(1, 1000000, 3)
    ledger = CorrectionLedger(expected_interval=5, histogram=histogram)
    ledger.add_missed(0, 500005)
    ledger.add_gap(0, 500000)
    missed = ledger.summary().missed_planned_samples
    assert missed == 1
    histogram.record_corrected_series(500000, 5, missed)
    assert histogram.get_total_count() == 1


def test_4096_short_intervals_and_million_interval_pause_memory():
    tracemalloc.start()
    ledger = CorrectionLedger(expected_interval=5)
    for tick in range(4096):
        ledger.add_sample(tick * 5, 4)
        ledger.add_missed(tick * 5, tick * 5 + 1)
    pause_start = 4096 * 5
    pause_length = 5 * 1000001
    ledger.add_missed(pause_start, pause_start + pause_length)

    start = time.perf_counter()
    summary = ledger.summary()
    elapsed = time.perf_counter() - start
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert summary.normal_samples == 4096
    assert summary.missed_planned_samples == 4096 + 1000001
    assert len(summary.missed_spans) == 4097
    assert elapsed < 0.25
    assert peak < 2 * 1024 * 1024
