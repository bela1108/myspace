#!/usr/bin/env python
# -*- encoding: utf-8 -*-

import os
import time

import numpy as np
import pytest

import resampy
from resampy import (
    QUALITY_HIGH,
    QUALITY_UNRECOVERABLE,
    QualityThresholds,
    resample_quality,
)

SR_ORIG = 48000
SR_NEW = 22050
FILTER = "kaiser_fast"
N = 62000
THREE_GAPS = [
    (N // 4, N // 4 + 2),
    (N // 2, N // 2 + 2),
    (3 * N // 4, 3 * N // 4 + 2),
]


def make_signal(kind):
    indices = np.arange(N, dtype=np.float64)
    if kind == "constant":
        return np.ones(N, dtype=np.float64)
    if kind == "low":
        return np.cos(2.0 * np.pi * 8.0 * indices / SR_ORIG)
    return np.cos(indices * 0.082)


def with_gaps(signal, gaps):
    result = signal.copy()
    for start, stop in gaps:
        result[start:stop] = np.nan
    return result


def run_runs(mask):
    indices = np.flatnonzero(mask)
    if indices.size == 0:
        return []
    runs = []
    start = int(indices[0])
    previous = start
    for value in indices[1:]:
        current = int(value)
        if current == previous + 1:
            previous = current
        else:
            runs.append((start, previous + 1))
            start = current
            previous = current
    runs.append((start, previous + 1))
    return runs


def test_design_fixture_has_142_nan_outputs_from_six_missing_points():
    missing = with_gaps(make_signal("dense"), THREE_GAPS)
    output = resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)
    assert np.isnan(missing).sum() == 6
    assert np.isnan(output).sum() == 142


@pytest.mark.parametrize("kind", ["constant", "low", "dense"])
def test_short_gaps_preserve_signal_and_match_intact_entry(kind):
    clean = make_signal(kind)
    missing = with_gaps(clean, THREE_GAPS)
    result = resample_quality(missing, SR_ORIG, SR_NEW, filter=FILTER)
    reference = resampy.resample(clean, SR_ORIG, SR_NEW, filter=FILTER)
    dirty = resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)

    intact = np.isfinite(dirty)
    bad = ~intact
    assert np.max(np.abs(result.values[intact] - reference[intact])) <= 1e-7
    assert int(bad.sum()) == 142
    assert np.all(result.quality[bad] == QUALITY_HIGH)
    assert np.all(np.isfinite(result.values[bad]))
    assert result.unrecoverable_intervals == ()
    assert len(result.missing_intervals) == 3
    assert all(item.stop - item.start == 2 for item in result.missing_intervals)

    support = result.support
    assert np.all(support.used_count <= support.total_count)
    assert np.all((support.weight_coverage >= 0.0) & (support.weight_coverage <= 1.0))
    assert np.allclose(result.output_times, np.arange(len(reference)) / SR_NEW)

    if kind == "constant":
        assert np.max(np.abs(result.values[bad] - 1.0)) < 1e-12
    elif kind == "low":
        assert np.max(np.abs(result.values[bad] - reference[bad])) < 2e-6
    else:
        assert np.mean(np.abs(result.values[bad] - reference[bad])) < 2e-3


@pytest.mark.parametrize(
    "gaps",
    [
        [(N // 2, N // 2 + 6)],
        [(30000, 30040)],
        [(30000, 31000)],
        [(28000, 32000)],
        [(0, 6)],
        [(N - 6, N)],
    ],
)
def test_gap_shapes_report_consistent_intervals_and_support(gaps):
    clean = make_signal("low")
    missing = with_gaps(clean, gaps)
    result = resample_quality(missing, SR_ORIG, SR_NEW, filter=FILTER)
    reference = resampy.resample(clean, SR_ORIG, SR_NEW, filter=FILTER)
    dirty = resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)

    intact = np.isfinite(dirty)
    assert np.max(np.abs(result.values[intact] - reference[intact])) <= 1e-7
    assert np.all(np.isnan(result.values[result.unrecoverable_mask]))
    assert np.all(np.isfinite(result.values[~result.unrecoverable_mask]))

    reported = [(item.start, item.stop) for item in result.unrecoverable_intervals]
    assert reported == run_runs(result.unrecoverable_mask)
    for item in result.unrecoverable_intervals:
        assert item.start_time == pytest.approx(item.start / SR_NEW)
        assert item.stop_time == pytest.approx(item.stop / SR_NEW)

    support = result.support
    assert np.all(support.used_count >= 0)
    assert np.all(support.used_count <= support.total_count)
    assert np.all(support.support_start >= 0)
    assert np.all(support.support_stop <= N)

    if max(stop - start for start, stop in gaps) >= 1000:
        assert len(result.unrecoverable_intervals) == 1
        interval = result.unrecoverable_intervals[0]
        center = (interval.start + interval.stop) // 2
        assert result.quality[center] == QUALITY_UNRECOVERABLE
        assert np.all(result.quality[interval.start:interval.stop] == QUALITY_UNRECOVERABLE)


def test_long_gap_does_not_self_report_high_quality():
    missing = with_gaps(make_signal("low"), [(30000, 31000)])
    result = resample_quality(missing, SR_ORIG, SR_NEW, filter=FILTER)
    affected = result.support.used_count < result.support.total_count
    assert np.any(result.quality[affected] < QUALITY_HIGH)
    assert result.quality_labels[result.quality == QUALITY_UNRECOVERABLE].size > 0


def test_explicit_mask_multichannel_and_aliases():
    n = 321
    clean = np.cos(np.arange(n) * 0.082)
    gaps = [(80, 82), (160, 162), (240, 242)]
    nan_input = with_gaps(clean, gaps)
    mask = np.ones(n, dtype=bool)
    for start, stop in gaps:
        mask[start:stop] = False

    from_nan = resample_quality(nan_input, 48000, 22050, filter=FILTER)
    from_mask = resample_quality(
        clean, 48000, 22050, filter=FILTER, valid=mask
    )
    np.testing.assert_allclose(
        from_mask.values, from_nan.values, atol=1e-12, equal_nan=True
    )
    np.testing.assert_array_equal(from_mask.quality, from_nan.quality)

    stereo = np.stack([make_signal("constant"), make_signal("low")], axis=0)
    for start, stop in THREE_GAPS:
        stereo[:, start:stop] = np.nan
    result = resample_quality(stereo, SR_ORIG, SR_NEW, axis=1, filter=FILTER)
    expected_length = int(N * SR_NEW / SR_ORIG)
    assert result.values.shape == (2, expected_length)
    assert result.quality.shape == (2, expected_length)
    assert len(result.missing_intervals) == 6
    assert {item.channel for item in result.missing_intervals} == {0, 1}

    assert resampy.resample_quality is resample_quality
    assert resampy.resample_missing is resample_quality
    assert resampy.resample_with_quality is resample_quality
    assert result.to_dict()["y"] is result.values

    values, quality, support, intervals = result
    assert values is result.values
    assert quality is result.quality
    assert support is result.support
    assert intervals is result.unrecoverable_intervals
    assert result["values"] is result.values
    assert result["unrecoverable_intervals"] is result.unrecoverable_intervals


def test_strict_thresholds_downgrade_short_gap():
    missing = with_gaps(make_signal("dense"), THREE_GAPS)
    dirty = resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)
    bad = ~np.isfinite(dirty)
    thresholds = QualityThresholds(high_max_missing_taps=0)
    result = resample_quality(
        missing, SR_ORIG, SR_NEW, filter=FILTER, thresholds=thresholds
    )
    assert np.all(result.quality[bad] < QUALITY_HIGH)


@pytest.mark.skipif(
    os.environ.get("RESAMPY_PERF_TEST") != "1",
    reason="set RESAMPY_PERF_TEST=1 to run the 62k runtime contract",
)
def test_62000_runtime_ratio_within_1_7():
    missing = with_gaps(make_signal("dense"), THREE_GAPS)
    for _ in range(10):
        resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)
        resample_quality(missing, SR_ORIG, SR_NEW, filter=FILTER)

    def median_ms(fn, repeats=80):
        samples = []
        for _ in range(repeats):
            start = time.perf_counter()
            fn()
            samples.append((time.perf_counter() - start) * 1000.0)
        return float(np.median(samples))

    plain = median_ms(
        lambda: resampy.resample(missing, SR_ORIG, SR_NEW, filter=FILTER)
    )
    quality = median_ms(lambda: resample_quality(missing, SR_ORIG, SR_NEW, filter=FILTER))
    assert quality <= 1.7 * plain, (quality, plain, quality / plain)
