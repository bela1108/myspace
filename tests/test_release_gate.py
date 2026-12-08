# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License 2.0.

"""Tests for evidence-aware release-gate queries."""

import time

import numpy as np
import pytest

from ddsketch import ABOVE
from ddsketch import BELOW
from ddsketch import DDSketch
from ddsketch import INSUFFICIENT
from ddsketch import LogCollapsingHighestDenseDDSketch
from ddsketch import LogCollapsingLowestDenseDDSketch

NUM_SAMPLES = 100000
QUANTILE = 0.99


def _sample():
    rng = np.random.RandomState(7)
    return np.concatenate(
        [
            np.zeros(500),
            rng.normal(-10, 5, size=50000),
            rng.lognormal(2, 0.6, size=NUM_SAMPLES - 50500),
        ]
    )


def _true_quantile(sorted_values, quantile):
    return sorted_values[int(quantile * (len(sorted_values) - 1))]


@pytest.mark.parametrize(
    "sketch_type",
    [DDSketch, LogCollapsingLowestDenseDDSketch, LogCollapsingHighestDenseDDSketch],
)
def test_determinate_states_match_reference(sketch_type):
    values = _sample()
    sorted_values = np.sort(values)
    threshold = _true_quantile(sorted_values, QUANTILE)
    sketch = sketch_type(0.01)
    for value in values:
        sketch.add(float(value))

    thresholds = list(np.linspace(threshold * 0.5, threshold * 1.5, 2048))
    thresholds.extend([threshold, threshold * (1 - 1e-12), threshold * (1 + 1e-12)])
    statuses = sketch.get_quantile_relations(thresholds, QUANTILE)

    for queried_threshold, status in zip(thresholds, statuses):
        expected = BELOW if threshold <= queried_threshold else ABOVE
        if status != INSUFFICIENT:
            assert status == expected


def test_bucket_boundaries_use_retained_evidence():
    values = np.array([1.0, 10.0, 100.0, 1000.0, 10000.0])
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(float(value))

    mapping = sketch._mapping
    quantile = 0.5
    truth = sorted(values)[2]
    for value in values:
        key = mapping.key(value)
        estimate = mapping.value(key)
        lower_boundary = estimate / (1 + mapping.relative_accuracy)
        upper_boundary = estimate / (1 - mapping.relative_accuracy)
        for threshold in (lower_boundary, upper_boundary):
            status = sketch.get_quantile_status(threshold, quantile)
            if status != INSUFFICIENT:
                assert status == (BELOW if truth <= threshold else ABOVE)


def test_safe_side_mass_is_monotonic():
    values = _sample()
    threshold = float(_true_quantile(np.sort(values), QUANTILE))
    for sketch_type in (
        LogCollapsingLowestDenseDDSketch,
        LogCollapsingHighestDenseDDSketch,
    ):
        sketch = sketch_type(0.01, 32)
        for value in values:
            sketch.add(float(value))
        before = sketch.get_rank_bounds(threshold).lower
        for value in range(100):
            sketch.add(threshold * 0.01 + value)
        after = sketch.get_rank_bounds(threshold).lower
        assert after >= before


def test_only_confirmed_safe_samples_auto_release():
    values = _sample()
    threshold = float(_true_quantile(np.sort(values), QUANTILE))
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(float(value))

    assert sketch.can_release(threshold * 1.5)
    assert not sketch.can_release(threshold * 0.5)
    assert sketch.is_below_threshold(threshold * 1.5) is True
    assert sketch.is_below_threshold(threshold * 0.5) is False
    assert sketch.is_below_threshold(threshold) in (True, None)


def test_batch_queries_are_faster_than_repeated_queries():
    values = _sample()
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(float(value))

    threshold = float(_true_quantile(np.sort(values), QUANTILE))
    quantiles = list(np.linspace(0, 1, 2048))
    thresholds = list(np.linspace(threshold * 0.5, threshold * 1.5, 2048))

    batch_quantiles = sketch.get_quantile_values(quantiles)
    repeated_quantiles = [sketch.get_quantile_value(q) for q in quantiles]
    assert batch_quantiles == repeated_quantiles

    start = time.perf_counter()
    batch_states = sketch.get_quantile_relations(thresholds, QUANTILE)
    batch_seconds = time.perf_counter() - start

    start = time.perf_counter()
    repeated_states = [
        sketch.get_quantile_status(threshold, QUANTILE) for threshold in thresholds
    ]
    repeated_seconds = time.perf_counter() - start

    assert batch_states == repeated_states
    assert batch_seconds <= repeated_seconds / 3.0


def test_quantile_bounds_contain_reference_quantiles():
    values = _sample()
    sorted_values = np.sort(values)
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(float(value))

    for quantile in (0, 1e-6, 0.1, 0.5, 0.9, QUANTILE, 0.999, 1):
        bounds = sketch.get_quantile_bounds(quantile)
        truth = _true_quantile(sorted_values, quantile)
        assert bounds.lower <= truth <= bounds.upper
