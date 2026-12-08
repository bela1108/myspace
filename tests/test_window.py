"""Tests for sliding-window DDSketches."""
import random
import tracemalloc

from ddsketch import DDSketch
from ddsketch.window import DEFAULT_WINDOW_SIZE
from ddsketch.window import SlidingWindowDDSketch


RELATIVE_ACCURACY = 0.01
QUANTILES = (0.5, 0.9, 0.99)


def test_expired_interval_does_not_affect_window_quantiles():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)

    window.advance_to(2)
    for value in (10000.0, 10000.0, 10000.0):
        assert window.add(0, "extreme", value)
    assert window.add(1, "normal", 1.0)
    assert window.add(2, "normal", 2.0)

    window.advance_to(3)

    assert window.count == 2
    assert window.get_quantile_value(0.99) < 10.0
    assert not window.quantile_exceeds(0.99, 10.0)
    assert not window.add(0, "extreme", 10000.0)
    assert window.count == 2


def test_out_of_order_shards_match_offline_reference():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    reference = DDSketch(RELATIVE_ACCURACY)
    values = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]

    window.advance_to(2)
    assert window.add(2, "a", values[0])
    assert window.add(1, "b", values[1])
    assert window.add(2, "a", values[2])
    assert window.add(1, "b", values[3])
    assert window.add(2, "c", values[4])
    assert window.add(1, "a", values[5])
    for value in values:
        reference.add(value)

    for quantile in QUANTILES:
        assert window.get_quantile_value(quantile) == reference.get_quantile_value(quantile)


def test_partial_expiration_keeps_only_valid_intervals():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    reference = DDSketch(RELATIVE_ACCURACY)
    window.advance_to(4)

    assert not window.add(1, "expired", 100.0)
    for value in (1.0, 2.0):
        assert window.add(2, "valid", value)
        reference.add(value)
    for value in (3.0, 4.0):
        assert window.add(4, "valid", value)
        reference.add(value)

    assert window.count == 4
    for quantile in QUANTILES:
        assert window.get_quantile_value(quantile) == reference.get_quantile_value(quantile)


def test_replacing_shard_removes_only_that_shard():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    window.advance_to(2)

    assert window.add_many(0, "corrected", [1.0, 2.0])
    assert window.add_many(0, "stable", [30.0, 40.0])
    assert window.replace_many(0, "corrected", [10.0, 20.0])

    reference = DDSketch(RELATIVE_ACCURACY)
    for value in (10.0, 20.0, 30.0, 40.0):
        reference.add(value)

    assert window.count == 4
    for quantile in QUANTILES:
        assert window.get_quantile_value(quantile) == reference.get_quantile_value(quantile)


def test_cross_process_shard_merge_and_replace():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    first = DDSketch(RELATIVE_ACCURACY)
    second = DDSketch(RELATIVE_ACCURACY)
    reference = DDSketch(RELATIVE_ACCURACY)
    window.advance_to(2)

    for value in (1.0, 2.0):
        first.add(value)
    for value in (10.0, 20.0):
        second.add(value)
        reference.add(value)

    assert window.add_shard(0, "remote", first)
    assert window.replace_shard(0, "remote", second)

    assert window.count == 2
    for quantile in QUANTILES:
        assert window.get_quantile_value(quantile) == reference.get_quantile_value(quantile)


def test_empty_correction_removes_only_corrected_shard():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    assert window.add(0, "corrected", 1.0)
    assert window.add(0, "stable", 2.0)

    assert window.replace_shard(0, "corrected", window.new_sketch())

    assert window.count == 1
    assert set(window._buckets[0]) == {"stable"}


def test_sixty_intervals_match_offline_window_and_stay_under_memory_limit():
    rng = random.Random(20261209)
    window = SlidingWindowDDSketch(
        window_size=DEFAULT_WINDOW_SIZE,
        relative_accuracy=RELATIVE_ACCURACY,
    )
    offline_values = []

    tracemalloc.start()
    try:
        for interval in range(60):
            window.advance_to(interval)
            values = [rng.lognormvariate(2.0, 0.4) for _ in range(2000)]
            offline_values.extend(values)
            assert window.add_many(interval, "single-shard", values)
            del offline_values[: max(0, len(offline_values) - DEFAULT_WINDOW_SIZE * 2000)]

            if interval % 10 == 9:
                reference = DDSketch(RELATIVE_ACCURACY)
                for value in offline_values:
                    reference.add(value)
                for quantile in QUANTILES:
                    assert window.get_quantile_value(quantile) == reference.get_quantile_value(
                        quantile
                    )

        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert window.count == DEFAULT_WINDOW_SIZE * 2000
    assert peak < 2 * 1024 * 1024


def test_advancing_one_interval_removes_only_expired_bucket():
    window = SlidingWindowDDSketch(window_size=3, relative_accuracy=RELATIVE_ACCURACY)
    assert window.add(0, "a", 1.0)
    window.advance_to(1)
    assert window.add(1, "a", 2.0)
    window.advance_to(2)
    assert window.add(2, "a", 3.0)

    window.advance_to(3)

    assert 0 not in window._buckets
    assert window.add(3, "a", 4.0)
    assert set(window._buckets) == {1, 2, 3}
    assert window.count == 3


def test_empty_window_quantile_returns_none():
    window = SlidingWindowDDSketch(window_size=3)

    assert window.count == 0
    assert window.get_quantile_value(0.99) is None
    assert not window.quantile_exceeds(0.99, 1.0)
