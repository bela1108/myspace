import math
import random
import time

import pytest

from joblib import Parallel, delayed
from joblib.reduction import (
    ExactSum,
    ShardContribution,
    ShardSettlement,
    SettlementStatus,
    exact_sum,
    settle_contributions,
)


REFERENCE_VALUES = [1e16, 1.0, -1e16] * 1800


def _chunked_exact_sum(values, chunk_size):
    return ExactSum(
        ExactSum(values[start : start + chunk_size])
        for start in range(0, len(values), chunk_size)
    ).value


def _settle_shard_chunk(chunk):
    return ShardContribution(
        chunk[0], ExactSum(value for _, value in chunk[1])
    )


def _return_tagged_contribution(shard_id, value):
    return ShardContribution(shard_id, value)


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 17, 101, 1800, 5400])
def test_exact_sum_is_independent_of_chunk_size(chunk_size):
    assert _chunked_exact_sum(REFERENCE_VALUES, chunk_size) == 1800.0
    assert exact_sum(REFERENCE_VALUES) == 1800.0


def test_exact_sum_merge_and_pickle_round_trip():
    import pickle

    partial = ExactSum(REFERENCE_VALUES[:2700])
    restored = pickle.loads(pickle.dumps(partial))
    restored.add(ExactSum(REFERENCE_VALUES[2700:]))
    assert restored.value == 1800.0

    without_infinity = restored.copy()
    without_infinity.add(math.inf)
    without_infinity.remove(math.inf)
    assert without_infinity.value == 1800.0


def test_settlement_uses_stable_ids_across_schedules():
    expected_ids = range(len(REFERENCE_VALUES))
    contributions = list(enumerate(REFERENCE_VALUES))
    expected = settle_contributions(contributions, expected_ids=expected_ids)
    assert expected.value == 1800.0
    assert expected.status is SettlementStatus.COMPLETE
    assert expected.is_complete

    rng = random.Random(1234)
    for _ in range(5):
        rng.shuffle(contributions)
        result = settle_contributions(contributions, expected_ids=expected_ids)
        assert result.value == expected.value
        assert result.status is expected.status


def test_replayed_payloads_are_idempotent():
    contributions = list(enumerate(REFERENCE_VALUES))
    replayed = contributions + contributions[:2500] + contributions[-2500:]
    result = settle_contributions(
        replayed,
        expected_ids=range(len(REFERENCE_VALUES)),
    )
    assert result.value == 1800.0
    assert result.status is SettlementStatus.COMPLETE
    assert result.duplicate_count == 5000
    assert result.received_count == len(REFERENCE_VALUES)


def test_missing_ids_have_explicit_status():
    missing_id = 1
    contributions = [
        (index, value)
        for index, value in enumerate(REFERENCE_VALUES)
        if index != missing_id
    ]
    result = settle_contributions(
        contributions,
        expected_ids=range(len(REFERENCE_VALUES)),
    )
    assert result.value == 1799.0
    assert result.status is SettlementStatus.MISSING
    assert result.missing_ids == (missing_id,)
    assert not result.is_complete


def test_conflicting_ids_are_excluded_independently_of_order():
    shard_id = 7
    original = REFERENCE_VALUES[shard_id]
    expected_ids = range(len(REFERENCE_VALUES))
    expected = exact_sum(
        value
        for index, value in enumerate(REFERENCE_VALUES)
        if index != shard_id
    )

    for conflicting_value in (math.nan, 42.0, -original):
        contributions = list(enumerate(REFERENCE_VALUES)) + [
            (shard_id, conflicting_value)
        ]
        result = settle_contributions(contributions, expected_ids=expected_ids)
        assert math.isfinite(result.value)
        assert result.value == expected
        assert result.status is SettlementStatus.CONFLICT
        assert result.conflict_ids == (shard_id,)
        assert shard_id not in result.missing_ids

        shuffled = contributions[:]
        random.Random(shard_id).shuffle(shuffled)
        reordered = settle_contributions(shuffled, expected_ids=expected_ids)
        assert reordered.value == result.value
        assert reordered.status is result.status
        assert reordered.conflict_ids == result.conflict_ids


def test_conflict_and_missing_are_both_reported():
    contributions = [
        (index, value)
        for index, value in enumerate(REFERENCE_VALUES[:-1])
    ]
    contributions.append((0, 99.0))
    result = settle_contributions(
        contributions,
        expected_ids=range(len(REFERENCE_VALUES)),
    )
    assert result.status is SettlementStatus.MISSING_AND_CONFLICT
    assert result.missing_ids == (len(REFERENCE_VALUES) - 1,)
    assert result.conflict_ids == (0,)


def test_replayed_conflicting_payload_does_not_grow_conflicts():
    contributions = [(0, 1.0), (0, 2.0), (0, 2.0), (0, 1.0)]
    result = settle_contributions(contributions)
    assert result.value == 0.0
    assert result.status is SettlementStatus.CONFLICT
    assert result.conflicts == {0: (1.0, 2.0)}
    assert result.duplicate_count == 2


def test_partial_exact_sums_from_workers_can_be_settled():
    chunk_size = 30
    chunks = [
        (
            start,
            list(enumerate(REFERENCE_VALUES[start : start + chunk_size], start)),
        )
        for start in range(0, len(REFERENCE_VALUES), chunk_size)
    ]
    results = Parallel(n_jobs=2, backend="threading", return_as="generator_unordered")(
        delayed(_settle_shard_chunk)(chunk) for chunk in chunks
    )
    result = settle_contributions(
        results,
        expected_ids=range(0, len(REFERENCE_VALUES), chunk_size),
    )
    assert result.value == 1800.0
    assert result.status is SettlementStatus.COMPLETE


@pytest.mark.parametrize("n_jobs", [1, 2, 4])
def test_parallel_unordered_reduction_matches_reference(n_jobs):
    contributions = [
        delayed(_return_tagged_contribution)(index, value)
        for index, value in enumerate(REFERENCE_VALUES)
    ]
    stream = Parallel(
        n_jobs=n_jobs,
        backend="threading",
        batch_size=23,
        return_as="generator_unordered",
    )(contributions)
    result = settle_contributions(
        stream,
        expected_ids=range(len(REFERENCE_VALUES)),
    )
    assert result.value == 1800.0
    assert result.status is SettlementStatus.COMPLETE


def test_chunked_worker_results_are_flattened_incrementally():
    def chunk(start):
        return [
            (index, REFERENCE_VALUES[index])
            for index in range(start, min(start + 25, len(REFERENCE_VALUES)))
        ]

    starts = range(0, len(REFERENCE_VALUES), 25)
    results = Parallel(
        n_jobs=2,
        backend="threading",
        return_as="generator_unordered",
    )(delayed(chunk)(start) for start in starts)
    settlement = settle_contributions(
        results,
        expected_ids=range(len(REFERENCE_VALUES)),
    )
    assert settlement.value == 1800.0
    assert settlement.status is SettlementStatus.COMPLETE


def test_streaming_accumulator_folds_before_the_stream_finishes():
    first_value = REFERENCE_VALUES[0]
    sink = ShardSettlement(expected_ids=range(3))

    def contributions():
        yield 0, first_value
        assert sink.value == first_value
        yield 1, 1.0
        assert sink.value == REFERENCE_VALUES[0] + 1.0
        yield 2, -1e16

    sink.update(contributions())
    assert sink.finalize().value == 1.0


def test_fast_reduction_keeps_unordered_stream_overhead_bounded():
    n_shards = 3600
    values = [1e16, 1.0, -1e16] * (n_shards // 3)

    def slow_chunk(start, stop):
        time.sleep(0.005)
        return [
            ShardContribution(index, values[index])
            for index in range(start, stop)
        ]

    chunks = [
        (start, min(start + 150, n_shards))
        for start in range(0, n_shards, 150)
    ]
    parallel = Parallel(
        n_jobs=4,
        backend="threading",
        return_as="generator_unordered",
    )

    start = time.perf_counter()
    consumed = 0
    for batch in parallel(delayed(slow_chunk)(*chunk) for chunk in chunks):
        consumed += len(batch)
    baseline = time.perf_counter() - start
    assert consumed == n_shards

    start = time.perf_counter()
    sink = ShardSettlement(expected_ids=range(n_shards))
    stream = parallel(delayed(slow_chunk)(*chunk) for chunk in chunks)
    for batch in stream:
        sink.update(batch)
    result = sink.finalize()
    reduced = time.perf_counter() - start

    assert result.value == n_shards // 3
    if baseline > 0.02:
        assert reduced <= baseline / 0.75
