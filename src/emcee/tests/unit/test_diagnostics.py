# -*- coding: utf-8 -*-

import random
import tracemalloc

import numpy as np
import pytest

from emcee.diagnostics import (
    DiagnosticBatchError,
    DiagnosticRecord,
    DiagnosticStatus,
    SampleIdentityError,
    align_records,
    check_alignment,
    chunk_samples,
    iter_diagnostic_records,
    iter_sharded_scores,
    merge_shard_results,
    record_signature,
    score_shard,
    stream_scored_samples,
)

N_MEMORY_SAMPLES = 2500
MEMORY_LIMIT_BYTES = 1024 * 1024


def make_samples(count):
    ids = [
        f"sample-{((index * 7919 + 13) % count):05d}" for index in range(count)
    ]
    return [(sample_id, index) for index, sample_id in enumerate(ids)], ids


def mixed_worker(value):
    index = int(value)
    if index == 0:
        return -1.0
    if index == 1:
        return -2.0, []
    if index == 2:
        return -3.0, ["first", "second", "third"]
    if index % 211 == 0:
        return -float(index)
    if index % 97 == 0:
        raise RuntimeError(f"single-item failure {index}")

    length = (0, 1, 2, 5, 13, 37)[index % 6]
    diagnostics = [
        f"diagnostic-{index}-{item_index}" for item_index in range(length)
    ]
    return -float(index), diagnostics


def test_three_diagnostic_states_and_failure_are_distinct():
    samples, ids = make_samples(25)

    records = list(stream_scored_samples(samples, mixed_worker))
    by_position = {record.position: record for record in records}

    assert by_position[0].sample_id == ids[0]
    assert by_position[0].status == DiagnosticStatus.NO_DIAGNOSTICS.value
    assert by_position[0].diagnostics is None
    assert by_position[0].diagnostic_state == "absent"

    assert by_position[1].sample_id == ids[1]
    assert by_position[1].status == DiagnosticStatus.EMPTY_DIAGNOSTICS.value
    assert by_position[1].diagnostics == []
    assert by_position[1].diagnostic_state == "empty"

    assert by_position[2].status == DiagnosticStatus.DIAGNOSTIC_LIST.value
    assert by_position[2].diagnostics == ["first", "second", "third"]
    assert by_position[2].diagnostic_state == "present"

    assert all(record.ok for record in records)


def test_batch_alignment_and_single_item_failure():
    samples, ids = make_samples(130)

    records = list(stream_scored_samples(samples, mixed_worker))

    assert len(records) == len(samples)
    assert [record.sample_id for record in records] == ids
    assert [record.position for record in records] == list(range(len(samples)))

    aligned = list(align_records(samples, records))
    assert all(item.identity_matches for item in aligned)
    assert check_alignment(samples, records).ok

    failed = next(record for record in records if record.position == 97)
    assert failed.sample_id == ids[97]
    assert failed.status == DiagnosticStatus.FAILED.value
    assert failed.log_prob is None
    assert failed.error_type == "RuntimeError"
    assert "single-item failure 97" in failed.error_message

    diagnostic_records = [
        record
        for record in records
        if record.diagnostic_state in {"empty", "present"}
    ]
    assert len(diagnostic_records) == len(records) - 2
    assert all(
        isinstance(record.diagnostics, list) for record in diagnostic_records
    )
    assert any(
        record.status == DiagnosticStatus.EMPTY_DIAGNOSTICS.value
        for record in diagnostic_records
    )
    assert len({len(record.diagnostics) for record in diagnostic_records}) > 1
    assert (
        max(
            len(record.diagnostics)
            for record in diagnostic_records
            if record.diagnostics
        )
        > 1
    )


def test_mapping_and_exception_protocols():
    records = list(
        iter_diagnostic_records(
            ["missing", "empty", "present", "failed", "exception"],
            [
                1.5,
                {"logp": 2.5, "diagnostics": []},
                {
                    "sample_id": "present",
                    "log_prob": 3.5,
                    "diagnostic_list": [{"code": 1}, {"code": 2}],
                },
                {"sample_id": "failed", "ok": False, "error": "bad item"},
                RuntimeError("worker exploded"),
            ],
        )
    )

    assert records[0].status == "no_diagnostics"
    assert records[0].log_prob == 1.5
    assert records[1].diagnostics == []
    assert records[1].status == "empty_diagnostics"
    assert records[2].diagnostics == [{"code": 1}, {"code": 2}]
    assert records[3].status == "failed"
    assert records[3].error_message == "bad item"
    assert records[4].status == "failed"
    assert records[4].error_type == "RuntimeError"


def test_stream_errors_are_isolated_and_can_raise():
    def results():
        yield 1.0
        raise RuntimeError("stream broke")

    records = list(
        iter_diagnostic_records(
            ["first", "second"], results(), on_error="record"
        )
    )
    assert records[0].log_prob == 1.0
    assert records[1].status == "failed"
    assert records[1].error_message == "stream broke"

    with pytest.raises(RuntimeError, match="stream broke"):
        list(
            iter_diagnostic_records(
                ["first", "second"], results(), on_error="raise"
            )
        )


@pytest.mark.parametrize(
    "ids,results",
    [
        (["a"], [1.0, 2.0]),
        (["a", "b"], [1.0]),
    ],
)
def test_count_mismatch_is_reported(ids, results):
    with pytest.raises(DiagnosticBatchError):
        list(iter_diagnostic_records(ids, results))


def test_strict_identity_mismatch():
    with pytest.raises(SampleIdentityError):
        list(
            iter_diagnostic_records(
                ["input-id"],
                [{"sample_id": "worker-id", "log_prob": 1.0}],
                strict_identity=True,
            )
        )

    record = DiagnosticRecord(
        sample_id="worker-id",
        position=0,
        log_prob=1.0,
        diagnostics=[],
        status=DiagnosticStatus.EMPTY_DIAGNOSTICS.value,
    )
    with pytest.raises(SampleIdentityError):
        list(align_records([("input-id", None)], [record], strict=True))


def test_shuffled_shard_merge_matches_independent_scoring():
    samples, ids = make_samples(250)
    direct = list(stream_scored_samples(samples, mixed_worker))

    shards = [
        score_shard(shard, mixed_worker)
        for shard in chunk_samples(samples, 37)
    ]
    assert [shard.shard_id for shard in shards] == list(range(len(shards)))
    assert sum(len(shard.records) for shard in shards) == len(samples)

    rng = random.Random(20261210)
    rng.shuffle(shards)
    merged = list(merge_shard_results(shards))

    assert [record.sample_id for record in merged] == ids
    assert [record.position for record in merged] == list(range(len(samples)))
    assert [record_signature(record) for record in merged] == [
        record_signature(record) for record in direct
    ]

    sharded = list(iter_sharded_scores(samples, mixed_worker, shard_size=37))
    assert [record_signature(record) for record in sharded] == [
        record_signature(record) for record in direct
    ]


def test_2500_mixed_length_stream_keeps_extra_peak_below_one_mib():
    def raw_results():
        for position in range(N_MEMORY_SAMPLES):
            if position == 0:
                yield -1.0
            elif position == 1:
                yield -2.0, []
            else:
                length = (0, 1, 3, 17, 64, 128)[position % 6]
                yield (
                    -float(position),
                    [
                        f"diagnostic-{position}-{item}"
                        for item in range(length)
                    ],
                )

    tracemalloc.start(10)
    baseline_current, _ = tracemalloc.get_traced_memory()
    consumed = 0
    checksum = 0

    try:
        records = iter_diagnostic_records(
            range(N_MEMORY_SAMPLES), raw_results()
        )
        for record in records:
            consumed += 1
            checksum += record.position
            if record.diagnostics is not None:
                checksum += len(record.diagnostics)
            del record

        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert consumed == N_MEMORY_SAMPLES
    assert checksum > 0
    assert peak - baseline_current < MEMORY_LIMIT_BYTES


def test_ensemble_mixed_diagnostic_path_and_legacy_scalars():
    from emcee import EnsembleSampler

    coords = np.array([[0.0], [1.0], [2.0], [7.0]])
    ids = ["sample-a", "sample-b", "sample-c", "sample-g"]

    def mixed_log_prob(position_vector):
        index = int(round(float(position_vector[0])))
        if index == 0:
            return -1.0
        if index == 1:
            return -2.0, []
        return -float(index), [
            f"diag-{index}-{item}" for item in range(index + 1)
        ]

    sampler = EnsembleSampler(4, 1, mixed_log_prob)
    log_prob, blobs = sampler.compute_log_prob(coords)

    np.testing.assert_allclose(log_prob, [-1.0, -2.0, -2.0, -7.0])
    assert blobs.dtype == object
    assert [None if blob is None else len(blob) for blob in blobs] == [
        None,
        0,
        3,
        8,
    ]

    records = sampler.compute_diagnostic_log_prob(coords, sample_ids=ids)
    assert [record.sample_id for record in records] == ids
    assert [record.log_prob for record in records] == [
        -1.0,
        -2.0,
        -2.0,
        -7.0,
    ]
    assert [record.status for record in records] == [
        DiagnosticStatus.NO_DIAGNOSTICS.value,
        DiagnosticStatus.EMPTY_DIAGNOSTICS.value,
        DiagnosticStatus.DIAGNOSTIC_LIST.value,
        DiagnosticStatus.DIAGNOSTIC_LIST.value,
    ]

    sharded = list(
        sampler.iter_sharded_diagnostic_log_prob(
            coords, shard_size=2, sample_ids=ids
        )
    )
    assert [record.sample_id for record in sharded] == ids
    assert [record.log_prob for record in sharded] == [
        -1.0,
        -2.0,
        -2.0,
        -7.0,
    ]

    def scalar_log_prob(position_vector):
        return -0.5 * float(np.sum(position_vector**2))

    scalar_sampler = EnsembleSampler(4, 2, scalar_log_prob)
    scalar_coords = np.random.default_rng(0).normal(size=(4, 2))
    scalar_log_probs, scalar_blobs = scalar_sampler.compute_log_prob(
        scalar_coords
    )
    np.testing.assert_allclose(
        scalar_log_probs,
        -0.5 * np.sum(scalar_coords**2, axis=1),
    )
    assert scalar_blobs is None
