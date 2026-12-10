# -*- coding: UTF-8 -*-

import numpy as np
import pytest

from dtaidistance import dtw, dtw_barycenter, util_numpy  # noqa: F401
from dtaidistance.sharded_dba import (
    ShardedDBATrainer,
    TrajectoryRecord,
    TrajectoryShard,
    WeightedAlignmentAccumulator,
    load_trajectory_shards,
    load_checkpoint,
    save_checkpoint,
    train_device_trajectories,
    train_sharded_dba,
)


pytestmark = pytest.mark.skipif("util_numpy.test_without_numpy()")


@pytest.fixture
def small_case():
    rng = np.random.default_rng(98098)
    length = 24
    count = 36
    center = np.cos(np.arange(length) / 8.0)
    sequences = np.asarray(
        [center + rng.normal(scale=0.045, size=length) for _ in range(count)]
    )
    weights = rng.uniform(0.75, 1.25, size=count)
    weights[::9] = 0.0
    ids = [f"device-{index:03d}" for index in range(count)]
    records = [
        TrajectoryRecord(ids[index], sequences[index], float(weights[index]))
        for index in range(count)
    ]
    shards = [
        TrajectoryShard(f"shard-{index // 9:03d}", records[index : index + 9])
        for index in range(0, count, 9)
    ]
    return center, sequences, weights, ids, records, shards


def test_unweighted_sharded_matches_c_dba(small_case):
    center, sequences, _, _, _, _ = small_case
    reference = dtw_barycenter.dba_loop(
        sequences,
        c=center.copy(),
        max_it=3,
        window=4,
        use_c=True,
        thr=None,
    )
    result = train_device_trajectories(
        sequences,
        center,
        stages=3,
        shard_size=8,
        window=4,
        use_c=True,
    )
    assert result.center.shape == center.shape
    assert np.max(np.abs(result.center - reference)) < 1e-12
    assert len(result.history) == 3
    assert np.isfinite(result.target_value)
    expected_target = float(
        np.mean(
            [
                dtw.distance(result.center, sequence, use_c=True, window=4)
                for sequence in sequences
            ]
        )
    )
    assert abs(result.target_value - expected_target) < 1e-12


def test_weighted_c_and_python_accumulation_agree(small_case):
    center, sequences, weights, _, _, shards = small_case
    c_result = train_sharded_dba(shards, center, stages=3, window=4, use_c=True)
    py_result = train_sharded_dba(shards, center, stages=3, window=4, use_c=False)
    assert np.max(np.abs(c_result.center - py_result.center)) < 1e-10
    for c_history, py_history in zip(c_result.history, py_result.history):
        assert np.max(np.abs(c_history - py_history)) < 1e-10
    active_weights = weights[weights > 0.0]
    expected_target = sum(
        float(weights[index])
        * dtw.distance(c_result.center, sequences[index], use_c=True, window=4)
        for index in range(len(sequences))
        if weights[index] > 0.0
    ) / float(active_weights.sum())
    assert abs(c_result.target_value - expected_target) < 1e-12


def test_shard_and_record_order_is_canonical(small_case):
    center, _, _, _, _, shards = small_case
    ordered = train_sharded_dba(shards, center, stages=2, window=4)
    permuted = train_sharded_dba(list(reversed(shards)), center, stages=2, window=4)
    assert np.max(np.abs(ordered.center - permuted.center)) < 1e-12

    reversed_records = [
        TrajectoryShard(shard.id, list(reversed(shard.records)))
        for shard in reversed(shards)
    ]
    reordered = train_sharded_dba(reversed_records, center, stages=2, window=4)
    assert np.max(np.abs(ordered.center - reordered.center)) < 1e-12


def test_file_enumeration_order_is_sorted(tmp_path, small_case):
    center, sequences, _, ids, _, _ = small_case
    for shard_index, start in enumerate(range(0, len(sequences), 9)):
        end = min(start + 9, len(sequences))
        np.save(tmp_path / f"device-{shard_index:02d}.npy", sequences[start:end])

    loaded = load_trajectory_shards(tmp_path)
    assert [shard.id for shard in loaded] == [
        "device-00",
        "device-01",
        "device-02",
        "device-03",
    ]

    reference_shards = [
        TrajectoryShard(
            f"device-{index // 9:02d}",
            [
                TrajectoryRecord(f"device-{row:06d}", sequences[row])
                for row in range(index, min(index + 9, len(sequences)))
            ],
        )
        for index in range(0, len(sequences), 9)
    ]
    reference = train_sharded_dba(reference_shards, center, stages=2, window=4)
    loaded_result = train_sharded_dba(loaded, center, stages=2, window=4)
    assert np.max(np.abs(loaded_result.center - reference.center)) < 1e-12


def test_checkpoint_resume_and_late_shard(small_case, tmp_path):
    center, _, _, _, _, shards = small_case
    full = ShardedDBATrainer(center, window=4)
    full.run(shards, stages=3)

    checkpoint_path = tmp_path / "dba-checkpoint.npz"
    trainer = ShardedDBATrainer(center, window=4)
    trainer.run(shards, stages=2)
    save_checkpoint(checkpoint_path, trainer)

    restored = load_checkpoint(checkpoint_path)
    assert restored.stage == 2
    assert np.max(np.abs(restored.center - trainer.center)) == 0.0
    restored.run(shards, stages=1)
    assert np.max(np.abs(restored.center - full.center)) < 1e-12

    partial = ShardedDBATrainer(center, window=4)
    partial.run(shards[:-1], stages=2)
    late_checkpoint = tmp_path / "late-checkpoint.npz"
    save_checkpoint(late_checkpoint, partial)
    late_restored = load_checkpoint(late_checkpoint)
    late_restored.run(shards, stages=1)

    mixed_reference = ShardedDBATrainer(center, window=4)
    mixed_reference.run(shards[:-1], stages=2)
    mixed_reference.run(shards, stages=1)
    assert np.max(np.abs(late_restored.center - mixed_reference.center)) < 1e-12
    assert np.max(np.abs(late_restored.history[1] - partial.history[1])) == 0.0


def test_late_shard_in_same_stage_matches_pooled_update(small_case):
    center, _, _, _, _, shards = small_case
    pooled = ShardedDBATrainer(center, window=4)
    pooled.begin_stage()
    for shard in shards:
        pooled.add_shard(shard)
    pooled.finish_stage()

    late = ShardedDBATrainer(center, window=4)
    late.begin_stage()
    for shard in shards[:-1]:
        late.add_shard(shard)
    late.add_shard(shards[-1])
    late.finish_stage()
    assert np.max(np.abs(late.center - pooled.center)) == 0.0


def test_accumulator_uses_one_state_per_center_position():
    accumulator = WeightedAlignmentAccumulator(length=5, ndim=1)
    record = TrajectoryRecord("point", np.arange(5, dtype=np.float64), weight=2.0)
    accumulator.add_path(record, [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)])
    center = accumulator.center()
    assert center.shape == (5,)
    assert np.allclose(center, np.arange(5, dtype=np.float64))
    assert accumulator.denominator.tolist() == [2.0] * 5
    assert accumulator.alignment_count == 5
    assert not hasattr(accumulator, "pair_history")


def test_720_by_140_three_stages_matches_fixed_seed_reference():
    rng = np.random.default_rng(6)
    length = 140
    count = 720
    initial_center = np.cos(np.arange(length) / 15.0)
    sequences = np.asarray(
        [
            initial_center.copy() + rng.normal(scale=0.04, size=length)
            for _ in range(count)
        ]
    )
    weights = np.ones(count, dtype=np.float64)
    weights[::3] = 0.0
    for index in np.flatnonzero(weights == 0.0):
        sequences[index] = sequences[index] + 14.0

    reference, reference_history = dtw_barycenter.dba_loop(
        sequences,
        c=initial_center.copy(),
        mask=weights.astype(bool),
        max_it=3,
        window=5,
        use_c=True,
        keep_averages=True,
        thr=None,
    )
    result = train_device_trajectories(
        sequences,
        initial_center,
        stages=3,
        shard_size=60,
        weights=weights,
        window=5,
        use_c=True,
    )

    assert result.center.shape == (length,)
    assert np.max(np.abs(result.center - reference)) <= 1e-8
    assert len(result.history) == len(reference_history) == 3
    assert (
        max(np.max(np.abs(a - b)) for a, b in zip(result.history, reference_history))
        <= 1e-8
    )
    shape_shift = float(np.max(np.abs(result.center - initial_center)))
    assert 0.03 < shape_shift < 0.06
    assert np.isfinite(result.target_value)
