import tracemalloc

import numpy as np
import pytest
from scipy.sparse import csr_matrix
from sklearn.utils._testing import assert_array_equal

from imblearn.under_sampling import (
    Shard,
    ShardedTomekLinks,
    TomekLinks,
    merge_shards,
    sharded_tomek_links,
)

MIB = 1024**2


def pair_control(n_pairs):
    """Exact one-dimensional control used by the task feasibility probe."""
    x = np.r_[
        np.arange(n_pairs, dtype=float),
        np.arange(n_pairs, dtype=float) + 0.09,
    ].reshape(-1, 1)
    y = np.r_[np.zeros(n_pairs, dtype=int), np.ones(n_pairs, dtype=int)]
    ids = np.arange(2 * n_pairs)
    first_shard = np.r_[np.arange(n_pairs - 1), [2 * n_pairs - 1]]
    second_shard = np.r_[np.arange(n_pairs, 2 * n_pairs - 1), [n_pairs - 1]]
    return x, y, ids, first_shard, second_shard


def random_shards(ids, x, y, *, n_shards=7, seed=17):
    rng = np.random.default_rng(seed)
    assignment = rng.integers(0, n_shards, size=ids.shape[0])
    shards = []
    for shard_id in range(n_shards):
        positions = np.flatnonzero(assignment == shard_id)
        if positions.size == 0:
            continue
        rng.shuffle(positions)
        shards.append(
            Shard(
                ids=ids[positions],
                X=x[positions],
                y=y[positions],
                shard_id=shard_id,
            )
        )
    rng.shuffle(shards)
    return shards


@pytest.mark.parametrize("n_pairs", [27, 1500])
def test_official_pair_control_preserves_global_decision(n_pairs):
    x, y, ids, first_index, second_index = pair_control(n_pairs)

    reference = TomekLinks(sampling_strategy="all")
    reference.fit_resample(x, y)
    expected_ids = ids[reference.sample_indices_]

    naive_kept = []
    for index in (first_index, second_index):
        local = TomekLinks(sampling_strategy="all")
        local.fit_resample(x[index], y[index])
        naive_kept.extend(index[local.sample_indices_].tolist())

    shards = [
        Shard(ids=second_index, X=x[second_index], y=y[second_index]),
        Shard(ids=first_index, X=x[first_index], y=y[first_index]),
    ]
    result = ShardedTomekLinks(sampling_strategy="all").fit(shards).result()

    assert expected_ids.tolist() == []
    assert len(naive_kept) == 2 * n_pairs - 2
    assert result.kept_ids.tolist() == expected_ids.tolist()
    assert result.removed_ids.tolist() == ids.tolist()


@pytest.mark.parametrize(
    ("strategy", "expected_kept", "expected_class_counts"),
    [
        ("all", 0, [0, 0]),
        ("auto", 1500, [1500, 0]),
        ("majority", 1500, [0, 1500]),
    ],
)
def test_official_pair_class_retention_strategies(
    strategy, expected_kept, expected_class_counts
):
    x, y, ids, first_index, second_index = pair_control(1500)
    shards = [
        Shard(ids=first_index, X=x[first_index], y=y[first_index]),
        Shard(ids=second_index, X=x[second_index], y=y[second_index]),
    ]

    reference = TomekLinks(sampling_strategy=strategy)
    reference.fit_resample(x, y)
    result = ShardedTomekLinks(sampling_strategy=strategy).fit(shards).result()

    assert len(result.kept_ids) == expected_kept
    assert result.kept_ids.tolist() == ids[reference.sample_indices_].tolist()
    assert np.bincount(result.y_resampled.astype(int), minlength=2).tolist() == (
        expected_class_counts
    )


@pytest.mark.parametrize(
    "strategy",
    [
        "auto",
        "majority",
        "not minority",
        "not majority",
        "all",
        [0],
        [1],
    ],
)
def test_shuffled_shards_match_combined_strategy_reference(strategy):
    rng = np.random.default_rng(130)
    n_samples = 90
    x = rng.normal(size=(n_samples, 6))
    y = rng.integers(0, 2, size=n_samples)
    y[:45] = 0
    y[45:] = 1
    ids = np.arange(n_samples)

    reference = TomekLinks(sampling_strategy=strategy)
    reference.fit_resample(x, y)
    expected_indices = reference.sample_indices_

    shards = random_shards(ids, x, y, n_shards=8, seed=131)
    engine = ShardedTomekLinks(sampling_strategy=strategy)
    x_resampled, y_resampled = engine.fit_resample(shards)
    result = engine.result()

    assert result.kept_ids.tolist() == expected_indices.tolist()
    assert_array_equal(x_resampled, x[expected_indices])
    assert_array_equal(y_resampled, y[expected_indices])


def test_distance_ties_use_stable_identifier_order():
    x = np.array([[0.0], [-0.09], [0.09], [10.0]])
    y = np.array([0, 1, 1, 0])
    ids = np.arange(4)

    result = sharded_tomek_links(
        [Shard(ids=ids, X=x, y=y)],
        sampling_strategy="all",
    )

    assert result.nearest_indices.tolist() == [1, 0, 0, 2]
    assert result.kept_ids.tolist() == [2, 3]

    shuffled = random_shards(ids, x, y, n_shards=3, seed=19)
    shuffled_result = ShardedTomekLinks(sampling_strategy="all").fit(shuffled).result()
    assert shuffled_result.kept_ids.tolist() == result.kept_ids.tolist()


def test_string_identifiers_and_empty_shard_merge():
    rng = np.random.default_rng(21)
    n_samples = 40
    x = rng.normal(size=(n_samples, 4))
    y = rng.integers(0, 2, n_samples)
    ids = np.array([f"sample-{index:04d}" for index in range(n_samples)])

    shards = random_shards(ids, x, y, n_shards=5, seed=22)
    empty_shard = Shard(
        ids=np.array([], dtype=str),
        X=csr_matrix((0, 4)),
        y=np.array([], dtype=int),
    )
    engine = ShardedTomekLinks(sampling_strategy="all").fit([empty_shard, *shards])
    result = engine.result()

    reference = TomekLinks(sampling_strategy="all")
    reference.fit_resample(x, y)
    expected_ids = ids[reference.sample_indices_]

    assert result.kept_ids.tolist() == expected_ids.tolist()
    assert result.kept_ids[0] <= result.kept_ids[-1]

    parts = [engine.process_shard(shard) for shard in shards]
    merged = merge_shards(parts)
    assert merged.ids.tolist() == result.kept_ids.tolist()
    assert_array_equal(merged.y, result.y_resampled)


def test_duplicate_identifiers_are_rejected():
    shards = [
        Shard(ids=np.array([0, 1]), X=np.array([[0.0], [1.0]]), y=np.array([0, 1])),
        Shard(ids=np.array([1, 2]), X=np.array([[2.0], [3.0]]), y=np.array([0, 1])),
    ]
    with pytest.raises(ValueError, match="unique"):
        ShardedTomekLinks().fit(shards)


def test_sparse_load_memory_and_unordered_identifier_output():
    rng = np.random.default_rng(20261210)
    n_samples = 3000
    n_features = 16384
    n_nonzero_per_row = 16

    row_indices = []
    column_indices = []
    values = []
    for row in range(n_samples):
        columns = rng.choice(n_features, size=n_nonzero_per_row, replace=False)
        row_indices.append(np.full(n_nonzero_per_row, row, dtype=np.intp))
        column_indices.append(columns.astype(np.intp))
        values.append(rng.normal(size=n_nonzero_per_row))

    x = csr_matrix(
        (
            np.concatenate(values),
            (np.concatenate(row_indices), np.concatenate(column_indices)),
        ),
        shape=(n_samples, n_features),
        dtype=np.float64,
    )
    y = rng.integers(0, 2, size=n_samples).astype(int)
    ids = np.arange(n_samples)
    shards = random_shards(ids, x, y, n_shards=11, seed=20261211)

    tracemalloc.start()
    engine = ShardedTomekLinks(sampling_strategy="all", block_size=80)
    result = engine.fit(shards).result()
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert peak_bytes < 96 * MIB, f"peak traced memory is {peak_bytes / MIB:.1f} MiB"

    reference = TomekLinks(sampling_strategy="all")
    reference.fit_resample(x, y)
    assert result.kept_ids.tolist() == reference.sample_indices_.tolist()
    assert np.all(np.diff(result.kept_ids) >= 0)
    assert result.X_resampled.shape[1] == n_features
