"""Tests for the deterministic sharded under-sampler."""

# Authors: The imbalanced-learn developers
# License: MIT

from collections import Counter

import numpy as np
import pytest
from joblib import parallel_backend
from scipy import sparse
from sklearn.datasets import make_classification
from sklearn.utils._testing import assert_array_equal

from imblearn.under_sampling import (
    ShardedUnderSampler,
    ShardManifest,
    global_reference_selection,
)


def _make_imbalanced(n_samples=600, weights=(0.2, 0.8), n_features=12, seed=0):
    X, y = make_classification(
        n_samples=n_samples,
        n_classes=2,
        weights=list(weights),
        n_informative=6,
        n_redundant=2,
        n_features=n_features,
        n_clusters_per_class=1,
        flip_y=0.0,
        random_state=seed,
    )
    return X, y


def _split_into_shards(X, y, n_shards, rng, shuffled_rows=False):
    n_samples = X.shape[0]
    global_ids = np.arange(n_samples)
    if shuffled_rows:
        global_ids = rng.permutation(n_samples)

    boundaries = np.linspace(0, n_samples, n_shards + 1, dtype=int)
    shards = []
    for shard_id, (start, stop) in enumerate(zip(boundaries[:-1], boundaries[1:])):
        local_positions = np.arange(start, stop)
        ids = global_ids[start:stop]
        shard_X = X[ids] if sparse.issparse(X) else X[ids]
        shards.append((shard_id, shard_X, y[ids], ids, local_positions))
    return shards


def _manifests(sampler, shards, X_minority):
    return [
        sampler.build_manifest(shard_id, shard_X, shard_y, global_ids, X_minority)
        for shard_id, shard_X, shard_y, global_ids, _ in shards
    ]


@pytest.mark.parametrize("n_shards", [1, 2, 3, 5, 7])
@pytest.mark.parametrize("shuffled_rows", [False, True])
def test_shard_matches_global_reference(n_shards, shuffled_rows):
    X, y = _make_imbalanced()
    rng = np.random.default_rng(7)
    sampler = ShardedUnderSampler(chunk_size=37)
    ref_ids, ref_quotas = global_reference_selection(X, y, chunk_size=37, n_neighbors=3)

    shards = _split_into_shards(X, y, n_shards, rng, shuffled_rows=shuffled_rows)
    selected = sampler.fit_resample_shards(
        [(sid, sx, sy, ids) for sid, sx, sy, ids, _ in shards]
    )

    assert_array_equal(selected, ref_ids)
    assert dict(sampler.sampling_strategy_) == dict(ref_quotas)
    kept_counts = Counter(y[selected].tolist())
    for label, quota in ref_quotas.items():
        assert kept_counts[label] == quota


def test_merge_order_independent():
    X, y = _make_imbalanced()
    rng = np.random.default_rng(11)
    sampler = ShardedUnderSampler(chunk_size=31)
    ref_ids, _ = global_reference_selection(X, y, chunk_size=31, n_neighbors=3)
    shards = _split_into_shards(X, y, 6, rng, shuffled_rows=True)
    manifests = _manifests(sampler, shards, X[y == np.min(np.unique(y))])

    selected_a = sampler.merge_manifests(manifests)
    selected_b = sampler.merge_manifests(list(reversed(manifests)))
    rng.shuffle(manifests)
    selected_c = sampler.merge_manifests(manifests)

    assert_array_equal(selected_a, ref_ids)
    assert_array_equal(selected_b, ref_ids)
    assert_array_equal(selected_c, ref_ids)


def test_parallel_manifest_scoring_matches_serial():
    X, y = _make_imbalanced()
    rng = np.random.default_rng(29)
    shards = _split_into_shards(X, y, 5, rng, shuffled_rows=True)
    shard_tuples = [(sid, sx, sy, ids) for sid, sx, sy, ids, _ in shards]
    X_minority = X[y == np.min(np.unique(y))]
    sampler = ShardedUnderSampler(chunk_size=47)

    serial_manifests = [
        sampler.build_manifest(sid, sx, sy, ids, X_minority)
        for sid, sx, sy, ids in shard_tuples
    ]
    # The threading backend exercises concurrent scheduling without relying
    # on process-level semaphores that are unavailable in sandboxes.
    with parallel_backend("threading", n_jobs=2):
        parallel_manifests = sampler.build_manifests_parallel(
            shard_tuples, X_minority, n_jobs=2
        )

    assert len(parallel_manifests) == len(serial_manifests)
    for serial_manifest, parallel_manifest in zip(serial_manifests, parallel_manifests):
        assert serial_manifest.shard_id == parallel_manifest.shard_id
        assert_array_equal(serial_manifest.global_ids, parallel_manifest.global_ids)
        np.testing.assert_allclose(serial_manifest.scores, parallel_manifest.scores)

    ref_ids, _ = global_reference_selection(X, y, chunk_size=47, n_neighbors=3)
    assert_array_equal(sampler.merge_manifests(parallel_manifests), ref_ids)


def test_distance_ties_broken_by_global_id():
    # Majority candidates (0, a), (0, -a) and (0, 2a) are equidistant to the
    # two minority rows along the second axis. Ties must resolve by global id.
    X = np.array(
        [
            [5.0, 1.0],
            [5.0, -1.0],
            [5.0, 2.0],
            [5.0, 10.0],
            [0.0, 1.0],
            [0.0, -1.0],
        ]
    )
    y = np.array([1, 1, 1, 1, 0, 0])
    sampler = ShardedUnderSampler(sampling_strategy={1: 2}, n_neighbors=2)
    ref_ids, quotas = global_reference_selection(
        X, y, sampling_strategy={1: 2}, n_neighbors=2, chunk_size=2
    )

    assert dict(quotas) == {1: 2}
    assert_array_equal(ref_ids, np.array([0, 1, 4, 5]))

    shards = [
        (0, X[[0, 2, 4]], y[[0, 2, 4]], np.array([0, 2, 4])),
        (1, X[[1, 3, 5]], y[[1, 3, 5]], np.array([1, 3, 5])),
    ]
    selected = sampler.fit_resample_shards(shards)
    assert_array_equal(selected, ref_ids)


def test_minority_class_split_across_shards():
    X, y = _make_imbalanced(n_samples=500, seed=3)
    rng = np.random.default_rng(5)
    # Every shard receives both classes, including minority rows.
    shards = _split_into_shards(X, y, 8, rng, shuffled_rows=True)
    for _, _, shard_y, _, _ in shards:
        assert len(np.unique(shard_y)) == 2

    sampler = ShardedUnderSampler(chunk_size=29)
    ref_ids, _ = global_reference_selection(X, y, chunk_size=29, n_neighbors=3)
    selected = sampler.fit_resample_shards(
        [(sid, sx, sy, ids) for sid, sx, sy, ids, _ in shards]
    )
    assert_array_equal(selected, ref_ids)


def test_dedup_and_late_shard_recovery():
    X, y = _make_imbalanced()
    rng = np.random.default_rng(13)
    sampler = ShardedUnderSampler(chunk_size=41)
    ref_ids, _ = global_reference_selection(X, y, chunk_size=41, n_neighbors=3)
    shards = _split_into_shards(X, y, 5, rng, shuffled_rows=True)
    X_minority = X[y == np.min(np.unique(y))]
    manifests = _manifests(sampler, shards, X_minority)

    # First delivery misses the last shard and duplicates shard 0 rows.
    partial = manifests[:-1]
    duplicate = ShardManifest(
        # A late, corrupted retransmission of shard 0. The coordinator keeps
        # the first delivery of every global id and discards later copies.
        shard_id=99,
        global_ids=manifests[0].global_ids,
        labels=manifests[0].labels,
        scores=manifests[0].scores + 100.0,
    )
    partial_with_duplicate = partial + [duplicate]
    deduped = sampler.merge_manifests(partial_with_duplicate)
    assert deduped.size < ref_ids.size

    # Recovering the missing shard reconciles to the same global selection
    # when the late duplicate is appended after the original deliveries.
    recovered = sampler.merge_manifests(manifests + [duplicate])
    assert_array_equal(recovered, ref_ids)

    # The deliberately corrupted duplicate scores must never win.
    ids, labels, scores = ShardedUnderSampler._merge_manifests(manifests + [duplicate])
    duplicate_mask = np.isin(ids, manifests[0].global_ids)
    duplicated_rows = ids[duplicate_mask]
    original_scores = dict(
        zip(
            manifests[0].global_ids.tolist(),
            manifests[0].scores.tolist(),
        )
    )
    merged_scores = dict(zip(ids.tolist(), scores.tolist()))
    for row_id in duplicated_rows.tolist():
        assert merged_scores[row_id] == original_scores[row_id]


def test_sparse_inputs_match_dense_reference():
    X, y = _make_imbalanced(n_features=40)
    X_sparse = sparse.csr_matrix(X)
    sampler = ShardedUnderSampler(chunk_size=33)
    dense_ref, _ = global_reference_selection(X, y, chunk_size=33, n_neighbors=3)
    sparse_ref, _ = global_reference_selection(
        X_sparse, y, chunk_size=33, n_neighbors=3
    )
    assert_array_equal(sparse_ref, dense_ref)

    rng = np.random.default_rng(17)
    shards = _split_into_shards(X_sparse, y, 4, rng, shuffled_rows=True)
    selected = sampler.fit_resample_shards(
        [(sid, sx, sy, ids) for sid, sx, sy, ids, _ in shards]
    )
    assert_array_equal(selected, dense_ref)


def test_build_outputs_is_vectorised_and_order_stable():
    X, y = _make_imbalanced()
    rng = np.random.default_rng(19)
    weights_1d = rng.normal(size=X.shape[0])
    weights_2d = rng.normal(size=(X.shape[0], 3))
    selected = np.sort(rng.choice(X.shape[0], size=80, replace=False))

    X_sel, y_sel, w1_sel = ShardedUnderSampler.build_outputs(
        X, y, selected, weights=weights_1d
    )
    _, _, w2_sel = ShardedUnderSampler.build_outputs(X, y, selected, weights=weights_2d)
    assert_array_equal(X_sel, X[selected])
    assert_array_equal(y_sel, y[selected])
    assert_array_equal(w1_sel, weights_1d[selected])
    assert_array_equal(w2_sel, weights_2d[selected])

    X_sparse = sparse.csr_matrix(X)
    Xs_sel, ys_sel = ShardedUnderSampler.build_outputs(X_sparse, y, selected)
    assert sparse.issparse(Xs_sel)
    assert_array_equal(Xs_sel.toarray(), X[selected])
    assert_array_equal(ys_sel, y[selected])


def test_fit_resample_matches_reference_and_sets_attributes():
    X, y = _make_imbalanced()
    sampler = ShardedUnderSampler(chunk_size=43)
    X_res, y_res = sampler.fit_resample(X, y)
    ref_ids, _ = global_reference_selection(X, y, chunk_size=43, n_neighbors=3)

    assert_array_equal(sampler.sample_indices_, ref_ids)
    assert_array_equal(X_res, X[ref_ids])
    assert_array_equal(y_res, y[ref_ids])
    assert sampler.class_counts_[0] == Counter(y.tolist())[0]
    assert sampler.minority_class_ == 0


def test_multi_class_global_quotas_match_counts():
    rng = np.random.default_rng(23)
    n = 400
    X = rng.normal(size=(n, 10))
    y = np.array([0] * 40 + [1] * 120 + [2] * 240)
    rng.shuffle(y)
    sampler = ShardedUnderSampler(sampling_strategy="all", chunk_size=35)
    selected, _ = global_reference_selection(
        X, y, sampling_strategy="all", chunk_size=35, n_neighbors=3
    )
    shard_ids = np.array_split(np.arange(n), [110, 260])
    shards = [(sid, X[ids], y[ids], ids) for sid, ids in enumerate(shard_ids)]
    shard_selected = sampler.fit_resample_shards(shards)
    assert_array_equal(shard_selected, selected)
    assert Counter(y[shard_selected].tolist()) == {0: 40, 1: 40, 2: 40}


@pytest.mark.parametrize("n_shards", [2, 4, 8, 13])
def test_2500_rows_any_split_and_permutation_match_reference(n_shards):
    rng = np.random.default_rng(31)
    n_rows = 2500
    X = rng.normal(size=(n_rows, 64))
    y = np.array([0] * 250 + [1] * (n_rows - 250))
    rng.shuffle(y)
    sampler = ShardedUnderSampler(chunk_size=128)
    ref_ids, ref_quotas = global_reference_selection(
        X, y, chunk_size=128, n_neighbors=3
    )

    permutation = rng.permutation(n_rows)
    boundaries = np.linspace(0, n_rows, n_shards + 1, dtype=int)
    shards = []
    for shard_id, (start, stop) in enumerate(zip(boundaries[:-1], boundaries[1:])):
        ids = permutation[start:stop]
        shards.append((shard_id, X[ids], y[ids], ids))

    selected = sampler.fit_resample_shards(shards)
    assert_array_equal(selected, ref_ids)
    # Every class quota must match the offline reference item by item.
    selected_counts = Counter(y[selected].tolist())
    for label, quota in ref_quotas.items():
        assert selected_counts[label] == quota


def test_manifest_validates_shapes():
    with pytest.raises(ValueError, match="same shape"):
        ShardManifest(
            shard_id=0,
            global_ids=np.arange(5),
            labels=np.zeros(4, dtype=int),
            scores=np.zeros(5),
        )
    with pytest.raises(ValueError, match="one-dimensional"):
        ShardManifest(
            shard_id=0,
            global_ids=np.zeros((2, 2), dtype=int),
            labels=np.zeros(4, dtype=int),
            scores=np.zeros(4),
        )


def test_merge_requires_manifests():
    with pytest.raises(ValueError, match="At least one shard manifest"):
        ShardedUnderSampler().merge_manifests([])
    with pytest.raises(ValueError, match="At least one shard"):
        ShardedUnderSampler().fit_resample_shards([])


def test_sampling_strategy_dict_quotas_are_respected():
    X, y = _make_imbalanced()
    sampler = ShardedUnderSampler(sampling_strategy={1: 25}, chunk_size=37)
    sampler.fit_resample(X, y)
    selected = sampler.sample_indices_
    assert Counter(y[selected].tolist()) == {0: 120, 1: 25}
    ref_ids, quotas = global_reference_selection(
        X, y, sampling_strategy={1: 25}, chunk_size=37, n_neighbors=3
    )
    assert dict(quotas) == {1: 25}
    assert_array_equal(selected, ref_ids)
