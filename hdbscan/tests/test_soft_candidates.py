"""Tests for the chunked, streaming sparse soft-membership API."""

import warnings

import numpy as np
import pytest
from sklearn.datasets import make_blobs
from sklearn.preprocessing import StandardScaler
from sklearn.utils import shuffle
from sklearn.utils._testing import assert_array_equal

from hdbscan import HDBSCAN, approximate_predict, membership_vector
from hdbscan.prediction import (
    SoftMembershipCandidates,
    soft_membership_candidates,
)


def _clusterer_with_noise():
    X, _ = make_blobs(n_samples=600, centers=3, cluster_std=0.6,
                      random_state=10)
    X = StandardScaler().fit_transform(X)
    far_points = np.array([[20.0, 20.0], [-25.0, 10.0], [30.0, -30.0]])
    X = np.vstack([X, far_points])
    return HDBSCAN(prediction_data=True, min_cluster_size=20).fit(X), X


def _per_point_rows(points, clusterer, top_k, chunk_size):
    rows = []
    for chunk in soft_membership_candidates(
            clusterer, points, top_k=top_k, chunk_size=chunk_size):
        for i in range(chunk.n_candidates.shape[0]):
            start, stop = chunk.row_offsets[i], chunk.row_offsets[i + 1]
            rows.append((
                chunk.cluster_indices[start:stop].copy(),
                chunk.probabilities[start:stop].copy(),
                chunk.total_mass[i],
                chunk.unassigned_mass[i],
                int(chunk.n_candidates[i]),
                bool(chunk.truncated[i]),
            ))
    return rows


def test_hard_noise_label_keeps_soft_evidence():
    clusterer, X = _clusterer_with_noise()
    labels, hard_probabilities = approximate_predict(clusterer, X)
    noise = np.flatnonzero(labels == -1)
    assert noise.size > 0
    assert_array_equal(hard_probabilities[noise], np.zeros(noise.size))

    rows = _per_point_rows(X, clusterer, top_k=10, chunk_size=64)
    dense = membership_vector(clusterer, X)
    for point_index in noise:
        indices, probabilities, total_mass, unassigned_mass, _, truncated = \
            rows[point_index]
        # Weak evidence survives: the hard zero label does not zero the row.
        assert 0.0 < total_mass < 1.0
        assert indices.size > 0
        assert pytest.approx(total_mass) == dense[point_index].sum()
        assert pytest.approx(unassigned_mass) == 1.0 - total_mass
        # Far noise points keep most of their mass unassigned.
        assert unassigned_mass > total_mass
        assert not truncated


def test_streamed_candidates_reconstruct_dense_membership():
    clusterer, X = _clusterer_with_noise()
    dense = membership_vector(clusterer, X)
    n_clusters = dense.shape[1]

    rebuilt = np.zeros_like(dense)
    for point_index, row in enumerate(
            _per_point_rows(X, clusterer, n_clusters, chunk_size=50)):
        indices, probabilities, total_mass, _, n_candidates, truncated = row
        rebuilt[point_index, indices] = probabilities
        assert n_candidates == indices.size
        assert not truncated

    np.testing.assert_allclose(rebuilt, dense)
    totals = np.array([r[2] for r in
                       _per_point_rows(X, clusterer, n_clusters, 50)])
    np.testing.assert_allclose(totals, dense.sum(axis=1))


def test_top_k_truncation_is_distinct_from_zero_support():
    clusterer, X = _clusterer_with_noise()
    dense = membership_vector(clusterer, X)
    n_clusters = dense.shape[1]
    assert n_clusters >= 3

    rows = _per_point_rows(X, clusterer, top_k=1, chunk_size=37)
    for point_index, row in enumerate(rows):
        indices, _, total_mass, _, n_candidates, truncated = row
        nonzero = np.count_nonzero(dense[point_index])
        assert n_candidates == min(1, nonzero)
        assert truncated == (nonzero > 1)
        if nonzero == 0:
            assert indices.size == 0
            assert total_mass == 0.0


def test_evidence_invariant_to_sharding_and_order():
    X, _ = make_blobs(n_samples=600, centers=4, cluster_std=0.8,
                      random_state=3)
    X = StandardScaler().fit_transform(X)
    clusterer = HDBSCAN(prediction_data=True, min_cluster_size=10).fit(X)

    baseline = _per_point_rows(X, clusterer, top_k=2, chunk_size=37)
    permutation = np.random.RandomState(0).permutation(X.shape[0])
    inverse = np.argsort(permutation)
    shuffled = _per_point_rows(X[permutation], clusterer, top_k=2,
                               chunk_size=128)

    for original_index in range(X.shape[0]):
        base = baseline[original_index]
        moved = shuffled[inverse[original_index]]
        assert_array_equal(base[0], moved[0])
        np.testing.assert_allclose(base[1], moved[1])
        assert base[2:] == moved[2:]


def test_tied_masses_break_toward_lowest_cluster_index(monkeypatch):
    clusterer, X = _clusterer_with_noise()
    tied_row = np.array([0.2, 0.2, 0.1, 0.0])
    monkeypatch.setattr(
        'hdbscan.prediction._soft_membership_row',
        lambda *args, **kwargs: tied_row.copy(),
    )
    chunk = next(soft_membership_candidates(
        clusterer, X[:2], top_k=2, chunk_size=2))
    # Both points see the same tied row; the lower-index cluster wins the
    # cutoff and the ordering is fully deterministic.
    for point_index in range(2):
        start, stop = (chunk.row_offsets[point_index],
                       chunk.row_offsets[point_index + 1])
        assert_array_equal(chunk.cluster_indices[start:stop], np.array([0, 1]))
        np.testing.assert_allclose(
            chunk.probabilities[start:stop], np.array([0.2, 0.2]))
        assert chunk.truncated[point_index]
        assert chunk.total_mass[point_index] == pytest.approx(0.5)
        assert chunk.unassigned_mass[point_index] == pytest.approx(0.5)


def test_zero_support_points_have_no_candidates_and_full_unassigned_mass():
    rng = np.random.RandomState(0)
    noise_only = rng.uniform(-3.0, 3.0, size=(80, 2))
    clusterer = HDBSCAN(min_cluster_size=50,
                        prediction_data=True).fit(noise_only)
    assert list(clusterer.condensed_tree_._select_clusters()) == []

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        chunks = list(soft_membership_candidates(
            clusterer, noise_only, chunk_size=25))

    assert sum(chunk.n_candidates.shape[0] for chunk in chunks) == 80
    for chunk in chunks:
        size = chunk.n_candidates.shape[0]
        assert chunk.cluster_indices.size == 0
        assert chunk.probabilities.size == 0
        assert_array_equal(chunk.n_candidates, np.zeros(size, dtype=np.intp))
        assert_array_equal(chunk.total_mass, np.zeros(size))
        assert_array_equal(chunk.unassigned_mass, np.ones(size))
        assert not chunk.truncated.any()
        assert_array_equal(chunk.row_offsets, np.zeros(size + 1, dtype=np.intp))


def test_chunks_are_streamed_and_csr_offsets_are_consistent():
    clusterer, X = _clusterer_with_noise()
    seen = []
    generator = soft_membership_candidates(clusterer, X, top_k=2,
                                           chunk_size=100)
    for index, chunk in enumerate(generator):
        assert isinstance(chunk, SoftMembershipCandidates)
        assert chunk.row_offsets[0] == 0
        assert np.all(np.diff(chunk.row_offsets) == chunk.n_candidates)
        assert chunk.row_offsets[-1] == chunk.cluster_indices.shape[0]
        assert chunk.cluster_indices.shape == chunk.probabilities.shape
        seen.append(chunk.n_candidates.shape[0])

    # Last chunk is the remainder; every input row is covered exactly once.
    assert sum(seen) == X.shape[0]
    assert seen[-1] <= 100


def test_chunk_shrinks_under_memory_budget():
    from hdbscan import prediction
    clusterer, X = _clusterer_with_noise()
    n_clusters = len(clusterer.condensed_tree_._select_clusters())
    min_samples = clusterer.min_samples or clusterer.min_cluster_size

    # A huge requested chunk must be reduced so dense scratch stays bounded.
    effective = prediction._soft_candidate_chunk_size(
        n_clusters, min_samples, top_k=10, chunk_size=10_000)
    assert effective < 10_000
    bytes_per_row = (
        2 * min_samples * 16
        + 6 * 8 * max(n_clusters, 1)
        + 4 * 8 + 8 + 1 + min(10, n_clusters) * 16
    )
    assert effective * bytes_per_row <= \
        prediction._SOFT_CANDIDATE_MEMORY_BUDGET
    # Small requests are honored and results stay identical.
    assert prediction._soft_candidate_chunk_size(
        n_clusters, min_samples, 10, 7) == 7


def test_chunk_budget_holds_for_wide_clusterings():
    from hdbscan import prediction
    for wide_clusters, wide_min_samples in [
            (200, 5), (500, 5), (1000, 10), (2000, 20)]:
        effective = prediction._soft_candidate_chunk_size(
            wide_clusters, wide_min_samples, top_k=10, chunk_size=4096)
        per_row = (
            2 * wide_min_samples * 16
            + 6 * 8 * wide_clusters
            + 4 * 8 + 8 + 1 + 10 * 16
        )
        assert effective >= 1
        assert effective * per_row <= \
            prediction._SOFT_CANDIDATE_MEMORY_BUDGET < 2 * 2**20


@pytest.mark.parametrize('bad_top_k', [0, -1, 1.5])
@pytest.mark.parametrize('bad_chunk_size', [0, -2, 2.0])
def test_invalid_arguments(bad_top_k, bad_chunk_size):
    clusterer, X = _clusterer_with_noise()
    with pytest.raises(ValueError):
        list(soft_membership_candidates(clusterer, X, top_k=bad_top_k))
    with pytest.raises(ValueError):
        list(soft_membership_candidates(clusterer, X,
                                        chunk_size=bad_chunk_size))


def test_missing_prediction_data_and_bad_dimensions():
    X, _ = make_blobs(n_samples=120, random_state=1)
    clusterer = HDBSCAN(min_cluster_size=10).fit(X)
    with pytest.raises(ValueError):
        list(soft_membership_candidates(clusterer, X))

    prepared = HDBSCAN(prediction_data=True).fit(X)
    with pytest.raises(ValueError):
        list(soft_membership_candidates(
            prepared, np.zeros((4, X.shape[1] + 1))))


def test_empty_input_yields_no_chunks():
    X, _ = make_blobs(n_samples=200, random_state=1)
    clusterer = HDBSCAN(prediction_data=True).fit(X)
    empty = np.empty((0, X.shape[1]))
    assert list(soft_membership_candidates(clusterer, empty)) == []

    with pytest.raises(ValueError):
        list(soft_membership_candidates(
            clusterer, np.zeros(X.shape[1])))


def test_top_k_larger_than_cluster_count_is_clamped():
    X, _ = make_blobs(n_samples=300, centers=3, random_state=2)
    clusterer = HDBSCAN(prediction_data=True).fit(X)
    n_clusters = len(clusterer.condensed_tree_._select_clusters())
    chunk = next(soft_membership_candidates(
        clusterer, X[:4], top_k=n_clusters + 100, chunk_size=4))
    assert chunk.n_candidates.max() <= n_clusters
    assert not chunk.truncated.any()
