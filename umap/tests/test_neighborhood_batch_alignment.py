import numpy as np
import pytest

from umap.umap_ import compute_membership_strengths, smooth_knn_dist

K_NEIGHBORS = 7
SOURCE_SCALES = (1e-6, 1.0, 1e4, 1e8)


def _mixed_distance_rows(rows_per_source=16, seed=20261210):
    rng = np.random.default_rng(seed)
    shapes = []
    for index in range(max(rows_per_source, 16)):
        base = np.geomspace(0.04, 1.2, K_NEIGHBORS)
        base *= 1.0 + 0.02 * rng.standard_normal(K_NEIGHBORS)
        shapes.append(np.sort(base).astype(np.float32))

    rows = []
    groups = []
    for group, scale in enumerate(SOURCE_SCALES):
        for offset in range(rows_per_source):
            shape = shapes[(group * 5 + offset) % len(shapes)]
            rows.append((shape.astype(np.float64) * scale).astype(np.float32))
            groups.append(group)

    return np.asarray(rows, dtype=np.float32), np.asarray(groups, dtype=np.int32)


def _adjacency(distances, local_connectivity=0.0):
    distances = np.ascontiguousarray(distances, dtype=np.float32)
    k = distances.shape[1]
    sigmas, rhos = smooth_knn_dist(
        distances,
        float(k),
        local_connectivity=float(local_connectivity),
    )
    indices = np.broadcast_to(
        np.int32(1_000_000) + np.arange(k, dtype=np.int32), distances.shape
    ).copy()
    _, _, weights, _ = compute_membership_strengths(
        indices,
        distances,
        sigmas,
        rhos,
        return_dists=False,
    )
    return sigmas, rhos, weights.reshape(distances.shape)


@pytest.mark.parametrize("local_connectivity", [0.0, 1.0])
def test_neighborhood_weights_align_across_single_reorder_and_mixed_batches(
    local_connectivity,
):
    distances, groups = _mixed_distance_rows()
    n_rows = distances.shape[0]

    sigmas, _, weights = _adjacency(distances, local_connectivity)

    permutation = np.random.default_rng(17).permutation(n_rows).astype(np.int32)
    perm_sigmas, _, perm_weights = _adjacency(
        distances[permutation], local_connectivity
    )
    reordered_sigmas = np.empty(n_rows, dtype=np.float32)
    reordered_weights = np.empty_like(weights)
    reordered_sigmas[permutation] = perm_sigmas
    reordered_weights[permutation] = perm_weights

    single_sigmas = np.empty(n_rows, dtype=np.float32)
    single_weights = np.empty_like(weights)
    for row in range(n_rows):
        row_sigmas, _, row_weights = _adjacency(
            distances[row : row + 1], local_connectivity
        )
        single_sigmas[row] = row_sigmas[0]
        single_weights[row] = row_weights[0]

    for group in range(len(SOURCE_SCALES)):
        group_mask = groups == group
        group_sigmas, _, group_weights = _adjacency(
            distances[group_mask], local_connectivity
        )
        np.testing.assert_allclose(
            group_sigmas,
            single_sigmas[group_mask],
            rtol=1e-7,
            atol=1e-12,
        )
        np.testing.assert_allclose(
            group_weights,
            single_weights[group_mask],
            rtol=1e-7,
            atol=1e-7,
        )

    np.testing.assert_allclose(sigmas, single_sigmas, rtol=1e-7, atol=1e-12)
    np.testing.assert_allclose(weights, single_weights, rtol=1e-7, atol=1e-7)
    np.testing.assert_allclose(reordered_sigmas, single_sigmas, rtol=1e-7, atol=1e-12)
    np.testing.assert_allclose(reordered_weights, single_weights, rtol=1e-7, atol=1e-7)


def test_final_adjacency_has_seven_connections_order_and_kernel_accuracy():
    distances, _ = _mixed_distance_rows(rows_per_source=8)
    sigmas, rhos, weights = _adjacency(distances)

    assert np.all(np.isfinite(sigmas))
    assert np.all(np.isfinite(weights))
    assert np.all(np.count_nonzero(weights, axis=1) == K_NEIGHBORS)
    assert np.all((weights > 0.0) & (weights <= 1.0))

    ordered_distances = np.argsort(distances, axis=1, kind="mergesort")
    ordered_weights = np.take_along_axis(weights, ordered_distances, axis=1)
    assert np.all(np.diff(ordered_weights, axis=1) <= 1e-7)

    reference_weights = np.exp(
        -np.maximum(
            distances.astype(np.float64) - rhos.astype(np.float64)[:, None],
            0.0,
        )
        / sigmas.astype(np.float64)[:, None]
    )
    np.testing.assert_allclose(
        weights.astype(np.float64),
        reference_weights,
        rtol=0.0,
        atol=1e-7,
    )


def test_large_scale_background_does_not_change_original_row():
    base = np.linspace(0.04, 1.2, K_NEIGHBORS, dtype=np.float32)
    n_original = 48
    original = np.tile(base, (n_original, 1))
    original[0] *= np.float32(1e-5)

    background = np.tile(base * np.float32(2e4), (n_original // 3, 1))
    combined = np.vstack((original, background))

    original_sigmas, _ = smooth_knn_dist(
        original, float(K_NEIGHBORS), local_connectivity=0.0
    )
    combined_sigmas, _ = smooth_knn_dist(
        combined, float(K_NEIGHBORS), local_connectivity=0.0
    )

    np.testing.assert_allclose(
        combined_sigmas[:n_original],
        original_sigmas,
        rtol=1e-7,
        atol=1e-12,
    )
    assert combined_sigmas[0] < 1e-4
    assert combined_sigmas[0] > 1e-6


def test_changing_neighbor_range_changes_group_result():
    distances = np.array(
        [[0.04, 0.23333334, 0.42666668, 0.62, 0.81333333, 1.0066667, 1.2]],
        dtype=np.float32,
    )

    sigma_zero_connectivity, rho_zero, weights_zero = _adjacency(
        distances, local_connectivity=0.0
    )
    sigma_one_connectivity, rho_one, weights_one = _adjacency(
        distances, local_connectivity=1.0
    )

    assert rho_zero[0] == 0.0
    assert rho_one[0] > 0.0
    assert not np.allclose(
        sigma_zero_connectivity, sigma_one_connectivity, rtol=1e-6, atol=1e-8
    )
    assert not np.allclose(weights_zero, weights_one, rtol=1e-6, atol=1e-8)

    shorter_distances = distances[:, :5]
    sigma_short_range, _, weights_short_range = _adjacency(
        shorter_distances, local_connectivity=0.0
    )
    assert weights_short_range.shape == (1, 5)
    assert not np.isclose(
        sigma_short_range[0],
        sigma_zero_connectivity[0],
        rtol=1e-6,
        atol=1e-8,
    )
