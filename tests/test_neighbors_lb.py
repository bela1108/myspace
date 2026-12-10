import platform

import numpy as np
import pytest

import tslearn.neighbors.neighbors as neighbors_module
from tslearn.metrics import cdist_dtw, dtw, lb_envelope, lb_keogh
from tslearn.metrics.dtw_variants import _njit_lb_envelope_query
from tslearn.neighbors import KNeighborsTimeSeries
from tslearn.utils import to_time_series_dataset

__author__ = "Romain Tavenard romain.tavenard[at]univ-rennes2.fr"


def _canonical_kneighbors(full_dist_matrix, n_neighbors):
    """Reference k-NN selection on a full (unpruned) distance matrix.

    Ties are broken by index order (stable sort), as done in the
    KNeighborsTimeSeriesMixin.kneighbors implementation.
    """
    ind = np.argsort(full_dist_matrix, axis=1, kind="stable")
    ind = ind[:, :n_neighbors]
    rows = np.arange(full_dist_matrix.shape[0])[:, None]
    return full_dist_matrix[rows, ind], ind


def _similar_series(rng, sz):
    t = np.linspace(0, 4 * np.pi, sz)
    return np.sin(t + rng.uniform(-0.2, 0.2)) + 0.05 * rng.randn(sz)


def _dissimilar_series(rng, sz):
    return 10.0 + rng.randn(sz)


def _mixed_dataset(rng, n_similar=6, n_dissimilar=10, sz_max=1600):
    """A mix of similar series (up to ~sz_max points, with a pair of series
    whose lengths differ by exactly 5 points, and an exact duplicate) and
    clearly dissimilar ones."""
    series = [_similar_series(rng, rng.randint(sz_max - 100, sz_max + 1))
              for _ in range(n_similar)]
    # Length boundary: two series whose sizes differ by exactly 5 points
    series.append(_similar_series(rng, sz_max))
    series.append(_similar_series(rng, sz_max + 5))
    # Exact duplicate to create ties
    series.append(series[0].copy())
    series.extend(_dissimilar_series(rng, rng.randint(sz_max - 100, sz_max + 1))
                  for _ in range(n_dissimilar))
    return to_time_series_dataset([s.reshape(-1, 1) for s in series])


@pytest.mark.parametrize("length_delta", [0, 1, 5, 8])
def test_lb_keogh_variable_length(length_delta):
    rng = np.random.RandomState(0)
    for _ in range(50):
        sz1 = rng.randint(2, 200)
        sz2 = sz1 + length_delta
        radius = rng.randint(0, 9)
        scale = 10.0 ** rng.randint(-2, 3)
        offset = rng.uniform(-5, 5)
        ts1 = (rng.randn(sz1) + offset) * scale
        ts2 = (rng.randn(sz2) + offset) * scale
        lb = float(lb_keogh(ts1, ts2, radius=radius))
        dist = float(dtw(ts1, ts2, global_constraint="sakoe_chiba",
                         sakoe_chiba_radius=radius))
        # The lower bound must remain below the windowed DTW distance,
        # whatever the legal window and the value range
        assert lb <= dist + 1e-8


def test_lb_keogh_variable_length_envelope_alignment():
    rng = np.random.RandomState(0)
    ts2 = rng.randn(50)
    for radius in [0, 1, 5]:
        # For equal-size series, the query-aligned envelope reduces to the
        # plain LB_Keogh envelope
        env_low, env_up = _njit_lb_envelope_query(
            ts2.reshape(-1, 1), 50, radius
        )
        ref_low, ref_up = lb_envelope(ts2, radius=radius)
        np.testing.assert_allclose(env_low, ref_low)
        np.testing.assert_allclose(env_up, ref_up)


def test_lb_keogh_envelope_size_mismatch():
    ts1 = [1, 2, 3, 2, 1]
    ts2 = [0, 0, 0, 0, 0]
    env_low, env_up = lb_envelope(ts1, radius=1)
    # A query-aligned envelope of matching size is accepted
    float(lb_keogh(ts_query=ts2, envelope_candidate=(env_low, env_up)))
    # A size mismatch between query and precomputed envelope is reported
    with pytest.raises(ValueError):
        lb_keogh(ts_query=[0, 0, 0], envelope_candidate=(env_low, env_up))


@pytest.mark.parametrize("metric_params", [
    None,
    {"global_constraint": "sakoe_chiba", "sakoe_chiba_radius": 1},
    {"global_constraint": "sakoe_chiba", "sakoe_chiba_radius": 25},
    {"global_constraint": "itakura", "itakura_max_slope": 1.5},
])
@pytest.mark.parametrize("scale", [1.0, 100.0])
def test_kneighbors_dtw_pruned_matches_unpruned(metric_params, scale):
    n_neighbors = 4
    rng = np.random.RandomState(42)
    X_fit = _mixed_dataset(rng) * scale
    queries = [_similar_series(rng, rng.randint(1500, 1601))
               for _ in range(3)]
    X = to_time_series_dataset([q.reshape(-1, 1) for q in queries]) * scale

    model = KNeighborsTimeSeries(
        n_neighbors=n_neighbors, metric="dtw", metric_params=metric_params
    )
    model.fit(X_fit)

    params = metric_params if metric_params is not None else {}

    # Cross-dataset search
    dist, ind = model.kneighbors(X)
    full = cdist_dtw(X_fit, X, **params).T
    dist_ref, ind_ref = _canonical_kneighbors(full, n_neighbors)
    np.testing.assert_array_equal(ind, ind_ref)
    np.testing.assert_allclose(dist, dist_ref)

    # Self search (each series excluded from its own neighbors)
    dist, ind = model.kneighbors()
    full = cdist_dtw(X_fit, **params)
    np.fill_diagonal(full, np.inf)
    dist_ref, ind_ref = _canonical_kneighbors(full, n_neighbors)
    np.testing.assert_array_equal(ind, ind_ref)
    np.testing.assert_allclose(dist, dist_ref)


def test_kneighbors_dtw_pruned_reduces_full_distance_calls():
    n_neighbors = 4
    rng = np.random.RandomState(0)
    X_fit = _mixed_dataset(rng, n_similar=8, n_dissimilar=20)
    queries = [_similar_series(rng, rng.randint(1500, 1601))
               for _ in range(4)]
    X = to_time_series_dataset([q.reshape(-1, 1) for q in queries])

    model = KNeighborsTimeSeries(n_neighbors=n_neighbors, metric="dtw")
    model.fit(X_fit)

    n_calls = 0
    njit_dtw = neighbors_module._njit_dtw

    def counting_dtw(*args, **kwargs):
        nonlocal n_calls
        n_calls += 1
        return njit_dtw(*args, **kwargs)

    neighbors_module._njit_dtw = counting_dtw
    try:
        dist, ind = model.kneighbors(X)
    finally:
        neighbors_module._njit_dtw = njit_dtw

    # The provably-high-distance (clearly dissimilar) group is pruned: at
    # least half of the full distance computations are avoided
    n_full = X.shape[0] * X_fit.shape[0]
    assert n_calls <= n_full // 2

    # Results are still the exact ones
    full = cdist_dtw(X_fit, X).T
    dist_ref, ind_ref = _canonical_kneighbors(full, n_neighbors)
    np.testing.assert_array_equal(ind, ind_ref)
    np.testing.assert_allclose(dist, dist_ref)


@pytest.mark.parametrize("metric_params", [
    None,
    {"global_constraint": "sakoe_chiba", "sakoe_chiba_radius": 3},
    {"global_constraint": "itakura", "itakura_max_slope": 2.0},
])
def test_kneighbors_dtw_pruned_matches_unpruned_fuzz(metric_params):
    # Short series of random lengths (including NaN padding), checked over
    # several seeds: pruned search must always match the unpruned reference
    params = metric_params if metric_params is not None else {}
    for seed in range(5):
        rng = np.random.RandomState(seed)
        n_ts, d = 12, 2
        # Keep length ratios <= 2 so that the Itakura constraint is feasible
        sizes = rng.randint(20, 41, size=n_ts)
        dataset = [rng.randn(sz, d) * (10.0 ** rng.randint(-1, 2))
                   for sz in sizes]
        dataset.append(dataset[0].copy())  # ties
        X_fit = to_time_series_dataset(dataset)
        X = to_time_series_dataset(
            [rng.randn(rng.randint(20, 41), d) for _ in range(3)]
        )
        model = KNeighborsTimeSeries(
            n_neighbors=3, metric="dtw", metric_params=metric_params
        )
        model.fit(X_fit)

        dist, ind = model.kneighbors(X)
        full = cdist_dtw(X_fit, X, **params).T
        dist_ref, ind_ref = _canonical_kneighbors(full, 3)
        np.testing.assert_array_equal(ind, ind_ref)
        np.testing.assert_allclose(dist, dist_ref)

        dist, ind = model.kneighbors()
        full = cdist_dtw(X_fit, **params)
        np.fill_diagonal(full, np.inf)
        dist_ref, ind_ref = _canonical_kneighbors(full, 3)
        np.testing.assert_array_equal(ind, ind_ref)
        np.testing.assert_allclose(dist, dist_ref)


def test_kneighbors_dtw_pruned_memory():
    resource = pytest.importorskip("resource")
    rng = np.random.RandomState(0)
    X_fit = _mixed_dataset(rng, n_similar=8, n_dissimilar=20)
    queries = [_similar_series(rng, rng.randint(1500, 1601))
               for _ in range(4)]
    X = to_time_series_dataset([q.reshape(-1, 1) for q in queries])

    model = KNeighborsTimeSeries(n_neighbors=4, metric="dtw")
    model.fit(X_fit)

    # Warm-up run (numba compilation, allocator arenas, ...)
    model.kneighbors(X)
    peak_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for _ in range(3):
        model.kneighbors(X)
    peak_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    # ru_maxrss is expressed in bytes on macOS and in KiB on Linux
    unit = 1 if platform.system() == "Darwin" else 1024
    extra_bytes = (peak_after - peak_before) * unit
    assert extra_bytes < 8 * 2 ** 20
