import math

import naive
import numpy as np
import numpy.testing as npt
import pytest
import tornado.ioloop
from dask.distributed import Client, LocalCluster

from stumpy import core, rng
from stumpy.aampdist import _aampdist_vect, aampdist, aampdist_vect, aampdisted
from stumpy.mpdist import mpdist_vect


@pytest.fixture(scope="module")
def dask_cluster():
    cluster = LocalCluster(
        n_workers=2,
        threads_per_worker=2,
        dashboard_address=None,
        worker_dashboard_address=None,
    )
    yield cluster.scheduler_address
    try:
        cluster.close(timeout=60)
    except tornado.ioloop.TimeoutError:  # pragma: no cover
        pass


test_data = [
    (
        np.array([9, 8100, -60, 7], dtype=np.float64),
        np.array([584, -11, 23, 79, 1001, 0, -19], dtype=np.float64),
    ),
    (
        rng.RNG.uniform(-1000, 1000, size=8).astype(np.float64),
        rng.RNG.uniform(-1000, 1000, size=64).astype(np.float64),
    ),
]

percentage = [0.25, 0.5, 0.75]
k = [0, 1, 2, 3, 4]


def test_aampdist_vect_n_chunks():
    m = 3
    rng.RNG.seed(48)
    Q = rng.RNG.normal(size=48)
    T = rng.RNG.normal(size=1500)
    T[137] = np.nan
    T[300:303] = 2.0

    Q_preprocessed, Q_subseq_isfinite = core.preprocess_non_normalized(Q, m)
    T_preprocessed, T_subseq_isfinite = core.preprocess_non_normalized(T, m)
    ref_aampdist_vect = _aampdist_vect(
        Q_preprocessed,
        T_preprocessed,
        m,
        Q_subseq_isfinite=Q_subseq_isfinite,
        T_subseq_isfinite=T_subseq_isfinite,
    )

    for n_chunks in [1, 2, 3, 7, len(ref_aampdist_vect), len(ref_aampdist_vect) + 5]:
        original_mass_absolute_distance_matrix = core._mass_absolute_distance_matrix
        block_shapes = []

        def chunked_mass_absolute_distance_matrix(*args, **kwargs):
            block_shapes.append(args[3].shape)
            return original_mass_absolute_distance_matrix(*args, **kwargs)

        try:
            core._mass_absolute_distance_matrix = (
                chunked_mass_absolute_distance_matrix
            )
            cmp_aampdist_vect = _aampdist_vect(
                Q_preprocessed,
                T_preprocessed,
                m,
                n_chunks=n_chunks,
                Q_subseq_isfinite=Q_subseq_isfinite,
                T_subseq_isfinite=T_subseq_isfinite,
            )
        finally:
            core._mass_absolute_distance_matrix = (
                original_mass_absolute_distance_matrix
            )

        npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)
        assert max(shape[1] for shape in block_shapes) <= math.ceil(
            len(ref_aampdist_vect) / min(n_chunks, len(ref_aampdist_vect))
        ) + 2 * (len(Q) - m)

    with pytest.raises(ValueError):
        _aampdist_vect(
            Q_preprocessed,
            T_preprocessed,
            m,
            n_chunks=0,
            Q_subseq_isfinite=Q_subseq_isfinite,
            T_subseq_isfinite=T_subseq_isfinite,
        )


def test_aampdist_vect_n_chunks_custom_func_tie():
    m = 3
    Q = np.zeros(48, dtype=np.float64)
    T = np.zeros(180, dtype=np.float64)
    T[75:78] = 1.0
    full_positions = []
    chunked_positions = []

    def full_custom_func(P_ABBA):
        position = np.argmin(P_ABBA)
        full_positions.append(position)
        return P_ABBA[position]

    def chunked_custom_func(P_ABBA):
        position = np.argmin(P_ABBA)
        chunked_positions.append(position)
        return P_ABBA[position]

    ref_aampdist_vect = _aampdist_vect(Q, T, m, custom_func=full_custom_func)
    cmp_aampdist_vect = _aampdist_vect(
        Q, T, m, custom_func=chunked_custom_func, n_chunks=5
    )

    npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect)
    npt.assert_array_equal(chunked_positions, full_positions)


def test_aampdist_vect_public_entry():
    m = 3
    rng.RNG.seed(48)
    Q = rng.RNG.normal(size=48)
    T = rng.RNG.normal(size=1500)
    T[137] = np.nan

    Q, Q_subseq_isfinite = core.preprocess_non_normalized(Q, m)
    T, T_subseq_isfinite = core.preprocess_non_normalized(T, m)
    ref_aampdist_vect = _aampdist_vect(
        Q,
        T,
        m,
        Q_subseq_isfinite=Q_subseq_isfinite,
        T_subseq_isfinite=T_subseq_isfinite,
    )
    cmp_aampdist_vect = aampdist_vect(Q, T, m)

    npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)


def test_aampdist_vect_public_entry_nan():
    m = 3
    Q = np.zeros(48, dtype=np.float64)
    T = np.zeros(1500, dtype=np.float64)
    T[137] = np.nan
    cmp_aampdist_vect = aampdist_vect(Q, T, m, n_chunks=5)

    assert cmp_aampdist_vect.shape == (1453,)
    assert np.all(np.isfinite(cmp_aampdist_vect[:90]))
    assert np.all(np.isinf(cmp_aampdist_vect[93:136]))


def test_mpdist_vect_non_normalized_entry():
    m = 3
    rng.RNG.seed(48)
    Q = rng.RNG.normal(size=48)
    T = rng.RNG.normal(size=1500)

    cmp_aampdist_vect = mpdist_vect(Q, T, m, normalize=False, p=1.5)
    ref_aampdist_vect = aampdist_vect(Q, T, m, p=1.5)

    npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
def test_aampdist_vect(T_A, T_B):
    m = 3
    for p in [1.0, 2.0, 3.0]:
        ref_aampdist_vect = naive.aampdist_vect(T_A, T_B, m, p=p)
        cmp_aampdist_vect = _aampdist_vect(T_A, T_B, m, p=p)

        npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
@pytest.mark.parametrize("percentage", percentage)
def test_aampdist_vect_percentage(T_A, T_B, percentage):
    m = 3
    ref_aampdist_vect = naive.aampdist_vect(T_A, T_B, m, percentage=percentage)
    cmp_aampdist_vect = _aampdist_vect(T_A, T_B, m, percentage=percentage)

    npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
@pytest.mark.parametrize("k", k)
def test_aampdist_vect_k(T_A, T_B, k):
    m = 3
    ref_aampdist_vect = naive.aampdist_vect(T_A, T_B, m, k=k)
    cmp_aampdist_vect = _aampdist_vect(T_A, T_B, m, k=k)

    npt.assert_allclose(cmp_aampdist_vect, ref_aampdist_vect, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
def test_aampdist(T_A, T_B):
    m = 3
    for p in [1.0, 2.0, 3.0]:
        ref_mpdist = naive.aampdist(T_A, T_B, m, p=p)
        cmp_mpdist = aampdist(T_A, T_B, m, p=p)

        npt.assert_allclose(cmp_mpdist, ref_mpdist, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
@pytest.mark.parametrize("percentage", percentage)
def test_aampdist_percentage(T_A, T_B, percentage):
    m = 3
    ref_mpdist = naive.aampdist(T_A, T_B, m, percentage=percentage)
    cmp_mpdist = aampdist(T_A, T_B, m, percentage=percentage)

    npt.assert_allclose(cmp_mpdist, ref_mpdist, atol=1.5e-07)


@pytest.mark.parametrize("T_A, T_B", test_data)
@pytest.mark.parametrize("k", k)
def test_aampdist_k(T_A, T_B, k):
    m = 3
    ref_mpdist = naive.aampdist(T_A, T_B, m, k=k)
    cmp_mpdist = aampdist(T_A, T_B, m, k=k)

    npt.assert_allclose(cmp_mpdist, ref_mpdist, atol=1.5e-07)


@pytest.mark.filterwarnings("ignore:numpy.dtype size changed")
@pytest.mark.filterwarnings("ignore:numpy.ufunc size changed")
@pytest.mark.filterwarnings("ignore:numpy.ndarray size changed")
@pytest.mark.filterwarnings("ignore:\\s+Port 8787 is already in use:UserWarning")
@pytest.mark.parametrize("T_A, T_B", test_data)
def test_aampdisted(T_A, T_B, dask_cluster):
    with Client(dask_cluster) as dask_client:
        m = 3
        for p in [1.0, 2.0, 3.0]:
            ref_mpdist = naive.aampdist(T_A, T_B, m, p=p)
            cmp_mpdist = aampdisted(dask_client, T_A, T_B, m, p=p)

            npt.assert_allclose(cmp_mpdist, ref_mpdist, atol=1.5e-07)
