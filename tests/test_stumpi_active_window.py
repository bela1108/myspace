import pickle

import naive
import numpy as np
import numpy.testing as npt
import pytest

import stumpy
from stumpy import stump
from stumpy.active_stumpi import ActiveWindowStumpi
from stumpy.stumpi import stumpi


def _load_egress_fixture(n=920, m=21, shifts=84, seed=8):
    rng = np.random.default_rng(seed)
    T = rng.normal(size=n * 2)
    ramp = np.linspace(-1.0, 1.0, m)
    T[n - m : n] = ramp
    T[n + m : n + 2 * m] = ramp
    return T, n, m, shifts


def _assert_matches_full_window(stream, current, m, offset, k=1):
    reference = stump(current, m, k=k)
    npt.assert_allclose(
        stream.P_,
        reference[:, 0].astype(np.float64) if k == 1 else reference[:, :k],
        atol=2.0e-7,
        rtol=1.0e-12,
    )
    reference_I = reference[:, k : 2 * k].astype(np.int64)
    if k == 1:
        reference_I = reference_I.reshape(-1)
    npt.assert_array_equal(stream.local_I_, reference_I)
    npt.assert_array_equal(
        stream.local_left_I_,
        reference[:, 2 * k].astype(np.int64),
    )

    expected_logical = reference_I.copy()
    valid = expected_logical >= 0
    expected_logical[valid] += offset
    npt.assert_array_equal(stream.logical_I_, expected_logical)


def test_active_window_920_84_each_step_matches_stump():
    T, n, m, shifts = _load_egress_fixture()
    stream = ActiveWindowStumpi(T[:n], m, active_window=n, logical_indices=False)

    for step in range(1, shifts + 1):
        stream.update(T[n + step - 1])
        current = T[step : n + step]
        _assert_matches_full_window(stream, current, m, stream.offset_)
        assert stream.offset_ == step
        assert int(np.count_nonzero(stream.logical_I_ < step)) == 0


def test_active_window_small_contract_matches_row_wise_reference():
    T, n, m, shifts = _load_egress_fixture(n=35, m=5, shifts=12)
    zone = int(np.ceil(m / stumpy.config.STUMPY_EXCL_ZONE_DENOM))
    stream = ActiveWindowStumpi(T[:n], m, active_window=n, logical_indices=False)

    for step in range(1, shifts + 1):
        stream.update(T[n + step - 1])
        current = T[step : n + step]
        reference = naive.stump(
            current,
            m,
            exclusion_zone=zone,
            row_wise=True,
        )
        npt.assert_allclose(
            stream.P_,
            reference[:, 0].astype(np.float64),
            atol=2.0e-7,
            rtol=1.0e-12,
        )
        npt.assert_array_equal(stream.I_, reference[:, 1].astype(np.int64))
        npt.assert_array_equal(
            stream.local_left_I_,
            reference[:, 2].astype(np.int64),
        )


def test_batch_and_checkpoint_have_same_logical_result(tmp_path):
    T, n, m, shifts = _load_egress_fixture(n=35, m=5, shifts=12)
    values = T[n : n + shifts]

    continuous = ActiveWindowStumpi(T[:n], m, active_window=n, logical_indices=True)
    for value in values:
        continuous.update(float(value))

    batched = ActiveWindowStumpi(T[:n], m, active_window=n, logical_indices=True)
    boundaries = [0, 1, 4, 6, 10, shifts]
    for start, stop in zip(boundaries[:-1], boundaries[1:]):
        batched.update(values[start:stop])

    checkpoint_path = tmp_path / "active-window-state.pkl"
    resumed = ActiveWindowStumpi(T[:n], m, active_window=n, logical_indices=True)
    for value in values[:6]:
        resumed.update(float(value))
    resumed.save_state(checkpoint_path)
    resumed = ActiveWindowStumpi.load_state(checkpoint_path)
    for value in values[6:]:
        resumed.update(float(value))

    restored_pickle = pickle.loads(pickle.dumps(continuous))

    for candidate in (batched, resumed, restored_pickle):
        assert candidate.steps_ == shifts
        assert candidate.offset_ == shifts
        npt.assert_array_equal(candidate.P_, continuous.P_)
        npt.assert_array_equal(candidate.logical_I_, continuous.logical_I_)
        npt.assert_array_equal(candidate.logical_left_I_, continuous.logical_left_I_)

    current = T[shifts : n + shifts]
    _assert_matches_full_window(continuous, current, m, continuous.offset_, k=1)


def test_stumpi_factory_routes_to_active_window():
    rng = np.random.default_rng(19)
    T = rng.normal(size=32)

    stream = stumpi(T[:20], 5, active_window=20)
    assert isinstance(stream, ActiveWindowStumpi)
    assert stumpy.active_stumpi is ActiveWindowStumpi
    assert stumpy.ActiveWindowStumpi is ActiveWindowStumpi

    stream.update(T[20:28])
    assert stream.offset_ == 8
    assert stream.I_.shape == (16,)
    assert np.all(stream.logical_I_[stream.logical_I_ >= 0] >= stream.offset_)
    assert np.all(
        stream.logical_I_[stream.logical_I_ >= 0]
        <= stream.offset_ + stream.P_.shape[0] - 1
    )

    legacy = stumpi(T[:20], 5, egress=True)
    assert not isinstance(legacy, ActiveWindowStumpi)
    legacy.update(T[20])
    assert legacy.P_.shape == (16,)


def test_active_window_topk_batch_matches_stump():
    rng = np.random.default_rng(23)
    T = rng.normal(size=46)
    m = 4
    k = 3
    initial_n = 40
    shifts = 6

    stream = ActiveWindowStumpi(
        T[:initial_n], m, active_window=initial_n, k=k, logical_indices=False
    )
    stream.update(T[initial_n : initial_n + shifts])

    current = T[shifts : initial_n + shifts]
    reference = stump(current, m, k=k)
    npt.assert_allclose(
        stream.P_,
        reference[:, :k].astype(np.float64),
        atol=2.0e-7,
        rtol=1.0e-12,
    )
    npt.assert_array_equal(
        stream.I_,
        reference[:, k : 2 * k].astype(np.int64),
    )
    assert stream.P_.shape == (initial_n - m + 1, k)
    assert stream.I_.shape == (initial_n - m + 1, k)


def test_active_window_rejects_invalid_configuration():
    T = np.arange(12, dtype=np.float64)
    with pytest.raises(ValueError, match="at least `m`"):
        ActiveWindowStumpi(T, 5, active_window=4)
    with pytest.raises(ValueError, match="normalize=True"):
        ActiveWindowStumpi(T, 3, normalize=False)


def test_active_window_custom_exclusion_zone_matches_row_wise():
    rng = np.random.default_rng(31)
    T = rng.normal(size=40)
    m = 4
    exclusion_zone = 1

    stream = ActiveWindowStumpi(
        T[:30],
        m,
        active_window=30,
        exclusion_zone=exclusion_zone,
        logical_indices=False,
    )
    stream.update(T[30:34])

    current = T[4:34]
    reference = naive.stump(
        current,
        m,
        exclusion_zone=exclusion_zone,
        row_wise=True,
    )
    npt.assert_allclose(
        stream.P_,
        reference[:, 0].astype(np.float64),
        atol=2.0e-7,
        rtol=1.0e-12,
    )
    npt.assert_array_equal(stream.I_, reference[:, 1].astype(np.int64))
    npt.assert_array_equal(
        stream.local_left_I_,
        reference[:, 2].astype(np.int64),
    )
