from copy import deepcopy
import time

import numpy as np
import pytest
from ezyrb import POD, RBF
from pytest import param, raises

from pydmd import (
    CDMD,
    DMD,
    HODMD,
    DMDBase,
    DMDc,
    FbDMD,
    HankelDMD,
    MrDMD,
    OptDMD,
    ParametricDMD,
    SpDMD,
)
from pydmd.dmd_modes_tuner import (
    ModesSelectors,
    ModesTuner,
    select_modes,
    selectors,
    stabilize_modes,
)

# 15 snapshot with 400 data. The matrix is 400x15 and it contains
# the following data: f1 + f2 where
# f1 = lambda x,t: sech(x+3)*(1.*np.exp(1j*2.3*t))
# f2 = lambda x,t: (sech(x)*np.tanh(x))*(2.*np.exp(1j*2.8*t))
sample_data = np.load("tests/test_datasets/input_sample.npy")


class FakeDMDOperator:
    def __init__(self):
        self.as_numpy_array = np.ones(10)


def test_select_modes():
    def stable_modes(dmd_object):
        toll = 1e-3
        return np.abs(np.abs(dmd_object.eigs) - 1) < toll

    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    dmdc = deepcopy(dmd)

    exp = dmd.reconstructed_data
    select_modes(dmd, stable_modes)
    np.testing.assert_array_almost_equal(exp, dmd.reconstructed_data)

    assert len(dmd.eigs) < len(dmdc.eigs)
    assert dmd.modes.shape[1] < dmdc.modes.shape[1]
    assert len(dmd.amplitudes) < len(dmdc.amplitudes)


def test_select_modes_nullified_indexes():
    def stable_modes(dmd_object):
        toll = 1e-3
        return np.abs(np.abs(dmd_object.eigs) - 1) < toll

    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    dmdc = deepcopy(dmd)

    _, cut_indexes = select_modes(
        dmd, stable_modes, nullify_amplitudes=False, return_indexes=True
    )
    noncut_indexes = list(set(range(len(dmdc.eigs))) - set(cut_indexes))

    assert dmd.amplitudes.shape == dmdc[noncut_indexes].amplitudes.shape


def test_select_modes_index():
    fake_dmd_operator = FakeDMDOperator()
    fake_dmd = DMD()

    eigs = np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3])

    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "_Lambda", np.zeros(len(eigs)))
    # these are DMD eigenvectors, but we do not care in this test
    setattr(fake_dmd_operator, "_eigenvectors", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "_modes", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))

    setattr(fake_dmd, "_Atilde", fake_dmd_operator)
    setattr(fake_dmd, "_b", np.zeros(len(eigs)))

    _, idx = select_modes(
        fake_dmd,
        ModesSelectors.stable_modes(max_distance_from_unity=1e-3),
        return_indexes=True,
    )
    np.testing.assert_array_equal(idx, [1, 2, 3])

    assert fake_dmd.modes.shape[1] == 3
    assert len(fake_dmd.eigs) == 3
    assert len(fake_dmd.amplitudes) == 3


def test_select_modes_index_and_deepcopy():
    fake_dmd_operator = FakeDMDOperator()
    fake_dmd = DMD()

    eigs = np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3])

    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "_Lambda", np.zeros(len(eigs)))
    # these are DMD eigenvectors, but we do not care in this test
    setattr(fake_dmd_operator, "_eigenvectors", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "_modes", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
    setattr(fake_dmd, "_b", np.zeros(len(eigs)))

    setattr(fake_dmd, "_Atilde", fake_dmd_operator)

    dmd2, idx = select_modes(
        fake_dmd,
        ModesSelectors.stable_modes(max_distance_from_unity=1e-3),
        in_place=False,
        return_indexes=True,
    )
    np.testing.assert_array_equal(idx, [1, 2, 3])

    assert len(fake_dmd.eigs) == 6
    assert fake_dmd.modes.shape[1] == 6
    assert len(fake_dmd.amplitudes) == 6

    assert len(dmd2.eigs) == 3
    assert dmd2.modes.shape[1] == 3
    assert len(dmd2.amplitudes) == 3


def test_stable_modes_both():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3]),
    )

    expected_result = np.array([False for _ in range(6)])
    expected_result[[0, 4, 5]] = True

    assert all(
        ModesSelectors.stable_modes(max_distance_from_unity=1e-3)(fake_dmd)
        == expected_result
    )


def test_stable_modes_outside_only():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3]),
    )

    expected_result = np.array([False for _ in range(6)])
    expected_result[[0, 2, 4, 5]] = True

    assert all(
        ModesSelectors.stable_modes(max_distance_from_unity_outside=1e-3)(
            fake_dmd
        )
        == expected_result
    )


def test_stable_modes_inside_only():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3]),
    )

    expected_result = np.array([False for _ in range(6)])
    expected_result[[0, 1, 3, 4, 5]] = True

    assert all(
        ModesSelectors.stable_modes(max_distance_from_unity_inside=1e-3)(
            fake_dmd
        )
        == expected_result
    )


def test_stable_modes_errors():
    with raises(ValueError):
        ModesSelectors.stable_modes()
    with raises(ValueError):
        ModesSelectors.stable_modes(
            max_distance_from_unity=1.0e-2,
            max_distance_from_unity_inside=1.0e-3,
        )
    with raises(ValueError):
        ModesSelectors.stable_modes(
            max_distance_from_unity=1.0e-2,
            max_distance_from_unity_outside=1.0e-3,
        )


def test_threshold():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    expected_result = np.array([False for _ in range(6)])
    expected_result[[1, 5]] = True

    assert all(
        ModesSelectors.threshold(1 + 1.0e-3, 2 + 1.0e-10)(fake_dmd)
        == expected_result
    )


def test_compute_integral_contribution():
    mode = np.array([5, 0, 0, 1])
    dynamic = np.array([1, -2, 3, -5, 6])
    mode_energy = np.linalg.norm(mode) ** 2
    dynamic_energy = np.linalg.norm(dynamic) ** 2
    np.testing.assert_almost_equal(
        ModesSelectors._compute_integral_contribution(
            mode, dynamic
        ),
        mode_energy * dynamic_energy,
        decimal=1,
    )


@pytest.mark.parametrize(
    "factor",
    [
        10.0,
        -3.5,
        0.2,
        np.exp(1j * 1.7),
        -np.exp(-1j * 0.4),
    ],
)
def test_signal_energy_invariant_under_reciprocal_rescaling(factor):
    rng = np.random.default_rng(42)
    n_spatial, n_modes, n_times = 12, 5, 30

    class FakeDMD:
        pass

    base = FakeDMD()
    base.modes = rng.standard_normal(
        (n_spatial, n_modes)
    ) + 1j * rng.standard_normal((n_spatial, n_modes))
    base.dynamics = rng.standard_normal(
        (n_modes, n_times)
    ) + 1j * rng.standard_normal((n_modes, n_times))

    rescaled = FakeDMD()
    rescaled.modes = base.modes * factor
    rescaled.dynamics = base.dynamics / factor

    base_energies = np.array(
        [
            ModesSelectors._compute_integral_contribution(mode, dynamic)
            for mode, dynamic in zip(base.modes.T, base.dynamics)
        ]
    )
    rescaled_energies = np.array(
        [
            ModesSelectors._compute_integral_contribution(mode, dynamic)
            for mode, dynamic in zip(
                rescaled.modes.T, rescaled.dynamics
            )
        ]
    )
    np.testing.assert_allclose(
        base_energies, rescaled_energies, rtol=1e-12, atol=1e-12
    )


def test_integral_contribution_rescaling_keeps_selected_mode_ids():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    reference = deepcopy(dmd)

    selected_base, cut_base = select_modes(
        dmd,
        ModesSelectors.integral_contribution(3),
        in_place=False,
        return_indexes=True,
    )

    factor = 10.0
    dmd_scaled = deepcopy(reference)
    dmd_scaled.operator._modes *= factor
    dmd_scaled._b /= factor

    selected_scaled, cut_scaled = select_modes(
        dmd_scaled,
        ModesSelectors.integral_contribution(3),
        in_place=False,
        return_indexes=True,
    )

    # the reconstruction is unchanged, and the reported top modes are the
    # same mode IDs as on the unscaled instance
    np.testing.assert_allclose(
        selected_base.reconstructed_data,
        selected_scaled.reconstructed_data,
        rtol=1e-10,
        atol=1e-10,
    )
    np.testing.assert_array_equal(
        np.sort(cut_base), np.sort(cut_scaled)
    )


def test_integral_contribution():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "dynamics",
        np.array([[i for _ in range(10)] for i in range(4)], dtype=float),
    )
    setattr(fake_dmd, "modes", np.ones((20, 4)))
    setattr(fake_dmd, "dmd_time", None)
    setattr(fake_dmd, "original_time", None)

    expected_result = np.array([False for _ in range(4)])
    expected_result[[2, 3]] = True

    assert all(
        ModesSelectors.integral_contribution(2)(fake_dmd) == expected_result
    )


def test_integral_contribution_zero_modes_keeps_no_modes():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)

    selected, cut_indexes = select_modes(
        dmd,
        ModesSelectors.integral_contribution(0),
        in_place=False,
        return_indexes=True,
    )

    assert selected.modes.shape[1] == 0
    assert len(selected.eigs) == 0
    assert len(selected.amplitudes) == 0
    np.testing.assert_array_equal(
        np.sort(cut_indexes), np.arange(dmd.modes.shape[1])
    )
    np.testing.assert_array_equal(
        selected.reconstructed_data,
        np.zeros_like(dmd.reconstructed_data),
    )


def test_integral_contribution_ties_are_index_deterministic():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    # all four modes have identical mode and dynamic norms, hence equal
    # signal energies; ties must be broken by smallest mode index
    dynamics = np.array(
        [
            [1, 1, 0, 0],
            [0, 1, -1, 0],
            [1, 0, 0, -1],
            [1j, 0, 1, 0],
        ],
        dtype=complex,
    )
    setattr(fake_dmd, "dynamics", dynamics)
    setattr(fake_dmd, "modes", np.eye(4, dtype=complex))
    setattr(fake_dmd, "dmd_time", None)
    setattr(fake_dmd, "original_time", None)

    selected = ModesSelectors.integral_contribution(2)(fake_dmd)
    np.testing.assert_array_equal(selected, [True, True, False, False])

    selected_again = ModesSelectors.integral_contribution(2)(fake_dmd)
    np.testing.assert_array_equal(selected, selected_again)


def test_integral_contribution_uses_original_time_window():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    reference = deepcopy(dmd)

    # extend the prediction window well beyond the training window
    dmd.dmd_time["tend"] = dmd.original_time["tend"] + 50
    energies_on_extended = ModesSelectors._signal_energy_contributions(dmd)

    dmd2 = deepcopy(reference)
    energies_on_original = ModesSelectors._signal_energy_contributions(dmd2)
    np.testing.assert_allclose(
        energies_on_extended, energies_on_original
    )
    # the caller time window must still be the extended one after the call
    assert dmd.dmd_time["tend"] == reference.original_time["tend"] + 50

    # independently recompute contributions following the original trajectory
    original_tpow = (
        dmd.original_timesteps - dmd.original_time["t0"]
    ) / dmd.original_time["dt"]
    expected = []
    for mode, eig, amplitude in zip(
        reference.modes.T, reference.eigs, reference.amplitudes
    ):
        dynamic = np.power(eig, original_tpow) * amplitude
        expected.append(
            np.linalg.norm(mode) ** 2 * np.linalg.norm(dynamic) ** 2
        )
    np.testing.assert_allclose(
        energies_on_original, np.array(expected), rtol=1e-10, atol=1e-10
    )


def test_integral_contribution_restores_dmd_time_on_exception():
    class FailingDMD:
        def __init__(self):
            self.original_time = {"t0": 0, "tend": 4, "dt": 1}
            self._dmd_time = {"t0": 10, "tend": 20, "dt": 1}

        @property
        def dmd_time(self):
            return self._dmd_time

        @property
        def modes(self):
            raise RuntimeError("boom")

    failing = FailingDMD()
    with raises(RuntimeError, match="boom"):
        ModesSelectors._signal_energy_contributions(failing)

    assert failing.dmd_time == {"t0": 10, "tend": 20, "dt": 1}


def test_integral_contribution_invalid_n():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    n_modes = dmd.modes.shape[1]

    with raises(ValueError):
        ModesSelectors.integral_contribution(-1)(dmd)
    with raises(ValueError):
        ModesSelectors.integral_contribution(n_modes + 1)(dmd)
    with raises(TypeError):
        ModesSelectors.integral_contribution(1.5)(dmd)
    with raises(TypeError):
        ModesSelectors.integral_contribution(True)(dmd)


def test_integral_contribution_reconstruction():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    exp = dmd.reconstructed_data
    select_modes(dmd, ModesSelectors.integral_contribution(2))
    np.testing.assert_array_almost_equal(exp, dmd.reconstructed_data)


def test_integral_contribution_residual_trajectory():
    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)
    full_reconstruction = dmd.reconstructed_data

    selector = ModesSelectors.integral_contribution(3)
    mask = selector(dmd)
    kept_indexes = np.where(mask)[0]
    cut_indexes = np.where(~mask)[0]

    # independent check of the selected mode IDs against the signal energies
    energies = ModesSelectors._signal_energy_contributions(dmd)
    expected_indexes = np.argsort(-energies, kind="stable")[:3]
    np.testing.assert_array_equal(
        np.sort(kept_indexes), np.sort(expected_indexes)
    )

    kept = dmd[[int(index) for index in kept_indexes]]
    residual = dmd[[int(index) for index in cut_indexes]]

    np.testing.assert_allclose(
        kept.reconstructed_data + residual.reconstructed_data,
        full_reconstruction,
        rtol=1e-10,
        atol=1e-10,
    )
    # selecting zero modes leaves only the residual trajectory
    empty = select_modes(
        deepcopy(dmd), ModesSelectors.integral_contribution(0)
    )
    np.testing.assert_allclose(
        empty.reconstructed_data,
        np.zeros_like(full_reconstruction),
        atol=1e-12,
    )


def test_integral_contribution_1024_frames_repeated_runtime():
    rng = np.random.default_rng(0)
    n_spatial, n_modes, n_frames = 64, 16, 1024
    modes = rng.standard_normal(
        (n_spatial, n_modes)
    ) + 1j * rng.standard_normal((n_spatial, n_modes))
    dynamics = rng.standard_normal(
        (n_modes, n_frames)
    ) + 1j * rng.standard_normal((n_modes, n_frames))

    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    fake_dmd.modes = modes
    fake_dmd.dynamics = dynamics
    fake_dmd.dmd_time = None
    fake_dmd.original_time = None

    selector = ModesSelectors.integral_contribution(5)
    start = time.perf_counter()
    for _ in range(20):
        selected = selector(fake_dmd)
    elapsed = time.perf_counter() - start

    assert selected.sum() == 5
    # repeated filtering on 1024 frames stays comfortably fast
    assert elapsed < 5.0


def test_signal_energy_does_not_build_mode_space_time_matrices():
    rng = np.random.default_rng(1)
    n_spatial, n_modes, n_frames = 8, 4, 100

    class StrictMode(np.ndarray):
        # multiplying a spatial column by a time row would allocate the
        # full space-time matrix of the mode; reject such outer products
        def __mul__(self, other):
            if getattr(other, "ndim", None) == 1:
                raise AssertionError(
                    "per-mode space-time matrix should not be allocated"
                )
            return np.ndarray.__mul__(self, other)

        __rmul__ = __mul__

    class StrictModes:
        def __init__(self, value):
            self._value = value

        @property
        def T(self):
            for column in self._value.T:
                yield column.view(StrictMode)

        @property
        def shape(self):
            return self._value.shape

    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    fake_dmd.modes = StrictModes(
        rng.standard_normal((n_spatial, n_modes))
    )
    fake_dmd.dynamics = rng.standard_normal((n_modes, n_frames))
    fake_dmd.dmd_time = None
    fake_dmd.original_time = None

    energies = ModesSelectors._signal_energy_contributions(fake_dmd)
    assert energies.shape == (n_modes,)
    assert np.all(energies >= 0)

    expected = np.array(
        [
            np.linalg.norm(mode) ** 2 * np.linalg.norm(dynamic) ** 2
            for mode, dynamic in zip(
                fake_dmd.modes._value.T, fake_dmd.dynamics
            )
        ]
    )
    np.testing.assert_allclose(energies, expected)


def test_stabilize_modes():
    dmd = DMD()
    fake_dmd_operator = FakeDMDOperator()

    eigs = np.array(
        [
            complex(0.3, 0.2),
            complex(0.8, 0.5),
            1,
            complex(1, 1.0e-2),
            2,
            complex(2, 1.0e-2),
        ]
    )
    amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(dmd, "_Atilde", fake_dmd_operator)
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))

    setattr(dmd, "_b", amplitudes)

    stabilize_modes(dmd, 0.8, 1.2)
    np.testing.assert_array_almost_equal(
        dmd.eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                1,
                complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd.amplitudes,
        np.array(
            [
                1,
                2 * abs(complex(0.8, 0.5)),
                3,
                4 * abs(complex(1, 1.0e-2)),
                5,
                6,
            ]
        ),
    )


def test_stabilize_modes_index():
    dmd = DMD()
    fake_dmd_operator = FakeDMDOperator()

    eigs = np.array(
        [
            complex(0.3, 0.2),
            complex(0.8, 0.5),
            1,
            complex(1, 1.0e-2),
            2,
            complex(2, 1.0e-2),
        ]
    )
    amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
    setattr(dmd, "_Atilde", fake_dmd_operator)

    setattr(dmd, "_b", amplitudes)

    _, indexes = stabilize_modes(dmd, 0.8, 1.2, return_indexes=True)

    np.testing.assert_array_almost_equal(
        dmd.eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                1,
                complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd.amplitudes,
        np.array(
            [
                1,
                2 * abs(complex(0.8, 0.5)),
                3,
                4 * abs(complex(1, 1.0e-2)),
                5,
                6,
            ]
        ),
    )

    np.testing.assert_almost_equal(indexes, [1, 2, 3])


def test_stabilize_modes_index_deepcopy():
    dmd = DMD()
    fake_dmd_operator = FakeDMDOperator()

    eigs = np.array(
        [
            complex(0.3, 0.2),
            complex(0.8, 0.5),
            1,
            complex(1, 1.0e-2),
            2,
            complex(2, 1.0e-2),
        ]
    )
    amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
    setattr(dmd, "_Atilde", fake_dmd_operator)

    setattr(dmd, "_b", amplitudes)

    dmd2, indexes = stabilize_modes(
        dmd, 0.8, 1.2, in_place=False, return_indexes=True
    )

    np.testing.assert_array_almost_equal(
        dmd2.eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                1,
                complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd2.amplitudes,
        np.array(
            [
                1,
                2 * abs(complex(0.8, 0.5)),
                3,
                4 * abs(complex(1, 1.0e-2)),
                5,
                6,
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd.eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5),
                1,
                complex(1, 1.0e-2),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd.amplitudes, np.array([1, 2, 3, 4, 5, 6])
    )

    np.testing.assert_almost_equal(indexes, [1, 2, 3])


# test that the dmd given to ModesTuner is copied with deepcopy
def test_modes_tuner_copy():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    ModesTuner(fake_dmd)._dmds[0].eigs[1] = 0
    assert fake_dmd.eigs[1] == 2


# assert that passing a scalar DMD (i.e. no list) causes ModesTuner to return
# only scalar DMD instances
def test_modes_tuner_scalar_input():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    mt = ModesTuner(fake_dmd, in_place=True)
    assert mt.get() == fake_dmd
    assert isinstance(mt.copy(), FakeDMD)


def test_modes_tuner_list_input():
    class FakeDMD:
        pass

    def cook_fake_dmd():
        fake_dmd = FakeDMD()
        setattr(
            fake_dmd,
            "eigs",
            np.array(
                [
                    complex(1, 1e-4),
                    2,
                    complex(1, 1e-2),
                    5,
                    1,
                    complex(1, 5 * 1e-2),
                ]
            ),
        )
        return fake_dmd

    dmd1 = cook_fake_dmd()
    dmd2 = cook_fake_dmd()

    mt = ModesTuner([dmd1, dmd2], in_place=True)
    assert isinstance(mt.get(), list)
    assert mt.get()[0] == dmd1
    assert mt.get()[1] == dmd2

    assert isinstance(mt.copy(), list)
    assert len(mt.copy()) == 2


def test_modes_tuner_get():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    mtuner = ModesTuner(fake_dmd)

    eigs = mtuner.get().eigs
    mtuner._dmds[0].eigs[1] = 0
    assert eigs[1] == 0


def test_modes_tuner_secure_copy():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    mtuner = ModesTuner(fake_dmd)

    eigs = mtuner.copy().eigs
    mtuner._dmds[0].eigs[1] = 0
    assert eigs[1] == 2


def test_modes_tuner_inplace():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    mtuner = ModesTuner(fake_dmd, in_place=True)
    assert mtuner.get() == fake_dmd

    mtuner._dmds[0].eigs[1] = 0
    assert fake_dmd.eigs[1] == 0


def test_modes_tuner_inplace_list():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )
    fake_dmd2 = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 3, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    mtuner = ModesTuner([fake_dmd, fake_dmd2], in_place=True)
    assert mtuner.get()[0] == fake_dmd
    assert mtuner.get()[1] == fake_dmd2

    mtuner._dmds[0].eigs[1] = 0
    assert fake_dmd.eigs[1] == 0


def test_modes_tuner_select_raises():
    class FakeDMD:
        pass

    fake_dmd = FakeDMD()
    setattr(
        fake_dmd,
        "eigs",
        np.array(
            [complex(1, 1e-4), 2, complex(1, 1e-2), 5, 1, complex(1, 5 * 1e-2)]
        ),
    )

    with raises(ValueError):
        ModesTuner(fake_dmd).select("ciauu")
    with raises(ValueError):
        ModesTuner(fake_dmd).select(2)


def test_modes_tuner_select():
    fake_dmd_operator = FakeDMDOperator()
    fake_dmd = DMD()

    eigs = np.array([1 + 1e-4, 2, 1 - 1e-2, 5, 1, 1 - 0.5 * 1e-3])

    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "_Lambda", np.zeros(len(eigs)))
    # these are DMD eigenvectors, but we do not care in this test
    setattr(fake_dmd_operator, "_eigenvectors", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "_modes", np.zeros((1, len(eigs))))
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
    setattr(fake_dmd, "_b", np.zeros(len(eigs)))

    setattr(fake_dmd, "_Atilde", fake_dmd_operator)

    mtuner = ModesTuner(fake_dmd)
    mtuner.select("stable_modes", max_distance_from_unity=1e-3)
    dmd = mtuner.get()

    assert len(dmd.eigs) == 3
    assert len(dmd.amplitudes) == 3
    assert dmd.modes.shape[1] == 3


def test_modes_tuner_stabilize():
    dmd = DMD()
    fake_dmd_operator = FakeDMDOperator()

    eigs = np.array(
        [
            complex(0.3, 0.2),
            complex(0.8, 0.5),
            1,
            complex(1, 1.0e-2),
            2,
            complex(2, 1.0e-2),
        ]
    )
    amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

    setattr(fake_dmd_operator, "_eigenvalues", eigs)
    setattr(fake_dmd_operator, "eigenvalues", eigs)
    setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
    setattr(dmd, "_Atilde", fake_dmd_operator)

    setattr(dmd, "_b", amplitudes)

    mtuner = ModesTuner(dmd)
    mtuner.stabilize(inner_radius=0.8, outer_radius=1.2)
    dmd = mtuner.get()

    np.testing.assert_array_almost_equal(
        dmd.eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                1,
                complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )

    np.testing.assert_array_almost_equal(
        dmd.amplitudes,
        np.array(
            [
                1,
                2 * abs(complex(0.8, 0.5)),
                3,
                4 * abs(complex(1, 1.0e-2)),
                5,
                6,
            ]
        ),
    )


def test_modes_tuner_stabilize_multiple():
    def cook_fake_dmd():
        dmd = DMD()
        fake_dmd_operator = FakeDMDOperator()

        eigs = np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5),
                1,
                complex(1, 1.0e-2),
                2,
                complex(2, 1.0e-2),
            ]
        )
        amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

        setattr(fake_dmd_operator, "_eigenvalues", eigs)
        setattr(fake_dmd_operator, "eigenvalues", eigs)
        setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
        setattr(dmd, "_Atilde", fake_dmd_operator)

        setattr(dmd, "_b", amplitudes)

        return dmd

    dmd1 = cook_fake_dmd()
    dmd2 = cook_fake_dmd()
    dmd3 = cook_fake_dmd()

    mtuner = ModesTuner([dmd1, dmd2, dmd3])
    mtuner.stabilize(inner_radius=0.8, outer_radius=1.2)
    dmds = mtuner.get()

    assert isinstance(dmds, list)

    for dmd in dmds:
        np.testing.assert_array_almost_equal(
            dmd.eigs,
            np.array(
                [
                    complex(0.3, 0.2),
                    complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                    1,
                    complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                    2,
                    complex(2, 1.0e-2),
                ]
            ),
        )

        np.testing.assert_array_almost_equal(
            dmd.amplitudes,
            np.array(
                [
                    1,
                    2 * abs(complex(0.8, 0.5)),
                    3,
                    4 * abs(complex(1, 1.0e-2)),
                    5,
                    6,
                ]
            ),
        )


def test_modes_tuner_subset():
    def cook_fake_dmd():
        dmd = DMD()
        fake_dmd_operator = FakeDMDOperator()

        eigs = np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5),
                1,
                complex(1, 1.0e-2),
                2,
                complex(2, 1.0e-2),
            ]
        )
        amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

        setattr(fake_dmd_operator, "_eigenvalues", eigs)
        setattr(fake_dmd_operator, "eigenvalues", eigs)
        setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
        setattr(dmd, "_Atilde", fake_dmd_operator)

        setattr(dmd, "_b", amplitudes)

        return dmd

    dmd1 = cook_fake_dmd()
    dmd2 = cook_fake_dmd()
    dmd3 = cook_fake_dmd()

    mtuner = ModesTuner([dmd1, dmd2, dmd3], in_place=True)
    assert len(mtuner.subset([0, 2]).get()) == 2
    assert mtuner.subset([0, 2]).get()[0] == dmd1
    assert mtuner.subset([0, 2]).get()[1] == dmd3

    mtuner = ModesTuner([dmd1, dmd2, dmd3], in_place=False)
    assert len(mtuner.subset([0, 2]).get()) == 2
    assert mtuner.subset([0, 2]).get()[0] == mtuner._dmds[0]
    assert mtuner.subset([0, 2]).get()[1] == mtuner._dmds[2]


def test_modes_tuner_stabilize_multiple_subset():
    def cook_fake_dmd():
        dmd = DMD()
        fake_dmd_operator = FakeDMDOperator()

        eigs = np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5),
                1,
                complex(1, 1.0e-2),
                2,
                complex(2, 1.0e-2),
            ]
        )
        amplitudes = np.array([1, 2, 3, 4, 5, 6], dtype=complex)

        setattr(fake_dmd_operator, "_eigenvalues", eigs)
        setattr(fake_dmd_operator, "eigenvalues", eigs)
        setattr(fake_dmd_operator, "modes", np.zeros((1, len(eigs))))
        setattr(dmd, "_Atilde", fake_dmd_operator)

        setattr(dmd, "_b", amplitudes)

        return dmd

    dmd1 = cook_fake_dmd()
    dmd2 = cook_fake_dmd()
    dmd3 = cook_fake_dmd()

    mtuner = ModesTuner([dmd1, dmd2, dmd3])
    mtuner.subset([0, 2]).stabilize(inner_radius=0.8, outer_radius=1.2)
    dmds = mtuner.get()

    assert len(dmds) == 3

    for i in range(3):
        if i == 1:
            continue
        np.testing.assert_array_almost_equal(
            dmds[i].eigs,
            np.array(
                [
                    complex(0.3, 0.2),
                    complex(0.8, 0.5) / abs(complex(0.8, 0.5)),
                    1,
                    complex(1, 1.0e-2) / abs(complex(1, 1.0e-2)),
                    2,
                    complex(2, 1.0e-2),
                ]
            ),
        )
        np.testing.assert_array_almost_equal(
            dmds[i].amplitudes,
            np.array(
                [
                    1,
                    2 * abs(complex(0.8, 0.5)),
                    3,
                    4 * abs(complex(1, 1.0e-2)),
                    5,
                    6,
                ]
            ),
        )

    np.testing.assert_array_almost_equal(
        dmds[1].eigs,
        np.array(
            [
                complex(0.3, 0.2),
                complex(0.8, 0.5),
                1,
                complex(1, 1.0e-2),
                2,
                complex(2, 1.0e-2),
            ]
        ),
    )
    np.testing.assert_array_almost_equal(
        dmds[1].amplitudes, np.array([1, 2, 3, 4, 5, 6], dtype=complex)
    )


def test_modes_tuner_index_scalar_dmd_raises():
    def stable_modes(dmd_object):
        toll = 1e-3
        return np.abs(np.abs(dmd_object.eigs) - 1) < toll

    dmd = DMD(svd_rank=10)
    dmd.fit(sample_data)

    with raises(ValueError):
        ModesTuner(dmd).subset([0])


def test_modes_tuner_selectors():
    assert selectors["module_threshold"] == ModesSelectors.threshold
    assert selectors["stable_modes"] == ModesSelectors.stable_modes
    assert (
        selectors["integral_contribution"]
        == ModesSelectors.integral_contribution
    )


@pytest.mark.parametrize(
    "dmd",
    [
        param(CDMD(svd_rank=-1), id="CDMD"),
        param(DMD(svd_rank=-1), id="DMD"),
        param(DMDc(svd_rank=-1), id="DMDc"),
        param(FbDMD(svd_rank=-1), id="FbDMD"),
        param(HankelDMD(svd_rank=-1, d=3), id="HankelDMD"),
        param(HODMD(svd_rank=-1, d=3), id="HODMD"),
    ],
)
def test_modes_selector_all_dmd_types(dmd):
    print(
        "--------------------------- {} ---------------------------".format(
            type(dmd)
        )
    )
    if isinstance(dmd, ParametricDMD):
        repeated = np.repeat(sample_data[None], 10, axis=0)
        dmd.fit(repeated + np.random.rand(*repeated.shape), np.ones(10))
    elif isinstance(dmd, DMDc):
        snapshots = np.array(
            [[4, 2, 1, 0.5, 0.25], [7, 0.7, 0.07, 0.007, 0.0007]]
        )
        u = np.array([-4, -2, -1, -0.5])
        B = np.array([[1, 0]]).T
        dmd.fit(snapshots, u, B)
    else:
        dmd.fit(sample_data)

    n_modes = dmd.modes.shape[1]
    ModesTuner(dmd, in_place=True).select(
        "integral_contribution", n=min(3, n_modes)
    ).stabilize(1 - 1.0e-3)
    assert True
