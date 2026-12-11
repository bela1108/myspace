import pickle
from io import BytesIO

import numpy as np
import pytest
from numpy.testing import (
    assert_allclose,
    assert_array_almost_equal,
    assert_array_equal,
)


from ..datasets import load_robot
from ..sqrt import BiermanKalmanFilter, CholeskyKalmanFilter
from ..standard import KalmanFilter, _last_dims

KALMAN_FILTERS = [KalmanFilter, BiermanKalmanFilter, CholeskyKalmanFilter]


@pytest.fixture(params=KALMAN_FILTERS)
def kf_cls(request):
    return request.param


@pytest.fixture
def data():
    return load_robot()


class TestKalmanFilter:
    """All of the actual tests to check against an implementation of the usual
    Kalman Filter. Abstract so that sister implementations can reuse these
    tests.
    """

    def test_kalman_sampling(self, kf_cls, data):
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.transition_covariance,
            data.observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
        )

        (x, z) = kf.sample(100)
        assert x.shape == (100, data.transition_matrix.shape[0])
        assert z.shape == (100, data.observation_matrix.shape[0])

    def test_kalman_filter_update(self, kf_cls, data):
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.transition_covariance,
            data.observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
        )

        # use Kalman Filter
        (x_filt, V_filt) = kf.filter(X=data.observations)

        # use online Kalman Filter
        n_timesteps = data.observations.shape[0]
        n_dim_obs, n_dim_state = data.observation_matrix.shape
        kf2 = kf_cls(n_dim_state=n_dim_state, n_dim_obs=n_dim_obs)
        x_filt2 = np.zeros((n_timesteps, n_dim_state))
        V_filt2 = np.zeros((n_timesteps, n_dim_state, n_dim_state))
        for t in range(n_timesteps - 1):
            if t == 0:
                x_filt2[0] = data.initial_state_mean
                V_filt2[0] = data.initial_state_covariance
            (x_filt2[t + 1], V_filt2[t + 1]) = kf2.filter_update(
                x_filt2[t],
                V_filt2[t],
                observation=data.observations[t + 1],
                transition_matrix=data.transition_matrix,
                transition_offset=data.transition_offsets[t],
                transition_covariance=data.transition_covariance,
                observation_matrix=data.observation_matrix,
                observation_offset=data.observation_offset,
                observation_covariance=data.observation_covariance,
            )
        assert_array_almost_equal(x_filt, x_filt2)
        assert_array_almost_equal(V_filt, V_filt2)

    def test_kalman_filter(self, kf_cls, data):
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.transition_covariance,
            data.observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
        )

        (x_filt, V_filt) = kf.filter(X=data.observations)
        assert_array_almost_equal(
            x_filt[:500], data.filtered_state_means[:500], decimal=7
        )
        assert_array_almost_equal(
            V_filt[:500], data.filtered_state_covariances[:500], decimal=7
        )

    def test_kalman_predict(self, kf_cls, data):
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.transition_covariance,
            data.observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
        )

        x_smooth = kf.smooth(X=data.observations)[0]
        assert_array_almost_equal(
            x_smooth[:501], data.smoothed_state_means[:501], decimal=7
        )

    def test_kalman_fit(self, kf_cls, data):
        # check against MATLAB dataset
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.initial_transition_covariance,
            data.initial_observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
            em_vars=["transition_covariance", "observation_covariance"],
        )

        loglikelihoods = np.zeros(5)
        for i in range(len(loglikelihoods)):
            loglikelihoods[i] = kf.loglikelihood(data.observations)
            kf.em(X=data.observations, n_iter=1)

        assert np.allclose(loglikelihoods, data.loglikelihoods[:5])

        # check that EM for all parameters is working
        kf.em_vars = "all"
        n_timesteps = 30
        for i in range(len(loglikelihoods)):
            kf.em(X=data.observations[0:n_timesteps], n_iter=1)
            loglikelihoods[i] = kf.loglikelihood(data.observations[0:n_timesteps])
        for i in range(len(loglikelihoods) - 1):
            assert (loglikelihoods[i] < loglikelihoods[i + 1]).all()

    def test_em_single_timestep_no_zerodiv(self, kf_cls):
        # test for ZeroDivisionError when n_timesteps == 1
        kf = kf_cls(
            [[1.0]],
            [[1.0]],
            [[0.1]],
            [[0.1]],
            [0.0],
            [0.0],
            [0.0],
            [[1.0]],
            em_vars="all",
        )
        kf.em(X=np.array([[1.0]]), n_iter=1)

    def test_kalman_initialize_parameters(self, kf_cls):
        self.check_dims(5, 1, {"transition_matrices": np.eye(5)}, kf_cls)
        self.check_dims(1, 3, {"observation_offsets": np.zeros(3)}, kf_cls)
        self.check_dims(
            2,
            3,
            {"transition_covariance": np.eye(2), "observation_offsets": np.zeros(3)},
            kf_cls,
        )
        self.check_dims(3, 2, {"n_dim_state": 3, "n_dim_obs": 2}, kf_cls)
        self.check_dims(4, 1, {"initial_state_mean": np.zeros(4)}, kf_cls)

    def check_dims(self, n_dim_state, n_dim_obs, kwargs, kf_cls):
        kf = kf_cls(**kwargs)
        (
            transition_matrices,
            transition_offsets,
            transition_covariance,
            observation_matrices,
            observation_offsets,
            observation_covariance,
            initial_state_mean,
            initial_state_covariance,
        ) = kf._initialize_parameters()
        assert transition_matrices.shape == (n_dim_state, n_dim_state)
        assert transition_offsets.shape == (n_dim_state,)
        assert transition_covariance.shape == (n_dim_state, n_dim_state)
        assert observation_matrices.shape == (n_dim_obs, n_dim_state)
        assert observation_offsets.shape == (n_dim_obs,)
        assert observation_covariance.shape == (n_dim_obs, n_dim_obs)
        assert initial_state_mean.shape == (n_dim_state,)
        assert initial_state_covariance.shape == (n_dim_state, n_dim_state)

    def test_kalman_pickle(self, kf_cls, data):
        kf = kf_cls(
            data.transition_matrix,
            data.observation_matrix,
            data.transition_covariance,
            data.observation_covariance,
            data.transition_offsets,
            data.observation_offset,
            data.initial_state_mean,
            data.initial_state_covariance,
            em_vars="all",
        )

        # train and get log likelihood
        X = data.observations[0:10]
        kf = kf.em(X, n_iter=5)
        loglikelihood = kf.loglikelihood(X)

        # pickle Kalman Filter
        store = BytesIO()
        pickle.dump(kf, store)

        # check that parameters came out already
        np.testing.assert_almost_equal(loglikelihood, kf.loglikelihood(X))


FOUR_STATE_TRANSITION_MATRIX = np.array(
    [
        [1.0, 0.1, 0.0, 0.0],
        [0.0, 1.0, 0.1, 0.0],
        [0.0, 0.0, 1.0, 0.1],
        [0.0, 0.0, 0.0, 1.0],
    ]
)
FOUR_STATE_OBSERVATION_MATRIX = np.eye(4)
FOUR_STATE_PROCESS_COVARIANCE = np.diag([0.01, 0.02, 0.03, 0.04])
FOUR_STATE_ALTERNATING_PROCESS_COVARIANCES = np.array(
    [
        [0.08, 0.01, 0.0, 0.0],
        [0.01, 0.06, 0.02, 0.0],
        [0.0, 0.02, 0.05, 0.01],
        [0.0, 0.0, 0.01, 0.04],
    ]
)
FOUR_STATE_OBSERVATION_COVARIANCE = np.diag([0.05, 0.06, 0.07, 0.08])
FOUR_STATE_INITIAL_MEAN = np.zeros(4)
FOUR_STATE_INITIAL_COVARIANCE = np.eye(4) * 0.25
SAMPLING_SEED = 20261212


def _four_state_kf(
    transition_covariance,
    observation_covariance=FOUR_STATE_OBSERVATION_COVARIANCE,
    random_state=SAMPLING_SEED,
):
    return KalmanFilter(
        FOUR_STATE_TRANSITION_MATRIX,
        FOUR_STATE_OBSERVATION_MATRIX,
        transition_covariance,
        observation_covariance,
        np.zeros(4),
        np.zeros(4),
        FOUR_STATE_INITIAL_MEAN,
        FOUR_STATE_INITIAL_COVARIANCE,
        random_state=random_state,
    )


def _reference_sample(kf, n_timesteps, initial_state=None, rng=None):
    (
        transition_matrices,
        transition_offsets,
        transition_covariance,
        observation_matrices,
        observation_offsets,
        observation_covariance,
        initial_state_mean,
        initial_state_covariance,
    ) = kf._initialize_parameters()
    n_dim_state = transition_matrices.shape[-2]
    n_dim_obs = observation_matrices.shape[-2]

    if rng is None:
        rng = np.random.RandomState(SAMPLING_SEED)

    states = np.zeros((n_timesteps, n_dim_state))
    observations = np.zeros((n_timesteps, n_dim_obs))

    if initial_state is None:
        initial_state = rng.multivariate_normal(
            initial_state_mean, initial_state_covariance
        )
    states[0] = initial_state

    for t in range(n_timesteps):
        if t > 0:
            transition_matrix = _last_dims(transition_matrices, t - 1)
            transition_offset = _last_dims(transition_offsets, t - 1, ndims=1)
            covariance = _last_dims(transition_covariance, t - 1)
            transition_noise = rng.multivariate_normal(
                np.zeros(n_dim_state), covariance
            )
            states[t] = (
                np.dot(transition_matrix, states[t - 1])
                + transition_offset
                + transition_noise
            )

        observation_matrix = _last_dims(observation_matrices, t)
        observation_offset = _last_dims(observation_offsets, t, ndims=1)
        covariance = _last_dims(observation_covariance, t)
        observation_noise = rng.multivariate_normal(np.zeros(n_dim_obs), covariance)
        observations[t] = (
            np.dot(observation_matrix, states[t])
            + observation_offset
            + observation_noise
        )

    return states, np.ma.array(observations), rng


def _assert_random_state_matches(actual_rng, reference_rng):
    actual_state = actual_rng.get_state()
    reference_state = reference_rng.get_state()
    assert actual_state[0] == reference_state[0]
    assert_array_equal(actual_state[1], reference_state[1])
    assert actual_state[2:] == reference_state[2:]


def test_constant_covariance_sample_preserves_legacy_sequence():
    n_timesteps = 64
    kf = _four_state_kf(FOUR_STATE_PROCESS_COVARIANCE)
    sampled_rng = np.random.RandomState(SAMPLING_SEED)
    reference_rng = np.random.RandomState(SAMPLING_SEED)

    states, observations = kf.sample(n_timesteps, random_state=sampled_rng)
    reference_states, reference_observations, _ = _reference_sample(
        kf, n_timesteps, rng=reference_rng
    )

    assert_array_equal(states, reference_states)
    assert_array_equal(observations.data, reference_observations.data)
    _assert_random_state_matches(sampled_rng, reference_rng)


def test_alternating_process_covariance_uses_each_time_step():
    n_timesteps = 128
    covariance_schedule = np.stack(
        [
            FOUR_STATE_PROCESS_COVARIANCE
            if t % 2 == 0
            else FOUR_STATE_ALTERNATING_PROCESS_COVARIANCES
            for t in range(n_timesteps - 1)
        ]
    )
    kf = _four_state_kf(covariance_schedule)
    sampled_rng = np.random.RandomState(SAMPLING_SEED)
    reference_rng = np.random.RandomState(SAMPLING_SEED)

    states, observations = kf.sample(n_timesteps, random_state=sampled_rng)
    reference_states, reference_observations, _ = _reference_sample(
        kf, n_timesteps, rng=reference_rng
    )

    assert_allclose(states, reference_states, atol=1e-10, rtol=0.0)
    assert_allclose(
        observations.data, reference_observations.data, atol=1e-10, rtol=0.0
    )
    _assert_random_state_matches(sampled_rng, reference_rng)

    constant_kf = _four_state_kf(FOUR_STATE_PROCESS_COVARIANCE)
    constant_states, _ = constant_kf.sample(n_timesteps, random_state=SAMPLING_SEED)
    assert not np.allclose(states, constant_states, atol=1e-12, rtol=0.0)


@pytest.mark.parametrize(
    "initial_state",
    [None, np.array([0.2, -0.1, 0.3, -0.4])],
)
def test_initial_state_separates_first_sample_from_transitions(initial_state):
    n_timesteps = 32
    covariance_schedule = np.stack(
        [
            FOUR_STATE_PROCESS_COVARIANCE
            if t % 2 == 0
            else FOUR_STATE_ALTERNATING_PROCESS_COVARIANCES
            for t in range(n_timesteps - 1)
        ]
    )
    kf = _four_state_kf(covariance_schedule)
    sampled_rng = np.random.RandomState(SAMPLING_SEED + 1)
    reference_rng = np.random.RandomState(SAMPLING_SEED + 1)

    states, observations = kf.sample(
        n_timesteps,
        initial_state=initial_state,
        random_state=sampled_rng,
    )
    reference_states, reference_observations, _ = _reference_sample(
        kf,
        n_timesteps,
        initial_state=initial_state,
        rng=reference_rng,
    )

    assert_allclose(states, reference_states, atol=1e-10, rtol=0.0)
    assert_allclose(
        observations.data, reference_observations.data, atol=1e-10, rtol=0.0
    )
    if initial_state is not None:
        assert_array_equal(states[0], initial_state)
    _assert_random_state_matches(sampled_rng, reference_rng)


def test_time_varying_observation_covariance_uses_each_time_step():
    n_timesteps = 64
    observation_covariance_schedule = np.stack(
        [
            np.diag([0.01, 0.02, 0.03, 0.04])
            if t % 2 == 0
            else FOUR_STATE_OBSERVATION_COVARIANCE
            for t in range(n_timesteps)
        ]
    )
    kf = _four_state_kf(
        FOUR_STATE_PROCESS_COVARIANCE,
        observation_covariance=observation_covariance_schedule,
    )
    reference_rng = np.random.RandomState(SAMPLING_SEED + 2)

    _, observations = kf.sample(n_timesteps, random_state=SAMPLING_SEED + 2)
    _, reference_observations, _ = _reference_sample(kf, n_timesteps, rng=reference_rng)

    assert_allclose(
        observations.data,
        reference_observations.data,
        atol=1e-10,
        rtol=0.0,
    )


def test_large_alternating_four_state_trajectory_shapes_and_finiteness():
    n_timesteps = 12_000
    covariance_schedule = np.stack(
        [
            FOUR_STATE_PROCESS_COVARIANCE
            if t % 2 == 0
            else FOUR_STATE_ALTERNATING_PROCESS_COVARIANCES
            for t in range(n_timesteps - 1)
        ]
    )
    kf = _four_state_kf(covariance_schedule)

    states, observations = kf.sample(n_timesteps, random_state=SAMPLING_SEED)

    assert states.shape == (n_timesteps, 4)
    assert observations.shape == (n_timesteps, 4)
    assert np.isfinite(states).all()
    assert np.isfinite(observations.data).all()
