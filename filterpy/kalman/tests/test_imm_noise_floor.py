import numpy as np
import pytest
from numpy.testing import assert_allclose, assert_array_equal
from scipy.special import logsumexp
from scipy.stats import norm

from filterpy.kalman import IMMEstimator, KalmanFilter


def make_imm(scale=1.0, prior=(0.3, 0.7), transition=None):
    filters = []
    for mean in (-0.5, 0.5):
        kf = KalmanFilter(dim_x=1, dim_z=1)
        kf.x = np.array([[mean * scale]])
        kf.P = np.array([[0.4 * scale ** 2]])
        kf.H = np.ones((1, 1))
        kf.R = np.array([[0.01 * scale ** 2]])
        kf.F = np.ones((1, 1))
        kf.Q = np.array([[scale ** 2]])
        filters.append(kf)

    if transition is None:
        transition = np.eye(2)
    return IMMEstimator(filters, np.asarray(prior, dtype=float), transition)


def reference_single_update(z, scale=1.0, prior=(0.3, 0.7)):
    log_likelihoods = []
    posteriors = []

    for mean in (-0.5, 0.5):
        prior_mean = mean * scale
        prior_variance = 0.4 * scale ** 2
        measurement_variance = 0.01 * scale ** 2
        residual = z * scale - prior_mean
        innovation_variance = prior_variance + measurement_variance

        log_likelihoods.append(
            norm.logpdf(residual, loc=0.0, scale=np.sqrt(innovation_variance)))

        gain = prior_variance / innovation_variance
        posterior_mean = prior_mean + gain * residual
        posterior_variance = (1.0 - gain) * prior_variance
        posteriors.append((posterior_mean, posterior_variance))

    log_weights = np.log(np.asarray(prior, dtype=float)) + np.asarray(
        log_likelihoods)
    weights = np.exp(log_weights - logsumexp(log_weights))

    state = float(np.dot(weights, [posterior[0] for posterior in posteriors]))
    covariance = float(np.sum(weights * np.array([
        posterior[1] + (posterior[0] - state) ** 2
        for posterior in posteriors])))
    return weights, state, covariance


@pytest.mark.parametrize('z', [45.0, 1.0, 0.0, -1.5])
def test_weights_state_and_covariance_match_log_reference(z):
    estimator = make_imm()
    estimator.update(np.array([[z]]))

    expected_mu, expected_x, expected_p = reference_single_update(z)

    assert_allclose(estimator.mu, expected_mu, rtol=1e-10, atol=1e-300)
    assert_allclose(estimator.x.reshape(-1), [expected_x],
                    rtol=1e-10, atol=1e-12)
    assert_allclose(estimator.P, [[expected_p]], rtol=1e-10, atol=1e-12)
    assert_allclose(estimator.mu.sum(), 1.0, rtol=1e-12, atol=1e-15)


def test_extreme_reading_recovers_relative_model_support():
    estimator = make_imm()
    estimator.update(np.array([[45.0]]))

    assert_allclose(estimator.mu,
                    [9.237526318325205e-49, 1.0],
                    rtol=1e-12, atol=1e-300)
    assert estimator.mu[0] < 1e-40
    assert estimator.mu[1] > 1.0 - 1e-12
    assert estimator.log_likelihood[1] > estimator.log_likelihood[0]
    assert_allclose(estimator.mu.sum(), 1.0, rtol=1e-12, atol=1e-15)
    assert np.isfinite(estimator.x).all()
    assert np.isfinite(estimator.P).all()


def test_extreme_reading_with_transition_uses_predicted_weights():
    transition = np.array([[0.97, 0.03], [0.03, 0.97]])
    estimator = make_imm(transition=transition)
    predicted_prior = np.asarray([0.3, 0.7]) @ transition

    expected_mu, expected_x, expected_p = reference_single_update(
        45.0, prior=predicted_prior)
    estimator.update(np.array([[45.0]]))

    assert_allclose(estimator.mu, expected_mu, rtol=1e-10, atol=1e-300)
    assert_allclose(estimator.x.reshape(-1), [expected_x],
                    rtol=1e-10, atol=1e-12)
    assert_allclose(estimator.P, [[expected_p]], rtol=1e-10, atol=1e-12)
    assert_allclose(estimator.mu.sum(), 1.0, rtol=1e-12, atol=1e-15)


@pytest.mark.parametrize('missing', [
    None,
    [],
    np.array([]),
    np.array([], dtype=float),
    np.empty((0, 1)),
    np.nan,
    np.array([np.nan]),
])
def test_missing_or_empty_observation_is_not_evidence(missing):
    estimator = make_imm()
    expected = (
        estimator.mu.copy(),
        estimator.cbar.copy(),
        estimator.omega.copy(),
        estimator.x.copy(),
        estimator.P.copy(),
        [filter_.x.copy() for filter_ in estimator.filters],
        [filter_.P.copy() for filter_ in estimator.filters],
    )

    estimator.update(missing)

    assert_array_equal(estimator.mu, expected[0])
    assert_array_equal(estimator.cbar, expected[1])
    assert_array_equal(estimator.omega, expected[2])
    assert_array_equal(estimator.x, expected[3])
    assert_array_equal(estimator.P, expected[4])
    for filter_, expected_x, expected_p in zip(
            estimator.filters, expected[5], expected[6]):
        assert_array_equal(filter_.x, expected_x)
        assert_array_equal(filter_.P, expected_p)


@pytest.mark.parametrize('scale, observation', [
    (1.0, 45.0),
    (10.0, 450.0),
    (0.1, 4.5),
])
def test_coherent_unit_change_gives_same_estimate(scale, observation):
    reference = make_imm()
    reference.update(np.array([[45.0]]))

    scaled = make_imm(scale=scale)
    scaled.update(np.array([[observation]]))

    assert_allclose(scaled.mu, reference.mu, rtol=1e-9, atol=1e-12)
    assert_allclose(scaled.x / scale, reference.x,
                    rtol=1e-9, atol=1e-12)
    assert_allclose(scaled.P / scale ** 2, reference.P,
                    rtol=1e-9, atol=1e-12)


def run_chunked_stream(chunks, scale=1.0):
    estimator = make_imm(scale=scale)
    trajectory = []

    for chunk in chunks:
        for observation in chunk:
            estimator.predict()
            if observation is None:
                estimator.update(None)
            else:
                estimator.update(np.array([[observation * scale]]))
            trajectory.append((
                estimator.mu.copy(),
                estimator.x.copy(),
                estimator.P.copy(),
            ))

    return estimator, trajectory


@pytest.mark.parametrize('batch_size', [1, 2, 3, 5])
def test_same_stream_split_into_different_batches_matches(batch_size):
    observations = [0.2, 0.8, 1.5, None, 45.0, 2.0, -0.5, 1.2, 0.7]

    whole_estimator, whole_trajectory = run_chunked_stream([observations])
    chunks = [
        observations[index:index + batch_size]
        for index in range(0, len(observations), batch_size)
    ]
    chunk_estimator, chunk_trajectory = run_chunked_stream(chunks)

    assert len(chunk_trajectory) == len(whole_trajectory)
    for whole_state, chunk_state in zip(whole_trajectory, chunk_trajectory):
        assert_array_equal(chunk_state[0], whole_state[0])
        assert_array_equal(chunk_state[1], whole_state[1])
        assert_array_equal(chunk_state[2], whole_state[2])

    assert_array_equal(chunk_estimator.mu, whole_estimator.mu)
    assert_array_equal(chunk_estimator.x, whole_estimator.x)
    assert_array_equal(chunk_estimator.P, whole_estimator.P)


def test_550_extreme_predictions_keep_valid_probabilities():
    for _ in range(550):
        estimator = make_imm()
        estimator.update(np.array([[45.0]]))

        assert_allclose(estimator.mu.sum(), 1.0, rtol=1e-12, atol=1e-15)
        assert estimator.mu[1] > 1.0 - 1e-12
        assert np.all(np.isfinite(estimator.x))
        assert np.all(np.isfinite(estimator.P))


@pytest.mark.parametrize('scale', [10.0, 0.1])
def test_scaled_chunked_stream_matches_physical_reference(scale):
    observations = [0.2, 0.8, 1.5, None, 45.0, 2.0, -0.5, 1.2, 0.7]
    _, base_trajectory = run_chunked_stream([observations])
    chunks = [observations[index:index + 2]
              for index in range(0, len(observations), 2)]
    _, scaled_trajectory = run_chunked_stream(chunks, scale=scale)

    assert len(scaled_trajectory) == len(base_trajectory)
    for base_state, scaled_state in zip(base_trajectory, scaled_trajectory):
        assert_allclose(scaled_state[0], base_state[0],
                        rtol=1e-9, atol=1e-12)
        assert_allclose(scaled_state[1] / scale, base_state[1],
                        rtol=1e-9, atol=1e-12)
        assert_allclose(scaled_state[2] / scale ** 2, base_state[2],
                        rtol=1e-9, atol=1e-12)
