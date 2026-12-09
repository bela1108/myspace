# -*- coding: utf-8 -*-
# pylint: disable=C0103
"""Tests for periodic angle branch handling in sequence replay."""

from __future__ import absolute_import, division, print_function, unicode_literals

import math

import numpy as np
import pytest

from filterpy.common.angles import (
    TWO_PI,
    circular_mean,
    make_angle_residual,
    nearest_equivalent_angle,
    unwrap_angle_sequence,
    wrap_angle,
)
from filterpy.kalman import (
    AngleSequenceSmoother,
    MerweScaledSigmaPoints,
    UnscentedKalmanFilter,
    replay_angle_sequence,
)


def make_scalar_ukf(angle_aware=True):
    points = MerweScaledSigmaPoints(1, alpha=0.3, beta=2.0, kappa=0.0)

    def hx(state):
        return np.array([state[0]])

    def fx(state, dt):
        return state

    kwargs = {"angle_z_indices": (0,)} if angle_aware else {}
    ukf = UnscentedKalmanFilter(1, 1, 1.0, hx, fx, points, **kwargs)
    ukf.x = np.array([3.13])
    ukf.P = np.array([[0.012]])
    ukf.R = np.array([[0.008]])
    ukf.Q = np.array([[1.0e-5]])
    return ukf


def scalar_continuous_reference(observations):
    x = 3.13
    covariance = 0.012
    process_noise = 1.0e-5
    measurement_noise = 0.008

    means = []
    covariances = []
    innovations = []

    for raw_angle in observations:
        covariance += process_noise
        angle = nearest_equivalent_angle(raw_angle, x)
        innovation = angle - x
        system_variance = covariance + measurement_noise
        gain = covariance / system_variance
        x += gain * innovation
        covariance *= 1.0 - gain

        means.append(x)
        covariances.append(covariance)
        innovations.append(innovation)

    return (
        np.asarray(means),
        np.asarray(covariances),
        np.asarray(innovations),
    )


def test_angle_helpers_choose_equivalent_branch():
    assert wrap_angle(-3.13 + TWO_PI) == pytest.approx(-3.13, abs=1e-15)
    assert nearest_equivalent_angle(-3.13, 3.13) == pytest.approx(
        3.153185307179586, abs=1e-15
    )

    unwrapped = unwrap_angle_sequence(np.array([3.13, -3.13, 3.14, -3.14]))
    assert np.diff(unwrapped) == pytest.approx(
        [0.023185307179586, -0.013185307179586, 0.003185307179586],
        abs=1e-12,
    )

    angles = np.array([np.pi - 0.01, -np.pi + 0.01])
    assert circular_mean(angles) == pytest.approx(np.pi, abs=1e-12)

    residual = make_angle_residual((0,))
    assert residual(np.array([-3.13]), np.array([3.13]))[0] == pytest.approx(
        0.023185307179586, abs=1e-12
    )


def test_boundary_reading_matches_continuous_reference():
    observations = np.resize(
        np.array([-3.13, 3.13, -3.14, 3.14]), 10
    )

    result = replay_angle_sequence(make_scalar_ukf(), observations)
    reference_means, reference_covariances, reference_innovations = (
        scalar_continuous_reference(observations)
    )

    np.testing.assert_allclose(
        result.means[:, 0], reference_means, atol=1e-12, rtol=0.0
    )
    np.testing.assert_allclose(
        result.covariances[:, 0, 0],
        reference_covariances,
        atol=1e-14,
        rtol=0.0,
    )
    np.testing.assert_allclose(
        result.innovations[:, 0], reference_innovations, atol=1e-12, rtol=0.0
    )

    assert result.means[0, 0] == pytest.approx(
        3.143915819051815, abs=1e-12
    )
    assert result.innovations[0, 0] == pytest.approx(
        0.023185307179587, abs=1e-12
    )
    assert np.all(np.abs(result.innovations[result.observed]) <= np.pi + 1e-12)

    raw_filter = make_scalar_ukf(angle_aware=False)
    raw_filter.predict()
    raw_filter.update(np.array([observations[0]]))
    assert raw_filter.x[0] == pytest.approx(
        -0.6272513743128418, abs=1e-12
    )


def build_rotation_replay(n=5000, seed=20261210):
    rng = np.random.default_rng(seed)
    dts = 0.012 + 0.012 * rng.random(n)
    times = np.cumsum(dts)
    true_angle = 3.13 + 0.25 * times + 0.35 * np.sin(0.18 * times)
    noisy_angle = true_angle + rng.normal(0.0, math.sqrt(0.008), n)
    measured_angle = wrap_angle(noisy_angle)

    missing = np.zeros(n, dtype=bool)
    gap_starts = rng.choice(np.arange(100, n - 200), size=90, replace=False)
    for start in gap_starts:
        gap_length = int(rng.integers(1, 4))
        missing[start:start + gap_length] = True

    observations = [
        None if missing[index] else float(measured_angle[index])
        for index in range(n)
    ]
    return observations, dts, missing


def make_rotation_ukf():
    points = MerweScaledSigmaPoints(2, alpha=0.3, beta=2.0, kappa=0.0)

    def fx(state, dt):
        return np.array(
            [state[0] + state[1] * dt, state[1]], dtype=float
        )

    def hx(state):
        return np.array([state[0]], dtype=float)

    ukf = UnscentedKalmanFilter(
        2, 1, 0.02, hx, fx, points, angle_z_indices=(0,)
    )
    ukf.x = np.array([3.13, 0.25])
    ukf.P = np.diag([0.012, 0.01]).astype(float)
    ukf.R = np.array([[0.008]])
    ukf.Q = np.diag([1.0e-6, 1.0e-5]).astype(float)
    return ukf


def rotation_linear_reference(observations, dts):
    state = np.array([3.13, 0.25], dtype=float)
    covariance = np.diag([0.012, 0.01]).astype(float)
    process_noise = np.diag([1.0e-6, 1.0e-5]).astype(float)
    measurement_noise = np.array([[0.008]])
    observation_matrix = np.array([[1.0, 0.0]])

    means = np.empty((len(observations), 2))
    covariances = np.empty((len(observations), 2, 2))

    for index, measurement in enumerate(observations):
        dt = float(dts[index])
        transition = np.array([[1.0, dt], [0.0, 1.0]])
        state = transition @ state
        covariance = transition @ covariance @ transition.T + process_noise

        if measurement is not None:
            angle = nearest_equivalent_angle(measurement, state[0])
            innovation = np.array([angle]) - observation_matrix @ state
            system_variance = (
                observation_matrix @ covariance @ observation_matrix.T
                + measurement_noise
            )
            gain = covariance @ observation_matrix.T @ np.linalg.inv(system_variance)
            state = state + gain[:, 0] * innovation[0]
            identity = np.eye(2)
            innovation_covariance = identity - gain @ observation_matrix
            covariance = (
                innovation_covariance @ covariance @ innovation_covariance.T
                + gain @ measurement_noise @ gain.T
            )

        means[index] = state
        covariances[index] = covariance

    return means, covariances


def test_5000_gaps_variable_dt_batches_and_equivalent_forms():
    observations, dts, missing = build_rotation_replay()
    reference_means, reference_covariances = rotation_linear_reference(
        observations, dts
    )

    result = replay_angle_sequence(make_rotation_ukf(), observations, dts)

    assert result.means.shape == (5000, 2)
    assert result.covariances.shape == (5000, 2, 2)
    assert result.observed.sum() == int(np.count_nonzero(~missing))
    assert np.all(np.isfinite(result.means))
    assert np.all(np.isfinite(result.covariances))
    assert np.max(np.abs(result.means - reference_means)) < 1.0e-7
    assert np.max(np.abs(result.covariances - reference_covariances)) < 1.0e-7

    chunk_means = []
    chunk_covariances = []
    chunked_filter = make_rotation_ukf()
    chunk_size = 123
    for start in range(0, len(observations), chunk_size):
        end = start + chunk_size
        chunk_result = replay_angle_sequence(
            chunked_filter,
            observations[start:end],
            dts[start:end],
        )
        chunk_means.append(chunk_result.means)
        chunk_covariances.append(chunk_result.covariances)

    chunk_means = np.vstack(chunk_means)
    chunk_covariances = np.vstack(chunk_covariances)
    np.testing.assert_allclose(
        chunk_means, result.means, atol=1.0e-12, rtol=0.0
    )
    np.testing.assert_allclose(
        chunk_covariances, result.covariances, atol=1.0e-12, rtol=0.0
    )

    shift_rng = np.random.default_rng(99)
    shifts = shift_rng.choice(np.array([-TWO_PI, 0.0, TWO_PI]), size=len(observations))
    shifted_observations = [
        None if observation is None else observation + float(shifts[index])
        for index, observation in enumerate(observations)
    ]
    shifted_result = replay_angle_sequence(
        make_rotation_ukf(), shifted_observations, dts
    )
    assert np.max(np.abs(shifted_result.means - result.means)) < 1.0e-7
    assert np.max(
        np.abs(shifted_result.covariances - result.covariances)
    ) < 1.0e-7

    smoother = AngleSequenceSmoother(make_rotation_ukf())
    smoother_result = smoother.run(observations, dts)
    np.testing.assert_allclose(
        smoother_result.means, result.means, atol=1.0e-14, rtol=0.0
    )


def test_custom_angle_residual_still_supported_for_vector_metrics():
    points = MerweScaledSigmaPoints(1, alpha=0.3, beta=2.0, kappa=0.0)
    ukf = UnscentedKalmanFilter(
        1,
        1,
        1.0,
        lambda state: np.array([state[0]]),
        lambda state, dt: state,
        points,
        residual_z=make_angle_residual((0,)),
    )
    ukf.x = np.array([3.13])
    ukf.P = np.array([[0.012]])
    ukf.R = np.array([[0.008]])
    ukf.Q = np.array([[1.0e-5]])

    ukf.predict()
    ukf.update(np.array([-3.13]))
    assert ukf.x[0] == pytest.approx(3.143915819051815, abs=1e-12)
    assert ukf.y[0] == pytest.approx(0.023185307179586, abs=1e-12)
