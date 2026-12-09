# -*- coding: utf-8 -*-
"""Sequence replay helpers for periodic rotation states.

The normal FilterPy filters operate on ordinary numerical coordinates.  For
rotation data, the angle coordinate must remain on one continuous branch while
the measurement residual is evaluated modulo one turn.  This module records
the posterior and prior state, covariance, innovation and gain for a replay
of a stream containing missing observations and varying dt values.
"""

from __future__ import absolute_import, division, print_function

import numpy as np

from filterpy.common.angles import TWO_PI, wrap_angle
from .UKF import UnscentedKalmanFilter

__all__ = [
    "AngleReplayResult",
    "AngleSequenceSmoother",
    "configure_angle_ukf",
    "replay_angle_sequence",
]


class AngleReplayResult(object):
    """Arrays returned by replay_angle_sequence."""

    def __init__(self, means, covariances, prior_means, prior_covariances,
                 innovations, gains, measurements, observed, dts,
                 angle_z_indices, period):
        self.means = means
        self.covariances = covariances
        self.prior_means = prior_means
        self.prior_covariances = prior_covariances
        self.innovations = innovations
        self.gains = gains
        self.measurements = measurements
        self.observed = observed
        self.dts = dts
        self.angle_z_indices = tuple(angle_z_indices)
        self.period = float(period)

    def wrapped_means(self, index=0):
        """Return the selected posterior angle wrapped to one principal turn."""
        return wrap_angle(self.means[:, index], self.period)

    def __repr__(self):
        return (
            "AngleReplayResult(n={}, dim_x={}, angle_indices={}, "
            "observed={})"
            .format(self.means.shape[0], self.means.shape[1],
                    self.angle_z_indices, int(np.count_nonzero(self.observed)))
        )


def configure_angle_ukf(ukf, angle_z_indices=(0,), period=TWO_PI):
    """Enable periodic residual and branch canonicalization on a UKF."""
    if not isinstance(ukf, UnscentedKalmanFilter):
        raise TypeError("angle sequence replay requires an UnscentedKalmanFilter")

    indices = tuple(int(index) for index in angle_z_indices)
    ukf.angle_z_indices = indices
    ukf.angle_period = float(period)
    return ukf


def _as_dt_array(dts, size, default_dt):
    if dts is None:
        return np.full(size, float(default_dt), dtype=float)
    if np.isscalar(dts):
        return np.full(size, float(dts), dtype=float)
    values = np.asarray(dts, dtype=float)
    if values.shape != (size,):
        raise ValueError("dts must contain one interval per observation")
    return values


def replay_angle_sequence(filter_, zs, dts=None, angle_z_indices=None,
                          period=TWO_PI):
    """Replay an angle sequence through a FilterPy UKF.

    The same filter object is used for the whole call.  Calling this function
    again on a later chunk continues from the filter's current state, so an
    arbitrary split of one stream produces the same trajectory as one complete
    replay.  None measurements are skipped as evidence while still advancing
    the prediction by the corresponding dt.
    """
    if angle_z_indices is not None and isinstance(filter_, UnscentedKalmanFilter):
        configure_angle_ukf(filter_, angle_z_indices, period)
        active_indices = tuple(int(i) for i in angle_z_indices)
    elif getattr(filter_, "angle_z_indices", None) is not None:
        active_indices = tuple(filter_.angle_z_indices)
        period = getattr(filter_, "angle_period", period)
    else:
        active_indices = tuple(int(i) for i in (angle_z_indices or ()))

    observations = list(zs)
    count = len(observations)
    dim_x = getattr(filter_, "dim_x", getattr(filter_, "_dim_x"))
    dim_z = getattr(filter_, "dim_z", getattr(filter_, "_dim_z"))
    default_dt = getattr(filter_, "_dt", 1.0)
    dt_values = _as_dt_array(dts, count, default_dt)

    means = np.empty((count, dim_x), dtype=float)
    covariances = np.empty((count, dim_x, dim_x), dtype=float)
    prior_means = np.empty((count, dim_x), dtype=float)
    prior_covariances = np.empty((count, dim_x, dim_x), dtype=float)
    innovations = np.full((count, dim_z), np.nan, dtype=float)
    gains = np.empty((count, dim_x, dim_z), dtype=float)
    measurements = np.full((count, dim_z), np.nan, dtype=float)
    observed = np.zeros(count, dtype=bool)

    for index, measurement in enumerate(observations):
        dt = float(dt_values[index])
        if isinstance(filter_, UnscentedKalmanFilter):
            filter_.predict(dt=dt)
        else:
            filter_.predict()

        prior_means[index] = np.asarray(filter_.x_prior, dtype=float).reshape(-1)[:dim_x]
        prior_covariances[index] = np.asarray(filter_.P_prior, dtype=float)

        if measurement is None:
            filter_.update(None)
        else:
            measurement_array = np.asarray(measurement, dtype=float)
            measurements[index] = np.atleast_1d(measurement_array).ravel()[:dim_z]
            filter_.update(measurement)
            innovations[index] = np.asarray(filter_.y, dtype=float).reshape(-1)[:dim_z]
            observed[index] = True

        means[index] = np.asarray(filter_.x, dtype=float).reshape(-1)[:dim_x]
        covariances[index] = np.asarray(filter_.P, dtype=float)
        gains[index] = np.asarray(filter_.K, dtype=float)

    return AngleReplayResult(
        means, covariances, prior_means, prior_covariances,
        innovations, gains, measurements, observed, dt_values,
        active_indices, period,
    )


class AngleSequenceSmoother(object):
    """Stateful convenience wrapper around replay_angle_sequence."""

    def __init__(self, filter_, angle_z_indices=(0,), period=TWO_PI):
        if isinstance(filter_, UnscentedKalmanFilter):
            self.filter = configure_angle_ukf(
                filter_, angle_z_indices, period
            )
        else:
            self.filter = filter_
        self.angle_z_indices = tuple(int(i) for i in angle_z_indices)
        self.period = float(period)
        self.result = None

    def run(self, zs, dts=None):
        self.result = replay_angle_sequence(
            self.filter, zs, dts=dts, angle_z_indices=None,
            period=self.period,
        )
        return self.result
