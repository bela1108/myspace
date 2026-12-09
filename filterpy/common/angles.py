# -*- coding: utf-8 -*-
"""Utilities for periodic angle state and measurement coordinates.

FilterPy's Kalman filters are linear in the numerical coordinates stored in
``x``.  Angles are periodic, so a measurement such as ``-3.13`` is equivalent
to ``3.153185...`` when the tracked branch is near ``3.13``.  The helpers in
this module keep that branch continuous instead of treating the difference as
a jump of nearly half a turn.
"""

from __future__ import absolute_import, division, print_function

import numpy as np

__all__ = [
    "TWO_PI",
    "wrap_angle",
    "angle_difference",
    "nearest_equivalent_angle",
    "unwrap_angle_sequence",
    "circular_mean",
    "wrap_vector_residual",
    "make_angle_residual",
    "canonicalize_angle_measurements",
]

TWO_PI = 2.0 * np.pi


def wrap_angle(angle, period=TWO_PI):
    """Wrap angles into the half-open interval ``[-period / 2, period / 2)``."""
    period = float(period)
    if period <= 0.0:
        raise ValueError("period must be positive")
    values = np.asarray(angle, dtype=float)
    return np.mod(values + 0.5 * period, period) - 0.5 * period


def angle_difference(first, second, period=TWO_PI):
    """Return the shortest periodic difference ``first - second``."""
    difference = np.asarray(first, dtype=float) - np.asarray(second, dtype=float)
    return wrap_angle(difference, period)


def nearest_equivalent_angle(angle, reference, period=TWO_PI):
    """Shift ``angle`` by whole periods until it is nearest to ``reference``."""
    period = float(period)
    values = np.asarray(angle, dtype=float)
    references = np.asarray(reference, dtype=float)
    shifts = np.rint((references - values) / period) * period
    return values + shifts


def unwrap_angle_sequence(angles, references=None, period=TWO_PI):
    """Unwrap a one-dimensional sequence by continuous branch selection.

    When ``references`` is supplied, each observation is shifted to the
    equivalent representation nearest to its reference (typically a predicted
    angle).  Otherwise each value is made nearest to the preceding unwrapped
    value.
    """
    values = np.asarray(angles, dtype=float)
    if values.ndim != 1:
        raise ValueError("angles must be a one-dimensional sequence")

    if references is not None:
        return nearest_equivalent_angle(values, references, period)

    result = np.empty_like(values)
    if values.size == 0:
        return result

    result[0] = values[0]
    for index in range(1, values.size):
        result[index] = nearest_equivalent_angle(
            values[index], result[index - 1], period
        )
    return result


def circular_mean(angles, weights=None, period=TWO_PI):
    """Weighted mean of periodic angles using their sine and cosine."""
    values = np.asarray(angles, dtype=float)
    scale = TWO_PI / float(period)
    phases = values * scale

    if weights is None:
        weights = np.ones_like(values)
    weights = np.asarray(weights, dtype=float)
    total_weight = float(np.sum(weights))
    if total_weight == 0.0:
        raise ValueError("circular mean requires nonzero total weight")

    mean_sin = np.sum(weights * np.sin(phases)) / total_weight
    mean_cos = np.sum(weights * np.cos(phases)) / total_weight
    return np.arctan2(mean_sin, mean_cos) / scale


def wrap_vector_residual(first, second, angle_indices, period=TWO_PI):
    """Subtract two vectors and wrap only the selected angle components."""
    first_array = np.asarray(first, dtype=float)
    second_array = np.asarray(second, dtype=float)
    residual = first_array - second_array

    for index in angle_indices:
        residual[..., index] = wrap_angle(residual[..., index], period)
    return residual


def make_angle_residual(angle_indices=(0,), period=TWO_PI):
    """Create a UKF-compatible residual function for periodic measurements."""
    indices = tuple(int(index) for index in angle_indices)
    angle_period = float(period)

    def residual(first, second):
        return wrap_vector_residual(
            first, second, indices, angle_period
        )

    residual.angle_indices = indices
    residual.period = angle_period
    return residual


def canonicalize_angle_measurements(z, predicted_z, angle_indices,
                                    period=TWO_PI):
    """Shift angle measurements to the branch of the predicted measurement."""
    z_array = np.atleast_1d(np.asarray(z, dtype=float)).copy()
    predicted = np.asarray(predicted_z, dtype=float)

    for index in angle_indices:
        z_component = z_array[..., index]
        predicted_component = predicted[..., index] if predicted.ndim else predicted
        z_array[..., index] = nearest_equivalent_angle(
            z_component, predicted_component, period
        )
    return z_array
