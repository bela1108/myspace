# -*- coding: utf-8 -*-

import warnings

import numpy as np
import pytest

from pyswarms.backend import compute_position
from pyswarms.backend.circular import (
    NON_FINITE_POSITION,
    NON_POSITIVE_PERIOD,
    ZERO_SPAN,
    CircularUpdateResult,
    make_circular_checkpoint,
    wrap_circular_positions,
    update_circular_positions,
)
from pyswarms.backend.handlers import BoundaryHandler
from pyswarms.backend.swarms import Swarm


LOWER = np.array([0.0, -np.pi, 2.0, -1.0])
UPPER = np.array([1.0, np.pi, 5.0, 1.0])
PERIODS = np.array([1.0, 2.0 * np.pi, 3.0, 2.0])
BOUNDS = (LOWER, UPPER)


def scalar_reference(coordinate, lower, period):
    if not np.isfinite(coordinate) or not np.isfinite(lower):
        return np.nan
    if not np.isfinite(period) or period <= 0.0:
        return np.nan
    return lower + ((coordinate - lower) % period)


def reference_matrix(positions, lower=LOWER, periods=PERIODS):
    expected = np.empty_like(positions, dtype=np.float64)
    for row_index, row in enumerate(positions):
        for dimension, coordinate in enumerate(row):
            expected[row_index, dimension] = scalar_reference(
                coordinate, lower[dimension], periods[dimension]
            )
    return expected


def test_multi_turn_signed_and_exact_edges_match_scalar_reference():
    exact_edges = np.array(
        [
            LOWER,
            UPPER,
            LOWER + np.array([7.0, -3.0, -2.0, 5.0]) * PERIODS,
            LOWER + np.array([-13.0, -10.0, 4.0, 8.0]) * PERIODS,
            [0.25, 0.1, 3.25, -0.25],
            [0.0, 0.0, 0.0, 0.0],
        ]
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        result = wrap_circular_positions(
            exact_edges, BOUNDS, PERIODS, return_result=True
        )

    expected = reference_matrix(exact_edges)
    np.testing.assert_allclose(
        result.positions, expected, rtol=1e-12, atol=1e-12
    )
    assert result.valid.all()
    np.testing.assert_array_equal(
        result.reasons, np.zeros_like(result.reasons)
    )
    np.testing.assert_allclose(
        result.positions[1], LOWER, rtol=0.0, atol=1e-12
    )
    np.testing.assert_allclose(
        result.positions[2], LOWER, rtol=0.0, atol=1e-10
    )
    np.testing.assert_allclose(
        result.positions[3], LOWER, rtol=0.0, atol=1e-10
    )


def test_large_mixed_strides_match_independent_reference():
    rng = np.random.default_rng(20261211)
    positions = (
        rng.uniform(-120.0, 120.0, size=(2000, 4)) * PERIODS[np.newaxis, :]
        + LOWER[np.newaxis, :]
    )
    positions[::17] += rng.normal(0.0, 500.0, size=(len(positions[::17]), 4))

    result = wrap_circular_positions(
        positions, BOUNDS, PERIODS, return_result=True
    )
    expected = reference_matrix(positions)

    np.testing.assert_allclose(
        result.positions, expected, rtol=1e-10, atol=1e-10
    )
    assert result.valid.all()


def test_non_finite_positions_have_particle_markers_and_nan_outputs():
    positions = np.array(
        [
            [0.5, 0.5, 0.5],
            [np.nan, 0.5, 0.5],
            [0.5, np.inf, 0.5],
            [0.5, 0.5, 0.5],
        ]
    )
    lower = np.zeros(3)
    upper = np.ones(3)
    periods = np.array([1.0, 2.0, 1.0])

    result = wrap_circular_positions(
        positions, (lower, upper), periods, return_result=True
    )

    assert isinstance(result, CircularUpdateResult)
    assert result.valid.tolist() == [True, False, False, True]
    assert result.reasons[1, 0] & NON_FINITE_POSITION
    assert result.reasons[2, 1] & NON_FINITE_POSITION
    assert np.isnan(result.positions[1, 0])
    assert np.isnan(result.positions[2, 1])
    np.testing.assert_allclose(
        result.positions[0], [0.5, 0.5, 0.5], rtol=1e-12, atol=1e-12
    )


def test_zero_span_and_invalid_interval_are_marked_per_dimension():
    positions = np.array([[0.5, 0.0], [0.5, 3.0]])
    bounds = (np.zeros(2), np.array([1.0, 0.0]))

    result = wrap_circular_positions(positions, bounds, return_result=True)

    assert not result.valid.any()
    assert np.isnan(result.positions[:, 1]).all()
    np.testing.assert_array_equal(
        result.reasons[:, 1],
        np.full(2, ZERO_SPAN | NON_POSITIVE_PERIOD, dtype=np.int32),
    )
    np.testing.assert_allclose(result.positions[:, 0], [0.5, 0.5])

    invalid_lower = (np.array([0.0, np.nan]), np.array([1.0, 1.0]))
    invalid_result = wrap_circular_positions(
        np.ones((2, 2)),
        invalid_lower,
        np.array([1.0, 2.0]),
        return_result=True,
    )
    assert not invalid_result.valid.any()
    assert np.all(np.isnan(invalid_result.positions[:, 1]))


@pytest.mark.parametrize("shard_size", [1, 7, 32, 128, 513])
def test_shards_preserve_full_batch_order_and_markers(shard_size):
    rng = np.random.default_rng(4242)
    positions = (
        rng.normal(size=(513, 4)) * PERIODS[np.newaxis, :]
        + LOWER[np.newaxis, :]
    )
    full = wrap_circular_positions(
        positions, BOUNDS, PERIODS, return_result=True
    )
    chunked = wrap_circular_positions(
        positions,
        BOUNDS,
        PERIODS,
        shard_size=shard_size,
        return_result=True,
    )

    np.testing.assert_array_equal(chunked.positions, full.positions)
    np.testing.assert_array_equal(chunked.reasons, full.reasons)
    np.testing.assert_array_equal(chunked.valid, full.valid)


def test_checkpoint_recovery_continues_without_reordering():
    rng = np.random.default_rng(77)
    positions = rng.normal(size=(100, 4)) * PERIODS + LOWER
    full = wrap_circular_positions(
        positions, BOUNDS, PERIODS, return_result=True
    )

    output = np.empty_like(positions)
    reasons = np.zeros(positions.shape, dtype=np.int32)
    wrap_circular_positions(
        positions[:32],
        BOUNDS,
        PERIODS,
        out=output[:32],
        reasons_out=reasons[:32],
    )

    checkpoint = make_circular_checkpoint(len(positions), 16)
    checkpoint["next_index"] = 32
    recovered = wrap_circular_positions(
        positions,
        BOUNDS,
        PERIODS,
        shard_size=16,
        checkpoint=checkpoint,
        out=output,
        reasons_out=reasons,
        return_result=True,
    )

    assert checkpoint["next_index"] == len(positions)
    np.testing.assert_array_equal(recovered.positions, full.positions)
    np.testing.assert_array_equal(recovered.reasons, full.reasons)

    bad_checkpoint = make_circular_checkpoint(len(positions), 16)
    bad_checkpoint["spec_digest"] = "mismatch"
    with pytest.raises(ValueError, match="specification"):
        wrap_circular_positions(
            positions, BOUNDS, PERIODS, checkpoint=bad_checkpoint
        )


def test_checkpoint_without_shard_size_resumes_suffix_into_output():
    positions = np.arange(40, dtype=np.float64).reshape(10, 4)
    positions = positions * PERIODS[np.newaxis, :] + LOWER[np.newaxis, :]
    full = wrap_circular_positions(positions, BOUNDS, PERIODS)
    output = np.empty_like(positions)
    wrap_circular_positions(positions[:4], BOUNDS, PERIODS, out=output[:4])
    checkpoint = {
        "version": 1,
        "order": "row-major",
        "n_rows": len(positions),
        "next_index": 4,
    }

    recovered = wrap_circular_positions(
        positions, BOUNDS, PERIODS, checkpoint=checkpoint, out=output
    )

    assert checkpoint["next_index"] == len(positions)
    np.testing.assert_array_equal(recovered, full)

    with pytest.raises(ValueError, match="preallocated out"):
        wrap_circular_positions(
            positions,
            BOUNDS,
            PERIODS,
            checkpoint={"next_index": 4, "n_rows": len(positions)},
        )


def test_row_permutation_then_inverse_restores_reference_order():
    rng = np.random.default_rng(99)
    positions = rng.normal(size=(80, 4)) * PERIODS + LOWER
    order = rng.permutation(len(positions))

    permuted = wrap_circular_positions(positions[order], BOUNDS, PERIODS)
    restored = permuted[np.argsort(order)]
    expected = wrap_circular_positions(positions, BOUNDS, PERIODS)

    np.testing.assert_array_equal(restored, expected)


def test_velocity_update_handles_negative_signed_strides():
    base = np.zeros((2, 4))
    velocity = np.array(
        [
            [1.0, -2.0 * np.pi, 3.0 * PERIODS[2], -1.0],
            [-13.0, 0.0, 0.0, 5.0],
        ]
    )

    updated = update_circular_positions(base, velocity, BOUNDS, PERIODS)
    candidate = base + velocity
    expected = wrap_circular_positions(candidate, BOUNDS, PERIODS)

    np.testing.assert_array_equal(updated, expected)
    np.testing.assert_allclose(
        updated[0], [0.0, 0.0, 3.0, -1.0], rtol=0.0, atol=1e-12
    )


def test_boundary_handler_integration_and_stored_markers():
    positions = np.array(
        [
            [1.0, np.pi, 5.0, 1.0],
            [-13.0, -3.0 * np.pi, -1.0, -7.0],
            [0.25, 0.2, 3.1, -0.2],
        ]
    )
    handler = BoundaryHandler(strategy="periodic", periods=PERIODS)

    handled = handler(positions, BOUNDS)
    expected = wrap_circular_positions(positions, BOUNDS, PERIODS)
    np.testing.assert_array_equal(handled, expected)

    marked = handler(positions, BOUNDS, return_markers=True)
    assert isinstance(marked, CircularUpdateResult)
    assert handler.last_circular_result is marked
    assert marked.valid.all()


def test_compute_position_forwards_circular_options():
    swarm = Swarm(
        position=np.zeros((2, 4)),
        velocity=np.array(
            [[1.0, -2.0 * np.pi, 9.0, -3.0], [0.0, 1.0, -4.0, 2.0]]
        ),
    )
    handler = BoundaryHandler(strategy="periodic")

    position = compute_position(swarm, BOUNDS, handler, periods=PERIODS)
    expected = wrap_circular_positions(
        swarm.position + swarm.velocity, BOUNDS, PERIODS
    )

    np.testing.assert_array_equal(position, expected)
    assert handler.last_circular_result is None


def test_legacy_probe_zero_span_fixture_is_diagnosed_instead_of_nan_only():
    positions = np.resize(
        np.array(
            [[1.0, 0.0], [77.0, 3.1], [1.0, 1.0], [0.25, 0.25], [-13.0, -1.9]]
        ),
        (17, 2),
    )
    bounds = (np.zeros(2), np.asarray([1.0, 0.0]))

    result = BoundaryHandler(strategy="periodic")(
        positions, bounds, return_result=True
    )

    np.testing.assert_allclose(
        result.positions[:5, 0], [0.0, 0.0, 0.0, 0.25, 0.0]
    )
    assert np.isnan(result.positions[:, 1]).all()
    np.testing.assert_array_equal(
        result.reasons[:, 1],
        np.full(17, ZERO_SPAN | NON_POSITIVE_PERIOD, dtype=np.int32),
    )
