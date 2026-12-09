#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for asynchronous personal-best record handling."""

import tracemalloc

import numpy as np

from pyswarms.backend.pbest import PBestTracker, update_pbest_records


def record(candidate, generation, cost, position):
    return (
        np.array([candidate]),
        np.array([generation]),
        np.array([cost], dtype=float),
        np.array([position], dtype=float),
    )


def test_failures_and_legacy_nan():
    """NaN and infinities are failures; a finite score refreshes old NaNs."""
    pbest_pos = np.array([[0.0, 0.0], [0.0, 0.0], [0.0, 0.0]])
    pbest_cost = np.array([np.nan, -np.inf, 4.0])
    tracker = PBestTracker(pbest_pos, pbest_cost)

    tracker.apply(*record(0, 0, -np.inf, [1.0, 2.0]))
    tracker.apply(*record(1, 0, np.nan, [3.0, 4.0]))
    assert np.isnan(tracker.pbest_cost[0])
    assert tracker.pbest_cost[1] == -np.inf

    tracker.apply(*record(0, 1, 5.0, [5.0, 6.0]))
    tracker.apply(*record(1, 1, -7.0, [7.0, 8.0]))
    assert tracker.pbest_cost[0] == 5.0
    assert tracker.pbest_cost[1] == -7.0
    np.testing.assert_allclose(tracker.pbest_pos[0], [5.0, 6.0])
    np.testing.assert_allclose(tracker.pbest_pos[1], [7.0, 8.0])


def test_stale_failed_retry_and_valid_retry():
    """Generations distinguish stale results, failures, and retries."""
    pbest_pos = np.zeros((1, 2))
    pbest_cost = np.array([np.nan])
    tracker = PBestTracker(pbest_pos, pbest_cost)

    tracker.apply(*record(0, 0, -1.0, [1.0, 1.0]))
    assert tracker.pbest_cost[0] == -1.0

    # A newer failed attempt advances the generation but keeps the record.
    tracker.apply(*record(0, 2, -np.inf, [8.0, 8.0]))
    assert tracker.last_generation[0] == 2
    assert tracker.pbest_cost[0] == -1.0

    # A late valid result from generation 1 cannot overwrite generation 2.
    tracker.apply(*record(0, 1, -100.0, [9.0, 9.0]))
    assert tracker.pbest_cost[0] == -1.0

    # Retrying the failed generation can still recover it.
    tracker.apply(*record(0, 2, -3.0, [3.0, 4.0]))
    assert tracker.pbest_cost[0] == -3.0
    np.testing.assert_allclose(tracker.pbest_pos[0], [3.0, 4.0])
    assert tracker.update_count == 2


def test_duplicate_delivery_is_idempotent():
    """Repeated deliveries of the same evaluation do not update twice."""
    tracker = PBestTracker(np.zeros((1, 2)), np.array([np.nan]))
    tracker.apply(*record(0, 4, -5.0, [5.0, 5.0]))
    assert tracker.update_count == 1

    tracker.apply(*record(0, 4, -6.0, [6.0, 6.0]))
    assert tracker.update_count == 1
    assert tracker.updates == 0
    assert tracker.pbest_cost[0] == -5.0
    np.testing.assert_allclose(tracker.pbest_pos[0], [5.0, 5.0])


def test_best_pair_updates_together():
    """The confirmed global best keeps the score and position of one row."""
    pbest_pos = np.zeros((3, 2))
    pbest_cost = np.array([4.0, 3.0, np.nan])
    tracker = PBestTracker(pbest_pos, pbest_cost)
    assert tracker.best_cost == 3.0
    np.testing.assert_allclose(tracker.best_pos, [0.0, 0.0])

    tracker.apply(*record(2, 0, -9.0, [2.0, 7.0]))
    assert tracker.best_cost == -9.0
    np.testing.assert_allclose(tracker.best_pos, [2.0, 7.0])
    np.testing.assert_allclose(tracker.pbest_pos[2], [2.0, 7.0])
    assert tracker.pbest_cost[2] == -9.0


def test_batch_matches_single_item_reference():
    """A mixed batch, including failures and duplicates, is order-stable."""
    rng = np.random.default_rng(20261210)
    n_candidates = 300
    dimensions = 5
    pbest_pos = rng.normal(size=(n_candidates, dimensions))
    pbest_cost = rng.normal(size=n_candidates)
    pbest_cost[::31] = np.nan
    pbest_cost[1::37] = -np.inf

    count = 3000
    ids = rng.integers(0, n_candidates, size=count)
    generations = rng.integers(0, 8, size=count)
    costs = rng.normal(size=count)
    positions = rng.normal(size=(count, dimensions))
    failed = rng.random(count) < 0.2
    costs[failed] = rng.choice([np.nan, np.inf, -np.inf], size=failed.sum())

    # Make a large block of exact duplicate deliveries.
    duplicate_start = 500
    duplicate_stop = 900
    ids[duplicate_start:duplicate_stop] = ids[
        : duplicate_stop - duplicate_start
    ]
    generations[duplicate_start:duplicate_stop] = generations[
        : duplicate_stop - duplicate_start
    ]
    costs[duplicate_start:duplicate_stop] = costs[
        : duplicate_stop - duplicate_start
    ]
    positions[duplicate_start:duplicate_stop] = positions[
        : duplicate_stop - duplicate_start
    ]

    reference = PBestTracker(pbest_pos, pbest_cost)
    for index in range(count):
        reference.apply(
            ids[index : index + 1],
            generations[index : index + 1],
            costs[index : index + 1],
            positions[index : index + 1],
        )

    batch = update_pbest_records(
        pbest_pos, pbest_cost, ids, generations, costs, positions
    )
    assert batch.update_count == reference.update_count
    assert batch.best_cost == reference.best_cost
    np.testing.assert_allclose(batch.pbest_cost, reference.pbest_cost)
    np.testing.assert_allclose(batch.pbest_pos, reference.pbest_pos)
    np.testing.assert_allclose(batch.best_pos, reference.best_pos)


def test_large_batch_memory_and_reference():
    """66000 x 32 candidates match the per-item reference under the budget."""
    rng = np.random.default_rng(7)
    n_candidates = 66000
    dimensions = 32
    pbest_pos = rng.normal(size=(n_candidates, dimensions))
    pbest_cost = rng.normal(size=n_candidates)
    pbest_cost[::97] = np.nan
    pbest_cost[1::113] = -np.inf

    count = n_candidates
    ids = np.arange(count)
    generations = rng.integers(0, 6, size=count)
    costs = rng.normal(size=count)
    positions = rng.normal(size=(count, dimensions))
    failed = rng.random(count) < 0.15
    costs[failed] = rng.choice([np.nan, np.inf, -np.inf], size=failed.sum())

    ids[1000:1500] = ids[:500]
    generations[1000:1500] = generations[:500]
    costs[1000:1500] = costs[:500]
    positions[1000:1500] = positions[:500]

    reference = PBestTracker(pbest_pos, pbest_cost)
    for index in range(count):
        reference.apply(
            ids[index : index + 1],
            generations[index : index + 1],
            costs[index : index + 1],
            positions[index : index + 1],
        )

    tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0]
    batch = PBestTracker(pbest_pos, pbest_cost)
    batch.apply(ids, generations, costs, positions)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    output_bytes = batch.pbest_pos.nbytes + batch.pbest_cost.nbytes
    working_peak = peak - baseline - output_bytes
    assert working_peak < 8 * 1024 * 1024

    assert batch.update_count == reference.update_count
    assert batch.best_cost == reference.best_cost
    np.testing.assert_allclose(batch.pbest_cost, reference.pbest_cost)
    np.testing.assert_allclose(batch.pbest_pos, reference.pbest_pos)
    np.testing.assert_allclose(batch.best_pos, reference.best_pos)
