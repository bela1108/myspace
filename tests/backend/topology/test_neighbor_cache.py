# -*- coding: utf-8 -*-

import time

import numpy as np
import pytest

from pyswarms.backend.swarms import Swarm
from pyswarms.backend.topology import Ring
from pyswarms.backend.topology import NeighborCache
from pyswarms.backend.topology import DeterministicNeighborCache
from pyswarms.backend.topology import NeighborSnapshot


def reference_neighbors(positions, ids, k, p=2):
    positions = np.asarray(positions, dtype=np.float64)
    ids = np.asarray(ids)
    neighbors = {}
    for query_row in range(len(positions)):
        differences = positions - positions[query_row]
        if p == 1:
            distances = np.abs(differences).sum(axis=1)
        else:
            distances = np.sqrt((differences ** 2).sum(axis=1))
        order = np.lexsort((ids, distances))[:k]
        neighbors[ids[query_row]] = ids[order].tolist()
    return neighbors


def assert_cache_matches_reference(cache, positions=None, ids=None, p=2):
    positions = cache.positions if positions is None else positions
    ids = cache.ids if ids is None else np.asarray(ids)
    expected = reference_neighbors(positions, ids, cache.k, p=p)
    actual = {}
    for row, identity in enumerate(cache.ids):
        key = identity.item() if hasattr(identity, "item") else identity
        actual[key] = cache.neighbor_ids[row].tolist()
    assert actual == expected


def make_ring_swarm(positions, ids, costs, pbest_pos):
    n_particles = len(positions)
    dimensions = positions.shape[1]
    return Swarm(
        position=np.asarray(positions, dtype=np.float64),
        velocity=np.zeros((n_particles, dimensions)),
        current_cost=costs.copy(),
        pbest_cost=costs.copy(),
        pbest_pos=pbest_pos.copy(),
        best_cost=np.inf,
        best_pos=np.zeros(dimensions),
        options={"c1": 0.5, "c2": 0.3, "w": 0.9},
        ids=np.asarray(ids),
    )


def test_alias_and_export_identity():
    assert DeterministicNeighborCache is NeighborCache


@pytest.mark.parametrize("k,p", [(2, 2), (4, 1), (5, 2)])
def test_reordered_gpu_buffer_matches_identity_reference(k, p):
    rng = np.random.default_rng(123)
    positions = rng.normal(size=(24, 3))
    ids = np.arange(1000, 1000 + len(positions))

    cache = NeighborCache(positions, ids=ids, k=k, p=p)
    assert_cache_matches_reference(cache, p=p)

    permutation = rng.permutation(len(positions))
    reordered_positions = positions[permutation]
    reordered_ids = ids[permutation]
    reordered_cache = NeighborCache(
        reordered_positions, ids=reordered_ids, k=k, p=p
    )
    assert_cache_matches_reference(
        reordered_cache, reordered_positions, reordered_ids, p=p
    )

    cache.reorder(permutation)
    assert np.array_equal(cache.ids, reordered_ids)
    assert np.allclose(cache.positions, reordered_positions)
    assert_cache_matches_reference(
        cache, reordered_positions, reordered_ids, p=p
    )

    reference = reference_neighbors(
        reordered_positions, reordered_ids, k, p=p
    )
    by_original_id = cache.neighbors(ids=ids)
    for row, identity in enumerate(ids):
        assert by_original_id[row].tolist() == reference[identity]


def test_zero_distance_ties_are_resolved_by_original_id():
    positions = np.zeros((6, 2))
    ids = np.array([7, 3, 9, 1, 5, 2])
    cache = NeighborCache(positions, ids=ids, k=3, p=2)

    expected = [1, 2, 3]
    for row in range(len(ids)):
        assert cache.neighbor_ids[row].tolist() == expected

    permutation = np.array([5, 0, 4, 2, 1, 3])
    reordered = NeighborCache(
        positions[permutation], ids=ids[permutation], k=3
    )
    for row in range(len(ids)):
        assert reordered.neighbor_ids[row].tolist() == expected


def test_boundary_distance_tie_selects_smallest_ids():
    positions = np.array(
        [
            [0.0, 0.0],
            [1.0, 0.0],
            [0.0, 1.0],
            [-1.0, 0.0],
            [10.0, 0.0],
        ]
    )
    ids = np.array([0, 10, 20, 30, 40])
    cache = NeighborCache(positions, ids=ids, k=3, p=2)
    assert cache.neighbors(ids=[0])[0].tolist() == [0, 10, 20]


def test_equal_cost_tie_selects_smallest_identity():
    positions = np.zeros((4, 2))
    ids = np.array([4, 2, 3, 1])
    costs = np.array([100.0, 5.0, 9.0, 5.0])
    cache = NeighborCache(positions, ids=ids, k=3, p=2)

    best_rows, best_ids, best_costs = cache.best_neighbors(costs)
    assert best_ids.tolist() == [1, 1, 1, 1]
    assert best_rows.tolist() == [3, 3, 3, 3]
    assert np.all(best_costs == pytest.approx(5.0))


def test_ring_second_stage_reorder_keeps_same_local_optimum():
    positions = np.zeros((4, 2))
    ids = np.array([4, 2, 3, 1])
    costs = np.ones(4)
    pbest_pos = np.array(
        [
            [40.0, 40.0],
            [20.0, 20.0],
            [30.0, 30.0],
            [1.0, 1.0],
        ]
    )

    swarm = make_ring_swarm(positions, ids, costs, pbest_pos)
    ring = Ring(static=False)
    best_pos, best_cost = ring.compute_gbest(swarm, p=2, k=2)
    assert best_cost == pytest.approx(1.0)
    assert np.allclose(best_pos, pbest_pos[3])
    assert ring.neighbor_ids[0].tolist() == [1, 2]

    permutation = np.array([2, 0, 3, 1])
    reordered_swarm = make_ring_swarm(
        positions[permutation],
        ids[permutation],
        costs[permutation],
        pbest_pos[permutation],
    )
    reordered_ring = Ring(static=False)
    reordered_pos, reordered_cost = reordered_ring.compute_gbest(
        reordered_swarm, p=2, k=2
    )
    assert reordered_cost == pytest.approx(best_cost)
    assert np.allclose(reordered_pos, pbest_pos[3])


def test_batch_update_snapshot_and_reorder_match_reference_trajectory():
    rng = np.random.default_rng(20261211)
    n_particles = 30
    dimensions = 3
    k = 4
    positions = rng.normal(size=(n_particles, dimensions))
    ids = np.arange(5000, 5000 + n_particles)
    costs = rng.normal(size=n_particles)

    cache = NeighborCache(positions, ids=ids, k=k, p=2)
    assert_cache_matches_reference(cache)
    cache.best_neighbors(costs)

    snapshot = None
    snapshot_costs = None
    for step in range(6):
        moved_rows = rng.choice(n_particles, size=4, replace=False)
        moved_positions = cache.positions[moved_rows] + rng.normal(
            scale=0.7, size=(4, dimensions)
        )
        before_lists = cache.neighbor_ids.copy()
        affected_rows = cache.batch_update(
            moved_positions, rows=moved_rows
        )
        costs[moved_rows] += rng.normal(size=4)

        changed_rows = np.flatnonzero(
            np.any(before_lists != cache.neighbor_ids, axis=1)
        )
        assert set(changed_rows.tolist()).issubset(
            set(affected_rows.tolist())
        )
        assert_cache_matches_reference(cache)
        best_rows, best_ids, _ = cache.best_neighbors(costs)
        reference = reference_neighbors(cache.positions, cache.ids, k)
        row_by_id = {
            identity.item() if hasattr(identity, "item") else identity: row
            for row, identity in enumerate(cache.ids)
        }
        expected_best_ids = []
        for identity in cache.ids:
            key = identity.item() if hasattr(identity, "item") else identity
            candidates = reference[key]
            expected_best = min(
                candidates,
                key=lambda candidate: (
                    costs[row_by_id[candidate]],
                    candidate,
                ),
            )
            expected_best_ids.append(expected_best)
        assert best_ids.tolist() == expected_best_ids

        if step == 2:
            snapshot = cache.snapshot()
            snapshot_costs = costs.copy()
            assert isinstance(snapshot, NeighborSnapshot)

    assert snapshot is not None
    cache.restore(snapshot)
    costs = snapshot_costs.copy()
    assert np.array_equal(cache.neighbor_ids, snapshot.neighbor_ids)
    assert np.allclose(cache.positions, snapshot.positions)
    assert_cache_matches_reference(cache, snapshot.positions, snapshot.ids)

    permutation = rng.permutation(n_particles)
    cache.reorder(permutation)
    costs = costs[permutation]
    assert_cache_matches_reference(cache)
    _, reordered_best_ids, _ = cache.best_neighbors(costs)
    reference = reference_neighbors(cache.positions, cache.ids, k)
    row_by_id = {
        identity.item() if hasattr(identity, "item") else identity: row
        for row, identity in enumerate(cache.ids)
    }
    expected_best_ids = [
        min(
            reference[
                identity.item() if hasattr(identity, "item") else identity
            ],
            key=lambda candidate: (costs[row_by_id[candidate]], candidate),
        )
        for identity in cache.ids
    ]
    assert reordered_best_ids.tolist() == expected_best_ids

    cache.restore(snapshot)
    assert np.array_equal(cache.ids, snapshot.ids)
    assert_cache_matches_reference(cache, snapshot.positions, snapshot.ids)


def test_snapshot_is_independent_of_later_mutation():
    positions = np.array([[0.0, 0.0], [1.0, 0.0], [2.0, 0.0]])
    cache = NeighborCache(positions, k=2)
    snapshot = cache.snapshot()
    original_ids = snapshot.neighbor_ids.copy()

    cache.batch_update(
        np.array([[10.0, 10.0]]), rows=np.array([0])
    )
    snapshot.neighbor_ids[0, 0] = 999

    restored = NeighborCache(positions, k=2)
    restored.restore(snapshot)
    assert np.array_equal(restored.neighbor_ids, original_ids)


def test_invalid_arguments_are_rejected():
    positions = np.ones((3, 2))
    with pytest.raises(ValueError):
        NeighborCache(positions, ids=[1, 2, 2], k=2)
    with pytest.raises(ValueError):
        NeighborCache(positions, k=4)
    with pytest.raises(ValueError):
        NeighborCache(positions, k=1, p=0)


def test_9500_particle_hot_query_shape_and_self_inclusion():
    rng = np.random.default_rng(9500)
    positions = rng.normal(size=(9500, 2))
    cache = NeighborCache(positions, k=5, p=2)

    distances, indices = cache.query()
    assert distances.shape == (9500, 5)
    assert indices.shape == (9500, 5)
    assert np.array_equal(indices[:, 0], np.arange(9500))
    assert cache.neighbor_ids.shape == (9500, 5)

    start = time.perf_counter()
    for _ in range(100):
        cache.query()
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0


def test_ring_cache_lifecycle_methods_keep_identity_state():
    rng = np.random.default_rng(456)
    n_particles = 12
    positions = rng.normal(size=(n_particles, 2))
    ids = np.arange(700, 700 + n_particles)
    costs = rng.normal(size=n_particles)
    pbest_pos = rng.normal(size=(n_particles, 2))
    swarm = make_ring_swarm(positions, ids, costs, pbest_pos)

    ring = Ring(static=False)
    ring.compute_gbest(swarm, p=2, k=3)
    assert ring.neighbor_cache is not None
    snapshot = ring.snapshot_neighbors()
    assert isinstance(snapshot, NeighborSnapshot)

    ring.update_neighbor_positions(
        np.array([[5.0, 5.0]]), rows=np.array([0])
    )
    assert ring.neighbor_idx is ring.neighbor_cache.neighbor_idx
    assert np.allclose(ring.neighbor_cache.positions[0], [5.0, 5.0])

    permutation = rng.permutation(n_particles)
    ring.reorder_neighbors(permutation)
    assert np.array_equal(ring.neighbor_cache.ids, ids[permutation])
    assert np.array_equal(
        ring.neighbor_ids, ring.neighbor_cache.neighbor_ids
    )

    ring.restore_neighbors(snapshot)
    assert np.array_equal(ring.neighbor_cache.ids, snapshot.ids)
    assert np.array_equal(ring.neighbor_idx, snapshot.neighbor_idx)
    assert np.array_equal(ring.neighbor_ids, snapshot.neighbor_ids)
