# -*- coding: utf-8 -*-

"""Identity-preserving neighbor cache.

The cache stores neighbor lists as particle identities rather than relying
on the current row order of a returned GPU buffer. Distances are found with
a k-d tree, so a full pairwise distance matrix is never constructed.
"""

import numpy as np
from scipy.spatial import cKDTree


class NeighborCacheError(ValueError):
    """Raised when a neighbor cache receives invalid state."""


class NeighborSnapshot(object):
    """Independent copy of a NeighborCache state."""

    __slots__ = (
        "ids",
        "positions",
        "k",
        "p",
        "neighbor_idx",
        "neighbor_ids",
        "neighbor_distances",
        "tie_break",
    )

    def __init__(
        self,
        ids,
        positions,
        k,
        p,
        neighbor_idx,
        neighbor_ids,
        neighbor_distances,
        tie_break="id",
    ):
        self.ids = np.array(ids, copy=True)
        self.positions = np.array(positions, dtype=np.float64, copy=True)
        self.k = int(k)
        self.p = float(p)
        self.neighbor_idx = np.array(neighbor_idx, dtype=np.int64, copy=True)
        self.neighbor_ids = np.array(neighbor_ids, copy=True)
        self.neighbor_distances = np.array(
            neighbor_distances, dtype=np.float64, copy=True
        )
        self.tie_break = tie_break

    def to_dict(self):
        """Return a copy-safe dictionary representation."""
        return {
            "ids": self.ids.copy(),
            "positions": self.positions.copy(),
            "k": self.k,
            "p": self.p,
            "neighbor_idx": self.neighbor_idx.copy(),
            "neighbor_ids": self.neighbor_ids.copy(),
            "neighbor_distances": self.neighbor_distances.copy(),
            "tie_break": self.tie_break,
        }

    @classmethod
    def from_dict(cls, data):
        """Create a snapshot from a mapping returned by to_dict."""
        return cls(
            ids=data["ids"],
            positions=data["positions"],
            k=data["k"],
            p=data["p"],
            neighbor_idx=data["neighbor_idx"],
            neighbor_ids=data["neighbor_ids"],
            neighbor_distances=data["neighbor_distances"],
            tie_break=data.get("tie_break", "id"),
        )


class NeighborCache(object):
    """Deterministic k-nearest-neighbor cache keyed by particle identity.

    Parameters
    ----------
    positions : numpy.ndarray
        Particle positions of shape (n_particles, dimensions).
    ids : array-like, optional
        Unique particle identities of length n_particles. When omitted,
        the current row indices are used as identities.
    k : int
        Number of neighbors stored for every particle, including the query
        particle when it is among the nearest candidates.
    p : float
        Minkowski norm used for distances. 1 selects Manhattan and 2
        selects Euclidean distance.
    tie_break : str
        Total ordering used for equal-distance candidates. Only id is
        supported; smaller original identities win ties.
    """

    def __init__(self, positions, ids=None, k=3, p=2, tie_break="id"):
        self.tie_break = tie_break
        self.ids = None
        self.positions = None
        self.n_particles = 0
        self.dimensions = 0
        self.k = 0
        self.p = 2.0
        self.neighbor_idx = None
        self.neighbor_ids = None
        self.neighbor_distances = None
        self._tree = None
        self._id_to_row = {}

        self._set_state(positions, ids, k, p)
        self._build_all()

    def _set_state(self, positions, ids, k, p):
        positions = np.asarray(positions, dtype=np.float64)
        if positions.ndim != 2 or positions.size == 0:
            raise NeighborCacheError(
                "positions must be a non-empty two-dimensional array"
            )

        self.n_particles, self.dimensions = positions.shape
        self.positions = positions.copy()

        if ids is None:
            ids = np.arange(self.n_particles, dtype=np.int64)
        ids = np.asarray(ids)
        if ids.ndim != 1 or ids.shape[0] != self.n_particles:
            raise NeighborCacheError(
                "ids must be one-dimensional and match the particle count"
            )
        if len(np.unique(ids)) != self.n_particles:
            raise NeighborCacheError("particle ids must be unique")

        self.ids = ids.copy()
        self.k = self._validate_k(k)
        self.p = self._validate_p(p)
        if self.tie_break != "id":
            raise NeighborCacheError("tie_break must be 'id'")
        self._id_to_row = {
            self._identity_key(identity): row
            for row, identity in enumerate(self.ids)
        }

    @staticmethod
    def _identity_key(identity):
        if hasattr(identity, "item"):
            try:
                return identity.item()
            except (ValueError, AttributeError):
                return identity
        return identity

    def _validate_k(self, k):
        try:
            k_value = int(k)
        except (TypeError, ValueError) as exc:
            raise NeighborCacheError("k must be an integer") from exc
        if not 1 <= k_value <= self.n_particles:
            raise NeighborCacheError("k must satisfy 1 <= k <= n_particles")
        return k_value

    @staticmethod
    def _validate_p(p):
        try:
            p_value = float(p)
        except (TypeError, ValueError) as exc:
            raise NeighborCacheError("p must be a positive number") from exc
        if not np.isfinite(p_value) or p_value <= 0:
            raise NeighborCacheError("p must be a positive number")
        return p_value

    @staticmethod
    def _minkowski_distances(query, candidates, p):
        differences = candidates - query
        if p == 1.0:
            return np.abs(differences).sum(axis=1)
        if p == 2.0:
            return np.sqrt(np.einsum("ij,ij->i", differences, differences))
        return np.sum(np.abs(differences) ** p, axis=1) ** (1.0 / p)

    def _rebuild_tree(self):
        self._tree = cKDTree(self.positions)

    def _ids_to_rows(self, ids):
        ids_array = np.asarray(ids)
        if ids_array.ndim == 0:
            return np.array(
                [self._id_to_row[self._identity_key(ids_array)]],
                dtype=np.int64,
            )
        rows = [
            self._id_to_row[self._identity_key(identity)]
            for identity in ids_array.flat
        ]
        return np.asarray(rows, dtype=np.int64).reshape(ids_array.shape)

    def _canonical_query_rows(self, rows, k=None):
        row_array = np.asarray(rows, dtype=np.int64)
        if row_array.ndim == 0:
            row_array = row_array[np.newaxis]
        if row_array.size == 0:
            empty_idx = np.empty((0, self.k), dtype=np.int64)
            empty_dist = np.empty((0, self.k), dtype=np.float64)
            return empty_idx, empty_dist

        k_value = self.k if k is None else self._validate_k(k)
        query_positions = self.positions[row_array]
        return self._canonical_query_points(query_positions, k_value)

    def _canonical_query_points(self, query_positions, k_value):
        query_positions = np.asarray(query_positions, dtype=np.float64)
        if query_positions.ndim == 1:
            query_positions = query_positions[np.newaxis, :]

        query_width = min(self.n_particles, k_value + 1)
        raw_distances, raw_indices = self._tree.query(
            query_positions, k=query_width, p=self.p
        )
        if query_width == 1:
            raw_distances = raw_distances[:, np.newaxis]
            raw_indices = raw_indices[:, np.newaxis]

        result_indices = raw_indices[:, :k_value].copy()
        result_distances = raw_distances[:, :k_value].copy()
        query_count = query_positions.shape[0]
        needs_identity_order = np.zeros(query_count, dtype=bool)

        if k_value > 1:
            distance_deltas = np.diff(result_distances, axis=1)
            distance_scale = np.maximum(
                1.0,
                np.maximum(
                    np.abs(result_distances[:, :-1]),
                    np.abs(result_distances[:, 1:]),
                ),
            )
            needs_identity_order = np.any(
                np.abs(distance_deltas) <= 1e-12 * distance_scale,
                axis=1,
            )

        boundary_tie = np.zeros(query_count, dtype=bool)
        if k_value < self.n_particles and query_width > k_value:
            cutoff = raw_distances[:, k_value - 1]
            next_distance = raw_distances[:, k_value]
            boundary_scale = np.maximum(
                1.0,
                np.maximum(np.abs(cutoff), np.abs(next_distance)),
            )
            boundary_tie = (
                np.abs(cutoff - next_distance)
                <= 1e-12 * boundary_scale
            )
            needs_identity_order |= boundary_tie

        for local_row in np.flatnonzero(needs_identity_order):
            candidate_rows = result_indices[local_row]
            candidate_distances = result_distances[local_row]

            if boundary_tie[local_row]:
                cutoff = float(raw_distances[local_row, k_value - 1])
                position_scale = float(
                    np.max(np.abs(query_positions[local_row]))
                )
                tolerance = 1e-12 * max(
                    1.0, abs(cutoff), position_scale
                )
                ball_indices = self._tree.query_ball_point(
                    query_positions[local_row],
                    r=cutoff + tolerance,
                    p=self.p,
                )
                tied_rows = np.asarray(ball_indices, dtype=np.int64)
                tied_distances = self._minkowski_distances(
                    query_positions[local_row],
                    self.positions[tied_rows],
                    self.p,
                )
                order = np.lexsort(
                    (self.ids[tied_rows], tied_distances)
                )[:k_value]
                result_indices[local_row] = tied_rows[order]
                result_distances[local_row] = tied_distances[order]
            else:
                order = np.lexsort(
                    (self.ids[candidate_rows], candidate_distances)
                )
                result_indices[local_row] = candidate_rows[order]
                result_distances[local_row] = candidate_distances[order]

        return result_indices, result_distances

    def _build_all(self):
        self._rebuild_tree()
        neighbor_idx, neighbor_distances = self._canonical_query_rows(
            np.arange(self.n_particles, dtype=np.int64)
        )
        self.neighbor_idx = neighbor_idx
        self.neighbor_distances = neighbor_distances
        self.neighbor_ids = self.ids[self.neighbor_idx]

    def query(self, positions=None, k=None, return_distances=True):
        """Query cached neighbors or arbitrary query positions.

        With positions=None the cached lists are returned in current row
        order. Otherwise positions are query points and all cached particles
        form the candidate index.
        """
        if positions is None:
            if k is None or int(k) == self.k:
                indices = self.neighbor_idx.copy()
                distances = self.neighbor_distances.copy()
            else:
                indices, distances = self._canonical_query_rows(
                    np.arange(self.n_particles, dtype=np.int64), k=k
                )
        else:
            query_positions = np.asarray(positions, dtype=np.float64)
            if query_positions.ndim == 1:
                query_positions = query_positions[np.newaxis, :]
            if query_positions.shape[1] != self.dimensions:
                raise NeighborCacheError(
                    "query positions have an incompatible dimension"
                )
            k_value = self.k if k is None else self._validate_k(k)
            indices, distances = self._query_points(
                query_positions, k_value
            )

        if return_distances:
            return distances, indices
        return indices

    def _query_points(self, query_positions, k_value):
        return self._canonical_query_points(query_positions, k_value)

    def neighbors(self, ids=None):
        """Return neighbor identities, optionally in requested ID order."""
        if ids is None:
            return self.neighbor_ids.copy()
        rows = self._ids_to_rows(ids)
        return self.neighbor_ids[rows].copy()

    def neighbor_indices(self, ids=None):
        """Return neighbor row indices, optionally in requested ID order."""
        if ids is None:
            return self.neighbor_idx.copy()
        rows = self._ids_to_rows(ids)
        return self.neighbor_idx[rows].copy()

    def best_neighbors(self, costs, cost_ids=None):
        """Select minimum-cost neighbor for every particle.

        Equal costs are resolved by smaller original identity. Returns
        best_rows, best_ids and best_costs in cache row order.
        """
        costs_array = np.asarray(costs, dtype=np.float64)
        if cost_ids is None:
            if costs_array.shape != (self.n_particles,):
                raise NeighborCacheError(
                    "costs must have one entry for every cached particle"
                )
            aligned_costs = costs_array
        else:
            cost_identities = np.asarray(cost_ids)
            if cost_identities.shape != costs_array.shape:
                raise NeighborCacheError(
                    "cost_ids and costs must have the same shape"
                )
            cost_rows = self._ids_to_rows(cost_identities)
            aligned_costs = np.empty(self.n_particles, dtype=np.float64)
            aligned_costs[cost_rows] = costs_array

        neighbor_rows = self.neighbor_idx
        neighbor_costs = aligned_costs[neighbor_rows]
        neighbor_identities = self.ids[neighbor_rows]
        order = np.lexsort(
            (neighbor_identities, neighbor_costs), axis=1
        )
        chosen_columns = order[:, 0]
        row_columns = np.arange(self.n_particles)
        best_rows = neighbor_rows[row_columns, chosen_columns]
        best_costs = neighbor_costs[row_columns, chosen_columns]
        best_ids = neighbor_identities[row_columns, chosen_columns]
        return best_rows, best_ids, best_costs

    def batch_update(self, positions, ids=None, rows=None):
        """Update a position batch and refresh affected neighborhoods."""
        update_positions = np.asarray(positions, dtype=np.float64)
        if ids is not None:
            update_rows = self._ids_to_rows(ids)
        elif rows is not None:
            update_rows = np.asarray(rows, dtype=np.int64)
        else:
            update_rows = np.arange(self.n_particles, dtype=np.int64)

        if update_positions.shape != (
            update_rows.shape[0],
            self.dimensions,
        ):
            raise NeighborCacheError(
                "positions must match updated particles and cache dimension"
            )

        previous_positions = self.positions[update_rows]
        changed_mask = np.any(previous_positions != update_positions, axis=1)
        changed_rows = update_rows[changed_mask]
        changed_positions = update_positions[changed_mask]
        if changed_rows.size == 0:
            return np.empty(0, dtype=np.int64)

        if changed_rows.size == self.n_particles:
            self.positions[changed_rows] = changed_positions
            self._rebuild_tree()
            affected_rows = np.arange(self.n_particles, dtype=np.int64)
            updated_idx, updated_distances = self._canonical_query_rows(
                affected_rows
            )
            self.neighbor_idx = updated_idx
            self.neighbor_distances = updated_distances
            self.neighbor_ids = self.ids[self.neighbor_idx]
            return affected_rows

        affected = {int(row) for row in changed_rows}
        changed_identities = [
            self._identity_key(self.ids[int(row)]) for row in changed_rows
        ]
        linked = np.any(
            np.isin(self.neighbor_ids, np.asarray(changed_identities)),
            axis=1,
        )
        affected.update(int(row) for row in np.flatnonzero(linked))

        cutoffs = self.neighbor_distances[:, self.k - 1]
        position_scale = max(
            1.0,
            float(np.max(np.abs(self.positions))),
            float(np.max(cutoffs)),
        )
        tolerance = 1e-12 * position_scale
        maximum_radius = float(np.max(cutoffs)) + tolerance
        for new_position in changed_positions:
            candidates = np.asarray(
                self._tree.query_ball_point(
                    new_position, r=maximum_radius, p=self.p
                ),
                dtype=np.int64,
            )
            if candidates.size == 0:
                continue
            reachable_distances = self._minkowski_distances(
                new_position, self.positions[candidates], self.p
            )
            reachable = candidates[
                reachable_distances <= cutoffs[candidates] + tolerance
            ]
            affected.update(int(row) for row in reachable)

        self.positions[changed_rows] = changed_positions
        self._rebuild_tree()

        affected_rows = np.asarray(sorted(affected), dtype=np.int64)
        updated_idx, updated_distances = self._canonical_query_rows(
            affected_rows
        )
        self.neighbor_idx[affected_rows] = updated_idx
        self.neighbor_distances[affected_rows] = updated_distances
        self.neighbor_ids = self.ids[self.neighbor_idx]
        return affected_rows

    def update(self, positions, ids=None, rows=None):
        """Alias for batch_update."""
        return self.batch_update(positions, ids=ids, rows=rows)

    def replace(self, positions, ids=None):
        """Replace complete logical state and rebuild all lists."""
        replacement = NeighborCache(
            positions,
            ids=ids,
            k=self.k,
            p=self.p,
            tie_break=self.tie_break,
        )
        self.__dict__.update(replacement.__dict__)
        return self

    def sync(self, positions, ids=None):
        """Synchronize an externally supplied row-ordered swarm state."""
        positions_array = np.asarray(positions, dtype=np.float64)
        if ids is None:
            if positions_array.shape == self.positions.shape:
                return self.batch_update(positions_array)
            return self.replace(positions_array)

        ids_array = np.asarray(ids)
        if ids_array.shape == self.ids.shape and np.array_equal(
            ids_array, self.ids
        ):
            return self.batch_update(positions_array)
        return self.replace(positions_array, ids=ids_array)

    def reorder(self, order):
        """Reorder cache layout by row permutation or ID sequence.

        Neighbor identities remain attached to original particles.
        """
        order_array = np.asarray(order)
        if order_array.ndim != 1 or order_array.shape[0] != self.n_particles:
            raise NeighborCacheError(
                "order must contain one entry for every particle"
            )

        is_row_permutation = (
            np.issubdtype(order_array.dtype, np.integer)
            and np.array_equal(np.sort(order_array), np.arange(self.n_particles))
        )
        if is_row_permutation:
            permutation = order_array.astype(np.int64)
        else:
            permutation = self._ids_to_rows(order_array)

        inverse = np.empty(self.n_particles, dtype=np.int64)
        inverse[permutation] = np.arange(self.n_particles, dtype=np.int64)

        self.ids = self.ids[permutation]
        self.positions = self.positions[permutation]
        self.neighbor_idx = self.neighbor_idx[permutation]
        self.neighbor_distances = self.neighbor_distances[permutation]
        self.neighbor_idx = inverse[self.neighbor_idx]
        self.neighbor_ids = self.ids[self.neighbor_idx]
        self._id_to_row = {
            self._identity_key(identity): row
            for row, identity in enumerate(self.ids)
        }
        self._rebuild_tree()
        return self

    def snapshot(self):
        """Create an independent snapshot of the cache."""
        return NeighborSnapshot(
            ids=self.ids,
            positions=self.positions,
            k=self.k,
            p=self.p,
            neighbor_idx=self.neighbor_idx,
            neighbor_ids=self.neighbor_ids,
            neighbor_distances=self.neighbor_distances,
            tie_break=self.tie_break,
        )

    def restore(self, snapshot):
        """Restore cache state from a snapshot or mapping."""
        if isinstance(snapshot, NeighborSnapshot):
            state = snapshot.to_dict()
        elif isinstance(snapshot, dict):
            state = snapshot
        else:
            raise TypeError("snapshot must be a NeighborSnapshot or mapping")

        self.ids = np.asarray(state["ids"]).copy()
        self.positions = np.asarray(state["positions"], dtype=np.float64).copy()
        self.k = int(state["k"])
        self.p = self._validate_p(state.get("p", self.p))
        self.tie_break = state.get("tie_break", "id")
        self.neighbor_idx = np.asarray(
            state["neighbor_idx"], dtype=np.int64
        ).copy()
        self.neighbor_distances = np.asarray(
            state["neighbor_distances"], dtype=np.float64
        ).copy()
        self.neighbor_ids = self.ids[self.neighbor_idx]
        self.n_particles = self.ids.shape[0]
        self.dimensions = self.positions.shape[1]
        if self.k > self.n_particles:
            raise NeighborCacheError("snapshot k exceeds particle count")
        self._id_to_row = {
            self._identity_key(identity): row
            for row, identity in enumerate(self.ids)
        }
        self._rebuild_tree()
        return self


DeterministicNeighborCache = NeighborCache
NeighborhoodCache = NeighborCache
