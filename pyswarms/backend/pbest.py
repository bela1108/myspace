# -*- coding: utf-8 -*-

"""Asynchronous personal-best record handling.

The regular :func:`pyswarms.backend.operators.compute_pbest` compares the
current cost with a particle's personal best.  That comparison is not
sufficient for optimizers that receive evaluation results asynchronously:

* ``NaN`` never compares less than anything, so an old ``NaN`` can never be
  replaced.
* ``-inf`` and ``+inf`` are commonly used as failure sentinels.  Treating
  them as normal scores lets a failed trial become the best result forever.
* A result that arrives after a newer evaluation of the same candidate must
  not overwrite the newer state.

This module implements a small, stateful record accumulator for that use
case.  An evaluation is identified by the stable pair
``(candidate_id, generation)``.  Only finite scores are accepted.  Scores
and positions are written together, and repeated deliveries of the same
evaluation are idempotent.

The implementation processes results in bounded chunks.  This keeps the
working set independent of the number of candidates and avoids allocating
a ``(n_candidates, n_dimensions)`` mask for large batches.
"""

import numpy as np


DEFAULT_CHUNK_SIZE = 2048


_ID_KEYS = (
    "candidate_ids",
    "candidate_id",
    "ids",
    "id",
    "particle_ids",
    "particle_id",
)

_GENERATION_KEYS = (
    "evaluation_generations",
    "evaluation_generation",
    "generations",
    "generation",
    "gen",
    "epochs",
    "epoch",
)

_COST_KEYS = (
    "evaluation_costs",
    "evaluation_cost",
    "result_costs",
    "result_cost",
    "costs",
    "cost",
    "scores",
    "score",
    "current_cost",
)

_POSITION_KEYS = (
    "evaluation_positions",
    "evaluation_position",
    "result_positions",
    "result_position",
    "positions",
    "position",
    "params",
    "parameters",
    "candidate_positions",
    "candidate_params",
)

_STATE_POSITION_KEYS = ("pbest_pos", "pbest_positions", "best_positions")
_STATE_COST_KEYS = ("pbest_cost", "pbest_scores", "best_scores")
_STATE_ID_KEYS = ("candidate_ids", "candidate_id", "ids", "id")
_STATE_GENERATION_KEYS = (
    "last_generation",
    "last_generations",
    "generations",
    "generation",
)
_STATE_CONFIRMED_KEYS = ("confirmed", "confirmed_generation")


def _lookup(mapping, keys, default=None):
    """Return the first value present under any of ``keys``."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return default


def _is_structured_array(value):
    return isinstance(value, np.ndarray) and value.dtype.names is not None


def _infer_state_ids(ids, candidate_count):
    """Infer row IDs for a unique full batch of non-contiguous IDs."""
    ids = np.asarray(ids).reshape(-1)
    if ids.size == 0:
        return None
    if ids.size != candidate_count:
        return None
    order = np.argsort(ids, kind="mergesort")
    sorted_ids = ids[order]
    if sorted_ids.size > 1 and np.any(sorted_ids[1:] == sorted_ids[:-1]):
        return None
    if np.issubdtype(ids.dtype, np.integer):
        if sorted_ids[0] >= 0 and sorted_ids[-1] < candidate_count:
            # A permutation of ``0 .. n - 1`` maps naturally by ID.
            return None
    return ids


def _field_lookup(records, keys):
    names = {name.lower(): name for name in records.dtype.names}
    for key in keys:
        if key in names:
            return records[names[key]]
    return None


def _one_dimensional(value, length=None, name="value"):
    array = np.asarray(value).reshape(-1)
    if length is None:
        return array
    if array.size == 1 and length != 1:
        return np.broadcast_to(array, (length,))
    if array.size != length:
        raise ValueError(
            "{} must contain {} entries, got {}".format(
                name, length, array.size
            )
        )
    return array


def _records_to_arrays(records):
    """Normalize a batch of evaluation records into four arrays."""
    if _is_structured_array(records):
        ids = _field_lookup(records, _ID_KEYS)
        generations = _field_lookup(records, _GENERATION_KEYS)
        costs = _field_lookup(records, _COST_KEYS)
        positions = _field_lookup(records, _POSITION_KEYS)
        if ids is None or costs is None:
            raise ValueError(
                "structured records need candidate-id and cost fields"
            )
        return ids, generations, costs, positions

    if isinstance(records, dict):
        ids = _lookup(records, _ID_KEYS)
        generations = _lookup(records, _GENERATION_KEYS)
        costs = _lookup(records, _COST_KEYS)
        positions = _lookup(records, _POSITION_KEYS)
        if ids is None or costs is None:
            raise ValueError(
                "record mapping needs candidate-id and cost entries"
            )
        return ids, generations, costs, positions

    if isinstance(records, (list, tuple)):
        if len(records) == 0:
            return (
                np.array([], dtype=np.int64),
                np.array([], dtype=np.int64),
                np.array([], dtype=float),
                None,
            )

        if isinstance(records[0], dict):
            ids = []
            generations = []
            costs = []
            positions = []
            has_positions = True
            for record in records:
                ids.append(_lookup(record, _ID_KEYS))
                generations.append(_lookup(record, _GENERATION_KEYS))
                costs.append(_lookup(record, _COST_KEYS))
                position = _lookup(record, _POSITION_KEYS)
                if position is None:
                    has_positions = False
                positions.append(position)
            positions_array = np.asarray(positions) if has_positions else None
            return (
                np.asarray(ids),
                np.asarray(generations),
                np.asarray(costs),
                positions_array,
            )

        if isinstance(records[0], (list, tuple)) and len(records[0]) == 4:
            ids = [record[0] for record in records]
            generations = [record[1] for record in records]
            costs = [record[2] for record in records]
            positions = [record[3] for record in records]
            return (
                np.asarray(ids),
                np.asarray(generations),
                np.asarray(costs),
                np.asarray(positions),
            )

        if len(records) == 4 and all(
            np.asarray(part).ndim >= 1 for part in records
        ):
            return records[0], records[1], records[2], records[3]

        raise ValueError(
            "records must be a mapping, a structured array, or a list "
            "of mappings"
        )

    raise TypeError("unsupported record container: {}".format(type(records)))


class PBestTracker(object):
    """Track confirmed personal-best records from asynchronous results.

    Parameters
    ----------
    pbest_pos : numpy.ndarray
        Personal-best positions, shape ``(n_candidates, dimensions)``.
    pbest_cost : numpy.ndarray
        Personal-best costs, shape ``(n_candidates,)``.  Non-finite entries
        are treated as unconfirmed legacy values and can be replaced by the
        next valid result for that candidate.
    candidate_ids : array-like, optional
        Stable IDs in the row order of ``pbest_pos`` / ``pbest_cost``.
        Defaults to ``0 .. n_candidates - 1``.
    generations : array-like, optional
        Last evaluation generation observed for each candidate.  Defaults
        to ``-1`` for every candidate.
    confirmed : array-like of bool, optional
        Whether the latest generation already produced a confirmed result.
        This flag makes repeated deliveries of the same valid evaluation
        idempotent.
    chunk_size : int, optional
        Number of incoming records processed per temporary chunk.

    Notes
    -----
    An incoming result is accepted only when its score is finite and it is
    not older than the last generation observed for its candidate.  A newer
    failed evaluation advances the observed generation but leaves the
    personal-best pair untouched.  A valid retry at the same generation may
    still be accepted after a failure.
    """

    def __init__(
        self,
        pbest_pos=None,
        pbest_cost=None,
        candidate_ids=None,
        generations=None,
        best_pos=None,
        best_cost=None,
        update_count=0,
        confirmed=None,
        chunk_size=None,
        **kwargs
    ):
        if pbest_pos is None:
            pbest_pos = _lookup(kwargs, _STATE_POSITION_KEYS, None)
        if pbest_cost is None:
            pbest_cost = _lookup(kwargs, _STATE_COST_KEYS, None)
        if pbest_pos is None or pbest_cost is None:
            raise ValueError("pbest_pos and pbest_cost are required")

        positions = np.asarray(pbest_pos)
        if positions.ndim == 1:
            positions = positions.reshape(-1, 1)
        if positions.ndim != 2:
            raise ValueError("pbest_pos must be a 2-D array")

        costs = np.asarray(pbest_cost).reshape(-1)
        if costs.size != positions.shape[0]:
            raise ValueError(
                "pbest_pos and pbest_cost must have the same first "
                "dimension"
            )

        self.pbest_pos = np.array(positions, copy=True)
        self.pbest_cost = np.array(costs, copy=True)
        self.dimensions = self.pbest_pos.shape[1]
        self.n_candidates = self.pbest_pos.shape[0]
        self.chunk_size = int(chunk_size or DEFAULT_CHUNK_SIZE)
        if self.chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")

        if candidate_ids is None:
            ids = np.arange(self.n_candidates)
        else:
            ids = np.asarray(candidate_ids).reshape(-1)
            if ids.size != self.n_candidates:
                raise ValueError(
                    "candidate_ids must contain one ID per candidate"
                )

        if np.issubdtype(ids.dtype, np.integer) and np.array_equal(
            ids, np.arange(self.n_candidates)
        ):
            self._direct_ids = True
            self._sorted_ids = None
            self._row_order = None
        else:
            self._direct_ids = False
            order = np.argsort(ids, kind="mergesort")
            sorted_ids = ids[order]
            if sorted_ids.size > 1 and np.any(
                sorted_ids[1:] == sorted_ids[:-1]
            ):
                raise ValueError("candidate IDs must be unique")
            self._sorted_ids = sorted_ids
            self._row_order = order.astype(np.intp, copy=False)

        if generations is None:
            self.last_generation = np.full(
                self.n_candidates, -1, dtype=np.int64
            )
        else:
            self.last_generation = np.asarray(
                generations, dtype=np.int64, copy=True
            ).reshape(-1)
            if self.last_generation.size != self.n_candidates:
                raise ValueError(
                    "generations must contain one value per candidate"
                )

        if confirmed is None:
            # A finite legacy pbest is considered confirmed at the supplied
            # generation.  With no generation history nothing is confirmed,
            # so the first delivered result can establish a record.
            if generations is None:
                self.confirmed = np.zeros(self.n_candidates, dtype=bool)
            else:
                self.confirmed = np.isfinite(self.pbest_cost)
        else:
            self.confirmed = np.asarray(
                confirmed, dtype=bool, copy=True
            ).reshape(-1)
            if self.confirmed.size != self.n_candidates:
                raise ValueError(
                    "confirmed must contain one value per candidate"
                )

        self.update_count = int(update_count)
        self.updates = 0
        self.changed = np.zeros(self.n_candidates, dtype=bool)

        finite = np.isfinite(self.pbest_cost)
        if finite.any():
            safe_costs = np.where(finite, self.pbest_cost, np.inf)
            index = int(np.argmin(safe_costs))
            self.best_cost = float(self.pbest_cost[index])
            self.best_pos = np.array(self.pbest_pos[index], copy=True)
        elif best_cost is not None and np.isfinite(best_cost):
            self.best_cost = float(best_cost)
            self.best_pos = (
                np.array(best_pos, copy=True)
                if best_pos is not None
                else np.array([])
            )
        else:
            self.best_cost = np.inf
            self.best_pos = (
                np.array(best_pos, copy=True)
                if best_pos is not None
                else np.array([])
            )

    def _rows_for(self, ids):
        """Map a chunk of stable IDs to row indices (``-1`` if unknown)."""
        ids = np.asarray(ids).reshape(-1)
        rows = np.full(ids.size, -1, dtype=np.intp)

        if self._direct_ids:
            if not np.issubdtype(ids.dtype, np.integer):
                return rows
            valid = (ids >= 0) & (ids < self.n_candidates)
            rows[valid] = ids[valid]
            return rows

        if ids.size == 0:
            return rows
        positions = np.searchsorted(self._sorted_ids, ids)
        positions = np.clip(positions, 0, self._sorted_ids.size - 1)
        matches = self._sorted_ids[positions] == ids
        rows[matches] = self._row_order[positions[matches]]
        return rows

    def apply(
        self,
        candidate_ids,
        generations=None,
        costs=None,
        positions=None,
        **kwargs
    ):
        """Merge one batch of evaluation results into the tracker.

        ``candidate_ids`` may be a record container (mapping, structured
        array, or list of mappings), or the four arrays can be supplied
        separately.  The method returns ``self`` so calls can be chained.
        """
        if kwargs:
            generations = _lookup(kwargs, _GENERATION_KEYS, generations)
            costs = _lookup(kwargs, _COST_KEYS, costs)
            positions = _lookup(kwargs, _POSITION_KEYS, positions)

        if generations is None and costs is None and positions is None and (
            isinstance(candidate_ids, dict)
            or _is_structured_array(candidate_ids)
            or isinstance(candidate_ids, list)
            or (
                isinstance(candidate_ids, tuple)
                and len(candidate_ids) == 4
                and all(np.asarray(part).ndim >= 1 for part in candidate_ids)
            )
        ):
            ids, generations, costs, positions = _records_to_arrays(
                candidate_ids
            )
        else:
            ids = candidate_ids

        ids = _one_dimensional(ids, name="candidate_ids")
        count = ids.size

        if generations is None:
            generations = np.full(count, -1, dtype=np.int64)
        generations = _one_dimensional(
            generations, count, name="generations"
        )
        if costs is None:
            raise ValueError("costs are required")
        costs = _one_dimensional(costs, count, name="costs")

        if positions is None:
            positions = None
        else:
            positions = np.asarray(positions)
            if positions.ndim == 1:
                if positions.size == self.dimensions:
                    positions = np.broadcast_to(
                        positions, (count, self.dimensions)
                    )
                elif count == 1:
                    positions = positions.reshape(1, -1)
                else:
                    positions = positions.reshape(-1, self.dimensions)
            if positions.ndim != 2 or positions.shape[0] != count:
                raise ValueError(
                    "positions must have shape (n_results, dimensions)"
                )
            if positions.shape[1] != self.dimensions:
                raise ValueError(
                    "positions must use {} dimensions".format(
                        self.dimensions
                    )
                )

        self.updates = 0
        self.changed.fill(False)
        chunk_size = self.chunk_size

        for start in range(0, count, chunk_size):
            stop = min(start + chunk_size, count)
            rows = self._rows_for(ids[start:stop])

            for offset, row in enumerate(rows):
                index = start + offset
                row = int(row)
                if row < 0:
                    continue

                try:
                    generation = int(generations[index])
                except (TypeError, ValueError, OverflowError):
                    continue

                last = int(self.last_generation[row])
                if generation < last:
                    # A late result cannot overwrite a newer evaluation.
                    continue
                if generation == last and self.confirmed[row]:
                    # This exact evaluation has already been confirmed.
                    continue
                if generation > last:
                    # A failed retry still advances the observed generation.
                    self.last_generation[row] = generation
                    self.confirmed[row] = False

                score = costs[index]
                try:
                    score = float(score)
                except (TypeError, ValueError, OverflowError):
                    continue

                if not np.isfinite(score):
                    # NaN, -inf, and +inf are failure sentinels, not scores.
                    continue

                self.confirmed[row] = True
                if positions is None:
                    continue

                old_score = self.pbest_cost[row]
                if np.isfinite(old_score) and not score < old_score:
                    continue

                # Score and position always change as one confirmed pair.
                self.pbest_cost[row] = score
                self.pbest_pos[row, :] = positions[index]
                self.changed[row] = True
                self.updates += 1
                self.update_count += 1

                if not np.isfinite(self.best_cost) or score < self.best_cost:
                    self.best_cost = score
                    self.best_pos = np.array(positions[index], copy=True)

        return self

    def update(self, *args, **kwargs):
        """Alias for :meth:`apply`."""
        return self.apply(*args, **kwargs)

    def apply_results(self, *args, **kwargs):
        """Alias for :meth:`apply`."""
        return self.apply(*args, **kwargs)

    def update_results(self, *args, **kwargs):
        """Alias for :meth:`apply`."""
        return self.apply(*args, **kwargs)

    def merge(self, *args, **kwargs):
        """Alias for :meth:`apply`."""
        return self.apply(*args, **kwargs)

    @property
    def n_updates(self):
        return self.update_count

    @property
    def best_score(self):
        return self.best_cost

    @property
    def best_params(self):
        return self.best_pos

    @property
    def pbest_scores(self):
        return self.pbest_cost

    @property
    def pbest_positions(self):
        return self.pbest_pos

    @property
    def updated_rows(self):
        return np.flatnonzero(self.changed)

    def to_dict(self):
        """Return the tracked state in a mapping form."""
        return {
            "pbest_pos": self.pbest_pos,
            "pbest_cost": self.pbest_cost,
            "best_pos": self.best_pos,
            "best_cost": self.best_cost,
            "last_generation": self.last_generation,
            "confirmed": self.confirmed,
            "update_count": self.update_count,
            "updates": self.updates,
        }

    def get(self, key, default=None):
        """Mapping-style access to a tracked field."""
        return self.to_dict().get(key, default)

    def __iter__(self):
        # Preserve the familiar ``pos, cost = update_pbest(...)`` shape.
        return iter((self.pbest_pos, self.pbest_cost))

    def __len__(self):
        return 2

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return (self.pbest_pos, self.pbest_cost)[key]

    def __repr__(self):
        return (
            "PBestTracker(n_candidates={}, dimensions={}, updates={})"
        ).format(self.n_candidates, self.dimensions, self.update_count)


def _state_arguments(state):
    """Extract tracker arguments from a mapping state."""
    if not isinstance(state, dict):
        raise TypeError("state must be a mapping")
    pbest_pos = _lookup(state, _STATE_POSITION_KEYS)
    pbest_cost = _lookup(state, _STATE_COST_KEYS)
    if pbest_pos is None or pbest_cost is None:
        raise ValueError(
            "state needs pbest_pos and pbest_cost entries"
        )
    return {
        "pbest_pos": pbest_pos,
        "pbest_cost": pbest_cost,
        "candidate_ids": _lookup(state, _STATE_ID_KEYS),
        "generations": _lookup(state, _STATE_GENERATION_KEYS),
        "confirmed": _lookup(state, _STATE_CONFIRMED_KEYS),
        "best_pos": _lookup(state, ("best_pos", "gbest_pos")),
        "best_cost": _lookup(state, ("best_cost", "gbest_cost")),
        "update_count": _lookup(state, ("update_count", "n_updates"), 0),
    }


def update_pbest_records(
    pbest_pos=None,
    pbest_cost=None,
    candidate_ids=None,
    generations=None,
    costs=None,
    positions=None,
    last_generation=None,
    confirmed=None,
    best_pos=None,
    best_cost=None,
    update_count=0,
    chunk_size=None,
    **kwargs
):
    """Merge asynchronous results into personal-best records.

    The canonical call is::

        tracker = update_pbest_records(
            pbest_pos, pbest_cost,
            candidate_ids, generations, costs, positions,
        )

    ``pbest_pos`` may also be a mapping containing the current state and
    ``pbest_cost`` may be a record container.  ``results=...`` and common
    field aliases are accepted as well.  The returned tracker is tuple-like
    and iterates as ``(pbest_pos, pbest_cost)``.
    """
    if kwargs:
        if pbest_pos is None:
            pbest_pos = _lookup(kwargs, _STATE_POSITION_KEYS, None)
        if pbest_cost is None:
            pbest_cost = _lookup(kwargs, _STATE_COST_KEYS, None)
        state_ids = _lookup(
            kwargs, ("state_ids", "candidate_state_ids", "tracker_ids"), None
        )
        if "results" in kwargs and candidate_ids is None:
            candidate_ids = kwargs.pop("results")
        if candidate_ids is None:
            candidate_ids = _lookup(kwargs, _ID_KEYS, None)
        if generations is None:
            generations = _lookup(kwargs, _GENERATION_KEYS, None)
        if costs is None:
            costs = _lookup(kwargs, _COST_KEYS, None)
        if positions is None:
            positions = _lookup(kwargs, _POSITION_KEYS, None)
        if last_generation is None:
            last_generation = _lookup(
                kwargs,
                (
                    "last_generations",
                    "seen_generation",
                    "pbest_generations",
                    "pbest_generation",
                ),
                None,
            )
        if confirmed is None:
            confirmed = _lookup(
                kwargs, ("confirmed", "pbest_confirmed"), None
            )
        if update_count == 0:
            update_count = _lookup(
                kwargs, ("update_count", "n_updates"), update_count
            )
        if best_cost is None:
            best_cost = _lookup(kwargs, ("gbest_cost", "best_score"), None)
        if best_pos is None:
            best_pos = _lookup(kwargs, ("gbest_pos", "best_params"), None)
    else:
        state_ids = None

    if isinstance(pbest_pos, dict) and any(
        key in pbest_pos for key in _STATE_POSITION_KEYS
    ):
        state = dict(pbest_pos)
        if pbest_cost is None:
            records = candidate_ids
        elif (
            isinstance(pbest_cost, (dict, list))
            or _is_structured_array(pbest_cost)
        ):
            records = pbest_cost
        else:
            records = candidate_ids
        if records is None:
            records = {
                key: value
                for key, value in state.items()
                if key
                in _ID_KEYS
                + _GENERATION_KEYS
                + _COST_KEYS
                + _POSITION_KEYS
            }
        arguments = _state_arguments(state)
        tracker = PBestTracker(**arguments)
        tracker.apply(records)
        pbest_pos.update(tracker.to_dict())
        return tracker

    if pbest_pos is None or pbest_cost is None:
        raise ValueError("pbest_pos and pbest_cost are required")

    # Tolerate the common (cost, position) ordering.
    first = np.asarray(pbest_pos)
    second = np.asarray(pbest_cost)
    if first.ndim == 1 and second.ndim == 2:
        pbest_pos, pbest_cost = pbest_cost, pbest_pos

    if (
        generations is None
        and costs is None
        and positions is None
        and (
            isinstance(candidate_ids, (dict, list))
            or _is_structured_array(candidate_ids)
        )
    ):
        # Third positional argument is a record container.
        records = candidate_ids
        result_ids = None
    else:
        records = None
        result_ids = candidate_ids

    if records is not None:
        record_ids, record_generations, record_costs, record_positions = (
            _records_to_arrays(records)
        )
        if state_ids is None:
            state_ids = _infer_state_ids(
                record_ids, np.asarray(pbest_cost).reshape(-1).size
            )
        tracker = PBestTracker(
            pbest_pos,
            pbest_cost,
            candidate_ids=state_ids,
            generations=last_generation,
            confirmed=confirmed,
            best_pos=best_pos,
            best_cost=best_cost,
            update_count=update_count,
            chunk_size=chunk_size,
        )
        return tracker.apply(
            record_ids,
            record_generations,
            record_costs,
            record_positions,
        )

    if state_ids is None and result_ids is not None:
        state_ids = _infer_state_ids(
            result_ids, np.asarray(pbest_cost).reshape(-1).size
        )

    tracker = PBestTracker(
        pbest_pos,
        pbest_cost,
        candidate_ids=state_ids,
        generations=last_generation,
        confirmed=confirmed,
        best_pos=best_pos,
        best_cost=best_cost,
        update_count=update_count,
        chunk_size=chunk_size,
    )

    if result_ids is None:
        return tracker
    return tracker.apply(result_ids, generations, costs, positions)


def merge_pbest_records(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def apply_evaluation_results(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def update_pbest_from_results(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def async_update_pbest(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def update_pbest_async(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def compute_pbest_async(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def merge_pbest(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def update_personal_best(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def process_evaluation_results(*args, **kwargs):
    """Alias for :func:`update_pbest_records`."""
    return update_pbest_records(*args, **kwargs)


def update_pbest(*args, **kwargs):
    """Update a swarm, or merge asynchronous result records."""
    if args and hasattr(args[0], "pbest_cost"):
        from .operators import update_pbest as update_swarm_pbest

        return update_swarm_pbest(*args, **kwargs)
    return update_pbest_records(*args, **kwargs)


PbestTracker = PBestTracker
PersonalBestTracker = PBestTracker
PBestLedger = PBestTracker
AsyncPBestTracker = PBestTracker


__all__ = [
    "PBestTracker",
    "PbestTracker",
    "PersonalBestTracker",
    "PBestLedger",
    "AsyncPBestTracker",
    "update_pbest_records",
    "update_pbest",
    "merge_pbest_records",
    "merge_pbest",
    "apply_evaluation_results",
    "process_evaluation_results",
    "update_pbest_from_results",
    "async_update_pbest",
    "update_pbest_async",
    "compute_pbest_async",
    "update_personal_best",
]
