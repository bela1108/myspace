# Replay-aware prediction support.
#
# ``approximate_predict`` re-runs the condensed-tree walk for every point, so
# a row that was part of the original training set can come back with a
# different membership probability than the one recorded at fit time (the two
# code paths are mathematically related but not bit-identical, and a freshly
# arriving point is allowed to land on exactly the same coordinates). To make
# replay auditable we key every training row by its caller-supplied identity,
# store the labels/probabilities produced when the snapshot was actually fit,
# and let batch prediction short-circuit straight back to that stored result
# for known identities while unknown identities still go through the normal
# prediction rules.

import numpy as np

from .prediction import approximate_predict


class TrainingIdentityStore(object):
    """Stored fit-time result for every training row of one model snapshot.

    The store maps the caller's point identity to the row position in the
    fitted data and keeps the label and membership probability that were
    recorded when :class:`~hdbscan.HDBSCAN` was fit. Replay requests carrying
    a known identity therefore return the *original* result even when another,
    unseen point happens to have identical coordinates.

    Parameters
    ----------

    point_ids : array-like, shape (n_samples,)
        Identity of every row in the fitted dataset, in row order. Every id
        must be hashable and unique.

    labels : array-like, shape (n_samples,)
        The clusterer's ``labels_`` for the fitted dataset.

    probabilities : array-like, shape (n_samples,)
        The clusterer's ``probabilities_`` for the fitted dataset.

    snapshot_id : hashable, optional
        Identifier of the model snapshot these results belong to.

    membership_vectors : array-like, shape (n_samples, n_clusters), optional
        Fit-time soft membership vectors (e.g. the output of
        :func:`hdbscan.all_points_membership_vectors`) when callers need to
        replay soft membership as well as hard labels.

    Attributes
    ----------

    point_ids : ndarray, shape (n_samples,)
        The identities in fitted-row order.

    labels : ndarray, shape (n_samples,)
        Fit-time labels in fitted-row order.

    probabilities : ndarray, shape (n_samples,)
        Fit-time membership probabilities in fitted-row order.

    snapshot_id : hashable or None
        Identifier of the owning snapshot.

    membership_vectors : ndarray or None
        Fit-time soft membership vectors when provided.
    """

    def __init__(self, point_ids, labels, probabilities, snapshot_id=None,
                 membership_vectors=None):
        point_ids = np.asarray(point_ids)
        labels = np.asarray(labels)
        probabilities = np.asarray(probabilities, dtype=np.float64)

        if point_ids.ndim != 1:
            raise ValueError("point_ids must be one-dimensional")
        if labels.shape != point_ids.shape:
            raise ValueError("labels must have the same length as point_ids")
        if probabilities.shape != point_ids.shape:
            raise ValueError(
                "probabilities must have the same length as point_ids")

        self.point_ids = point_ids
        self.labels = labels.astype(np.int32, copy=False)
        self.probabilities = probabilities
        self.snapshot_id = snapshot_id

        if membership_vectors is not None:
            membership_vectors = np.asarray(
                membership_vectors, dtype=np.float64)
            if membership_vectors.shape[0] != point_ids.shape[0]:
                raise ValueError(
                    "membership_vectors must have one row per point id")
        self.membership_vectors = membership_vectors

        # One dict build at registration; every replay lookup is then O(1).
        self._id_to_row = {
            identity: row for row, identity in enumerate(point_ids.tolist())}
        if len(self._id_to_row) != point_ids.shape[0]:
            raise ValueError("point_ids must be unique")

    def __len__(self):
        return self.point_ids.shape[0]

    def __contains__(self, point_id):
        return point_id in self._id_to_row

    def row_for(self, point_id):
        """Return the fitted row index for ``point_id``.

        Raises ``KeyError`` if the identity was not part of the snapshot.
        """
        return self._id_to_row[point_id]

    def lookup_rows(self, point_ids):
        """Map a batch of identities to fitted row indices.

        Returns an int64 array containing the fitted row index for each input
        identity, or ``-1`` for identities this snapshot never saw. The single
        dict lookup per row keeps replay partitioning cheap enough that the
        unknown-row prediction path keeps essentially all of its throughput.
        """
        rows = np.fromiter(
            (self._id_to_row.get(identity, -1)
             for identity in np.asarray(point_ids).tolist()),
            dtype=np.int64,
            count=len(point_ids),
        )
        return rows

    def result_for_rows(self, rows):
        """Gather stored labels/probabilities for fitted ``rows``."""
        rows = np.asarray(rows, dtype=np.int64)
        return self.labels[rows], self.probabilities[rows]

    @classmethod
    def from_clusterer(cls, clusterer, point_ids, snapshot_id=None,
                       include_membership_vectors=False):
        """Build a store from a fitted :class:`~hdbscan.HDBSCAN`.

        Parameters
        ----------

        clusterer : HDBSCAN
            A fitted clusterer. Its ``labels_`` and ``probabilities_`` are
            captured verbatim so later replay reproduces them exactly.

        point_ids : array-like, shape (n_samples,)
            Identity of every fitted row, in the same order as the data passed
            to ``fit``.

        snapshot_id : hashable, optional
            Identifier of the model snapshot.

        include_membership_vectors : bool, optional
            If True, also capture fit-time soft membership vectors via
            :func:`hdbscan.all_points_membership_vectors`. Requires prediction
            data and a non-precomputed metric.
        """
        if not hasattr(clusterer, "labels_"):
            raise ValueError("clusterer has not been fitted")

        membership_vectors = None
        if include_membership_vectors:
            from .prediction import all_points_membership_vectors
            membership_vectors = all_points_membership_vectors(clusterer)

        return cls(
            point_ids,
            clusterer.labels_,
            clusterer.probabilities_,
            snapshot_id=snapshot_id,
            membership_vectors=membership_vectors,
        )


class SnapshotRegistry(object):
    """Registry of model snapshots used to route mixed-version replay batches.

    Each registered snapshot pairs a fitted :class:`~hdbscan.HDBSCAN` with a
    :class:`TrainingIdentityStore`. A batch request can carry the snapshot id
    of the model that originally scored each row; the registry then replays
    known identities from that snapshot's stored fit-time result and sends the
    remaining rows through that snapshot's normal prediction rules. Rows from
    several snapshots can be mixed in one request and every output row records
    which snapshot and code path produced it.
    """

    def __init__(self):
        self._snapshots = {}

    def register(self, snapshot_id, clusterer, point_ids=None,
                 identity_store=None, attach=True):
        """Register a fitted clusterer under ``snapshot_id``.

        Either supply a ready ``identity_store`` or pass ``point_ids`` to build
        one from the clusterer's fit-time labels and probabilities. When
        ``attach`` is True the store is also attached to the clusterer as
        ``training_identity_`` so plain :func:`approximate_predict` calls on
        that clusterer can replay known identities too.
        """
        if snapshot_id in self._snapshots:
            raise ValueError(
                "snapshot {!r} is already registered".format(snapshot_id))
        if identity_store is None:
            if point_ids is None:
                raise ValueError(
                    "provide either identity_store or point_ids")
            identity_store = TrainingIdentityStore.from_clusterer(
                clusterer, point_ids, snapshot_id=snapshot_id)
        else:
            identity_store.snapshot_id = snapshot_id

        if len(identity_store) != clusterer.labels_.shape[0]:
            raise ValueError(
                "identity store length does not match the fitted data")

        self._snapshots[snapshot_id] = (clusterer, identity_store)
        if attach:
            clusterer.training_identity_ = identity_store
        return self

    def unregister(self, snapshot_id):
        """Remove a snapshot. Missing ids raise ``KeyError``."""
        del self._snapshots[snapshot_id]

    def __contains__(self, snapshot_id):
        return snapshot_id in self._snapshots

    def __len__(self):
        return len(self._snapshots)

    def snapshot_ids(self):
        """Return the registered snapshot identifiers."""
        return tuple(self._snapshots)

    def get(self, snapshot_id):
        """Return the ``(clusterer, identity_store)`` pair for a snapshot."""
        return self._snapshots[snapshot_id]

    def predict_batch(self, points, point_ids=None, snapshot_ids=None,
                      default_snapshot_id=None, return_audit=False,
                      return_connecting_points=False):
        """Predict a batch that mixes replay rows across model snapshots.

        Parameters
        ----------

        points : array-like, shape (n_samples, n_features)
            Coordinates of every request row.

        point_ids : array-like, shape (n_samples,), optional
            Identity of every request row. Required when ``snapshot_ids`` is
            given; rows whose identity is unknown to the target snapshot are
            predicted with the normal rules instead of being replayed.

        snapshot_ids : array-like, shape (n_samples,), optional
            Snapshot identifier of the model that originally scored each row.
            Rows with the same value are routed together. Rows left as None
            (or the whole argument when omitted) are treated as brand-new and,
            when ``default_snapshot_id`` is set, predicted with that snapshot.

        default_snapshot_id : hashable, optional
            Snapshot used for rows whose ``snapshot_ids`` entry is None, and
            for every row when ``snapshot_ids`` itself is omitted.

        return_audit : bool, optional
            If True, also return a structured audit array recording, per row,
            the snapshot used, whether the row was replayed from the stored
            training result, and the fitted row index when it was.

        return_connecting_points : bool, optional
            If True, also return the nearest-neighbour index in the fitted
            data for predicted rows (``-1`` for replayed rows).

        Returns
        -------

        labels : ndarray, shape (n_samples,)
        probabilities : ndarray, shape (n_samples,)
        audit : ndarray, optional
        neighbors : ndarray, optional
        """
        points = np.asarray(points)
        n_rows = points.shape[0]

        if point_ids is None and snapshot_ids is not None:
            raise ValueError(
                "point_ids are required when snapshot_ids are provided")
        if point_ids is not None and len(point_ids) != n_rows:
            raise ValueError("point_ids length does not match points")
        if snapshot_ids is not None and len(snapshot_ids) != n_rows:
            raise ValueError("snapshot_ids length does not match points")

        labels = np.empty(n_rows, dtype=np.int32)
        probabilities = np.empty(n_rows, dtype=np.float64)
        neighbors = (
            np.full(n_rows, -1, dtype=np.int32)
            if return_connecting_points else None)
        audit = (
            np.zeros(
                n_rows,
                dtype=[("snapshot_id", object),
                       ("replayed", bool),
                       ("training_row", np.int64)])
            if return_audit else None)

        if snapshot_ids is None:
            if default_snapshot_id is None:
                raise ValueError(
                    "default_snapshot_id is required when snapshot_ids are"
                    " omitted")
            groups = [(default_snapshot_id,
                       np.arange(n_rows, dtype=np.int64))]
        else:
            groups = self._group_by_snapshot(
                np.asarray(snapshot_ids, dtype=object))

        for snapshot_id, row_indices in groups:
            if snapshot_id is None:
                if default_snapshot_id is None:
                    raise ValueError(
                        "rows without a snapshot_id require"
                        " default_snapshot_id to be set")
                snapshot_id = default_snapshot_id
            if snapshot_id not in self._snapshots:
                raise KeyError(
                    "snapshot {!r} is not registered".format(snapshot_id))

            clusterer, identity_store = self._snapshots[snapshot_id]

            if point_ids is None:
                known_local = np.zeros(len(row_indices), dtype=bool)
                fitted_rows = None
            else:
                group_ids = np.asarray(point_ids, dtype=object)[row_indices]
                fitted_rows = identity_store.lookup_rows(group_ids)
                known_local = fitted_rows >= 0

            known_global = row_indices[known_local]
            unknown_global = row_indices[~known_local]

            if known_global.size:
                stored_rows = fitted_rows[known_local]
                stored_labels, stored_probs = \
                    identity_store.result_for_rows(stored_rows)
                labels[known_global] = stored_labels
                probabilities[known_global] = stored_probs
                if audit is not None:
                    audit["snapshot_id"][known_global] = snapshot_id
                    audit["replayed"][known_global] = True
                    audit["training_row"][known_global] = stored_rows

            if unknown_global.size:
                predicted = approximate_predict(
                    clusterer,
                    points[unknown_global],
                    return_connecting_points=return_connecting_points,
                )
                if return_connecting_points:
                    pred_labels, pred_probs, pred_neighbors = predicted
                    neighbors[unknown_global] = pred_neighbors
                else:
                    pred_labels, pred_probs = predicted
                labels[unknown_global] = pred_labels
                probabilities[unknown_global] = pred_probs
                if audit is not None:
                    audit["snapshot_id"][unknown_global] = snapshot_id
                    audit["replayed"][unknown_global] = False
                    audit["training_row"][unknown_global] = -1

        result = [labels, probabilities]
        if return_audit:
            result.append(audit)
        if return_connecting_points:
            result.append(neighbors)
        return tuple(result)

    @staticmethod
    def _group_by_snapshot(snapshot_ids):
        """Group request rows by snapshot while preserving first-seen order."""
        order = {}
        for row, snapshot_id in enumerate(snapshot_ids.tolist()):
            order.setdefault(snapshot_id, []).append(row)
        return [
            (snapshot_id, np.asarray(rows, dtype=np.int64))
            for snapshot_id, rows in order.items()]
