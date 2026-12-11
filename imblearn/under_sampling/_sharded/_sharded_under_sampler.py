"""Deterministic sharded under-sampling.

The selection produced by :class:`ShardedUnderSampler` is identical to the
selection computed on the concatenated, unsharded dataset (the *offline
global reference*) for any shard count, shard ordering, row permutation or
distance tie.  Distances are never materialised as a dense all-pairs matrix:
pairwise distances are evaluated in bounded chunks and only the smallest
``n_neighbors`` distances of every candidate are retained.
"""

# Authors: The imbalanced-learn developers
# License: MIT

from __future__ import annotations

import numbers
from collections import Counter
from dataclasses import dataclass

import numpy as np
from joblib import Parallel, delayed
from scipy import sparse
from sklearn.metrics import pairwise_distances
from sklearn.utils._param_validation import Interval, StrOptions

from imblearn.under_sampling.base import BaseUnderSampler
from imblearn.utils import Substitution, check_sampling_strategy
from imblearn.utils._docstring import _n_jobs_docstring


def _as_2d_array(X):
    """Return a dense or CSR sparse matrix without copying when possible."""
    if sparse.issparse(X):
        return X.tocsr()
    return np.asarray(X)


def _minority_class(y):
    """Return the minority class label deterministically.

    Counts are resolved first; ties on the count are broken by the label
    value so that the reference does not depend on label encounter order.
    """
    counts = Counter(y.tolist())
    smallest_count = min(counts.values())
    return min(label for label, count in counts.items() if count == smallest_count)


def _chunked_knn_scores(X, X_ref, n_neighbors, metric, chunk_size, n_jobs):
    """Sum of the ``n_neighbors`` smallest distances for every row.

    Distances are computed chunk-by-chunk.  The largest dense object ever
    allocated has shape ``(chunk_size, n_ref)``; the full
    ``(n_samples, n_ref)`` distance matrix is never built.

    Parameters
    ----------
    X : {ndarray, sparse matrix} of shape (n_samples, n_features)
        Candidate samples to score.

    X_ref : {ndarray, sparse matrix} of shape (n_ref, n_features)
        Reference samples used for the nearest-neighbour queries.

    n_neighbors : int
        Number of smallest distances summed into the score.

    metric : str
        Pairwise metric forwarded to :func:`pairwise_distances`.

    chunk_size : int
        Maximum number of candidate rows scored in a single distance block.

    n_jobs : int or None
        Number of jobs forwarded to :func:`pairwise_distances`.

    Returns
    -------
    scores : ndarray of shape (n_samples,)
        Sum of the ``n_neighbors`` smallest distances for each candidate.
    """
    n_samples = X.shape[0]
    n_ref = X_ref.shape[0]
    k = min(n_neighbors, n_ref)
    scores = np.empty(n_samples, dtype=np.float64)

    for start in range(0, n_samples, chunk_size):
        stop = min(start + chunk_size, n_samples)
        distances = pairwise_distances(
            X[start:stop], X_ref, metric=metric, n_jobs=n_jobs
        )
        if k == n_ref:
            block_scores = np.sum(distances, axis=1)
        else:
            part = np.partition(distances, kth=k - 1, axis=1)[:, :k]
            block_scores = np.sum(part, axis=1)
        scores[start:stop] = block_scores

    return scores


def _rank_candidates(global_ids, scores):
    """Return candidate global ids ordered by score then global id.

    Sorting by ``(score, global id)`` makes distance ties fully
    deterministic and independent of row position or shard arrival order.
    """
    global_ids = np.asarray(global_ids)
    scores = np.asarray(scores, dtype=np.float64)
    order = np.lexsort((global_ids, scores))
    return global_ids[order]


def global_reference_selection(X, y, sampling_strategy="auto", **scoring_kwargs):
    """Compute the offline global reference selection on the full dataset.

    Parameters
    ----------
    X : {array-like, sparse matrix} of shape (n_samples, n_features)
        Full candidate matrix carrying stable *global* row positions.

    y : array-like of shape (n_samples,)
        Labels associated with ``X``.

    sampling_strategy : float, str, dict or callable, default='auto'
        Sampling information interpreted with the same rules as
        :class:`~imblearn.under_sampling.base.BaseUnderSampler`.

    **scoring_kwargs : dict
        Optional ``n_neighbors``, ``metric``, ``chunk_size`` and ``n_jobs``
        keyword arguments controlling the deterministic distance scoring.

    Returns
    -------
    selected_ids : ndarray of shape (n_selected,)
        Global row ids of the selected samples, sorted in ascending order.

    quotas : OrderedDict
        Number of samples selected for every target class.
    """
    X = _as_2d_array(X)
    y = np.asarray(y)
    scoring_kwargs = {
        "n_neighbors": 3,
        "metric": "euclidean",
        "chunk_size": 256,
        "n_jobs": None,
        **scoring_kwargs,
    }
    quotas = check_sampling_strategy(sampling_strategy, y, "under-sampling")
    minority = _minority_class(y)
    minority_mask = y == minority
    X_minority = X[minority_mask]

    selected = []
    for target_class in np.unique(y):
        class_mask = y == target_class
        class_ids = np.flatnonzero(class_mask)
        if target_class not in quotas:
            selected.append(class_ids)
            continue

        quota = min(int(quotas[target_class]), class_ids.size)
        if quota == class_ids.size:
            selected.append(class_ids)
            continue

        scores = _chunked_knn_scores(X[class_mask], X_minority, **scoring_kwargs)
        ranked = _rank_candidates(class_ids, scores)
        selected.append(ranked[:quota])

    selected_ids = np.concatenate(selected) if selected else np.empty(0, int)
    selected_ids.sort(kind="stable")
    return selected_ids, quotas


@dataclass(frozen=True)
class ShardManifest:
    """Scoring summary of one physical shard.

    A manifest is the only information that has to leave a worker machine.
    It contains no feature data and can be merged in any order.

    Parameters
    ----------
    shard_id : int
        Stable identifier of the shard.

    global_ids : ndarray of shape (n_shard_rows,)
        Stable global row ids of every row held by the shard.

    labels : ndarray of shape (n_shard_rows,)
        Label of every row.

    scores : ndarray of shape (n_shard_rows,)
        Deterministic nearest-neighbour score of every row, computed against
        the global minority reference.
    """

    shard_id: int
    global_ids: np.ndarray
    labels: np.ndarray
    scores: np.ndarray

    def __post_init__(self):
        global_ids = np.asarray(self.global_ids)
        labels = np.asarray(self.labels)
        scores = np.asarray(self.scores, dtype=np.float64)
        if global_ids.ndim != 1 or labels.ndim != 1 or scores.ndim != 1:
            raise ValueError("Shard arrays must be one-dimensional.")
        if not (global_ids.shape == labels.shape == scores.shape):
            raise ValueError(
                "'global_ids', 'labels' and 'scores' must share the same "
                f"shape, got {global_ids.shape}, {labels.shape} and "
                f"{scores.shape}."
            )
        object.__setattr__(self, "global_ids", global_ids)
        object.__setattr__(self, "labels", labels)
        object.__setattr__(self, "scores", scores)

    @property
    def class_counts(self):
        """Number of rows per label in this shard."""
        return Counter(self.labels.tolist())


@Substitution(
    sampling_strategy=BaseUnderSampler._sampling_strategy_docstring,
    n_jobs=_n_jobs_docstring,
)
class ShardedUnderSampler(BaseUnderSampler):
    """Deterministic under-sampler that can be executed shard by shard.

    The sampler first aggregates per-class counts from every shard, derives
    the same per-class quotas as an offline run on the concatenated data and
    then merges the per-shard nearest-neighbour scores.  Selection ties are
    broken by the stable global row id, so merging shards in any order - or
    recovering a shard that was initially missing after deduplication -
    reproduces the global reference exactly.

    Parameters
    ----------
    {sampling_strategy}

    n_neighbors : int, default=3
        Number of nearest minority neighbours whose distances are summed
        into the deterministic score of every candidate.

    metric : str, default='euclidean'
        Pairwise metric used by :func:`~sklearn.metrics.pairwise_distances`.

    chunk_size : int, default=256
        Maximum number of rows scored in one distance block.  The largest
        dense distance block has shape ``(chunk_size, n_minority)``; a dense
        all-pairs distance matrix is never allocated.

    {n_jobs}

    Attributes
    ----------
    sampling_strategy_ : dict
        Per-class quotas derived from the aggregated global class counts.

    sample_indices_ : ndarray of shape (n_new_samples,)
        Global row ids of the selected samples, sorted in ascending order.

    class_counts_ : Counter
        Global per-class counts reconstructed from the shard manifests.

    minority_class_ : label
        Label identified as the global minority class.

    See Also
    --------
    NearMiss : Under-sampling based on nearest neighbours.
    """

    _parameter_constraints: dict = {
        **BaseUnderSampler._parameter_constraints,
        "n_neighbors": [Interval(numbers.Integral, 1, None, closed="left")],
        "metric": [StrOptions({"euclidean", "manhattan", "cosine"})],
        "chunk_size": [Interval(numbers.Integral, 1, None, closed="left")],
        "n_jobs": [numbers.Integral, None],
    }

    def __init__(
        self,
        *,
        sampling_strategy="auto",
        n_neighbors=3,
        metric="euclidean",
        chunk_size=256,
        n_jobs=None,
    ):
        super().__init__(sampling_strategy=sampling_strategy)
        self.n_neighbors = n_neighbors
        self.metric = metric
        self.chunk_size = chunk_size
        self.n_jobs = n_jobs

    def _scoring_kwargs(self):
        return {
            "n_neighbors": self.n_neighbors,
            "metric": self.metric,
            "chunk_size": self.chunk_size,
            "n_jobs": self.n_jobs,
        }

    def build_manifest(self, shard_id, X_shard, y_shard, global_ids, X_minority):
        """Score one shard against the global minority reference.

        Parameters
        ----------
        shard_id : int
            Stable shard identifier.

        X_shard : {array-like, sparse matrix} of shape (n_shard_rows, n_features)
            Feature rows held by this shard.

        y_shard : array-like of shape (n_shard_rows,)
            Labels of the shard rows.

        global_ids : array-like of shape (n_shard_rows,)
            Stable global row id assigned to every shard row.

        X_minority : {array-like, sparse matrix} of shape (n_minority, n_features)
            Minority rows gathered from every shard. Using the same global
            minority reference on every worker makes the sharded selection
            identical to the offline global reference.

        Returns
        -------
        manifest : ShardManifest
            Serializable scoring summary for the shard.
        """
        X_shard = _as_2d_array(X_shard)
        X_minority = _as_2d_array(X_minority)
        y_shard = np.asarray(y_shard)
        global_ids = np.asarray(global_ids)
        scores = _chunked_knn_scores(X_shard, X_minority, **self._scoring_kwargs())
        return ShardManifest(
            shard_id=shard_id,
            global_ids=global_ids,
            labels=y_shard,
            scores=scores,
        )

    def build_manifests_parallel(self, shards, X_minority, n_jobs=None):
        """Score independent shards concurrently against one reference.

        Parameters
        ----------
        shards : sequence of tuples
            Sequence of ``(shard_id, X_shard, y_shard, global_ids)`` tuples.
            Shards are the unit of parallelism and never share mutable state.

        X_minority : {array-like, sparse matrix} of shape (n_minority, n_features)
            Global minority reference identical on every worker.

        n_jobs : int or None, default=None
            Number of concurrent workers forwarded to :class:`joblib.Parallel`.

        Returns
        -------
        manifests : list of ShardManifest
            Manifests in the same order as ``shards``. Determinism comes from
            the stable global ids and the tie-breaking rule, not from worker
            scheduling order.
        """
        return Parallel(n_jobs=n_jobs)(
            delayed(self.build_manifest)(
                shard_id, X_shard, y_shard, global_ids, X_minority
            )
            for shard_id, X_shard, y_shard, global_ids in shards
        )

    @staticmethod
    def _merge_manifests(manifests):
        """Concatenate manifests and drop duplicate global ids deterministically.

        When the same global row id appears in several deliveries (a
        retransmission or a shard recovered after an earlier dedup), the
        first copy seen by the coordinator wins and every later copy is
        discarded. Retransmissions always arrive after the original
        delivery, so keeping the first copy makes the merged dataset and the
        final selection identical across partial, recovered and complete
        batches. The row order inside each manifest is preserved.
        """
        if not manifests:
            raise ValueError("At least one shard manifest is required.")

        global_ids = np.concatenate([manifest.global_ids for manifest in manifests])
        labels = np.concatenate([manifest.labels for manifest in manifests])
        scores = np.concatenate([manifest.scores for manifest in manifests])

        # Keep the delivery position of the first occurrence of every id;
        # np.unique alone would return ids in sorted value order.
        _, unique_positions = np.unique(global_ids, return_index=True)
        unique_positions.sort(kind="stable")
        return (
            global_ids[unique_positions],
            labels[unique_positions],
            scores[unique_positions],
        )

    def merge_manifests(self, manifests):
        """Merge shard manifests into the deterministic global selection.

        Parameters
        ----------
        manifests : iterable of ShardManifest
            Manifests produced by :meth:`build_manifest`. Distinct shards may
            arrive in any order without changing the result. Duplicate global
            ids (retransmissions or recovered shards) are deduped by keeping
            the first delivered copy of every row.

        Returns
        -------
        selected_ids : ndarray of shape (n_selected,)
            Global row ids selected after merging, sorted in ascending order.
        """
        global_ids, labels, scores = self._merge_manifests(list(manifests))
        self.class_counts_ = Counter(labels.tolist())
        self.minority_class_ = _minority_class(labels)
        self.sampling_strategy_ = check_sampling_strategy(
            self.sampling_strategy, labels, self._sampling_type
        )

        selected = []
        for target_class in np.unique(labels):
            class_mask = labels == target_class
            class_ids = global_ids[class_mask]
            if target_class not in self.sampling_strategy_:
                selected.append(class_ids)
                continue

            quota = min(int(self.sampling_strategy_[target_class]), class_ids.size)
            if quota == class_ids.size:
                selected.append(class_ids)
                continue

            ranked = _rank_candidates(class_ids, scores[class_mask])
            selected.append(ranked[:quota])

        self.sample_indices_ = np.concatenate(selected)
        self.sample_indices_.sort(kind="stable")
        return self.sample_indices_

    @staticmethod
    def build_outputs(global_features, global_labels, selected_ids, *, weights=None):
        """Gather selected features, labels and weights with vectorised ops.

        Labels and weights are indexed through one deterministic integer
        array lookup rather than a serial per-row loop, so the output
        construction is parallel-safe and order-stable.

        Parameters
        ----------
        global_features : {array-like, sparse matrix} of shape (n_samples, n_features)
            Features addressable by global row id.

        global_labels : array-like of shape (n_samples,)
            Labels addressable by global row id.

        selected_ids : array-like of shape (n_selected,)
            Global row ids returned by :meth:`merge_manifests`.

        weights : array-like of shape (n_samples,) or (n_samples, n_outputs), optional
            Additional per-row weights attached to the generated samples.

        Returns
        -------
        X_selected : {ndarray, sparse matrix}
            Selected feature rows.

        y_selected : ndarray
            Selected labels.

        sample_weight : ndarray, optional
            Selected weights, only returned when ``weights`` is provided.
        """
        selected_ids = np.asarray(selected_ids)
        global_labels = np.asarray(global_labels)
        X_selected = _as_2d_array(global_features)[selected_ids]
        y_selected = global_labels[selected_ids]
        if weights is None:
            return X_selected, y_selected
        return X_selected, y_selected, np.asarray(weights)[selected_ids]

    @staticmethod
    def _global_minority(shards):
        """Deterministic global minority label from raw shard labels."""
        counts = Counter()
        for _, _, y_shard, _ in shards:
            counts.update(np.asarray(y_shard).tolist())
        smallest_count = min(counts.values())
        return min(label for label, count in counts.items() if count == smallest_count)

    def fit_resample_shards(self, shards, X_minority=None):
        """Run the complete sharded protocol on in-memory shards.

        Each shard is scored independently against the same global minority
        reference; the manifests are then merged deterministically. Shards
        are the unit of parallel execution and never exchange feature rows.

        Parameters
        ----------
        shards : sequence of tuples
            Sequence of ``(shard_id, X_shard, y_shard, global_ids)`` tuples.

        X_minority : {array-like, sparse matrix}, optional
            Explicit global minority reference. When omitted, minority rows
            are gathered from the shards in ``shard_id`` order, which yields
            the same reference rows as the concatenated global dataset.

        Returns
        -------
        selected_ids : ndarray of shape (n_selected,)
            Global row ids of the deterministic selection.
        """
        if not shards:
            raise ValueError("At least one shard is required.")

        ordered_shards = sorted(shards, key=lambda item: item[0])
        if X_minority is None:
            minority_label = self._global_minority(ordered_shards)
            minority_blocks = [
                _as_2d_array(X_shard)[np.asarray(y_shard) == minority_label]
                for _, X_shard, y_shard, _ in ordered_shards
            ]
            X_minority = self._stack_row_blocks(minority_blocks)

        manifests = [
            self.build_manifest(shard_id, X_shard, y_shard, global_ids, X_minority)
            for shard_id, X_shard, y_shard, global_ids in ordered_shards
        ]
        return self.merge_manifests(manifests)

    @staticmethod
    def _stack_row_blocks(blocks):
        if sparse.issparse(blocks[0]):
            return sparse.vstack(blocks).tocsr()
        return np.vstack(blocks)

    def _fit_resample(self, X, y):
        """Offline path used as the global reference and for sklearn checks."""
        self.sample_indices_, self.sampling_strategy_ = global_reference_selection(
            X,
            y,
            sampling_strategy=self.sampling_strategy,
            **self._scoring_kwargs(),
        )
        self.class_counts_ = Counter(np.asarray(y).tolist())
        self.minority_class_ = _minority_class(np.asarray(y))
        return X[self.sample_indices_], np.asarray(y)[self.sample_indices_]

    def __sklearn_tags__(self):
        tags = super().__sklearn_tags__()
        tags.sampler_tags.sample_indices = True
        return tags
