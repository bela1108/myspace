"""Order-independent sharded Tomek-link cleaning.

The sharded entry point reconstructs one canonical sample order from the
original sample identifiers before computing nearest neighbors.  Distance
blocks are bounded so that high-dimensional sparse inputs do not require a
full dense distance matrix.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from numbers import Integral, Real
from typing import Any

import numpy as np
from scipy.sparse import issparse
from scipy.sparse import vstack as sparse_vstack
from sklearn.metrics import pairwise_distances

from imblearn.under_sampling._prototype_selection._tomek_links import TomekLinks
from imblearn.utils import check_sampling_strategy

__all__ = [
    "Shard",
    "ShardedTomekResult",
    "ShardedTomekLinks",
    "merge_shards",
    "sharded_tomek_links",
]

_ID_KEYS = ("ids", "sample_ids", "sample_id", "id")
_X_KEYS = ("X", "x", "features", "feature_matrix", "data")
_Y_KEYS = ("y", "target", "targets", "labels", "label")


@dataclass(frozen=True)
class Shard:
    """One read shard with its original sample identifiers."""

    ids: Any
    X: Any
    y: Any
    shard_id: Any | None = None


@dataclass(frozen=True)
class ShardedTomekResult:
    """Canonical decision and retained records for a sharded run."""

    ids: np.ndarray
    X: Any
    y: np.ndarray
    nearest_indices: np.ndarray
    nearest_ids: np.ndarray
    is_tomek: np.ndarray
    kept_ids: np.ndarray
    removed_ids: np.ndarray
    X_resampled: Any
    y_resampled: np.ndarray
    sampling_strategy_: Mapping[Any, int]
    block_size: int


@dataclass(frozen=True)
class _CanonicalData:
    ids: np.ndarray
    X: Any
    y: np.ndarray
    order: np.ndarray


def _mapping_value(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _as_1d_array(values: Any, name: str) -> np.ndarray:
    array = np.asarray(values)
    if array.ndim != 1:
        raise ValueError(f"{name} must be one-dimensional; got shape {array.shape}.")
    return array


def _normalize_features(X: Any) -> Any:
    if issparse(X):
        return X.tocsr(copy=False)
    return np.asarray(X)


def _id_sort_key(value: Any) -> tuple[int, Any]:
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, Integral):
        return (0, int(value))
    if isinstance(value, Real):
        return (1, float(value))
    if isinstance(value, bytes):
        return (2, value.decode("utf-8", errors="replace"))
    if isinstance(value, str):
        return (2, value)
    return (3, repr(value))


def _stable_id_order(ids: np.ndarray) -> np.ndarray:
    order = sorted(range(len(ids)), key=lambda position: _id_sort_key(ids[position]))
    return np.asarray(order, dtype=np.intp)


def _coerce_shard(item: Any, index: int) -> Shard:
    if isinstance(item, Shard):
        return item

    if isinstance(item, Mapping):
        ids = _mapping_value(item, _ID_KEYS)
        X = _mapping_value(item, _X_KEYS)
        y = _mapping_value(item, _Y_KEYS)
        if ids is None or X is None or y is None:
            raise ValueError(
                "A mapping shard must contain ids, X and y keys; "
                f"got keys {tuple(item.keys())}."
            )
        return Shard(
            ids=np.asarray(ids),
            X=X,
            y=np.asarray(y),
            shard_id=item.get("shard_id", index),
        )

    if isinstance(item, (tuple, list)) and len(item) == 3:
        ids, X, y = item
        return Shard(ids=np.asarray(ids), X=X, y=np.asarray(y), shard_id=index)

    if isinstance(item, (tuple, list)) and len(item) == 2:
        raise ValueError(
            "A raw shard tuple must be (ids, X, y). Use Shard(X=..., y=...) "
            "only for a combined call with sample_ids."
        )

    raise TypeError(f"Unsupported shard representation: {type(item).__name__}.")


def _looks_like_single_shard(value: Any) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == 3
        and hasattr(value[0], "__len__")
        and hasattr(value[1], "shape")
        and hasattr(value[2], "__len__")
    )


def _coerce_shards(
    shards: Any,
    X: Any | None,
    y: Any | None,
    sample_ids: Any | None,
) -> list[Shard]:
    if shards is None:
        if X is None or y is None:
            raise ValueError("Provide shards or both X and y.")
        ids = (
            np.arange(len(y), dtype=np.intp)
            if sample_ids is None
            else np.asarray(sample_ids)
        )
        return [Shard(ids=ids, X=X, y=np.asarray(y), shard_id=0)]

    if (
        isinstance(shards, Shard)
        or isinstance(shards, Mapping)
        or _looks_like_single_shard(shards)
    ):
        items = [shards]
    else:
        items = list(shards)

    if not items:
        raise ValueError("At least one non-empty shard is required.")

    return [_coerce_shard(item, index) for index, item in enumerate(items)]


def _build_canonical_data(shards: Sequence[Shard]) -> _CanonicalData:
    identifiers: list[np.ndarray] = []
    targets: list[np.ndarray] = []
    features: list[Any] = []

    for shard in shards:
        ids = _as_1d_array(shard.ids, "shard ids")
        y = _as_1d_array(shard.y, "shard y")
        X = _normalize_features(shard.X)

        if X.ndim != 2:
            raise ValueError(f"Shard X must be two-dimensional; got shape {X.shape}.")
        if ids.shape[0] != y.shape[0] or X.shape[0] != y.shape[0]:
            raise ValueError(
                "Shard ids, X and y must have the same number of rows: "
                f"{ids.shape[0]}, {X.shape[0]}, {y.shape[0]}."
            )

        identifiers.append(ids)
        targets.append(y)
        features.append(X)

    ids_ingest = np.concatenate(identifiers)
    y_ingest = np.concatenate(targets)

    if all(issparse(X) for X in features):
        X_ingest = sparse_vstack(features, format="csr")
    elif any(issparse(X) for X in features):
        X_ingest = np.vstack(
            [X.toarray() if issparse(X) else np.asarray(X) for X in features]
        )
    else:
        X_ingest = np.vstack([np.asarray(X) for X in features])

    unique_ids = set(ids_ingest.tolist())
    if len(unique_ids) != ids_ingest.shape[0]:
        raise ValueError("Sample identifiers must be unique across all shards.")

    order = _stable_id_order(ids_ingest)
    return _CanonicalData(
        ids=ids_ingest[order],
        X=X_ingest[order],
        y=y_ingest[order],
        order=order,
    )


def _global_nearest_indices(X: Any, block_size: int) -> np.ndarray:
    if not isinstance(block_size, Integral) or block_size < 1:
        raise ValueError("block_size must be a positive integer.")

    n_samples = X.shape[0]
    nearest = np.empty(n_samples, dtype=np.intp)

    for start in range(0, n_samples, int(block_size)):
        stop = min(start + int(block_size), n_samples)
        distances = pairwise_distances(X[start:stop], X, metric="euclidean")
        query_positions = np.arange(stop - start)
        distances[query_positions, start + query_positions] = np.inf
        nearest[start:stop] = np.argmin(distances, axis=1)

    return nearest


class ShardedTomekLinks:
    """Compute Tomek-link decisions over shards without relying on shard order.

    Parameters
    ----------
    sampling_strategy : str, list or callable, default="auto"
        Class retention strategy using the same semantics as
        :class:`~imblearn.under_sampling.TomekLinks`.

    block_size : int, default=80
        Number of query rows in each exact distance block.  Every block is
        compared against all canonical rows, so block size does not change
        the nearest-neighbor decision.

    Attributes
    ----------
    ids_ : ndarray
        Canonical original identifiers sorted by identifier.

    nearest_indices_ : ndarray
        Canonical position of the nearest other sample for each row.

    is_tomek_ : ndarray of bool
        True for targeted samples forming a reciprocal cross-class link.

    kept_ids_ : ndarray
        Original identifiers retained after applying the strategy.

    sample_indices_ : ndarray
        Positions of retained rows in the canonical identifier order.
    """

    def __init__(self, *, sampling_strategy: Any = "auto", block_size: int = 80):
        self.sampling_strategy = sampling_strategy
        self.block_size = block_size

    def fit(
        self,
        shards: Any = None,
        *,
        X: Any | None = None,
        y: Any | None = None,
        sample_ids: Any | None = None,
    ) -> ShardedTomekLinks:
        """Read shards and compute the global Tomek decisions."""
        shard_list = _coerce_shards(shards, X, y, sample_ids)
        canonical = _build_canonical_data(shard_list)

        sampling_strategy_ = check_sampling_strategy(
            self.sampling_strategy, canonical.y, "clean-sampling"
        )
        nearest_indices = _global_nearest_indices(canonical.X, self.block_size)
        is_tomek = TomekLinks.is_tomek(canonical.y, nearest_indices, sampling_strategy_)

        keep_mask = np.logical_not(is_tomek)
        self.ids_ = canonical.ids
        self.X_ = canonical.X
        self.y_ = canonical.y
        self.nearest_indices_ = nearest_indices
        self.nearest_ids_ = canonical.ids[nearest_indices]
        self.is_tomek_ = is_tomek
        self.sampling_strategy_ = sampling_strategy_
        self.keep_mask_ = keep_mask
        self.sample_indices_ = np.flatnonzero(keep_mask)
        self.kept_ids_ = canonical.ids[keep_mask]
        self.removed_ids_ = canonical.ids[is_tomek]
        self._id_position_ = {
            identifier: position
            for position, identifier in enumerate(canonical.ids.tolist())
        }
        self.fitted_ = True
        return self

    def _check_fitted(self) -> None:
        if not getattr(self, "fitted_", False):
            raise RuntimeError("ShardedTomekLinks is not fitted; call fit first.")

    def resample(self) -> tuple[Any, np.ndarray]:
        """Return canonical retained ``(X, y)`` in original identifier order."""
        self._check_fitted()
        return self.X_[self.keep_mask_], self.y_[self.keep_mask_]

    def fit_resample(
        self,
        shards: Any = None,
        *,
        X: Any | None = None,
        y: Any | None = None,
        sample_ids: Any | None = None,
    ) -> tuple[Any, np.ndarray]:
        """Fit the sharded decision and return retained ``(X, y)``."""
        self.fit(shards, X=X, y=y, sample_ids=sample_ids)
        return self.resample()

    def result(self) -> ShardedTomekResult:
        """Return the complete canonical result, including original IDs."""
        self._check_fitted()
        X_resampled, y_resampled = self.resample()
        return ShardedTomekResult(
            ids=self.ids_,
            X=self.X_,
            y=self.y_,
            nearest_indices=self.nearest_indices_,
            nearest_ids=self.nearest_ids_,
            is_tomek=self.is_tomek_,
            kept_ids=self.kept_ids_,
            removed_ids=self.removed_ids_,
            X_resampled=X_resampled,
            y_resampled=y_resampled,
            sampling_strategy_=self.sampling_strategy_,
            block_size=self.block_size,
        )

    def process_shard(self, shard: Any) -> Shard:
        """Return the retained rows from one shard using the global decision."""
        self._check_fitted()
        current = _coerce_shard(shard, 0)
        ids = _as_1d_array(current.ids, "shard ids")
        y = _as_1d_array(current.y, "shard y")
        X = _normalize_features(current.X)

        positions = np.asarray(
            [self._id_position_[identifier] for identifier in ids.tolist()],
            dtype=np.intp,
        )
        keep_in_canonical = self.keep_mask_[positions]

        return Shard(
            ids=ids[keep_in_canonical],
            X=X[keep_in_canonical],
            y=y[keep_in_canonical],
            shard_id=current.shard_id,
        )


def sharded_tomek_links(
    shards: Any,
    *,
    sampling_strategy: Any = "auto",
    block_size: int = 80,
) -> ShardedTomekResult:
    """Run order-independent sharded Tomek cleaning and return IDs."""
    return (
        ShardedTomekLinks(
            sampling_strategy=sampling_strategy,
            block_size=block_size,
        )
        .fit(shards)
        .result()
    )


def merge_shards(parts: Sequence[Any]) -> Shard:
    """Merge per-shard retained outputs and sort rows by original ID."""
    shards = [_coerce_shard(part, index) for index, part in enumerate(parts)]
    canonical = _build_canonical_data(shards)
    return Shard(ids=canonical.ids, X=canonical.X, y=canonical.y)
