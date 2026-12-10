"""Deterministic weighted bucket reconciliation for quota-meter streams."""

from __future__ import annotations

import enum
import json
import math
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Mapping, Sequence

import numpy as np

try:
  import jax
  import jax.numpy as jnp
except Exception:  # NumPy-only fallback.
  jax = None
  jnp = None

ArrayLike = Any
SCHEMA_VERSION = "jax-quota-weight-reconciliation/1"
DEFAULT_SHARD_COUNT = 7

LEFT_CLOSED_POLICIES = {
  "left_closed",
  "left_inclusive",
  "histogram",
  "numpy",
  "jax_histogram",
  "right_edge_to_right",
  "[",
}
RIGHT_CLOSED_POLICIES = {
  "right_closed",
  "right_inclusive",
  "pandas_cut",
  "digitize_right",
  "left_edge_to_left",
  "(]",
}
POLICY_NAMES = {0: "left_closed", 1: "right_closed"}

__all__ = [
  "BucketSettlement",
  "BucketStatus",
  "QuotaRecord",
  "QuotaWeightLedger",
  "QuotaWeightAggregator",
  "SplitReconciliation",
  "aggregate_quota_weights",
  "merge_bucket_reports",
  "merge_settlements",
  "reconcile_quota_weights",
  "reconcile_records",
  "reconcile_seven_shards",
  "reconcile_split_arrays",
  "split_into_seven",
  "split_samples",
  "settle_quota_weights",
  "reconcile_quota_weight",
  "aggregate_bucket_weights",
  "merge_bucket_settlements",
  "BucketReconciler",
  "NO_VALID_SAMPLES",
  "ZERO_NET_SETTLEMENT",
  "SCHEMA_VERSION",
]


class QuotaReconciliationError(ValueError):
  """Raised when quota inputs or reports are inconsistent."""


class BucketStatus(str, enum.Enum):
  EMPTY = "empty"
  ZERO_SETTLED = "zero_settled"
  SETTLED = "settled"


NO_VALID_SAMPLES = BucketStatus.EMPTY
ZERO_NET_SETTLEMENT = BucketStatus.ZERO_SETTLED


@dataclass(frozen=True)
class QuotaRecord:
  weight: float
  position: float | None = None
  bucket_id: int | None = None
  valid: bool = True
  metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class BucketSettlement:
  net: np.ndarray
  valid_count: np.ndarray
  sample_count: np.ndarray
  missing_count: np.ndarray
  positive_total: np.ndarray
  negative_total: np.ndarray
  status: np.ndarray
  edges: np.ndarray | None = None
  outside_count: int = 0
  unlocatable_count: int = 0
  invalid_weight_count: int = 0
  method: str = "exact-math-fsum"
  edge_policy: str = "left_closed"
  schema_version: str = SCHEMA_VERSION

  @property
  def num_buckets(self) -> int:
    return int(self.net.shape[0])

  @property
  def global_net(self) -> float:
    return math.fsum(float(x) for x in self.net)

  @property
  def global_valid_count(self) -> int:
    return int(self.valid_count.sum())

  @property
  def global_sample_count(self) -> int:
    return int(self.sample_count.sum())

  @property
  def global_missing_count(self) -> int:
    return int(self.missing_count.sum())

  @property
  def global_positive_total(self) -> float:
    return math.fsum(float(x) for x in self.positive_total)

  @property
  def global_negative_total(self) -> float:
    return math.fsum(float(x) for x in self.negative_total)

  def to_records(self) -> list[dict[str, Any]]:
    records = []
    for i in range(self.num_buckets):
      item = {
        "bucket_index": i,
        "net": float(self.net[i]),
        "valid_count": int(self.valid_count[i]),
        "sample_count": int(self.sample_count[i]),
        "missing_count": int(self.missing_count[i]),
        "positive_total": float(self.positive_total[i]),
        "negative_total": float(self.negative_total[i]),
        "status": str(self.status[i]),
      }
      if self.edges is not None:
        item["left_edge"] = float(self.edges[i])
        item["right_edge"] = float(self.edges[i + 1])
      records.append(item)
    return records

  def to_dict(self) -> dict[str, Any]:
    return {
      "schema_version": self.schema_version,
      "edge_policy": self.edge_policy,
      "method": self.method,
      "edges": None if self.edges is None else [float(x) for x in self.edges],
      "outside_count": self.outside_count,
      "unlocatable_count": self.unlocatable_count,
      "invalid_weight_count": self.invalid_weight_count,
      "buckets": self.to_records(),
      "global_net": self.global_net,
      "global_valid_count": self.global_valid_count,
      "global_sample_count": self.global_sample_count,
      "global_missing_count": self.global_missing_count,
      "global_positive_total": self.global_positive_total,
      "global_negative_total": self.global_negative_total,
    }

  def to_json(self, indent: int | None = 2) -> str:
    return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

  @classmethod
  def from_json(cls, payload: str) -> BucketSettlement:
    return cls.from_dict(json.loads(payload))

  @classmethod
  def from_dict(cls, data: Mapping[str, Any]) -> BucketSettlement:
    buckets = data["buckets"]
    floats = {"net", "positive_total", "negative_total"}
    arrays = {}
    for key in (
      "net",
      "valid_count",
      "sample_count",
      "missing_count",
      "positive_total",
      "negative_total",
    ):
      dtype = np.float64 if key in floats else np.int64
      arrays[key] = np.asarray([b[key] for b in buckets], dtype=dtype)
    edges = data.get("edges")
    return cls(
      edges=None if edges is None else np.asarray(edges, dtype=np.float64),
      status=np.asarray([b["status"] for b in buckets], dtype=object),
      edge_policy=data.get("edge_policy", "left_closed"),
      method=data.get("method", "serialized"),
      schema_version=data.get("schema_version", SCHEMA_VERSION),
      outside_count=int(data.get("outside_count", 0)),
      unlocatable_count=int(data.get("unlocatable_count", 0)),
      invalid_weight_count=int(data.get("invalid_weight_count", 0)),
      **arrays,
    )

  def to_bytes(self) -> bytes:
    return self.to_json(indent=None).encode("utf-8")

  @classmethod
  def from_bytes(cls, payload: bytes | str) -> BucketSettlement:
    if isinstance(payload, bytes):
      payload = payload.decode("utf-8")
    return cls.from_dict(json.loads(payload))


@dataclass
class SplitReconciliation:
  full: BucketSettlement
  shard_reports: list[BucketSettlement]
  merged: BucketSettlement
  shard_count: int = DEFAULT_SHARD_COUNT

  @property
  def max_merge_error(self) -> float:
    return float(np.max(np.abs(self.merged.net - self.full.net)))


def normalize_edge_policy(edge_policy: str) -> int:
  policy = str(edge_policy).lower().replace(" ", "_").replace("-", "_")
  if policy in LEFT_CLOSED_POLICIES:
    return 0
  if policy in RIGHT_CLOSED_POLICIES:
    return 1
  raise QuotaReconciliationError(
    f"Unknown edge_policy={edge_policy!r}; use left_closed or right_closed."
  )


def as_1d_array(value: Any, *, name: str, dtype: Any = None) -> np.ndarray:
  try:
    array = np.asarray(value, dtype=dtype)
  except (TypeError, ValueError) as exc:
    raise QuotaReconciliationError(f"{name} must be array-like.") from exc
  if array.ndim != 1:
    array = array.reshape(-1)
  return array


def normalize_edges(
  boundaries: ArrayLike | None, num_buckets: int | None
) -> np.ndarray | None:
  if boundaries is None:
    return None
  edges = as_1d_array(boundaries, name="boundaries", dtype=np.float64)
  if edges.size < 2 or not np.all(np.isfinite(edges)):
    raise QuotaReconciliationError("boundaries need at least two finite edges.")
  if np.any(np.diff(edges) <= 0.0):
    raise QuotaReconciliationError("boundaries must be strictly increasing.")
  if num_buckets is not None and int(num_buckets) != edges.size - 1:
    raise QuotaReconciliationError("num_buckets does not match boundaries.")
  return edges


def check_same_length(
  left: np.ndarray, right: np.ndarray, left_name: str, right_name: str
) -> None:
  if left.shape[0] != right.shape[0]:
    raise QuotaReconciliationError(
      f"{left_name} and {right_name} must have the same length."
    )


def chunk_bounds(size: int, shard_count: int) -> list[tuple[int, int]]:
  if shard_count < 1:
    raise QuotaReconciliationError("shard_count must be positive.")
  if size == 0:
    return [(0, 0) for _ in range(shard_count)]
  return [
    (i * size // shard_count, (i + 1) * size // shard_count)
    for i in range(shard_count)
  ]


def split_samples(
  samples: Any, shard_count: int = DEFAULT_SHARD_COUNT
) -> list[Any]:
  """Split ordered samples into balanced contiguous non-overlapping shards."""
  if isinstance(samples, (np.ndarray, Sequence)) and not isinstance(
    samples, (str, bytes)
  ):
    return [
      samples[start:end]
      for start, end in chunk_bounds(len(samples), shard_count)
    ]
  materialized = list(samples)
  return [
    materialized[start:end]
    for start, end in chunk_bounds(len(materialized), shard_count)
  ]


split_into_seven = split_samples


def assign_boundary_buckets(
  positions: np.ndarray, edges: np.ndarray, policy_code: int
) -> np.ndarray:
  count = edges.size - 1
  finite = np.isfinite(positions)
  safe = np.where(finite, positions, edges[0])
  if policy_code == 0:
    indices = np.searchsorted(edges, safe, side="right") - 1
    indices = np.where(safe == edges[-1], count - 1, indices)
  else:
    indices = np.searchsorted(edges, safe, side="left") - 1
    indices = np.where(safe == edges[0], 0, indices)
  outside = (~finite) | (safe < edges[0]) | (safe > edges[-1])
  return np.where(outside, -1, indices).astype(np.int64)


def assign_id_buckets(bucket_ids: np.ndarray, count: int) -> np.ndarray:
  indices = bucket_ids.astype(np.int64, copy=False)
  invalid = (indices < -1) | (indices >= count)
  return np.where(invalid, -1, indices).astype(np.int64)


def fsum_groups(
  indices: np.ndarray, values: np.ndarray, count: int
) -> np.ndarray:
  result = np.zeros(count, dtype=np.float64)
  if indices.size == 0:
    return result
  order = np.argsort(indices, kind="stable")
  sorted_indices = indices[order]
  sorted_values = values[order]
  changes = np.flatnonzero(np.diff(sorted_indices)) + 1
  starts = np.r_[0, changes]
  ends = np.r_[changes, indices.size]
  for start, end in zip(starts, ends, strict=True):
    bucket = int(sorted_indices[start])
    if 0 <= bucket < count:
      result[bucket] = math.fsum(sorted_values[start:end].tolist())
  return result


def status_array(net: np.ndarray, valid_count: np.ndarray) -> np.ndarray:
  status = np.full(net.shape[0], BucketStatus.EMPTY.value, dtype=object)
  settled = valid_count > 0
  status[settled] = BucketStatus.SETTLED.value
  status[settled & (net == 0.0)] = BucketStatus.ZERO_SETTLED.value
  return status


def build_report(
  *,
  net: np.ndarray,
  valid_count: np.ndarray,
  sample_count: np.ndarray,
  positive_total: np.ndarray,
  negative_total: np.ndarray,
  edges: np.ndarray | None,
  outside_count: int,
  unlocatable_count: int,
  invalid_weight_count: int,
  method: str,
  edge_policy: str,
) -> BucketSettlement:
  net = np.asarray(net, dtype=np.float64).copy()
  net[net == 0.0] = 0.0
  valid_count = np.asarray(valid_count, dtype=np.int64).copy()
  sample_count = np.asarray(sample_count, dtype=np.int64).copy()
  return BucketSettlement(
    net=net,
    valid_count=valid_count,
    sample_count=sample_count,
    missing_count=np.maximum(sample_count - valid_count, 0),
    positive_total=np.asarray(positive_total, dtype=np.float64).copy(),
    negative_total=np.asarray(negative_total, dtype=np.float64).copy(),
    status=status_array(net, valid_count),
    edges=edges.copy() if edges is not None else None,
    outside_count=int(outside_count),
    unlocatable_count=int(unlocatable_count),
    invalid_weight_count=int(invalid_weight_count),
    method=method,
    edge_policy=edge_policy,
  )


def numpy_aggregate(
  *,
  weights: np.ndarray,
  valid_mask: np.ndarray,
  indices: np.ndarray,
  count: int,
  exact: bool,
  edges: np.ndarray | None,
  edge_policy: str,
  outside_count: int,
  unlocatable_count: int,
) -> BucketSettlement:
  assigned = indices >= 0
  effective_valid = valid_mask & np.isfinite(weights)
  assigned_indices = indices[assigned]
  sample_count = np.bincount(assigned_indices, minlength=count).astype(np.int64)
  valid_selection = assigned & effective_valid
  valid_indices = indices[valid_selection]
  valid_weights = weights[valid_selection].astype(np.float64, copy=False)
  valid_count = np.bincount(valid_indices, minlength=count).astype(np.int64)
  if exact:
    net = fsum_groups(valid_indices, valid_weights, count)
    pos_mask = valid_weights > 0
    neg_mask = valid_weights < 0
    positive = fsum_groups(
      valid_indices[pos_mask], valid_weights[pos_mask], count
    )
    negative = fsum_groups(
      valid_indices[neg_mask], valid_weights[neg_mask], count
    )
    method = "exact-math-fsum"
  else:
    net = np.bincount(
      valid_indices, weights=valid_weights, minlength=count
    ).astype(np.float64, copy=False)
    positive = np.bincount(
      valid_indices,
      weights=np.where(valid_weights > 0, valid_weights, 0),
      minlength=count,
    ).astype(np.float64, copy=False)
    negative = np.bincount(
      valid_indices,
      weights=np.where(valid_weights < 0, valid_weights, 0),
      minlength=count,
    ).astype(np.float64, copy=False)
    method = "numpy-bincount-float64"
  return build_report(
    net=net,
    valid_count=valid_count,
    sample_count=sample_count,
    positive_total=positive,
    negative_total=negative,
    edges=edges,
    outside_count=outside_count,
    unlocatable_count=unlocatable_count,
    invalid_weight_count=int(np.count_nonzero(assigned & ~effective_valid)),
    method=method,
    edge_policy=edge_policy,
  )


if jax is not None:

  def jax_segment_totals(
    indices: Any, weights: Any, valid_mask: Any, segments: int
  ) -> tuple[Any, ...]:
    effective = valid_mask & jnp.isfinite(weights)
    clean = jnp.where(effective, weights, 0.0)
    ones = jnp.ones(indices.shape[0], dtype=jnp.int64)
    net = jnp.zeros(segments, dtype=weights.dtype).at[indices].add(clean)
    valid_count = (
      jnp
      .zeros(segments, dtype=jnp.int64)
      .at[indices]
      .add(effective.astype(jnp.int64))
    )
    sample_count = jnp.zeros(segments, dtype=jnp.int64).at[indices].add(ones)
    positive = (
      jnp
      .zeros(segments, dtype=weights.dtype)
      .at[indices]
      .add(jnp.where(clean > 0, clean, 0))
    )
    negative = (
      jnp
      .zeros(segments, dtype=weights.dtype)
      .at[indices]
      .add(jnp.where(clean < 0, clean, 0))
    )
    return net, valid_count, sample_count, positive, negative

  @partial(jax.jit, static_argnames=("count", "policy_code"))
  def jax_boundary_totals(
    positions: Any,
    weights: Any,
    valid_mask: Any,
    edges: Any,
    count: int,
    policy_code: int,
  ) -> tuple[Any, ...]:
    finite = jnp.isfinite(positions)
    safe = jnp.where(finite, positions, edges[0])
    if policy_code == 0:
      indices = jnp.searchsorted(edges, safe, side="right") - 1
      indices = jnp.where(safe == edges[-1], count - 1, indices)
    else:
      indices = jnp.searchsorted(edges, safe, side="left") - 1
      indices = jnp.where(safe == edges[0], 0, indices)
    outside = (~finite) | (safe < edges[0]) | (safe > edges[-1])
    indices = jnp.where(outside, count, indices)
    return jax_segment_totals(indices, weights, valid_mask, count + 1)

  @partial(jax.jit, static_argnames=("count",))
  def jax_id_totals(
    ids: Any, weights: Any, valid_mask: Any, count: int
  ) -> tuple[Any, ...]:
    indices = ids.astype(jnp.int64)
    invalid = (indices < -1) | (indices >= count)
    return jax_segment_totals(
      jnp.where(invalid, count, indices), weights, valid_mask, count + 1
    )


def jax_aggregate(
  *,
  weights: np.ndarray,
  valid_mask: np.ndarray,
  indices: np.ndarray,
  count: int,
  edges: np.ndarray | None,
  positions: np.ndarray | None,
  policy_code: int,
  edge_policy: str,
  outside_count: int,
  unlocatable_count: int,
) -> BucketSettlement:
  if jax is None:
    raise QuotaReconciliationError("backend='jax' requires JAX.")
  with jax.enable_x64():
    weights_jax = jnp.asarray(weights, dtype=jnp.float64)
    valid_jax = jnp.asarray(valid_mask, dtype=jnp.bool_)
    if edges is not None:
      if positions is None:
        raise QuotaReconciliationError(
          "Boundary JAX aggregation needs positions."
        )
      totals = jax_boundary_totals(
        jnp.asarray(positions, dtype=jnp.float64),
        weights_jax,
        valid_jax,
        jnp.asarray(edges, dtype=jnp.float64),
        count,
        policy_code,
      )
    else:
      totals = jax_id_totals(
        jnp.asarray(indices, dtype=jnp.int64), weights_jax, valid_jax, count
      )
    net, valid_count, sample_count, positive, negative = map(np.asarray, totals)
  extra_outside = int(sample_count[count])
  return build_report(
    net=net[:count],
    valid_count=valid_count[:count],
    sample_count=sample_count[:count],
    positive_total=positive[:count],
    negative_total=negative[:count],
    edges=edges,
    outside_count=outside_count or extra_outside,
    unlocatable_count=unlocatable_count or extra_outside,
    invalid_weight_count=int(
      np.count_nonzero((indices >= 0) & (~valid_mask | ~np.isfinite(weights)))
    ),
    method="jax-jit-float64",
    edge_policy=edge_policy,
  )


def reconcile_quota_weights(
  weights: ArrayLike,
  *,
  bucket_ids: ArrayLike | None = None,
  positions: ArrayLike | None = None,
  boundaries: ArrayLike | None = None,
  num_buckets: int | None = None,
  valid: ArrayLike | None = None,
  edge_policy: str = "left_closed",
  backend: str = "exact",
) -> BucketSettlement:
  """Aggregate signed weights into fixed buckets with validity status."""
  weights_array = as_1d_array(weights, name="weights", dtype=np.float64)
  size = weights_array.shape[0]
  if valid is None:
    valid_mask = np.ones(size, dtype=bool)
  else:
    valid_mask = as_1d_array(valid, name="valid", dtype=bool)
    check_same_length(weights_array, valid_mask, "weights", "valid")

  policy_code = normalize_edge_policy(edge_policy)
  edges = normalize_edges(boundaries, num_buckets)

  if bucket_ids is not None:
    if positions is not None or boundaries is not None:
      raise QuotaReconciliationError("Use bucket_ids or positions+boundaries.")
    ids = as_1d_array(bucket_ids, name="bucket_ids", dtype=np.int64)
    check_same_length(weights_array, ids, "weights", "bucket_ids")
    if num_buckets is None:
      nonnegative = ids[ids >= 0]
      if nonnegative.size == 0:
        raise QuotaReconciliationError(
          "num_buckets is required for invalid ids."
        )
    count = (
      int(num_buckets)
      if num_buckets is not None
      else int(nonnegative.max()) + 1
    )
    if count < 1:
      raise QuotaReconciliationError("num_buckets must be positive.")
    indices = assign_id_buckets(ids, count)
    edge_policy_label = "explicit-ids"
    outside = unlocatable = int(np.count_nonzero(indices < 0))
    boundary_edges = None
    positions_array = None
  else:
    if positions is None:
      raise QuotaReconciliationError(
        "Provide bucket_ids or positions+boundaries."
      )
    positions_array = as_1d_array(positions, name="positions", dtype=np.float64)
    check_same_length(weights_array, positions_array, "weights", "positions")
    if edges is None:
      raise QuotaReconciliationError(
        "Position assignment requires fixed boundaries."
      )
    count = edges.size - 1
    indices = assign_boundary_buckets(positions_array, edges, policy_code)
    edge_policy_label = POLICY_NAMES[policy_code]
    finite_position = np.isfinite(positions_array)
    outside = int(
      np.count_nonzero(
        finite_position
        & ((positions_array < edges[0]) | (positions_array > edges[-1]))
      )
    )
    unlocatable = int(np.count_nonzero(~finite_position))
    boundary_edges = edges

  backend_name = str(backend).lower()
  if backend_name in {"exact", "fsum", "math_fsum"}:
    return numpy_aggregate(
      weights=weights_array,
      valid_mask=valid_mask,
      indices=indices,
      count=count,
      exact=True,
      edges=boundary_edges,
      edge_policy=edge_policy_label,
      outside_count=outside,
      unlocatable_count=unlocatable,
    )
  if backend_name in {"numpy", "fast", "bincount"}:
    return numpy_aggregate(
      weights=weights_array,
      valid_mask=valid_mask,
      indices=indices,
      count=count,
      exact=False,
      edges=boundary_edges,
      edge_policy=edge_policy_label,
      outside_count=outside,
      unlocatable_count=unlocatable,
    )
  if backend_name in {"jax", "jax_jit", "jit"}:
    return jax_aggregate(
      weights=weights_array,
      valid_mask=valid_mask,
      indices=indices,
      count=count,
      edges=boundary_edges,
      positions=positions_array,
      policy_code=policy_code,
      edge_policy=edge_policy_label,
      outside_count=outside,
      unlocatable_count=unlocatable,
    )
  raise QuotaReconciliationError(f"Unknown backend={backend!r}.")


aggregate_quota_weights = reconcile_quota_weights


def merge_settlements(reports: Sequence[BucketSettlement]) -> BucketSettlement:
  """Merge independent reports using exact per-bucket summation."""
  report_list = list(reports)
  if not report_list:
    raise QuotaReconciliationError("At least one report is required.")
  first = report_list[0]
  count = first.num_buckets
  for report in report_list[1:]:
    if report.num_buckets != count:
      raise QuotaReconciliationError("Reports have different bucket counts.")
    if (first.edges is None) != (report.edges is None):
      raise QuotaReconciliationError("Reports mix edge and explicit-id modes.")
    if first.edges is not None and not np.array_equal(
      first.edges, report.edges
    ):
      raise QuotaReconciliationError("Reports use different boundaries.")

  def merged_vector(key: str) -> np.ndarray:
    if key in {"net", "positive_total", "negative_total"}:
      return np.asarray([
        math.fsum(float(getattr(r, key)[b]) for r in report_list)
        for b in range(count)
      ])
    return np.sum(np.stack([getattr(r, key) for r in report_list]), axis=0)

  return build_report(
    net=merged_vector("net"),
    valid_count=merged_vector("valid_count"),
    sample_count=merged_vector("sample_count"),
    positive_total=merged_vector("positive_total"),
    negative_total=merged_vector("negative_total"),
    edges=first.edges,
    outside_count=sum(r.outside_count for r in report_list),
    unlocatable_count=sum(r.unlocatable_count for r in report_list),
    invalid_weight_count=sum(r.invalid_weight_count for r in report_list),
    method="merged-exact-fsum",
    edge_policy=first.edge_policy,
  )


merge_bucket_reports = merge_settlements


def reconcile_split_arrays(
  weights: ArrayLike,
  *,
  positions: ArrayLike | None = None,
  bucket_ids: ArrayLike | None = None,
  boundaries: ArrayLike | None = None,
  num_buckets: int | None = None,
  valid: ArrayLike | None = None,
  shard_count: int = DEFAULT_SHARD_COUNT,
  edge_policy: str = "left_closed",
  backend: str = "exact",
) -> SplitReconciliation:
  """Split aligned arrays into shards, reconcile each, and merge reports."""
  weights_array = as_1d_array(weights, name="weights", dtype=np.float64)
  size = weights_array.shape[0]
  positions_array = (
    None
    if positions is None
    else as_1d_array(positions, name="positions", dtype=np.float64)
  )
  ids_array = (
    None
    if bucket_ids is None
    else as_1d_array(bucket_ids, name="bucket_ids", dtype=np.int64)
  )
  valid_array = (
    None if valid is None else as_1d_array(valid, name="valid", dtype=bool)
  )
  for name, array in (
    ("positions", positions_array),
    ("bucket_ids", ids_array),
    ("valid", valid_array),
  ):
    if array is not None:
      check_same_length(weights_array, array, "weights", name)

  reports = []
  for start, end in chunk_bounds(size, shard_count):
    kwargs: dict[str, Any] = {
      "boundaries": boundaries,
      "num_buckets": num_buckets,
      "edge_policy": edge_policy,
      "backend": backend,
    }
    if positions_array is not None:
      kwargs["positions"] = positions_array[start:end]
    if ids_array is not None:
      kwargs["bucket_ids"] = ids_array[start:end]
    if valid_array is not None:
      kwargs["valid"] = valid_array[start:end]
    reports.append(reconcile_quota_weights(weights_array[start:end], **kwargs))
  merged = merge_settlements(reports)
  full = reconcile_quota_weights(
    weights_array,
    positions=positions_array,
    bucket_ids=ids_array,
    boundaries=boundaries,
    num_buckets=num_buckets,
    valid=valid_array,
    edge_policy=edge_policy,
    backend=backend,
  )
  return SplitReconciliation(full, reports, merged, shard_count)


def record_value(record: Any, names: Sequence[str]) -> Any:
  if isinstance(record, QuotaRecord):
    for name in names:
      if name == "weight":
        return record.weight
      if (
        name in {"position", "coordinate", "x", "key"}
        and record.position is not None
      ):
        return record.position
      if (
        name in {"bucket_id", "bucket", "segment", "id"}
        and record.bucket_id is not None
      ):
        return record.bucket_id
      if name == "valid":
        return record.valid
    return None
  if isinstance(record, Mapping):
    aliases = {
      "weight": ("weight", "weights", "amount", "value"),
      "position": ("position", "coordinate", "x", "key", "edge_value"),
      "bucket_id": (
        "bucket_id",
        "bucket",
        "bucket_index",
        "segment",
        "segment_id",
      ),
      "valid": ("valid", "is_valid", "effective", "ok"),
    }
    for name in names:
      if name in record:
        return record[name]
      for candidate in aliases.get(name, ()):
        if candidate in record:
          return record[candidate]
    return None
  if isinstance(record, (tuple, list)):
    if len(record) == 2:
      name_set = set(names)
      if name_set & {"valid", "is_valid", "effective", "ok"}:
        return None
      if name_set & {"weight", "weights", "amount", "value"}:
        return record[1]
      return record[0]
    return record
  for name in names:
    if hasattr(record, name):
      return getattr(record, name)
  return None


def reconcile_records(
  records: Sequence[Any],
  *,
  boundaries: ArrayLike | None = None,
  num_buckets: int | None = None,
  edge_policy: str = "left_closed",
  backend: str = "exact",
  weight_field: str = "weight",
  position_field: str = "position",
  bucket_field: str = "bucket_id",
  valid_field: str = "valid",
) -> BucketSettlement:
  """Aggregate mappings, QuotaRecord objects, or (key, weight) pairs."""
  weights, positions, ids, valid = [], [], [], []
  use_positions = boundaries is not None
  for record in records:
    weight = record_value(
      record, (weight_field, "weight", "weights", "amount", "value")
    )
    weights.append(np.nan if weight is None else float(weight))
    flag = record_value(record, (valid_field, "valid", "is_valid", "effective"))
    valid.append(True if flag is None else bool(flag))
    if use_positions:
      coordinate = record_value(
        record, (position_field, "position", "coordinate", "x", "key")
      )
      positions.append(np.nan if coordinate is None else float(coordinate))
    else:
      bucket_id = record_value(
        record, (bucket_field, "bucket_id", "bucket", "bucket_index", "segment")
      )
      ids.append(-1 if bucket_id is None else int(bucket_id))
  kwargs: dict[str, Any] = {
    "num_buckets": num_buckets,
    "edge_policy": edge_policy,
    "backend": backend,
    "valid": np.asarray(valid, dtype=bool),
  }
  if use_positions:
    kwargs["positions"] = np.asarray(positions, dtype=np.float64)
    kwargs["boundaries"] = boundaries
  else:
    kwargs["bucket_ids"] = np.asarray(ids, dtype=np.int64)
  return reconcile_quota_weights(
    np.asarray(weights, dtype=np.float64), **kwargs
  )


def reconcile_seven_shards(
  records_or_weights: Any,
  *args: Any,
  shard_count: int = DEFAULT_SHARD_COUNT,
  **kwargs: Any,
) -> SplitReconciliation:
  """Split records or aligned arrays into seven independent reconciliations."""
  if isinstance(records_or_weights, np.ndarray) or "weights" in kwargs:
    return reconcile_split_arrays(
      records_or_weights, *args, shard_count=shard_count, **kwargs
    )
  shards = split_samples(records_or_weights, shard_count)
  reports = [reconcile_records(shard, *args, **kwargs) for shard in shards]
  return SplitReconciliation(
    full=reconcile_records(records_or_weights, *args, **kwargs),
    shard_reports=reports,
    merged=merge_settlements(reports),
    shard_count=shard_count,
  )


class QuotaWeightLedger:
  """Fixed-size streaming accumulator; it never stores sample records."""

  def __init__(
    self,
    *,
    boundaries: ArrayLike | None = None,
    num_buckets: int | None = None,
    edge_policy: str = "left_closed",
  ) -> None:
    self.edges = normalize_edges(boundaries, num_buckets)
    self.requested_policy = edge_policy
    if self.edges is not None:
      self.count = self.edges.size - 1
      self.edge_policy = POLICY_NAMES[normalize_edge_policy(edge_policy)]
    else:
      if num_buckets is None:
        raise QuotaReconciliationError(
          "Ledger needs boundaries or num_buckets."
        )
      self.count = int(num_buckets)
      self.edge_policy = "explicit-ids"
    self.net = np.zeros(self.count, dtype=np.float64)
    self.valid_count = np.zeros(self.count, dtype=np.int64)
    self.sample_count = np.zeros(self.count, dtype=np.int64)
    self.positive_total = np.zeros(self.count, dtype=np.float64)
    self.negative_total = np.zeros(self.count, dtype=np.float64)
    self.outside_count = 0
    self.unlocatable_count = 0
    self.invalid_weight_count = 0
    self.update_count = 0

  def update(
    self,
    weights: ArrayLike,
    *,
    positions: ArrayLike | None = None,
    bucket_ids: ArrayLike | None = None,
    valid: ArrayLike | None = None,
    backend: str = "numpy",
  ) -> QuotaWeightLedger:
    report = reconcile_quota_weights(
      weights,
      positions=positions,
      bucket_ids=bucket_ids,
      boundaries=self.edges,
      num_buckets=self.count if self.edges is None else None,
      valid=valid,
      edge_policy=self.requested_policy,
      backend=backend,
    )
    self.net += report.net
    self.valid_count += report.valid_count
    self.sample_count += report.sample_count
    self.positive_total += report.positive_total
    self.negative_total += report.negative_total
    self.outside_count += report.outside_count
    self.unlocatable_count += report.unlocatable_count
    self.invalid_weight_count += report.invalid_weight_count
    self.update_count += 1
    return self

  def report(self) -> BucketSettlement:
    return build_report(
      net=self.net,
      valid_count=self.valid_count,
      sample_count=self.sample_count,
      positive_total=self.positive_total,
      negative_total=self.negative_total,
      edges=self.edges,
      outside_count=self.outside_count,
      unlocatable_count=self.unlocatable_count,
      invalid_weight_count=self.invalid_weight_count,
      method="streaming-fixed-state-float64",
      edge_policy=self.edge_policy,
    )

  def merge(self, other: QuotaWeightLedger) -> QuotaWeightLedger:
    if self.count != other.count:
      raise QuotaReconciliationError(
        "Cannot merge ledgers with different sizes."
      )
    merged = QuotaWeightLedger(
      boundaries=self.edges,
      num_buckets=self.count if self.edges is None else None,
      edge_policy=self.requested_policy,
    )
    for name in ("net", "positive_total", "negative_total"):
      setattr(merged, name, getattr(self, name) + getattr(other, name))
    for name in ("valid_count", "sample_count"):
      setattr(merged, name, getattr(self, name) + getattr(other, name))
    merged.outside_count = self.outside_count + other.outside_count
    merged.unlocatable_count = self.unlocatable_count + other.unlocatable_count
    merged.invalid_weight_count = (
      self.invalid_weight_count + other.invalid_weight_count
    )
    merged.update_count = self.update_count + other.update_count
    return merged


QuotaWeightAggregator = QuotaWeightLedger


BucketReconciler = QuotaWeightLedger
settle_quota_weights = reconcile_quota_weights
reconcile_quota_weight = reconcile_quota_weights
aggregate_bucket_weights = reconcile_quota_weights
merge_bucket_settlements = merge_settlements
