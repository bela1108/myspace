# Copyright 2026 The JAX Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

from typing import NamedTuple

import numpy as np

from jax._src import api
from jax._src import core
from jax._src import dtypes
from jax._src.lax import control_flow
from jax._src.lax import lax
from jax._src.lax import slicing as lax_slicing
from jax._src.typing import Array, ArrayLike, DTypeLike
import jax.numpy as jnp


class PairwiseCovarianceResult(NamedTuple):
  covariance: Array
  valid: Array
  support: Array


class PairwiseCovarianceStats(NamedTuple):
  support: Array
  weight_sum: Array
  x_sum: Array
  y_sum: Array
  xy_sum: Array


class PairwiseCovarianceAccumulator:
  """Mergeable sufficient statistics for pairwise-complete covariance."""

  def __init__(self, stats: PairwiseCovarianceStats):
    self.stats = stats

  @classmethod
  def from_data(
      cls,
      data: ArrayLike,
      mask: ArrayLike | None = None,
      weights: ArrayLike | None = None,
      *,
      rowvar: bool = True,
      dtype: DTypeLike | None = None,
  ) -> PairwiseCovarianceAccumulator:
    return cls(pairwise_covariance_stats(data, mask, weights,
                                         rowvar=rowvar, dtype=dtype))

  def merge(
      self, other: PairwiseCovarianceAccumulator
  ) -> PairwiseCovarianceAccumulator:
    return PairwiseCovarianceAccumulator(
        merge_pairwise_covariance_stats(self.stats, other.stats))

  def finalize(self, ddof: int = 1) -> PairwiseCovarianceResult:
    return finalize_pairwise_covariance_stats(self.stats, ddof=ddof)


def _as_variables(
    data: ArrayLike, mask: ArrayLike | None, weights: ArrayLike | None,
    rowvar: bool, dtype: DTypeLike | None) -> tuple[Array, Array, Array | None]:
  values = jnp.asarray(data)
  if values.ndim != 2:
    raise ValueError("pairwise covariance expects a two-dimensional data array")
  if not rowvar:
    values = values.T
  if mask is not None:
    mask = jnp.asarray(mask)
    if mask.ndim != 2:
      raise ValueError("mask must have the same shape as the input data")
    if not rowvar:
      mask = mask.T

  fallback_dtype = np.float32 if dtype is None else dtype
  result_dtype = jnp.result_type(values.dtype, fallback_dtype)
  if not jnp.issubdtype(result_dtype, np.inexact):
    raise ValueError("pairwise covariance requires a float or complex dtype")
  if values.dtype != result_dtype:
    values = values.astype(result_dtype)

  if mask is None:
    valid = jnp.isfinite(values)
  else:
    if mask.shape != values.shape:
      raise ValueError("mask must have the same shape as the input data")
    valid = mask.astype(bool) & jnp.isfinite(values)

  if weights is None:
    sample_weights = None
  else:
    sample_weights = jnp.asarray(weights)
    if sample_weights.ndim != 1 or sample_weights.shape[0] != values.shape[1]:
      raise ValueError("weights must have one entry per observation")
    sample_weights = jnp.maximum(sample_weights, 0).astype(
        result_dtype, copy=False)

  return values, valid, sample_weights


def _stats_from_chunk(values: Array, valid: Array,
                      weights: Array | None) -> PairwiseCovarianceStats:
  variable_count, _ = values.shape
  safe_values = jnp.where(valid, values, 0)
  valid_float = valid.astype(dtypes.to_floating_dtype(values.dtype))
  pair_weight = lax.dot(valid_float, valid_float.T)
  pair_valid_count = pair_weight.round().astype(jnp.int32)

  if weights is None:
    support = pair_valid_count
    weight_sum = pair_weight
    x_sum = lax.dot(safe_values, valid_float.T)
    y_sum = x_sum.T
    xy_sum = lax.dot(safe_values, safe_values.conj().T)
  else:
    weighted_valid = valid_float * weights[None, :]
    weight_sum = lax.dot(weighted_valid, valid_float.T)
    support = pair_valid_count
    weighted_values = safe_values * weights[None, :]
    x_sum = lax.dot(weighted_values, valid_float.T)
    y_sum = x_sum.T
    xy_sum = lax.dot(weighted_values, safe_values.conj().T)
  return PairwiseCovarianceStats(
      support=support,
      weight_sum=weight_sum,
      x_sum=x_sum,
      y_sum=y_sum,
      xy_sum=xy_sum,
  )


def _full_valid_stats(
    values: Array, weights: Array | None) -> PairwiseCovarianceStats:
  variable_count, observation_count = values.shape
  if weights is None:
    variable_sum = values.sum(axis=1, dtype=values.dtype)
    support = jnp.full((variable_count, variable_count), observation_count,
                       dtype=jnp.int32)
    weight_sum = support.astype(values.dtype)
    xy_sum = lax.dot(values, values.conj().T, precision=lax.Precision.HIGHEST)
  else:
    weighted_values = values * weights[None, :]
    variable_sum = weighted_values.sum(axis=1, dtype=values.dtype)
    weight_total = weights.sum(dtype=values.dtype)
    support = jnp.full((variable_count, variable_count), observation_count,
                       dtype=jnp.int32)
    weight_sum = jnp.full((variable_count, variable_count), weight_total,
                          dtype=values.dtype)
    xy_sum = lax.dot(weighted_values, values.conj().T,
                     precision=lax.Precision.HIGHEST)

  x_sum = jnp.broadcast_to(variable_sum[:, None],
                           (variable_count, variable_count))
  y_sum = jnp.broadcast_to(variable_sum[None, :],
                           (variable_count, variable_count))
  return PairwiseCovarianceStats(
      support=support,
      weight_sum=weight_sum,
      x_sum=x_sum,
      y_sum=y_sum,
      xy_sum=xy_sum,
  )


def pairwise_covariance_stats(
    data: ArrayLike,
    mask: ArrayLike | None = None,
    weights: ArrayLike | None = None,
    *,
    rowvar: bool = True,
    chunk_size: int | None = None,
    dtype: DTypeLike | None = None,
) -> PairwiseCovarianceStats:
  values, valid, weights = _as_variables(data, mask, weights, rowvar, dtype)
  variable_count, observation_count = values.shape

  if observation_count == 0:
    stat_dtype = values.dtype
    return PairwiseCovarianceStats(
        support=jnp.zeros((variable_count, variable_count), dtype=jnp.int32),
        weight_sum=jnp.zeros(
            (variable_count, variable_count), dtype=stat_dtype),
        x_sum=jnp.zeros((variable_count, variable_count), dtype=stat_dtype),
        y_sum=jnp.zeros((variable_count, variable_count), dtype=stat_dtype),
        xy_sum=jnp.zeros((variable_count, variable_count), dtype=stat_dtype),
    )

  if chunk_size is None:
    if core.is_concrete(valid) and bool(valid.all()):
      return _full_valid_stats(values, weights)
    return _stats_from_chunk(values, valid, weights)
  if chunk_size <= 0:
    raise ValueError("chunk_size must be positive")

  def body(
      index: int, state: PairwiseCovarianceStats
  ) -> PairwiseCovarianceStats:
    start = index * chunk_size
    chunk_values = lax_slicing.dynamic_slice(
        values, (0, start), (variable_count, chunk_size))
    chunk_valid = lax_slicing.dynamic_slice(
        valid, (0, start), (variable_count, chunk_size))
    chunk_weights = None if weights is None else lax_slicing.dynamic_slice(
        weights, (start,), (chunk_size,))
    chunk_stats = _stats_from_chunk(chunk_values, chunk_valid, chunk_weights)
    return merge_pairwise_covariance_stats(state, chunk_stats)

  full_chunk_count = observation_count // chunk_size
  initial = _empty_stats(variable_count, values.dtype)
  chunked = control_flow.fori_loop(0, full_chunk_count, body, initial)
  tail_start = full_chunk_count * chunk_size

  def with_tail() -> PairwiseCovarianceStats:
    tail_values = lax_slicing.dynamic_slice(
        values, (0, tail_start),
        (variable_count, observation_count - tail_start))
    tail_valid = lax_slicing.dynamic_slice(
        valid, (0, tail_start),
        (variable_count, observation_count - tail_start))
    tail_weights = None if weights is None else lax_slicing.dynamic_slice(
        weights, (tail_start,), (observation_count - tail_start,))
    return merge_pairwise_covariance_stats(
        chunked, _stats_from_chunk(tail_values, tail_valid, tail_weights))

  return control_flow.cond(
      observation_count > tail_start, with_tail, lambda: chunked)


def _empty_stats(
    variable_count: int, dtype: DTypeLike) -> PairwiseCovarianceStats:
  return PairwiseCovarianceStats(
      support=jnp.zeros((variable_count, variable_count), dtype=jnp.int32),
      weight_sum=jnp.zeros((variable_count, variable_count), dtype=dtype),
      x_sum=jnp.zeros((variable_count, variable_count), dtype=dtype),
      y_sum=jnp.zeros((variable_count, variable_count), dtype=dtype),
      xy_sum=jnp.zeros((variable_count, variable_count), dtype=dtype),
  )


def merge_pairwise_covariance_stats(
    left: PairwiseCovarianceStats,
    right: PairwiseCovarianceStats,
) -> PairwiseCovarianceStats:
  support = left.support + right.support
  weight_sum = left.weight_sum + right.weight_sum
  x_sum = left.x_sum + right.x_sum
  y_sum = left.y_sum + right.y_sum
  xy_sum = left.xy_sum + right.xy_sum
  return PairwiseCovarianceStats(support, weight_sum, x_sum, y_sum, xy_sum)


def finalize_pairwise_covariance_stats(
    stats: PairwiseCovarianceStats,
    ddof: int = 1) -> PairwiseCovarianceResult:
  if ddof < 0:
    raise ValueError("ddof must be non-negative")

  support = stats.support
  weight_sum = stats.weight_sum
  means_are_defined = weight_sum > 0
  denominator = weight_sum - ddof
  valid = means_are_defined & (denominator > 0)

  safe_weight_sum = jnp.where(means_are_defined, weight_sum, 1)
  centered_xy = (
      stats.xy_sum - stats.x_sum * stats.y_sum.conj() / safe_weight_sum)
  safe_denominator = jnp.where(valid, denominator, 1)
  covariance = jnp.where(valid, centered_xy / safe_denominator, 0)
  return PairwiseCovarianceResult(covariance, valid, support)


def _pairwise_covariance_impl(
    data: ArrayLike,
    mask: ArrayLike | None = None,
    weights: ArrayLike | None = None,
    *,
    rowvar: bool = True,
    chunk_size: int | None = None,
    ddof: int = 1,
    dtype: DTypeLike | None = None,
) -> PairwiseCovarianceResult:
  stats = pairwise_covariance_stats(
      data, mask, weights, rowvar=rowvar, chunk_size=chunk_size, dtype=dtype)
  return finalize_pairwise_covariance_stats(stats, ddof=ddof)


def _full_valid_covariance(
    data: ArrayLike,
    weights: ArrayLike | None,
    *,
    rowvar: bool,
    ddof: int,
    dtype: DTypeLike | None,
) -> PairwiseCovarianceResult:
  values, _, sample_weights = _as_variables(data, None, weights, rowvar, dtype)
  variable_count, observation_count = values.shape
  support = jnp.full((variable_count, variable_count), observation_count,
                     dtype=jnp.int32)

  if sample_weights is None:
    denominator = observation_count - ddof
    valid = jnp.full(
        (variable_count, variable_count), denominator > 0, dtype=bool)
    safe_denominator = jnp.maximum(denominator, 1)
    variable_sum = values.sum(axis=1, keepdims=True)
    covariance = (
        lax.dot(values, values.conj().T)
        - variable_sum * variable_sum.conj().T / observation_count
    ) / safe_denominator
  else:
    weight_total = sample_weights.sum(dtype=values.dtype)
    denominator = weight_total - ddof
    valid = jnp.full(
        (variable_count, variable_count), denominator > 0, dtype=bool)
    safe_denominator = jnp.maximum(denominator, 1)
    weighted_values = values * sample_weights[None, :]
    means = weighted_values.sum(axis=1, keepdims=True) / weight_total
    centered = values - means
    weighted_centered = centered * sample_weights[None, :]
    covariance = lax.dot(
        weighted_centered, centered.conj().T) / safe_denominator

  covariance = jnp.where(valid, covariance, 0)
  return PairwiseCovarianceResult(covariance, valid, support)


def _pairwise_covariance_jit(
    data: ArrayLike,
    mask: ArrayLike | None,
    weights: ArrayLike | None,
    *,
    rowvar: bool,
    chunk_size: int | None,
    ddof: int,
    dtype: DTypeLike | None,
) -> PairwiseCovarianceResult:
  return _pairwise_covariance_impl(
      data, mask, weights,
      rowvar=rowvar, chunk_size=chunk_size, ddof=ddof, dtype=dtype)


def _full_valid_covariance_jit(
    data: ArrayLike,
    weights: ArrayLike | None,
    *,
    rowvar: bool,
    ddof: int,
    dtype: DTypeLike | None,
) -> PairwiseCovarianceResult:
  return _full_valid_covariance(
      data, weights, rowvar=rowvar, ddof=ddof, dtype=dtype)


_pairwise_covariance_jit = api.jit(
    _pairwise_covariance_jit,
    static_argnames=("rowvar", "chunk_size", "ddof", "dtype"))
_full_valid_covariance_jit = api.jit(
    _full_valid_covariance_jit,
    static_argnames=("rowvar", "ddof", "dtype"))


def pairwise_covariance(
    data: ArrayLike,
    mask: ArrayLike | None = None,
    weights: ArrayLike | None = None,
    *,
    rowvar: bool = True,
    chunk_size: int | None = None,
    ddof: int = 1,
    dtype: DTypeLike | None = None,
) -> PairwiseCovarianceResult:
  if mask is None and chunk_size is None and core.is_concrete(data):
    values = jnp.asarray(data)
    if values.ndim == 2 and bool(jnp.isfinite(values).all()):
      return _full_valid_covariance_jit(
          data, weights, rowvar=rowvar, ddof=ddof, dtype=dtype)
  return _pairwise_covariance_jit(
      data, mask, weights,
      rowvar=rowvar, chunk_size=chunk_size, ddof=ddof, dtype=dtype)
