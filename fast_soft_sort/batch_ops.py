# Copyright 2026 Google LLC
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

"""Memory-bounded batched L2 soft ranking.

The historical SoftRank operator in numpy_ops is one-dimensional and the
PyTorch wrapper maps a Python loop over rows.  This module keeps the same L2
soft-ranking convention while executing the sort, PAV projection, and reverse
product in a compiled row-wise kernel.  The kernel never materializes a
batch-by-width temporary workspace: every row uses only length-width scratch.

The public batch entry points preserve the logical order of the supplied
array, including negative-stride and otherwise non-contiguous views.  Optional
row identifiers and chunked execution make sharded calls and reassembly explicit.
"""

from __future__ import annotations

from typing import Any, Optional, Sequence, Union

import numpy as np

from .numpy_ops import SoftRank, _check_direction, _check_regularization
from .third_party import isotonic

try:
  from numba import njit
except ImportError:  # pragma: no cover - Numba is a declared dependency.
  def njit(*args: Any, **kwargs: Any):
    if len(args) == 1 and callable(args[0]) and not kwargs:
      return args[0]

    def decorator(func):
      return func

    return decorator


_PARTITION_EPS = 1e-9
ArrayLike = Union[np.ndarray, Sequence[float], Sequence[Sequence[float]]]
IdLike = Union[np.ndarray, Sequence[Any]]


@njit
def _batch_soft_rank_l2_kernel(
    values,
    scale,
    ranks,
    grad_output,
    grads,
    compute_gradient,
):
  """Compute L2 soft ranks and optional VJP for every row.

    Values and ranks may be strided views.  The algorithm mirrors
    SoftRank -> Projection -> Isotonic for the default L2 regularizer, including
    the 1e-9 partition rule used by the VJP.
  """
  row_count = values.shape[0]
  width = values.shape[1]

  for row in range(row_count):
    scaled = np.empty(width, dtype=np.float64)
    for col in range(width):
      scaled[col] = values[row, col] * scale

    order = np.argsort(scaled)[::-1]
    sorted_values = np.empty(width, dtype=np.float64)
    pav_input = np.empty(width, dtype=np.float64)

    # The default weights are N, N-1, ..., 1 in descending sorted order.
    for pos in range(width):
      sorted_value = scaled[order[pos]]
      sorted_values[pos] = sorted_value
      pav_input[pos] = sorted_value - (width - pos)

    dual_solution = np.empty(width, dtype=np.float64)
    isotonic.isotonic_l2(pav_input, dual_solution)

    for pos in range(width):
      ranks[row, order[pos]] = sorted_values[pos] - dual_solution[pos]

    if compute_gradient:
      for pos in range(width):
        grads[row, order[pos]] = scale * grad_output[row, order[pos]]

      start = 0
      while start < width:
        end = start + 1
        while (end < width and
               abs(dual_solution[end] - dual_solution[end - 1]) <=
               _PARTITION_EPS):
          end += 1

        upstream_sum = 0.0
        for pos in range(start, end):
          upstream_sum += grad_output[row, order[pos]]
        block_mean = upstream_sum / (end - start)
        scale_block_mean = scale * block_mean

        for pos in range(start, end):
          grads[row, order[pos]] -= scale_block_mean

        start = end


class BatchSoftRankResult:
  """Ranks and optional gradients aligned with the input rows and IDs."""

  __slots__ = ("ranks", "grads", "ids")

  def __init__(
      self,
      ranks: np.ndarray,
      grads: Optional[np.ndarray],
      ids: Optional[np.ndarray],
  ):
    self.ranks = ranks
    self.grads = grads
    self.ids = ids

  def __array__(self, dtype=None):
    return np.asarray(self.ranks, dtype=dtype)

  def __getitem__(self, item):
    return self.ranks[item]

  def __iter__(self):
    return iter(self.ranks)

  def __len__(self):
    return len(self.ranks)

  @property
  def shape(self):
    return self.ranks.shape

  @property
  def by_id(self) -> dict[Any, np.ndarray]:
    """Return rank vectors keyed by the supplied row identifiers."""
    if self.ids is None:
      raise ValueError("Row identifiers were not provided.")
    if np.ndim(self.ids) == 0:
      return {self.ids: self.ranks}
    return {
        row_id: self.ranks[index]
        for index, row_id in enumerate(self.ids)
    }

  @property
  def grad_by_id(self) -> dict[Any, np.ndarray]:
    """Return gradient vectors keyed by the supplied row identifiers."""
    if self.ids is None:
      raise ValueError("Row identifiers were not provided.")
    if self.grads is None:
      raise ValueError("Gradient was not computed.")
    if np.ndim(self.ids) == 0:
      return {self.ids: self.grads}
    return {
        row_id: self.grads[index]
        for index, row_id in enumerate(self.ids)
    }

  def get_by_id(self, row_id: Any) -> np.ndarray:
    """Return one rank vector for row_id."""
    return self.by_id[row_id]

  def get_grad_by_id(self, row_id: Any) -> np.ndarray:
    """Return one gradient vector for row_id."""
    return self.grad_by_id[row_id]


def _as_batch(values: ArrayLike) -> tuple[np.ndarray, bool]:
  array = np.asarray(values)
  if array.ndim == 0:
    raise ValueError("'values' must be a 1D or 2D array, got a scalar.")
  if array.ndim == 1:
    return array[None, :], True
  if array.ndim != 2:
    raise ValueError(
        "'values' must be a 1D or 2D array but got shape %r." %
        (array.shape,))
  return array, False


def _as_ids(ids: Optional[IdLike], row_count: int) -> Optional[np.ndarray]:
  if ids is None:
    return None
  id_array = np.asarray(ids)
  if id_array.ndim != 1 or id_array.shape[0] != row_count:
    raise ValueError(
        "'ids' must have one identifier per input row; got %r for %d rows." %
        (id_array.shape, row_count))
  return id_array


def _reference_batch(
    values: np.ndarray,
    direction: str,
    regularization_strength: float,
    regularization: str,
    grad_output: Optional[np.ndarray],
) -> tuple[np.ndarray, Optional[np.ndarray]]:
  rank_rows = []
  gradient_rows = []
  compute_gradient = grad_output is not None

  for row_index, row in enumerate(values):
    operator = SoftRank(
        row,
        direction=direction,
        regularization_strength=regularization_strength,
        regularization=regularization,
    )
    rank_rows.append(np.asarray(operator.compute()))
    if compute_gradient:
      gradient_rows.append(
          np.asarray(operator.vjp(grad_output[row_index])))

  ranks = np.stack(rank_rows, axis=0)
  grads = np.stack(gradient_rows, axis=0) if compute_gradient else None
  return ranks, grads


def batch_soft_rank(
    values: ArrayLike,
    direction: str = "ASCENDING",
    regularization_strength: float = 1.0,
    regularization: str = "l2",
    grad_output: Optional[ArrayLike] = None,
    ids: Optional[IdLike] = None,
    chunk_size: Optional[int] = None,
    return_grad: bool = False,
) -> BatchSoftRankResult:
  """Compute soft ranks for many rows with bounded per-row work space.

  Args:
    values: A 2D array of shape (rows, width).  A 1D array is accepted and
      treated as one row.  Non-contiguous and reversed-stride views are read
      in their logical order and are never copied as a whole.
    direction: ASCENDING or DESCENDING using the same convention as
      numpy_ops.soft_rank.
    regularization_strength: L2 regularization strength (gamma).
    regularization: Only l2 uses the fused kernel.  kl and other dtypes fall
      back to the independent one-dimensional reference operator.
    grad_output: Optional upstream gradient with the same shape as values.
      When supplied, the returned result contains the VJP with respect to
      values.
    ids: Optional one-dimensional identifiers, one per input row.  The result
      keeps rows aligned with these IDs and also provides by_id.
    chunk_size: Optional number of rows per kernel call.  Chunking does not
      change results; it is intended for streaming callers and reassembly.
    return_grad: When true and grad_output is omitted, use an all-ones upstream
      gradient, matching the common gradient-sum benchmark.

  Returns:
    A BatchSoftRankResult.  Its ranks array is aligned with the input rows;
    grads is present when requested.
  """
  _check_direction(direction)
  _check_regularization(regularization)

  values, squeezed = _as_batch(values)
  id_array = _as_ids(ids, values.shape[0])

  if grad_output is not None:
    grad_output_array = np.asarray(grad_output)
    if squeezed and grad_output_array.ndim == 1:
      grad_output_array = grad_output_array[None, :]
    if grad_output_array.shape != values.shape:
      raise ValueError(
          "'grad_output' must have shape %r but got %r." %
          (values.shape, grad_output_array.shape))
    compute_gradient = True
  elif return_grad:
    grad_output_array = np.ones_like(values, dtype=np.float64)
    compute_gradient = True
  else:
    grad_output_array = None
    compute_gradient = False

  if chunk_size is None:
    chunk_size = values.shape[0]
  if not isinstance(chunk_size, (int, np.integer)) or chunk_size <= 0:
    raise ValueError("'chunk_size' must be a positive integer or None.")
  chunk_size = int(chunk_size)

  scale = (1.0 if direction == "ASCENDING" else -1.0) / float(
      regularization_strength)
  fast_path = (
      regularization == "l2" and values.dtype == np.float64 and
      (grad_output_array is None or grad_output_array.dtype == np.float64))

  if fast_path:
    ranks = np.empty(values.shape, dtype=np.float64)
    grads = (
        np.empty(values.shape, dtype=np.float64)
        if compute_gradient else None)

    for start in range(0, values.shape[0], chunk_size):
      end = min(start + chunk_size, values.shape[0])
      rank_chunk = ranks[start:end]
      if compute_gradient:
        gradient_chunk = grads[start:end]
        upstream_chunk = grad_output_array[start:end]
      else:
        gradient_chunk = rank_chunk
        upstream_chunk = rank_chunk

      _batch_soft_rank_l2_kernel(
          values[start:end],
          scale,
          rank_chunk,
          upstream_chunk,
          gradient_chunk,
          compute_gradient,
      )
  else:
    ranks = np.empty(values.shape, dtype=np.float64)
    grads = (
        np.empty(values.shape, dtype=np.float64)
        if compute_gradient else None)

    for start in range(0, values.shape[0], chunk_size):
      end = min(start + chunk_size, values.shape[0])
      chunk_ranks, chunk_grads = _reference_batch(
          values[start:end],
          direction,
          regularization_strength,
          regularization,
          grad_output_array[start:end] if compute_gradient else None,
      )
      ranks[start:end] = chunk_ranks
      if compute_gradient:
        grads[start:end] = chunk_grads

  if squeezed:
    ranks = ranks[0]
    if grads is not None:
      grads = grads[0]
    if id_array is not None:
      id_array = id_array[0]

  return BatchSoftRankResult(ranks, grads, id_array)


# Descriptive alias for callers that prefer the common operation name.
soft_rank_batch = batch_soft_rank


def merge_batch_results(
    results: Sequence[BatchSoftRankResult],
) -> BatchSoftRankResult:
  """Concatenate chunk results in chunk order.

  Each chunk result must use the same width and gradient setting.  Identifiers
  are concatenated as well; use BatchSoftRankResult.by_id or grad_by_id to
  reassemble out-of-order chunks.
  """
  if not results:
    raise ValueError("Cannot merge an empty sequence of results.")

  ranks = np.concatenate([result.ranks for result in results], axis=0)
  if any(result.grads is None for result in results):
    grads = None
  else:
    grads = np.concatenate([result.grads for result in results], axis=0)
  if any(result.ids is None for result in results):
    ids = None
  else:
    ids = np.concatenate([np.asarray(result.ids) for result in results], axis=0)

  return BatchSoftRankResult(ranks, grads, ids)


class BatchSoftRank:
  """Stateful batch operator with the familiar compute/vjp interface."""

  def __init__(
      self,
      values: ArrayLike,
      direction: str = "ASCENDING",
      regularization_strength: float = 1.0,
      regularization: str = "l2",
      ids: Optional[IdLike] = None,
      chunk_size: Optional[int] = None,
  ):
    _check_direction(direction)
    _check_regularization(regularization)
    self.values = np.asarray(values)
    self.direction = direction
    self.regularization_strength = regularization_strength
    self.regularization = regularization
    self.ids = ids
    self.chunk_size = chunk_size
    self.ranks_: Optional[np.ndarray] = None
    self.grads_: Optional[np.ndarray] = None

  def compute(self) -> np.ndarray:
    self.ranks_ = batch_soft_rank(
        self.values,
        direction=self.direction,
        regularization_strength=self.regularization_strength,
        regularization=self.regularization,
        ids=self.ids,
        chunk_size=self.chunk_size,
    ).ranks
    return self.ranks_

  def vjp(self, grad_output: ArrayLike) -> np.ndarray:
    self.grads_ = batch_soft_rank(
        self.values,
        direction=self.direction,
        regularization_strength=self.regularization_strength,
        regularization=self.regularization,
        grad_output=grad_output,
        ids=self.ids,
        chunk_size=self.chunk_size,
    ).grads
    return self.grads_

  def forward_and_backward(
      self, grad_output: Optional[ArrayLike] = None
  ) -> tuple[np.ndarray, np.ndarray]:
    result = batch_soft_rank(
        self.values,
        direction=self.direction,
        regularization_strength=self.regularization_strength,
        regularization=self.regularization,
        grad_output=grad_output,
        ids=self.ids,
        chunk_size=self.chunk_size,
        return_grad=grad_output is None,
    )
    self.ranks_ = result.ranks
    self.grads_ = result.grads
    return self.ranks_, self.grads_


def warmup_batch_soft_rank(width: int = 51) -> None:
  """Compile the fused kernel for the benchmarked float64 shape family."""
  values = np.zeros((2, width), dtype=np.float64)
  gradients = np.ones_like(values)
  batch_soft_rank(values, grad_output=gradients, chunk_size=1)
