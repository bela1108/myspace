# Copyright 2020 Google LLC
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

"""PyTorch operators for soft sorting and ranking.

Fast Differentiable Sorting and Ranking
Mathieu Blondel, Olivier Teboul, Quentin Berthet, Josip Djolonga
https://arxiv.org/abs/2002.08871
"""

import torch

import numpy as np

from . import numpy_ops


def wrap_class(cls, **kwargs):
  """Wraps the given NumpyOp in a torch Function."""

  class NumpyOpWrapper(torch.autograd.Function):
    """A torch Function wrapping a NumpyOp."""

    @staticmethod
    def forward(ctx, values):
      obj = cls(values.detach().numpy(), **kwargs)
      ctx.numpy_obj = obj
      return torch.from_numpy(obj.compute())

    @staticmethod
    def backward(ctx, grad_output):
      return torch.from_numpy(ctx.numpy_obj.vjp(grad_output.numpy()))

  return NumpyOpWrapper


def map_tensor(map_fn, tensor):
  return torch.stack([map_fn(tensor_i) for tensor_i in torch.unbind(tensor)])


_SCALAR_STRENGTH_TYPES = (int, float, np.integer, np.floating)


def _is_batched_strength(strength):
  """Whether a strength spec uses the batched tensor/sequence entry."""
  return isinstance(strength, (torch.Tensor, list, tuple, np.ndarray))


def _as_2d_cpu_tensor(tensor, name):
  if not isinstance(tensor, torch.Tensor):
    raise TypeError("'%s' should be a torch.Tensor but got %r."
                    % (name, type(tensor)))
  if tensor.ndim != 2:
    raise ValueError("'%s' should be a 2d-tensor but got %r."
                     % (name, tuple(tensor.shape)))
  if tensor.device.type != "cpu":
    raise RuntimeError("The PyTorch soft ranking/sorting ops currently only "
                       "support CPU tensors; '%s' is on %s."
                       % (name, tensor.device))
  return tensor


def _normalize_strength(strength, batch_size):
  """Normalize a strength specification.

  Returns (strength_tensor, per_row) where strength_tensor has shape () for
  a batch-shared scalar and shape (batch_size,) for one independent strength
  per row. Tensor inputs are returned as-is so the autograd graph and the
  caller's .grad accumulation are preserved.
  """
  if isinstance(strength, torch.Tensor):
    if strength.device.type != "cpu":
      raise RuntimeError("'regularization_strength' tensor must be a CPU "
                         "tensor but got device %s." % strength.device)
    if strength.ndim == 0:
      return strength, False
    if strength.ndim == 1:
      if strength.shape[0] != batch_size:
        raise ValueError(
            "Per-row 'regularization_strength' must have shape (%d,), got %r."
            % (batch_size, tuple(strength.shape)))
      return strength, True
    raise ValueError(
        "'regularization_strength' must be a scalar or a 1-d tensor of shape "
        "(%d,), but got shape %r." % (batch_size, tuple(strength.shape)))

  if isinstance(strength, (list, tuple, np.ndarray)):
    array = np.asarray(strength, dtype=np.float64)
    if array.ndim == 0:
      return torch.as_tensor(array, dtype=torch.float64), False
    if array.ndim == 1 and array.shape[0] == batch_size:
      return torch.as_tensor(array, dtype=torch.float64), True
    raise ValueError(
        "'regularization_strength' sequence must be a scalar or have length "
        "%d (one strength per row), got array of shape %r."
        % (batch_size, array.shape))

  if isinstance(strength, _SCALAR_STRENGTH_TYPES):
    return torch.as_tensor(float(strength), dtype=torch.float64), False

  raise TypeError(
      "'regularization_strength' must be a number, a 0-d/1-d torch.Tensor or "
      "a sequence of numbers, but got %r." % type(strength))


def _row_strengths(strength_tensor, batch_size):
  """Convert a normalized strength tensor to per-row Python floats."""
  values = strength_tensor.detach().cpu().numpy()
  if values.ndim == 0:
    return [float(values) for _ in range(batch_size)], False
  return [float(value) for value in values], True


def _run_batched_forward(values, strength_tensor, op_kind, direction,
                        regularization):
  """Run one forward PAV pass per row.

  Each row keeps its numpy operator object, which stores the PAV partition
  needed by both the scores VJP and the strength VJP. No derivative tensor
  larger than a row vector is ever materialized.
  """
  batch_size = values.shape[0]
  row_strengths, per_row = _row_strengths(strength_tensor, batch_size)
  op_cls = numpy_ops.SoftRank if op_kind == "rank" else numpy_ops.SoftSort
  values_np = values.detach().cpu().contiguous().numpy()
  objects = []
  outputs = []
  for row_index in range(batch_size):
    op = op_cls(
        values_np[row_index],
        direction=direction,
        regularization_strength=row_strengths[row_index],
        regularization=regularization)
    objects.append(op)
    outputs.append(op.compute())
  output = torch.from_numpy(np.stack(outputs, axis=0))
  output = output.to(device=values.device, dtype=values.dtype)
  return output, objects, per_row


class _BatchedSoftOp(torch.autograd.Function):
  """Batched soft rank/sort with joint scores and strength gradients."""

  @staticmethod
  def forward(ctx, values, strength, op_kind, direction, regularization):
    values = _as_2d_cpu_tensor(values, "values")
    output, objects, per_row = _run_batched_forward(
        values, strength, op_kind, direction, regularization)
    ctx.objects = objects
    ctx.per_row_strength = per_row
    ctx.strength_dtype = strength.dtype
    ctx.strength_device = strength.device
    return output

  @staticmethod
  def backward(ctx, grad_output):
    grad_output = _as_2d_cpu_tensor(grad_output, "grad_output")
    grad_values = torch.empty_like(grad_output)
    strength_grads = np.empty(len(ctx.objects), dtype=np.float64)
    for row_index, op in enumerate(ctx.objects):
      row_grad_output = grad_output[row_index].contiguous().numpy()
      grad_values_row = np.asarray(op.vjp(row_grad_output))
      grad_values[row_index].copy_(torch.from_numpy(grad_values_row))
      strength_grads[row_index] = op.strength_vjp(row_grad_output)

    grad_strength = torch.from_numpy(strength_grads).to(
        dtype=ctx.strength_dtype, device=ctx.strength_device)
    if not ctx.per_row_strength:
      # One shared scalar: its gradient is the sum over all rows.
      grad_strength = grad_strength.sum()
    return grad_values, grad_strength, None, None, None


def _batched_strength_jvp(values, regularization_strength, op_kind,
                          direction, regularization):
  values = _as_2d_cpu_tensor(values, "values")
  strength, _ = _normalize_strength(regularization_strength, values.shape[0])
  output, objects, _ = _run_batched_forward(
      values, strength, op_kind, direction, regularization)
  strength_jvp = np.stack([op.strength_jvp() for op in objects], axis=0)
  return output, torch.from_numpy(strength_jvp).to(dtype=values.dtype)


def _batched_strength_vjp(values, regularization_strength, grad_output,
                          op_kind, direction, regularization):
  values = _as_2d_cpu_tensor(values, "values")
  grad_output = _as_2d_cpu_tensor(grad_output, "grad_output")
  if grad_output.shape != values.shape:
    raise ValueError(
        "'grad_output' must have the same shape as 'values' %r but got %r."
        % (tuple(values.shape), tuple(grad_output.shape)))
  strength, per_row = _normalize_strength(
      regularization_strength, values.shape[0])
  output, objects, _ = _run_batched_forward(
      values, strength, op_kind, direction, regularization)
  strength_grads = [
      op.strength_vjp(grad_output[row_index].contiguous().numpy())
      for row_index, op in enumerate(objects)
  ]
  grad_strength = torch.as_tensor(strength_grads, dtype=values.dtype,
                                  device=values.device)
  if not per_row:
    grad_strength = grad_strength.sum()
  return output, grad_strength


def soft_rank_strength_jvp(values, regularization_strength,
                           direction="ASCENDING", regularization="l2"):
  """Soft rank and the analytic derivative w.r.t. the strength.

  Args:
    values: A 2d CPU tensor of shape (batch, n).
    regularization_strength: A finite positive number or 0-d tensor for one
      strength shared by the whole batch, or a length-batch sequence /
      1-d tensor for one independent strength per row.
    direction: Either 'ASCENDING' or 'DESCENDING'.
    regularization: Either 'l2' or 'kl'.
  Returns:
    A tuple (soft_ranks, strength_jvp). strength_jvp has shape (batch, n) and
    contains d soft_rank_i / d strength_i for per-row strengths, or
    d soft_rank_i / d shared_strength for a shared scalar. The derivative
    reuses the forward PAV partition.
  """
  return _batched_strength_jvp(
      values, regularization_strength, "rank", direction, regularization)


def soft_rank_strength_vjp(values, regularization_strength, grad_output,
                           direction="ASCENDING", regularization="l2"):
  """Batch VJP entry for the soft-rank smoothing strength.

  Evaluates the batch forward once and combines the analytic per-row strength
  derivatives with grad_output. Returns (soft_ranks, grad_strength);
  grad_strength is a scalar tensor for a shared strength (summed over the
  batch) or a (batch,) tensor for independent per-row strengths.
  """
  return _batched_strength_vjp(
      values, regularization_strength, grad_output, "rank", direction,
      regularization)


# Descriptive alias for the direct strength-gradient entry point.
soft_rank_strength_grad = soft_rank_strength_vjp


def soft_sort_strength_jvp(values, regularization_strength,
                           direction="ASCENDING", regularization="l2"):
  """Soft sort and the analytic derivative w.r.t. the strength.

  The returned strength_jvp of shape (batch, n) is aligned with the sorted
  soft-sort output order, matching soft_sort.
  """
  return _batched_strength_jvp(
      values, regularization_strength, "sort", direction, regularization)


def soft_sort_strength_vjp(values, regularization_strength, grad_output,
                           direction="ASCENDING", regularization="l2"):
  """Batch VJP entry for the soft-sort smoothing strength."""
  return _batched_strength_vjp(
      values, regularization_strength, grad_output, "sort", direction,
      regularization)


soft_sort_strength_grad = soft_sort_strength_vjp


def soft_rank(values, direction="ASCENDING", regularization_strength=1.0,
              regularization="l2"):
  r"""Soft rank the given values (tensor) along the second axis.

  The regularization strength determines how close are the returned values
  to the actual ranks.

  Args:
    values: A 2d-tensor holding the numbers to be ranked.
    direction: Either 'ASCENDING' or 'DESCENDING'.
    regularization_strength: The regularization strength to be used. The smaller
    this number, the closer the values to the true ranks.
    A Python number keeps the original per-row wrapper. A 0-d torch.Tensor
    (optionally requires_grad=True) is a batch-shared learnable strength and
    its gradient is summed over rows; a 1-d tensor or sequence of length
    values.shape[0] gives one independent strength per row. Non-finite or
    non-positive strengths raise ValueError.
    regularization: Which regularization method to use. It
      must be set to one of ("l2", "kl", "log_kl").
  Returns:
    A 2d-tensor, soft-ranked along the second axis.
  """
  if len(values.shape) != 2:
    raise ValueError("'values' should be a 2d-tensor "
                     "but got shape %r." % (tuple(values.shape),))

  if _is_batched_strength(regularization_strength):
    strength, _ = _normalize_strength(
        regularization_strength, values.shape[0])
    return _BatchedSoftOp.apply(
        values, strength, "rank", direction, regularization)

  wrapped_fn = wrap_class(numpy_ops.SoftRank,
                          regularization_strength=regularization_strength,
                          direction=direction,
                          regularization=regularization)
  return map_tensor(wrapped_fn.apply, values)


def soft_sort(values, direction="ASCENDING",
              regularization_strength=1.0, regularization="l2"):
  r"""Soft sort the given values (tensor) along the second axis.

  The regularization strength determines how close are the returned values
  to the actual sorted values.

  Args:
    values: A 2d-tensor holding the numbers to be sorted.
    direction: Either 'ASCENDING' or 'DESCENDING'.
    regularization_strength: The regularization strength to be used. The smaller
    this number, the closer the values to the true sorted values.
    Like soft_rank, a 0-d tensor is a shared batch strength and a length
    batch tensor/sequence is a per-row strength, both differentiated.
    regularization: Which regularization method to use. It
      must be set to one of ("l2", "log_kl").
  Returns:
    A 2d-tensor, soft-sorted along the second axis.
  """
  if len(values.shape) != 2:
    raise ValueError("'values' should be a 2d-tensor "
                     "but got %s." % str(values.shape))

  if _is_batched_strength(regularization_strength):
    strength, _ = _normalize_strength(
        regularization_strength, values.shape[0])
    return _BatchedSoftOp.apply(
        values, strength, "sort", direction, regularization)

  wrapped_fn = wrap_class(numpy_ops.SoftSort,
                          regularization_strength=regularization_strength,
                          direction=direction,
                          regularization=regularization)

  return map_tensor(wrapped_fn.apply, values)
