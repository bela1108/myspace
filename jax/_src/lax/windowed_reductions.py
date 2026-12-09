# Copyright 2018 The JAX Authors.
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

from collections.abc import Callable, Sequence
from functools import partial
from typing import Any

from jax._src import ad_util
from jax._src import api_util
from jax._src import core
from jax._src import dispatch
from jax._src import dtypes
from jax._src import tree_util
from jax._src import util
from jax._src.core import ShapedArray, jaxpr_as_fun
from jax._src.interpreters import ad
from jax._src.interpreters import batching
from jax._src.interpreters import mlir
from jax._src.interpreters import partial_eval as pe
from jax._src.lax import convolution
from jax._src.lax import double_word
from jax._src.lax import lax
from jax._src.lax import slicing
from jax._src.lax.other import logaddexp
from jax._src.lib.mlir import ir
from jax._src.lib.mlir.dialects import hlo
from jax._src.typing import Array

import numpy as np

map = util.safe_map
zip = util.safe_zip


def _reduce_window(
    operand,
    init_value,
    computation,
    window_dimensions: core.Shape,
    window_strides: Sequence[int] | None,
    padding: str | Sequence[tuple[int, int]],
    base_dilation: Sequence[int] | None = None,
    window_dilation: Sequence[int] | None = None,
    *,
    high_precision: bool = False,
):
  flat_operands, operand_tree = tree_util.tree_flatten(operand)
  comp_debug = api_util.debug_info("reduce_window comp", computation,
                                   (init_value, init_value), {})
  flat_init_values, init_value_tree = tree_util.tree_flatten(init_value)
  if operand_tree != init_value_tree:
    raise ValueError(
        "Operands must have the same tree structure as "
        f"init_values: {operand_tree} vs. {init_value_tree}"
    )
  if len(flat_operands) != len(flat_init_values):
    raise ValueError(
        "Must have same total number of operands as init_values: "
        f" {len(flat_operands)} vs. {len(flat_init_values)}"
    )

  if len(flat_operands) == 0:
    raise ValueError("reduce_window must have at least one operand.")
  if window_strides is None:
    window_strides = (1,) * len(window_dimensions)
  if isinstance(padding, str):
    dilated_window_dims = (
        window_dimensions if window_dilation is None else
        lax._dilate_shape(window_dimensions, window_dilation))
    padding = tuple(lax.padtype_to_pads(
        flat_operands[0].shape, dilated_window_dims, window_strides, padding))
  else:
    padding = tuple((x, y) for x, y in padding)
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  monoid_reducer = _get_monoid_window_reducer(computation, flat_init_values)
  if monoid_reducer:
    if high_precision and monoid_reducer is not _reduce_window_sum:
      raise ValueError(
          "high_precision=True is only supported for sum reductions "
          "with a zero initial value")
    if monoid_reducer is _reduce_window_sum:
      return monoid_reducer(operand, window_dimensions, window_strides, padding,
                            base_dilation, window_dilation,
                            high_precision=high_precision)
    return monoid_reducer(operand, window_dimensions, window_strides, padding,
                          base_dilation, window_dilation)
  else:
    if high_precision:
      raise ValueError(
          "high_precision=True is only supported for sum reductions "
          "with a zero initial value")
    flat_init_avals = map(core.typeof, flat_init_values)
    jaxpr, out_tree = lax._variadic_reduction_jaxpr(
        computation, comp_debug, tuple(flat_init_avals), init_value_tree
    )
    if operand_tree != out_tree:
      raise ValueError(
        'reduce_window output must have the same tree structure as the operands'
        f' {operand_tree} vs. {out_tree}')
    flat_operands = core.auto_insert_reshard(*flat_operands)
    out_flat = reduce_window_p.bind(
        *flat_operands,
        *flat_init_values,
        jaxpr=jaxpr,
        consts=tuple(jaxpr.consts),
        window_dimensions=tuple(window_dimensions),
        window_strides=tuple(window_strides),
        padding=padding,
        base_dilation=tuple(base_dilation),
        window_dilation=tuple(window_dilation),
    )
    return tree_util.tree_unflatten(out_tree, out_flat)


def reduce_window(
    operand: Any,
    init_value: Any,
    computation: Callable,
    window_dimensions: core.Shape,
    window_strides: Sequence[int] | None = None,
    padding: str | Sequence[tuple[int, int]] = "VALID",
    base_dilation: Sequence[int] | None = None,
    window_dilation: Sequence[int] | None = None,
    *,
    high_precision: bool = False,
) -> Any:
  """Reduction over padded windows.

  Wraps XLA's ReduceWindowWithGeneralPadding_ operator.

  Args:
    operand: input array or tree of arrays.
    init_value: value or tree of values. Tree structure must match that
      of ``operand``. The values in ``init_value`` must be scalars.
    computation: callable function over which to reduce. Input and output must be
      a tree of the same structure as ``operand``.
    window_dimensions: sequence of integers specifying the window size.
    window_strides: optional sequence of integers specifying the strides, of
      the same length as ``window_dimensions``.  Default (``None``) indicates
      a unit stride in each window dimension.
    padding: string or sequence of integer tuples specifying the type of padding
      to use (default: "VALID"). If a string, must be one of "VALID", "SAME", or
      "SAME_LOWER". See the :func:`jax.lax.padtype_to_pads` utility.
    base_dilation: optional sequence of integers for base dilation values, of
      the same length as ``window_dimensions``. Default (``None``) indicates unit
      dilation in each window dimension.
    window_dilation: optional sequence of integers for window dilation values, of
      the same length as ``window_dimensions``. Default (``None``) indicates unit
      dilation in each window dimension.
    high_precision: optional bool. If True, use a compensated CPU implementation
      for sum reductions that avoids catastrophic cancellation when a window's
      terms nearly cancel. This is only supported for ``computation=lax.add``
      with a zero ``init_value``.

  Returns:
    A tree of arrays with the same structure as ``operand``.

  Example:
    Here is a simple example of a windowed product over pairs in a 1-dimensional array:

    >>> import jax
    >>> x = jax.numpy.arange(10, dtype='float32')
    >>> x
    Array([0., 1., 2., 3., 4., 5., 6., 7., 8., 9.], dtype=float32)

    >>> initial = jax.numpy.float32(1)
    >>> jax.lax.reduce_window(x, initial, jax.lax.mul, window_dimensions=(2,))
    Array([ 0.,  2.,  6., 12., 20., 30., 42., 56., 72.], dtype=float32)

  .. _ReduceWindowWithGeneralPadding: https://www.openxla.org/xla/operation_semantics#reducewindow
  """
  return _reduce_window(
      operand,
      init_value,
      computation,
      window_dimensions,
      window_strides,
      padding,
      base_dilation,
      window_dilation,
      high_precision=high_precision,
  )


def _get_monoid_window_reducer(
    monoid_op, xs: Sequence[Array]
) -> Callable | None:
  if len(xs) != 1:
    return None
  x, = xs
  aval = core.typeof(x)
  if core.is_concrete(x) and aval.shape == ():
    val = core.to_concrete_value(x)
    if monoid_op is lax.add:
      return _reduce_window_sum if np.equal(val, 0) else None
    elif monoid_op is lax.max:
      return (
          _reduce_window_max
          if np.equal(val, lax._get_max_identity(aval.dtype))
          else None
      )
    elif monoid_op is lax.min:
      return (
          _reduce_window_min
          if np.equal(val, lax._get_min_identity(aval.dtype))
          else None
      )
  return None


def _reduce_window_sum(operand: Array, window_dimensions: core.Shape,
                       window_strides: Sequence[int],
                       padding: Sequence[tuple[int, int]],
                       base_dilation: Sequence[int] | None = None,
                       window_dilation: Sequence[int] | None = None, *,
                       high_precision: bool = False) -> Array:
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  return reduce_window_sum_p.bind(
      operand, window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation),
      high_precision=bool(high_precision))


def reduce_window_sum(
    operand: Array,
    window_dimensions: core.Shape,
    window_strides: Sequence[int] | None = None,
    padding: str | Sequence[tuple[int, int]] = "VALID",
    base_dilation: Sequence[int] | None = None,
    window_dilation: Sequence[int] | None = None,
    *,
    high_precision: bool = False,
) -> Array:
  """Sum over padded windows.

  This is the monoid-specialized form of :func:`reduce_window` for
  ``computation=lax.add`` and a zero initial value. With
  ``high_precision=True`` the CPU implementation uses compensated prefix sums,
  which remain accurate when the terms in a window nearly cancel.

  Args:
    operand: input array.
    window_dimensions: sequence of integers specifying the window size.
    window_strides: optional sequence of integers specifying the strides, of
      the same length as ``window_dimensions``. Default (``None``) indicates a
      unit stride in each window dimension.
    padding: string or sequence of integer tuples specifying the type of padding
      to use (default: ``"VALID"``).
    base_dilation: optional sequence of integers for base dilation values.
    window_dilation: optional sequence of integers for window dilation values.
    high_precision: optional bool selecting the compensated CPU path.

  Returns:
    An array with the same dtype as ``operand`` containing the window sums.
  """
  def as_shape(x):
    return (int(x),) if isinstance(x, (int, np.integer)) else x

  window_dimensions = as_shape(window_dimensions)
  window_strides = as_shape(window_strides)
  base_dilation = as_shape(base_dilation)
  window_dilation = as_shape(window_dilation)
  return _reduce_window(
      operand,
      lax._const(operand, 0),
      lax.add,
      window_dimensions,
      window_strides,
      padding,
      base_dilation,
      window_dilation,
      high_precision=high_precision,
  )

def _reduce_window_prod(operand: Array, window_dimensions: core.Shape,
                        window_strides: Sequence[int],
                        padding: Sequence[tuple[int, int]],
                        base_dilation: Sequence[int] | None = None,
                        window_dilation: Sequence[int] | None = None) -> Array:
  init_value = lax._const(operand, 1)
  jaxpr, consts = lax._reduction_jaxpr(lax.mul, core.typeof(init_value))
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  out, = reduce_window_p.bind(
      operand, init_value, jaxpr=jaxpr, consts=consts,
      window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation))
  return out

def _reduce_window_max(operand: Array, window_dimensions: core.Shape,
                       window_strides: Sequence[int],
                       padding: Sequence[tuple[int, int]],
                       base_dilation: Sequence[int] | None = None,
                       window_dilation: Sequence[int] | None = None) -> Array:
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  return reduce_window_max_p.bind(
      operand, window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation))

def _reduce_window_min(operand: Array, window_dimensions: core.Shape,
                       window_strides: Sequence[int],
                       padding: Sequence[tuple[int, int]],
                       base_dilation: Sequence[int] | None = None,
                       window_dilation: Sequence[int] | None = None) -> Array:
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  return reduce_window_min_p.bind(
      operand, window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation))

def _reduce_window_logaddexp(
    operand: Array, window_dimensions: core.Shape,
    window_strides: Sequence[int],
    padding: Sequence[tuple[int, int]],
    base_dilation: Sequence[int] | None = None,
    window_dilation: Sequence[int] | None = None) -> Array:
  init_value = lax._const(operand, -np.inf)
  jaxpr, consts = lax._reduction_jaxpr(logaddexp, core.typeof(init_value))
  if base_dilation is None:
    base_dilation = (1,) * len(window_dimensions)
  if window_dilation is None:
    window_dilation = (1,) * len(window_dimensions)
  out, = reduce_window_p.bind(
      operand, init_value, jaxpr=jaxpr, consts=consts,
      window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation))
  return out

def _select_and_scatter(operand: Array, select: Callable,
                        window_dimensions: core.Shape,
                        window_strides: Sequence[int],
                        padding: Sequence[tuple[int, int]], source: Array,
                        init_value: Array, scatter: Callable) -> Array:
  select_jaxpr, select_consts = lax._reduction_jaxpr(
    select, core.typeof(init_value))
  scatter_jaxpr, scatter_consts = lax._reduction_jaxpr(
    scatter, core.typeof(init_value))
  operand, source, init_value = core.auto_insert_reshard(
      operand, source, init_value)
  return select_and_scatter_p.bind(
      operand, source, init_value, select_jaxpr=select_jaxpr,
      select_consts=select_consts, scatter_jaxpr=scatter_jaxpr,
      scatter_consts=scatter_consts, window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding))

def _select_and_scatter_add(source: Array, operand: Array,
                            select_prim: core.Primitive,
                            window_dimensions: core.Shape,
                            window_strides: Sequence[int],
                            padding: Sequence[tuple[int, int]]) -> Array:
  source, operand = core.auto_insert_reshard(source, operand)
  return select_and_scatter_add_p.bind(
      source, operand, select_prim=select_prim,
      window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding))

def _select_and_gather_add(tangents: Array, operand: Array,
                           select_prim: core.Primitive,
                           window_dimensions: core.Shape,
                           window_strides: Sequence[int],
                           padding: Sequence[tuple[int, int]],
                           base_dilation: Sequence[int],
                           window_dilation: Sequence[int]) -> Array:
  """Extracts the tangent corresponding to the minimum or maximum element in
  each window of the `operand` array.

  Wraps XLA's `ReduceWindow
  <https://www.openxla.org/xla/operation_semantics#reducewindow>`_
  operator, which applies a reduction function to all elements in each window of
  the input multi-dimensional array. In this case, the input multi-dimensional
  array is built by packing each element in the `operand` array with its
  corresponding element in the `tangents` array.

  Args:
    tangents: an array
    operand: an array with the same shape as `tangents`
    select_prim: a reduction function (restricted to `ge_p` and `le_p`)
    window_dimensions: an array of integers for window dimension values
    window_strides: an array of integers for window stride values
    base_dilation: an array of integers for base dilation values
    window_dilation: an array of integers for window dilation values

  Returns:
    An array containing the elements in `tangents` corresponding to the output
    of the reduction of `operand` fin each window.
  """
  tangents, operand = core.auto_insert_reshard(tangents, operand)
  return select_and_gather_add_p.bind(
      tangents, operand, select_prim=select_prim,
      window_dimensions=tuple(window_dimensions),
      window_strides=tuple(window_strides), padding=tuple(padding),
      base_dilation=tuple(base_dilation),
      window_dilation=tuple(window_dilation))


def _reduce_window_abstract_eval_rule(
    *avals,
    jaxpr,
    consts,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
):
  operand_avals, init_val_avals = util.split_list(avals, [len(avals) // 2])
  if any(
      o.dtype != iv.dtype for o, iv in zip(operand_avals, init_val_avals)
  ):
    msg = ("reduce_window got inconsistent dtypes for operands and init_values:"
           " got operand dtypes {} and init_value dtypes {}.")
    raise TypeError(msg.format([o.dtype for o in operand_avals],
                               [iv.dtype for iv in init_val_avals]))
  if any(len(v.shape) != 0 for v in init_val_avals):
    msg = ("reduce_window expected init_values to be scalars but init_values "
           "have shapes {}.")
    raise TypeError(msg.format([v.shape for v in init_val_avals]))
  out_shape = _common_reduce_window_shape_rule(
      operand_avals[0], window_dimensions, window_strides, padding,
      base_dilation, window_dilation)
  out_sharding = lax.lax_utils.call_sharding_rule(
      reduce_window_p, reduce_window_sharding_rule, None, None,
      operand_avals[0], window_dimensions=window_dimensions,
      window_strides=window_strides, padding=padding,
      base_dilation=base_dilation, window_dilation=window_dilation)
  vma = core.standard_vma_rule('reduce_window', *operand_avals)
  if any(core.getu(a)[0] or core.getr(a) for a in operand_avals):
    raise NotImplementedError
  out_avals = [ShapedArray(out_shape, op.dtype, sharding=out_sharding,
                           manual_axis_type=op.mat.update(varying=vma))
               for op in operand_avals]
  out_layouts = lax.lax_utils.call_layout_rule(
      reduce_window_p, None, avals, out_avals,
      jaxpr=jaxpr, consts=consts, window_dimensions=window_dimensions,
      window_strides=window_strides, padding=padding,
      base_dilation=base_dilation, window_dilation=window_dilation)
  return tuple(o.update(layout=l) for o, l in zip(out_avals, out_layouts))


def _generic_reduce_window_batch_rule(
    batched_args,
    batch_dims,
    *,
    jaxpr,
    consts,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
):
  num_operands = len(batched_args) // 2
  operands, init_values = util.split_list(batched_args, [num_operands])
  operand_bdims, init_value_bdims = util.split_list(batch_dims, [num_operands])

  if any(init_bdim is not None for init_bdim in init_value_bdims):
    raise NotImplementedError("reduce_window batching is not implemented for "
                              "initial values")

  size = next(x.shape[ax] for x, ax in zip(operands, operand_bdims)
              if ax is not None)
  operands = [batching.bdim_at_front(arg, bdim, size)
              for arg, bdim in zip(operands, operand_bdims)]
  window_dimensions = (1,) + window_dimensions
  window_strides = (1,) + window_strides
  padding = ((0, 0),) + padding
  base_dilation = (1,) + base_dilation
  window_dilation = (1,) + window_dilation
  outs = reduce_window_p.bind(
      *(operands + init_values), jaxpr=jaxpr, consts=consts,
      window_dimensions=window_dimensions, window_strides=window_strides,
      padding=padding, base_dilation=base_dilation,
      window_dilation=window_dilation)
  return outs, (0,) * num_operands


reduce_window_p = core.Primitive('reduce_window')


def reduce_window_jvp(
    primals,
    tangents,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
    jaxpr,
    consts,
):

  reduction_jaxpr = jaxpr

  n = len(primals) // 2  # number of primal operands
  operand, init_value = util.split_list(primals, [n])
  operand_tangent, init_value_tangent = util.split_list(tangents, [n])
  if not all(isinstance(t, ad.Zero) for t in init_value_tangent):
    raise TypeError("reduce_window jvp does not support non-zero init_value_tangent.")

  init_value_tangent = map(ad_util.instantiate, init_value_tangent)
  c_reduction_jaxpr = reduction_jaxpr.with_consts(consts)
  jvp_reduction = ad.jvp_jaxpr(c_reduction_jaxpr, (True,) * len(tangents), [False] * len(init_value_tangent))[0]

  def wrapper(left, right):
    pl, tl = util.split_list(left, [n])
    pr, tr = util.split_list(right, [n])
    return jaxpr_as_fun(jvp_reduction)(*pl, *pr, *tl, *tr)

  jvp_primals_tangents = _reduce_window(
      operand=[*operand, *operand_tangent],
      init_value=[*init_value, *init_value_tangent],
      computation=wrapper,
      window_dimensions=window_dimensions,
      window_strides=window_strides,
      padding=padding,
      base_dilation=base_dilation,
      window_dilation=window_dilation,
  )
  primals, tangents = util.split_list(jvp_primals_tangents, [len(jvp_primals_tangents) // 2])
  return [*primals], [*tangents]

ad.primitive_jvps[reduce_window_p] = reduce_window_jvp
reduce_window_p.multiple_results = True
reduce_window_p.def_impl(partial(dispatch.apply_primitive, reduce_window_p))
reduce_window_p.def_abstract_eval(_reduce_window_abstract_eval_rule)
batching.primitive_batchers[reduce_window_p] = _generic_reduce_window_batch_rule

def _reduce_window_to_lojax(*args, jaxpr, consts, **params):
  lo_jaxpr = pe.lower_jaxpr2(jaxpr)
  return reduce_window_p.bind(*args, jaxpr=lo_jaxpr,
                              consts=tuple(lo_jaxpr.consts), **params)
reduce_window_p.to_lojax = _reduce_window_to_lojax


def _generic_reduce_window_lower(
    ctx: mlir.LoweringRuleContext,
    *args,
    jaxpr,
    consts,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
):
  operands, init_values = util.split_list(args, [len(args) // 2])
  _, init_value_avals = util.split_list(ctx.avals_in, [len(operands)])

  def reducer_body(reducer: ir.Block) -> Sequence[ir.Value]:
    if jaxpr.effects:
      raise NotImplementedError('Cannot lower effectful `reduce_window`.')
    out_nodes, _ = mlir.jaxpr_subcomp(ctx.module_context, jaxpr, ctx.name_stack,
        mlir.TokenSet(), consts, *reducer.arguments,
        dim_var_values=ctx.dim_var_values, const_lowering=ctx.const_lowering,
        outer_traceback=ctx.traceback)
    flat_out_nodes, _ = mlir.ir_tree_registry.flatten(out_nodes)
    return flat_out_nodes

  return mlir.reduce_window(
      ctx,
      reducer_name="generic_reduce_window_reducer",
      reducer_body=reducer_body,
      operands=operands,
      init_values=init_values,
      init_values_avals=init_value_avals,
      out_avals=ctx.avals_out,
      window_dimensions=window_dimensions,
      window_strides=window_strides,
      base_dilation=base_dilation,
      window_dilation=window_dilation,
      padding=padding,
  )


mlir.register_lowering(reduce_window_p, _generic_reduce_window_lower)


def _reduce_window_sum_shape_rule(operand, *, window_dimensions, window_strides,
                                  padding, base_dilation, window_dilation,
                                  high_precision=False):
  if not dtypes.issubdtype(operand.dtype, np.number):
    msg = "operand to reduce_window_sum must have a number dtype, got {}"
    raise TypeError(msg.format(np.dtype(operand.dtype).name))
  return _common_reduce_window_shape_rule(operand, window_dimensions,
                                          window_strides, padding,
                                          base_dilation, window_dilation)

def _reduce_window_sum_transpose_rule(cotangent, operand, *, window_dimensions,
                                      window_strides, padding, base_dilation,
                                      window_dilation, high_precision=False):
  assert ad.is_undefined_primal(operand)
  input_shape = operand.aval.shape
  pads = convolution._conv_general_vjp_lhs_padding(
      input_shape, window_dimensions, window_strides, cotangent.shape, padding,
      base_dilation, window_dilation)
  ones = [1] * len(input_shape)
  padding_config = [(lo, hi, stride - 1)
                    for (lo, hi), stride in zip(pads, window_strides)]
  pad_cotangent = lax.pad(cotangent, lax._zero(cotangent), padding_config)
  result = _reduce_window_sum(pad_cotangent, window_dimensions, base_dilation,
                              [(0, 0)] * len(input_shape),
                              base_dilation=ones,
                              window_dilation=window_dilation,
                              high_precision=high_precision)
  assert result.shape == input_shape, (result.shape, input_shape)
  return [result]

def _reduce_window_batch_rule(reduce_window, batched_args, bdims, *,
                              window_dimensions, window_strides, padding,
                              base_dilation, window_dilation,
                              high_precision=False):
  operand, = batched_args
  bdim, = bdims

  if bdim is not None:
    window_dimensions = \
        window_dimensions[:bdim] + (1,) + window_dimensions[bdim:]
    window_strides = window_strides[:bdim] + (1,) + window_strides[bdim:]
    padding = padding[:bdim] + ((0, 0),) + padding[bdim:]
    base_dilation = base_dilation[:bdim] + (1,) + base_dilation[bdim:]
    window_dilation = window_dilation[:bdim] + (1,) + window_dilation[bdim:]

  if high_precision:
    operand = reduce_window(operand, window_dimensions, window_strides, padding,
                            base_dilation, window_dilation,
                            high_precision=True)
  else:
    operand = reduce_window(operand, window_dimensions, window_strides, padding,
                            base_dilation, window_dilation)
  return operand, bdim

def reduce_window_sharding_rule(operand, window_dimensions, window_strides,
                                padding, base_dilation, window_dilation,
                                high_precision=False):
  out_shape = reduce_window_shape_tuple(
      operand.shape, window_dimensions, window_strides, padding, base_dilation,
      window_dilation)
  return lax.slicing._get_sharding_for_varying_out_shape(
      out_shape, operand, 'reduce_window')

reduce_window_sum_p = lax.standard_primitive(
    _reduce_window_sum_shape_rule, lax.input_dtype, 'reduce_window_sum',
    sharding_rule=reduce_window_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'reduce_window_sum'))
ad.deflinear2(reduce_window_sum_p, _reduce_window_sum_transpose_rule)
batching.primitive_batchers[reduce_window_sum_p] = partial(
  _reduce_window_batch_rule, _reduce_window_sum)

def _reduce_window_chooser_jvp_rule(prim, g, operand, *, window_dimensions,
                                    window_strides, padding, base_dilation,
                                    window_dilation):
  assert prim is lax.max_p or prim is lax.min_p
  select_prim = lax.ge_p if prim is lax.max_p else lax.le_p
  return _select_and_gather_add(g, operand, select_prim, window_dimensions,
                                window_strides, padding, base_dilation,
                                window_dilation)


def _common_reduce_window_shape_rule(
    operand,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
):
  lax._check_shapelike("reduce_window", "window_dimensions", window_dimensions,
                       non_zero_shape=True)
  lax._check_shapelike("reduce_window", "window_strides", window_strides,
                       non_zero_shape=True)
  lax._check_shapelike("reduce_window", "base_dilation", base_dilation)
  lax._check_shapelike("reduce_window", "window_dilation", window_dilation)
  if operand.ndim != len(window_dimensions):
    msg = (
        "reduce_window got the wrong number of window_dimensions for "
        "operand: got operand shape {} with window_dimensions {}."
    )
    raise TypeError(msg.format(operand.shape, window_dimensions))
  if len(window_strides) != len(window_dimensions):
    msg = ("reduce_window got inconsistent window_strides and "
           "window_dimensions: got window_strides {} and window_dimensions {}.")
    raise TypeError(msg.format(window_strides, window_dimensions))
  if len(base_dilation) != len(window_dimensions):
    msg = ("reduce_window got inconsistent base_dilation and "
           "window_dimensions: got base_dilation {} and window_dimensions {}.")
    raise TypeError(msg.format(base_dilation, window_dimensions))
  if len(window_dilation) != len(window_dimensions):
    msg = ("reduce_window got inconsistent window_dilation and "
           "window_dimensions: got window_dilation {} and window_dimensions "
           "{}.")
    raise TypeError(msg.format(window_dilation, window_dimensions))

  return reduce_window_shape_tuple(operand.shape, window_dimensions,
                                   window_strides, padding, base_dilation,
                                   window_dilation)

def reduce_window_shape_tuple(operand_shape, window_dimensions, window_strides,
                              padding, base_dilation=None,
                              window_dilation=None):
  if base_dilation is not None:
    operand_shape = lax._dilate_shape(operand_shape, base_dilation)
  if window_dilation is not None:
    window_dimensions = lax._dilate_shape(window_dimensions, window_dilation)
  operand_padded = tuple(d + pl + ph for d, (pl, ph) in zip(operand_shape, padding))
  return tuple(map(core.stride_dim, operand_padded, window_dimensions, window_strides))


reduce_window_max_p = lax.standard_primitive(
    _common_reduce_window_shape_rule, lax.input_dtype, 'reduce_window_max',
    sharding_rule=reduce_window_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'reduce_window_max'))
ad.defjvp(reduce_window_max_p, partial(_reduce_window_chooser_jvp_rule,
                                       lax.max_p))
batching.primitive_batchers[reduce_window_max_p] = partial(
  _reduce_window_batch_rule, _reduce_window_max)

reduce_window_min_p = lax.standard_primitive(
    _common_reduce_window_shape_rule, lax.input_dtype, 'reduce_window_min',
    sharding_rule=reduce_window_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'reduce_window_min'))
ad.defjvp(reduce_window_min_p, partial(_reduce_window_chooser_jvp_rule,
                                       lax.min_p))

_reduce_window_min_batch_rule = partial(_reduce_window_batch_rule,
                                        _reduce_window_min)
batching.primitive_batchers[reduce_window_min_p] = partial(
  _reduce_window_batch_rule, _reduce_window_min)


def _triple_grow(e, x):
  """Adds a scalar to a three-word expansion, dropping only its tail word."""
  q = x
  o0, q = double_word.two_sum(q, e[0])
  o1, q = double_word.two_sum(q, e[1])
  o2, q = double_word.two_sum(q, e[2])
  return (o0, o1, o2 + q)


def _triple_normalize(e):
  """Re-expresses three words as another three-word expansion."""
  a, b = double_word.two_sum(e[1], e[2])
  c, d = double_word.two_sum(e[0], a)
  f, g = double_word.two_sum(d, b)
  h, i = double_word.two_sum(c, f)
  return (h, i, g)


def _triple_add(a, b):
  """Adds two compensated `(hi, mid, lo)` expansions."""
  e = _triple_normalize(a)
  e = _triple_grow(e, b[0])
  e = _triple_grow(e, b[1])
  e = _triple_grow(e, b[2])
  return _triple_normalize(e)


def _triple_take_last(x, idx):
  from jax._src.numpy import indexing
  return indexing.take(x, idx, axis=-1)


def _window_sum_axis_compensated(x, axis, window, stride, pad_lo, pad_hi,
                                 base_dilation, window_dilation):
  """Compensated sliding sum along one axis of a three-word expansion."""
  from jax._src.lax.control_flow import loops as lax_loops

  if axis != x[0].ndim - 1:
    perm = list(range(x[0].ndim))
    perm[axis], perm[-1] = perm[-1], perm[axis]
    x = tuple(lax.transpose(v, perm) for v in x)
  else:
    perm = None

  if base_dilation != 1:
    n = x[0].shape[-1]
    m = max(0, 1 + base_dilation * (n - 1))
    if m == 0:
      x = tuple(slicing.slice_in_dim(v, 0, 0, axis=-1) for v in x)
    else:
      idx = lax.iota(np.int32, m)
      valid = lax.rem(idx, base_dilation) == 0
      idx = lax.div(idx, base_dilation)
      taken = tuple(_triple_take_last(v, idx) for v in x)
      valid = lax.reshape(valid, (1, ) * (x[0].ndim - 1) + (m, ))
      valid = lax.broadcast_in_dim(
          valid, x[0].shape[:-1] + (m, ), tuple(range(x[0].ndim)))
      x = tuple(lax.select(valid, v, lax.full_like(v, 0.0)) for v in taken)

  n = x[0].shape[-1]
  m_padded = n + pad_lo + pad_hi
  zero = lax._zero(x[0])

  if window_dilation == 1:
    # One leading zero makes prefix[t] equal the sum over original [0, t).
    padding_config = [(0, 0, 0)] * (x[0].ndim - 1)
    padding_config.append((pad_lo + 1, pad_hi, 0))
    y = tuple(lax.pad(v, zero, padding_config) for v in x)
    prefix = lax_loops.associative_scan(_triple_add, y, axis=-1)
    out_size = core.stride_dim(m_padded, window, stride)
    starts = lax.iota(np.int32, out_size) * stride
    ends = starts + window
    starts_hi = tuple(_triple_take_last(v, starts) for v in prefix)
    ends_hi = tuple(_triple_take_last(v, ends) for v in prefix)
    out = _triple_add(ends_hi, tuple(-v for v in starts_hi))
  else:
    padding_config = [(0, 0, 0)] * (x[0].ndim - 1)
    padding_config.append((pad_lo, pad_hi, 0))
    xp = tuple(lax.pad(v, zero, padding_config) for v in x)

    # Split the padded axis into window-dilation residue classes. A window
    # then becomes a contiguous segment in one residue class.
    blocks = (m_padded + window_dilation - 1) // window_dilation
    padded_blocks = blocks * window_dilation - m_padded
    trailing = [(0, 0, 0)] * (x[0].ndim - 1)
    trailing.append((0, padded_blocks, 0))
    xp = tuple(lax.pad(v, zero, trailing) for v in xp)
    xp = tuple(lax.reshape(v, v.shape[:-1] + (blocks, window_dilation))
               for v in xp)
    swap_last_two = (list(range(xp[0].ndim - 2))
                     + [xp[0].ndim - 1, xp[0].ndim - 2])
    xp = tuple(lax.transpose(v, swap_last_two) for v in xp)

    prefix_config = [(0, 0, 0)] * (xp[0].ndim - 1)
    prefix_config.append((1, 0, 0))
    y = tuple(lax.pad(v, zero, prefix_config) for v in xp)
    prefix = lax_loops.associative_scan(_triple_add, y, axis=-1)

    out_size = core.stride_dim(m_padded,
                               (window - 1) * window_dilation + 1, stride)
    starts = lax.iota(np.int32, out_size) * stride
    residues = lax.rem(starts, window_dilation)
    block_starts = lax.div(starts, window_dilation)
    flat_starts = residues * (blocks + 1) + block_starts
    flat_ends = flat_starts + window
    flat_size = window_dilation * (blocks + 1)
    flat_prefix = tuple(
        lax.reshape(v, v.shape[:-2] + (flat_size,)) for v in prefix)
    starts_hi = tuple(_triple_take_last(v, flat_starts) for v in flat_prefix)
    ends_hi = tuple(_triple_take_last(v, flat_ends) for v in flat_prefix)
    out = _triple_add(ends_hi, tuple(-v for v in starts_hi))

  if perm is not None:
    out = tuple(lax.transpose(v, perm) for v in out)
  return out


def _reduce_window_sum_high_precision(
    operand: Array,
    *,
    window_dimensions: core.Shape,
    window_strides: Sequence[int],
    padding: Sequence[tuple[int, int]],
    base_dilation: Sequence[int],
    window_dilation: Sequence[int],
) -> Array:
  """CPU compensated sliding-window sum with O(N) working memory."""
  dtype = operand.dtype
  if dtype == np.float64:
    work_dtype = np.float64
  else:
    from jax._src import config
    work_dtype = np.float64 if config.enable_x64.value else np.float32

  hi = lax.convert_element_type(operand, work_dtype)
  zero = lax.full_like(hi, 0.0)
  acc = (hi, zero, zero)
  for axis, (window, stride, (pad_lo, pad_hi), base, dil) in enumerate(zip(
      window_dimensions, window_strides, padding, base_dilation,
      window_dilation)):
    if window == 1 and stride == 1 and pad_lo == 0 and pad_hi == 0 and \
        base == 1 and dil == 1:
      continue
    acc = _window_sum_axis_compensated(
        acc, axis, window, stride, pad_lo, pad_hi, base, dil)

  return lax.convert_element_type(acc[0] + (acc[1] + acc[2]), dtype)


def _reduce_window_lower(
    reduce_op,
    init_value,
    ctx,
    operand,
    *,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
    high_precision=False,
):

  operand_aval, = ctx.avals_in
  scalar_aval = operand_aval.update(
      shape=(), sharding=operand_aval.sharding.update(spec=()))

  return mlir.reduce_window(
      ctx,
      reducer_name=f"reduce_window_{scalar_aval.dtype}_reducer",
      reducer_body=lambda reducer: [reduce_op(*reducer.arguments)],
      operands=[operand],
      init_values=[
          mlir.full_like_aval(ctx, init_value(scalar_aval.dtype), scalar_aval)
      ],
      init_values_avals=[scalar_aval],
      out_avals=ctx.avals_out,
      window_dimensions=window_dimensions,
      window_strides=window_strides,
      base_dilation=base_dilation,
      window_dilation=window_dilation,
      padding=padding,
  )


mlir.register_lowering(reduce_window_sum_p, partial(
    _reduce_window_lower, hlo.add, lambda _: 0))
mlir.register_lowering(reduce_window_min_p, partial(
    _reduce_window_lower, mlir.min_hlo, lax._get_min_identity))
mlir.register_lowering(reduce_window_max_p, partial(
    _reduce_window_lower, mlir.max_hlo, lax._get_max_identity))


def _reduce_window_sum_cpu_lower(
    ctx: mlir.LoweringRuleContext,
    operand,
    *,
    window_dimensions,
    window_strides,
    padding,
    base_dilation,
    window_dilation,
    high_precision=False,
):
  operand_aval, = ctx.avals_in
  if high_precision and dtypes.issubdtype(operand_aval.dtype, np.floating):
    return mlir.lower_fun(
        _reduce_window_sum_high_precision, multiple_results=False)(
            ctx,
            operand,
            window_dimensions=window_dimensions,
            window_strides=window_strides,
            padding=padding,
            base_dilation=base_dilation,
            window_dilation=window_dilation,
        )
  return _reduce_window_lower(
      hlo.add, lambda _: 0, ctx, operand,
      window_dimensions=window_dimensions,
      window_strides=window_strides,
      padding=padding,
      base_dilation=base_dilation,
      window_dilation=window_dilation,
      high_precision=False,
  )


mlir.register_lowering(
    reduce_window_sum_p, _reduce_window_sum_cpu_lower, platform='cpu')


def _select_and_scatter_shape_rule(
    operand, source, init_value, *, select_jaxpr, select_consts, scatter_jaxpr,
    scatter_consts, window_dimensions, window_strides, padding):
  lax._check_shapelike("select_and_scatter", "window_dimensions",
                       window_dimensions)
  lax._check_shapelike("select_and_scatter", "window_strides", window_strides)
  if len(window_dimensions) != len(window_strides):
    msg = ("select_and_scatter got inconsistent window_strides and "
           "window_dimensions: got window_strides {} and window_dimensions {}.")
    raise TypeError(msg.format(window_strides, window_dimensions))
  return operand.shape

def _select_and_scatter_sharding_rule(
    operand, source, init_value, *, select_jaxpr, select_consts, scatter_jaxpr,
    scatter_consts, window_dimensions, window_strides, padding):
  return operand.sharding

select_and_scatter_p = lax.standard_primitive(
    _select_and_scatter_shape_rule, lax.input_dtype, 'select_and_scatter',
    sharding_rule=_select_and_scatter_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'select_and_scatter'))

def _select_and_scatter_lower(
    ctx: mlir.LoweringRuleContext, operand, source, init_value, *,
    select_jaxpr: core.Jaxpr, select_consts,
    scatter_jaxpr: core.Jaxpr, scatter_consts, window_dimensions,
    window_strides, padding):
  operand_aval, source_aval, init_value_aval = ctx.avals_in
  aval_out, = ctx.avals_out
  assert isinstance(operand_aval, ShapedArray)
  scalar_aval = operand_aval.update(
      shape=(), sharding=operand_aval.sharding.update(spec=()))
  scalar_type = mlir.aval_to_ir_type(ctx.module_context, scalar_aval)
  result_type = mlir.aval_to_ir_type(ctx.module_context, aval_out)
  op = hlo.SelectAndScatterOp(
      result_type,
      operand,
      source,
      init_value,
      window_dimensions=mlir.dense_int_array(window_dimensions),
      window_strides=mlir.dense_int_array(window_strides),
      padding=ir.DenseIntElementsAttr.get(np.asarray(padding, np.int64),
                                          shape=(len(padding), 2)))
  select = op.select.blocks.append(scalar_type, scalar_type)
  with ir.InsertionPoint(select):
    if select_jaxpr.effects:
      raise NotImplementedError('Cannot lower effectful `select`.')
    out_nodes, _ = mlir.jaxpr_subcomp(ctx.module_context, select_jaxpr,
                                      ctx.name_stack,
                                      mlir.TokenSet(), select_consts,
                                      *select.arguments,
                                      dim_var_values=ctx.dim_var_values,
                                      const_lowering=ctx.const_lowering,
                                      outer_traceback=ctx.traceback)
    flat_out_nodes, _ = mlir.ir_tree_registry.flatten(out_nodes)
    hlo.return_(flat_out_nodes)
  scatter = op.scatter.blocks.append(scalar_type, scalar_type)
  with ir.InsertionPoint(scatter):
    if scatter_jaxpr.effects:
      raise NotImplementedError('Cannot lower effectful `scatter`.')
    out_nodes, _ = mlir.jaxpr_subcomp(ctx.module_context, scatter_jaxpr,
                                      ctx.name_stack,
                                      mlir.TokenSet(), scatter_consts,
                                      *scatter.arguments,
                                      dim_var_values=ctx.dim_var_values,
                                      const_lowering=ctx.const_lowering,
                                      outer_traceback=ctx.traceback)
    flat_out_nodes, _ = mlir.ir_tree_registry.flatten(out_nodes)
    hlo.return_(flat_out_nodes)
  return [mlir.lower_with_sharding_in_types(ctx, r, aval)
          for r, aval in zip(op.results, ctx.avals_out)]

mlir.register_lowering(select_and_scatter_p, _select_and_scatter_lower)

def _select_and_scatter_add_shape_rule(
    source, operand, *, select_prim, window_dimensions, window_strides,
    padding):
  return operand.shape

def _select_and_scatter_add_sharding_rule(
    source, operand, *, select_prim, window_dimensions, window_strides,
    padding):
  return operand.sharding

def _select_and_scatter_add_jvp(
    primals, tangents, *, select_prim, window_dimensions, window_strides,
    padding):
  source, operand = primals
  g_source, g_operand = tangents
  val_out = _select_and_scatter_add(
      source, operand, select_prim, window_dimensions, window_strides,
      padding)
  del g_operand
  if type(g_source) is ad_util.Zero:
    tangent_out = ad_util.p2tz(val_out)
  else:
    tangent_out = _select_and_scatter_add(
        g_source, operand, select_prim, window_dimensions,
        window_strides, padding)
  return val_out, tangent_out

def _select_and_scatter_add_transpose(
    t, source, operand, *, select_prim, window_dimensions, window_strides,
    padding):
  assert ad.is_undefined_primal(source) and not ad.is_undefined_primal(operand)
  if type(t) is ad_util.Zero:
    return [ad_util.Zero(source.aval), None]
  ones = (1,) * len(window_dimensions)
  source_t = _select_and_gather_add(t, operand, select_prim, window_dimensions,
                                    window_strides, padding, ones, ones)
  return [source_t, None]

def _select_and_scatter_add_batch_rule(
    batched_args, batch_dims, *, select_prim, window_dimensions, window_strides,
    padding):
  source, operand = batched_args
  s_bdim, o_bdim = batch_dims
  size = next(a.shape[bdim] for a, bdim in zip(batched_args, batch_dims)
              if bdim is not None)
  source = batching.bdim_at_front(source, s_bdim, size)
  operand = batching.bdim_at_front(operand, o_bdim, size)

  window_dimensions = (1,) + window_dimensions
  window_strides = (1,) + window_strides
  padding = ((0, 0),) + padding
  out = _select_and_scatter_add(source, operand, select_prim, window_dimensions,
                                window_strides, padding)
  return out, 0

select_and_scatter_add_p = lax.standard_primitive(
    _select_and_scatter_add_shape_rule, lax.input_dtype,
    'select_and_scatter_add',
    sharding_rule=_select_and_scatter_add_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'select_and_scatter_add'))

ad.primitive_transposes[select_and_scatter_add_p] = \
    _select_and_scatter_add_transpose
ad.primitive_jvps[select_and_scatter_add_p] = _select_and_scatter_add_jvp
batching.primitive_batchers[select_and_scatter_add_p] = \
    _select_and_scatter_add_batch_rule

def _select_and_scatter_add_impl(source, operand, *,
                                 select_prim, window_dimensions, window_strides,
                                 padding, expand_padding):
  dtype = source.dtype
  select = lambda x, y: select_prim.bind(x, y)
  scatter = lax.bitwise_or if dtype == np.bool_ else lax.add
  original_padding = padding
  operand_shape = operand.shape
  if expand_padding:
    identity = (lax._get_max_identity if select_prim is lax.ge_p
                else lax._get_min_identity)
    pads = [(lo, hi, 0) for (lo, hi) in padding]
    operand = lax.pad(operand, identity(dtype), pads)
    padding = [(0, 0) for _ in padding]
  out = _select_and_scatter(
      operand, select, window_dimensions, window_strides, padding, source,
      lax._zero(operand), scatter)
  if expand_padding:
    start_indices = [lo for (lo, hi) in original_padding]
    stop_indices = [lo + d for ((lo, hi), d) in zip(original_padding,
                                                    operand_shape)]
    out = slicing.slice(out, start_indices, stop_indices)
  return out

mlir.register_lowering(select_and_scatter_add_p, mlir.lower_fun(
    partial(_select_and_scatter_add_impl, expand_padding=False),
    multiple_results=False))
# TODO(b/161704903): workaround for XLA/CPU crash.
mlir.register_lowering(select_and_scatter_add_p, mlir.lower_fun(
    partial(_select_and_scatter_add_impl, expand_padding=True),
    multiple_results=False), platform='cpu')
# TODO(b/182390722): workaround for XLA/GPU crash.
mlir.register_lowering(select_and_scatter_add_p, mlir.lower_fun(
    partial(_select_and_scatter_add_impl, expand_padding=True),
    multiple_results=False), platform='gpu')


def _select_and_gather_add_shape_rule(
    tangents, operand, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  if tangents.shape != operand.shape:
    msg = ("select_and_gather_add tangents and operand shapes must match, "
           "got {} and {}.")
    raise TypeError(msg.format(tangents.shape, operand.shape))
  return _common_reduce_window_shape_rule(
      operand, window_dimensions, window_strides, padding, base_dilation,
      window_dilation)

def _select_and_gather_add_sharding_rule(
    tangents, operand, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  if tangents.sharding != operand.sharding:
    raise core.ShardingTypeError(
        "select_and_gather_add tangents and operand shardings must match, "
        f"got {tangents.sharding} and {operand.sharding}.")
  return reduce_window_sharding_rule(
      operand, window_dimensions, window_strides, padding, base_dilation,
      window_dilation)

def _select_and_gather_add_lowering(
    tangents, operand, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  def reducer(x, y):
    kx, vx = x
    ky, vy = y
    which = select_prim.bind(kx, ky)
    return (lax.select(which, kx, ky), lax.select(which, vx, vy))

  assert select_prim is lax.ge_p or select_prim is lax.le_p, select_prim
  init = -np.inf if select_prim is lax.ge_p else np.inf
  _, out = reduce_window(
    (operand, tangents),
    (lax._const(operand, init), lax._const(operand, 0)),
    reducer, window_dimensions, window_strides, padding, base_dilation,
    window_dilation)
  return out

def _select_and_gather_add_jvp(
    primals, tangents, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  source, operand = primals
  g_source, g_operand = tangents
  val_out = _select_and_gather_add(
      source, operand, select_prim, window_dimensions, window_strides,
      padding, base_dilation, window_dilation)
  del g_operand
  if type(g_source) is ad_util.Zero:
    tangent_out = ad_util.p2tz(val_out)
  else:
    tangent_out = _select_and_gather_add(
        g_source, operand, select_prim, window_dimensions,
        window_strides, padding, base_dilation, window_dilation)
  return val_out, tangent_out

def _select_and_gather_add_transpose(
    t, tangents, operand, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  assert select_prim in (lax.le_p, lax.ge_p)
  assert (ad.is_undefined_primal(tangents) and
          not ad.is_undefined_primal(operand))
  if any(d != 1 for d in window_dilation):
    msg = ("VJP not implemented for select_and_gather (MaxPool) with window "
           "dilation, got window_dilation={}.")
    raise NotImplementedError(msg.format(window_dilation))
  if type(t) is ad_util.Zero:
    return [ad_util.Zero(tangents.aval), None]
  has_base_dilation = any(d != 1 for d in base_dilation)
  if has_base_dilation:
    select_identity = (lax._get_max_identity if select_prim is lax.ge_p
                       else lax._get_min_identity)
    operand = lax.pad(operand, select_identity(operand.dtype),
                      tuple((0, 0, d - 1) for d in base_dilation))
  result = _select_and_scatter_add(t, operand, select_prim, window_dimensions,
                                   window_strides, padding)
  if has_base_dilation:
    result = slicing.slice(result, (0,) * len(result.shape), result.shape,
                           base_dilation)
  return [result, None]

def _select_and_gather_add_batching_rule(
    batched_args, batch_dims, *, select_prim, window_dimensions, window_strides,
    padding, base_dilation, window_dilation):
  t, x = batched_args
  t_bdim, x_bdim = batch_dims
  size = next(a.shape[bdim] for a, bdim in zip(batched_args, batch_dims)
              if bdim is not None)
  t = batching.bdim_at_front(t, t_bdim, size)
  x = batching.bdim_at_front(x, x_bdim, size)
  window_dimensions = (1,) + window_dimensions
  window_strides = (1,) + window_strides
  padding = ((0, 0),) + padding
  base_dilation = (1,) + base_dilation
  window_dilation = (1,) + window_dilation
  out = _select_and_gather_add(t, x, select_prim, window_dimensions,
                               window_strides, padding, base_dilation,
                               window_dilation)
  return (out, 0)


select_and_gather_add_p = lax.standard_primitive(
    _select_and_gather_add_shape_rule, lax.input_dtype,
    'select_and_gather_add', sharding_rule=_select_and_gather_add_sharding_rule,
    vma_rule=partial(core.standard_vma_rule, 'select_and_gather_add'))
ad.primitive_jvps[select_and_gather_add_p] = _select_and_gather_add_jvp
ad.primitive_transposes[select_and_gather_add_p] = \
  _select_and_gather_add_transpose
batching.primitive_batchers[select_and_gather_add_p] = \
  _select_and_gather_add_batching_rule

mlir.register_lowering(select_and_gather_add_p, mlir.lower_fun(
    _select_and_gather_add_lowering,
    multiple_results=False))
