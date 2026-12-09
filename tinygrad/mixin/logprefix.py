from __future__ import annotations

from typing import TYPE_CHECKING

from tinygrad.dtype import dtypes
from tinygrad.helpers import prod
from tinygrad.uop.ops import KernelInfo, UOp

if TYPE_CHECKING:
  from tinygrad.tensor import Tensor


def _c_template(source: str) -> str:
  return source.replace("{", "{{").replace("}", "}}").replace("{{0}}", "{0}").replace("{{1}}", "{1}").replace("{{2}}", "{2}").replace("{{3}}", "{3}")


_FORWARD_C = _c_template(r"""
extern double exp(double);
extern double log(double);

for (int row = 0; row < __ROWS__; ++row) {
  const float *xp = {1} + (long)row * __N__;
  float *out = {0} + (long)row * __N__;
  double maximum = -__builtin_inff();
  double sum = 0.0;
  int started = 0;

  for (int i = 0; i < __N__; ++i) {
    double value = (double)xp[i];
    if (value == -__builtin_inff()) {
      out[i] = (float)(started ? maximum + log(sum) : -__builtin_inff());
      continue;
    }
    if (!started) {
      maximum = value;
      sum = 1.0;
      started = 1;
    } else if (value > maximum) {
      sum = sum * exp(maximum - value) + 1.0;
      maximum = value;
    } else {
      sum += exp(value - maximum);
    }
    out[i] = (float)(maximum + log(sum));
  }
}
""")


_BACKWARD_C = _c_template(r"""
extern double exp(double);

for (int row = 0; row < __ROWS__; ++row) {
  const float *grad_out = {1} + (long)row * __N__;
  const float *values = {2} + (long)row * __N__;
  const float *prefix = {3} + (long)row * __N__;
  float *grad_value = {0} + (long)row * __N__;
  double adjoint = 0.0;

  for (int i = __N__ - 1; i >= 0; --i) {
    double prefix_i = (double)prefix[i];
    if (prefix_i != prefix_i || prefix_i == -__builtin_inff()) {
      grad_value[i] = 0.0f;
      adjoint = 0.0;
      continue;
    }

    double total = (double)grad_out[i] + adjoint;
    double current_weight = (values[i] == -__builtin_inff()) ? 0.0 : exp((double)values[i] - prefix_i);
    grad_value[i] = (float)(total * current_weight);

    if (i > 0) {
      double previous_prefix = (double)prefix[i - 1];
      double previous_weight = (previous_prefix != previous_prefix || previous_prefix == -__builtin_inff())
        ? 0.0 : exp(previous_prefix - prefix_i);
      adjoint = total * previous_weight;
    } else {
      adjoint = 0.0;
    }
  }
}
""")


def _forward_kernel(length: int, rows: int):
  source = _FORWARD_C.replace("__N__", str(length)).replace("__ROWS__", str(rows))

  def kernel(out: UOp, values: UOp) -> UOp:
    call = UOp.native(source, fmt=True).call(out, values)
    return UOp.sink(call, arg=KernelInfo(name="log_prefix_scan_f32"))

  return kernel


def _backward_kernel(length: int, rows: int):
  source = _BACKWARD_C.replace("__N__", str(length)).replace("__ROWS__", str(rows))

  def kernel(grad_values: UOp, grad_out: UOp, values: UOp, prefix: UOp) -> UOp:
    call = UOp.native(source, fmt=True).call(grad_values, grad_out, values, prefix)
    return UOp.sink(call, arg=KernelInfo(name="log_prefix_scan_bwd_f32"))

  return kernel


def cpu_logcumsumexp(x: Tensor, axis: int) -> Tensor:
  from tinygrad.device import Device
  from tinygrad.renderer.cstyle import CStyleLanguage
  from tinygrad.tensor import Tensor

  device_name = x.device
  assert isinstance(device_name, str)
  if not isinstance(Device[device_name].renderer, CStyleLanguage):
    return x._logcumsumexp_quadratic(axis)

  axis = x._resolve_dim(axis)
  moved = x.transpose(axis, -1) if axis != x.ndim - 1 else x
  length = int(moved.shape[-1])
  rows = int(prod(moved.shape[:-1])) if moved.ndim > 1 else 1
  numel = rows * length

  values = moved.contiguous().reshape(numel)
  out = Tensor.empty((numel,), dtype=dtypes.float32, device=device_name)

  def grad_fxn(grad_y: UOp, call: UOp) -> tuple[None, UOp]:
    value_arg = call.src[2]
    prefix_arg = call.src[1].after(call)
    grad_x = Tensor.empty((numel,), dtype=dtypes.float32, device=device_name)
    grad_x_out = grad_x.custom_kernel(Tensor(grad_y), Tensor(value_arg), Tensor(prefix_arg), fxn=_backward_kernel(length, rows))[0]
    return None, grad_x_out.uop

  prefix_flat = out.custom_kernel(values, fxn=_forward_kernel(length, rows), grad_fxn=grad_fxn)[0]
  prefix = prefix_flat.reshape(moved.shape)
  return prefix if axis == x.ndim - 1 else prefix.transpose(-1, axis)
