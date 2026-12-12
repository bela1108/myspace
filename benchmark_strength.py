#!/usr/bin/env python3
"""Scale comparison for learnable soft-rank strength gradients.

Runs the acceptance workload from the task: 64 training groups, each with
1,024 scores. The batch contains groups that share the exact same score
ordering but use different smoothing strengths.

Compares the new batched joint entry (fast_soft_sort.pytorch_ops.soft_rank
with a tensor strength, plus the explicit soft_rank_strength_vjp entry)
against a group-by-group reference that evaluates and differentiates every
row separately through numpy_ops.SoftRank.

The analytic strength gradient reuses the forward PAV partition: there is
one sort/PAV pass per row regardless of the number of strength scalars, and
no derivative tensor larger than (batch, n) is materialized.

Run:
    PYTHONPATH=. /usr/bin/python3 benchmark_strength.py
"""

import os
import sys
import time

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fast_soft_sort import numpy_ops
from fast_soft_sort import pytorch_ops as po


BATCH = 64
SIZE = 1024
DTYPE = torch.float64
REPEATS = 7
WARMUP = 1


def build_batch():
  rng = np.random.default_rng(20261212)
  shared_order = rng.standard_normal(SIZE)
  values = np.stack([
      shared_order if i < 16 else rng.standard_normal(SIZE)
      for i in range(BATCH)])
  strengths = np.concatenate([
      np.geomspace(1e-6, 10.0, 16),
      np.geomspace(0.02, 5.0, BATCH - 16)])
  upstream = rng.standard_normal((BATCH, SIZE))
  return values, strengths.astype(np.float64), upstream


def grouped_reference_full(values, strengths, upstream):
  """Per-group separate forward + scores VJP + strength VJP."""
  outputs = np.empty_like(values)
  score_grads = np.empty_like(values)
  strength_grads = np.empty(BATCH, dtype=np.float64)
  for i in range(BATCH):
    op = numpy_ops.SoftRank(
        values[i], regularization_strength=float(strengths[i]))
    outputs[i] = op.compute()
    score_grads[i] = op.vjp(upstream[i])
    strength_grads[i] = op.strength_vjp(upstream[i])
  return outputs, score_grads, strength_grads


def grouped_strength_only(values, strengths, upstream):
  grads = np.empty(BATCH, dtype=np.float64)
  for i in range(BATCH):
    op = numpy_ops.SoftRank(
        values[i], regularization_strength=float(strengths[i]))
    op.compute()
    grads[i] = op.strength_vjp(upstream[i])
  return grads


def grouped_torch_legacy_scores(values, strengths, upstream):
  """Original per-row torch interface: scores gradient only."""
  outputs = []
  score_grads = []
  for i in range(BATCH):
    row = torch.from_numpy(values[i]).to(DTYPE).requires_grad_(True)
    grad_output = torch.from_numpy(upstream[i]).to(DTYPE)
    output = po.soft_rank(
        row.unsqueeze(0), regularization_strength=float(strengths[i]))[0]
    outputs.append(output.detach())
    score_grads.append(
        torch.autograd.grad(output, row, grad_outputs=grad_output)[0])
  return torch.stack(outputs), torch.stack(score_grads)


def batched_joint_autograd(values, strengths, upstream):
  x = torch.from_numpy(values).to(DTYPE).requires_grad_(True)
  gamma = torch.from_numpy(strengths).to(DTYPE).requires_grad_(True)
  go = torch.from_numpy(upstream).to(DTYPE)
  output = po.soft_rank(x, regularization_strength=gamma)
  output.backward(go)
  return output.detach(), x.grad.detach(), gamma.grad.detach()


def batched_explicit_strength_vjp(values, strengths, upstream):
  output, grad_strength = po.soft_rank_strength_vjp(
      torch.from_numpy(values).to(DTYPE),
      torch.from_numpy(strengths).to(DTYPE),
      torch.from_numpy(upstream).to(DTYPE))
  return output.detach(), grad_strength.detach()


def time_fn(fn, repeats=REPEATS):
  for _ in range(WARMUP):
    fn()
  samples = []
  for _ in range(repeats):
    start = time.perf_counter()
    fn()
    samples.append(time.perf_counter() - start)
  samples.sort()
  return {"median": samples[len(samples) // 2], "min": samples[0],
          "samples": samples}


def finite_difference_scale_spot_check():
  """Central FD w.r.t. strength on three n=1024 rows."""
  rng = np.random.default_rng(99)
  errors = []
  for strength in (0.1, 1.0, 5.0):
    values = rng.standard_normal(SIZE)
    upstream = rng.standard_normal(SIZE)
    op = numpy_ops.SoftRank(values, regularization_strength=strength)
    op.compute()
    analytic = op.strength_vjp(upstream)
    eps = 1e-6

    def loss(gamma):
      other = numpy_ops.SoftRank(
          values, regularization_strength=gamma)
      return float(np.dot(upstream, other.compute()))

    finite = (loss(strength + eps) - loss(strength - eps)) / (2 * eps)
    rel = abs(analytic - finite) / max(1.0, abs(finite))
    errors.append(rel)
    print("  FD spot check gamma=%-4s analytic=% .6e fd=% .6e relerr=%.2e"
          % (strength, analytic, finite, rel))
  return max(errors)


def main():
  torch.set_num_threads(max(1, os.cpu_count() or 1))
  values, strengths, upstream = build_batch()
  print("Batch: %d groups x %d elements; dtype=%s"
        % (BATCH, SIZE, DTYPE))
  print("Same-order groups: rows 0..15 share one score vector with "
        "strengths in [%g, %g]" % (strengths[0], strengths[15]))

  print("")
  print("[1] Correctness vs grouped separate evaluation + derivation")
  ref_out, ref_gx, ref_gg = grouped_reference_full(
      values, strengths, upstream)
  bat_out, bat_gx, bat_gg = batched_joint_autograd(
      values, strengths, upstream)
  np.testing.assert_allclose(bat_out.numpy(), ref_out,
                             rtol=1e-10, atol=1e-12)
  np.testing.assert_allclose(bat_gx.numpy(), ref_gx,
                             rtol=1e-10, atol=1e-12)
  np.testing.assert_allclose(bat_gg.numpy(), ref_gg,
                             rtol=1e-10, atol=1e-12)
  print("  per-row mode: output / scores-grad / strength-grad all match "
        "grouped reference (rtol=1e-10)")
  print("  strength grad range: [% .4e, % .4e]"
        % (float(bat_gg.min()), float(bat_gg.max())))

  shared_gamma = 1.0
  shared_ref = 0.0
  for i in range(BATCH):
    op = numpy_ops.SoftRank(values[i],
                            regularization_strength=shared_gamma)
    op.compute()
    shared_ref += op.strength_vjp(upstream[i])
  shared = torch.tensor(shared_gamma, dtype=DTYPE, requires_grad=True)
  x_shared = torch.from_numpy(values).to(DTYPE).requires_grad_(True)
  y_shared = po.soft_rank(x_shared, regularization_strength=shared)
  y_shared.backward(torch.from_numpy(upstream).to(DTYPE))
  np.testing.assert_allclose(shared.grad.numpy(), shared_ref,
                             rtol=1e-10, atol=1e-8)
  print("  shared scalar mode: 0-d strength grad = %.10e matches sum of "
        "row VJPs" % float(shared.grad))

  explicit_out, explicit_gg = batched_explicit_strength_vjp(
      values, strengths, upstream)
  np.testing.assert_allclose(explicit_gg.numpy(), ref_gg,
                             rtol=1e-12, atol=1e-12)
  print("  explicit soft_rank_strength_vjp entry matches autograd backward")

  print("")
  print("[2] Finite-difference spot checks at n=%d" % SIZE)
  max_fd_err = finite_difference_scale_spot_check()
  if max_fd_err > 1e-5:
    raise AssertionError("scale FD mismatch: %r" % max_fd_err)

  print("")
  print("[3] Timing (median of %d runs after warmup, seconds)" % REPEATS)
  t_grouped_full = time_fn(
      lambda: grouped_reference_full(values, strengths, upstream))
  t_batched_joint = time_fn(
      lambda: batched_joint_autograd(values, strengths, upstream))
  t_grouped_strength = time_fn(
      lambda: grouped_strength_only(values, strengths, upstream))
  t_explicit_strength = time_fn(
      lambda: batched_explicit_strength_vjp(values, strengths, upstream))
  t_legacy_torch = time_fn(
      lambda: grouped_torch_legacy_scores(values, strengths, upstream))

  rows = [
      ("grouped numpy: forward+scores VJP+strength VJP", t_grouped_full),
      ("batched joint autograd: soft_rank+backward", t_batched_joint),
      ("grouped numpy: strength VJP only", t_grouped_strength),
      ("new explicit soft_rank_strength_vjp", t_explicit_strength),
      ("grouped legacy torch soft_rank+scores grad", t_legacy_torch),
  ]
  baseline = t_grouped_full["median"]
  for name, timing in rows:
    print("  %-58s median=%7.4f min=%7.4f  vs grouped-full %5.2fx"
          % (name, timing["median"], timing["min"],
             baseline / timing["median"]))

  print("")
  print("[4] Derivative tensor footprint")
  print("  output / scores grad: %s = %d float64 elements (%.2f MiB)"
        % (tuple(bat_out.shape), bat_out.numel(),
           bat_out.numel() * 8 / 2**20))
  print("  per-row strength grad: %s = %d elements"
        % (tuple(bat_gg.shape), bat_gg.numel()))
  dense_row_jacobian = BATCH * SIZE * SIZE
  print("  a dense per-row Jacobian would be %d elements (%.1f MiB); "
        "a whole-batch cross derivative would be %d elements"
        % (dense_row_jacobian, dense_row_jacobian * 8 / 2**20,
           BATCH * BATCH * SIZE * SIZE))
  print("  the implementation only materializes (B, n) vectors and (B,) "
        "strength grads; no per-scalar re-sort and no six-dimensional "
        "derivative tensor.")

  print("")
  print("ALL SCALE CHECKS PASSED")


if __name__ == "__main__":
  main()
