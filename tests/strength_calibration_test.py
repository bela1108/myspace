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

"""Acceptance tests for learnable soft-rank smoothing strength.

These tests cover the batched strength-gradient entry point added to
fast_soft_sort.pytorch_ops:

* batch-shared scalar strength (0-d tensor) vs independent per-row
  strengths (1-d tensor / sequence);
* analytic strength gradients aligned with independent finite differences,
  including a simultaneous perturbation of every input (scores and strength)
  for joint differentiation;
* explicit rejection of illegal strengths;
* exact gradient degeneration for rows in the stable hard-rank regime;
* equivalence with group-by-group (per-row) evaluation and differentiation,
  including the 64 groups x 1024 elements scale check.

The file uses only the standard library plus torch/numpy so it runs with
python -m unittest or pytest without absl-py.
"""

import os
import sys
import unittest

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fast_soft_sort import numpy_ops
from fast_soft_sort import pytorch_ops as po


DTYPE = torch.float64


def numpy_strength_fd(values, strength, grad_output, direction="ASCENDING",
                      regularization="l2", eps=1e-6):
  """Central finite difference of dot(grad_output, soft_rank(values, g))."""

  def loss(strength_value):
    op = numpy_ops.SoftRank(
        values, direction=direction,
        regularization_strength=strength_value,
        regularization=regularization)
    return float(np.dot(grad_output, op.compute()))

  return (loss(strength + eps) - loss(strength - eps)) / (2.0 * eps)


def torch_strength_fd(values, strength_spec, grad_output, row_index=None,
                      eps=1e-6):
  """Finite difference of a torch loss w.r.t. one strength scalar."""
  values_t = values.detach().cpu()
  grad_output_t = grad_output.detach().cpu()

  def loss(spec):
    output = po.soft_rank(values_t, regularization_strength=spec)
    return float((output * grad_output_t).sum())

  if row_index is None:
    center = float(strength_spec)
    return (loss(center + eps) - loss(center - eps)) / (2.0 * eps)

  base = np.asarray(strength_spec, dtype=np.float64).copy()
  plus = base.copy()
  minus = base.copy()
  plus[row_index] += eps
  minus[row_index] -= eps
  return (loss(torch.from_numpy(plus)) - loss(torch.from_numpy(minus))) / (
      2.0 * eps)


class NumpyStrengthDerivativeTest(unittest.TestCase):

  def test_strength_vjp_matches_finite_difference(self):
    rng = np.random.default_rng(1234)
    cases = (
        (5, 0.7, "ASCENDING", "l2"),
        (7, 1.0, "DESCENDING", "l2"),
        (16, 2.5, "ASCENDING", "l2"),
        (11, 0.4, "ASCENDING", "kl"),
        (9, 1.5, "DESCENDING", "kl"),
    )
    for n, strength, direction, regularization in cases:
      with self.subTest(n=n, strength=strength, direction=direction,
                        regularization=regularization):
        values = rng.standard_normal(n)
        upstream = rng.standard_normal(n)
        op = numpy_ops.SoftRank(
            values, direction=direction,
            regularization_strength=strength,
            regularization=regularization)
        op.compute()
        analytic = op.strength_vjp(upstream)
        finite = numpy_strength_fd(
            values, strength, upstream, direction, regularization,
            eps=1e-7 if regularization == "kl" else 1e-6)
        scale = max(1.0, abs(finite))
        self.assertLess(
            abs(analytic - finite) / scale, 2e-6,
            msg="analytic=%r fd=%r" % (analytic, finite))

  def test_sort_strength_vjp_matches_finite_difference(self):
    rng = np.random.default_rng(4321)
    for direction in ("ASCENDING", "DESCENDING"):
      values = rng.standard_normal(12)
      upstream = rng.standard_normal(12)
      strength = 3.0
      op = numpy_ops.SoftSort(
          values, direction=direction, regularization_strength=strength)
      op.compute()
      analytic = op.strength_vjp(upstream)

      def loss(gamma):
        return float(np.dot(
            upstream,
            numpy_ops.SoftSort(
                values, direction=direction,
                regularization_strength=gamma).compute()))

      finite = (loss(strength + 1e-6) - loss(strength - 1e-6)) / 2e-6
      self.assertLess(abs(analytic - finite) / max(1.0, abs(finite)), 1e-6)

  def test_illegal_strengths_rejected_at_numpy_layer(self):
    values = np.arange(6, dtype=np.float64)
    for bad in (0.0, -0.5, np.nan, np.inf, -np.inf):
      with self.subTest(bad=bad):
        with self.assertRaises(ValueError):
          numpy_ops.SoftRank(values, regularization_strength=bad)
        with self.assertRaises(ValueError):
          numpy_ops.SoftSort(values, regularization_strength=bad)


class BatchedTorchStrengthTest(unittest.TestCase):

  def setUp(self):
    torch.manual_seed(20261212)
    self.batch = 4
    self.n = 8
    self.values = torch.randn(self.batch, self.n, dtype=DTYPE)
    self.upstream = torch.randn(self.batch, self.n, dtype=DTYPE)

  def test_shared_scalar_strength_gradient_aligns_with_fd(self):
    strength = torch.tensor(1.0, dtype=DTYPE, requires_grad=True)
    values = self.values.clone().requires_grad_(True)
    output = po.soft_rank(values, regularization_strength=strength)
    loss = (output * self.upstream).sum()
    loss.backward()

    finite = torch_strength_fd(self.values, 1.0, self.upstream)
    self.assertIsNotNone(strength.grad)
    np.testing.assert_allclose(
        strength.grad.detach().numpy(), finite, rtol=1e-6, atol=1e-8)
    self.assertIsNotNone(values.grad)
    self.assertEqual(tuple(values.grad.shape), (self.batch, self.n))

  def test_per_row_strength_gradients_align_with_fd(self):
    strengths = torch.tensor([0.2, 1.0, 2.0, 5.0], dtype=DTYPE,
                             requires_grad=True)
    output = po.soft_rank(self.values, regularization_strength=strengths)
    (output * self.upstream).sum().backward()

    expected = np.array([
        torch_strength_fd(self.values, strengths.detach().numpy(),
                          self.upstream, row_index=i)
        for i in range(self.batch)])
    np.testing.assert_allclose(
        strengths.grad.detach().numpy(), expected, rtol=1e-6, atol=1e-8)

  def test_same_order_rows_can_have_different_strengths(self):
    base = torch.randn(24, dtype=DTYPE)
    values = base.unsqueeze(0).repeat(4, 1)
    strengths = torch.tensor([0.1, 0.5, 2.0, 8.0], dtype=DTYPE,
                             requires_grad=True)
    output = po.soft_rank(values, regularization_strength=strengths)
    self.assertEqual(tuple(output.shape), (4, 24))
    self.assertFalse(torch.allclose(output[0], output[1]))
    self.assertFalse(torch.allclose(output[1], output[3]))
    (output * torch.randn_like(output)).sum().backward()
    self.assertEqual(tuple(strengths.grad.shape), (4,))
    self.assertTrue(torch.all(torch.isfinite(strengths.grad)))
    self.assertGreater(float(strengths.grad.std()), 0.0)

  def test_joint_simultaneous_perturbation_matches_directional_fd(self):
    batch, n = 3, 7
    values = torch.randn(batch, n, dtype=DTYPE, requires_grad=True)
    upstream = torch.randn(batch, n, dtype=DTYPE)
    score_direction = torch.randn(batch, n, dtype=DTYPE)
    step = 1e-6

    strength = torch.tensor(1.0, dtype=DTYPE, requires_grad=True)
    output = po.soft_rank(values, regularization_strength=strength)
    (output * upstream).sum().backward()
    analytic = float(
        (values.grad * score_direction).sum() + strength.grad)
    with torch.no_grad():
      values_plus = values.detach() + step * score_direction
      values_minus = values.detach() - step * score_direction
      plus = po.soft_rank(values_plus,
                          regularization_strength=1.0 + step)
      minus = po.soft_rank(values_minus,
                           regularization_strength=1.0 - step)
    finite = float(((plus * upstream).sum() - (minus * upstream).sum())
                   / (2.0 * step))
    self.assertLess(abs(analytic - finite) / max(1.0, abs(finite)), 1e-6)

    values2 = torch.randn(batch, n, dtype=DTYPE, requires_grad=True)
    strengths = torch.tensor([0.3, 1.0, 4.0], dtype=DTYPE,
                             requires_grad=True)
    strength_direction = torch.randn(batch, dtype=DTYPE)
    output2 = po.soft_rank(values2, regularization_strength=strengths)
    (output2 * upstream).sum().backward()
    analytic2 = float(
        (values2.grad * score_direction).sum()
        + (strengths.grad * strength_direction).sum())
    with torch.no_grad():
      plus_g = strengths.detach() + step * strength_direction
      minus_g = strengths.detach() - step * strength_direction
      plus2 = po.soft_rank(values2.detach() + step * score_direction,
                           regularization_strength=plus_g)
      minus2 = po.soft_rank(values2.detach() - step * score_direction,
                            regularization_strength=minus_g)
    finite2 = float(((plus2 * upstream).sum() - (minus2 * upstream).sum())
                    / (2.0 * step))
    self.assertLess(abs(analytic2 - finite2) / max(1.0, abs(finite2)), 1e-6)

  def test_autograd_gradcheck_with_strength_input(self):
    cases = ((True, 1.0), (False, [0.5, 1.5, 3.0]))
    for shared, strength_value in cases:
      with self.subTest(shared=shared):
        values = torch.randn(3, 6, dtype=DTYPE, requires_grad=True)
        strength = torch.tensor(strength_value, dtype=DTYPE,
                                requires_grad=True)
        function = lambda x, gamma: po.soft_rank(
            x, regularization_strength=gamma)
        self.assertTrue(torch.autograd.gradcheck(
            function, (values, strength), eps=1e-6, atol=1e-4, rtol=1e-4))

  def test_explicit_strength_vjp_entry(self):
    grad_output = self.upstream
    output, grad_shared = po.soft_rank_strength_vjp(
        self.values, 1.0, grad_output)
    self.assertEqual(tuple(output.shape), (self.batch, self.n))
    self.assertEqual(tuple(grad_shared.shape), ())

    strengths = torch.tensor([0.2, 1.0, 2.0, 5.0], dtype=DTYPE)
    output_rows, grad_rows = po.soft_rank_strength_vjp(
        self.values, strengths, grad_output)
    self.assertEqual(tuple(grad_rows.shape), (self.batch,))

    learnable = strengths.clone().requires_grad_(True)
    y = po.soft_rank(self.values, regularization_strength=learnable)
    y.backward(grad_output)
    np.testing.assert_allclose(
        grad_rows.numpy(), learnable.grad.numpy(), rtol=1e-12, atol=1e-12)

    jvp_output, strength_jvp = po.soft_rank_strength_jvp(
        self.values, strengths)
    self.assertEqual(tuple(strength_jvp.shape), (self.batch, self.n))
    rebuilt = (strength_jvp * grad_output).sum(dim=1)
    np.testing.assert_allclose(
        rebuilt.numpy(), grad_rows.numpy(), rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(
        jvp_output.numpy(), output_rows.numpy(), rtol=1e-12, atol=1e-12)

    _, grad_python = po.soft_rank_strength_vjp(
        self.values, 1.0, grad_output)
    np.testing.assert_allclose(
        grad_python.numpy(), grad_shared.numpy(), rtol=1e-12, atol=1e-12)

  def test_illegal_strengths_rejected_by_torch_entry(self):
    values = self.values
    for bad in (0.0, -0.1, float("nan"), float("inf")):
      with self.subTest(bad=bad):
        with self.assertRaises(ValueError):
          po.soft_rank(values, regularization_strength=bad)
        with self.assertRaises(ValueError):
          po.soft_rank(values,
                      regularization_strength=torch.tensor(bad, dtype=DTYPE))
    with self.assertRaises(ValueError):
      po.soft_rank(values, regularization_strength=[1.0, 2.0])
    with self.assertRaises(ValueError):
      po.soft_rank(values,
                   regularization_strength=torch.tensor([1.0, 2.0]))
    with self.assertRaises(ValueError):
      po.soft_rank(values[:, :, None], regularization_strength=1.0)

  def test_hard_rank_rows_have_zero_strength_gradient(self):
    n = 32
    scores = torch.linspace(-5.0, 5.0, n, dtype=DTYPE)
    values = scores.unsqueeze(0).repeat(3, 1)
    strengths = torch.tensor([1e-6, 1e-7, 1e-8], dtype=DTYPE)
    upstream = torch.randn(3, n, dtype=DTYPE)
    output, grad_strength = po.soft_rank_strength_vjp(
        values, strengths, upstream)

    for row in range(3):
      hard = torch.from_numpy(
          numpy_ops.rank(scores.numpy(), direction="ASCENDING"))
      np.testing.assert_allclose(
          output[row].numpy(), hard.numpy(), rtol=0.0, atol=1e-12)
      _, jvp = po.soft_rank_strength_jvp(values[row:row + 1],
                                          float(strengths[row]))
      self.assertEqual(float(jvp.norm()), 0.0)
    np.testing.assert_array_equal(grad_strength.numpy(), np.zeros(3))

    learnable = strengths.clone().requires_grad_(True)
    y = po.soft_rank(values, regularization_strength=learnable)
    y.backward(torch.ones_like(y))
    np.testing.assert_array_equal(learnable.grad.numpy(), np.zeros(3))

    soft_values = torch.randn(2, 16, dtype=DTYPE)
    soft_strength = torch.tensor([0.5, 2.0], dtype=DTYPE)
    _, soft_grad = po.soft_rank_strength_vjp(
        soft_values, soft_strength, torch.randn(2, 16, dtype=DTYPE))
    self.assertTrue(torch.any(soft_grad != 0.0))

  def test_tensor_path_matches_grouped_reference(self):
    batch, n = 8, 32
    rng = np.random.default_rng(7)
    values_np = rng.standard_normal((batch, n))
    strengths = rng.uniform(0.05, 5.0, size=batch)
    upstream_np = rng.standard_normal((batch, n))
    upstream = torch.from_numpy(upstream_np)

    x_leaf = torch.from_numpy(values_np).requires_grad_(True)
    g_leaf = torch.from_numpy(strengths).requires_grad_(True)
    batched = po.soft_rank(x_leaf, regularization_strength=g_leaf)
    batched.backward(upstream)

    ref_outputs = []
    ref_x_grad = []
    ref_g_grad = []
    for i in range(batch):
      op = numpy_ops.SoftRank(
          values_np[i], regularization_strength=float(strengths[i]))
      ref_outputs.append(op.compute())
      ref_x_grad.append(op.vjp(upstream_np[i]))
      ref_g_grad.append(op.strength_vjp(upstream_np[i]))

    np.testing.assert_allclose(
        batched.detach().numpy(), np.stack(ref_outputs),
        rtol=1e-10, atol=1e-12)
    np.testing.assert_allclose(
        x_leaf.grad.numpy(), np.stack(ref_x_grad), rtol=1e-10, atol=1e-12)
    np.testing.assert_allclose(
        g_leaf.grad.numpy(), np.asarray(ref_g_grad),
        rtol=1e-10, atol=1e-12)

  def test_soft_sort_tensor_strength_and_hard_degeneration(self):
    values = torch.randn(3, 10, dtype=DTYPE)
    strengths = torch.tensor([0.5, 2.0, 5.0], dtype=DTYPE,
                             requires_grad=True)
    upstream = torch.randn(3, 10, dtype=DTYPE)
    output = po.soft_sort(values, regularization_strength=strengths)
    output.backward(upstream)
    self.assertEqual(tuple(strengths.grad.shape), (3,))

    scores = torch.linspace(0.0, 100.0, 64, dtype=DTYPE)
    hard_values = scores.unsqueeze(0)
    _, grad = po.soft_sort_strength_vjp(
        hard_values, 1e-3, torch.ones(1, 64, dtype=DTYPE))
    hard_sorted = torch.sort(scores, descending=False).values
    np.testing.assert_allclose(
        po.soft_sort(hard_values, regularization_strength=1e-3)[0].numpy(),
        hard_sorted.numpy(), rtol=0.0, atol=1e-10)
    self.assertEqual(float(grad), 0.0)


class BatchScaleComparisonTest(unittest.TestCase):
  """64 groups x 1024 elements: batched entry vs grouped evaluation."""

  def test_64_by_1024_matches_grouped_reference(self):
    batch, n = 64, 1024
    rng = np.random.default_rng(2026)
    base_order = rng.standard_normal(n)
    values_np = np.stack([
        base_order if i < 16 else rng.standard_normal(n)
        for i in range(batch)])
    strengths_np = np.concatenate([
        np.geomspace(1e-6, 10.0, 16),
        np.geomspace(0.02, 5.0, batch - 16)])
    upstream_np = rng.standard_normal((batch, n))

    x = torch.from_numpy(values_np).requires_grad_(True)
    gamma = torch.from_numpy(strengths_np).requires_grad_(True)
    upstream = torch.from_numpy(upstream_np)
    output = po.soft_rank(x, regularization_strength=gamma)
    output.backward(upstream)

    ref_output = np.empty_like(values_np)
    ref_x_grad = np.empty_like(values_np)
    ref_g_grad = np.zeros(batch, dtype=np.float64)
    for i in range(batch):
      op = numpy_ops.SoftRank(
          values_np[i],
          regularization_strength=float(strengths_np[i]))
      ref_output[i] = op.compute()
      ref_x_grad[i] = op.vjp(upstream_np[i])
      ref_g_grad[i] = op.strength_vjp(upstream_np[i])

    np.testing.assert_allclose(
        output.detach().numpy(), ref_output, rtol=1e-10, atol=1e-12)
    np.testing.assert_allclose(
        x.grad.numpy(), ref_x_grad, rtol=1e-10, atol=1e-12)
    np.testing.assert_allclose(
        gamma.grad.numpy(), ref_g_grad, rtol=1e-10, atol=1e-12)

    self.assertEqual(tuple(output.shape), (batch, n))
    self.assertEqual(tuple(x.grad.shape), (batch, n))
    self.assertEqual(tuple(gamma.grad.shape), (batch,))

    shared = torch.tensor(1.0, dtype=DTYPE, requires_grad=True)
    x2 = torch.from_numpy(values_np).requires_grad_(True)
    y_shared = po.soft_rank(x2, regularization_strength=shared)
    y_shared.backward(upstream)
    shared_reference = 0.0
    for i in range(batch):
      op = numpy_ops.SoftRank(values_np[i], regularization_strength=1.0)
      op.compute()
      shared_reference += op.strength_vjp(upstream_np[i])
    np.testing.assert_allclose(
        shared.grad.numpy(), shared_reference, rtol=1e-10, atol=1e-8)


if __name__ == "__main__":
  unittest.main(verbosity=2)
