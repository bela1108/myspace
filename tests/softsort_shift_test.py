"""Regression tests for shift-stable KL soft ranking."""

import unittest

import numpy as np

from fast_soft_sort.numpy_ops import SoftRank, rank


def _kl_ranks(values, regularization_strength=0.31):
  return SoftRank(
      values,
      regularization_strength=regularization_strength,
      regularization="kl",
  ).compute()


def _kl_forward_and_gradients(values, direction, upstream,
                             regularization_strength=0.31):
  operator = SoftRank(
      values,
      regularization_strength=regularization_strength,
      regularization="kl",
  )
  ranks = operator.compute()
  jvp = operator.jvp(direction)
  vjp = operator.vjp(upstream)
  return ranks, jvp, vjp


class KLShiftInvarianceTest(unittest.TestCase):

  def test_equal_and_nearly_equal_values_survive_large_shifts(self):
    values = np.array([
        0.20, 0.20, 1.00, 1.00, 0.50, 0.5000001, -0.40,
    ], dtype=np.float64)
    base = _kl_ranks(values)

    for shift in (1.0e6, -1.0e6, 1.0e7, -1.0e7):
      shifted = _kl_ranks(values + shift)
      np.testing.assert_allclose(shifted, base, rtol=1.0e-9, atol=1.0e-8)
      self.assertLess(
          float(np.max(np.abs(shifted - base))), 1.0e-8)

    close_values = np.array([0.0, 1.0e-10, 1.0, 1.0 + 1.0e-10, -2.0])
    for shift in (0.0, 1.0e3, -1.0e3):
      result = _kl_ranks(close_values, regularization_strength=0.1)
      self.assertGreater(result[1], result[0])
      self.assertGreater(result[3], result[2])

  def test_gradients_are_shift_invariant(self):
    rng = np.random.default_rng(17)
    values = rng.normal(size=48)
    direction = rng.normal(size=values.size)
    upstream = rng.normal(size=values.size)

    base_ranks, base_jvp, base_vjp = _kl_forward_and_gradients(
        values, direction, upstream, regularization_strength=0.8)

    for shift in (1.0e6, -1.0e6, 1.0e7, -1.0e7):
      shifted_ranks, shifted_jvp, shifted_vjp = _kl_forward_and_gradients(
          values + shift, direction, upstream, regularization_strength=0.8)

      np.testing.assert_allclose(
          shifted_ranks, base_ranks, rtol=1.0e-8, atol=1.0e-8)
      np.testing.assert_allclose(
          shifted_jvp, base_jvp, rtol=1.0e-8, atol=1.0e-8)
      np.testing.assert_allclose(
          shifted_vjp, base_vjp, rtol=1.0e-8, atol=1.0e-8)
      np.testing.assert_allclose(
          shifted_jvp @ upstream,
          direction @ shifted_vjp,
          rtol=1.0e-10,
          atol=1.0e-6,
      )

  def test_16000_element_load_alignment(self):
    size = 16000
    values = np.resize(
        [0.12, 0.10, 0.31, 0.10, 0.30, -0.13], size
    ).astype(np.float64)
    rng = np.random.default_rng(23)
    direction = rng.normal(size=size)
    upstream = rng.normal(size=size)

    base_ranks, base_jvp, base_vjp = _kl_forward_and_gradients(
        values, direction, upstream)
    expected_total = size * (size + 1) / 2.0
    np.testing.assert_allclose(
        base_ranks.sum(), expected_total, rtol=1.0e-8, atol=0.0)

    for shift in (1.0e6, -1.0e6, 9.999999e6, -9.999999e6):
      shifted_values = values + shift
      self.assertTrue(np.array_equal(rank(values), rank(shifted_values)))

      shifted_ranks, shifted_jvp, shifted_vjp = _kl_forward_and_gradients(
          shifted_values, direction, upstream)

      relative_difference = np.abs(shifted_ranks - base_ranks)
      relative_scale = np.maximum(np.abs(base_ranks), 1.0)
      relative_output_error = float(np.max(relative_difference / relative_scale))
      self.assertLess(relative_output_error, 1.0e-8)
      np.testing.assert_allclose(
          shifted_ranks.sum(), base_ranks.sum(), rtol=1.0e-10, atol=0.0)
      np.testing.assert_allclose(
          shifted_ranks.sum(), expected_total, rtol=1.0e-8, atol=0.0)

      np.testing.assert_allclose(
          shifted_jvp, base_jvp, rtol=1.0e-6, atol=1.0e-6)
      np.testing.assert_allclose(
          shifted_vjp, base_vjp, rtol=1.0e-6, atol=1.0e-6)
      np.testing.assert_allclose(
          shifted_jvp @ upstream,
          direction @ shifted_vjp,
          rtol=1.0e-8,
          atol=1.0e-6,
      )

  def test_large_shift_in_one_group_does_not_drift_other_group(self):
    other_values = np.sin(np.arange(4096) / 5.3)
    expected_other = _kl_ranks(other_values, regularization_strength=0.8)

    target_values = np.resize(
        [0.12, 0.10, 0.31, 0.10, 0.30, -0.13], 16000
    ).astype(np.float64)
    for shift in (1.0e7, -1.0e7):
      _kl_ranks(target_values + shift)
      actual_other = _kl_ranks(other_values, regularization_strength=0.8)
      np.testing.assert_array_equal(actual_other, expected_other)


if __name__ == "__main__":
  unittest.main()
