"""Numerical tests for the KL soft-sort path."""

import itertools
import time
import tracemalloc
import unittest

import numpy as np

from fast_soft_sort import numpy_ops


DIRECTIONS = ("ASCENDING", "DESCENDING")
STRENGTHS = (0.5, 1.0, 2.0, 10.0)


def _logsumexp(values):
  return np.logaddexp.reduce(np.asarray(values, dtype=np.float64))


def _compositions(n):
  """Yields all block partitions of range(n) as (start, end) pairs."""
  for mask in range(1 << (n - 1)):
    cuts = [i for i in range(1, n) if mask >> (i - 1) & 1]
    bounds = [0] + cuts + [n]
    yield [(bounds[i], bounds[i + 1]) for i in range(len(bounds) - 1)]


def _kl_reference_forward(values, direction, regularization_strength):
  """Solves the KL isotonic problem by explicit block partition search.

  For weights w and sorted values s, a block has dual value
  logsumexp(w_block) - logsumexp(s_block).  We enumerate every partition,
  keep the feasible ones whose block values are descending, and select the
  partition minimizing the KL isotonic objective.  The forward output is
  sign * (w - dual).
  """
  values = np.asarray(values, dtype=np.float64)
  n = len(values)
  sign = 1.0 if direction == "DESCENDING" else -1.0
  weights = np.arange(n, 0, -1, dtype=np.float64) / regularization_strength
  sorted_values = np.sort(sign * values)[::-1]

  best = None
  for blocks in _compositions(n):
    block_values = []
    objective = 0.0
    for start, end in blocks:
      log_w = _logsumexp(weights[start:end])
      log_s = _logsumexp(sorted_values[start:end])
      block_values.append(log_w - log_s)
      objective += np.exp(log_w) * (1.0 + log_s - log_w)

    block_values = np.asarray(block_values, dtype=np.float64)
    if np.any(np.diff(block_values) > 1e-10):
      continue
    if best is None or objective < best[0] - 1e-12:
      best = (objective, blocks, block_values)

  _, blocks, block_values = best
  output = np.zeros(n, dtype=np.float64)
  for (start, end), block_value in zip(blocks, block_values):
    output[start:end] = sign * (weights[start:end] - block_value)
  return output, blocks


def _blocks_from_sizes(sizes):
  blocks = []
  start = 0
  for size in sizes:
    blocks.append((start, start + size))
    start += size
  return blocks


def _partition(values, direction, regularization_strength, regularization):
  obj = numpy_ops.SoftSort(
      values, direction=direction,
      regularization_strength=regularization_strength,
      regularization=regularization)
  obj.compute()
  return tuple(_blocks_from_sizes(numpy_ops._partition(obj.isotonic_.solution_)))


def _forward(values, direction, regularization_strength, regularization):
  return numpy_ops.SoftSort(
      values, direction=direction,
      regularization_strength=regularization_strength,
      regularization=regularization).compute()


def _assert_partition_stable(test_case, values, direction, regularization_strength,
                             regularization, step_vector, eps):
  expected = _partition(values, direction, regularization_strength, regularization)
  for sign in (1.0, -1.0):
    shifted = values + sign * eps * step_vector
    actual = _partition(shifted, direction, regularization_strength,
                        regularization)
    test_case.assertEqual(expected, actual)
  return expected


class KlSoftSortForwardTest(unittest.TestCase):

  def test_singleton_blocks_match_hard_sort(self):
    values = np.array([4.0, 3.8, 4.2, 3.9, 4.1], dtype=np.float64)
    for direction in DIRECTIONS:
      output, blocks = _kl_reference_forward(values, direction, 1.0)
      self.assertEqual(blocks, [(i, i + 1) for i in range(len(values))])
      sorted_values = numpy_ops.Sort(values, direction=direction).compute()
      np.testing.assert_allclose(output, sorted_values, rtol=0, atol=1e-12)
      actual = _forward(values, direction, 1.0, "kl")
      np.testing.assert_allclose(actual, output, rtol=0, atol=1e-12)

  def test_merged_blocks_match_explicit_partition_definition(self):
    samples = (
        np.array([5.0, -10.1, 12.0, 0.0, 11.8, -30.0, 11.6, -10.0]),
        np.array([0.0, 7.9, -9.0, 7.8, -4.1, 8.0, -4.0]),
        np.array([3.0, -10.0, -2.0, 0.0, 20.0, -1.0]),
    )
    for values, direction, strength in itertools.product(
        samples, DIRECTIONS, STRENGTHS):
      reference, blocks = _kl_reference_forward(values, direction, strength)
      actual = _forward(values, direction, strength, "kl")
      np.testing.assert_allclose(actual, reference, rtol=1e-11, atol=1e-11)

      actual_blocks = _partition(values, direction, strength, "kl")
      self.assertEqual(actual_blocks, tuple(blocks))
      self.assertTrue(any(end - start > 1 for start, end in blocks))

      differences = np.diff(actual)
      if direction == "DESCENDING":
        self.assertTrue(np.all(differences <= 1e-11))
      else:
        self.assertTrue(np.all(differences >= -1e-11))

  def test_forward_on_both_sides_of_partition_switch(self):
    below = np.array([2.0, 1.001, 0.002])
    above = np.array([2.0, 0.999, -0.002])
    for values, expected_blocks in (
        (below, [(0, 1), (1, 2), (2, 3)]),
        (above, [(0, 3)])):
      reference, blocks = _kl_reference_forward(values, "DESCENDING", 1.0)
      self.assertEqual(blocks, expected_blocks)
      actual = _forward(values, "DESCENDING", 1.0, "kl")
      np.testing.assert_allclose(actual, reference, rtol=0, atol=1e-12)
      self.assertEqual(_partition(values, "DESCENDING", 1.0, "kl"),
                       tuple(blocks))


class KlSoftSortDerivativeTest(unittest.TestCase):

  def _check_jvp_and_vjp(self, values, direction, strength, regularization):
    obj = numpy_ops.SoftSort(
        values, direction=direction, regularization_strength=strength,
        regularization=regularization)
    obj.compute()
    rng = np.random.RandomState(1234)
    eps = 1e-6

    for _ in range(3):
      step = rng.randn(len(values))
      cotangent = rng.randn(len(values))
      _assert_partition_stable(self, values, direction, strength,
                               regularization, step, eps)

      numerical_jvp = (
          _forward(values + eps * step, direction, strength, regularization) -
          _forward(values - eps * step, direction, strength, regularization)
      ) / (2.0 * eps)
      np.testing.assert_allclose(obj.jvp(step), numerical_jvp,
                                 rtol=1e-6, atol=1e-7)

      def loss(x):
        return np.dot(
            _forward(x, direction, strength, regularization), cotangent)

      numerical_vjp_dot = (
          loss(values + eps * step) - loss(values - eps * step)
      ) / (2.0 * eps)
      np.testing.assert_allclose(np.dot(obj.vjp(cotangent), step),
                                 numerical_vjp_dot, rtol=1e-6, atol=1e-7)

      other_step = rng.randn(len(values))
      fourth = rng.randn(len(values))
      lhs = np.dot(obj.jvp(other_step), fourth)
      rhs = np.dot(other_step, obj.vjp(fourth))
      np.testing.assert_allclose(lhs, rhs, rtol=1e-10, atol=1e-10)

  def test_kl_merged_blocks_finite_difference_jvp_vjp(self):
    values = np.array([5.0, -10.1, 12.0, 0.0, 11.8, -30.0, 11.6, -10.0])
    for direction, strength in itertools.product(DIRECTIONS, (0.5, 1.0, 2.0)):
      self._check_jvp_and_vjp(values, direction, strength, "kl")

  def test_kl_ordinary_blocks_finite_difference_jvp_vjp(self):
    values = np.array([4.0, 3.8, 4.2, 3.9, 4.1])
    for direction in DIRECTIONS:
      self._check_jvp_and_vjp(values, direction, 1.0, "kl")

  def test_l2_full_regression(self):
    merged_values = np.array([60.0, 0.0, 140.0, 20.0, 120.0, 40.0, 100.0, 80.0])
    singleton_values = np.array([0.03, 0.07, 0.0, 0.05, 0.01, 0.06, 0.02, 0.04])
    for values in (merged_values, singleton_values):
      for direction, strength in itertools.product(
          DIRECTIONS, (0.1, 1.0, 10.0)):
        self._check_jvp_and_vjp(values, direction, strength, "l2")


class KlSoftSortScaleTest(unittest.TestCase):

  def test_large_warm_timing_and_merged_batch(self):
    merged_values = np.array([5.0, -10.1, 12.0, 0.0, 11.8, -30.0, 11.6, -10.0])
    merged_blocks = _partition(merged_values, "DESCENDING", 1.0, "kl")
    self.assertTrue(any(end - start > 1 for start, end in merged_blocks))

    n = 16384
    rng = np.random.RandomState(0)
    values = rng.randn(n)
    step = rng.randn(n)
    cotangent = rng.randn(n)

    def run_once():
      obj = numpy_ops.SoftSort(
          values, direction="DESCENDING", regularization_strength=1.0,
          regularization="kl")
      obj.compute()
      return obj, obj.jvp(step), obj.vjp(cotangent)

    for _ in range(3):
      run_once()

    elapsed = []
    for _ in range(5):
      start = time.perf_counter()
      obj, jvp, vjp = run_once()
      elapsed.append(time.perf_counter() - start)
      self.assertEqual(jvp.shape, (n,))
      self.assertEqual(vjp.shape, (n,))
      self.assertEqual(sum(numpy_ops._partition(obj.isotonic_.solution_)), n)

    median = float(np.median(elapsed))
    self.assertLess(median, 30.0)

    tracemalloc.start()
    obj, jvp, vjp = run_once()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    dense_jacobian_bytes = n * n * np.dtype(np.float64).itemsize
    self.assertLess(peak, dense_jacobian_bytes // 8)


if __name__ == "__main__":
  unittest.main()
