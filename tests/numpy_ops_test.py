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

"""Tests for numpy_ops.py."""

import itertools
import tracemalloc
import unittest
from absl.testing import parameterized
from fast_soft_sort import numpy_ops
import numpy as np


def _num_jacobian(theta, f, eps=1e-9):
  n_classes = len(theta)
  ret = np.zeros((n_classes, n_classes))

  for i in range(n_classes):
    theta_ = theta.copy()
    theta_[i] += eps
    val = f(theta_)
    theta_[i] -= 2 * eps
    val2 = f(theta_)
    ret[i] = (val - val2) / (2 * eps)

  return ret.T


GAMMAS = (0.1, 1.0, 10.0)
DIRECTIONS = ("ASCENDING", "DESCENDING")
REGULARIZERS = ("l2", "kl")
CLASSES = (numpy_ops.Isotonic, numpy_ops.Projection)


class IsotonicProjectionTest(parameterized.TestCase):

  @parameterized.parameters(itertools.product(CLASSES, REGULARIZERS))
  def test_jvp_and_vjp_against_numerical_jacobian(self, cls, regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    w = np.arange(5)[::-1]
    v = rng.randn(5)

    f = lambda x: cls(x, w, regularization=regularization).compute()
    J = _num_jacobian(theta, f)

    obj = cls(theta, w, regularization=regularization)
    obj.compute()

    out = obj.jvp(v)
    np.testing.assert_array_almost_equal(J.dot(v), out)

    out = obj.vjp(v)
    np.testing.assert_array_almost_equal(v.dot(J), out)


class SoftRankTest(parameterized.TestCase):

  @parameterized.parameters(itertools.product(DIRECTIONS, REGULARIZERS))
  def test_soft_rank_converges_to_hard(self, direction, regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    soft_rank = numpy_ops.SoftRank(theta, regularization_strength=1e-3,
                                   direction=direction,
                                   regularization=regularization)
    out = numpy_ops.rank(theta, direction=direction)
    out2 = soft_rank.compute()
    np.testing.assert_array_almost_equal(out, out2)

  @parameterized.parameters(itertools.product(GAMMAS, DIRECTIONS, REGULARIZERS))
  def test_soft_rank_jvp_and_vjp_against_numerical_jacobian(self,
                                                            regularization_strength,
                                                            direction,
                                                            regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    v = rng.randn(5)

    f = lambda x: numpy_ops.SoftRank(
        x, regularization_strength=regularization_strength, direction=direction,
        regularization=regularization).compute()
    J = _num_jacobian(theta, f)

    soft_rank = numpy_ops.SoftRank(
        theta, regularization_strength=regularization_strength,
        direction=direction, regularization=regularization)
    soft_rank.compute()

    out = soft_rank.jvp(v)
    np.testing.assert_array_almost_equal(J.dot(v), out, 1e-6)

    out = soft_rank.vjp(v)
    np.testing.assert_array_almost_equal(v.dot(J), out, 1e-6)

    out = soft_rank.jacobian()
    np.testing.assert_array_almost_equal(J, out, 1e-6)

  @parameterized.parameters(itertools.product(GAMMAS, DIRECTIONS, REGULARIZERS))
  def test_soft_rank_works_with_lists(self, regularization_strength, direction,
                         regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    ranks1 = numpy_ops.SoftRank(theta,
                                regularization_strength=regularization_strength,
                                direction=direction,
                                regularization=regularization).compute()
    ranks2 = numpy_ops.SoftRank(list(theta),
                                regularization_strength=regularization_strength,
                                direction=direction,
                                regularization=regularization).compute()
    np.testing.assert_array_almost_equal(ranks1, ranks2)


class SoftSortTest(parameterized.TestCase):

  @parameterized.parameters(itertools.product(DIRECTIONS, REGULARIZERS))
  def test_soft_sort_converges_to_hard(self, direction, regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    soft_sort = numpy_ops.SoftSort(
        theta, regularization_strength=1e-3, direction=direction,
        regularization=regularization)
    sort = numpy_ops.Sort(theta, direction=direction)
    out = sort.compute()
    out2 = soft_sort.compute()
    np.testing.assert_array_almost_equal(out, out2)

  @parameterized.parameters(itertools.product(GAMMAS, DIRECTIONS, REGULARIZERS))
  def test_soft_sort_jvp(self, regularization_strength, direction,
                         regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    v = rng.randn(5)

    f = lambda x: numpy_ops.SoftSort(
        x, regularization_strength=regularization_strength,
        direction=direction, regularization=regularization).compute()
    J = _num_jacobian(theta, f)

    soft_sort = numpy_ops.SoftSort(
        theta, regularization_strength=regularization_strength,
        direction=direction, regularization=regularization)
    soft_sort.compute()

    out = soft_sort.jvp(v)
    np.testing.assert_array_almost_equal(J.dot(v), out, 1e-6)

    out = soft_sort.vjp(v)
    np.testing.assert_array_almost_equal(v.dot(J), out, 1e-6)

    out = soft_sort.jacobian()
    np.testing.assert_array_almost_equal(J, out, 1e-6)

  @parameterized.parameters(itertools.product(GAMMAS, DIRECTIONS, REGULARIZERS))
  def test_soft_sort_works_with_lists(self, regularization_strength, direction,
                         regularization):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    sort1 = numpy_ops.SoftSort(theta,
                               regularization_strength=regularization_strength,
                               direction=direction,
                               regularization=regularization).compute()
    sort2 = numpy_ops.SoftSort(list(theta),
                               regularization_strength=regularization_strength,
                               direction=direction,
                               regularization=regularization).compute()
    np.testing.assert_array_almost_equal(sort1, sort2)


class SortTest(parameterized.TestCase):

  @parameterized.parameters(itertools.product(DIRECTIONS))
  def test_sort_jvp(self, direction):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    v = rng.randn(5)

    f = lambda x: numpy_ops.Sort(x, direction=direction).compute()
    J = _num_jacobian(theta, f)

    sort = numpy_ops.Sort(theta, direction=direction)
    sort.compute()

    out = sort.jvp(v)
    np.testing.assert_array_almost_equal(J.dot(v), out)

    out = sort.vjp(v)
    np.testing.assert_array_almost_equal(v.dot(J), out)

  @parameterized.parameters(itertools.product(DIRECTIONS))
  def test_sort_works_with_lists(self, direction):
    rng = np.random.RandomState(0)
    theta = rng.randn(5)
    sort_numpy = numpy_ops.Sort(theta, direction=direction).compute()
    sort_list = numpy_ops.Sort(list(theta), direction=direction).compute()
    np.testing.assert_array_almost_equal(sort_numpy, sort_list)


class PartitionRegressionTest(unittest.TestCase):
  """Scale-independent block derivatives for close calibration scores."""

  def _central_difference(self, operator_cls, values, perturbation, step,
                           **kwargs):
    operator = operator_cls(values, **kwargs)
    solution = operator.compute()
    plus = operator_cls(values + step * perturbation, **kwargs).compute()
    minus = operator_cls(values - step * perturbation, **kwargs).compute()
    finite_difference = (plus - minus) / (2.0 * step)
    return operator, solution, finite_difference

  def test_close_distinct_values_keep_independent_blocks(self):
    values = np.linspace(0.0, 1e-10, 9)[::-1]
    direction = np.arange(9, dtype=np.float64)
    operator, solution, finite = self._central_difference(
        numpy_ops.Isotonic, values, direction, 1e-12,
        input_w=np.zeros(9))

    self.assertEqual(numpy_ops._partition(solution), [1] * 9)
    jvp = operator.jvp(direction)
    np.testing.assert_allclose(jvp, direction, atol=1e-12, rtol=0.0)
    np.testing.assert_allclose(jvp, finite, atol=1e-6, rtol=0.0)

  def test_genuine_equal_block_shares_direction_derivative(self):
    values = np.array([10.0, 9.0, 8.0, 0.0, 1.0, 2.0,
                       0.5, 0.2, 0.0])
    direction = np.array([-2.0, -1.0, 0.0, 1.0, 2.0, 3.0,
                          4.0, 5.0, 6.0])
    operator, solution, finite = self._central_difference(
        numpy_ops.Isotonic, values, direction, 1e-6,
        input_w=np.zeros(9))

    self.assertEqual(numpy_ops._partition(solution),
                     [1, 1, 1, 3, 1, 1, 1])
    jvp = operator.jvp(direction)
    np.testing.assert_allclose(jvp[3:6], np.full(3, 2.0),
                               atol=1e-12, rtol=0.0)
    np.testing.assert_allclose(jvp, finite, atol=1e-6, rtol=0.0)

    upstream = np.ones(9)
    vjp = operator.vjp(upstream)
    np.testing.assert_allclose(vjp[3:6], np.ones(3),
                               atol=1e-12, rtol=0.0)
    self.assertAlmostEqual(np.dot(vjp, direction),
                           np.dot(upstream, jvp), places=10)

  def test_mixed_batch_boundaries_match_single_runs(self):
    near_values = np.linspace(0.0, 1e-10, 9)[::-1]
    grouped_values = np.array([10.0, 9.0, 8.0, 0.0, 1.0, 2.0,
                                0.5, 0.2, 0.0])
    group_direction = np.array([-2.0, -1.0, 0.0, 1.0, 2.0, 3.0,
                                 4.0, 5.0, 6.0])
    cases = [(near_values, np.arange(9, dtype=np.float64)),
             (grouped_values, group_direction)]

    expected = []
    for values, direction in cases:
      operator = numpy_ops.Isotonic(values, np.zeros_like(values))
      operator.compute()
      expected.append(operator.jvp(direction))

    for batch_size in (1, 2):
      actual = []
      for start in range(0, len(cases), batch_size):
        for values, direction in cases[start:start + batch_size]:
          operator = numpy_ops.Isotonic(values, np.zeros_like(values))
          operator.compute()
          actual.append(operator.jvp(direction))
      for got, want in zip(actual, expected):
        np.testing.assert_array_equal(got, want)

  def test_unit_change_preserves_block_membership(self):
    values = np.linspace(0.0, 1e-10, 9)[::-1]
    direction = np.arange(9, dtype=np.float64)
    reference = numpy_ops.Isotonic(values, np.zeros(9))
    reference.compute()
    expected = reference.jvp(direction)

    for scale in (1e-8, 1.0, 1e8):
      scaled = numpy_ops.Isotonic(values * scale, np.zeros(9))
      solution = scaled.compute()
      self.assertEqual(numpy_ops._partition(solution), [1] * 9)
      scaled_jvp = scaled.jvp(direction * scale) / scale
      np.testing.assert_allclose(scaled_jvp, expected,
                                 atol=1e-12, rtol=0.0)

  def test_soft_sort_close_scores_match_directional_difference(self):
    values = np.linspace(0.0, 9e-4, 9)
    direction = np.arange(9, dtype=np.float64)
    operator, _, finite = self._central_difference(
        numpy_ops.SoftSort, values, direction, 1e-7,
        direction="ASCENDING", regularization_strength=1.0)

    self.assertEqual(
        len(numpy_ops._partition(operator.isotonic_.solution_)), 9)
    jvp = operator.jvp(direction)
    np.testing.assert_allclose(jvp, direction, atol=1e-8, rtol=0.0)
    np.testing.assert_allclose(jvp, finite, atol=1e-6, rtol=0.0)

  def test_large_input_with_equal_groups_has_bounded_workspace(self):
    size = 31000
    values = np.linspace(0.0, 1e-10, size)[::-1].copy()
    equal_groups = ((1000, 4), (9000, 7), (21000, 11))
    for start, group_size in equal_groups:
      values[start:start + group_size] = values[start]

    operator = numpy_ops.Isotonic(values, np.zeros(size))
    solution = operator.compute()
    sizes = numpy_ops._partition(solution)

    self.assertEqual([block_size for block_size in sizes if block_size > 1],
                     [4, 7, 11])
    self.assertEqual(len(sizes), size - 19)

    upstream = np.ones(size)
    tracemalloc.start()
    try:
      gradient = operator.vjp(upstream)
      _, peak_memory = tracemalloc.get_traced_memory()
    finally:
      tracemalloc.stop()

    self.assertEqual(gradient.shape, (size,))
    self.assertLess(peak_memory, 2 * 1024 * 1024)


if __name__ == "__main__":
  unittest.main()
