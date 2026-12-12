"""Tests for memory-bounded selected-row Jacobian entries."""

import tracemalloc
import unittest
import warnings

import numpy as np

from fast_soft_sort import numpy_ops


warnings.filterwarnings("ignore", message="Numba could not be imported")


def numerical_jacobian(values, function, eps=1e-6):
  """Return J with shape (len(values), len(values)), J[output, input]."""
  size = len(values)
  columns = np.empty((size, size), dtype=np.float64)
  for input_index in range(size):
    perturbation = np.zeros(size, dtype=np.float64)
    perturbation[input_index] = eps
    plus = function(values + perturbation)
    minus = function(values - perturbation)
    columns[:, input_index] = (plus - minus) / (2.0 * eps)
  return columns.T


def make_ranker(values, direction, regularization, strength=1.0):
  return numpy_ops.SoftRank(
      values.copy(),
      direction=direction,
      regularization_strength=strength,
      regularization=regularization)


class RowJacobianTest(unittest.TestCase):

  def test_four_rows_match_full_and_numerical_jacobian(self):
    rng = np.random.RandomState(20261212)
    values = rng.randn(7)
    requested = [0, 2, 5, 6]

    for direction in ("ASCENDING", "DESCENDING"):
      for regularization in ("l2", "kl"):
        with self.subTest(direction=direction,
                          regularization=regularization):
          ranker = make_ranker(values, direction, regularization)
          ranker.compute()
          full_jacobian = ranker.jacobian()
          rows = ranker.jacobian_rows(requested)

          self.assertEqual(rows.shape, (len(requested), values.size))
          np.testing.assert_allclose(
              rows, full_jacobian[requested], rtol=1e-10, atol=1e-12)

          numerical = numerical_jacobian(
              values,
              lambda x, d=direction, r=regularization: make_ranker(
                  x, d, r).compute(),
              eps=1e-6)
          np.testing.assert_allclose(
              rows, numerical[requested], rtol=2e-5, atol=2e-6)

  def test_repeated_negative_and_empty_indices(self):
    rng = np.random.RandomState(42)
    values = rng.randn(8)
    requested = [0, 7, -1, -8, 2, 0]
    expected_positions = np.array([0, 7, 7, 0, 2, 0], dtype=np.intp)

    for direction in ("ASCENDING", "DESCENDING"):
      for regularization in ("l2", "kl"):
        with self.subTest(direction=direction,
                          regularization=regularization):
          ranker = make_ranker(values, direction, regularization)
          ranker.compute()
          full_jacobian = ranker.jacobian()
          rows = ranker.jacobian_rows(requested)

          self.assertEqual(rows.shape, (len(requested), values.size))
          np.testing.assert_allclose(
              rows, full_jacobian[expected_positions],
              rtol=1e-10, atol=1e-12)
          np.testing.assert_array_equal(rows[1], rows[2])
          np.testing.assert_array_equal(rows[0], rows[3])
          np.testing.assert_array_equal(rows[0], rows[5])
          np.testing.assert_allclose(
              ranker.jacobian_row(-1), full_jacobian[-1],
              rtol=1e-10, atol=1e-12)

          empty_rows = ranker.jacobian_rows([])
          self.assertEqual(empty_rows.shape, (0, values.size))
          self.assertEqual(empty_rows.dtype.kind, "f")

          empty_adjoint = ranker.vjp_rows([], [])
          self.assertEqual(empty_adjoint.shape, (values.size,))
          np.testing.assert_array_equal(empty_adjoint, np.zeros(values.size))

          module_rows = numpy_ops.jacobian_rows(ranker, requested)
          np.testing.assert_allclose(module_rows, rows, rtol=1e-12)
          module_adjoint = numpy_ops.vjp_rows(ranker, [], [])
          np.testing.assert_array_equal(module_adjoint, empty_adjoint)

  def test_invalid_indices_and_cotangent_shapes_are_clear(self):
    ranker = make_ranker(np.arange(6, dtype=float), "DESCENDING", "l2")
    ranker.compute()

    invalid_indices = (
        [6],
        [-7],
        [[0]],
        [0.0],
        "0",
    )
    for indices in invalid_indices:
      with self.subTest(indices=indices):
        with self.assertRaises((IndexError, TypeError, ValueError)):
          ranker.jacobian_rows(indices)

    with self.assertRaises(IndexError):
      ranker.vjp_rows([6], [1.0])
    with self.assertRaises(ValueError):
      ranker.vjp_rows([0, 1], [1.0])
    with self.assertRaises(ValueError):
      ranker.vjp_rows([], [1.0])
    with self.assertRaises(ValueError):
      ranker.vjp_rows([0], [[1.0]])

  def test_duplicate_row_adjoint_contributions_add(self):
    rng = np.random.RandomState(7)
    values = rng.randn(6)
    indices = [0, 0, 5, 5]
    cotangents = np.array([2.0, 3.0, -1.0, 4.0])

    for direction in ("ASCENDING", "DESCENDING"):
      for regularization in ("l2", "kl"):
        with self.subTest(direction=direction,
                          regularization=regularization):
          ranker = make_ranker(values, direction, regularization)
          ranker.compute()
          full_jacobian = ranker.jacobian()
          rows = ranker.jacobian_rows(indices)

          adjoint = ranker.vjp_rows(indices, cotangents)
          from_rows = rows.T.dot(cotangents)
          np.testing.assert_allclose(
              adjoint, from_rows, rtol=1e-11, atol=1e-12)

          first_row = ranker.jacobian_row(0)
          last_row = ranker.jacobian_row(-1)
          expected = 5.0 * first_row + 3.0 * last_row
          np.testing.assert_allclose(
              adjoint, expected, rtol=1e-11, atol=1e-12)

          sparse_seed = np.zeros(values.size)
          sparse_seed[0] = 5.0
          sparse_seed[-1] = 3.0
          np.testing.assert_allclose(
              adjoint, ranker.vjp(sparse_seed), rtol=1e-11, atol=1e-12)
          np.testing.assert_allclose(
              adjoint, full_jacobian.T.dot(sparse_seed),
              rtol=1e-11, atol=1e-12)

          duplicated_default = ranker.vjp_rows([2, 2])
          np.testing.assert_allclose(
              duplicated_default, 2.0 * ranker.jacobian_row(2),
              rtol=1e-12, atol=1e-12)

          integer_adjoint = ranker.vjp_rows([0, 0], [1, 1])
          np.testing.assert_allclose(
              integer_adjoint, 2.0 * first_row, rtol=1e-12, atol=1e-12)

  def test_forward_update_makes_row_derivatives_current(self):
    rng = np.random.RandomState(99)
    old_values = rng.randn(6)
    indices = [0, 2, 5]

    for direction in ("ASCENDING", "DESCENDING"):
      for regularization in ("l2", "kl"):
        with self.subTest(direction=direction,
                          regularization=regularization):
          ranker = make_ranker(old_values, direction, regularization)
          old_output = ranker.compute()
          old_rows = ranker.jacobian_rows(indices)

          new_values = rng.randn(6) * 3.0 + np.arange(6)
          ranker.values = new_values
          new_output = ranker.compute()
          new_rows = ranker.jacobian_rows(indices)
          full_new = ranker.jacobian()

          self.assertFalse(np.array_equal(old_output, new_output))
          self.assertFalse(np.allclose(old_rows, new_rows, atol=1e-8))
          np.testing.assert_allclose(
              new_rows, full_new[indices], rtol=1e-10, atol=1e-12)
          numerical_new = numerical_jacobian(
              new_values,
              lambda x, d=direction, r=regularization: make_ranker(
                  x, d, r).compute(),
              eps=1e-6)
          np.testing.assert_allclose(
              new_rows, numerical_new[indices], rtol=2e-5, atol=2e-6)

          mutable_values = rng.randn(6)
          mutable_ranker = numpy_ops.SoftRank(
              mutable_values, direction=direction,
              regularization=regularization)
          mutable_ranker.compute()
          before_update = mutable_ranker.jacobian_rows(indices)
          mutable_ranker.values[:] = rng.randn(6) * 4.0 + np.arange(6)
          mutable_ranker.compute()
          after_update = mutable_ranker.jacobian_rows(indices)
          np.testing.assert_allclose(
              after_update, mutable_ranker.jacobian()[indices],
              rtol=1e-10, atol=1e-12)
          self.assertFalse(np.allclose(before_update, after_update,
                                       atol=1e-8))

  def test_1536_element_hot_path_tiers_stay_row_scaled(self):
    rng = np.random.RandomState(1536)
    values = rng.randn(1536)
    tiers = (
        (4, np.array([0, 384, 768, 1535], dtype=np.intp)),
        (64, np.linspace(0, 1535, 64, dtype=np.intp)),
    )
    square_matrix_bytes = values.size ** 2 * np.dtype(np.float64).itemsize

    for regularization in ("l2", "kl"):
      with self.subTest(regularization=regularization):
        ranker = make_ranker(values, "DESCENDING", regularization)
        ranker.compute()

        for row_count, indices in tiers:
          with self.subTest(row_count=row_count):
            tracemalloc.start()
            try:
              rows = ranker.jacobian_rows(indices)
              _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
              tracemalloc.stop()

            self.assertEqual(rows.shape, (row_count, values.size))
            self.assertEqual(rows.dtype, np.float64)
            self.assertLess(peak_bytes, square_matrix_bytes)

            for position, index in enumerate(indices[:4]):
              np.testing.assert_allclose(
                  rows[position], ranker.jacobian_row(int(index)),
                  rtol=1e-10, atol=1e-12)

  def test_module_level_soft_rank_entries(self):
    rng = np.random.RandomState(123)
    values = rng.randn(5)
    indices = [0, 2, -1]

    for direction in ("ASCENDING", "DESCENDING"):
      for regularization in ("l2", "kl"):
        with self.subTest(direction=direction,
                          regularization=regularization):
          rows = numpy_ops.soft_rank_jacobian_rows(
              values, indices, direction=direction,
              regularization=regularization)
          ranker = make_ranker(values, direction, regularization)
          ranker.compute()
          np.testing.assert_allclose(
              rows, ranker.jacobian_rows(indices), rtol=1e-12)

          cotangents = np.array([1.5, -2.0, 0.25])
          adjoint = numpy_ops.soft_rank_vjp_rows(
              values, indices, cotangents, direction=direction,
              regularization=regularization)
          np.testing.assert_allclose(
              adjoint, ranker.vjp_rows(indices, cotangents),
              rtol=1e-12)


if __name__ == "__main__":
  unittest.main()
