"""Regression tests for exact integer identity in hard sorting."""

import unittest
from unittest import mock

import numpy as np

from fast_soft_sort import numpy_ops


LOAD_SIZE = 180_000


def _expected_order(values, direction):
  expected = np.sort(values)
  if direction == "DESCENDING":
    expected = expected[::-1]
  return expected


def _assert_permutation_matches_output(test_case, sorter, values, output):
  permutation = sorter.permutation_
  test_case.assertEqual(permutation.dtype.kind, "i")
  test_case.assertEqual(permutation.shape, (len(values),))
  np.testing.assert_array_equal(output, values[permutation])
  np.testing.assert_array_equal(np.sort(permutation), np.arange(len(values)))

  inverse = numpy_ops._inv_permutation(permutation)
  np.testing.assert_array_equal(inverse[permutation], np.arange(len(values)))
  return permutation, inverse


def _make_int64_ids(rng):
  info = np.iinfo(np.int64)
  ids = rng.integers(
      info.min, info.max, size=LOAD_SIZE, dtype=np.int64)
  special = np.array([
      info.min,
      info.min + 1,
      info.min + 2,
      info.min + 1024,
      -2**62,
      -1,
      -1,
      0,
      0,
      1,
      2**62,
      info.max - 1,
      info.max,
      info.max,
  ], dtype=np.int64)
  ids[:special.size] = special
  return ids


def _make_uint64_ids(rng):
  info = np.iinfo(np.uint64)
  low = rng.integers(0, np.iinfo(np.uint32).max,
                     size=LOAD_SIZE, dtype=np.uint64)
  high = rng.integers(0, np.iinfo(np.uint32).max,
                      size=LOAD_SIZE, dtype=np.uint64)
  ids = (high << np.uint64(32)) | low
  special = np.array([
      0,
      0,
      1,
      1,
      2**53,
      2**53 + 1,
      2**53 + 2,
      2**63,
      2**63 + 1,
      2**63 + 2,
      info.max - 2048,
      info.max - 1024,
      info.max - 1,
      info.max,
  ], dtype=np.uint64)
  ids[:special.size] = special
  return ids


class IntegerIdentitySortTest(unittest.TestCase):

  def test_extreme_and_near_float_spacing_ids_are_exact(self):
    int64_info = np.iinfo(np.int64)
    uint64_info = np.iinfo(np.uint64)
    cases = (
        np.array([
            int64_info.max,
            int64_info.max - 1,
            int64_info.min + 1024,
            int64_info.min + 2,
            int64_info.min + 1,
            int64_info.min,
            int64_info.min,
        ], dtype=np.int64),
        np.array([
            uint64_info.max,
            uint64_info.max - 1,
            uint64_info.max - 2048,
            2**63 + 2,
            2**63 + 1,
            2**63,
            2**63,
            1,
            0,
            0,
        ], dtype=np.uint64),
    )

    for values in cases:
      with self.subTest(dtype=values.dtype.name):
        float_values = values.astype(np.float64)
        self.assertLess(len(np.unique(float_values)), len(values))

        for direction in ("ASCENDING", "DESCENDING"):
          with self.subTest(direction=direction):
            output = numpy_ops.sort(values, direction=direction)
            expected = _expected_order(values, direction)

            np.testing.assert_array_equal(output, expected)
            self.assertEqual(output.dtype, values.dtype)

            sorter = numpy_ops.Sort(values, direction=direction)
            class_output = sorter.compute()
            np.testing.assert_array_equal(class_output, expected)
            _assert_permutation_matches_output(
                self, sorter, values, class_output)

  def test_distinct_integer_neighbors_remain_ordered(self):
    pairs = (
        np.array([np.iinfo(np.int64).max - 1, np.iinfo(np.int64).max],
                 dtype=np.int64),
        np.array([np.iinfo(np.int64).min, np.iinfo(np.int64).min + 1],
                 dtype=np.int64),
        np.array([2**63, 2**63 + 1], dtype=np.uint64),
        np.array([np.iinfo(np.uint64).max - 1,
                  np.iinfo(np.uint64).max], dtype=np.uint64),
    )

    for values in pairs:
      with self.subTest(dtype=values.dtype.name):
        ascending = numpy_ops.sort(values, "ASCENDING")
        descending = numpy_ops.sort(values, "DESCENDING")

        np.testing.assert_array_equal(ascending, values)
        np.testing.assert_array_equal(descending, values[::-1])
        self.assertEqual(ascending.dtype, values.dtype)
        self.assertEqual(descending.dtype, values.dtype)

  def test_equal_ids_keep_original_row_attribution(self):
    values = np.array([7, 7, -3, -3,
                       np.iinfo(np.int64).min, np.iinfo(np.int64).min],
                      dtype=np.int64)
    parent_rows = np.arange(len(values), dtype=np.int64)

    for direction in ("ASCENDING", "DESCENDING"):
      with self.subTest(direction=direction):
        sorter = numpy_ops.Sort(values, direction)
        output = sorter.compute()
        permutation = sorter.permutation_
        attributed_rows = parent_rows[permutation]

        np.testing.assert_array_equal(output, values[permutation])
        np.testing.assert_array_equal(values[attributed_rows], output)
        np.testing.assert_array_equal(
            np.sort(attributed_rows), parent_rows)


class LargeIntegerIdSortTest(unittest.TestCase):

  @classmethod
  def setUpClass(cls):
    rng = np.random.default_rng(20261212)
    cls.ids_by_dtype = (
        ("int64", _make_int64_ids(rng)),
        ("uint64", _make_uint64_ids(rng)),
    )
    cls.tangent = np.sin(np.arange(LOAD_SIZE, dtype=np.float64))
    cls.cotangent = np.cos(np.arange(LOAD_SIZE, dtype=np.float64))

  def test_180000_ids_directions_strides_and_gradients(self):
    parent_rows = np.arange(LOAD_SIZE, dtype=np.int64)
    view_to_parent = np.arange(LOAD_SIZE - 1, -1, -1, dtype=np.int64)

    for dtype_name, ids in self.ids_by_dtype:
      for direction in ("ASCENDING", "DESCENDING"):
        with self.subTest(dtype=dtype_name, direction=direction):
          expected = _expected_order(ids, direction)

          with mock.patch.object(
              numpy_ops.np, "argsort", wraps=np.argsort) as argsort_mock:
            sorter = numpy_ops.Sort(ids, direction=direction)
            output = sorter.compute()

            self.assertEqual(argsort_mock.call_count, 1)
            self.assertIs(argsort_mock.call_args.args[0], ids)
            self.assertEqual(argsort_mock.call_args.args[0].dtype, ids.dtype)

            permutation, inverse = _assert_permutation_matches_output(
                self, sorter, ids, output)

            argsort_mock.reset_mock()
            jvp_output = sorter.jvp(self.tangent)
            vjp_output = sorter.vjp(self.cotangent)
            self.assertEqual(argsort_mock.call_count, 0)

          np.testing.assert_array_equal(output, expected)
          self.assertEqual(output.dtype, ids.dtype)

          attributed_parent_rows = parent_rows[permutation]
          np.testing.assert_array_equal(
              ids[attributed_parent_rows], output)
          np.testing.assert_array_equal(
              np.sort(attributed_parent_rows), parent_rows)

          np.testing.assert_array_equal(jvp_output, self.tangent[permutation])
          np.testing.assert_array_equal(
              vjp_output, self.cotangent[inverse])
          adjoint_left = np.dot(self.cotangent, jvp_output)
          adjoint_right = np.dot(vjp_output, self.tangent)
          self.assertAlmostEqual(adjoint_left, adjoint_right, places=10)

          strided_ids = ids[::-1]
          self.assertEqual(strided_ids.strides, (-ids.itemsize,))
          self.assertIs(sorter.values, ids)

          strided_sorter = numpy_ops.Sort(strided_ids, direction=direction)
          strided_output = strided_sorter.compute()
          strided_permutation, strided_inverse = (
              _assert_permutation_matches_output(
                  self, strided_sorter, strided_ids, strided_output))

          np.testing.assert_array_equal(strided_output, expected)
          self.assertEqual(strided_output.dtype, ids.dtype)
          self.assertIs(strided_sorter.values, strided_ids)

          strided_parent_rows = view_to_parent[strided_permutation]
          np.testing.assert_array_equal(
              ids[strided_parent_rows], strided_output)
          np.testing.assert_array_equal(
              np.sort(strided_parent_rows), parent_rows)

          strided_jvp = strided_sorter.jvp(self.tangent)
          strided_vjp = strided_sorter.vjp(self.cotangent)
          np.testing.assert_array_equal(
              strided_jvp, self.tangent[strided_permutation])
          np.testing.assert_array_equal(
              strided_vjp, self.cotangent[strided_inverse])


if __name__ == "__main__":
  unittest.main()
