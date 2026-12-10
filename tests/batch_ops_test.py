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

"""Tests for the memory-bounded batch soft-ranking operator."""

import unittest

import numpy as np

from fast_soft_sort import batch_ops
from fast_soft_sort.numpy_ops import SoftRank, soft_rank


def row_reference(values, direction="ASCENDING", gamma=1.0,
                  regularization="l2", grad_output=None):
  ranks = np.empty(values.shape, dtype=np.float64)
  grads = (
      np.empty(values.shape, dtype=np.float64)
      if grad_output is not None else None)

  for row_index, row in enumerate(values):
    operator = SoftRank(
        row,
        direction=direction,
        regularization_strength=gamma,
        regularization=regularization,
    )
    ranks[row_index] = operator.compute()
    if grad_output is not None:
      grads[row_index] = operator.vjp(grad_output[row_index])

  return ranks, grads


class BatchSoftRankTest(unittest.TestCase):

  @classmethod
  def setUpClass(cls):
    batch_ops.warmup_batch_soft_rank(width=51)

  def test_matches_row_reference_for_layouts_and_directions(self):
    rng = np.random.default_rng(20261211)
    rows = 37
    width = 51
    base = rng.normal(size=(rows, width))
    wide = rng.normal(size=(rows, 64))
    views = {
        "contiguous": base,
        "reversed_columns": base[:, ::-1],
        "row_strided": wide[:, 7:58],
        "reversed_strided": wide[:, 57:6:-1],
        "every_other_column": base[:, ::2],
    }
    settings = (
        ("ASCENDING", 1.0),
        ("DESCENDING", 1.0),
        ("ASCENDING", 0.31),
        ("DESCENDING", 10.0),
    )

    for layout_name, values in views.items():
      upstream = rng.normal(size=values.shape)
      for direction, gamma in settings:
        with self.subTest(layout=layout_name, direction=direction,
                          gamma=gamma):
          expected_ranks, expected_grads = row_reference(
              values, direction=direction, gamma=gamma,
              grad_output=upstream)

          result = batch_ops.batch_soft_rank(
              values,
              direction=direction,
              regularization_strength=gamma,
              grad_output=upstream,
              chunk_size=5,
          )

          np.testing.assert_allclose(
              result.ranks, expected_ranks, rtol=1e-12, atol=1e-12)
          np.testing.assert_allclose(
              result.grads, expected_grads, rtol=1e-12, atol=1e-12)

          for chunk_size in (1, 3, None):
            chunked = batch_ops.batch_soft_rank(
                values,
                direction=direction,
                regularization_strength=gamma,
                grad_output=upstream,
                chunk_size=chunk_size,
            )
            np.testing.assert_array_equal(chunked.ranks, result.ranks)
            np.testing.assert_array_equal(chunked.grads, result.grads)

  def test_exact_5000_by_51_fixture_matches_reference(self):
    rng = np.random.default_rng(11)
    values = rng.normal(size=(5000, 51))[:, ::-1]
    upstream = np.random.default_rng(12).normal(size=values.shape)

    result = batch_ops.batch_soft_rank(
        values, grad_output=upstream, chunk_size=256)
    expected_ranks, expected_grads = row_reference(
        values, grad_output=upstream)

    expected_first = np.array([
        27.479680953381077,
        25.355243847409113,
        26.621838091380443,
        26.220468434081916,
        24.360019032652065,
    ])
    np.testing.assert_allclose(
        result.ranks[0, :5], expected_first, rtol=0.0, atol=1e-12)
    np.testing.assert_allclose(
        result.ranks, expected_ranks, rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(
        result.grads, expected_grads, rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(
        result.ranks.sum(axis=1), np.full(5000, 1326.0),
        rtol=1e-12, atol=1e-9)

  def test_ties_and_distinguishable_pairs_follow_reference(self):
    cases = (
        np.full(9, 2.5),
        np.array([1.0, 1.0, 1.0, 2.0, 2.0, 0.0]),
        np.array([0.0, 1e-12, 0.5, 1.0]),
        np.linspace(0.0, 1e-10, 9)[::-1],
    )

    for values_1d in cases:
      values = values_1d[None, :]
      upstream = np.cos(np.arange(values.shape[1]) / 3.0)[None, :]
      for gamma in (1.0, 1e-3):
        expected_ranks, expected_grads = row_reference(
            values, gamma=gamma, grad_output=upstream)
        result = batch_ops.batch_soft_rank(
            values, regularization_strength=gamma,
            grad_output=upstream, chunk_size=1)
        np.testing.assert_allclose(
            result.ranks, expected_ranks, rtol=1e-12, atol=1e-12)
        np.testing.assert_allclose(
            result.grads, expected_grads, rtol=1e-12, atol=1e-12)

    tied = np.array([[3.0, 3.0, 1.0, 2.0, 2.0]])
    result = batch_ops.batch_soft_rank(tied)
    self.assertEqual(result.ranks[0, 0], result.ranks[0, 1])
    self.assertEqual(result.ranks[0, 3], result.ranks[0, 4])

  def test_ids_shuffle_slice_and_chunk_merge(self):
    rng = np.random.default_rng(4242)
    rows = 23
    width = 7
    values = rng.normal(size=(rows, width))
    upstream = np.ones_like(values)
    ids = np.array(["id-%03d" % index for index in range(rows)])

    full = batch_ops.batch_soft_rank(
        values, grad_output=upstream, ids=ids, chunk_size=4)
    permutation = rng.permutation(rows)
    shuffled = batch_ops.batch_soft_rank(
        values[permutation],
        grad_output=upstream[permutation],
        ids=ids[permutation],
        chunk_size=3,
    )

    np.testing.assert_array_equal(shuffled.ids, ids[permutation])
    for position, original_row in enumerate(permutation):
      row_id = ids[original_row]
      np.testing.assert_array_equal(
          shuffled.get_by_id(row_id), full.ranks[original_row])
      np.testing.assert_array_equal(
          shuffled.get_grad_by_id(row_id), full.grads[original_row])

    chunks = (
        (0, 7),
        (7, 15),
        (15, rows),
    )
    parts = [
        batch_ops.batch_soft_rank(
            values[start:end],
            grad_output=upstream[start:end],
            ids=ids[start:end],
            chunk_size=2,
        )
        for start, end in chunks
    ]
    merged = batch_ops.merge_batch_results(parts)
    np.testing.assert_array_equal(merged.ids, ids)
    np.testing.assert_array_equal(merged.ranks, full.ranks)
    np.testing.assert_array_equal(merged.grads, full.grads)

    one_slice = batch_ops.batch_soft_rank(
        values[:1], grad_output=upstream[:1], ids=ids[:1])
    np.testing.assert_array_equal(one_slice.ids, ids[:1])
    np.testing.assert_array_equal(one_slice.ranks, full.ranks[:1])
    np.testing.assert_array_equal(one_slice.grads, full.grads[:1])

  def test_one_dimensional_input(self):
    values = np.array([5.0, 1.0, 2.0])
    upstream = np.array([1.0, -2.0, 3.0])
    result = batch_ops.batch_soft_rank(
        values, grad_output=upstream, return_grad=True)

    self.assertEqual(result.ranks.shape, (3,))
    self.assertEqual(result.grads.shape, (3,))
    np.testing.assert_allclose(result.ranks, SoftRank(values).compute())
    reference = SoftRank(values)
    reference.compute()
    np.testing.assert_allclose(result.grads, reference.vjp(upstream))

  def test_numpy_soft_rank_keeps_1d_and_dispatches_2d(self):
    one_dimensional = np.array([5.0, 1.0, 2.0])
    np.testing.assert_array_equal(
        soft_rank(one_dimensional, regularization_strength=1.0),
        np.array([3.0, 1.0, 2.0]))

    two_dimensional = np.array([[5.0, 1.0, 2.0], [2.0, 1.0, 5.0]])
    dispatched = soft_rank(two_dimensional, regularization_strength=1.0)
    expected, _ = row_reference(
        two_dimensional, gamma=1.0)
    self.assertIsInstance(dispatched, np.ndarray)
    np.testing.assert_array_equal(dispatched, expected)

  def test_kl_falls_back_to_reference(self):
    rng = np.random.default_rng(7)
    values = rng.normal(size=(5, 7))
    upstream = rng.normal(size=values.shape)
    result = batch_ops.batch_soft_rank(
        values,
        regularization="kl",
        regularization_strength=0.8,
        grad_output=upstream,
        chunk_size=2,
    )
    expected_ranks, expected_grads = row_reference(
        values, regularization="kl", gamma=0.8, grad_output=upstream)
    np.testing.assert_allclose(result.ranks, expected_ranks, atol=1e-12)
    np.testing.assert_allclose(result.grads, expected_grads, atol=1e-12)

  def test_stateful_operator_interface(self):
    values = np.array([[3.0, 1.0, 2.0], [2.0, 1.0, 5.0]])
    upstream = np.ones_like(values)
    operator = batch_ops.BatchSoftRank(values, chunk_size=1)
    ranks = operator.compute()
    grads = operator.vjp(upstream)

    direct = batch_ops.batch_soft_rank(
        values, grad_output=upstream, chunk_size=1)
    np.testing.assert_array_equal(ranks, direct.ranks)
    np.testing.assert_array_equal(grads, direct.grads)

    fused_ranks, fused_grads = operator.forward_and_backward(upstream)
    np.testing.assert_array_equal(fused_ranks, direct.ranks)
    np.testing.assert_array_equal(fused_grads, direct.grads)

  def test_invalid_arguments(self):
    values = np.zeros((2, 3))
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(np.zeros((2, 3, 4)))
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(values, ids=[1])
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(values, grad_output=np.zeros((3, 2)))
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(values, chunk_size=0)
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(values, direction="SIDEWAYS")
    with self.assertRaises(ValueError):
      batch_ops.batch_soft_rank(values, regularization="magic")


if __name__ == "__main__":
  unittest.main()
