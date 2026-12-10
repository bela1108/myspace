# Copyright 2026 The JAX Authors.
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

from absl.testing import absltest
from absl.testing import parameterized

import numpy as np

import jax
from jax.experimental import pairwise_covariance as pc


def reference_pairwise_covariance(data, mask=None, weights=None, ddof=1):
  values = np.asarray(data, dtype=np.float64)
  variable_count = values.shape[0]
  if mask is None:
    valid = np.isfinite(values)
  else:
    valid = np.asarray(mask, dtype=bool) & np.isfinite(values)

  covariance = np.zeros((variable_count, variable_count), dtype=np.float64)
  support = np.zeros((variable_count, variable_count), dtype=np.int64)
  result_valid = np.zeros((variable_count, variable_count), dtype=bool)
  for i in range(variable_count):
    for j in range(variable_count):
      pair_valid = valid[i] & valid[j]
      pair_support = int(pair_valid.sum())
      support[i, j] = pair_support
      x = values[i, pair_valid]
      y = values[j, pair_valid]
      if weights is None:
        weight_sum = pair_support
      else:
        pair_weights = np.asarray(weights, dtype=np.float64)[pair_valid]
        weight_sum = pair_weights.sum()
      denominator = weight_sum - ddof
      if weight_sum > 0 and denominator > 0:
        result_valid[i, j] = True
        if weights is None:
          centered_x = x - x.mean()
          centered_y = y - y.mean()
          covariance[i, j] = np.sum(centered_x * centered_y) / denominator
        else:
          mean_x = np.sum(pair_weights * x) / weight_sum
          mean_y = np.sum(pair_weights * y) / weight_sum
          covariance[i, j] = (
              np.sum(pair_weights * (x - mean_x) * (y - mean_y)) / denominator)
  return covariance, result_valid, support


class PairwiseCovarianceTest(parameterized.TestCase):

  @property
  def covariance_tolerance(self):
    return 1e-10 if jax.config.read('jax_enable_x64') else 1e-6

  def setUp(self):
    super().setUp()
    rng = np.random.default_rng(42)
    self.data = rng.normal(size=(5, 37)).astype(np.float64)
    self.mask = np.ones_like(self.data, dtype=bool)
    self.mask[0, 0:4] = False
    self.mask[1, 2:9] = False
    self.mask[2, [5, 11, 20, 31]] = False
    self.mask[3, 30:] = False
    self.data[4, 7] = np.nan

  def test_pairwise_support_and_reference_covariance(self):
    result = pc.pairwise_covariance(self.data, self.mask, ddof=1)
    expected = reference_pairwise_covariance(self.data, self.mask)
    expected_covariance, expected_valid, expected_support = expected

    np.testing.assert_array_equal(result.support, expected_support)
    np.testing.assert_array_equal(result.valid, expected_valid)
    np.testing.assert_allclose(
        result.covariance, expected_covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)
    if jax.config.read('jax_enable_x64'):
      np.testing.assert_array_less(
          np.abs(result.covariance - expected_covariance), 1e-8)

  @parameterized.named_parameters(
      ("one", 1),
      ("seven", 7),
      ("thirteen", 13),
      ("all", 37),
  )
  def test_chunk_sizes_match_full_pass(self, chunk_size):
    full = pc.pairwise_covariance(self.data, self.mask, chunk_size=None)
    chunked = pc.pairwise_covariance(
        self.data, self.mask, chunk_size=chunk_size)
    np.testing.assert_array_equal(chunked.support, full.support)
    np.testing.assert_array_equal(chunked.valid, full.valid)
    np.testing.assert_allclose(
        chunked.covariance, full.covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)

  def test_chunked_result_matches_pairwise_offline_reference(self):
    result = pc.pairwise_covariance(self.data, self.mask, chunk_size=7)
    expected = reference_pairwise_covariance(self.data, self.mask)
    expected_covariance, expected_valid, expected_support = expected
    np.testing.assert_array_equal(result.support, expected_support)
    np.testing.assert_array_equal(result.valid, expected_valid)
    np.testing.assert_allclose(
        result.covariance, expected_covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)
    if jax.config.read('jax_enable_x64'):
      np.testing.assert_array_less(
          np.abs(result.covariance - expected_covariance), 1e-8)

  def test_manual_chunk_merge_zero_weight_chunk_and_row_permutation(self):
    split = 16
    left = pc.PairwiseCovarianceAccumulator.from_data(
        self.data[:, :split], self.mask[:, :split])
    empty = pc.PairwiseCovarianceAccumulator.from_data(
        self.data[:, :0], self.mask[:, :0])
    right = pc.PairwiseCovarianceAccumulator.from_data(
        self.data[:, split:], self.mask[:, split:])
    merged = left.merge(empty).merge(right).finalize()
    full = pc.pairwise_covariance(self.data, self.mask)

    np.testing.assert_array_equal(merged.support, full.support)
    np.testing.assert_array_equal(merged.valid, full.valid)
    np.testing.assert_allclose(
        merged.covariance, full.covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)

    permutation = np.random.default_rng(7).permutation(self.data.shape[1])
    reordered = pc.pairwise_covariance(
        self.data[:, permutation], self.mask[:, permutation])
    np.testing.assert_allclose(
        reordered.covariance, full.covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)
    np.testing.assert_array_equal(reordered.support, full.support)

  def test_weights_match_reference_and_zero_weights_are_ignored(self):
    rng = np.random.default_rng(9)
    weights = rng.uniform(0.2, 2.0, size=self.data.shape[1])
    weights[[3, 17, 29]] = 0
    result = pc.pairwise_covariance(self.data, self.mask, weights, ddof=0)
    expected = reference_pairwise_covariance(
        self.data, self.mask, weights, ddof=0)
    expected_covariance, expected_valid, expected_support = expected

    np.testing.assert_array_equal(result.support, expected_support)
    np.testing.assert_array_equal(result.valid, expected_valid)
    np.testing.assert_allclose(
        result.covariance, expected_covariance,
        atol=self.covariance_tolerance, rtol=self.covariance_tolerance)

  def test_insufficient_support_is_distinct_from_zero_covariance(self):
    data = np.array([[1.0, 2.0, 3.0], [4.0, 4.0, 4.0]])
    mask = np.array([[True, True, True], [True, False, False]])
    result = pc.pairwise_covariance(data, mask, ddof=1)

    self.assertTrue(bool(result.valid[0, 0]))
    self.assertFalse(bool(result.valid[1, 1]))
    self.assertEqual(int(result.support[0, 1]), 1)
    self.assertEqual(float(result.covariance[1, 1]), 0.0)
    self.assertEqual(float(result.covariance[0, 0]), 1.0)

    zero_result = pc.pairwise_covariance(
        np.zeros((1, 3)), ddof=1)
    self.assertTrue(bool(zero_result.valid[0, 0]))
    self.assertEqual(float(zero_result.covariance[0, 0]), 0.0)

  def test_empty_observations_are_invalid_without_nan(self):
    result = pc.pairwise_covariance(np.empty((2, 0)), ddof=1)
    expected_support = np.zeros((2, 2), dtype=np.int32)
    np.testing.assert_array_equal(result.support, expected_support)
    np.testing.assert_array_equal(result.valid, np.zeros((2, 2), dtype=bool))
    np.testing.assert_array_equal(result.covariance, np.zeros((2, 2)))

  def test_invalid_arguments(self):
    with self.assertRaisesRegex(ValueError, "two-dimensional"):
      pc.pairwise_covariance(np.ones(3))
    with self.assertRaisesRegex(ValueError, "same shape"):
      pc.pairwise_covariance(np.ones((2, 3)), np.ones((2, 2), dtype=bool))
    with self.assertRaisesRegex(ValueError, "one entry per observation"):
      pc.pairwise_covariance(np.ones((2, 3)), weights=np.ones(2))
    with self.assertRaisesRegex(ValueError, "chunk_size must be positive"):
      pc.pairwise_covariance(np.ones((2, 3)), chunk_size=0)

  def test_rowvar_and_jit(self):
    row_result = pc.pairwise_covariance(self.data.T, self.mask.T, rowvar=False)
    default_result = pc.pairwise_covariance(self.data, self.mask)
    jit_result = jax.jit(pc.pairwise_covariance)(self.data, self.mask)

    np.testing.assert_allclose(
        row_result.covariance, default_result.covariance,
        atol=self.covariance_tolerance)
    np.testing.assert_allclose(
        jit_result.covariance, default_result.covariance,
        atol=self.covariance_tolerance)
    np.testing.assert_array_equal(jit_result.support, default_result.support)

  def test_complex_covariance_is_hermitian(self):
    rng = np.random.default_rng(13)
    data = (rng.normal(size=(3, 19)) + 1j * rng.normal(size=(3, 19)))
    mask = np.ones((3, 19), dtype=bool)
    mask[0, [1, 8]] = False
    mask[2, [4, 8, 15]] = False
    result = pc.pairwise_covariance(data, mask)

    np.testing.assert_allclose(
        result.covariance, result.covariance.conj().T,
        atol=self.covariance_tolerance)
    for i in range(3):
      for j in range(3):
        pair = mask[i] & mask[j]
        x = data[i, pair]
        y = data[j, pair]
        expected = np.sum(
            (x - x.mean()) * (y - y.mean()).conj()) / (pair.sum() - 1)
        np.testing.assert_allclose(
            result.covariance[i, j], expected,
            atol=self.covariance_tolerance)


if __name__ == "__main__":
  absltest.main()
