from decimal import Decimal
import importlib.util
from pathlib import Path
import unittest

import numpy as np

_module_path = Path(__file__).resolve().parents[1] / 'discrete_bayes.py'
_spec = importlib.util.spec_from_file_location(
    'discrete_bayes_under_test', _module_path)
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
batch_update = _module.batch_update
update = _module.update


def _decimal_posterior(likelihood, prior):
    products = [
        Decimal(str(likelihood_value)) * Decimal(str(prior_value))
        for likelihood_value, prior_value in zip(likelihood, prior)
    ]
    total = sum(products)
    return np.array([float(product / total) for product in products])


class BatchUpdateTests(unittest.TestCase):

    def test_matches_independent_update_and_preserves_order(self):
        likelihood = np.array([
            [0.2, 0.8, 0.0],
            [0.5, 0.0, 0.5],
            [0.0, 0.0, 1.0],
        ])
        prior = np.array([
            [0.25, 0.5, 0.25],
            [0.4, 0.2, 0.4],
            [0.1, 0.2, 0.7],
        ])

        result = batch_update(likelihood, prior)
        expected = np.array([
            update(likelihood[0], prior[0]),
            update(likelihood[1], prior[1]),
            update(likelihood[2], prior[2]),
        ])

        self.assertTrue(result.valid.all())
        np.testing.assert_allclose(result.posterior, expected, atol=1e-12)
        np.testing.assert_allclose(result.posterior.sum(axis=1), 1.0)

        permutation = np.array([2, 0, 1])
        shuffled = batch_update(likelihood[permutation], prior[permutation])
        restored = np.empty_like(shuffled.posterior)
        restored[permutation] = shuffled.posterior
        np.testing.assert_allclose(restored, expected, atol=1e-12)

    def test_high_precision_reference_with_strict_zeros(self):
        likelihood = np.array([
            [0.0, 0.3, 0.7, 0.0],
            [0.9, 0.0, 0.05, 0.1],
            [0.2, 0.4, 0.0, 0.4],
        ])
        prior = np.array([
            [0.1, 0.0, 0.6, 0.3],
            [0.0, 0.5, 0.5, 0.0],
            [0.25, 0.25, 0.25, 0.25],
        ])

        result = batch_update(likelihood, prior)
        expected = np.array([
            _decimal_posterior(likelihood[i], prior[i])
            for i in range(3)
        ])

        self.assertTrue(result.valid.all())
        np.testing.assert_allclose(result.posterior, expected, atol=1e-12)
        np.testing.assert_allclose(result.posterior.sum(axis=1), 1.0)

    def test_no_common_positions_is_identifiable(self):
        likelihood = np.array([
            [0.0, 1.0],
            [0.5, 0.5],
            [0.0, 1.0],
        ])
        prior = np.array([
            [1.0, 0.0],
            [0.5, 0.5],
            [1.0, 0.0],
        ])

        result = batch_update(likelihood, prior)

        np.testing.assert_array_equal(
            result.valid, np.array([False, True, False]))
        np.testing.assert_array_equal(
            result.status,
            np.array(['no_solution', 'valid', 'no_solution']))
        self.assertTrue(np.isnan(result.posterior[0]).all())
        self.assertTrue(np.isnan(result.posterior[2]).all())
        np.testing.assert_allclose(result.posterior[1], [0.5, 0.5])

    def test_tiny_common_weight_recovers_distribution(self):
        likelihood = np.array([[1e-308, 0.0, 2e-308]])
        prior = np.array([[2e-308, 3e-308, 1e-308]])

        result = batch_update(likelihood, prior)

        self.assertTrue(result.valid[0])
        np.testing.assert_allclose(
            result.posterior[0], [0.5, 0.0, 0.5], atol=1e-12)
        self.assertAlmostEqual(result.posterior[0].sum(), 1.0, delta=1e-12)

    def test_subnormal_common_weight_recovers_distribution(self):
        likelihood = np.array([[5e-324, 1e-323, 0.0]])
        prior = np.array([[5e-324, 2e-324, 9e-324]])

        result = batch_update(likelihood, prior)

        self.assertTrue(result.valid[0])
        np.testing.assert_allclose(
            result.posterior[0], [1.0, 0.0, 0.0], atol=1e-12)
        self.assertAlmostEqual(result.posterior[0].sum(), 1.0, delta=1e-12)

    def test_uses_output_buffer(self):
        likelihood = np.array([[0.25, 0.75]])
        prior = np.array([[0.8, 0.2]])
        output = np.empty_like(likelihood)

        result = batch_update(likelihood, prior, out=output)

        self.assertIs(result.posterior, output)
        np.testing.assert_allclose(output[0], [4.0 / 7.0, 3.0 / 7.0])

    def test_empty_batch(self):
        result = batch_update(np.empty((0, 3)), np.empty((0, 3)))

        self.assertEqual(result.posterior.shape, (0, 3))
        self.assertEqual(result.posterior.dtype, np.float64)
        self.assertEqual(result.valid.shape, (0,))
        self.assertEqual(result.valid.dtype, bool)

    def test_rejects_float32_output_buffer(self):
        likelihood = np.ones((1, 2), dtype=np.float32)
        prior = np.ones((1, 2), dtype=np.float32)
        output = np.empty_like(likelihood)

        with self.assertRaises(ValueError):
            batch_update(likelihood, prior, out=output)

    def test_rejects_aliased_output_buffer(self):
        likelihood = np.array([[0.25, 0.75]])
        prior = np.array([[0.8, 0.2]])

        with self.assertRaises(ValueError):
            batch_update(likelihood, prior, out=prior)

    def test_rejects_mismatched_shapes(self):
        with self.assertRaises(ValueError):
            batch_update(np.zeros((2, 2)), np.zeros((2, 3)))


if __name__ == '__main__':
    unittest.main()
