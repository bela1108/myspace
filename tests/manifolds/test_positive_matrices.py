import numpy as np
import pytest

from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import Positive


class TestPositiveVectors:
    @pytest.fixture(autouse=True)
    def setup(self):
        self.m = m = 3
        self.n = n = 1
        self.k = k = 2
        self.backend = NumpyBackend()
        self.manifold = Positive(m, n, k=k, backend=self.backend)

    def test_inner_product(self):
        x = self.manifold.random_point()
        g = self.manifold.random_tangent_vector(x)
        h = self.manifold.random_tangent_vector(x)
        assert self.manifold.inner_product(
            x, g, h
        ) == self.manifold.inner_product(x, h, g)

    def test_norm(self):
        x = self.manifold.random_point()
        u = self.manifold.random_tangent_vector(x)
        assert self.manifold.norm(x, u) > 0

    def test_random_point(self):
        # Just make sure that things generated are on the manifold
        # and that if you generate two they are not equal.
        x = self.manifold.random_point()
        assert (x > 0).all()
        y = self.manifold.random_point()
        assert (self.manifold.dist(x, y)).all() > 1e-6

    def test_random_tangent_vector(self):
        # Just make sure that if you generate two they are not equal.
        # check also if unit norm
        x = self.manifold.random_point()
        g = self.manifold.random_tangent_vector(x)
        h = self.manifold.random_tangent_vector(x)
        assert (self.backend.linalg_norm(g - h, axis=(1, 2)) > 1e-6).all()

    def test_dist(self):
        # To implement norm of log(x, y)
        x = self.manifold.random_point()
        y = self.manifold.random_point()
        u = self.manifold.log(x, y)
        self.backend.assert_allclose(
            self.manifold.norm(x, u), self.manifold.dist(x, y)
        )

    def test_exp_log_inverse(self):
        x = self.manifold.random_point()
        y = self.manifold.random_point()
        u = self.manifold.log(x, y)
        z = self.manifold.exp(x, u)
        self.backend.assert_allclose(self.manifold.dist(y, z), 0)

    def test_log_exp_inverse(self):
        x = self.manifold.random_point()
        u = self.manifold.random_tangent_vector(x)
        y = self.manifold.exp(x, u)
        v = self.manifold.log(x, y)
        self.backend.assert_allclose(self.manifold.norm(x, u - v), 0)

    def test_retraction(self):
        # Test that the result is on the manifold and that for small
        # tangent vectors it has little effect.
        x = self.manifold.random_point()
        u = self.manifold.random_tangent_vector(x)

        xretru = self.manifold.retraction(x, u)

        assert (xretru > 0).all()

        u = u * 1e-6
        xretru = self.manifold.retraction(x, u)
        self.backend.assert_allclose(xretru, x + u)

    @pytest.mark.parametrize(
        "point,target",
        [
            (1e-200, 1e200),
            (1e200, 1e-200),
            (1e-200, 1e-199),
            (1e200, 1.000000001e200),
        ],
    )
    def test_exp_log_inverse_extreme_scales(self, point, target):
        x = np.full((2, 3, 1), point)
        y = np.full((2, 3, 1), target)

        u = self.manifold.log(x, y)
        np.testing.assert_allclose(
            self.manifold.exp(x, u), y, rtol=1e-8, atol=0.0
        )

        v = self.manifold.log(y, x)
        np.testing.assert_allclose(
            self.manifold.exp(y, v), x, rtol=1e-8, atol=0.0
        )

    def test_change_of_units(self):
        x = np.full((2, 3, 1), 1e-200)
        y = np.full((2, 3, 1), 1e200)
        u = self.manifold.log(x, y)

        for scale in (1e-100, 1e100):
            np.testing.assert_allclose(
                self.manifold.exp(x * scale, u * scale),
                y * scale,
                rtol=1e-8,
            )
            np.testing.assert_allclose(
                self.manifold.log(x * scale, y * scale),
                u * scale,
                rtol=1e-8,
            )

    def test_norm_with_extreme_scales(self):
        x = np.full((2, 3, 1), 1e200)
        u = np.ones_like(x)
        expected = np.sqrt(6) * 1e-200
        self.backend.assert_allclose(self.manifold.norm(x, u), expected)

    def test_retraction_with_extreme_scales(self):
        x = np.full((2, 3, 1), 1e200)
        u = x.copy()
        self.backend.assert_allclose(self.manifold.retraction(x, u), 2.5 * x)

        x = np.full((2, 3, 1), 1e-200)
        u = x.copy()
        self.backend.assert_allclose(self.manifold.retraction(x, u), 2.5 * x)

    def test_overflow_only_affects_overflowing_elements(self):
        x = np.full((2, 3, 1), 1e-200)
        u = np.zeros_like(x)
        u[0, 0, 0] = 1e200
        with np.errstate(all="ignore"):
            y = self.manifold.exp(x, u)

        assert np.isinf(y[0, 0, 0])
        np.testing.assert_allclose(y[1:], x[1:], rtol=1e-8, atol=0.0)
