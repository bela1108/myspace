import autograd.numpy as anp
import numpy as np
import pytest

import pymanopt
from pymanopt.backends.autograd_backend import AutogradBackend
from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import Euclidean, Product, Sphere
from pymanopt.manifolds.manifold import Manifold


def _add(point, tangent_vector, scale):
    if isinstance(point, list):
        return [
            _add(child, child_tangent, scale)
            for child, child_tangent in zip(point, tangent_vector)
        ]
    return point + scale * tangent_vector


def _assert_tree_allclose(actual, expected, *, rtol=1e-6, atol=1e-7):
    if isinstance(expected, list):
        assert isinstance(actual, (list, tuple))
        assert len(actual) == len(expected)
        for actual_child, expected_child in zip(actual, expected):
            _assert_tree_allclose(
                actual_child, expected_child, rtol=rtol, atol=atol
            )
    else:
        np.testing.assert_allclose(
            np.asarray(actual), np.asarray(expected), rtol=rtol, atol=atol
        )


class TestNestedProduct:
    @pytest.fixture(autouse=True)
    def setup(self):
        self.backend = NumpyBackend()
        self.inner = Product(
            [
                Sphere(3, backend=self.backend),
                Euclidean(2, backend=self.backend),
            ]
        )
        self.manifold = Product(
            [
                self.inner,
                Product(
                    [
                        Euclidean(2, 2, backend=self.backend),
                        Euclidean(3, backend=self.backend),
                    ]
                ),
            ]
        )

    def test_nested_point_layout(self):
        flat = Product([Euclidean(1, backend=self.backend)] * 2)
        assert flat.point_layout == (1, 1)
        assert self.inner.point_layout == (1, 1)
        assert self.manifold.point_layout == ((1, 1), (1, 1))
        assert self.inner.num_values == 2
        assert self.manifold.num_values == 4
        assert self.manifold.dim == 3 - 1 + 2 + 4 + 3

    def test_nested_point_shapes(self):
        point = self.manifold.random_point()
        assert len(point) == 2
        assert len(point[0]) == 2
        assert len(point[1]) == 2
        assert point[0][0].shape == (3,)
        assert point[0][1].shape == (2,)
        assert point[1][0].shape == (2, 2)
        assert point[1][1].shape == (3,)

    def test_nested_tangent_space_operations(self):
        point = self.manifold.random_point()
        tangent = self.manifold.random_tangent_vector(point)
        assert self.manifold.inner_product(
            point, tangent, tangent
        ) == pytest.approx(1)
        retracted = self.manifold.retraction(point, tangent)
        assert self.manifold.inner_product(
            retracted, tangent, tangent
        ) == pytest.approx(1)


class TestNestedProductProblem:
    alpha = 0.7
    beta = -0.3
    gamma = 0.25

    @pytest.fixture(autouse=True)
    def setup(self):
        self.backend = AutogradBackend()
        self.manifold = Product(
            [
                Euclidean(4, backend=self.backend),
                Product(
                    [
                        Sphere(4, backend=self.backend),
                        Euclidean(4, backend=self.backend),
                    ]
                ),
            ]
        )

        @pymanopt.function.autograd(self.manifold)
        def cost(a, b, c):
            return (
                0.5 * anp.sum(a**2)
                + 0.5 * anp.sum(b**2)
                + 0.5 * anp.sum(c**2)
                + self.alpha * anp.sum(a * b)
                + self.beta * anp.sum(b * c)
                + self.gamma * anp.sum(c * a)
            )

        self.cost = cost
        self.problem = pymanopt.Problem(self.manifold, cost)

    def _expected_gradient(self, point):
        a, (b, c) = point
        return [
            a + self.alpha * b + self.gamma * c,
            [
                b + self.alpha * a + self.beta * c,
                c + self.beta * b + self.gamma * a,
            ],
        ]

    def _expected_euclidean_hvp(self, vector):
        va, (vb, vc) = vector
        return [
            va + self.alpha * vb + self.gamma * vc,
            [
                vb + self.alpha * va + self.beta * vc,
                vc + self.beta * vb + self.gamma * va,
            ],
        ]

    def _expected_riemannian_hvp(self, point, vector):
        a, (b, c) = point
        va, (vb, vc) = vector
        euclidean_a, (euclidean_b, euclidean_c) = (
            self._expected_euclidean_hvp(vector)
        )
        gradient_b = b + self.alpha * a + self.beta * c
        normal_coefficient = anp.sum(b * gradient_b)
        projected_h_b = euclidean_b - anp.sum(b * euclidean_b) * b
        return [
            euclidean_a,
            [
                projected_h_b - normal_coefficient * vb,
                euclidean_c,
            ],
        ]

    def test_gradient_preserves_leaf_paths(self):
        point = self.manifold.random_point()
        gradient = self.problem.euclidean_gradient(point)
        assert isinstance(gradient, list)
        assert isinstance(gradient[0], np.ndarray)
        assert isinstance(gradient[1], list)
        _assert_tree_allclose(
            gradient, self._expected_gradient(point)
        )

    def test_euclidean_hvp_preserves_leaf_paths(self):
        point = self.manifold.random_point()
        tangent = self.manifold.random_tangent_vector(point)
        hvp = self.problem.euclidean_hessian(point, tangent)
        assert isinstance(hvp, list)
        assert isinstance(hvp[1], list)
        _assert_tree_allclose(
            hvp, self._expected_euclidean_hvp(tangent)
        )

    def test_hvp_self_adjoint_finite_difference_and_backprop(self):
        point = self.manifold.random_point()
        num_hvp_calls = 0
        step = 1e-6

        for iteration in range(1000):
            vector = self.manifold.random_tangent_vector(point)
            other = self.manifold.random_tangent_vector(point)
            h_vector = self.problem.riemannian_hessian(point, vector)
            h_other = self.problem.riemannian_hessian(point, other)
            num_hvp_calls += 2

            lhs = self.manifold.inner_product(point, vector, h_other)
            rhs = self.manifold.inner_product(point, other, h_vector)
            assert lhs == pytest.approx(rhs, rel=1e-8, abs=1e-8)

            _assert_tree_allclose(
                h_vector,
                self._expected_riemannian_hvp(point, vector),
                rtol=1e-12,
                atol=1e-12,
            )

            if iteration % 50 == 0:
                gradient_plus = self.problem.euclidean_gradient(
                    _add(point, vector, step)
                )
                gradient_minus = self.problem.euclidean_gradient(
                    _add(point, vector, -step)
                )
                finite_difference = [
                    (gradient_plus[0] - gradient_minus[0]) / (2 * step),
                    [
                        (gradient_plus[1][0] - gradient_minus[1][0])
                        / (2 * step),
                        (gradient_plus[1][1] - gradient_minus[1][1])
                        / (2 * step),
                    ],
                ]
                _assert_tree_allclose(
                    self._expected_euclidean_hvp(vector),
                    finite_difference,
                    rtol=1e-5,
                    atol=1e-6,
                )

        assert num_hvp_calls == 2000

    def test_euclidean_hvp_matches_gradient_finite_difference(self):
        point = self.manifold.random_point()
        step = 1e-6
        for _ in range(10):
            vector = self.manifold.random_tangent_vector(point)
            gradient_plus = self.problem.euclidean_gradient(
                _add(point, vector, step)
            )
            gradient_minus = self.problem.euclidean_gradient(
                _add(point, vector, -step)
            )
            finite_difference = [
                (gradient_plus[0] - gradient_minus[0]) / (2 * step),
                [
                    (gradient_plus[1][0] - gradient_minus[1][0])
                    / (2 * step),
                    (gradient_plus[1][1] - gradient_minus[1][1])
                    / (2 * step),
                ],
            ]
            _assert_tree_allclose(
                self.problem.euclidean_hessian(point, vector),
                finite_difference,
                rtol=1e-5,
                atol=1e-6,
            )

    def test_wrong_scalar_axis_fails_before_cost_evaluation(self):
        calls = []

        @pymanopt.function.autograd(self.manifold)
        def tracked_cost(a, b, c):
            calls.append(True)
            return anp.sum(a**2 + b**2 + c**2)

        problem = pymanopt.Problem(self.manifold, tracked_cost)
        point = self.manifold.random_point()
        # A scalar leaf is accidentally kept as a singleton axis. The point
        # tree therefore no longer matches the parameter tree.
        bad_point = [[point[0]], [point[1][0], point[1][1]]]

        with pytest.raises(TypeError, match="single leaf value"):
            problem.cost(bad_point)
        assert not calls


def test_invalid_nested_point_layout_fails_at_construction():
    class InvalidLayoutManifold(Manifold):
        def __init__(self):
            super().__init__(
                "Invalid layout manifold",
                1,
                point_layout=(1, (0,)),
                backend=NumpyBackend(),
            )

        def inner_product(self, *args):
            raise NotImplementedError

        def projection(self, *args):
            raise NotImplementedError

        def norm(self, *args):
            raise NotImplementedError

        def random_point(self):
            raise NotImplementedError

        def random_tangent_vector(self, *args):
            raise NotImplementedError

        def zero_vector(self, *args):
            raise NotImplementedError

    with pytest.raises(ValueError, match="point layout"):
        InvalidLayoutManifold()
