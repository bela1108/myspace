import numpy as np
import pytest
from numpy import testing

from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import ComplexCircle


class TestComplexCircleManifold:
    @pytest.fixture(autouse=True)
    def setup(self):
        self.dimension = 50
        self.manifold = ComplexCircle(self.dimension, backend=NumpyBackend())

    def test_dim(self):
        assert self.manifold.dim == self.dimension

    def test_relative_phase_and_distance(self):
        manifold = ComplexCircle(4, backend=NumpyBackend(np.complex128))
        angles = np.array([0.0, 0.7, 1.1, -1.2])
        point_a = np.exp(1j * angles)
        point_b = np.array(
            [
                1.0,
                point_a[1],
                -point_a[2],
                point_a[3],
            ]
        )

        phase = manifold.relative_phase(point_a, point_b)

        testing.assert_allclose(phase[[0, 1, 3]], 0.0, atol=1e-12)
        assert abs(abs(phase[2]) - np.pi) <= 1e-12
        testing.assert_allclose(
            manifold.dist(point_a, point_b), np.pi, atol=1e-12
        )

    def test_distance_is_finite_for_out_of_range_antipodal_inner_product(self):
        manifold = ComplexCircle(2, backend=NumpyBackend(np.complex128))
        point_a = np.array([1.0, np.exp(0.7j)])
        point_b = -point_a * (1.0 + 2.0 * np.finfo(float).eps)

        testing.assert_allclose(
            manifold.dist(point_a, point_b),
            np.sqrt(2.0) * np.pi,
            atol=1e-12,
        )

    def test_antipodal_ambiguity_and_independent_directions(self):
        manifold = ComplexCircle(4, backend=NumpyBackend(np.complex128))
        point_a = np.exp(1j * np.array([0.0, 0.4, 1.0, -0.8]))
        point_b = np.array(
            [
                1.0,
                -point_a[1],
                -point_a[2],
                np.exp(-0.3j),
            ]
        )

        tangent_vector, ambiguity = manifold.directed_log(
            point_a, point_b, direction=[1, 1, -1, -1]
        )

        testing.assert_array_equal(ambiguity, [False, True, True, False])
        testing.assert_allclose(
            tangent_vector / point_a,
            [0.0, 1j * np.pi, -1j * np.pi, 1j * 0.5],
            atol=1e-12,
        )
        testing.assert_allclose(
            manifold.exp(point_a, tangent_vector), point_b, atol=1e-12
        )

    def test_phase_reference_reordering_and_batching(self):
        dimension = 12
        manifold = ComplexCircle(
            dimension, backend=NumpyBackend(np.complex128)
        )
        rng = np.random.default_rng(42)
        point_a = np.exp(1j * rng.uniform(-np.pi, np.pi, dimension))
        point_b = point_a * np.exp(
            1j * rng.uniform(-np.pi / 2, np.pi / 2, dimension)
        )
        reference = np.exp(1j * 0.37)
        direction = rng.choice([-1.0, 1.0], size=dimension)

        tangent_vector, ambiguity = manifold.directed_log(
            point_a, point_b, direction=direction
        )
        referenced_tangent, referenced_ambiguity = manifold.directed_log(
            reference * point_a,
            reference * point_b,
            direction=direction,
        )

        testing.assert_allclose(
            referenced_tangent,
            reference * tangent_vector,
            atol=1e-12,
        )
        testing.assert_array_equal(referenced_ambiguity, ambiguity)

        permutation = rng.permutation(dimension)
        reordered_tangent, reordered_ambiguity = manifold.directed_log(
            point_a[permutation],
            point_b[permutation],
            direction=direction[permutation],
        )

        testing.assert_allclose(
            reordered_tangent,
            tangent_vector[permutation],
            atol=1e-12,
        )
        testing.assert_array_equal(reordered_ambiguity, ambiguity[permutation])

        split = dimension // 2
        left_manifold = ComplexCircle(
            split, backend=NumpyBackend(np.complex128)
        )
        right_manifold = ComplexCircle(
            dimension - split, backend=NumpyBackend(np.complex128)
        )
        left_tangent, left_ambiguity = left_manifold.directed_log(
            point_a[:split],
            point_b[:split],
            direction=direction[:split],
        )
        right_tangent, right_ambiguity = right_manifold.directed_log(
            point_a[split:],
            point_b[split:],
            direction=direction[split:],
        )

        testing.assert_allclose(
            np.concatenate((left_tangent, right_tangent)),
            tangent_vector,
            atol=1e-12,
        )
        testing.assert_array_equal(
            np.concatenate((left_ambiguity, right_ambiguity)), ambiguity
        )

    def test_unit_modulus_and_backsubstitution_tolerance(self):
        dimension = 32
        manifold = ComplexCircle(
            dimension, backend=NumpyBackend(np.complex128)
        )
        rng = np.random.default_rng(7)
        point_a = np.exp(1j * rng.uniform(-np.pi, np.pi, dimension))
        point_b = -point_a
        direction = rng.choice([-1.0, 1.0], size=dimension)

        tangent_vector, ambiguity = manifold.directed_log(
            point_a, point_b, direction=direction
        )
        recovered = manifold.exp(point_a, tangent_vector)

        testing.assert_array_equal(ambiguity, np.ones(dimension, dtype=bool))
        testing.assert_allclose(np.abs(recovered), 1.0, atol=1e-15)
        testing.assert_allclose(recovered, point_b, atol=1e-9)
        testing.assert_allclose(
            manifold.norm(point_a, tangent_vector),
            np.sqrt(dimension) * np.pi,
            atol=1e-12,
        )
