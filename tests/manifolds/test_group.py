import numpy as np
import pytest

from pymanopt.backends import Backend
from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import SpecialOrthogonalGroup, UnitaryGroup


def _rotation(axis, angle):
    axis = np.asarray(axis, dtype=np.float64)
    axis = axis / np.linalg.norm(axis)
    skew = np.array(
        [
            [0.0, -axis[2], axis[1]],
            [axis[2], 0.0, -axis[0]],
            [-axis[1], axis[0], 0.0],
        ]
    )
    return (
        np.eye(3)
        + np.sin(angle) * skew
        + (1.0 - np.cos(angle)) * (skew @ skew)
    )


class TestSpecialOrthogonalGroupSO3Log:
    @pytest.fixture(autouse=True)
    def setup(self):
        self.backend = NumpyBackend(np.float64)
        self.manifold = SpecialOrthogonalGroup(3, backend=self.backend)

    @pytest.mark.parametrize("angle", [0.0, 1e-12, 1e-8, 1e-4, 0.3])
    def test_small_angle_preserves_direction(self, angle):
        axis = np.array([0.3, -0.5, 0.81])
        rotation = _rotation(axis, angle)
        tangent = self.manifold.log(np.eye(3), rotation)
        rotation_vector = np.array(
            [tangent[2, 1], tangent[0, 2], tangent[1, 0]]
        )
        assert np.isrealobj(tangent)
        np.testing.assert_allclose(
            rotation_vector,
            angle * axis / np.linalg.norm(axis),
            atol=1e-12,
        )

    @pytest.mark.parametrize("offset", [0.0, 1e-12, 1e-8, 1e-4])
    def test_both_sides_of_pi_reconstruct(self, offset):
        axis = np.array([0.2, 0.5, 0.84])
        for angle in (np.pi - offset, np.pi + offset):
            rotation = _rotation(axis, angle)
            tangent = self.manifold.log(np.eye(3), rotation)
            reconstructed = self.manifold.exp(np.eye(3), tangent)
            assert np.isrealobj(tangent)
            np.testing.assert_allclose(
                reconstructed, rotation, atol=1e-9
            )

    def test_ambiguity_is_reported(self):
        axis = np.array([1.0, 0.0, 0.0])
        rotation = _rotation(axis, np.pi)
        tangent, ambiguous = self.manifold.log(
            np.eye(3), rotation, return_ambiguity=True
        )
        assert ambiguous
        np.testing.assert_allclose(
            self.manifold.exp(np.eye(3), tangent), rotation, atol=1e-9
        )

    def test_batch_trajectory_stays_continuous_across_pi(self):
        axis = np.array([0.2, -0.3, 0.93])
        angles = np.linspace(np.pi - 0.2, np.pi + 0.2, 201)
        base = np.broadcast_to(np.eye(3), (len(angles), 3, 3)).copy()
        rotations = np.array([_rotation(axis, angle) for angle in angles])
        tangent = self.manifold.log(base, rotations)
        vectors = np.stack(
            [tangent[:, 2, 1], tangent[:, 0, 2], tangent[:, 1, 0]], axis=1
        )
        norms = np.linalg.norm(vectors, axis=1)
        directions = vectors / norms[:, None]
        np.testing.assert_allclose(norms, angles, atol=1e-9)
        np.testing.assert_allclose(
            directions,
            np.broadcast_to(axis / np.linalg.norm(axis), directions.shape),
            atol=1e-9,
        )
        np.testing.assert_allclose(
            self.manifold.exp(base, tangent), rotations, atol=1e-9
        )

    def test_batch_and_coordinate_change(self):
        rng = np.random.default_rng(7)
        axes = rng.normal(size=(20, 3))
        axes /= np.linalg.norm(axes, axis=1)[:, None]
        angles = np.concatenate(
            [rng.uniform(0.0, 1e-6, 10), np.pi - rng.uniform(0.0, 1e-8, 10)]
        )
        base = np.broadcast_to(np.eye(3), (20, 3, 3)).copy()
        rotations = np.array(
            [_rotation(axis, angle) for axis, angle in zip(axes, angles)]
        )
        frame = _rotation([0.1, 0.7, -0.2], 0.6)
        tangent = self.manifold.log(base, rotations)
        frame_tangent = self.manifold.log(
            frame.T @ base @ frame,
            frame.T @ rotations @ frame,
        )
        reconstructed = self.manifold.exp(base, tangent)
        np.testing.assert_allclose(reconstructed, rotations, atol=1e-9)
        np.testing.assert_allclose(
            frame_tangent,
            frame.T[None] @ tangent @ frame[None],
            atol=1e-9,
        )


class TestSpecialOrthogonalGroup:
    @pytest.fixture(autouse=True)
    def setup(self, real_backend: Backend):
        self.n = n = 10
        self.k = k = 3
        self.backend = real_backend
        self.so_product = SpecialOrthogonalGroup(n, k=k, backend=self.backend)
        self.so = SpecialOrthogonalGroup(n, backend=self.backend)
        self.so_polar = SpecialOrthogonalGroup(
            n, retraction="polar", backend=self.backend
        )
        self.manifold = self.so

    def test_random_point(self):
        bk = self.backend
        point = self.so.random_point()
        assert point.shape == (self.n, self.n)
        bk.assert_allclose(bk.transpose(point) @ point, bk.eye(self.n))
        bk.assert_allclose(bk.linalg_det(point), 1.0)

    def test_random_point_product(self):
        bk = self.backend
        point = self.so_product.random_point()
        assert point.shape == (self.k, self.n, self.n)
        bk.assert_allclose(
            bk.transpose(point) @ point,
            bk.multieye(self.k, self.n),
        )
        bk.assert_allclose(bk.linalg_det(point), 1.0)

    def test_random_tangent_vector(self):
        point = self.so.random_point()
        tangent_vector = self.so.random_tangent_vector(point)
        self.backend.assert_allclose(
            tangent_vector, -self.backend.transpose(tangent_vector)
        )

    def test_random_tangent_vector_product(self):
        point = self.so_product.random_point()
        tangent_vector = self.so_product.random_tangent_vector(point)
        self.backend.assert_allclose(
            tangent_vector, -self.backend.transpose(tangent_vector)
        )

    @pytest.mark.parametrize("manifold_attribute", ["so", "so_polar"])
    def test_retraction(self, manifold_attribute):
        bk = self.backend
        manifold: SpecialOrthogonalGroup = getattr(self, manifold_attribute)

        # Test that the result is on the manifold.
        x = manifold.random_point()
        u = manifold.random_tangent_vector(x)
        xretru = manifold.retraction(x, u)

        # Check the retraction is a point on the manifold, i.e. it is
        # orthogonal and has det 1
        bk.assert_allclose(
            bk.transpose(xretru) @ xretru, bk.eye(self.n), atol=5e-6
        )
        bk.assert_allclose(bk.linalg_det(xretru), 1.0, atol=1e-5)

    def test_exp_log_inverse(self):
        s = self.so
        X = s.random_point()
        Y = s.random_point()
        Yexplog = s.exp(X, s.log(X, Y))
        self.backend.assert_allclose(Y, Yexplog, atol=5e-6)

    def test_log_exp_inverse(self):
        s = self.so
        X = s.random_point()
        U = s.random_tangent_vector(X)
        Ulogexp = s.log(X, s.exp(X, U))
        self.backend.assert_allclose(U, Ulogexp)


class TestUnitaryGroup:
    @pytest.fixture(autouse=True)
    def setup(self, complex_backend: Backend):
        self.n = n = 10
        self.k = k = 3
        self.backend = complex_backend
        self.product_manifold = UnitaryGroup(n, k=k, backend=self.backend)
        self.unitary_group = UnitaryGroup(n, backend=self.backend)
        self.unitary_group_polar = UnitaryGroup(
            n, retraction="polar", backend=self.backend
        )
        self.manifold = self.unitary_group

    def test_random_point(self):
        bk = self.backend
        point = self.unitary_group.random_point()
        assert point.shape == (self.n, self.n)
        assert bk.any(bk.imag(point) > 0)
        bk.assert_allclose(
            bk.conjugate_transpose(point) @ point, bk.eye(self.n)
        )

    def test_random_point_product(self):
        bk = self.backend
        point = self.product_manifold.random_point()
        assert point.shape == (self.k, self.n, self.n)
        assert bk.any(bk.imag(point) > 0.0)
        bk.assert_allclose(
            bk.conjugate_transpose(point) @ point,
            bk.multieye(self.k, self.n),
        )

    def test_random_tangent_vector(self):
        bk = self.backend
        point = self.unitary_group.random_point()
        tangent_vector = self.unitary_group.random_tangent_vector(point)
        assert bk.any(bk.imag(tangent_vector) > 0.0)
        bk.assert_allclose(
            tangent_vector, -bk.conjugate_transpose(tangent_vector)
        )

    def test_random_tangent_vector_product(self):
        bk = self.backend
        point = self.product_manifold.random_point()
        tangent_vector = self.product_manifold.random_tangent_vector(point)
        assert bk.any(bk.imag(tangent_vector) > 0.0)
        bk.assert_allclose(
            tangent_vector, -bk.conjugate_transpose(tangent_vector)
        )

    @pytest.mark.parametrize(
        "manifold_attribute", ["unitary_group", "unitary_group_polar"]
    )
    def test_retraction(self, manifold_attribute):
        bk = self.backend
        manifold = getattr(self, manifold_attribute)

        # Test that the result is on the manifold.
        x = manifold.random_point()
        u = manifold.random_tangent_vector(x)
        xretru = manifold.retraction(x, u)

        assert bk.any(bk.imag(xretru) > 0.0)
        bk.assert_allclose(
            bk.conjugate_transpose(xretru) @ xretru, bk.eye(self.n)
        )

    def test_exp_log_inverse(self):
        bk = self.backend
        s = self.unitary_group
        X = s.random_point()
        Y = s.random_point()
        Yexplog = s.exp(X, s.log(X, Y))
        bk.assert_allclose(Y, Yexplog)

    def test_log_exp_inverse(self):
        bk = self.backend
        s = self.unitary_group
        X = s.random_point()
        U = s.random_tangent_vector(X)
        Ulogexp = s.log(X, s.exp(X, U))
        bk.assert_allclose(U, Ulogexp)
