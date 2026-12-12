import warnings

import numpy as np
import pytest

import pymanopt
from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import Euclidean, Sphere
from pymanopt.optimizers.nelder_mead import NelderMead, compute_centroid


class TestNelderMead:
    @pytest.fixture(autouse=True)
    def setup(self):
        np.random.seed(123)
        self.backend = NumpyBackend(np.float64)

    @staticmethod
    def _counted_cost(counter):
        def cost(point):
            counter["cost"] += 1
            return float(np.sum(point**2))

        return cost

    def test_explicit_simplex_of_correct_size_is_accepted(self):
        manifold = Euclidean(3, backend=self.backend)
        simplex = [
            np.array([0.0, 0.0, 0.0]),
            np.array([1.0, 0.0, 0.0]),
            np.array([0.0, 1.0, 0.0]),
            np.array([0.0, 0.0, 1.0]),
        ]
        counter = {"cost": 0}
        problem = pymanopt.Problem(
            manifold, self._counted_cost(counter)
        )

        result = NelderMead(max_iterations=10, verbosity=0).run(
            problem, initial_point=simplex
        )

        assert result.iterations == 10
        assert counter["cost"] == result.cost_evaluations
        # The initial simplex has one more point than the manifold dimension.
        assert result.cost_evaluations >= manifold.dim + 1

    @pytest.mark.parametrize("num_vertices", [2, 5])
    def test_simplex_with_wrong_number_of_vertices_is_rejected(
        self, num_vertices
    ):
        manifold = Euclidean(3, backend=self.backend)

        def cost(point):
            raise AssertionError(
                "The objective must not be called during validation"
            )

        problem = pymanopt.Problem(manifold, cost)
        simplex = [np.zeros(3) for _ in range(num_vertices)]

        with pytest.raises(ValueError):
            NelderMead(verbosity=0).run(
                problem, initial_point=simplex
            )

    def test_non_sequence_initial_point_is_rejected_without_cost_call(self):
        manifold = Euclidean(3, backend=self.backend)

        def cost(point):
            raise AssertionError(
                "The objective must not be called during validation"
            )

        problem = pymanopt.Problem(manifold, cost)

        with pytest.raises(ValueError):
            NelderMead(verbosity=0).run(
                problem, initial_point=np.zeros(3)
            )

    def test_off_manifold_sphere_point_is_rejected(self):
        manifold = Sphere(4, backend=self.backend)
        simplex = [manifold.random_point() for _ in range(manifold.dim + 1)]
        simplex[0] = 2 * simplex[0]

        def cost(point):
            raise AssertionError(
                "The objective must not be called during validation"
            )

        with pytest.raises(ValueError):
            NelderMead(verbosity=0).run(
                pymanopt.Problem(manifold, cost),
                initial_point=simplex,
            )

    def test_non_finite_and_wrongly_shaped_points_are_rejected(self):
        manifold = Sphere(4, backend=self.backend)

        def cost(point):
            raise AssertionError(
                "The objective must not be called during validation"
            )

        problem = pymanopt.Problem(manifold, cost)

        nan_simplex = [
            manifold.random_point() for _ in range(manifold.dim + 1)
        ]
        nan_simplex[0][0] = np.nan
        with pytest.raises(ValueError):
            NelderMead(verbosity=0).run(
                problem, initial_point=nan_simplex
            )

        wrong_shape_simplex = [
            np.zeros(5) for _ in range(manifold.dim + 1)
        ]
        with pytest.raises(ValueError):
            NelderMead(verbosity=0).run(
                problem, initial_point=wrong_shape_simplex
            )

    def test_euclidean_centroid_is_the_arithmetic_mean(self):
        manifold = Euclidean(5, backend=self.backend)
        points = [np.random.normal(size=5) for _ in range(4)]

        centroid = compute_centroid(manifold, points)

        np.testing.assert_allclose(
            centroid, np.mean(points, axis=0), atol=1e-14
        )

    def test_sphere_centroid_is_verified_with_geodesic_distances(self):
        manifold = Sphere(6, backend=self.backend)
        points = [manifold.random_point() for _ in range(5)]

        centroid = compute_centroid(manifold, points)

        np.testing.assert_allclose(
            manifold.norm(centroid, centroid), 1.0
        )
        centroid_rms = np.sqrt(
            np.mean([manifold.dist(centroid, p) ** 2 for p in points])
        )
        vertex_rms = [
            np.sqrt(
                np.mean(
                    [manifold.dist(q, p) ** 2 for p in points]
                )
            )
            for q in points
        ]
        assert centroid_rms <= min(vertex_rms) + 1e-12

    def test_degenerate_sphere_simplex_uses_iterative_fallback(self):
        manifold = Sphere(4, backend=self.backend)
        antipodal_points = [
            np.array([1.0, 0.0, 0.0, 0.0]),
            np.array([-1.0, 0.0, 0.0, 0.0]),
        ]

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            centroid = compute_centroid(manifold, antipodal_points)

        assert np.isfinite(centroid).all()
        assert any(
            "closed-form intrinsic mean" in str(message.message)
            for message in caught
        )

    def test_collinear_simplex_runs_deterministically(self):
        manifold = Euclidean(3, backend=self.backend)
        collinear_simplex = [
            np.array([float(index), 0.0, 0.0])
            for index in range(manifold.dim + 1)
        ]
        expected_centroid = np.mean(collinear_simplex[:-1], axis=0)

        np.testing.assert_allclose(
            compute_centroid(manifold, collinear_simplex[:-1]),
            expected_centroid,
        )

        counter = {"cost": 0}
        result = NelderMead(max_iterations=20, verbosity=0).run(
            pymanopt.Problem(manifold, self._counted_cost(counter)),
            initial_point=collinear_simplex,
        )

        assert np.isfinite(result.point).all()
        assert result.cost_evaluations == counter["cost"]

    def test_indistinguishable_candidates_terminate_cleanly(self):
        manifold = Euclidean(3, backend=self.backend)
        counter = {"cost": 0}

        def constant_cost(point):
            counter["cost"] += 1
            return 1.0

        simplex = [
            manifold.random_point() for _ in range(manifold.dim + 1)
        ]
        result = NelderMead(max_iterations=25, verbosity=0).run(
            pymanopt.Problem(manifold, constant_cost),
            initial_point=simplex,
        )

        assert result.cost == 1.0
        assert result.cost_evaluations == counter["cost"]
        assert result.stopping_criterion is not None

    def test_quadratic_objective_contracts_and_matches_counts(self):
        n = 64
        manifold = Euclidean(n, backend=self.backend)
        target = np.random.normal(size=n)
        counter = {"cost": 0}

        def cost(point):
            counter["cost"] += 1
            return float(np.sum((point - target) ** 2))

        simplex = [np.zeros(n)] + [np.eye(n)[i] for i in range(n)]
        result = NelderMead(
            max_iterations=20000,
            max_cost_evaluations=200000,
            verbosity=0,
            log_verbosity=1,
        ).run(
            pymanopt.Problem(manifold, cost),
            initial_point=simplex,
        )

        np.testing.assert_allclose(result.point, target, atol=1e-3)
        assert result.cost_evaluations == counter["cost"]
        logged = result.log["iterations"]
        assert logged["cost_evaluations"][-1] == result.cost_evaluations
        assert (
            logged["centroid_evaluations"][-1]
            == result.centroid_evaluations
        )

    def test_logged_best_candidate_is_a_simplex_member(self):
        manifold = Euclidean(3, backend=self.backend)
        simplex = [
            np.array([2.0, 2.0, 2.0]),
            np.array([1.0, 1.0, 1.0]),
            np.array([0.5, 0.5, 0.5]),
            np.array([0.1, 0.1, 0.1]),
        ]
        counter = {"cost": 0}
        result = NelderMead(
            max_iterations=5, verbosity=0, log_verbosity=1
        ).run(
            pymanopt.Problem(manifold, self._counted_cost(counter)),
            initial_point=simplex,
        )

        logged = result.log["iterations"]
        assert len(logged["point"]) == result.iterations
        # The first logged candidate is simply the best initial vertex.
        initial_costs = [np.sum(vertex**2) for vertex in simplex]
        best_initial = simplex[int(np.argmin(initial_costs))]
        np.testing.assert_array_equal(logged["point"][0], best_initial)
        # Every logged cost is the cost of the logged point itself.
        for point, cost in zip(logged["point"], logged["cost"]):
            np.testing.assert_allclose(cost, np.sum(point**2))
            assert np.isfinite(cost)
        # Costs are non-increasing because the best vertex is never discarded.
        assert np.all(np.diff(logged["cost"]) <= 1e-12)
