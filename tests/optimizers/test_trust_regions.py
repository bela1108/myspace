"""Regression tests for complete TrustRegions iteration logs."""

import unittest

import numpy as np

from pymanopt import Problem
from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import Euclidean, Sphere
from pymanopt.optimizers import TrustRegions


class TestTrustRegionsLogging(unittest.TestCase):
    def make_problem(self, kind):
        calls = []
        trials = []
        backend = NumpyBackend()
        if kind == "quartic":
            manifold = Euclidean(1, backend=backend)
            initial = np.array([0.1])

            def cost(x):
                return float((x[0] ** 2 - 1) ** 2)

            def gradient(x):
                return 4 * x * (x * x - 1)

            def hessian(x, u):
                return (12 * x * x - 4) * u

            optimum = 0.0
        else:
            diagonal = np.array([1.0, 2.0, 4.0, 8.0, 16.0])
            initial = np.arange(1.0, 6.0)
            if kind == "sphere":
                manifold = Sphere(5, backend=backend)
                initial /= np.linalg.norm(initial)
                optimum = 0.5
            else:
                manifold = Euclidean(5, backend=backend)
                optimum = 0.0

            def cost(x):
                return float(0.5 * x @ (diagonal * x))

            def gradient(x):
                return diagonal * x

            def hessian(x, u):
                return diagonal * u

        def counted_hessian(x, u):
            calls.append(None)
            return hessian(x, u)

        def traced_cost(x):
            trials.append(x.copy())
            return cost(x)

        problem = Problem(
            manifold,
            traced_cost,
            euclidean_gradient=gradient,
            euclidean_hessian=counted_hessian,
        )
        return problem, initial, calls, trials, optimum

    def run_problem(self, kind, use_rand, log_verbosity, limit):
        problem, initial, calls, trials, optimum = self.make_problem(kind)
        counts = [0]

        class ObservedTrustRegions(TrustRegions):
            def _check_stopping_criterion(self, **kwargs):
                counts.append(len(calls))
                return super()._check_stopping_criterion(**kwargs)

        optimizer = ObservedTrustRegions(
            use_rand=use_rand,
            log_verbosity=log_verbosity,
            verbosity=0,
            max_iterations=limit,
            min_gradient_norm=1e-8,
        )
        options = {}
        if kind == "quartic":
            options.update(Delta0=10.0, Delta_bar=10.0)
        # Restore the caller's random state as well as making both runs equal.
        random_state = np.random.get_state()
        try:
            np.random.seed(292)
            result = optimizer.run(problem, initial_point=initial, **options)
        finally:
            np.random.set_state(random_state)
        return result, problem, initial, counts, trials, optimum

    def test_complete_iteration_log(self):
        for kind in ("quadratic", "sphere", "quartic"):
            for use_rand in (False, True):
                for limit in (1, 100):
                    with self.subTest(
                        kind=kind, use_rand=use_rand, limit=limit
                    ):
                        result, problem, initial, counts, trials, optimum = (
                            self.run_problem(kind, use_rand, 1, limit)
                        )
                        off, _, _, off_counts, off_trials, _ = (
                            self.run_problem(kind, use_rand, 0, limit)
                        )
                        # Logging must preserve the numerical trajectory.
                        np.testing.assert_array_equal(trials, off_trials)
                        np.testing.assert_array_equal(result.point, off.point)
                        self.assertEqual(result.cost, off.cost)
                        self.assertEqual(
                            result.gradient_norm, off.gradient_norm
                        )
                        self.assertEqual(result.iterations, off.iterations)
                        self.assertEqual(counts, off_counts)
                        self.assertIsNone(off.log["iterations"])

                        log = result.log["iterations"]
                        self.assertEqual(
                            set(log),
                            {
                                "iteration",
                                "time",
                                "point",
                                "cost",
                                "gradient_norm",
                                "hess_vec_evals",
                                "tcg_stop_reason",
                            },
                        )
                        for values in log.values():
                            self.assertEqual(
                                len(values), result.iterations + 1
                            )
                        self.assertEqual(
                            log["iteration"],
                            list(range(result.iterations + 1)),
                        )
                        np.testing.assert_array_equal(log["point"][0], initial)
                        np.testing.assert_array_equal(
                            log["point"][-1], result.point
                        )
                        self.assertEqual(log["cost"][-1], result.cost)
                        self.assertEqual(
                            log["gradient_norm"][-1], result.gradient_norm
                        )
                        self.assertEqual(log["hess_vec_evals"][0], 0)
                        self.assertIsNone(log["tcg_stop_reason"][0])
                        self.assertTrue(
                            all(
                                isinstance(reason, str)
                                for reason in log["tcg_stop_reason"][1:]
                            )
                        )
                        self.assertEqual(
                            log["hess_vec_evals"],
                            [0] + np.diff(counts).tolist(),
                        )
                        self.assertEqual(
                            sum(log["hess_vec_evals"]), counts[-1]
                        )
                        self.assertGreater(log["hess_vec_evals"][-1], 0)
                        self.assertTrue(np.all(np.diff(log["time"]) >= 0))
                        self.assertTrue(np.all(np.diff(log["cost"]) <= 1e-12))
                        for point, cost, norm in zip(
                            log["point"], log["cost"], log["gradient_norm"]
                        ):
                            self.assertAlmostEqual(
                                cost, problem.cost(point), places=12
                            )
                            self.assertAlmostEqual(
                                norm,
                                problem.manifold.norm(
                                    point, problem.riemannian_gradient(point)
                                ),
                                places=12,
                            )
                        if limit == 100:
                            self.assertLess(result.gradient_norm, 1e-8)
                            self.assertAlmostEqual(
                                result.cost, optimum, places=10
                            )
                            if kind == "quartic":
                                # Rejected steps still consume Hessian products
                                # and must produce entries, even at the same point.
                                self.assertTrue(
                                    any(
                                        np.array_equal(a, b)
                                        for a, b in zip(
                                            log["point"], log["point"][1:]
                                        )
                                    )
                                )


class TestTrustRegionsTCGDiagnostics(unittest.TestCase):
    def make_problem(self, matrix, gradient_vector, preconditioner=None):
        backend = NumpyBackend()
        manifold = Euclidean(2, backend=backend)

        def cost(point):
            return float(
                0.5 * point @ matrix @ point + gradient_vector @ point
            )

        def gradient(point):
            return matrix @ point + gradient_vector

        def hessian(point, tangent_vector):
            return matrix @ tangent_vector

        kwargs = {}
        if preconditioner is not None:
            kwargs["preconditioner"] = preconditioner
        return Problem(
            manifold,
            cost,
            euclidean_gradient=gradient,
            euclidean_hessian=hessian,
            **kwargs,
        )

    def solve_tcg(self, problem, gradient_vector, delta, maxinner=5):
        optimizer = TrustRegions(verbosity=0)
        zeros = np.zeros(2)
        return optimizer, optimizer._truncated_conjugate_gradient(
            problem,
            zeros,
            np.asarray(gradient_vector, dtype=float),
            zeros,
            delta,
            1.0,
            0.1,
            1,
            maxinner,
        )

    def test_invalid_preconditioner_outputs_are_not_negative_curvature(self):
        matrix = np.diag([1.0, -3.0])
        gradient_vector = np.array([0.2, 1.0])
        cases = {
            "zero": lambda point, vector: np.zeros_like(vector),
            "nonpositive": lambda point, vector: -vector,
            "nonfinite": lambda point, vector: np.full_like(vector, np.nan),
        }
        for name, preconditioner in cases.items():
            with self.subTest(name=name):
                problem = self.make_problem(
                    matrix, gradient_vector, preconditioner
                )
                optimizer, result = self.solve_tcg(
                    problem, gradient_vector, 0.5
                )
                eta, Heta, numit, stop, hess_evals = result
                self.assertEqual(stop, TrustRegions.PRECONDITIONER_FAILED)
                self.assertNotEqual(stop, TrustRegions.NEGATIVE_CURVATURE)
                self.assertEqual(numit, 0)
                self.assertEqual(hess_evals, 0)
                np.testing.assert_array_equal(eta, np.zeros(2))
                np.testing.assert_array_equal(Heta, np.zeros(2))
                self.assertEqual(
                    optimizer.TCG_STOP_REASONS[stop], "preconditioner failed"
                )

    def test_zero_and_near_zero_gradient_are_distinguished(self):
        matrix = np.diag([1.0, -3.0])
        for gradient_vector in (np.zeros(2), np.full(2, 1e-12)):
            with self.subTest(gradient_norm=np.linalg.norm(gradient_vector)):
                problem = self.make_problem(
                    matrix,
                    gradient_vector,
                    lambda point, vector: np.zeros_like(vector),
                )
                optimizer, result = self.solve_tcg(
                    problem, gradient_vector, 0.5
                )
                eta, Heta, numit, stop, hess_evals = result
                self.assertEqual(stop, TrustRegions.ZERO_GRADIENT)
                self.assertNotEqual(stop, TrustRegions.PRECONDITIONER_FAILED)
                self.assertEqual(numit, 0)
                self.assertEqual(hess_evals, 0)
                np.testing.assert_array_equal(eta, np.zeros(2))
                np.testing.assert_array_equal(Heta, np.zeros(2))
                self.assertEqual(
                    optimizer.TCG_STOP_REASONS[stop],
                    "gradient is zero or near zero",
                )

    def test_valid_negative_curvature_returns_boundary_step(self):
        matrix = np.diag([1.0, -3.0])
        gradient_vector = np.array([0.2, 1.0])
        delta = 0.5
        problem = self.make_problem(
            matrix, gradient_vector, lambda point, vector: vector.copy()
        )
        _, result = self.solve_tcg(problem, gradient_vector, delta)
        eta, Heta, numit, stop, hess_evals = result
        self.assertEqual(stop, TrustRegions.NEGATIVE_CURVATURE)
        self.assertEqual(hess_evals, numit + 1)
        self.assertAlmostEqual(np.linalg.norm(eta), delta, places=12)
        model_value = gradient_vector @ eta + 0.5 * eta @ matrix @ eta
        self.assertLess(model_value, 0.0)
        np.testing.assert_allclose(Heta, matrix @ eta, rtol=1e-14, atol=1e-14)

    def test_failure_after_partial_inner_iteration_returns_consistent_step(
        self,
    ):
        matrix = np.diag([2.0, 3.0])
        gradient_vector = np.array([1.0, 1.0])
        calls = [0]

        def preconditioner(point, vector):
            calls[0] += 1
            if calls[0] == 1:
                return vector.copy()
            return np.zeros_like(vector)

        problem = self.make_problem(matrix, gradient_vector, preconditioner)
        _, result = self.solve_tcg(problem, gradient_vector, 10.0)
        eta, Heta, numit, stop, hess_evals = result
        self.assertEqual(stop, TrustRegions.PRECONDITIONER_FAILED)
        self.assertEqual(calls[0], 2)
        self.assertGreater(np.linalg.norm(eta), 0.0)
        self.assertEqual(hess_evals, 1)
        self.assertEqual(hess_evals, numit + 1)
        self.assertLess(gradient_vector @ eta + 0.5 * eta @ matrix @ eta, 0.0)
        np.testing.assert_allclose(Heta, matrix @ eta, rtol=1e-14, atol=1e-14)

    def test_failure_is_logged_without_changing_state_or_radius(self):
        matrix = np.diag([1.0, -3.0])
        gradient_vector = np.array([0.2, 1.0])
        initial = np.array([0.3, -0.4])

        class ObservedTrustRegions(TrustRegions):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.radii = []

            def _truncated_conjugate_gradient(
                self,
                problem,
                point,
                gradient,
                eta,
                Delta,
                theta,
                kappa,
                mininner,
                maxinner,
            ):
                self.radii.append(Delta)
                return super()._truncated_conjugate_gradient(
                    problem,
                    point,
                    gradient,
                    eta,
                    Delta,
                    theta,
                    kappa,
                    mininner,
                    maxinner,
                )

        problem = self.make_problem(
            matrix,
            gradient_vector,
            lambda point, vector: np.zeros_like(vector),
        )
        optimizer = ObservedTrustRegions(
            verbosity=0,
            log_verbosity=1,
            max_iterations=2,
            min_gradient_norm=0.0,
        )
        result = optimizer.run(
            problem, initial_point=initial, Delta0=0.25, Delta_bar=1.0
        )
        log = result.log["iterations"]
        np.testing.assert_array_equal(result.point, initial)
        self.assertAlmostEqual(result.cost, problem.cost(initial), places=15)
        self.assertAlmostEqual(
            result.gradient_norm,
            problem.manifold.norm(
                initial, problem.riemannian_gradient(initial)
            ),
            places=15,
        )
        self.assertEqual(optimizer.radii, [0.25, 0.25])
        self.assertEqual(log["tcg_stop_reason"][0], None)
        self.assertEqual(
            log["tcg_stop_reason"][1:], ["preconditioner failed"] * 2
        )
        self.assertEqual(log["hess_vec_evals"], [0, 0, 0])
        self.assertEqual(result.iterations, 2)

    def test_800_normal_boundary_cases_match_identity_preconditioner(self):
        rng = np.random.default_rng(20261212)
        for case in range(800):
            positive_curvature = rng.uniform(0.1, 1.0)
            negative_curvature = rng.uniform(2.0, 5.0)
            first_component = rng.uniform(0.05, 1.0)
            negative_ratio = rng.uniform(1.1, 2.0)
            second_component = (
                negative_ratio
                * np.sqrt(positive_curvature / negative_curvature)
                * first_component
            )
            gradient_vector = np.array([first_component, second_component])
            matrix = np.diag([positive_curvature, -negative_curvature])
            delta = rng.uniform(0.01, 2.0)

            default_problem = self.make_problem(matrix, gradient_vector)
            identity_problem = self.make_problem(
                matrix,
                gradient_vector,
                lambda point, vector: vector.copy(),
            )
            _, default_result = self.solve_tcg(
                default_problem, gradient_vector, delta
            )
            _, identity_result = self.solve_tcg(
                identity_problem, gradient_vector, delta
            )

            eta, Heta, numit, stop, hess_evals = default_result
            other_eta, other_Heta, other_numit, other_stop, other_evals = (
                identity_result
            )
            message = f"normal boundary case {case}"
            self.assertEqual(stop, TrustRegions.NEGATIVE_CURVATURE, message)
            self.assertEqual(stop, other_stop, message)
            self.assertEqual(numit, other_numit, message)
            self.assertEqual(hess_evals, other_evals, message)
            np.testing.assert_array_equal(eta, other_eta, err_msg=message)
            np.testing.assert_array_equal(Heta, other_Heta, err_msg=message)
            self.assertEqual(hess_evals, numit + 1, message)
            self.assertAlmostEqual(
                np.linalg.norm(eta), delta, places=12, msg=message
            )
            model_value = gradient_vector @ eta + 0.5 * eta @ matrix @ eta
            self.assertLess(model_value, 0.0, message)
            np.testing.assert_allclose(
                Heta,
                matrix @ eta,
                rtol=1e-13,
                atol=1e-13,
                err_msg=message,
            )


if __name__ == "__main__":
    unittest.main()
