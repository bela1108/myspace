import time
import warnings

import numpy as np

from pymanopt import tools
from pymanopt.core.problem import Problem
from pymanopt.manifolds.euclidean import _Euclidean
from pymanopt.manifolds.sphere import _SphereBase
from pymanopt.optimizers.optimizer import Optimizer, OptimizerResult
from pymanopt.optimizers.steepest_descent import SteepestDescent


def compute_centroid(manifold, points):
    """Compute the centroid of `points` on the `manifold` as intrinsic mean.

    For manifolds whose intrinsic mean has a closed-form expression it is
    evaluated directly. In particular, on a Euclidean manifold the intrinsic
    mean is the ordinary arithmetic mean and on the sphere it is the
    normalized arithmetic mean (provided the latter is well defined).
    Otherwise the centroid is obtained by minimizing the sum of squared
    geodesic distances with gradient descent.
    """
    if len(points) == 0:
        raise ValueError("Cannot compute the centroid of an empty sequence.")

    if isinstance(manifold, _Euclidean):
        return manifold.backend.sum(
            manifold.backend.stack(list(points)), axis=0
        ) / len(points)

    if isinstance(manifold, _SphereBase):
        mean = (
            manifold.backend.sum(
                manifold.backend.stack(list(points)), axis=0
            )
            / len(points)
        )
        norm = manifold.norm(points[0], mean)
        if norm > 10 * manifold.backend.eps():
            return mean / norm
        warnings.warn(
            "The arithmetic mean of the sphere points is (numerically) zero "
            "so that no closed-form intrinsic mean exists; falling back to "
            "iterative optimization.",
            RuntimeWarning,
            stacklevel=2,
        )

    def objective(*y):
        if manifold.num_values == 1:
            (y,) = y
        return sum(manifold.dist(y, point) ** 2 for point in points) / 2

    def riemannian_gradient(*y):
        if manifold.num_values == 1:
            (y,) = y
        return -sum(
            (manifold.log(y, point) for point in points),
            manifold.zero_vector(y),
        )

    optimizer = SteepestDescent(max_iterations=100, verbosity=0)
    problem = Problem(
        manifold, objective, riemannian_gradient=riemannian_gradient
    )
    return optimizer.run(problem).point


def _validate_initial_simplex(manifold, initial_point, num_points):
    """Validate an explicitly provided initial simplex.

    A valid simplex is a sequence of exactly ``num_points`` points, each of
    which has the shape of a manifold point and lies on the manifold. Invalid
    input always raises instead of silently falling back to a random simplex.
    """
    if not tools.is_sequence(initial_point):
        raise ValueError(
            "The initial simplex `initial_point` must be a sequence of "
            f"{num_points} points on the manifold"
        )
    if len(initial_point) != num_points:
        raise ValueError(
            "The initial simplex `initial_point` must be a sequence of "
            f"{num_points} points, but {len(initial_point)} were given"
        )

    reference_point = manifold.random_point()
    for index, point in enumerate(initial_point):
        if (
            not hasattr(point, "shape")
            or point.shape != reference_point.shape
        ):
            raise ValueError(
                f"Simplex vertex {index} does not have the shape "
                f"{reference_point.shape} of a point on the manifold"
            )
        tolerance = (
            1000
            * manifold.backend.eps()
            * max(1.0, float(manifold.typical_dist))
        )
        if isinstance(manifold, _SphereBase):
            # The spherical retraction normalizes its input and would hide
            # that a point is off the manifold, so the ambient norm has to be
            # checked directly.
            norm_deviation = abs(
                manifold.norm(point, point) - 1.0
            )
            if not np.isfinite(norm_deviation) or norm_deviation > tolerance:
                raise ValueError(
                    f"Simplex vertex {index} does not lie on the manifold"
                )
        else:
            # Re-tangentializing the zero vector and retracting must return
            # the point itself if (and, up to numerical precision, only if)
            # it lies on the manifold.
            roundtrip = manifold.retraction(
                point,
                manifold.projection(point, manifold.zero_vector(point)),
            )
            distance = manifold.dist(point, roundtrip)
            if np.isnan(distance) or distance > tolerance:
                raise ValueError(
                    f"Simplex vertex {index} does not lie on the manifold"
                )

    return list(initial_point)


class NelderMead(Optimizer):
    """Nelder-Mead algorithm.

    Perform optimization using the derivative-free Nelder-Mead minimization
    algorithm.

    Args:
        max_cost_evaluations: Maximum number of allowed cost function
            evaluations.
        max_iterations: Maximum number of allowed iterations.
        reflection: Determines how far to reflect away from the worst vertex:
            stretched (reflection > 1), compressed (0 < reflection < 1),
            or exact (reflection = 1).
        expansion: Factor by which to expand the reflected simplex.
        contraction: Factor by which to contract the reflected simplex.
    """

    def __init__(
        self,
        max_cost_evaluations=None,
        max_iterations=None,
        reflection=1,
        expansion=2,
        contraction=0.5,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self._max_cost_evaluations = max_cost_evaluations
        self._max_iterations = max_iterations
        self._reflection = reflection
        self._expansion = expansion
        self._contraction = contraction

    def run(self, problem, *, initial_point=None) -> OptimizerResult:
        """Run Nelder-Mead algorithm.

        Args:
            problem: Pymanopt problem class instance exposing the cost function
                and the manifold to optimize over.
            initial_point: Initial simplex given as a sequence of
                ``manifold.dim + 1`` points on the manifold.
                If no value is provided then a random simplex will be
                generated. Invalid simplexes raise a ``ValueError`` instead
                of being replaced by random points.

        Returns:
            Local minimum of the cost function, or the most recent iterate if
            algorithm terminated before convergence.
        """
        manifold = problem.manifold
        objective = problem.cost

        # Choose proper default algorithm parameters. We need to know about the
        # dimension of the manifold to limit the parameter range, so we have to
        # defer proper initialization until this point.
        dim = manifold.dim
        if self._max_cost_evaluations is None:
            self._max_cost_evaluations = max(1000, 2 * dim)
        if self._max_iterations is None:
            self._max_iterations = max(2000, 4 * dim)

        # If no initial simplex x is given by the user, generate one at
        # random. Explicitly provided simplexes are always validated; invalid
        # input must never be replaced by a random simplex silently.
        num_points = int(dim + 1)
        if initial_point is None:
            x = [manifold.random_point() for _ in range(num_points)]
        else:
            x = _validate_initial_simplex(
                manifold, initial_point, num_points
            )

        # Compute objective-related quantities for x, and setup a function
        # evaluations counter.
        costs = np.array([objective(xi) for xi in x])
        cost_evaluations = len(x)
        centroid_evaluations = 0

        # Sort simplex points by cost.
        order = np.argsort(costs)
        costs = costs[order]
        x = [x[i] for i in order]

        # Iteration counter (at any point, iteration is the number of fully
        # executed iterations so far).
        iteration = 0

        start_time = time.time()

        self._initialize_log()

        while True:
            iteration += 1

            if self._verbosity >= 2:
                print(
                    f"Cost evals: {cost_evaluations:7d}\t"
                    f"Best cost: {costs[0]:+.8e}"
                )

            # Sort simplex points by cost.
            order = np.argsort(costs)
            costs = costs[order]
            x = [x[i] for i in order]

            self._add_log_entry(
                iteration=iteration,
                point=x[0],
                cost=costs[0],
                cost_evaluations=cost_evaluations,
                centroid_evaluations=centroid_evaluations,
            )

            stopping_criterion = self._check_stopping_criterion(
                start_time=start_time,
                iteration=iteration,
                cost_evaluations=cost_evaluations,
            )
            if stopping_criterion:
                if self._verbosity >= 1:
                    print(stopping_criterion)
                    print("")
                break

            # Compute a centroid for the dim best points.
            xbar = compute_centroid(manifold, x[:-1])
            centroid_evaluations += 1

            # Compute the direction for moving along the axis xbar - worst x.
            vec = manifold.log(xbar, x[-1])

            # Reflection step
            xr = manifold.retraction(xbar, -self._reflection * vec)
            costr = objective(xr)
            cost_evaluations += 1

            # If the reflected point is honorable, drop the worst point,
            # replace it by the reflected point and start a new iteration.
            if costs[0] <= costr < costs[-2]:
                if self._verbosity >= 2:
                    print("Reflection")
                costs[-1] = costr
                x[-1] = xr
                continue

            # If the reflected point is better than the best point, expand.
            if costr < costs[0]:
                xe = manifold.retraction(xbar, -self._expansion * vec)
                coste = objective(xe)
                cost_evaluations += 1
                if coste < costr:
                    if self._verbosity >= 2:
                        print("Expansion")
                    costs[-1] = coste
                    x[-1] = xe
                    continue
                if self._verbosity >= 2:
                    print("Reflection (failed expansion)")
                costs[-1] = costr
                x[-1] = xr
                continue

            # If the reflected point is worse than the second to worst point,
            # contract.
            if costr >= costs[-2]:
                if costr < costs[-1]:
                    # do an outside contraction
                    xoc = manifold.retraction(xbar, -self._contraction * vec)
                    costoc = objective(xoc)
                    cost_evaluations += 1
                    if costoc <= costr:
                        if self._verbosity >= 2:
                            print("Outside contraction")
                        costs[-1] = costoc
                        x[-1] = xoc
                        continue
                else:
                    # do an inside contraction
                    xic = manifold.retraction(xbar, self._contraction * vec)
                    costic = objective(xic)
                    cost_evaluations += 1
                    if costic <= costs[-1]:
                        if self._verbosity >= 2:
                            print("Inside contraction")
                        costs[-1] = costic
                        x[-1] = xic
                        continue

            # If we get here, shrink the simplex around x[0].
            if self._verbosity >= 2:
                print("Shrinkage")
            x0 = x[0]
            for i in np.arange(1, dim + 1):
                x[i] = manifold.pair_mean(x0, x[i])
                costs[i] = objective(x[i])
            cost_evaluations += dim

        point = x[0]
        cost = costs[0]
        return self._return_result(
            start_time=start_time,
            point=point,
            cost=cost,
            iterations=iteration,
            stopping_criterion=stopping_criterion,
            cost_evaluations=cost_evaluations,
            centroid_evaluations=centroid_evaluations,
        )
