import numpy as np


def _is_descent_direction(f0, df0, norm_d):
    return (
        np.isfinite(f0)
        and np.isfinite(df0)
        and df0 < 0
        and np.isfinite(norm_d)
        and norm_d > 0
    )


def _satisfies_sufficient_decrease(
    newf, f0, df0, alpha, sufficient_decrease
):
    return (
        np.isfinite(newf)
        and alpha > 0
        and newf <= f0 + sufficient_decrease * alpha * df0
    )


def _initial_alpha(alpha, initial_step_size, norm_d):
    alpha = float(alpha)
    if not np.isfinite(alpha) or alpha <= 0:
        alpha = float(initial_step_size / norm_d)
    return alpha


class BackTrackingLineSearcher:
    """Back-tracking line-search algorithm."""

    def __init__(
        self,
        contraction_factor=0.5,
        optimism=2,
        sufficient_decrease=1e-4,
        max_iterations=25,
        initial_step_size=1,
    ):
        self.contraction_factor = contraction_factor
        self.optimism = optimism
        self.sufficient_decrease = sufficient_decrease
        self.max_iterations = max_iterations
        self.initial_step_size = initial_step_size

        self._oldf0 = None

    def search(self, objective, manifold, x, d, f0, df0):
        """Function to perform backtracking line search.

        Args:
            objective: Objective function to optimize.
            manifold: The manifold to optimize over.
            x: Starting point on the manifold.
            d: Tangent vector at ``x``, i.e., a descent direction.
            df0: Directional derivative at ``x`` along ``d``.

        Returns:
            A tuple ``(step_size, newx)`` where ``step_size`` is the norm of
            the vector retracted to reach the suggested iterate ``newx`` from
            ``x``.
        """
        # Compute the norm of the search direction
        norm_d = manifold.norm(x, d)

        # A non-finite or non-descent direction cannot yield an acceptable
        # step. Reject it without evaluating the objective.
        if not _is_descent_direction(f0, df0, norm_d):
            return 0.0, x

        if self._oldf0 is not None:
            # Pick initial step size based on where we were last time.
            alpha = 2 * (f0 - self._oldf0) / df0
            # Look a little further
            alpha *= self.optimism
        else:
            alpha = self.initial_step_size / norm_d
        alpha = _initial_alpha(alpha, self.initial_step_size, norm_d)
        if not np.isfinite(alpha) or alpha <= 0:
            return 0.0, x

        # Make the chosen step and compute the cost there.
        newx = manifold.retraction(x, alpha * d)
        newf = objective(newx)
        step_count = 1

        # Backtrack while the Armijo criterion is not satisfied
        while (
            not _satisfies_sufficient_decrease(
                newf, f0, df0, alpha, self.sufficient_decrease
            )
            and step_count <= self.max_iterations
        ):
            # Reduce the step size
            alpha = self.contraction_factor * alpha

            # and look closer down the line
            newx = manifold.retraction(x, alpha * d)
            newf = objective(newx)

            step_count = step_count + 1

        # Reject the step unless it satisfies the sufficient decrease
        # condition. In particular, non-finite objective values never count
        # as an acceptable step.
        if not _satisfies_sufficient_decrease(
            newf, f0, df0, alpha, self.sufficient_decrease
        ):
            newx = x
            return 0.0, newx

        step_size = alpha * norm_d

        # Only update the state used to guess the next initial step size
        # after an actual step has been accepted.
        self._oldf0 = f0

        return step_size, newx


class AdaptiveLineSearcher:
    """Adaptive line-search algorithm."""

    def __init__(
        self,
        contraction_factor=0.5,
        sufficient_decrease=0.5,
        max_iterations=10,
        initial_step_size=1,
    ):
        self._contraction_factor = contraction_factor
        self._sufficient_decrease = sufficient_decrease
        self._max_iterations = max_iterations
        self._initial_step_size = initial_step_size
        self._oldalpha = None

    def search(self, objective, manifold, x, d, f0, df0):
        norm_d = manifold.norm(x, d)

        if not _is_descent_direction(f0, df0, norm_d):
            return 0.0, x

        if self._oldalpha is not None:
            alpha = self._oldalpha
        else:
            alpha = self._initial_step_size / norm_d
        alpha = _initial_alpha(alpha, self._initial_step_size, norm_d)
        if not np.isfinite(alpha) or alpha <= 0:
            return 0.0, x

        newx = manifold.retraction(x, alpha * d)
        newf = objective(newx)
        cost_evaluations = 1

        while (
            not _satisfies_sufficient_decrease(
                newf, f0, df0, alpha, self._sufficient_decrease
            )
            and cost_evaluations <= self._max_iterations
        ):
            # Reduce the step size.
            alpha *= self._contraction_factor

            # Look closer down the line.
            newx = manifold.retraction(x, alpha * d)
            newf = objective(newx)

            cost_evaluations += 1

        if not _satisfies_sufficient_decrease(
            newf, f0, df0, alpha, self._sufficient_decrease
        ):
            newx = x
            return 0.0, newx

        step_size = alpha * norm_d

        # Store a suggestion for what the next initial step size trial should
        # be. On average we intend to do only one extra cost evaluation. Notice
        # how the suggestion is not about step_size but about alpha. This is
        # the reason why this line search is not invariant under rescaling of
        # the search direction d.

        # If things go reasonably well, try to keep pace.
        if cost_evaluations == 2:
            self._oldalpha = alpha
        # If things went very well or we backtracked a lot (meaning the step
        # size is probably quite small), speed up.
        else:
            self._oldalpha = 2 * alpha

        return step_size, newx
