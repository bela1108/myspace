import numpy as np
import pytest

from pymanopt.optimizers.line_search import (
    AdaptiveLineSearcher,
    BackTrackingLineSearcher,
)


LINE_SEARCHERS = (BackTrackingLineSearcher, AdaptiveLineSearcher)


class EuclideanManifold:
    @staticmethod
    def norm(x, d):
        return float(np.linalg.norm(d))

    @staticmethod
    def retraction(x, d):
        return x + d


class CountingObjective:
    def __init__(self, function):
        self.function = function
        self.arguments = []

    def __call__(self, x):
        self.arguments.append(np.array(x, copy=True))
        return float(self.function(x))


def _make_searcher(searcher_class, **kwargs):
    kwargs.setdefault("sufficient_decrease", 1e-4)
    return searcher_class(**kwargs)


def _state(searcher):
    if isinstance(searcher, BackTrackingLineSearcher):
        return searcher._oldf0
    return searcher._oldalpha


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
@pytest.mark.parametrize("non_finite", [np.nan, np.inf, -np.inf])
def test_non_finite_trial_is_rejected_and_backtracked(
    searcher_class, non_finite
):
    manifold = EuclideanManifold()
    x = np.array([1.0])
    d = np.array([-1.0])

    def cost(point):
        if point[0] < 0:
            return non_finite
        return point[0] ** 2

    objective = CountingObjective(cost)
    searcher = _make_searcher(
        searcher_class, initial_step_size=2.0, max_iterations=5
    )

    step_size, newx = searcher.search(
        objective, manifold, x, d, f0=1.0, df0=-2.0
    )

    assert len(objective.arguments) == 2
    assert step_size == pytest.approx(1.0)
    np.testing.assert_allclose(newx, [0.0])
    assert np.isfinite(objective.function(newx))


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
@pytest.mark.parametrize("non_finite", [np.nan, np.inf, -np.inf])
def test_all_non_finite_trials_are_rejected(searcher_class, non_finite):
    manifold = EuclideanManifold()
    x = np.array([1.0])
    d = np.array([-1.0])
    objective = CountingObjective(lambda point: non_finite)
    searcher = _make_searcher(searcher_class, max_iterations=3)

    step_size, newx = searcher.search(
        objective, manifold, x, d, f0=1.0, df0=-2.0
    )

    assert len(objective.arguments) == 4
    assert step_size == 0.0
    assert newx is x
    assert _state(searcher) is None


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
def test_armijo_failure_is_not_accepted_as_a_decrease(searcher_class):
    manifold = EuclideanManifold()
    x = np.array([1.0])
    d = np.array([-1.0])

    # The cost decreases, but by much less than the Armijo condition allows.
    objective = CountingObjective(
        lambda point: 1.0 - 1e-8 * (1.0 - point[0])
    )
    searcher = _make_searcher(searcher_class, max_iterations=5)

    step_size, newx = searcher.search(
        objective, manifold, x, d, f0=1.0, df0=-2.0
    )

    # One initial evaluation plus the existing five backtracking trials.
    assert len(objective.arguments) == 6
    assert step_size == 0.0
    assert newx is x
    assert _state(searcher) is None


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
def test_normal_smaller_step_is_accepted(searcher_class):
    manifold = EuclideanManifold()
    x = np.array([1.0])
    d = np.array([-1.0])

    objective = CountingObjective(lambda point: (point[0] - 0.5) ** 2)
    searcher = _make_searcher(searcher_class, max_iterations=5)

    step_size, newx = searcher.search(
        objective, manifold, x, d, f0=0.25, df0=-1.0
    )

    assert len(objective.arguments) == 2
    assert step_size == pytest.approx(0.5)
    np.testing.assert_allclose(newx, [0.5])


def _normal_search(searcher, value):
    manifold = EuclideanManifold()
    x = np.array([value])
    d = np.array([-1.0])
    objective = CountingObjective(lambda point: point[0] ** 2)
    result = searcher.search(
        objective,
        manifold,
        x,
        d,
        f0=value**2,
        df0=-2.0 * value,
    )
    return result, len(objective.arguments)


def _rejected_search(searcher, value):
    manifold = EuclideanManifold()
    x = np.array([value])
    d = np.array([-1.0])
    objective = CountingObjective(lambda point: float(value))
    result = searcher.search(
        objective,
        manifold,
        x,
        d,
        f0=float(value),
        df0=-2.0,
    )
    return result, len(objective.arguments), x


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
def test_rejected_search_does_not_poison_following_search(
    searcher_class,
):
    control = _make_searcher(searcher_class, max_iterations=5)
    interleaved = _make_searcher(searcher_class, max_iterations=5)

    control_first = _normal_search(control, 2.0)
    interleaved_first = _normal_search(interleaved, 2.0)
    np.testing.assert_allclose(
        control_first[0][1], interleaved_first[0][1]
    )
    assert control_first[0][0] == interleaved_first[0][0]
    assert control_first[1] == interleaved_first[1]

    rejected, rejected_evaluations, rejected_x = _rejected_search(
        interleaved, 3.0
    )
    assert rejected_evaluations == 6
    assert rejected[0] == 0.0
    assert rejected[1] is rejected_x

    control_next = _normal_search(control, 0.5)
    interleaved_next = _normal_search(interleaved, 0.5)

    np.testing.assert_allclose(control_next[0][1], interleaved_next[0][1])
    assert control_next[0][0] == interleaved_next[0][0]
    assert control_next[1] == interleaved_next[1]


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
def test_first_rejection_then_normal_search_matches_fresh_state(
    searcher_class,
):
    recovered = _make_searcher(searcher_class, max_iterations=5)
    fresh = _make_searcher(searcher_class, max_iterations=5)

    rejected, rejected_evaluations, rejected_x = _rejected_search(
        recovered, 3.0
    )
    assert rejected_evaluations == 6
    assert rejected[0] == 0.0
    assert rejected[1] is rejected_x

    recovered_result = _normal_search(recovered, 0.5)
    fresh_result = _normal_search(fresh, 0.5)

    np.testing.assert_allclose(
        recovered_result[0][1], fresh_result[0][1]
    )
    assert recovered_result[0][0] == fresh_result[0][0]
    assert recovered_result[1] == fresh_result[1]


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
@pytest.mark.parametrize("df0", [0.0, 1.0, np.nan])
def test_non_descent_direction_is_rejected_without_evaluation(
    searcher_class, df0
):
    manifold = EuclideanManifold()
    x = np.array([1.0])
    d = np.array([-1.0])
    objective = CountingObjective(lambda point: point[0] ** 2)
    searcher = _make_searcher(searcher_class)

    step_size, newx = searcher.search(
        objective, manifold, x, d, f0=1.0, df0=df0
    )

    assert len(objective.arguments) == 0
    assert step_size == 0.0
    assert newx is x
    assert _state(searcher) is None


@pytest.mark.parametrize("searcher_class", LINE_SEARCHERS)
def test_800_replay_starts_are_deterministic_and_finite(searcher_class):
    rng = np.random.default_rng(20261212)
    manifold = EuclideanManifold()
    searcher = _make_searcher(searcher_class, max_iterations=25)
    control = _make_searcher(searcher_class, max_iterations=25)

    for _ in range(800):
        value = float(rng.uniform(0.05, 2.0))
        x = np.array([value])
        d = np.array([-1.0])

        def normal_cost(point):
            return point[0] ** 2

        def boundary_cost(point):
            if point[0] < 0:
                return np.nan
            return point[0] ** 2

        normal_objective = CountingObjective(normal_cost)
        boundary_objective = CountingObjective(boundary_cost)

        normal_result = control.search(
            normal_objective,
            manifold,
            x,
            d,
            f0=value**2,
            df0=-2.0 * value,
        )
        boundary_result = searcher.search(
            boundary_objective,
            manifold,
            x,
            d,
            f0=value**2,
            df0=-2.0 * value,
        )

        assert len(normal_objective.arguments) <= 26
        assert len(boundary_objective.arguments) <= 26
        for step_size, newx in (normal_result, boundary_result):
            assert np.isfinite(step_size)
            assert step_size >= 0.0
            assert np.all(np.isfinite(newx))
        if boundary_result[0] > 0.0:
            assert boundary_result[1][0] >= 0.0

        # Inserting a rejected search must not change subsequent behavior.
        before = _state(searcher)
        _rejected_search(searcher, 3.0)
        after = _state(searcher)
        assert before == after
