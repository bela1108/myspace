import warnings

import matplotlib
import numpy as np
import pytest

import pymanopt
from pymanopt.backends.numpy_backend import NumpyBackend
from pymanopt.manifolds import Euclidean
from pymanopt.tools.diagnostics import (
    _windowed_first_order_fits,
    check_directional_derivative,
    check_gradient,
    check_hessian,
    check_retraction,
    identify_linear_piece,
)

matplotlib.use("Agg")


def test_identify_linear_piece_recovers_line():
    x = np.linspace(0.0, 5.0, 51)
    y = 2.5 * x - 1.0
    result = identify_linear_piece(x, y, 10)
    assert result.status == "ok"
    assert result.segment is not None
    assert result.segment.shape == (11,)
    assert result.slope == pytest.approx(2.5)
    assert result.poly[1] == pytest.approx(-1.0)
    assert np.allclose(result.poly, [2.5, -1.0], atol=1e-8)
    assert not result.input_was_non_monotonic


def test_windowed_kernel_matches_independent_regressions():
    # On a small sample, every window is cross-validated against an
    # independent per-window polynomial regression.
    rng = np.random.default_rng(1234)
    num_points = 200
    window_length = 9
    window_size = window_length + 1
    x = np.sort(rng.uniform(0.0, 10.0, num_points))
    x[40:52] = x[40]  # duplicate run creating rank-deficient windows
    y = np.sin(x) + 0.01 * rng.standard_normal(num_points)

    fits = _windowed_first_order_fits(x, y, window_length)
    num_rank_deficient = 0
    for start in range(num_points - window_length):
        window_x = x[start : start + window_size]
        window_y = y[start : start + window_size]
        if np.unique(window_x).size < 2:
            assert fits.is_rank_deficient[start]
            num_rank_deficient += 1
            continue
        assert not fits.is_rank_deficient[start]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            poly, residuals, *_ = np.polyfit(window_x, window_y, 1, full=True)
        assert fits.slopes[start] == pytest.approx(poly[0], rel=1e-8)
        assert fits.intercepts[start] == pytest.approx(poly[1], rel=1e-8)
        assert fits.residuals[start] == pytest.approx(
            residuals[0], rel=1e-6, abs=1e-12
        )
    assert num_rank_deficient > 0


def test_duplicate_x_coordinates_do_not_crash():
    # The useful linear region lies beyond the duplicate x-coordinates.
    rng = np.random.default_rng(0)
    x = np.concatenate([np.zeros(15), np.linspace(0.1, 5.0, 36)])
    y = np.concatenate(
        [rng.standard_normal(15), 3.0 * np.linspace(0.1, 5.0, 36) + 1.0]
    )
    result = identify_linear_piece(x, y, 10)
    assert result.status == "ok"
    assert result.num_rank_deficient_windows > 0
    assert "duplicate" in result.message
    assert result.segment is not None
    assert result.segment[0] >= 15
    assert result.slope == pytest.approx(3.0)
    assert result.poly[1] == pytest.approx(1.0)


def test_numerical_flattening_is_reported():
    x = np.linspace(0.0, 1.0, 51)
    y = np.full_like(x, np.log10(np.finfo(float).eps))
    result = identify_linear_piece(x, y, 10)
    assert result.status == "flattened"
    assert result.segment is None
    assert np.isnan(result.slope)
    assert np.all(np.isnan(result.poly))
    assert result.num_flat_windows > 0
    assert "flat" in result.message


def test_non_monotonic_input_is_sorted_and_auditable():
    x = np.linspace(5.0, 0.0, 41)  # decreasing
    y = 2.0 * x + 1.0
    result = identify_linear_piece(x, y, 10)
    assert result.status == "ok"
    assert result.input_was_non_monotonic
    assert "sorted" in result.message
    assert result.slope == pytest.approx(2.0)
    assert result.poly[1] == pytest.approx(1.0)
    # The segment refers to the original (unsorted) arrays.
    assert np.allclose(y[result.segment], 2.0 * x[result.segment] + 1.0)
    assert np.all(np.diff(x[result.segment]) >= 0)


def test_only_duplicate_x_coordinates():
    result = identify_linear_piece(np.ones(30), np.linspace(0, 1, 30), 10)
    assert result.status == "rank_deficient"
    assert result.segment is None
    assert np.isnan(result.slope)
    assert "duplicate" in result.message


def test_insufficient_evidence():
    # Fewer points than a single window.
    result = identify_linear_piece(np.arange(5.0), np.arange(5.0), 10)
    assert result.status == "insufficient_evidence"
    assert result.segment is None

    # No finite data at all.
    x = np.linspace(0.0, 1.0, 30)
    result = identify_linear_piece(x, np.full_like(x, np.nan), 10)
    assert result.status == "insufficient_evidence"
    assert result.segment is None
    assert result.num_non_finite_windows > 0


def test_large_interleaved_fittable_and_rank_deficient_windows():
    num_points = 15000
    window_length = 9
    rng = np.random.default_rng(7)
    x = np.linspace(0.0, 15.0, num_points)
    # Interleave plateaus of duplicate x-coordinates (rank-deficient
    # windows) with strictly increasing stretches (fittable windows).
    for start in range(0, num_points - 12, 50):
        x[start : start + 12] = x[start]
    y = 3.0 * x - 2.0 + 1e-9 * rng.standard_normal(num_points)

    result = identify_linear_piece(x, y, window_length)
    assert result.status == "ok"
    num_windows = num_points - window_length
    assert 0 < result.num_rank_deficient_windows < num_windows
    assert result.slope == pytest.approx(3.0, abs=1e-3)
    assert result.poly[1] == pytest.approx(-2.0, abs=1e-2)
    assert result.segment is not None
    assert result.segment.shape == (window_length + 1,)
    assert np.unique(x[result.segment]).size > 1


@pytest.mark.parametrize("order", [2, 3])
def test_taylor_decay_orders_with_eps_floor(order):
    # First- and second-order Taylor decay (slopes 2 and 3 in log-log)
    # must be identified correctly even though the error flattens at the
    # machine-epsilon floor for small steps.
    h = np.logspace(-8, 0, 51)
    eps = np.finfo(float).eps
    error = h**order
    result = identify_linear_piece(np.log10(h), np.log10(error + eps), 10)
    assert result.status == "ok"
    assert result.slope == pytest.approx(order, abs=0.1)


def _taylor_problem():
    manifold = Euclidean(3, backend=NumpyBackend(np.float64))

    @pymanopt.function.numpy(manifold)
    def cost(point):
        return float(np.sum(point**3))

    def euclidean_gradient(point):
        return 3 * point**2

    def euclidean_hessian(point, direction):
        return 6 * point * direction

    return pymanopt.Problem(
        manifold,
        cost,
        euclidean_gradient=euclidean_gradient,
        euclidean_hessian=euclidean_hessian,
    )


def test_check_directional_derivative_first_order():
    problem = _taylor_problem()
    point = np.array([0.5, -1.0, 2.0])
    direction = np.array([0.3, 0.7, -0.1])
    _, _, segment, poly = check_directional_derivative(
        problem, point, direction
    )
    assert segment is not None
    assert poly[0] == pytest.approx(2.0, abs=0.2)


def test_check_directional_derivative_second_order():
    problem = _taylor_problem()
    point = np.array([0.5, -1.0, 2.0])
    direction = np.array([0.3, 0.7, -0.1])
    _, _, segment, poly = check_directional_derivative(
        problem, point, direction, use_quadratic_model=True
    )
    assert segment is not None
    assert poly[0] == pytest.approx(3.0, abs=0.2)


def test_check_gradient_and_hessian_smoke():
    problem = _taylor_problem()
    point = np.array([0.5, -1.0, 2.0])
    direction = np.array([0.3, 0.7, -0.1])
    check_gradient(problem, point, direction)
    check_hessian(problem, point, direction)


def test_check_retraction_with_identical_exp_and_retraction(capsys):
    # The retraction of the Euclidean manifold coincides with the
    # exponential map, so the error curve is identically zero: the check
    # must report the lack of slope evidence instead of crashing.
    manifold = Euclidean(3, backend=NumpyBackend(np.float64))
    point = np.array([0.5, -1.0, 2.0])
    tangent_vector = np.array([0.3, 0.7, -0.1])
    check_retraction(manifold, point, tangent_vector)
    captured = capsys.readouterr()
    assert "Could not identify a linear piece" in captured.out
    assert "slope test is irrelevant" in captured.out
