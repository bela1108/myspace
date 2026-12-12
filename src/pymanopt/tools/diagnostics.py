import typing

import numpy as np

try:
    import matplotlib.pyplot as plt
except ImportError:
    plt = None


class LinearPieceResult(typing.NamedTuple):
    """Outcome of :func:`identify_linear_piece`.

    Attributes:
        segment: Indices into the *original* input arrays of the window over
            which (x, y) is the most linear, or None if no window provides
            sufficient slope evidence.
        poly: First-order polynomial coefficients (highest degree first)
            fitting (x, y) over the segment. NaN-filled if no fit is
            available.
        slope: Slope of the fit (poly[0]), NaN if no fit is available.
        status: One of "ok", "flattened", "rank_deficient" or
            "insufficient_evidence".
        message: Human-readable explanation of the outcome, including how
            many windows were discarded and why.
        num_rank_deficient_windows: Number of windows whose x-coordinates
            are numerically constant (duplicate x-coordinates).
        num_flat_windows: Number of fittable windows whose y-values are
            numerically constant (numerical flattening).
        num_non_finite_windows: Number of windows containing non-finite
            values.
        input_was_non_monotonic: Whether the input x-coordinates were not
            monotonically non-decreasing (they were sorted internally, and
            the segment still refers to the original arrays).
    """

    segment: typing.Optional[np.ndarray]
    poly: np.ndarray
    slope: float
    status: str
    message: str
    num_rank_deficient_windows: int
    num_flat_windows: int
    num_non_finite_windows: int
    input_was_non_monotonic: bool


class _WindowedFits(typing.NamedTuple):
    slopes: np.ndarray
    intercepts: np.ndarray
    residuals: np.ndarray
    is_finite: np.ndarray
    is_rank_deficient: np.ndarray
    is_flat: np.ndarray


def _sliding_sums(values, window_size):
    cumulative = np.concatenate(([0.0], np.cumsum(values, dtype=np.float64)))
    return cumulative[window_size:] - cumulative[:-window_size]


def _windowed_first_order_fits(x, y, window_length):
    """Least-squares line fits over all contiguous windows, in closed form.

    Rather than solving a general polynomial fitting problem independently
    for every window (e.g., with np.polyfit), the per-window normal
    equations of a degree-1 fit are evaluated in closed form from sliding
    sums, which is O(n) in the number of points.
    """
    window_size = window_length + 1
    num_windows = x.size - window_length
    if num_windows <= 0:
        empty = np.empty(0)
        empty_mask = np.zeros(0, dtype=bool)
        return _WindowedFits(
            empty, empty, empty, empty_mask, empty_mask, empty_mask
        )

    is_finite_point = np.isfinite(x) & np.isfinite(y)
    num_non_finite = _sliding_sums(
        (~is_finite_point).astype(np.float64), window_size
    )
    x_safe = np.where(np.isfinite(x), x, 0.0)
    y_safe = np.where(np.isfinite(y), y, 0.0)

    sx = _sliding_sums(x_safe, window_size)
    sy = _sliding_sums(y_safe, window_size)
    sxx = _sliding_sums(x_safe * x_safe, window_size)
    sxy = _sliding_sums(x_safe * y_safe, window_size)
    syy = _sliding_sums(y_safe * y_safe, window_size)

    denominator = window_size * sxx - sx * sx
    # A degree-1 fit requires at least two distinct x-coordinates per
    # window; windows with (numerically) duplicate x-coordinates are rank
    # deficient.
    is_rank_deficient = denominator <= 1e-10 * window_size * sxx
    is_finite = num_non_finite == 0

    safe_denominator = np.where(is_rank_deficient, 1.0, denominator)
    slopes = (window_size * sxy - sx * sy) / safe_denominator
    intercepts = (sy - slopes * sx) / window_size
    # Residual sum of squares of the least-squares fit:
    # ss_res = syy - intercept * sy - slope * sxy.
    residuals = syy - intercepts * sy - slopes * sxy
    residuals = np.maximum(residuals, 0.0)

    # Numerical flattening: the y-values of a window are constant up to
    # rounding, so the window carries no slope evidence.
    ss_y = syy - sy * sy / window_size
    y_scale = np.maximum(np.abs(sy) / window_size, 1.0)
    is_flat = ss_y <= window_size * (1e-6 * y_scale) ** 2

    slopes = np.where(is_rank_deficient, np.nan, slopes)
    intercepts = np.where(is_rank_deficient, np.nan, intercepts)
    return _WindowedFits(
        slopes, intercepts, residuals, is_finite, is_rank_deficient, is_flat
    )


def identify_linear_piece(x, y, window_length):
    """Identify a segment of the curve (x, y) that appears to be linear.

    This function attempts to identify a contiguous segment of the curve
    defined by the vectors x and y that appears to be linear. A line is fit
    through the data over all windows of length window_length and the best
    fit is retained.

    Windows with numerically duplicate x-coordinates (rank-deficient fits),
    numerically constant y-values (flattening) or non-finite values are
    discarded. If the x-coordinates are not monotonically non-decreasing,
    they are sorted internally and the returned segment indices still refer
    to the original input arrays.

    Returns:
        A :class:`LinearPieceResult` with the segment of original indices
        over which (x, y) is the most linear, the first-order polynomial
        best fitting (x, y) over that segment (highest degree coefficients
        first), its slope, and an evidence status explaining the outcome.
    """
    x = np.asarray(x, dtype=np.float64)
    y = np.asarray(y, dtype=np.float64)
    if x.ndim != 1 or y.ndim != 1 or x.shape != y.shape:
        raise ValueError(
            "x and y must be one-dimensional arrays of equal length"
        )
    if not isinstance(window_length, (int, np.integer)) or window_length < 1:
        raise ValueError("window_length must be a positive integer")

    input_was_non_monotonic = bool(x.size > 1 and np.any(np.diff(x) < 0))
    notes = []
    if input_was_non_monotonic:
        order = np.argsort(x, kind="stable")
        x_sorted = x[order]
        y_sorted = y[order]
        notes.append(
            "the x-coordinates were not monotonically non-decreasing, so "
            "they were sorted before the analysis; the returned segment "
            "indices refer to the original (unsorted) arrays"
        )
    else:
        order = None
        x_sorted, y_sorted = x, y

    fits = _windowed_first_order_fits(x_sorted, y_sorted, window_length)
    num_windows = fits.slopes.size
    window_size = window_length + 1

    num_rank_deficient = int(np.count_nonzero(fits.is_rank_deficient))
    num_non_finite = int(np.count_nonzero(~fits.is_finite))
    fittable = fits.is_finite & ~fits.is_rank_deficient
    num_flat = int(np.count_nonzero(fittable & fits.is_flat))

    if num_rank_deficient:
        notes.append(
            f"{num_rank_deficient} window(s) had numerically constant "
            "(duplicate) x-coordinates and could not be fit"
        )
    if num_flat:
        notes.append(
            f"{num_flat} window(s) had numerically constant (flattened) "
            "y-values and provide no slope evidence"
        )
    if num_non_finite:
        notes.append(f"{num_non_finite} window(s) contained non-finite values")

    candidates = fittable & ~fits.is_flat
    if np.any(candidates):
        scores = np.where(candidates, fits.residuals, np.inf)
        best = int(np.argmin(scores))
        slope = float(fits.slopes[best])
        poly = np.array([slope, float(fits.intercepts[best])])
        segment_sorted = np.arange(best, best + window_size)
        segment = segment_sorted if order is None else order[segment_sorted]
        status = "ok"
        message = "identified a linear segment with sufficient slope evidence"
    else:
        segment = None
        poly = np.array([np.nan, np.nan])
        slope = float("nan")
        if num_windows <= 0:
            status = "insufficient_evidence"
            message = (
                f"only {x.size} point(s) for a window length of "
                f"{window_length}: not enough data to fit a line"
            )
        elif np.any(fittable):
            status = "flattened"
            message = (
                "all fittable windows are numerically flat: the curve "
                "provides no slope evidence (numerical flattening)"
            )
        elif np.any(fits.is_finite):
            status = "rank_deficient"
            message = (
                "every window has numerically constant (duplicate) "
                "x-coordinates: a line cannot be fit"
            )
        else:
            status = "insufficient_evidence"
            message = "no window provides enough slope evidence"
    if notes:
        message = f"{message} ({'; '.join(notes)})"
    return LinearPieceResult(
        segment=segment,
        poly=poly,
        slope=slope,
        status=status,
        message=message,
        num_rank_deficient_windows=num_rank_deficient,
        num_flat_windows=num_flat,
        num_non_finite_windows=num_non_finite,
        input_was_non_monotonic=input_was_non_monotonic,
    )


def check_directional_derivative(
    problem, x=None, d=None, *, use_quadratic_model=False
):
    """Checks the consistency of the cost function and directional derivatives.

    check_directional_derivative performs a numerical test to check that the
    directional derivatives defined in the problem agree up to first or second
    order with the cost function at some point x, along some direction d. The
    test is based on a truncated Taylor series.
    Both x and d are optional and will be sampled at random if omitted.
    """
    #  If x and / or d are not specified, pick them at random.
    if d is not None and x is None:
        raise ValueError(
            "If d is provided, x must be too, since d is tangent at x"
        )
    if x is None:
        x = problem.manifold.random_point()
    if d is None:
        d = problem.manifold.random_tangent_vector(x)

    # Compute the value of f at points on the geodesic (or approximation
    # of it) originating from x, along direction d, for step_sizes in a
    # large range given by h.
    h = np.logspace(-8, 0, 51)
    value = []
    for h_k in h:
        try:
            y = problem.manifold.exp(x, h_k * d)
        except NotImplementedError:
            y = problem.manifold.retraction(x, h_k * d)
        value.append(float(problem.cost(y)))
    value = np.array(value)

    # Compute the value f0 of f at x and directional derivative at x along d.
    f0 = problem.cost(x)
    grad = problem.riemannian_gradient(x)
    df0 = problem.manifold.inner_product(x, grad, d)

    if use_quadratic_model:
        hessd = problem.riemannian_hessian(x, d)
        d2f0 = problem.manifold.inner_product(x, hessd, d)
        model = np.polyval(np.array([0.5 * d2f0, df0, f0]), h)
    else:
        model = np.polyval(np.array([df0, f0]), h)

    # Compute the approximation error
    error = np.abs(model - value)
    model_is_exact = np.all(error < 1e-12)
    if model_is_exact:
        if use_quadratic_model:
            print(
                "Hessian check. "
                "It seems the quadratic model is exact: "
                "model error is numerically zero for all h."
            )
        else:
            print(
                "Directional derivative check. "
                "It seems the linear model is exact: "
                "model error is numerically zero for all h."
            )
        # The model is exact: all errors are (numerically) zero.
        # Fit line from all points, use log scale only in h.
        segment = np.arange(len(h))
        poly = np.polyfit(np.log10(h), error, 1)
        # Set mean error in log scale for plot.
        poly[-1] = np.log10(poly[-1])
    else:
        if use_quadratic_model:
            print(
                "Hessian check. The slope of the "
                "continuous line should match that of the dashed "
                "(reference) line over at least a few orders of "
                "magnitude for h."
            )
        else:
            print(
                "Directional derivative check. The slope of the "
                "continuous line should match that of the dashed "
                "(reference) line over at least a few orders of "
                "magnitude for h."
            )
        window_len = 10
        # Despite not all coordinates of the model being close to the true
        # value, some entries of 'error' can be zero. To avoid numerical issues
        # we add an epsilon here.
        eps = float(problem.manifold.backend.eps())
        result = identify_linear_piece(
            np.log10(h), np.log10(error + eps), window_len
        )
        segment, poly = result.segment, result.poly
        if result.status != "ok":
            print(
                "Could not identify a linear piece of the Taylor "
                f"approximation error curve: {result.message}"
            )
    return h, error, segment, poly


def check_gradient(problem, x=None, d=None):
    """Checks the consistency of the cost function and the gradient.

    check_gradient performs a numerical test to check that the gradient
    defined in the problem agrees up to first order with the cost function at
    some point x, along some direction d. The test is based on a truncated
    Taylor series.

    It is also tested that the gradient is indeed a tangent vector.

    Both x and d are optional and will be sampled at random if omitted.
    """
    if plt is None:
        raise RuntimeError("The 'check_gradient' function requires matplotlib")
    if d is not None and x is None:
        raise ValueError(
            "If d is provided, x must be too, since d must be tangent at x"
        )
    if x is None:
        x = problem.manifold.random_point()
    if d is None:
        d = problem.manifold.random_tangent_vector(x)

    h, error, segment, poly = check_directional_derivative(problem, x, d)

    plt.figure()
    plt.loglog(h, error)
    plt.xlabel("h")
    plt.ylabel("Approximation error")
    if segment is not None:
        plt.loglog(
            h[segment],
            10 ** np.polyval(poly, np.log10(h[segment])),
            linewidth=3,
        )
    plt.plot([1e-8, 1e0], [1e-8, 1e8], linestyle="--", color="k")
    plt.title(
        "Gradient check\nThe slope of the continuous line should match that "
        "of the dashed\n(reference) line over at least a few orders of "
        "magnitude for h."
    )
    plt.show()

    grad = problem.riemannian_gradient(x)
    try:
        projected_grad = problem.manifold.to_tangent_space(x, grad)
    except NotImplementedError:
        print(
            "Pymanopt was unable to verify that the gradient is indeed a "
            f"tangent vector since {problem.manifold.__class__.__name__} does "
            "not provide a 'to_tangent_space' implementation."
        )
    else:
        residual = grad - projected_grad
        error = problem.manifold.norm(x, residual)
        print(f"The residual should be close to 0: {error:g}.")
        print(
            "If it is far from 0, then the gradient is not in the tangent "
            "space."
        )


def check_hessian(problem, point=None, tangent_vector=None):
    """Checks the consistency of the cost function and the Hessian.

    The function performs a numerical test to check that the Hessian
    defined in the problem agrees up to second order with the cost function at
    some point x, along some direction d. The test is based on a truncated
    Taylor series.

    It is also tested that the result of applying the Hessian along that
    direction is indeed a tangent vector, and that the Hessian operator is
    linear and symmetric w.r.t. the Riemannian metric.

    Both x and d are optional and will be sampled at random if omitted.
    """
    if plt is None:
        raise RuntimeError("The 'check_hessian' function requires matplotlib")
    if tangent_vector is not None and point is None:
        raise ValueError(
            "If d is provided, x must be too, since d must be tangent at x"
        )
    if point is None:
        point = problem.manifold.random_point()
    if tangent_vector is None:
        tangent_vector = problem.manifold.random_tangent_vector(point)

    h, error, segment, poly = check_directional_derivative(
        problem, point, tangent_vector, use_quadratic_model=True
    )

    plt.figure()
    plt.loglog(h, error)
    plt.xlabel("h")
    plt.ylabel("Approximation error")
    if segment is not None:
        plt.loglog(
            h[segment],
            10 ** np.polyval(poly, np.log10(h[segment])),
            linewidth=3,
        )
    plt.plot([1e-8, 1e0], [1e-16, 1e8], linestyle="--", color="k")
    plt.title(
        "Hessian check\nThe slope of the continuous line should match that of "
        "the dashed\n(reference) line over at least a few orders of magnitude "
        "for h."
    )
    plt.show()

    hessian = problem.riemannian_hessian(point, tangent_vector)
    try:
        projected_hessian = problem.manifold.to_tangent_space(point, hessian)
    except NotImplementedError:
        print(
            "Pymanopt was unable to verify that the Hessian operator indeed "
            "yields a tangent vector since "
            f"{problem.manifold.__class__.__name__} does not provide a "
            "'to_tangent_space' implementation."
        )
    else:
        residual = hessian - projected_hessian
        error = problem.manifold.norm(point, residual)
        print(f"The residual should be 0, or very close. Residual: {error:g}.")
        print(
            "If it is far from 0, then the Hessian is not in the tangent "
            "space."
        )
    print()

    # Check linearity of Hessian operator.
    tangent_vector_a = problem.manifold.random_tangent_vector(point)
    tangent_vector_b = problem.manifold.random_tangent_vector(point)
    hessian_a = problem.riemannian_hessian(point, tangent_vector_a)
    hessian_b = problem.riemannian_hessian(point, tangent_vector_b)
    weight_a, weight_b = np.random.normal(size=2)
    hessian_of_linear_combination = problem.riemannian_hessian(
        point, weight_a * tangent_vector_a + weight_b * tangent_vector_b
    )
    linear_combination_of_hessians = (
        weight_a * hessian_a + weight_b * hessian_b
    )
    error_norm = problem.manifold.norm(
        point, hessian_of_linear_combination - linear_combination_of_hessians
    )
    print(
        "The norm of the residual between H[a*d1 + b*d2] and a*H[d1] + "
        f"b*H[d2] should be very close to 0: {error_norm:g}."
    )
    print("If it is far from 0, then the Hessian is not a linear operator.")
    print()

    # Check symmetry of Hessian operator.
    inner_product_a = problem.manifold.inner_product(
        point, tangent_vector_a, hessian_b
    )
    inner_product_b = problem.manifold.inner_product(
        point, hessian_a, tangent_vector_b
    )
    error = inner_product_a - inner_product_b
    print(
        "The difference <d1, H[d2]> - <H[d1], d2> should be close to zero: "
        f"{inner_product_a:g} - {inner_product_b:g} = {error:g}."
    )
    print("If it is far from 0 then the Hessian is not a symmetric operator.")


def check_retraction(manifold, point=None, tangent_vector=None):
    """Check order of agreement between a retraction and the exponential."""
    if plt is None:
        raise RuntimeError(
            "The 'check_retraction' function requires matplotlib"
        )
    if point is None:
        point = manifold.random_point()
        tangent_vector = manifold.random_tangent_vector(point)
    elif tangent_vector is None:
        tangent_vector = manifold.random_tangent_vector(point)

    manifold_class = manifold.__class__.__name__
    try:
        manifold.exp(point, tangent_vector)
    except NotImplementedError as exc:
        raise RuntimeError(
            f"The manifold '{manifold_class}' provides no exponential map as "
            "reference to compare the retraction."
        ) from exc
    try:
        manifold.retraction(point, tangent_vector)
    except NotImplementedError:
        raise RuntimeError(
            f"The manifold '{manifold_class}' provides no retraction"
        ) from None
    try:
        manifold.retraction(point, tangent_vector)
    except NotImplementedError:
        raise RuntimeError(
            f"This manifold '{manifold_class}'provides no distance map which "
            "is required to run this check"
        ) from None

    # Compare the retraction and the exponential over steps of varying
    # length, on a wide log-scale.
    step_sizes = np.logspace(-12, 0, 251)
    errors = np.zeros(step_sizes.shape)
    for k, step_size in enumerate(step_sizes):
        errors[k] = manifold.dist(
            manifold.exp(point, step_size * tangent_vector),
            manifold.retraction(point, step_size * tangent_vector),
        )

    # Figure out the slope of the error in log-log, by identifying a piece of
    # the error curve which is mostly linear.
    window_length = 10
    with np.errstate(divide="ignore"):
        log_errors = np.log10(errors)
    result = identify_linear_piece(
        np.log10(step_sizes), log_errors, window_length
    )
    segment, poly = result.segment, result.poly

    if result.status == "ok":
        print(
            "The slope must be at least 2 to have a proper retraction.\n"
            "For the retraction to be second order, the slope should be 3.\n"
            f"It appears the slope is: {result.slope}.",
        )
    else:
        print(
            "Could not identify a linear piece of the retraction error "
            f"curve: {result.message}"
        )
    print(
        "Note: if the implementation of the exponential map and the\n"
        "retraction are identical, this should be zero: "
        f"{np.linalg.norm(errors)}.\n"
        "In that case, the slope test is irrelevant.",
    )

    plt.figure()
    # Plot the difference between the exponential and the retraction over that
    # span of steps on a doubly-logarithmic scale.
    plt.loglog(step_sizes, errors)
    plt.plot(
        [1e-12, 1e0], [1e-30, 1e6], linestyle="--", color="k", label="Slope 3"
    )
    plt.plot(
        [1e-14, 1e0], [1e-20, 1e8], linestyle=":", color="k", label="Slope 2"
    )
    plt.legend()

    if segment is not None:
        plt.loglog(
            step_sizes[segment],
            10 ** np.polyval(poly, np.log10(step_sizes[segment])),
            linewidth=3,
        )
    plt.xlabel("Step size multiplier t")
    plt.ylabel("Distance between exp(x, v, t) and retraction(x, v, t)")
    plt.title(
        "Retraction check.\nA slope of 2 is required for a valid retraction, "
        "3 is desired."
    )
    plt.show()
