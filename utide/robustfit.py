"""
Robust MLR via iteratively reweighted least squares.

"""

import numpy as np

from utide.utilities import Bunch


# Weighting functions:
def andrews(r):
    r = np.abs(r)
    r = np.maximum(np.sqrt(np.spacing(1)), r)
    w = (r < np.pi) * np.sin(r) / r
    return w


def bisquare(r):
    r = np.abs(r)
    w = (r < 1) * (1 - r**2) ** 2
    return w


def cauchy(r):
    r = np.abs(r)
    w = 1 / (1 + r**2)
    return w


def fair(r):
    w = 1 / (1 + np.abs(r))
    return w


def huber(r):
    w = 1 / np.maximum(1, np.abs(r))
    return w


def logistic(r):
    r = np.abs(r)
    r = np.maximum(np.sqrt(np.single(1)), r)
    w = np.tanh(r) / r
    return w


def ols(r):
    w = np.ones(len(r))
    return w


def talwar(r):
    w = (np.abs(r) < 1).astype(float)
    return w


def welsch(r):
    r = np.abs(r)
    w = np.exp(-(r**2))
    return w


wfuncdict = {
    "andrews": andrews,
    "bisquare": bisquare,
    "cauchy": cauchy,
    "fair": fair,
    "huber": huber,
    "logistic": logistic,
    "ols": ols,
    "talwar": talwar,
    "welsch": welsch,
}

tune_defaults = {
    "andrews": 1.339,
    "bisquare": 4.685,
    "cauchy": 2.385,
    "fair": 1.400,
    "huber": 1.345,
    "logistic": 1.205,
    "ols": 1,
    "talwar": 2.795,
    "welsch": 2.985,
}


def sigma_hat(x):
    """
    Robust estimate of standard deviation based on medians.
    """
    # The center could be based on the mean or some other function.
    return np.median(np.abs(x - np.median(x))) / 0.6745


def _column_norms(x):
    """Euclidean norm of each column, without a full-size temporary."""
    real = np.asarray(x.real, dtype=float)
    norms2 = np.einsum("ij,ij->j", real, real)
    if np.iscomplexobj(x):
        imag = np.asarray(x.imag, dtype=float)
        norms2 += np.einsum("ij,ij->j", imag, imag)
    return np.sqrt(norms2)


def leverage(x, rcond=None):
    """
    Calculate leverage as the diagonal of the "Hat" matrix of the
    model matrix, x.

    The calculation is based on the left singular vectors, so it is
    invariant to a redundant choice of model columns and remains stable
    when the model matrix is rank deficient.  Rows that are determined
    exactly by the model have a leverage of one.
    """

    x = np.asarray(x)
    if x.ndim == 1:
        x = x.reshape((-1, 1))
    n, p = x.shape
    if n == 0 or p == 0:
        return np.zeros(n)

    # Normalize the columns before forming the Gram matrix.  Leverage is
    # invariant to column scaling, and this keeps features with very
    # different units from dominating the rank calculation.
    norms = _column_norms(x)
    valid = norms > 0
    if not np.any(valid):
        return np.zeros(n)

    xs = x if np.all(valid) else x[:, valid]
    ns = norms[valid]
    gram = np.dot(xs.conj().T, xs) / np.outer(ns, ns)
    evals, evecs = np.linalg.eigh(gram)

    # Match the rank cutoff used by np.linalg.lstsq (rcond values of
    # one or greater, and negative values, select its default).  The
    # Gram matrix squares the singular-value ratios, so its numerical
    # noise floor is eps times the matrix dimensions rather than eps
    # times the square of the dimensions.
    eps = np.finfo(evals.dtype).eps
    emax = max(evals[-1], 0)
    if emax == 0:
        return np.zeros(n)
    if rcond is None or rcond >= 1 or rcond < 0:
        cutoff = eps * max(x.shape) * emax
    else:
        cutoff = max(rcond**2, eps * max(x.shape)) * emax
    keep = evals > cutoff

    # For each retained right singular vector v, the corresponding
    # left singular vector is X v / s.  Accumulate its squared row norm
    # without allocating the full left-singular-vector matrix.
    hdiag = np.zeros(n)
    coeff_full = np.zeros(p, dtype=evecs.dtype)
    for lam, vec in zip(evals[keep], evecs[:, keep].T, strict=False):
        coeff_full[valid] = vec / ns
        z = np.dot(x, coeff_full)
        hdiag += (z.real * z.real + z.imag * z.imag) / lam
        coeff_full[valid] = 0

    # Roundoff can take the result a few ulps outside [0, 1].
    return np.clip(hdiag, 0, 1, out=hdiag)


def r_normed(R, rfac, scale=None):
    """
    Normalized residuals from raw residuals and a multiplicative factor.
    """
    if scale is None:
        scale = sigma_hat(R)
    with np.errstate(invalid="ignore", divide="ignore", over="ignore"):
        normed = rfac * R / scale

    # If the residuals are all identical, the scale is zero and the
    # normalized residual is zero for every point.  A nonzero residual
    # with a zero scale is an infinite outlier.
    if not np.all(np.isfinite(normed)):
        # Keep squared weighting functions from overflowing.
        limit = np.sqrt(np.finfo(float).max)
        normed = np.nan_to_num(
            normed,
            copy=False,
            nan=0.0,
            posinf=limit,
            neginf=-limit,
        )
    return normed


def robustfit(
    X,
    y,
    weight_function="bisquare",
    tune=None,
    rcond=1,
    tol=0.001,
    maxit=50,
):
    """
    Multiple linear regression via iteratively reweighted least squares.

    Parameters
    ----------
    X : ndarray (n, p)
        MLR model with `p` parameters (independent variables) at `n` times
    y : ndarray (n,)
        dependent variable
    weight_function : string, optional
        name of weighting function
    tune : None or float, optional
        Tuning parameter for normalizing residuals in weight calculation;
        larger numbers *decrease* the sensitivity to outliers. If `None`,
        a default will be provided based on the `weight_function`.
    rcond : float, optional
        minimum condition number parameter for `np.linalg.lstsq`
    tol : float, optional
        When the fractional reduction in mean squared weighted residuals
        is less than `tol`, the iteration stops.
    maxit : integer, optional
        Maximum number of iterations.

    Returns
    -------
    rf : `utide.utilities.Bunch`

        - rf.b: model coefficients of the solution
        - rf.w: weights used for the solution
        - rf.s: singular values for each model component
        - rf.rms_resid: rms residuals (unweighted) from the fit
        - rf.leverage: sensitivity of the OLS estimate to each point in `y`
        - rf.ols_b: OLS model coefficients
        - rf.ols_rms_resid: rms residuals from the OLS fit
        - rf.iterations: number of iterations completed

    """

    if tune is None:
        tune = tune_defaults[weight_function]

    _wfunc = wfuncdict[weight_function]

    X = np.asarray(X)
    y = np.asarray(y)
    if X.ndim == 1:
        X = X.reshape((X.size, 1))
    n, p = X.shape

    lev = leverage(X, rcond=rcond)
    col_norms = _column_norms(X)
    col_norms[col_norms == 0] = 1

    out = Bunch(
        weight_function=weight_function,
        tune=tune,
        rcond=rcond,
        tol=tol,
        maxit=maxit,
        leverage=lev,
    )

    # LJ2009 has an incorrect expression for leverage in the
    # appendix, and an incorrect version of the following
    # multiplicative factor for scaling the residuals.

    # A row determined exactly by a single model column has leverage
    # one.  Keep its residual scaling finite rather than dividing by
    # zero; its residual is normally zero as well.
    rfac = np.subtract(1.0, lev)

    # Such rows provide no information about the residual scale.  Leave
    # them out of the robust scale estimate so that they do not perturb
    # the weights of the remaining, identifiable observations.
    saturated = rfac <= 8 * np.finfo(float).eps
    np.maximum(rfac, 0, out=rfac)
    np.sqrt(rfac, out=rfac)
    np.multiply(rfac, tune, out=rfac)
    np.divide(1, rfac, out=rfac, where=rfac > 0)

    # We probably only need to keep track of the rmeansq, but
    # it's cheap to carry along rsumsq until we are positive.
    oldrmeansq = None
    oldlstsq = None
    oldw = None
    iterations = 0  # 1-based iteration exit number
    w = np.ones(y.shape, dtype=float)

    # The default rcond values used by np.linalg.lstsq have varied
    # between NumPy releases.  Normalize the historical values here so
    # that rank-deficient designs get a stable, minimum-norm solution.
    if rcond is None or rcond >= 1 or rcond < 0:
        lstsq_rcond = None
    else:
        lstsq_rcond = rcond

    # Reuse these work arrays across iterations; otherwise the previous
    # weighted design and the new one coexist briefly at each iteration.
    fit_dtype = np.result_type(X.dtype, y.dtype, float)
    wX = np.empty_like(X, dtype=fit_dtype)
    wy = np.empty_like(y, dtype=fit_dtype)
    resid = np.empty_like(y, dtype=fit_dtype)
    wresid = np.empty_like(y, dtype=fit_dtype)

    for i in range(maxit):
        np.multiply(X, w[:, np.newaxis], out=wX)
        np.divide(wX, col_norms, out=wX)
        np.multiply(y, w, out=wy)
        b_scaled, _, rank, sing = np.linalg.lstsq(wX, wy, rcond=lstsq_rcond)
        b = b_scaled / col_norms

        # lstsq returns no residual sum when the design is rank
        # deficient, so calculate it from the fit itself.
        np.matmul(X, b, out=resid)
        np.subtract(y, resid, out=resid)
        np.multiply(w, resid, out=wresid)
        rsumsq = np.real(np.vdot(wresid, wresid))

        if i == 0:
            ols_rms_resid = np.sqrt(np.mean(np.abs(resid) ** 2))
            out.update({"ols_b": b, "ols_rms_resid": ols_rms_resid})

        # Weighted mean of squared weighted residuals:
        rmeansq = rsumsq / w.sum()

        if oldrmeansq is not None:
            if oldrmeansq > 0:
                improvement = (oldrmeansq - rmeansq) / oldrmeansq
            else:
                improvement = 0.0 if rmeansq <= 0 else -np.inf

            if improvement < 0:
                b, rank, sing = oldlstsq
                w = oldw
                iterations = i
                break

            if improvement < tol:
                iterations = i + 1
                break

        # Save these values in case the next iteration
        # makes things worse.
        oldlstsq = b, rank, sing
        oldw = w
        oldrmeansq = rmeansq

        # Use only identifiable observations for the robust scale.
        if np.any(saturated):
            scale = sigma_hat(resid[~saturated])
        else:
            scale = sigma_hat(resid)

        # Update weights based on these residuals.
        w = _wfunc(r_normed(resid, rfac, scale=scale))

    if iterations == 0:
        iterations = maxit  # Did not converge.

    # Recompute from the coefficients actually being returned.  This
    # matters when the last iteration was rejected as an improvement.
    np.matmul(X, b, out=resid)
    np.subtract(y, resid, out=resid)
    rms_resid = np.sqrt(np.mean(np.abs(resid) ** 2))

    out.update(
        {
            "iterations": iterations,
            "b": b,
            "s": sing,
            "w": w,
            "rank": rank,
            "rms_resid": rms_resid,
        },
    )

    return out


# Some simple test cases; this probably will be removed.

if __name__ == "__main__":
    np.random.seed(1)
    n = 10000
    x = np.arange(n)
    x0 = np.ones_like(x)
    x1 = np.exp(1j * x / 9)
    x2 = np.exp(1j * x / 7)
    y = (
        (1 + 1j) * x1
        + (2 - 1j) * x2
        + (0.1 * np.random.randn(n) + 0.1 * 1j * np.random.randn(n))
    )
    y[::10] = (np.random.randn(n) + 1j * np.random.randn(n))[::10]

    y[10] = 3
    y[20] = 2 * 1j
    y[30] = -2 - 3 * 1j

    A = np.vstack((x0, x1, x2)).T
    c = np.linalg.lstsq(A, y)
    print("OLS:", c[0])

    rf1 = robustfit(A, y)

    print("robust:", rf1.b)
    print("another test: a very short real series")

    x = np.arange(1, 21, dtype=float)
    x0 = np.ones_like(x)
    xx = np.vstack((x0, x)).T

    # Signal for the model: linear trend.
    y = 2 * x

    # Some outliers.
    y[0] = 1.5
    y[2] = -2
    y[4] = 9.6

    # Use a sine as the "noise" component; not part of the model.
    y = y + 0.1 * np.sin(x)

    rf2 = robustfit(xx, y)
    print(np.linalg.lstsq(xx, y)[0])
    print(rf2.b)
