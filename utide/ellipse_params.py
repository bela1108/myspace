"""
Single small function for ellipse parameters.
It is used only by solve().
This will probably end up being consolidated in another
module.
"""

import numpy as np


_SPLIT = 134217729.0
_TINY = np.finfo(np.float64).tiny
_RISK = 2.5e-8
_NOEXP = -1_000_000


def _two_product_error(a, b, product):
    """Return the rounding error of ``a * b`` without using fma."""
    ta = _SPLIT * a
    ahi = ta - (ta - a)
    alo = a - ahi
    tb = _SPLIT * b
    bhi = tb - (tb - b)
    blo = b - bhi
    return ((ahi * bhi - product) + ahi * blo + alo * bhi) + alo * blo


def _compensated_difference(p, q, pe, qe):
    """Compute ``(p + pe) - (q + qe)`` with compensated summation."""
    s = p - q
    bp = s - p
    e = (p - (s - bp)) + (-q - bp)

    s1 = s + pe
    bp1 = s1 - s
    e1 = (s - (s1 - bp1)) + (pe - bp1)

    s2 = s1 - qe
    bp2 = s2 - s1
    e2 = (s1 - (s2 - bp2)) + (-qe - bp2)

    t1 = e + e1
    bp3 = t1 - e
    e3 = (e - (t1 - bp3)) + (e1 - bp3)

    t2 = t1 + e2
    bp4 = t2 - t1
    e4 = (t1 - (t2 - bp4)) + (e2 - bp4)

    low = e3 + e4
    hi = s2 + low
    bp5 = hi - s2
    lo = (s2 - (hi - bp5)) + (low - bp5)
    return hi + lo


def _lsmin_robust(Xu, Yu, Xv, Yv, Lsmaj_scaled, exponent):
    """Compute the signed minor axis from exponent-separated products."""
    xm, xe = np.frexp(Xu)
    ym, ye = np.frexp(Yv)
    vm, ve = np.frexp(Xv)
    um, ue = np.frexp(Yu)

    pvalid = (Xu != 0) & (Yv != 0)
    qvalid = (Xv != 0) & (Yu != 0)
    pe = np.where(pvalid, xe + ye, _NOEXP)
    qe = np.where(qvalid, ve + ue, _NOEXP)
    em = np.maximum(pe, qe)

    pm = xm * ym
    qm = vm * um
    p = np.ldexp(pm, pe - em)
    q = np.ldexp(qm, qe - em)
    perr = np.ldexp(_two_product_error(xm, ym, pm), pe - em)
    qerr = np.ldexp(_two_product_error(vm, um, qm), qe - em)
    det_scaled = _compensated_difference(p, q, perr, qerr)

    Lsmin_scaled = np.zeros_like(det_scaled)
    np.divide(
        det_scaled,
        Lsmaj_scaled,
        out=Lsmin_scaled,
        where=Lsmaj_scaled != 0,
    )
    return np.ldexp(Lsmin_scaled, em - exponent)


def _lsmin_scaled_comp(xs, ys, xvs, yvs, Lsmaj_scaled):
    """Compute the signed minor axis from already scaled coefficients."""
    p = xs * yvs
    q = xvs * ys
    det = p - q
    peak = np.maximum(np.abs(p), np.abs(q))
    risky = np.abs(det) <= _RISK * peak
    if risky.any():
        det = det.copy()
        a = xs[risky]
        b = yvs[risky]
        c = xvs[risky]
        d = ys[risky]
        pp = a * b
        qq = c * d
        pe = _two_product_error(a, b, pp)
        qe = _two_product_error(c, d, qq)
        det[risky] = _compensated_difference(pp, qq, pe, qe)

    Lsmin_scaled = np.zeros_like(det)
    np.divide(
        det,
        Lsmaj_scaled,
        out=Lsmin_scaled,
        where=Lsmaj_scaled != 0,
    )
    return Lsmin_scaled


def ut_cs2cep(Xu, Yu=None, Xv=None, Yv=None):
    """
    Compute ellipse parameters from cosine and sine coefficients.

    Parameters
    ----------
    Xu : ndarray
        1-D array with cosine coefficients; or 2-D, (n,2) or (n,4)
        with columns being cosine and sine coefficients of height,
        or of velocity components.

    Yu, Xv, Yv : ndarray, 1-D, optional
        If Xu is 1-D, these will have the sine coefficients of
        the first variable (height or U velocity component), and
        potentially the cosine and sin coefficients of a second
        variable (V velocity component).

    Returns
    -------
        Lsmaj, Lsmin : ndarray
             semi-major and semi-minor axes
        theta : ndarray
             major axis orientation, degrees ccw from x-axis, 0-180
        g : ndarray
            phase, degrees, 0-360

    In the single-variable case (height): Lsmin and theta are zero

    Notes
    -----
    Following the matlab version, Lsmin can be negative.

    Based on UTide v1p0 9/2011 d.codiga@gso.uri.edu
    """

    if Yu is None:
        ndim = Xu.shape[-1]
        if not (ndim == 2 or ndim == 4):
            raise ValueError("invalid arguments")
        Yu = Xu[:, 1]
        if ndim == 4:
            Xv, Yv = Xu[:, 2:].T
        Xu = Xu[:, 0]

    if Xv is None:
        Xu = np.asarray(Xu, dtype=float)
        Yu = np.asarray(Yu, dtype=float)
        Lsmaj = np.hypot(Xu, Yu)
        Lsmin = np.zeros_like(Lsmaj)
        theta = np.zeros_like(Lsmaj)
        g = np.degrees(np.arctan2(Yu, Xu)) % 360
        return Lsmaj, Lsmin, theta, g

    Xu = np.asarray(Xu, dtype=float)
    Yu = np.asarray(Yu, dtype=float)
    Xv = np.asarray(Xv, dtype=float)
    Yv = np.asarray(Yv, dtype=float)

    if not (Xu.shape == Yu.shape == Xv.shape == Yv.shape):
        Xu, Yu, Xv, Yv = np.broadcast_arrays(Xu, Yu, Xv, Yv)
    shape = Xu.shape
    scalar_output = shape == ()
    if scalar_output:
        Xu, Yu, Xv, Yv = (np.atleast_1d(a) for a in (Xu, Yu, Xv, Yv))

    magnitude = np.maximum(
        np.maximum(np.abs(Xu), np.abs(Yu)),
        np.maximum(np.abs(Xv), np.abs(Yv)),
    )
    exponent = np.frexp(magnitude)[1]

    xs = np.ldexp(Xu, -exponent)
    ys = np.ldexp(Yu, -exponent)
    xvs = np.ldexp(Xv, -exponent)
    yvs = np.ldexp(Yv, -exponent)

    apx = 0.5 * (xs + yvs)
    apy = 0.5 * (xvs - ys)
    amx = 0.5 * (xs - yvs)
    amy = 0.5 * (xvs + ys)

    Ap = np.hypot(apx, apy)
    Am = np.hypot(amx, amy)
    Lsmaj_scaled = Ap + Am

    with np.errstate(over="ignore", under="ignore", invalid="ignore"):
        p = Xu * Yv
        q = Xv * Yu
        det = p - q
        magp = np.abs(p)
        magq = np.abs(q)

    peak = np.maximum(magp, magq)
    bad = (
        ~np.isfinite(p)
        | ~np.isfinite(q)
        | ~np.isfinite(det)
        | ((peak > 0) & (peak < _TINY))
        | (np.abs(det) <= _RISK * peak)
    )

    with np.errstate(over="ignore", under="ignore", invalid="ignore"):
        Lsmaj = np.ldexp(Lsmaj_scaled, exponent)

    Lsmin = np.zeros_like(Lsmaj)
    with np.errstate(over="ignore", under="ignore", invalid="ignore", divide="ignore"):
        np.divide(det, Lsmaj, out=Lsmin, where=(Lsmaj != 0) & ~bad)

    if bad.any():
        indices = np.flatnonzero(bad)
        bx = xs[bad]
        by = ys[bad]
        bxv = xvs[bad]
        byv = yvs[bad]
        bXu = Xu[bad]
        bYu = Yu[bad]
        bXv = Xv[bad]
        bYv = Yv[bad]
        minabs = np.minimum(
            np.minimum(np.abs(bx), np.abs(by)),
            np.minimum(np.abs(bxv), np.abs(byv)),
        )
        exact = np.zeros(minabs.shape, dtype=bool)
        detail = minabs < _TINY
        if detail.any():
            dx = bx[detail]
            dy = by[detail]
            dxv = bxv[detail]
            dyv = byv[detail]
            exact[detail] = (
                ((dx == 0) & (bXu[detail] != 0))
                | ((dy == 0) & (bYu[detail] != 0))
                | ((dxv == 0) & (bXv[detail] != 0))
                | ((dyv == 0) & (bYv[detail] != 0))
                | ((np.abs(dx) > 0) & (np.abs(dx) < _TINY))
                | ((np.abs(dy) > 0) & (np.abs(dy) < _TINY))
                | ((np.abs(dxv) > 0) & (np.abs(dxv) < _TINY))
                | ((np.abs(dyv) > 0) & (np.abs(dyv) < _TINY))
            )
        flat_Lsmin = Lsmin.reshape(-1)
        scaled_bad = Lsmaj_scaled[bad]
        exponent_bad = exponent[bad]

        comp = ~exact
        if comp.any():
            values = _lsmin_scaled_comp(
                bx[comp],
                by[comp],
                bxv[comp],
                byv[comp],
                scaled_bad[comp],
            )
            flat_Lsmin[indices[comp]] = np.ldexp(values, exponent_bad[comp])

        if exact.any():
            flat_Lsmin[indices[exact]] = _lsmin_robust(
                bXu[exact],
                bYu[exact],
                bXv[exact],
                bYv[exact],
                scaled_bad[exact],
                exponent_bad[exact],
            )

    epsp = np.degrees(np.arctan2(apy, apx))
    epsm = np.degrees(np.arctan2(amy, amx))
    theta = np.fmod((epsp + epsm) * 0.5, 180)
    theta = np.where(theta < 0, theta + 180, theta)
    g = np.fmod(-epsp + theta, 360)
    g = np.where(g < 0, g + 360, g)

    if scalar_output:
        return tuple(
            np.asarray(a).reshape(shape)[()] for a in (Lsmaj, Lsmin, theta, g)
        )
    return Lsmaj, Lsmin, theta, g
