#!/usr/bin/env python
"""Numba implementation of resampler"""

import numpy as np
from numba import guvectorize, jit, prange


def _resample_loop(x, t_out, interp_win, interp_delta, num_table, scale, y):

    index_step = int(scale * num_table)
    time_register = 0.0

    n = 0
    frac = 0.0
    index_frac = 0.0
    offset = 0
    eta = 0.0
    weight = 0.0

    nwin = interp_win.shape[0]
    n_orig = x.shape[0]
    n_out = t_out.shape[0]

    for t in prange(n_out):
        time_register = t_out[t]

        # Grab the top bits as an index to the input buffer
        n = int(time_register)

        # Grab the fractional component of the time index
        frac = scale * (time_register - n)

        # Offset into the filter
        index_frac = frac * num_table
        offset = int(index_frac)

        # Interpolation factor
        eta = index_frac - offset

        # Compute the left wing of the filter response
        i_max = min(n + 1, (nwin - offset) // index_step)
        for i in range(i_max):

            weight = (
                interp_win[offset + i * index_step]
                + eta * interp_delta[offset + i * index_step]
            )
            y[t] += weight * x[n - i]

        # Invert P
        frac = scale - frac

        # Offset into the filter
        index_frac = frac * num_table
        offset = int(index_frac)

        # Interpolation factor
        eta = index_frac - offset

        # Compute the right wing of the filter response
        k_max = min(n_orig - n - 1, (nwin - offset) // index_step)
        for k in range(k_max):
            weight = (
                interp_win[offset + k * index_step]
                + eta * interp_delta[offset + k * index_step]
            )
            y[t] += weight * x[n + k + 1]


_resample_loop_p = jit(nopython=True, nogil=True, parallel=True)(_resample_loop)
_resample_loop_s = jit(nopython=True, nogil=True, parallel=False)(_resample_loop)


def _resample_loop_nu(x, t_out, interp_win, interp_delta, num_table, scales, y):
    """Resample at arbitrary positions with a per-position filter scale.

    ``scales`` contains the low-pass cutoff for each output position, relative
    to the input Nyquist frequency.  Filtering the kernel per output sample is
    what makes this suitable for targets whose local sample spacing changes:
    sparse regions are filtered down to their own Nyquist frequency, while
    dense regions keep the full input bandwidth.
    """

    nwin = interp_win.shape[0]
    n_orig = x.shape[0]
    n_out = t_out.shape[0]

    for t in prange(n_out):
        time_register = t_out[t]
        scale = scales[t]

        if (not np.isfinite(time_register) or not np.isfinite(scale)
                or scale <= 0.0 or time_register < 0.0
                or time_register > (n_orig - 1)):
            y[t] = np.nan
            continue

        # Grab the top bits as an index to the input buffer
        n = int(time_register)

        # Offset into the filter.  Keep at least one table step so that
        # extremely sparse targets cannot stall the filter traversal.
        index_step = int(scale * num_table)
        if index_step < 1:
            index_step = 1

        # Grab the fractional component of the time index
        frac = scale * (time_register - n)
        index_frac = frac * num_table
        offset = int(index_frac)
        eta = index_frac - offset

        # Compute the left wing of the filter response.  The scale factor
        # compensates for the stretched kernel and preserves unity DC gain.
        i_max = min(n + 1, (nwin - offset) // index_step)
        for i in range(i_max):
            weight = (
                interp_win[offset + i * index_step]
                + eta * interp_delta[offset + i * index_step]
            )
            y[t] += scale * weight * x[n - i]

        # Invert P
        frac = scale - frac
        index_frac = frac * num_table
        offset = int(index_frac)
        eta = index_frac - offset

        # Compute the right wing of the filter response
        k_max = min(n_orig - n - 1, (nwin - offset) // index_step)
        for k in range(k_max):
            weight = (
                interp_win[offset + k * index_step]
                + eta * interp_delta[offset + k * index_step]
            )
            y[t] += scale * weight * x[n + k + 1]


_resample_loop_nu_p = jit(nopython=True, nogil=True, parallel=True)(
    _resample_loop_nu
)
_resample_loop_nu_s = jit(nopython=True, nogil=True, parallel=False)(
    _resample_loop_nu
)


@guvectorize(
    "(n),(m),(p),(p),(),()->(m)",
    nopython=True,
)
def resample_f_p(x, t_out, interp_win, interp_delta, num_table, scale, y):
    _resample_loop_p(x, t_out, interp_win, interp_delta, num_table, scale, y)


@guvectorize(
    "(n),(m),(p),(p),(),()->(m)",
    nopython=True,
)
def resample_f_s(x, t_out, interp_win, interp_delta, num_table, scale, y):
    _resample_loop_s(x, t_out, interp_win, interp_delta, num_table, scale, y)


@guvectorize(
    "(n),(m),(p),(p),(),(m)->(m)",
    nopython=True,
)
def resample_f_nu_p(x, t_out, interp_win, interp_delta, num_table, scales, y):
    _resample_loop_nu_p(
        x, t_out, interp_win, interp_delta, num_table, scales, y
    )


@guvectorize(
    "(n),(m),(p),(p),(),(m)->(m)",
    nopython=True,
)
def resample_f_nu_s(x, t_out, interp_win, interp_delta, num_table, scales, y):
    _resample_loop_nu_s(
        x, t_out, interp_win, interp_delta, num_table, scales, y
    )
