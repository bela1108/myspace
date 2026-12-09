#!/usr/bin/env python
# -*- encoding: utf-8 -*-
"""Core resampling interface"""

import warnings
import numpy as np
import numba

from .filters import get_filter

from .interpn import (
    resample_f_s,
    resample_f_p,
    resample_f_nu_s,
    resample_f_nu_p,
)

__all__ = ["resample", "resample_nu"]


_ANTI_ALIASING_ALIASES = {
    "auto",
    "variable",
    "variable_rate",
    "variable-rate",
    "anti_alias",
    "anti-alias",
    "anti_aliasing",
    "anti-aliasing",
    "on",
    "yes",
}


def _normalize_anti_aliasing(option):
    """Normalize the anti-aliasing selector to a boolean."""
    if option is None or option is False:
        return False
    if option is True:
        return True
    if isinstance(option, (np.bool_, np.integer)):
        if int(option) in (0, 1):
            return bool(option)
    if isinstance(option, str):
        value = option.strip().lower()
        if value in {"off", "none", "false", "legacy", "uniform"}:
            return False
        if value in _ANTI_ALIASING_ALIASES:
            return True
    raise ValueError(
        "Invalid anti_aliasing mode: {!r}. Expected a boolean or one of "
        "'auto', 'variable', 'anti_alias', or 'off'.".format(option)
    )


def _local_filter_scales(t_src, in_domain, num_table):
    """Estimate a per-target low-pass scale from local sample spacing.

    The scale is the ratio of the local output Nyquist frequency to the
    input Nyquist frequency.  Positions closer together than one input sample
    need no additional filtering (scale 1); sparse positions are filtered to
    prevent aliasing.  Repeated and out-of-domain positions do not influence
    the density estimate of their neighbours.
    """
    scales = np.ones(t_src.shape, dtype=np.float64)

    if not np.any(in_domain):
        return scales

    positions, inverse = np.unique(t_src[in_domain], return_inverse=True)
    if positions.size < 2:
        return scales

    gaps = np.diff(positions)
    spacing = np.empty(positions.size, dtype=np.float64)
    spacing[0] = gaps[0]
    spacing[-1] = gaps[-1]
    if positions.size > 2:
        spacing[1:-1] = np.maximum(gaps[:-1], gaps[1:])

    local_scale = np.ones_like(spacing)
    sparse = spacing > 1.0
    local_scale[sparse] = 1.0 / spacing[sparse]

    # Avoid an index step of zero in the table lookup for very sparse targets.
    min_scale = 1.0 / float(num_table)
    local_scale = np.clip(local_scale, min_scale, 1.0)
    scales[in_domain] = local_scale[inverse]
    return scales


def resample(
    x, sr_orig, sr_new, axis=-1, filter="kaiser_best", parallel=False, **kwargs
):
    """Resample a signal x from sr_orig to sr_new along a given axis.

    Parameters
    ----------
    x : np.ndarray, dtype=np.float*
        The input signal(s) to resample.

    sr_orig : int > 0
        The sampling rate of x

    sr_new : int > 0
        The target sampling rate of the output signal(s)

        If `sr_new == sr_orig`, then a copy of `x` is returned with no
        interpolation performed.

    axis : int
        The target axis along which to resample `x`

    filter : optional, str or callable
        The resampling filter to use.

        By default, uses the `kaiser_best` (pre-computed filter).

    parallel : optional, bool
        Enable/disable parallel computation exploiting multi-threading.

        Default: False.

    **kwargs
        additional keyword arguments provided to the specified filter

    Returns
    -------
    y : np.ndarray
        `x` resampled to `sr_new`

    Raises
    ------
    ValueError
        if `sr_orig` or `sr_new` is not positive
    TypeError
        if the input signal `x` has an unsupported data type.

    Examples
    --------
    >>> import resampy
    >>> np.set_printoptions(precision=3, suppress=True)
    >>> # Generate a sine wave at 440 Hz for 5 seconds
    >>> sr_orig = 44100.0
    >>> x = np.sin(2 * np.pi * 440.0 / sr_orig * np.arange(5 * sr_orig))
    >>> x
    array([ 0.   ,  0.063, ..., -0.125, -0.063])
    >>> # Resample to 22050 with default parameters
    >>> resampy.resample(x, sr_orig, 22050)
    array([ 0.011,  0.122,  0.25 , ..., -0.366, -0.25 , -0.122])
    >>> # Resample using the fast (low-quality) filter
    >>> resampy.resample(x, sr_orig, 22050, filter='kaiser_fast')
    array([ 0.012,  0.121,  0.251, ..., -0.365, -0.251, -0.121])
    >>> # Resample using a high-quality filter
    >>> resampy.resample(x, sr_orig, 22050, filter='kaiser_best')
    array([ 0.011,  0.122,  0.25 , ..., -0.366, -0.25 , -0.122])
    >>> # Resample using a Hann-windowed sinc filter
    >>> import scipy.signal
    >>> resampy.resample(x, sr_orig, 22050, filter='sinc_window',
    ...                  window=scipy.signal.windows.hann)
    array([ 0.011,  0.123,  0.25 , ..., -0.366, -0.25 , -0.123])

    >>> # Generate stereo data
    >>> x_right = np.sin(2 * np.pi * 880.0 / sr_orig * np.arange(len(x)))
    >>> x_stereo = np.stack([x, x_right])
    >>> x_stereo.shape
    (2, 220500)
    >>> # Resample along the time axis (1)
    >>> y_stereo = resampy.resample(x_stereo, sr_orig, 22050, axis=1)
    >>> y_stereo.shape
    (2, 110250)
    """

    if sr_orig <= 0:
        raise ValueError("Invalid sample rate: sr_orig={}".format(sr_orig))

    if sr_new <= 0:
        raise ValueError("Invalid sample rate: sr_new={}".format(sr_new))

    if sr_orig == sr_new:
        # If the output rate matches, return a copy
        return x.copy()

    sample_ratio = float(sr_new) / sr_orig

    # Set up the output shape
    shape = list(x.shape)
    # Explicitly recalculate length here instead of using sample_ratio
    # This avoids a floating point round-off error identified as #111
    shape[axis] = int(shape[axis] * float(sr_new) / float(sr_orig))

    if shape[axis] < 1:
        raise ValueError(
            "Input signal length={} is too small to "
            "resample from {}->{}".format(x.shape[axis], sr_orig, sr_new)
        )

    # Preserve contiguity of input (if it exists)
    if np.issubdtype(x.dtype, np.integer):
        dtype = np.float32
    else:
        dtype = x.dtype

    y = np.zeros_like(x, dtype=dtype, shape=shape)

    interp_win, precision, _ = get_filter(filter, **kwargs)

    if sample_ratio < 1:
        # Make a copy to prevent modifying the filters in place
        interp_win = sample_ratio * interp_win

    interp_delta = np.diff(interp_win, append=interp_win[-1])

    scale = min(1.0, sample_ratio)
    time_increment = 1.0 / sample_ratio
    t_out = np.arange(shape[axis]) * time_increment

    if parallel:
        try:
            resample_f_p(
                x.swapaxes(-1, axis),
                t_out,
                interp_win,
                interp_delta,
                precision,
                scale,
                y.swapaxes(-1, axis),
            )
        except numba.TypingError as exc:
            warnings.warn(
                f"{exc}\nFallback to the sequential version.",
                stacklevel=2)

            resample_f_s(
                x.swapaxes(-1, axis),
                t_out,
                interp_win,
                interp_delta,
                precision,
                scale,
                y.swapaxes(-1, axis),
            )
    else:
        resample_f_s(
            x.swapaxes(-1, axis),
            t_out,
            interp_win,
            interp_delta,
            precision,
            scale,
            y.swapaxes(-1, axis),
        )

    return y


def resample_nu(
    x,
    sr_orig,
    t_out,
    axis=-1,
    filter="kaiser_best",
    parallel=False,
    anti_aliasing=False,
    mode=None,
    **kwargs
):
    """Interpolate a signal x at specified positions (t_out) along a given axis.

    Parameters
    ----------
    x : np.ndarray, dtype=np.float*
        The input signal(s) to resample.

    sr_orig : float
        Sampling rate of the input signal (x).

    t_out : np.ndarray, dtype=np.float*
        Position of the output samples.

    axis : int
        The target axis along which to resample `x`

    filter : optional, str or callable
        The resampling filter to use.

        By default, uses the `kaiser_best` (pre-computed filter).

    parallel : optional, bool
        Enable/disable parallel computation exploiting multi-threading.

        Default: True.

    anti_aliasing : optional, bool or str
        Adapt the low-pass cutoff to the local spacing of ``t_out``.

        When enabled, sparse target regions are filtered to their local
        Nyquist frequency while dense regions retain the full input bandwidth.
        This is useful for variable-rate or clock-corrected target positions.
        ``'auto'``, ``'variable'``, ``'anti_alias'`` and ``'on'`` are accepted
        as equivalent to ``True``; ``'off'`` and ``'legacy'`` are equivalent
        to ``False``.

        In this mode, target positions with no input support (outside
        ``[0, (len(x) - 1) / sr_orig]``) evaluate to ``NaN`` instead of raising
        an error for the whole batch.  Repetitions of the same position
        produce identical values.

        Default: False.

    mode : optional, str
        Alias for ``anti_aliasing``.  ``anti_alias`` is accepted as a keyword
        alias as well.

    **kwargs
        additional keyword arguments provided to the specified filter

    Returns
    -------
    y : np.ndarray
        `x` resampled to `t_out`

    Raises
    ------
    TypeError
        if the input signal `x` has an unsupported data type.

    Notes
    -----
    Differently form the `resample` function the filter `rolloff`
    is not automatically adapted in case of subsampling.
    For this reason results obtained with the `resample_nu` could be slightly
    different form the ones obtained with `resample` if the filter
    parameters are not carefully set by the user.
    Set ``anti_aliasing=True`` to adapt the cutoff to the local target
    spacing automatically.

    Examples
    --------
    >>> import resampy
    >>> np.set_printoptions(precision=3, suppress=True)
    >>> # Generate a sine wave at 100 Hz for 5 seconds
    >>> sr_orig = 100.0
    >>> f0 = 1
    >>> t = np.arange(5 * sr_orig) / sr_orig
    >>> x = np.sin(2 * np.pi * f0 * t)
    >>> x
    array([ 0.   ,  0.063,  0.125, ..., -0.187, -0.125, -0.063])
    >>> # Resample to non-uniform sampling
    >>> t_new = np.log2(1 + t)[::5] - t[0]
    >>> resampy.resample_nu(x, sr_orig, t_new)
    array([ 0.001,  0.427,  0.76 , ..., -0.3  , -0.372, -0.442])
    """
    if sr_orig <= 0:
        raise ValueError("Invalid sample rate: sr_orig={}".format(sr_orig))

    anti_alias = kwargs.pop("anti_alias", None)
    if mode is not None:
        anti_aliasing = mode
    elif anti_alias is not None:
        anti_aliasing = anti_alias
    anti_aliasing = _normalize_anti_aliasing(anti_aliasing)

    t_out = np.asarray(t_out)
    if t_out.ndim != 1:
        raise ValueError(
            "Invalid t_out shape ({}), 1D array expected".format(t_out.shape)
        )
    if t_out.size == 0:
        raise ValueError("Invalid t_out: at least one output position is required")

    n_orig = x.shape[axis]
    if not anti_aliasing:
        if np.min(t_out) < 0 or np.max(t_out) > (n_orig - 1) / sr_orig:
            raise ValueError(
                "Output domain [{}, {}] exceeds the data domain [0, {}]".format(
                    np.min(t_out), np.max(t_out), (n_orig - 1) / sr_orig
                )
            )

    # Set up the output shape
    shape = list(x.shape)
    shape[axis] = len(t_out)

    if np.issubdtype(x.dtype, np.integer):
        dtype = np.float32
    else:
        dtype = x.dtype
    y = np.zeros_like(x, dtype=dtype, shape=shape)

    interp_win, precision, _ = get_filter(filter, **kwargs)

    interp_delta = np.diff(interp_win, append=interp_win[-1])

    # Normalize t_out to input-sample coordinates
    t_sample = np.asarray(t_out, dtype=np.float64)
    if sr_orig != 1.0:
        t_sample = t_sample * float(sr_orig)

    if anti_aliasing:
        tol = 1e-9
        in_domain = np.isfinite(t_sample)
        in_domain &= (t_sample >= -tol) & (t_sample <= (n_orig - 1) + tol)
        t_sample = np.where(
            in_domain,
            np.clip(t_sample, 0.0, float(n_orig - 1)),
            t_sample,
        )
        scales = _local_filter_scales(t_sample, in_domain, precision)
    else:
        scales = None

    # A constant local scale can reuse the scalar kernel.  This includes the
    # legacy uniform path, uniform grids, and grids that only repeat positions.
    use_variable = False
    if scales is not None:
        if np.all(in_domain) and np.allclose(
            scales, scales[0], rtol=1e-9, atol=0.0
        ):
            scale = float(scales[0])
        else:
            use_variable = True
            scale = 1.0
    else:
        scale = 1.0

    if use_variable:
        x_swap = x.swapaxes(-1, axis)
        y_swap = y.swapaxes(-1, axis)

        if parallel:
            try:
                resample_f_nu_p(
                    x_swap,
                    t_sample,
                    interp_win,
                    interp_delta,
                    precision,
                    scales,
                    y_swap,
                )
            except numba.TypingError as exc:
                warnings.warn(
                    f"{exc}\nFallback to the sequential version.",
                    stacklevel=2)

                resample_f_nu_s(
                    x_swap,
                    t_sample,
                    interp_win,
                    interp_delta,
                    precision,
                    scales,
                    y_swap,
                )
        else:
            resample_f_nu_s(
                x_swap,
                t_sample,
                interp_win,
                interp_delta,
                precision,
                scales,
                y_swap,
            )
    else:
        # For a downsampling scale the amplitude-corrected filter is built
        # once, exactly as in the uniform resample() path.
        if scale < 1.0:
            interp_win = scale * interp_win
            interp_delta = np.diff(interp_win, append=interp_win[-1])

        if parallel:
            try:
                resample_f_p(
                    x.swapaxes(-1, axis),
                    t_sample,
                    interp_win,
                    interp_delta,
                    precision,
                    scale,
                    y.swapaxes(-1, axis),
                )
            except numba.TypingError as exc:
                warnings.warn(
                    f"{exc}\nFallback to the sequential version.",
                    stacklevel=2)

                resample_f_s(
                    x.swapaxes(-1, axis),
                    t_sample,
                    interp_win,
                    interp_delta,
                    precision,
                    scale,
                    y.swapaxes(-1, axis),
                )
        else:
            resample_f_s(
                x.swapaxes(-1, axis),
                t_sample,
                interp_win,
                interp_delta,
                precision,
                scale,
                y.swapaxes(-1, axis),
            )

    return y
