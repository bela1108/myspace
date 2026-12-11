from math import ceil, floor

from ._extensions._pywt import (
    ContinuousWavelet,
    DiscreteContinuousWavelet,
    Wavelet,
    _check_dtype,
)
from ._functions import (
    central_frequency,
    integrate_wavelet,
    scale2frequency,
)
from ._utils import AxisError

__all__ = ["cwt", "cwt_batch"]


import numpy as np


def next_fast_len(n):
    """Round up size to the nearest power of two.

    Given a number of samples `n`, returns the next power of two
    following this number to take advantage of FFT speedup.
    """
    return 2**ceil(np.log2(n))


def _prepare_wavelet(wavelet, precision, dt):
    int_psi, x = integrate_wavelet(wavelet, precision=precision)
    int_psi = np.conj(int_psi) if wavelet.complex_cwt else int_psi

    dt_cplx = np.result_type(dt, np.complex64)
    dt_psi = dt_cplx if int_psi.dtype.kind == 'c' else dt
    int_psi = np.asarray(int_psi, dtype=dt_psi)
    x_dtype = dt if np.dtype(dt).kind == 'f' else np.empty(0, dt).real.dtype
    x = np.asarray(x, dtype=x_dtype)
    return int_psi, x


def _cwt_single(data, scale, wavelet, int_psi, x, method, use_real_fft):
    step = x[1] - x[0]
    j = np.arange(scale * (x[-1] - x[0]) + 1) / (scale * step)
    j = j.astype(int)
    if j[-1] >= int_psi.size:
        j = np.extract(j < int_psi.size, j)
    int_psi_scale = int_psi[j][::-1]

    if method == 'conv':
        conv = np.convolve(data, int_psi_scale)
    else:
        size_scale = next_fast_len(data.size + int_psi_scale.size - 1)
        if use_real_fft:
            fft_data = np.fft.rfft(data, size_scale)
            fft_wav = np.fft.rfft(int_psi_scale, size_scale)
            conv = np.fft.irfft(fft_wav * fft_data, n=size_scale)
        else:
            fft_data = np.fft.fft(data, size_scale)
            fft_wav = np.fft.fft(int_psi_scale, size_scale)
            conv = np.fft.ifft(fft_wav * fft_data)
        conv = conv[:data.size + int_psi_scale.size - 1]

    coef = -np.sqrt(scale) * np.diff(conv)
    if data.dtype.kind != 'c' and not wavelet.complex_cwt:
        coef = coef.real

    d = (coef.shape[-1] - data.shape[-1]) / 2.
    if d > 0:
        coef = coef[..., floor(d):-ceil(d)]
    elif d < 0:
        raise ValueError(f"Selected scale of {scale} too small.")
    return coef


def cwt(data, scales, wavelet, sampling_period=1., method='conv', axis=-1,
        *, precision=12):
    """
    One dimensional Continuous Wavelet Transform.

    Parameters
    ----------
    data : array_like
        Input signal
    scales : array_like
        The wavelet scales to use. One can use
        ``f = scale2frequency(wavelet, scale)/sampling_period`` to determine
        what physical frequency, ``f``. Here, ``f`` is in hertz when the
        ``sampling_period`` is given in seconds.
    wavelet : Wavelet object or name
        Wavelet to use
    sampling_period : float
        Sampling period for the frequencies output (optional).
        The values computed for ``coefs`` are independent of the choice of
        ``sampling_period`` (i.e. ``scales`` is not scaled by the sampling
        period).
    method : {'conv', 'fft'}, optional
        The method used to compute the CWT. Can be any of:
            - ``conv`` uses ``numpy.convolve``.
            - ``fft`` uses frequency domain convolution.
            - ``auto`` uses automatic selection based on an estimate of the
              computational complexity at each scale.

        The ``conv`` method complexity is ``O(len(scale) * len(data))``.
        The ``fft`` method is ``O(N * log2(N))`` with
        ``N = len(scale) + len(data) - 1``. It is well suited for large size
        signals but slightly slower than ``conv`` on small ones.
    axis: int, optional
        Axis over which to compute the CWT. If not given, the last axis is
        used.
    precision: int, optional
        Length of wavelet (``2 ** precision``) used to compute the CWT. Greater
        will increase resolution, especially for higher scales, but will
        compute a bit slower. Too low will distort coefficients and their
        norms, with a zipper-like effect. The default is 12, it's recommended
        to use >=12.

    Returns
    -------
    coefs : array_like
        Continuous wavelet transform of the input signal for the given scales
        and wavelet. The first axis of ``coefs`` corresponds to the scales.
        The remaining axes match the shape of ``data``.
    frequencies : array_like
        If the unit of sampling period are seconds and given, then frequencies
        are in hertz. Otherwise, a sampling period of 1 is assumed.

    Notes
    -----
    Size of coefficients arrays depends on the length of the input array and
    the length of given scales.

    The transform is computed entirely in units of samples. With the scale
    ``a`` and the translation ``b`` both expressed in samples, the returned
    coefficients are::

        C[a, b] = 1/sqrt(a) * sum_n data[n] * conj(psi((n - b)/a))

    No sampling interval enters this expression, which is why ``coefs`` does
    not depend on ``sampling_period``. To express the coefficients in
    physical-time units instead, multiply them by ``sqrt(dt)`` (equivalently,
    divide by ``sqrt(fs)``); that factor comes from approximating the integral
    of the continuous-time transform by a Riemann sum. See the
    :ref:`CWT normalization` section of the documentation for details.

    Examples
    --------
    >>> import pywt
    >>> import numpy as np
    >>> import matplotlib.pyplot as plt
    >>> x = np.exp(np.linspace(0, 2, 512))
    >>> y = np.cos(2*np.pi*x)  # exponential chirp
    >>> scales = np.logspace(np.log10(1), np.log10(128), 128)
    >>> coef, freqs = pywt.cwt(y, scales, 'gaus1')
    >>> plt.matshow(coef)
    >>> plt.show()

    >>> import pywt
    >>> import numpy as np
    >>> import matplotlib.pyplot as plt
    >>> t = np.linspace(-1, 1, 200, endpoint=False)
    >>> sig  = np.cos(2 * np.pi * 7 * t) + np.real(np.exp(-7*(t-0.4)**2)*np.exp(1j*2*np.pi*2*(t-0.4)))
    >>> widths = np.logspace(np.log10(1), np.log10(30), 30)
    >>> cwtmatr, freqs = pywt.cwt(sig, widths, 'mexh')
    >>> plt.imshow(cwtmatr, extent=[-1, 1, 1, 31], cmap='PRGn', aspect='auto',
    ...            vmax=abs(cwtmatr).max(), vmin=-abs(cwtmatr).max())
    >>> plt.show()
    """

    # accept array-like input; make a copy to ensure a contiguous array
    dt = _check_dtype(data)
    data = np.asarray(data, dtype=dt)
    dt_cplx = np.result_type(dt, np.complex64)
    if not isinstance(wavelet, (ContinuousWavelet, Wavelet)):
        wavelet = DiscreteContinuousWavelet(wavelet)
    if not isinstance(wavelet, ContinuousWavelet):
        raise ValueError(
            f"cwt() requires a continuous wavelet, but {wavelet.name!r} is a "
            f"discrete wavelet. Use a continuous wavelet such as those returned "
            f"by pywt.wavelist(kind='continuous') (e.g. 'morl', 'mexh', 'cmor')."
        )

    scales = np.atleast_1d(scales)
    if np.any(scales <= 0):
        raise ValueError("`scales` must only include positive values")

    if not np.isscalar(axis):
        raise AxisError("axis must be a scalar.")

    dt_out = dt_cplx if wavelet.complex_cwt else dt
    out = np.empty((np.size(scales),) + data.shape, dtype=dt_out)

    int_psi, x = _prepare_wavelet(wavelet, precision, dt)

    if method not in ("conv", "fft"):
        raise ValueError("method must be 'conv' or 'fft'")
    use_real_fft = data.dtype.kind != 'c' and int_psi.dtype.kind != 'c'
    fft_size_previous = -1

    if data.ndim > 1:
        # move axis to be transformed last (so it is contiguous)
        data = data.swapaxes(-1, axis)
        # reshape to (n_batch, data.shape[-1])
        data_shape_pre = data.shape
        data = data.reshape((-1, data.shape[-1]))

    for i, scale in enumerate(scales):
        if data.ndim == 1:
            coef = _cwt_single(
                data, scale, wavelet, int_psi, x, method, use_real_fft
            )
        elif method == 'fft':
            step = x[1] - x[0]
            j = np.arange(scale * (x[-1] - x[0]) + 1) / (scale * step)
            j = j.astype(int)
            if j[-1] >= int_psi.size:
                j = np.extract(j < int_psi.size, j)
            int_psi_scale = int_psi[j][::-1]

            size_scale = next_fast_len(
                data.shape[-1] + int_psi_scale.size - 1
            )
            if size_scale != fft_size_previous:
                if use_real_fft:
                    fft_data = np.fft.rfft(data, size_scale, axis=-1)
                else:
                    fft_data = np.fft.fft(data, size_scale, axis=-1)
            fft_size_previous = size_scale
            if use_real_fft:
                fft_wav = np.fft.rfft(int_psi_scale, size_scale, axis=-1)
                conv = np.fft.irfft(
                    fft_wav * fft_data, n=size_scale, axis=-1
                )
            else:
                fft_wav = np.fft.fft(int_psi_scale, size_scale, axis=-1)
                conv = np.fft.ifft(fft_wav * fft_data, axis=-1)
            conv = conv[..., :data.shape[-1] + int_psi_scale.size - 1]

            coef = -np.sqrt(scale) * np.diff(conv, axis=-1)
            if out.dtype.kind != 'c':
                coef = coef.real
            d = (coef.shape[-1] - data.shape[-1]) / 2.
            if d > 0:
                coef = coef[..., floor(d):-ceil(d)]
            elif d < 0:
                raise ValueError(f"Selected scale of {scale} too small.")
        else:
            coef = np.empty((data.shape[0], data.shape[1]), dtype=dt_out)
            for n in range(data.shape[0]):
                coef[n] = _cwt_single(
                    data[n], scale, wavelet, int_psi, x, method,
                    use_real_fft
                )
        if data.ndim > 1:
            coef = coef.reshape(data_shape_pre)
            coef = coef.swapaxes(axis, -1)
        out[i, ...] = coef

    frequencies = scale2frequency(wavelet, scales, precision)
    if np.isscalar(frequencies):
        frequencies = np.array([frequencies])
    frequencies /= sampling_period
    return out, frequencies


def cwt_batch(data, sampling_period, frequencies, wavelet, method='conv',
              axis=-1, *, precision=12):
    """
    Batch CWT for signals with different sampling periods.

    Each physical frequency is converted to a wavelet scale independently for
    every signal using that signal's own sampling period. The frequency and
    device ordering in the output match the input ordering.

    Parameters
    ----------
    data : array_like
        Input signals, with samples arranged along ``axis``.
    sampling_period : float or array_like
        Sampling period of each signal. A scalar applies to every signal.
    frequencies : array_like
        Physical center frequencies shared by all signals.
    wavelet : Wavelet object or name
        Continuous wavelet to use.
    method : {'conv', 'fft'}, optional
        Convolution method used by the CWT.
    axis : int, optional
        Axis containing samples. The remaining axes index devices.
    precision : int, optional
        Length of wavelet (``2 ** precision``) used to compute the CWT.

    Returns
    -------
    coefs : ndarray
        Coefficients with shape ``(len(frequencies), *data.shape)``. Entries
        outside a device's reportable frequency range are zero.
    frequencies : ndarray
        One-dimensional physical frequency labels, in input order.
    valid : ndarray of bool
        Validity mask with shape ``(*data.shape[:axis], *data.shape[axis+1:],
        len(frequencies))``. ``False`` marks an unavailable device/frequency
        pair.
    """
    dt = _check_dtype(data)
    data = np.asarray(data, dtype=dt)
    if data.ndim == 0:
        raise ValueError("data must contain at least one sample")
    if not np.isscalar(axis):
        raise AxisError("axis must be a scalar.")
    axis = axis + data.ndim if axis < 0 else axis
    if not 0 <= axis < data.ndim:
        raise AxisError("axis is out of bounds for data")

    if not isinstance(wavelet, (ContinuousWavelet, Wavelet)):
        wavelet = DiscreteContinuousWavelet(wavelet)
    if not isinstance(wavelet, ContinuousWavelet):
        raise ValueError(
            f"cwt_batch() requires a continuous wavelet, but {wavelet.name!r} "
            f"is a discrete wavelet. Use a continuous wavelet such as those "
            f"returned by pywt.wavelist(kind='continuous') (e.g. 'morl', "
            f"'mexh', 'cmor')."
        )
    if method not in ("conv", "fft"):
        raise ValueError("method must be 'conv' or 'fft'")

    frequencies = np.atleast_1d(np.asarray(frequencies, dtype=np.float64))
    if frequencies.ndim != 1 or np.any(frequencies <= 0):
        raise ValueError("frequencies must be a one-dimensional positive array")

    device_shape = data.shape[:axis] + data.shape[axis + 1:]
    sampling_period = np.asarray(sampling_period, dtype=np.float64)
    if sampling_period.ndim == 0:
        sampling_period = np.broadcast_to(
            sampling_period, device_shape, subok=True
        ).copy()
    elif sampling_period.shape != device_shape:
        raise ValueError(
            "sampling_period must be scalar or match the non-sample axes of "
            "data"
        )
    if np.any(sampling_period <= 0):
        raise ValueError("sampling_period must only include positive values")

    moved = data.swapaxes(axis, -1)
    moved_shape = moved.shape
    signals = moved.reshape((-1, moved.shape[-1]))
    periods = sampling_period.reshape(-1)

    dt_cplx = np.result_type(dt, np.complex64)
    dt_out = dt_cplx if wavelet.complex_cwt else dt
    coefs = np.zeros((frequencies.size,) + signals.shape, dtype=dt_out)
    valid = np.zeros((signals.shape[0], frequencies.size), dtype=bool)
    int_psi, x = _prepare_wavelet(wavelet, precision, dt)
    use_real_fft = signals.dtype.kind != 'c' and int_psi.dtype.kind != 'c'
    central = central_frequency(wavelet, precision=precision)
    min_scale = 1.0 / (x[-1] - x[0])

    for device_index, (signal, period) in enumerate(zip(signals, periods)):
        nyquist = 0.5 / period
        scales = central / (frequencies * period)
        device_valid = (frequencies <= nyquist) & (scales >= min_scale)
        valid[device_index] = device_valid
        for frequency_index in np.flatnonzero(device_valid):
            coefs[frequency_index, device_index] = _cwt_single(
                signal, scales[frequency_index], wavelet, int_psi, x, method,
                use_real_fft
            )

    coefs = coefs.reshape((frequencies.size,) + moved_shape)
    coefs = coefs.swapaxes(axis + 1, -1)
    valid = valid.reshape(device_shape + (frequencies.size,))
    return coefs, frequencies, valid
