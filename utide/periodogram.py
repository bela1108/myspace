"""
Band-averaged spectral estimation for use in tidal error analysis.

There is only one function in this module that is imported by
other modules: `band_psd` (``ut_pdgm`` in the Matlab version), which
uses the residuals from the tidal fit to calculate power spectral
density averaged in bands near the constituent clusters.

Because the functions here are intended for internal use only,
they are stripped down to their essentials, with little or
no argument checking.  Some argument flexibility is included
to facilitate testing.
"""

import numpy as np
from scipy import signal

from utide.utilities import Bunch

# __all__ = ['freq_bands', 'band_psd']

# Frequency bands in cycles per hour for
# estimating background noise levels.
freq_bands = np.array(
    [
        [0.00010, 0.00417],  # fortnightly etc.
        [0.03192, 0.04859],  # diurnal
        [0.07218, 0.08884],  # semidiurnal
        [0.11243, 0.12910],  # mk3, 2mk3
        [0.15269, 0.16936],  # about 4 cpd
        [0.19295, 0.20961],
        [0.23320, 0.25100],  # s6
        [0.26000, 0.29000],
        [0.30000, 0.50000],
    ],
)  # m8 is 0.322; highest is 0.487


def fbndavg(P, freq, cfreq=None, fbands=None):
    """
    Band-average periodogram, excluding constituent frequencies

    Parameters
    ----------
    P : ndarray (nfreq,)
        periodogram in units^2 per CPH
    freq: ndarray (nfreq,)
        frequencies in CPH
    cfreq: None or array_like
        constituent frequencies (CPH) to be excluded
    fbands: array_like (nbands, 2)
        limits of frequency bands; defaults to 9 bands in `freq_bands`

    Returns
    -------
    ndarray (nbands,)
        mean of `P` within `fbands`

    Notes
    -----
    From ut_fbndavg, which was based on residual_spectrum.m of
    t_tide, Pawlowicz et al. (2002).
    """

    if fbands is None:
        fbands = freq_bands

    nfreq = len(freq)

    if cfreq is not None:
        # Exclude periodogram values that are nearest neighbors of
        # input constituent frequencies.
        P = np.ma.array(P, copy=True)
        indices = np.arange(nfreq)
        i_constit = np.round(np.interp(cfreq, freq, indices)).astype(int)
        i_constit = np.clip(i_constit, 0, nfreq)
        P[i_constit] = np.ma.masked

    nbands = fbands.shape[0]
    avP = np.ma.zeros((nbands,), dtype=P.dtype)

    for k, (f0, f1) in enumerate(fbands):
        i0, i1 = np.searchsorted(freq, [f0, f1])
        i1 = min(nfreq, i1 + 1)
        inband = slice(i0, i1)
        avP[k] = P[inband].mean()

    # Better to leave it as a masked array?
    avP = avP.filled(np.nan)

    return avP


def _lomb_freqs(t, fbands=None, ofac=1, max_per_band=500):
    """
    Calculate uniformly spaced frequencies in each band, with
    no more than `max_per_band` in any band.
    """

    if fbands is None:
        fbands = freq_bands

    # Estimated record length as n delta-t, where delta-t
    # is the *average* time per sample.
    n = len(t)
    delta_t = (t[-1] - t[0]) / (n - 1)
    reclen = n * delta_t

    nf = n * ofac  # number of "Fourier frequencies" based on oversampling
    # Simplify by ignoring the 0 and Nyquist frequencies.
    # Divide by reclen to convert cycles/record to cycles/time unit.
    freq = np.arange(1, nf // 2) / reclen
    nfreq = len(freq)

    freqs = []
    for _k, (f0, f1) in enumerate(fbands):
        i0, i1 = np.searchsorted(freq, [f0, f1])
        i1 = min(nfreq, i1 + 1)
        inband = slice(i0, i1)
        if i1 - i0 > max_per_band:
            band = np.linspace(freq[i0], freq[i1 - 1], max_per_band)
        else:
            band = freq[inband]
        freqs.append(band)

    return np.hstack(freqs)


def _psd_lomb(t, x, window=None, freq=None, ofac=1):
    """
    Periodogram estimate for irregular sampling, Lomb-Scargle method

    Parameters
    ----------
    t : ndarray, (n,)
        time, monotonic but possibly irregularly spaced
    x : ndarray, (n,)
        signal, real or complex
    window : None or ndarray, (n,)
        if not None, a uniformly-sampled data window
    freq : ndarray (nfreq,)
        evaluation frequencies in cycles per unit time
    ofac : integer
        oversampling factor; defaults to 1

    Returns
    -------
    P : Bunch

        - P.F: Frequencies (units: cycles per time unit) of the Pxx estimates.
        - P.Pxx: One-sided auto-spectral density estimate for real(`x`).

        if `x` is complex:

        - P.Pyy: as above, for imag(`x`)
        - P.Pxy: complex cross-spectrum between real(`x`) and imag(`x`)

    Notes
    -----
    If `freq` is None, `P.F` is calculated to coincide with the
    Fourier frequencies for a series of n uniformly distributed
    times from min(`t`) to max(`t`). The mean and Nyquist are omitted
    because they are irrelevant in this context.

    PSD units are [`x`-units^2 per cycle per unit time]

    """

    # In scipy 1.7.x, the new pythran-based lombscargle requires contiguous
    # array arguments.
    def _lombscargle(*args):
        newargs = [np.ascontiguousarray(a, dtype=np.float64) for a in args]
        return signal.lombscargle(*newargs)

    out = Bunch()

    xdm = x - x.mean()
    n = len(x)

    if window is None:
        w = np.ones(t.shape, dtype=float)
    else:
        # interpolate window from uniform grid to nonuniform t
        t_uniform = np.linspace(np.min(t), np.max(t), n)
        w = np.interp(t, t_uniform, window)
        xdm *= w

    # Estimated record length as n delta-t, where delta-t
    # is the *average* time per sample.
    delta_t = (t[-1] - t[0]) / (n - 1)
    reclen = n * delta_t

    if freq is None:
        ofac = int(round(ofac))
        nf = n * ofac  # number of "Fourier frequencies" based on oversampling
        # Simplify by ignoring the 0 and Nyquist frequencies.
        # Divide by reclen to convert cycles/record to cycles/time unit.
        freq = np.arange(1, nf // 2) / reclen

    out.F = freq

    # signal.lombscargle returns "(A**2) * N/4 for a harmonic signal
    # with amplitude A for sufficiently large N."
    # It takes *angular* frequencies as 3rd argument.
    freq_radian = freq * 2 * np.pi
    psdnorm = 2 * delta_t * n / (w**2).sum()
    out.Pxx = psdnorm * _lombscargle(t, np.real(xdm), freq_radian)

    if x.dtype.kind == "f":
        return out

    out.Pyy = psdnorm * _lombscargle(t, xdm.imag, freq_radian)

    # Frequencies are segmented into blocks inside _ls_cross to
    # limit memory usage.  The speed penalty is minimal.
    out.Pxy = psdnorm * _ls_cross(t, xdm, freq_radian)

    return out


# Temporary-memory budget for the blocked cross-spectrum loop in
# `_ls_cross`: the (n, block) workspaces must stay below this.
_LS_CROSS_MAX_BYTES = 6 * 1024**2  # 6 MiB


def _ls_cross(t, x, fr):
    """
    Cross spectral counterpart of signal.lombscargle.

    Parameters
    ----------
    t : ndarray (n,)
        Sample times.  Only the differences ``t - t[0]`` are used,
        so the result does not depend on the time origin.
    x : complex ndarray (n,)
        The two channels are ``x.real`` and ``x.imag``.
    fr : ndarray (nfreq,)
        Angular frequencies.  They need not be sorted or unique; the
        output is delivered in the input order.

    Returns
    -------
    pxy : complex ndarray (nfreq,)
        Cross-periodogram of the two channels.  Swapping the channels
        conjugates the result:
        ``_ls_cross(t, x.imag + 1j * x.real, fr)`` equals
        ``np.conj(_ls_cross(t, x, fr))``.

    Notes
    -----
    Frequencies are processed in blocks sized so that the temporary
    workspaces remain below `_LS_CROSS_MAX_BYTES`.  Each frequency is
    evaluated independently, so reordering, shortening, or duplicating
    entries of `fr` does not change the values at shared frequencies.
    The python code can be replaced with cython later.
    """

    t = np.ascontiguousarray(t, dtype=np.float64)
    fr = np.ascontiguousarray(np.atleast_1d(fr), dtype=np.float64)

    n = t.shape[0]
    nfreq = fr.shape[0]

    # Anchor the time origin so that only the (floating-point
    # represented) time differences matter; this keeps the phase
    # stable when the absolute times are large.
    t = t - t[0]

    xr = np.ascontiguousarray(x.real, dtype=np.float64)
    xi = np.ascontiguousarray(x.imag, dtype=np.float64)

    # Each blocked frequency needs up to 4 workspaces of shape
    # (n, block); size the block so these stay within the memory
    # budget, with one workspace of slack.
    block = max(1, _LS_CROSS_MAX_BYTES // (5 * n * 8))

    pxy = np.empty(nfreq, dtype=np.complex128)
    tcol = t[:, np.newaxis]

    for i0 in range(0, nfreq, block):
        frb = fr[i0 : i0 + block]

        arg = tcol * frb[np.newaxis, :]  # omega * (t - t[0])

        # One phase shift per frequency, from the double frequency:
        arg2 = 2.0 * arg
        s2 = np.sin(arg2)
        c2 = np.cos(arg2)
        del arg2
        tau = 0.5 * np.arctan2(s2.sum(axis=0), c2.sum(axis=0))
        del s2, c2

        # Phase-shifted argument of sine, cosine:
        arg -= tau[np.newaxis, :]
        c = np.cos(arg)
        s = np.sin(arg)
        del arg

        a = 1.0 / np.sqrt(np.einsum("ij,ij->j", c, c))
        b = 1.0 / np.sqrt(np.einsum("ij,ij->j", s, s))

        # Channel projections onto the phase-shifted basis.
        px = a * np.dot(xr, c) + 1j * (b * np.dot(xr, s))
        py = a * np.dot(xi, c) + 1j * (b * np.dot(xi, s))
        del c, s

        # Written as X * conj(Y) so that swapping the channels
        # yields exactly the complex conjugate.
        pxy[i0 : i0 + block] = 0.5 * px * np.conj(py)

    return pxy


def _psd(e, window, fs):
    """
    Autospectrum if `e` is real, or cross spectrum if complex.

    `e` must be uniformly spaced, with sampling frequency `fs` in
    cycles per time unit.  Number of points is assumed to be even.

    `window` is a set of data windowing weights, the length of `e`

    Returns PSD in cycles per time unit.
    """

    # iny = nt//2 +1
    # Detrending: just remove the mean.
    e = e - e.mean()
    e *= window
    if e.dtype.kind == "c":
        cs = np.conj(np.fft.rfft(e.real)) * np.fft.rfft(e.imag)
    else:
        cs = np.abs(np.fft.rfft(e.real)) ** 2

    # cs = cs[:iny]
    cs[1:-1] *= 2
    psdnorm = (1 / fs) * (1 / (window**2).sum())  # dt / sum of win squared.
    return cs * psdnorm


def band_psd(t, e, cfrq, equi=True, frqosamp=1):
    """
    Band-averaged power spectral density in vicinity of tidal constituents

    Parameters
    ----------
    t : ndarray
        time [days] relative to an arbitrary origin
    e : ndarray
        residual from tidal fit, complex/real
    cfrq : ndarray
        frequencies of NR & R constituents [CPH]
    equi : boolean
        True (default) if sample times are uniformly spaced
    frqosamp : integer
        Lomb-Scargle frequency oversampling factor, if equi = False

    Returns
    -------
    P : Bunch

        - P.fbnd : edges of freq bands [CPH]
        - P.Puu : 1-sided auto-sp dens of u err (=real(e)) [units^2/CPH]
        - P.Pvv : (complex case only)= as P.Puu but for v err (=imag(e))
        - P.Puv (complex case only)= cross-sp dens between u and v

    Note
    ----
    This is the only function in this module that is called from
    other modules.

    """

    P = Bunch(fbnd=freq_bands)

    nt = len(e)
    if nt % 2:
        e = e[:-1]
        t = t[:-1]
        nt -= 1

    hn = signal.windows.hann(nt, sym=False)

    # on real component
    if equi:  # If even sampling, FFT.
        # sample interval in hours; t is in days
        dt = 24 * (t[1] - t[0])

        fs = 1 / dt  # sampling frequency: cycles (samples) per hour
        Puu1s = _psd(np.real(e), hn, fs)
        allfrq = np.arange(nt // 2 + 1) / (nt * dt)

    else:  # If uneven, Lomb-scargle.
        # time in hours, for output in CPH and x^2 per CPH
        lfreq = _lomb_freqs(t * 24, fbands=freq_bands, ofac=frqosamp)
        ls_spec = _psd_lomb(t * 24, e, window=hn, freq=lfreq)
        Puu1s = ls_spec.Pxx
        allfrq = ls_spec.F

    P.Puu = fbndavg(Puu1s, allfrq, cfrq)

    # If e is complex, handle imaginary part.
    if e.dtype.kind == "c":
        if equi:  # If even sampling, Welch.
            Pvv1s = _psd(e.imag, hn, fs)
            Puv1s = _psd(e, hn, fs)  # complex cross-periodogram

        else:  # If uneven, lomscargle.
            Pvv1s = ls_spec.Pyy
            Puv1s = ls_spec.Pxy

        P.Pvv = fbndavg(Pvv1s, allfrq, cfrq)

        # Take co-spectrum only; ignore the quadrature (imag) part.
        P.Puv = fbndavg(Puv1s, allfrq, cfrq).real

        # I don't think we want to throw away the sign of the
        # co-spectrum, which determines the quadrant in which the
        # semi-major variance ellipse lies.
        # If it does matter, we need to check the sign convention.
        # P.Puv = np.abs(P.Puv)

    return P
