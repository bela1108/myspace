"""
Tests for periodogram module.
"""

import numpy as np
from scipy import signal

import utide.periodogram as pgram


def random_ts(ndays, dt_hours, is_complex=True):
    """Returns t (time in days) and x (random series)."""
    np.random.seed(1)
    npts = int(ndays * 24 / dt_hours)
    if npts % 2:
        npts -= 1
    t = np.arange(npts, dtype=float) * dt_hours / 24
    if is_complex:
        x = np.random.randn(npts) + 1j * np.random.randn(npts)
    else:
        x = np.random.randn(npts)
    return t, x


def test_fft_ls_consistency():
    """
    With the exception of the frequency band including the
    Nyquist, band_psd should yield identical results with
    equi=True (fft method) and False (Lomb-Scargle method).

    """
    t, x = random_ts(20, 0.5)
    y_fft = pgram.band_psd(t, x, [1 / 12.42], equi=True)
    y_ls = pgram.band_psd(t, x, [1 / 12.42], equi=False)
    # skip the last frequency bin because y_fft includes nyquist
    sl = slice(0, -1)
    for key in ["Puu", "Pvv", "Puv"]:
        np.testing.assert_array_almost_equal(y_fft[key][sl], y_ls[key][sl])


def test_uv_consistency():
    t, x = random_ts(20, 0.5, is_complex=False)
    xx = x + 1j * x
    y_fft = pgram.band_psd(t, xx, [1 / 12.42], equi=True)
    y_ls = pgram.band_psd(t, xx, [1 / 12.42], equi=False)
    for y in y_fft, y_ls:
        np.testing.assert_array_almost_equal(y.Puu, y.Pvv)
        np.testing.assert_array_almost_equal(y.Puu, y.Puv)


def test_fft_ls_consistency_odd():
    """Odd-length FFT and Lomb-Scargle paths should agree in every band."""
    np.random.seed(1)
    n = 601
    t = np.arange(n) * 0.5 / 24
    x = np.random.randn(n) + 1j * np.random.randn(n)
    y_fft = pgram.band_psd(t, x, [1 / 12.42], equi=True)
    y_ls = pgram.band_psd(t, x, [1 / 12.42], equi=False)
    for key in ["Puu", "Pvv", "Puv"]:
        np.testing.assert_array_almost_equal(y_fft[key], y_ls[key])


def test_psd_onesided_energy_odd_and_even():
    """One-sided folding must preserve Parseval energy for both parities."""
    rng = np.random.default_rng(7)
    for n in (130000, 130001):
        u = rng.standard_normal(n)
        v = rng.standard_normal(n)
        window = signal.windows.hann(n, sym=False)
        fs = 1.0

        pu = pgram._psd(u, window, fs)
        pv = pgram._psd(v, window, fs)
        puv = pgram._psd(u + 1j * v, window, fs)

        uw = (u - u.mean()) * window
        vw = (v - v.mean()) * window
        win_energy = np.sum(window**2)

        np.testing.assert_allclose(
            pu.sum() * fs / n, np.sum(uw**2) / win_energy, atol=1e-12
        )
        np.testing.assert_allclose(
            pv.sum() * fs / n, np.sum(vw**2) / win_energy, atol=1e-12
        )
        np.testing.assert_allclose(
            puv.real.sum() * fs / n, np.sum(uw * vw) / win_energy, atol=1e-12
        )


def test_band_psd_130001_band_energy_and_cross():
    """Band averages for an odd-length record match the folded spectrum."""
    rng = np.random.default_rng(11)
    n = 130001
    dt_hours = 1.0
    t = np.arange(n) * dt_hours / 24
    u = rng.standard_normal(n)
    v = rng.standard_normal(n)
    e = u + 1j * v
    window = signal.windows.hann(n, sym=False)
    fs = 1 / dt_hours

    P = pgram.band_psd(t, e, np.array([1 / 12.42]), equi=True)

    eu = np.fft.rfft((u - u.mean()) * window)
    ev = np.fft.rfft((v - v.mean()) * window)
    cuu = np.abs(eu) ** 2
    cvv = np.abs(ev) ** 2
    cuv = np.conj(eu) * ev
    for c in (cuu, cvv, cuv):
        c[1:] *= 2
    norm = (1 / fs) / np.sum(window**2)
    cuu *= norm
    cvv *= norm
    cuv *= norm

    freq = np.arange(n // 2 + 1) / (n * dt_hours)
    i_constit = int(
        np.clip(
            np.round(np.interp(1 / 12.42, freq, np.arange(freq.size))),
            0,
            freq.size - 1,
        )
    )
    expected = []
    for f0, f1 in pgram.freq_bands:
        i0 = np.searchsorted(freq, f0)
        i1 = np.searchsorted(freq, f1, side="right")
        masked = np.ones(i1 - i0, dtype=bool)
        if i0 <= i_constit < i1:
            masked[i_constit - i0] = False
        expected.append(
            [
                cuu[i0:i1][masked].mean(),
                cvv[i0:i1][masked].mean(),
                cuv[i0:i1][masked].real.mean(),
            ]
        )

    expected = np.asarray(expected)
    result = np.column_stack((P.Puu, P.Pvv, P.Puv))
    np.testing.assert_allclose(result, expected, rtol=0, atol=1e-9)


def test_fbndavg_includes_upper_boundary_once():
    freq = np.arange(5) / 10.0
    values = np.arange(5, dtype=float)
    av = pgram.fbndavg(values, freq, fbands=np.array([[0.1, 0.3]]))
    assert av[0] == values[1:4].mean()

    av = pgram.fbndavg(values, freq, cfreq=[0.4], fbands=np.array([[0.1, 0.4]]))
    assert av[0] == values[1:4].mean()


# def test_lmb_uneven():
#     n = 200
#     frequency = 10
#     ofac = 1
#     w = None
#     t = np.linspace(0, 1, n, endpoint=False)
#     x = np.array(np.exp(1j*2*np.pi*frequency*t))
#     x_keep = np.ones(x.shape, dtype=bool)
#     x_keep[2:5] = False
#     tc = np.compress(x_keep, t)
#     xc = np.compress(x_keep, x)
#     pxx, f = lmbscga(xc.real, tc, w, ofac)

# def test_lmbscga():
#     # Input parameters.
#     n = 200
#     frequency = 10
#     ofac = 1
#     t = np.linspace(0, 1, n, endpoint=False)
#     x = np.array(np.exp(1j*2*np.pi*frequency*t))
#     ampl = 1
#     w = None
#     # Calculate Lomb-Scargle periodogram.
#     pxx, f = lmbscga(x.real, t, w, ofac)
#     # assert_approx_equal(np.max(pxx), ampl, significant=2)
#     np.testing.assert_almost_equal(pxx[frequency],
#                                     n / (4 * np.pi), decimal=6)
#     pxx[frequency] = 0
#     np.testing.assert_array_almost_equal(pxx, np.zeros_like(f), decimal=6)

# def test_lmbscgc():
#     # Input parameters
#     n = 200
#     frequency = 10
#     ofac = 1
#     w = None
#     t = np.linspace(0, 1, n, endpoint=False)
#     x = np.array(np.exp(1j*2*np.pi*frequency*t))
#     y = np.array(np.exp(1j*2*np.pi*frequency*t))

#     # Calculate Lomb-Scargle periodogram.
#     pxy, f = lmbscgc(x.real, y.real, t, w, ofac)
#     # np.testing.assert_almost_equal(pxy[frequency], n/ (4 * np.pi), decimal=6)
#     pxy[frequency] = 0
#     np.testing.assert_array_almost_equal(pxy, np.zeros_like(f), decimal=6)

#     assert_array_equal(Pxx, Pxy)
#     assert_array_equal(freqsxx, freqsxy)

# evenly spaced, odd number of points
# evenly spaced, missing values
