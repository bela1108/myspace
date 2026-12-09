"""
Tests for periodogram module.
"""

import numpy as np

import utide.periodogram as pgram


def _ls_inputs(n=6000, nfreq=260, seed=3):
    """Large-origin irregular times, 2-channel series, angular freqs."""
    rng = np.random.RandomState(seed)
    t = 738000.0 + np.cumsum(rng.rand(n) * 0.1)
    x = rng.randn(n) + 1j * rng.randn(n)
    fr = 2 * np.pi * rng.uniform(0.05, 2.0, nfreq)
    return t, x, fr


def _rel_err(a, b):
    return np.linalg.norm(a - b) / np.linalg.norm(b)


def test_ls_cross_time_origin_invariance():
    t, x, fr = _ls_inputs()
    p0 = pgram._ls_cross(t, x, fr)
    # Shifting the origin to the first sample is exact.
    p1 = pgram._ls_cross(t - t[0], x, fr)
    np.testing.assert_array_equal(p1, p0)
    # An exactly representable shift preserves the time differences.
    p2 = pgram._ls_cross(t + 4096.0, x, fr)
    np.testing.assert_array_equal(p2, p0)
    # An arbitrary shift agrees to within 1e-9.
    p3 = pgram._ls_cross(t + 12345.678, x, fr)
    assert _rel_err(p3, p0) < 1e-9


def test_ls_cross_channel_swap_conjugate():
    t, x, fr = _ls_inputs()
    p0 = pgram._ls_cross(t, x, fr)
    swapped = pgram._ls_cross(t, x.imag + 1j * x.real, fr)
    # Conjugate relation holds to roundoff, far tighter than 1e-9.
    assert _rel_err(swapped, np.conj(p0)) < 1e-12


def test_ls_cross_freq_order_and_duplicates():
    t, x, fr = _ls_inputs()
    p0 = pgram._ls_cross(t, x, fr)
    # Reordering the frequencies reorders the output correspondingly.
    perm = np.random.RandomState(4).permutation(len(fr))
    p_perm = pgram._ls_cross(t, x, fr[perm])
    assert _rel_err(p_perm, p0[perm]) < 1e-9
    # Shortening the list leaves shared frequencies unchanged.
    p_short = pgram._ls_cross(t, x, fr[:100])
    assert _rel_err(p_short, p0[:100]) < 1e-9
    # Duplicate frequencies are delivered in input order.
    fr_dup = np.repeat(fr[:5], 2)
    p_dup = pgram._ls_cross(t, x, fr_dup)
    np.testing.assert_array_equal(p_dup, np.repeat(p0[:5], 2))


def test_ls_cross_memory_limit():
    import tracemalloc

    t, x, fr = _ls_inputs()
    tracemalloc.start()
    pgram._ls_cross(t, x, fr)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 6 * 1024**2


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
