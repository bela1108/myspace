#!/usr/bin/env python
# -*- encoding: utf-8 -*-

import numpy as np

import resampy


def _fit_tone(y, t, freq):
    basis = np.column_stack(
        [np.sin(2 * np.pi * freq * t), np.cos(2 * np.pi * freq * t)]
    )
    coeff = np.linalg.lstsq(basis, y, rcond=None)[0]
    return np.hypot(coeff[0], coeff[1])


def test_nu_anti_aliasing_quality():
    n_orig = 88000
    sr_orig = 1.0
    f_pass = 0.015
    f_stop = 0.30
    alias_freq = 0.20

    t_in = np.arange(n_orig, dtype=np.float64)
    x = (
        np.sin(2 * np.pi * f_pass * t_in)
        + 0.5 * np.sin(2 * np.pi * f_stop * t_in + 0.4)
    )

    # A clock-corrected 2x decimation: nominally uniform, slightly jittered.
    steps = 2.0 + 0.03 * np.sin(2 * np.pi * np.arange(50000) / 7000.0)
    t_out = np.cumsum(steps)
    t_out = t_out[t_out <= n_orig - 1]

    y = resampy.resample_nu(x, sr_orig, t_out, anti_aliasing=True)
    assert np.all(np.isfinite(y))

    alias_amp = _fit_tone(y, t_out, alias_freq)
    assert alias_amp / np.sqrt(2) < 0.005

    mask = (t_out > 100) & (t_out < n_orig - 150)
    expected = np.sin(2 * np.pi * f_pass * t_out[mask])
    y_pass = y[mask]

    energy_ratio = np.sqrt(np.mean(y_pass**2) / np.mean(expected**2))
    assert abs(energy_ratio - 1.0) < 0.02

    residual = np.sqrt(np.mean((y_pass - expected) ** 2))
    assert residual < 0.005


def test_nu_anti_aliasing_abrupt_density_and_repeats():
    n_orig = 1000
    x = np.sin(2 * np.pi * 0.02 * np.arange(n_orig))
    targets = np.concatenate(
        [
            np.arange(100.0, 110.0, 0.25),
            np.arange(110.0, 200.0, 4.0),
            np.arange(200.0, 300.0, 0.25),
            np.arange(300.0, 340.0, 1.0),
        ]
    )

    y = resampy.resample_nu(x, 1.0, targets, anti_aliasing=True)
    assert np.all(np.isfinite(y))

    # Repeated queries must not depend on their position in the output batch.
    base = np.arange(0.0, 400.0, 2.0) + 0.02 * np.sin(np.arange(200))
    repeated = np.concatenate([base, [base[123], base[57]]])
    y_rep = resampy.resample_nu(x, 1.0, repeated, anti_aliasing=True)
    assert y_rep[-2] == y_rep[123]
    assert y_rep[-1] == y_rep[57]


def test_nu_anti_aliasing_missing_support():
    x = np.sin(2 * np.pi * 0.02 * np.arange(200))
    targets = np.array([-2.0, 0.0, 199.0, 202.0, np.nan])

    y = resampy.resample_nu(x, 1.0, targets, anti_aliasing=True)

    assert np.isnan(y[[0, 3, 4]]).all()
    assert np.isfinite(y[[1, 2]]).all()


def test_nu_anti_aliasing_uniform_matches_resample():
    n_orig = 12000
    x = np.sin(2 * np.pi * 0.01 * np.arange(n_orig))
    t_out = np.arange(0, n_orig // 2) * 2.0

    y_nu = resampy.resample_nu(x, 1.0, t_out, anti_aliasing=True)
    y_ref = resampy.resample(x, 1.0, 0.5)

    np.testing.assert_allclose(y_nu, y_ref, rtol=1e-12, atol=1e-12)


def test_nu_anti_aliasing_selector_aliases():
    x = np.sin(2 * np.pi * 0.02 * np.arange(200))
    t_out = np.arange(0, 100, 2.0)

    y_auto = resampy.resample_nu(x, 1.0, t_out, anti_aliasing="auto")
    y_mode = resampy.resample_nu(x, 1.0, t_out, mode="anti_alias")
    y_alias = resampy.resample_nu(x, 1.0, t_out, anti_alias=True)

    np.testing.assert_allclose(y_auto, y_mode, rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(y_auto, y_alias, rtol=1e-12, atol=1e-12)
