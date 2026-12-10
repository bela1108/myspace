import time
import tracemalloc

import numpy as np
from numpy.testing import assert_allclose, assert_array_equal
from scipy.special import logsumexp

from commpy.modulation import Modem, QAMModem


LOAD_SIZE = 6100
LOW_NOISE_VAR = 1e-6


def canonical_load():
    modem = QAMModem(16)
    rng = np.random.default_rng(13)
    symbols = (
        modem.constellation[np.arange(LOAD_SIZE) % modem.m]
        + 0.14 * (rng.normal(size=LOAD_SIZE) + 1j * rng.normal(size=LOAD_SIZE))
    )
    return modem, symbols


def reference_soft_llrs(modem, symbols, noise_var):
    constellation = modem.constellation
    squared_distance = np.abs(symbols[:, None] - constellation[None, :]) ** 2
    log_likelihood = -squared_distance / noise_var
    bits = modem.num_bits_symbol
    result = np.empty((symbols.shape[0], bits), dtype=np.float64)

    for bit_index in range(bits):
        selected = ((np.arange(constellation.size) >> bit_index) & 1).astype(bool)
        llr = (
            logsumexp(log_likelihood[:, selected], axis=1)
            - logsumexp(log_likelihood[:, ~selected], axis=1)
        )
        result[:, bits - 1 - bit_index] = llr

    return result.ravel()


def test_qam16_load_matches_high_precision_reference():
    modem, symbols = canonical_load()
    actual = modem.demodulate(symbols, "soft", LOW_NOISE_VAR)
    expected = reference_soft_llrs(modem, symbols, LOW_NOISE_VAR)

    assert actual.shape == (LOAD_SIZE * modem.num_bits_symbol,)
    assert np.isfinite(actual).all()
    assert_allclose(actual, expected, rtol=1e-8, atol=0.0)

    matrix = actual.reshape(LOAD_SIZE, modem.num_bits_symbol)
    assert_allclose(matrix.min(), -19614595.39798797, rtol=1e-12)
    assert_allclose(matrix.max(), 19801100.10051983, rtol=1e-12)


def test_soft_output_is_independent_of_batch_boundaries():
    modem = QAMModem(16)
    rng = np.random.default_rng(20261210)
    symbols = modem.constellation[rng.integers(0, modem.m, size=307)]
    symbols += 0.2 * (rng.normal(size=symbols.size) + 1j * rng.normal(size=symbols.size))
    expected = reference_soft_llrs(modem, symbols, 0.12)

    full = modem.demodulate(symbols, "soft", 0.12)
    for batch_size in (1, 2, 7, 16, 64, 128, 307):
        batches = [
            modem.demodulate(symbols[start:start + batch_size], "soft", 0.12)
            for start in range(0, symbols.size, batch_size)
        ]
        joined = np.concatenate(batches)
        assert_allclose(joined, full, rtol=1e-12, atol=1e-12)
        assert_allclose(joined, expected, rtol=1e-8, atol=1e-10)
        assert np.array_equal(np.signbit(joined), np.signbit(expected))
        joined_matrix = joined.reshape(symbols.size, modem.num_bits_symbol)
        expected_matrix = expected.reshape(symbols.size, modem.num_bits_symbol)
        assert_array_equal(
            np.argsort(np.abs(joined_matrix), axis=1),
            np.argsort(np.abs(expected_matrix), axis=1))


def test_low_boundary_and_normal_noise_return_finite_values():
    modem = QAMModem(16)
    rng = np.random.default_rng(404)
    low_noise = (
        modem.constellation[np.arange(128) % modem.m]
        + 1e-8 * (rng.normal(size=128) + 1j * rng.normal(size=128))
    )

    boundary_points = []
    for midpoint in (-2.0, 0.0, 2.0):
        for level in modem.constellation.imag[:4]:
            boundary_points.append(complex(midpoint, float(level)))
    for midpoint in (-2.0, 0.0, 2.0):
        for level in modem.constellation.real[:4]:
            boundary_points.append(complex(float(level), midpoint))
    boundary = np.asarray(boundary_points, dtype=np.complex128)
    boundary += 1e-10 * (rng.normal(size=boundary.size) + 1j * rng.normal(size=boundary.size))

    normal_noise = modem.constellation[rng.integers(0, modem.m, size=256)]
    normal_noise += 0.7 * (rng.normal(size=256) + 1j * rng.normal(size=256))

    cases = (
        (low_noise, 1e-12),
        (boundary, 1e-4),
        (boundary, 0.05),
        (boundary, 1.0),
        (normal_noise, 0.01),
        (normal_noise, 0.1),
        (normal_noise, 1.0),
    )
    for symbols, noise_var in cases:
        actual = modem.demodulate(symbols, "soft", noise_var)
        expected = reference_soft_llrs(modem, symbols, noise_var)
        assert np.isfinite(actual).all()
        assert_allclose(actual, expected, rtol=1e-8, atol=1e-10)


def test_unit_scale_and_complex64_input_are_consistent():
    modem, symbols = canonical_load()
    original = modem.demodulate(symbols, "soft", LOW_NOISE_VAR)

    scale = 1e3
    scaled_modem = QAMModem(16)
    scaled_modem.constellation = modem.constellation * scale
    scaled = scaled_modem.demodulate(
        symbols * scale, "soft", LOW_NOISE_VAR * scale ** 2)
    assert_allclose(scaled, original, rtol=1e-8, atol=0.0)

    complex64_symbols = symbols.astype(np.complex64)
    complex64_actual = modem.demodulate(complex64_symbols, "soft", LOW_NOISE_VAR)
    complex64_expected = reference_soft_llrs(
        modem, complex64_symbols.astype(np.complex128), LOW_NOISE_VAR)
    assert np.isfinite(complex64_actual).all()
    assert_allclose(complex64_actual, complex64_expected, rtol=1e-8, atol=0.0)


def test_custom_constellation_and_empty_batch():
    constellation = np.array([-1 - 1j, -1 + 1j, 1 - 1j, 1 + 1j])
    modem = Modem(constellation, reorder_as_gray=False)
    symbols = constellation[np.array([0, 1, 2, 3, 0])] + 0.05j * np.arange(5)
    actual = modem.demodulate(symbols, "soft", 0.25)
    expected = reference_soft_llrs(modem, symbols, 0.25)
    assert np.isfinite(actual).all()
    assert_allclose(actual, expected, rtol=1e-8, atol=1e-12)

    empty = modem.demodulate(np.empty(0, dtype=np.complex128), "soft", 1.0)
    assert empty.shape == (0,)


def test_sixteen_qam_load_meets_memory_budget():
    modem, symbols = canonical_load()
    for _ in range(3):
        modem.demodulate(symbols, "soft", LOW_NOISE_VAR)

    tracemalloc.start(25)
    modem.demodulate(symbols, "soft", LOW_NOISE_VAR)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak_bytes < 5 * 1024 * 1024

    timings = []
    for _ in range(9):
        started = time.perf_counter()
        modem.demodulate(symbols, "soft", LOW_NOISE_VAR)
        timings.append(time.perf_counter() - started)
    assert np.median(timings) < 0.05
