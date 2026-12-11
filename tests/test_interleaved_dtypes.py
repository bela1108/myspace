import numpy as np
import pytest

import resampy


DTYPES = (np.float32, np.complex64, np.float64, np.complex128)
SR_ORIG = 48000
SR_NEW = 44100
SIGNAL_LENGTH = 256
OUTPUT_LENGTH = int(SIGNAL_LENGTH * SR_NEW / SR_ORIG)


@pytest.fixture(scope="module")
def signals():
    rng = np.random.default_rng(20261212)
    real = rng.standard_normal(SIGNAL_LENGTH)
    imaginary = rng.standard_normal(SIGNAL_LENGTH)
    return {
        np.float32: real.astype(np.float32),
        np.float64: real.astype(np.float64),
        np.complex64: (real + 1j * imaginary).astype(np.complex64),
        np.complex128: (real + 1j * imaginary).astype(np.complex128),
    }


def resample_signal(signal, axis=-1):
    return resampy.resample(
        signal,
        SR_ORIG,
        SR_NEW,
        axis=axis,
        filter="kaiser_fast",
    )


def run_order(signals, order):
    outputs = {}
    for dtype in order:
        outputs[dtype] = resample_signal(signals[dtype])
    return outputs


def assert_matches_spec(actual, expected, dtype):
    assert actual.shape == expected.shape
    assert actual.dtype == dtype
    np.testing.assert_allclose(actual, expected, rtol=1e-7, atol=1e-7)
    assert np.isfinite(actual).all()


def test_complex_before_float32(signals):
    complex_output = resample_signal(signals[np.complex128])
    real_output = resample_signal(signals[np.float32])
    complex_again = resample_signal(signals[np.complex128])

    assert complex_output.shape == (OUTPUT_LENGTH,)
    assert real_output.shape == (OUTPUT_LENGTH,)
    assert complex_output.dtype == np.complex128
    assert real_output.dtype == np.float32
    assert complex_again.dtype == np.complex128
    np.testing.assert_allclose(complex_again, complex_output, rtol=1e-7, atol=1e-7)


def test_interleaved_orders_are_consistent(signals):
    orders = [
        [np.complex128, np.float32, np.complex64, np.float64],
        [np.float32, np.float64, np.complex64, np.complex128],
        [np.complex64, np.float32, np.complex128, np.float64],
        [np.float64, np.complex128, np.float32, np.complex64],
        [np.complex128, np.complex64, np.float32, np.float64],
        [np.float64, np.float32, np.complex128, np.complex64],
    ]
    reference = run_order(signals, orders[0])

    for order in orders[1:]:
        outputs = run_order(signals, order)
        for dtype in DTYPES:
            assert_matches_spec(outputs[dtype], reference[dtype], dtype)

    repeated = run_order(signals, orders[0] * 2)
    for dtype in DTYPES:
        assert_matches_spec(repeated[dtype], reference[dtype], dtype)


@pytest.mark.parametrize("axis", [0, 1, 2, -1])
@pytest.mark.parametrize("dtype", DTYPES)
def test_interleaved_batch_axis(signals, axis, dtype):
    shape = [2, 3, 4]
    shape[axis] = SIGNAL_LENGTH
    rng = np.random.default_rng(20261212 + axis * 17 + DTYPES.index(dtype))
    real = rng.standard_normal(shape)
    imaginary = rng.standard_normal(shape)
    if np.issubdtype(dtype, np.complexfloating):
        signal = (real + 1j * imaginary).astype(dtype)
        alternate = real.astype(np.float32)
    else:
        signal = real.astype(dtype)
        alternate = (real + 1j * imaginary).astype(np.complex64)

    first = resample_signal(signal, axis=axis)
    resample_signal(alternate, axis=axis)
    result = resample_signal(signal, axis=axis)

    expected_shape = list(shape)
    expected_shape[axis] = OUTPUT_LENGTH
    assert result.shape == tuple(expected_shape)
    assert first.shape == result.shape
    assert result.dtype == dtype
    np.testing.assert_allclose(result, first, rtol=1e-7, atol=1e-7)


def test_empty_time_request_does_not_poison_later_request(signals):
    with pytest.raises(ValueError):
        resampy.resample_nu(
            signals[np.float32],
            1.0,
            np.empty(0, dtype=np.float64),
            filter="kaiser_fast",
        )

    real_result = resample_signal(signals[np.float32])
    complex_result = resample_signal(signals[np.complex64])

    assert real_result.dtype == np.float32
    assert real_result.shape == (OUTPUT_LENGTH,)
    assert complex_result.dtype == np.complex64
    assert complex_result.shape == (OUTPUT_LENGTH,)
    assert np.isfinite(real_result).all()
    assert np.isfinite(complex_result.real).all()
    assert np.isfinite(complex_result.imag).all()
