import numpy as np
import pytest
from numpy.exceptions import AxisError
from numpy.testing import assert_allclose

import pywt
from pywt._cwt_batch import BatchCWT, cwt_batch, dominant_cwt_bands

SCALES = np.geomspace(2.0, 64.0, 39)
RTOL = 1e-5
ATOL = 1e-7


def _random_frames(channel_count=12, sample_count=512, seed=27):
    rng = np.random.default_rng(seed)
    return rng.standard_normal(
        (channel_count, sample_count)
    ) + 1j * rng.standard_normal((channel_count, sample_count))


def _explicit_double_reference(frames, scales=SCALES, wavelet="cmor1.0-1.0"):
    wavelet_object = pywt.ContinuousWavelet(wavelet)
    int_psi, x = pywt.integrate_wavelet(wavelet_object, precision=12)
    if wavelet_object.complex_cwt:
        int_psi = np.conj(int_psi)
    int_psi = np.asarray(int_psi, dtype=np.complex128)
    x = np.asarray(x, dtype=np.float64)
    step = float(x[1] - x[0])

    expected = np.empty(
        (scales.size, frames.shape[0], frames.shape[1]), dtype=np.complex128
    )
    for scale_index, scale in enumerate(scales):
        indices = np.arange(scale * (x[-1] - x[0]) + 1.0) / (scale * step)
        indices = indices.astype(np.intp)
        if indices[-1] >= int_psi.size:
            indices = indices[indices < int_psi.size]
        kernel = int_psi[indices][::-1]

        for channel in range(frames.shape[0]):
            convolution = np.convolve(frames[channel], kernel)
            coefficient = -np.sqrt(scale) * np.diff(convolution)
            offset = (coefficient.size - frames.shape[1]) / 2.0
            start = int(np.floor(offset))
            stop = coefficient.size - int(np.ceil(offset))
            expected[scale_index, channel] = coefficient[start:stop]

    frequencies = pywt.scale2frequency(wavelet_object, scales, precision=12)
    return expected, np.asarray(frequencies, dtype=np.float64)


@pytest.mark.parametrize("wavelet", ["cmor1.0-1.0", "morl", "cgau1"])
def test_matches_explicit_double_reference(wavelet):
    frames = _random_frames(6, seed=101)
    frames[0] = 0.0j
    rng = np.random.default_rng(102)
    frames[1] = 1e-12 * (
        rng.standard_normal(frames.shape[1]) + 1j * rng.standard_normal(frames.shape[1])
    )

    actual, frequencies = cwt_batch(frames, SCALES, wavelet)
    expected, expected_frequencies = _explicit_double_reference(frames, wavelet=wavelet)

    assert_allclose(frequencies, expected_frequencies, rtol=0.0, atol=1e-15)
    assert_allclose(actual, expected, rtol=RTOL, atol=ATOL)
    assert_allclose(actual, expected, rtol=1e-9, atol=1e-12)

    normal = np.abs(expected) >= 1e-6
    relative_error = np.max(
        np.abs(actual[normal] - expected[normal]) / np.abs(expected[normal])
    )
    assert relative_error < RTOL

    near_zero = np.abs(expected) < 1e-6
    assert np.max(np.abs(actual[near_zero] - expected[near_zero])) < ATOL


def test_channel_permutation_reverse_stride_and_split_batches():
    frames = _random_frames(12, seed=202)
    full, frequencies = cwt_batch(frames, SCALES)

    rng = np.random.default_rng(203)
    permutation = rng.permutation(frames.shape[0])
    permuted = frames[permutation]
    permuted_output, _ = cwt_batch(permuted, SCALES)
    assert_allclose(permuted_output, full[:, permutation], rtol=1e-12, atol=1e-14)

    time_reversed = frames[:, ::-1]
    assert time_reversed.strides[-1] < 0
    assert not time_reversed.flags["C_CONTIGUOUS"]
    reversed_output, _ = cwt_batch(time_reversed, SCALES)
    reversed_reference, _ = _explicit_double_reference(time_reversed)
    assert_allclose(reversed_output, reversed_reference, rtol=RTOL, atol=ATOL)

    channel_reversed = frames[::-1]
    channel_reversed_output, _ = cwt_batch(channel_reversed, SCALES)
    assert_allclose(channel_reversed_output, full[:, ::-1], rtol=1e-12, atol=1e-14)

    planner = BatchCWT(SCALES)
    chunks = [frames[:3], frames[3:8], frames[8:]]
    split_output = np.concatenate(
        [planner.transform(chunk)[0] for chunk in chunks], axis=1
    )
    assert_allclose(split_output, full, rtol=1e-12, atol=1e-14)
    assert frequencies.shape == (SCALES.size,)


@pytest.mark.parametrize("axis", [0, -2])
def test_non_last_axis_matches_cwt(axis):
    frames = _random_frames(12, seed=303)
    time_first = frames.T

    actual, _ = cwt_batch(time_first, SCALES, axis=axis)
    expected, _ = pywt.cwt(time_first, SCALES, "cmor1.0-1.0", method="fft", axis=axis)

    assert actual.shape == expected.shape == (39, 512, 12)
    assert_allclose(actual, expected, rtol=1e-10, atol=1e-12)


def test_peak_frequency_band_and_time_position():
    sample_count = 512
    time = np.arange(sample_count)
    wavelet = pywt.ContinuousWavelet("cmor1.0-1.0")
    frequencies = pywt.scale2frequency(wavelet, SCALES, precision=12)

    frames = []
    targets = [(8, 128), (20, 256), (32, 384)]
    for scale_index, center in targets:
        frequency = float(frequencies[scale_index])
        envelope = np.exp(-(((time - center) / 48.0) ** 2))
        frames.append(envelope * np.exp(2j * np.pi * frequency * time))
    frames = np.asarray(frames)

    coefficients, output_frequencies = cwt_batch(frames, SCALES)
    report = dominant_cwt_bands(coefficients, output_frequencies)

    for channel, (scale_index, center) in enumerate(targets):
        assert report["peak_scale_index"][channel] == scale_index
        assert report["peak_time_index"][channel] == center
        assert_allclose(report["peak_frequency"][channel], frequencies[scale_index])
        assert report["peak_time"][channel] == pytest.approx(center, abs=1e-12)


def test_explicit_channel_blocks_and_validation():
    frames = _random_frames(8, seed=404)
    auto_output, _ = cwt_batch(frames, SCALES)

    blocked = BatchCWT(SCALES, block_channels=2)
    blocked_output, _ = blocked.transform(frames)
    assert_allclose(blocked_output, auto_output, rtol=1e-12, atol=1e-14)

    single_channel_blocks = BatchCWT(SCALES, memory_limit=1)
    single_output, _ = single_channel_blocks.transform(frames)
    assert_allclose(single_output, auto_output, rtol=1e-12, atol=1e-14)

    with pytest.raises(AxisError):
        cwt_batch(frames, SCALES, axis=2)
    with pytest.raises(ValueError, match="positive"):
        cwt_batch(frames, [1.0, 0.0])
    with pytest.raises(ValueError, match="continuous wavelet"):
        cwt_batch(frames, SCALES, "db2")


@pytest.mark.slow
def test_full_110_frames_39_scales_acceptance():
    rng = np.random.default_rng(130027)
    sample_count = 512
    frame_count = 110
    time = np.arange(sample_count)
    frames = np.empty((frame_count, sample_count), dtype=np.complex128)

    for channel in range(frame_count):
        carrier = 0.012 + 0.0004 * (channel % 31)
        center = 64 + (channel * 67) % 384
        pulse = np.exp(-(((time - center) / 18.0) ** 2))
        frames[channel] = (
            np.exp(2j * np.pi * carrier * time)
            + 0.7 * pulse * np.exp(2j * np.pi * (carrier * 2.7) * time)
            + 0.01
            * (
                rng.standard_normal(sample_count)
                + 1j * rng.standard_normal(sample_count)
            )
        )
        if channel % 7 == 0:
            frames[channel] = frames[channel][::-1]

    frames[108] = 1e-12 * (
        rng.standard_normal(sample_count) + 1j * rng.standard_normal(sample_count)
    )
    frames[109] = 0.0j

    actual, frequencies = cwt_batch(frames, SCALES)
    expected, expected_frequencies = _explicit_double_reference(frames)

    assert actual.shape == (39, 110, 512)
    assert_allclose(frequencies, expected_frequencies, rtol=0.0, atol=1e-15)
    assert_allclose(actual, expected, rtol=RTOL, atol=ATOL)
    normal = np.abs(expected) >= 1e-6
    assert (
        np.max(np.abs(actual[normal] - expected[normal]) / np.abs(expected[normal]))
        < RTOL
    )
    near_zero = np.abs(expected) < 1e-6
    assert np.max(np.abs(actual[near_zero] - expected[near_zero])) < ATOL
