#!/usr/bin/env python3
"""Acceptance benchmark for the bounded-memory batch CWT fast path.

Run from the repository root:

    .venv/bin/python benchmarks/cwt_batch_acceptance.py

The script compares the native batched FFT path with an explicit double
precision, channel-by-channel convolution reference, checks view/batch
equivalence and peak localization, and enforces the stated memory and
warm-median latency budgets.
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

import pywt
from pywt._cwt_batch import (
    DEFAULT_MEMORY_LIMIT,
    BatchCWT,
    cwt_batch,
    dominant_cwt_bands,
)

FRAME_COUNT = 110
FRAME_LENGTH = 512
SCALE_COUNT = 39
RTOL = 1e-5
ATOL = 1e-7
LATENCY_RATIO_LIMIT = 0.2
MIB = 1024 * 1024


def make_workload(
    frame_count: int = FRAME_COUNT,
    frame_length: int = FRAME_LENGTH,
    seed: int = 20261211,
) -> np.ndarray:
    rng = np.random.default_rng(seed)
    time = np.arange(frame_length)
    frames = np.empty((frame_count, frame_length), dtype=np.complex128)

    for channel in range(frame_count):
        low_frequency = 0.012 + 0.0004 * (channel % 31)
        high_frequency = low_frequency * 2.7 + 0.003 * (channel % 5)
        center = 64 + (channel * 67) % (frame_length - 128)
        pulse = np.exp(-(((time - center) / 18.0) ** 2))
        amplitude_modulation = 0.8 + 0.2 * np.cos(
            2.0 * np.pi * (2 + channel % 3) * time / frame_length
        )
        frames[channel] = (
            np.exp(2j * np.pi * low_frequency * time) * amplitude_modulation
            + 0.7 * pulse * np.exp(2j * np.pi * high_frequency * time)
            + 0.01
            * (
                rng.standard_normal(frame_length)
                + 1j * rng.standard_normal(frame_length)
            )
        )
        if channel % 7 == 0:
            frames[channel] = frames[channel][::-1].copy()

    frames[-2] = 1e-12 * (
        rng.standard_normal(frame_length) + 1j * rng.standard_normal(frame_length)
    )
    frames[-1] = 0.0j
    return frames


def make_scales(scale_count: int = SCALE_COUNT) -> np.ndarray:
    return np.geomspace(2.0, 64.0, scale_count)


def explicit_double_reference(
    frames: np.ndarray,
    scales: np.ndarray,
    wavelet_name: str = "cmor1.0-1.0",
    precision: int = 12,
) -> tuple[np.ndarray, np.ndarray]:
    wavelet = pywt.ContinuousWavelet(wavelet_name)
    int_psi, x = pywt.integrate_wavelet(wavelet, precision=precision)
    if wavelet.complex_cwt:
        int_psi = np.conj(int_psi)
    int_psi = np.asarray(int_psi, dtype=np.complex128)
    x = np.asarray(x, dtype=np.float64)
    step = float(x[1] - x[0])

    expected = np.empty(
        (scales.size, frames.shape[0], frames.shape[1]),
        dtype=np.complex128,
    )

    for scale_index, scale_value in enumerate(scales):
        scale = float(scale_value)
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

    frequencies = np.asarray(
        pywt.scale2frequency(wavelet, scales, precision=precision),
        dtype=np.float64,
    )
    return expected, frequencies


def median_timing(function, warmup: int, runs: int) -> tuple[float, list[float]]:
    for _ in range(warmup):
        function()
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        samples.append(time.perf_counter() - start)
    return statistics.median(samples), samples


def accuracy_metrics(
    actual: np.ndarray, expected: np.ndarray
) -> tuple[float, float, float]:
    difference = np.abs(actual - expected)
    normal = np.abs(expected) >= 1e-6
    near_zero = ~normal
    relative_error = float(np.max(difference[normal] / np.abs(expected[normal])))
    near_absolute_error = (
        float(np.max(difference[near_zero])) if np.any(near_zero) else 0.0
    )
    return relative_error, near_absolute_error, float(np.max(difference))


def check_view_and_batch_equivalence(
    frames: np.ndarray,
    scales: np.ndarray,
    wavelet_name: str,
    full: np.ndarray,
) -> None:
    rng = np.random.default_rng(130027)
    permutation = rng.permutation(frames.shape[0])
    permuted = frames[permutation]
    permuted_output, _ = cwt_batch(permuted, scales, wavelet_name)
    np.testing.assert_allclose(
        permuted_output, full[:, permutation], rtol=1e-12, atol=1e-14
    )

    time_reversed = frames[:, ::-1]
    assert time_reversed.strides[-1] < 0
    reversed_output, _ = cwt_batch(time_reversed, scales, wavelet_name)
    reversed_expected, _ = explicit_double_reference(
        time_reversed, scales, wavelet_name
    )
    np.testing.assert_allclose(reversed_output, reversed_expected, rtol=RTOL, atol=ATOL)

    planner = BatchCWT(scales, wavelet_name)
    chunks = np.array_split(frames, 4, axis=0)
    split_output = np.concatenate(
        [planner.transform(chunk)[0] for chunk in chunks], axis=1
    )
    np.testing.assert_allclose(split_output, full, rtol=1e-12, atol=1e-14)


def check_peak_localization(scales: np.ndarray, wavelet_name: str) -> None:
    sample_count = FRAME_LENGTH
    time = np.arange(sample_count)
    wavelet = pywt.ContinuousWavelet(wavelet_name)
    frequencies = np.asarray(
        pywt.scale2frequency(wavelet, scales, precision=12), dtype=np.float64
    )
    targets = [(8, 128), (20, 256), (32, 384)]
    frames = []
    for scale_index, center in targets:
        frequency = float(frequencies[scale_index])
        envelope = np.exp(-(((time - center) / 48.0) ** 2))
        frames.append(envelope * np.exp(2j * np.pi * frequency * time))

    coefficients, output_frequencies = cwt_batch(
        np.asarray(frames), scales, wavelet_name
    )
    report = dominant_cwt_bands(coefficients, output_frequencies)
    for channel, (scale_index, center) in enumerate(targets):
        assert report["peak_scale_index"][channel] == scale_index
        assert report["peak_time_index"][channel] == center
        np.testing.assert_allclose(
            report["peak_frequency"][channel], frequencies[scale_index]
        )


def measure_internal_memory(
    frames: np.ndarray, scales: np.ndarray, wavelet_name: str
) -> float:
    tracemalloc.start(25)
    try:
        planner = BatchCWT(scales, wavelet_name, memory_limit=DEFAULT_MEMORY_LIMIT)
        coefficients, _ = planner.transform(frames)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    output_bytes = int(coefficients.nbytes)
    internal_peak_bytes = max(0, peak_bytes - output_bytes)
    return internal_peak_bytes / MIB


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wavelet", default="cmor1.0-1.0")
    parser.add_argument("--warmup", type=int, default=9)
    parser.add_argument("--runs", type=int, default=31)
    parser.add_argument("--baseline-runs", type=int, default=7)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    scales = make_scales()
    frames = make_workload()

    print(
        f"Workload: {frames.shape[0]} frames x {frames.shape[1]} complex "
        f"samples, {scales.size} scales, wavelet={args.wavelet}"
    )

    expected, expected_frequencies = explicit_double_reference(
        frames, scales, args.wavelet
    )
    planner = BatchCWT(scales, args.wavelet)
    actual, frequencies = planner.transform(frames)

    np.testing.assert_allclose(frequencies, expected_frequencies, rtol=0.0, atol=1e-15)
    np.testing.assert_allclose(actual, expected, rtol=RTOL, atol=ATOL)
    relative_error, near_zero_error, max_abs_error = accuracy_metrics(actual, expected)
    print(
        "Accuracy: "
        f"relative={relative_error:.3e} (limit {RTOL:.0e}), "
        f"near-zero_abs={near_zero_error:.3e} (limit {ATOL:.0e}), "
        f"max_abs={max_abs_error:.3e}"
    )

    check_view_and_batch_equivalence(frames, scales, args.wavelet, actual)
    check_peak_localization(scales, args.wavelet)
    print(
        "Equivalence: channel permutation, negative-stride reverse view, "
        "split batches, and peak band/time localization passed"
    )

    internal_memory_mib = measure_internal_memory(frames, scales, args.wavelet)
    print(
        f"Memory: traced temporary working set excluding input/output = "
        f"{internal_memory_mib:.2f} MiB (limit 20.00 MiB)"
    )

    baseline_median, baseline_samples = median_timing(
        lambda: explicit_double_reference(frames, scales, args.wavelet),
        warmup=1,
        runs=args.baseline_runs,
    )
    fast_median, fast_samples = median_timing(
        lambda: planner.transform(frames),
        warmup=args.warmup,
        runs=args.runs,
    )
    ratio = fast_median / baseline_median
    print(
        "Timing warm medians: "
        f"double-reference={baseline_median * 1000:.3f} ms "
        f"(samples {['%.3f' % (value * 1000) for value in baseline_samples]}), "
        f"native={fast_median * 1000:.3f} ms "
        f"(min {min(fast_samples) * 1000:.3f} ms)"
    )
    print(
        f"Speed ratio: native/reference = {ratio:.4f} (limit < {LATENCY_RATIO_LIMIT:.2f})"
    )

    checks = {
        "relative_error": relative_error < RTOL,
        "near_zero_error": near_zero_error < ATOL,
        "memory_mib": internal_memory_mib <= DEFAULT_MEMORY_LIMIT / MIB,
        "latency_ratio": ratio < LATENCY_RATIO_LIMIT,
    }
    for name, passed in checks.items():
        print(f"GATE {name}: {'PASS' if passed else 'FAIL'}")

    if not all(checks.values()):
        return 1
    print("ACCEPTANCE PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
