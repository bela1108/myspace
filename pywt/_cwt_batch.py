"""Batched double-precision continuous wavelet transforms.

This module provides a memory-bounded FFT path for many short frames.
It uses the same sampled wavelet kernels and centered crop as pywt.cwt,
while batching channels and reusing transforms of the input frames.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from ._extensions._pywt import (
    ContinuousWavelet,
    DiscreteContinuousWavelet,
    Wavelet,
)
from ._functions import integrate_wavelet, scale2frequency
from ._utils import AxisError

__all__ = [
    "BatchCWT",
    "cwt_batch",
    "cwt_fast",
    "batch_cwt",
    "dominant_cwt_bands",
]

DEFAULT_MEMORY_LIMIT = 20 * 1024 * 1024


def _next_power_of_two(length: int) -> int:
    return 1 << (length - 1).bit_length()


def _coerce_continuous_wavelet(wavelet):
    if isinstance(wavelet, ContinuousWavelet):
        return wavelet
    if isinstance(wavelet, Wavelet):
        raise ValueError(
            "cwt_batch() requires a continuous wavelet, but "
            f"{wavelet.name!r} is a discrete wavelet. Use a continuous "
            "wavelet such as 'morl', 'mexh', or 'cmor1.0-1.0'."
        )
    wavelet = DiscreteContinuousWavelet(wavelet)
    if not isinstance(wavelet, ContinuousWavelet):
        raise ValueError(f"Invalid continuous wavelet: {wavelet!r}")
    return wavelet


def _validate_scales(scales) -> np.ndarray:
    scales_array = np.atleast_1d(np.asarray(scales, dtype=np.float64))
    if scales_array.ndim != 1:
        raise ValueError("scales must be one-dimensional")
    if scales_array.size == 0:
        raise ValueError("scales must contain at least one scale")
    if not np.all(np.isfinite(scales_array)) or np.any(scales_array <= 0.0):
        raise ValueError("scales must contain only finite positive values")
    return scales_array


@dataclass(frozen=True)
class _ScalePlan:
    scale: float
    fft_size: int
    crop_start: int
    kernel_fft: np.ndarray


def _build_scale_plans(
    scales: np.ndarray,
    wavelet: ContinuousWavelet,
    precision: int,
    frame_length: int,
    complex_output: bool,
) -> tuple[list[_ScalePlan], int]:
    int_psi, x = integrate_wavelet(wavelet, precision=precision)
    if wavelet.complex_cwt:
        int_psi = np.conj(int_psi)

    kernel_dtype = np.complex128 if complex_output else np.float64
    int_psi = np.asarray(int_psi, dtype=kernel_dtype)
    x = np.asarray(x, dtype=np.float64)
    step = float(x[1] - x[0])
    x_span = float(x[-1] - x[0])

    plans: list[_ScalePlan] = []
    filter_bytes = 0

    for scale_value in scales:
        scale = float(scale_value)
        sample_count = scale * x_span + 1.0
        indices = np.arange(sample_count, dtype=np.float64) / (scale * step)
        indices = indices.astype(np.intp)
        if indices[-1] >= int_psi.size:
            indices = indices[indices < int_psi.size]
        if indices.size < 2:
            raise ValueError(f"Selected scale {scale} is too small.")

        kernel = int_psi[indices][::-1]
        fft_size = _next_power_of_two(frame_length + kernel.size - 1)
        crop_start = (kernel.size - 2) // 2

        if complex_output:
            kernel_fft = np.empty(fft_size, dtype=np.complex128)
            np.fft.fft(kernel, fft_size, out=kernel_fft)
        else:
            kernel_fft = np.empty(fft_size // 2 + 1, dtype=np.complex128)
            np.fft.rfft(kernel, fft_size, out=kernel_fft)

        filter_bytes += kernel_fft.nbytes
        plans.append(
            _ScalePlan(
                scale=scale,
                fft_size=fft_size,
                crop_start=crop_start,
                kernel_fft=kernel_fft,
            )
        )

    return plans, filter_bytes


class BatchCWT:
    """Reusable batched CWT planner for a fixed scale/wavelet config."""

    def __init__(
        self,
        scales,
        wavelet="cmor1.0-1.0",
        precision: int = 12,
        *,
        sampling_period: float = 1.0,
        memory_limit: int = DEFAULT_MEMORY_LIMIT,
        block_channels: int | None = None,
        complex_output: bool = True,
    ):
        if sampling_period <= 0.0:
            raise ValueError("sampling_period must be positive")
        if memory_limit <= 0:
            raise ValueError("memory_limit must be positive")
        if block_channels is not None and block_channels < 1:
            raise ValueError("block_channels must be at least one")

        self.scales = _validate_scales(scales)
        self.wavelet = _coerce_continuous_wavelet(wavelet)
        self.precision = int(precision)
        self.sampling_period = float(sampling_period)
        self.memory_limit = int(memory_limit)
        self.requested_block_channels = block_channels
        self.complex_output = bool(complex_output)
        self._plans: list[_ScalePlan] = []
        self._filter_bytes = 0
        self._planned_frame_length: int | None = None

        self.frequencies = np.asarray(
            scale2frequency(self.wavelet, self.scales, precision=self.precision)
            / self.sampling_period,
            dtype=np.float64,
        )

    def _ensure_plans(self, frame_length: int) -> None:
        if self._planned_frame_length == frame_length:
            return
        self._plans, self._filter_bytes = _build_scale_plans(
            self.scales,
            self.wavelet,
            self.precision,
            frame_length,
            self.complex_output,
        )
        self._planned_frame_length = frame_length

    def _block_size(self, channel_count: int, frame_length: int) -> int:
        if self.requested_block_channels is not None:
            return min(channel_count, int(self.requested_block_channels))

        largest_fft = max(plan.fft_size for plan in self._plans)
        if self.complex_output:
            frequency_length = largest_fft
            temporary_per_channel = (
                frame_length * np.dtype(np.complex128).itemsize
                + 2 * frequency_length * np.dtype(np.complex128).itemsize
                + largest_fft * np.dtype(np.complex128).itemsize
            )
        else:
            frequency_length = largest_fft // 2 + 1
            temporary_per_channel = (
                frame_length * np.dtype(np.float64).itemsize
                + 2 * frequency_length * np.dtype(np.complex128).itemsize
                + largest_fft * np.dtype(np.float64).itemsize
            )

        reserved_bytes = 2 * 1024 * 1024
        available = self.memory_limit - self._filter_bytes - reserved_bytes
        by_memory = max(1, int(available // temporary_per_channel))
        return max(1, min(channel_count, by_memory, 64))

    def transform(self, data, axis: int = -1):
        """Compute CWT coefficients for data with the planned config."""
        array = np.asarray(data)
        if array.ndim == 0:
            raise ValueError("data must have at least one dimension")
        if isinstance(axis, bool) or not isinstance(axis, (int, np.integer)):
            raise AxisError("axis must be a scalar integer")
        axis = int(axis)
        if not -array.ndim <= axis < array.ndim:
            raise AxisError(axis, array.ndim)
        original_axis = axis + array.ndim if axis < 0 else axis

        moved = np.moveaxis(array, axis, -1)
        frame_length = int(moved.shape[-1])
        batch_shape = moved.shape[:-1]
        channel_count = math.prod(batch_shape) if batch_shape else 1
        frames = moved.reshape(channel_count, frame_length)

        self._ensure_plans(frame_length)
        output_dtype = np.complex128 if self.complex_output else np.float64
        coefs = np.empty(
            (self.scales.size, channel_count, frame_length),
            dtype=output_dtype,
        )

        groups: dict[int, list[int]] = {}
        for scale_index, plan in enumerate(self._plans):
            groups.setdefault(plan.fft_size, []).append(scale_index)

        block_channels = self._block_size(channel_count, frame_length)

        for channel_start in range(0, channel_count, block_channels):
            channel_stop = min(channel_start + block_channels, channel_count)
            block_count = channel_stop - channel_start
            block = np.ascontiguousarray(
                frames[channel_start:channel_stop], dtype=output_dtype
            )

            for fft_size, scale_indices in groups.items():
                frequency_length = (
                    fft_size if self.complex_output else fft_size // 2 + 1
                )
                frame_fft = np.empty(
                    (block_count, frequency_length), dtype=np.complex128
                )
                spectrum = np.empty_like(frame_fft)
                convolution = np.empty((block_count, fft_size), dtype=output_dtype)

                if self.complex_output:
                    np.fft.fft(block, fft_size, axis=1, out=frame_fft)
                else:
                    np.fft.rfft(block, fft_size, axis=1, out=frame_fft)

                for scale_index in scale_indices:
                    plan = self._plans[scale_index]
                    np.multiply(frame_fft, plan.kernel_fft, out=spectrum)
                    if self.complex_output:
                        np.fft.ifft(spectrum, axis=1, out=convolution)
                    else:
                        np.fft.irfft(spectrum, n=fft_size, axis=1, out=convolution)

                    destination = coefs[scale_index, channel_start:channel_stop, :]
                    left = plan.crop_start
                    right = left + frame_length
                    np.subtract(
                        convolution[:, left + 1 : right + 1],
                        convolution[:, left:right],
                        out=destination,
                    )
                    destination *= -math.sqrt(plan.scale)

        coefs = coefs.reshape(
            (self.scales.size,) + tuple(batch_shape) + (frame_length,)
        )
        coefs = np.moveaxis(coefs, -1, original_axis + 1)
        return coefs, self.frequencies

    __call__ = transform


def cwt_batch(
    data,
    scales,
    wavelet="cmor1.0-1.0",
    sampling_period: float = 1.0,
    precision: int = 12,
    *,
    axis: int = -1,
    memory_limit: int = DEFAULT_MEMORY_LIMIT,
    block_channels: int | None = None,
):
    """Compute a batch CWT using the bounded-memory native FFT path.

    The transform convention and centered time crop match pywt.cwt. Input
    rows may be non-contiguous, reversed, or views with negative strides;
    rows always remain associated with their original channel order.
    """
    array = np.asarray(data)
    wavelet_object = _coerce_continuous_wavelet(wavelet)
    complex_output = bool(wavelet_object.complex_cwt or np.iscomplexobj(array))
    planner = BatchCWT(
        scales,
        wavelet_object,
        precision=precision,
        sampling_period=sampling_period,
        memory_limit=memory_limit,
        block_channels=block_channels,
        complex_output=complex_output,
    )
    return planner.transform(array, axis=axis)


cwt_fast = cwt_batch
batch_cwt = cwt_batch


def dominant_cwt_bands(
    coefs,
    frequencies,
    sampling_period: float = 1.0,
) -> dict[str, np.ndarray]:
    """Locate the strongest scale band and time sample for every frame.

    The common batch layout is (n_scales, n_channels, n_samples); higher
    rank batch axes are also accepted when the time axis is last.
    """
    coefficients = np.asarray(coefs)
    if coefficients.ndim < 2:
        raise ValueError("coefs must contain scale and time axes")

    scale_count = coefficients.shape[0]
    frame_length = coefficients.shape[-1]
    batch_shape = coefficients.shape[1:-1]
    channel_count = int(np.prod(batch_shape)) if batch_shape else 1

    magnitude = np.abs(coefficients)
    batch_magnitude = magnitude.reshape(scale_count, channel_count, frame_length)
    per_channel = batch_magnitude.transpose(1, 0, 2).reshape(
        channel_count, scale_count * frame_length
    )
    peaks = np.argmax(per_channel, axis=1)
    peak_scale_index = peaks // frame_length
    peak_time_index = peaks % frame_length
    channel_indices = np.arange(channel_count)

    frequencies_array = np.asarray(frequencies, dtype=np.float64)
    return {
        "peak_scale_index": peak_scale_index.reshape(batch_shape),
        "peak_frequency": frequencies_array[peak_scale_index].reshape(batch_shape),
        "peak_time_index": peak_time_index.reshape(batch_shape),
        "peak_time": (peak_time_index.astype(np.float64) * sampling_period).reshape(
            batch_shape
        ),
        "peak_magnitude": batch_magnitude[
            peak_scale_index, channel_indices, peak_time_index
        ].reshape(batch_shape),
        "scale_peak_time_index": np.argmax(magnitude, axis=-1),
        "scale_peak_magnitude": np.max(magnitude, axis=-1),
    }
