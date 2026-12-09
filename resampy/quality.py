#!/usr/bin/env python
# -*- encoding: utf-8 -*-

"""Quality-aware resampling for signals with missing samples."""

from dataclasses import dataclass
from typing import NamedTuple, Optional, Tuple

import numba
import numpy as np

from .filters import get_filter

__all__ = [
    "QUALITY_UNRECOVERABLE",
    "QUALITY_LOW",
    "QUALITY_LIMITED",
    "QUALITY_HIGH",
    "QUALITY_LABELS",
    "Interval",
    "QualityThresholds",
    "SupportReport",
    "QualityResampleResult",
    "resample_quality",
    "resample_missing",
    "resample_with_quality",
]

QUALITY_UNRECOVERABLE = -1
QUALITY_LOW = 0
QUALITY_LIMITED = 1
QUALITY_HIGH = 2

QUALITY_LABELS = {
    QUALITY_UNRECOVERABLE: "unrecoverable",
    QUALITY_LOW: "low",
    QUALITY_LIMITED: "limited",
    QUALITY_HIGH: "high",
}


class Interval(NamedTuple):
    """Half-open sample interval with time coordinates and optional channel."""

    start: int
    stop: int
    start_time: float
    stop_time: float
    channel: Optional[int] = None


@dataclass(frozen=True)
class QualityThresholds:
    """Thresholds used to assign per-output quality levels."""

    high_max_missing_taps: int = 12
    high_min_valid: int = 24
    high_min_tap_fraction: float = 0.85
    high_min_coverage: float = 0.30
    limited_coverage: float = 0.50
    limited_tap_fraction: float = 0.50
    limited_min_valid: int = 6


@dataclass
class SupportReport:
    """Validity and kernel support actually used for each output sample."""

    valid_mask: np.ndarray
    used_count: np.ndarray
    total_count: np.ndarray
    weight_sum: np.ndarray
    kernel_weight_sum: np.ndarray
    valid_abs_weight: np.ndarray
    total_abs_weight: np.ndarray
    weight_coverage: np.ndarray
    support_start: np.ndarray
    support_stop: np.ndarray
    input_intervals: Tuple[Interval, ...]


@dataclass
class QualityResampleResult:
    """Output values together with quality and support reports."""

    values: np.ndarray
    quality: np.ndarray
    quality_score: np.ndarray
    quality_labels: np.ndarray
    support: SupportReport
    unrecoverable_mask: np.ndarray
    unrecoverable_intervals: Tuple[Interval, ...]
    missing_intervals: Tuple[Interval, ...]
    output_times: np.ndarray
    sr_orig: float
    sr_new: float
    thresholds: QualityThresholds

    @property
    def y(self) -> np.ndarray:
        return self.values

    @property
    def intervals(self) -> Tuple[Interval, ...]:
        return self.unrecoverable_intervals

    def __iter__(self):
        yield self.values
        yield self.quality
        yield self.support
        yield self.unrecoverable_intervals

    def __getitem__(self, key):
        if isinstance(key, str):
            return self.to_dict()[key]
        return tuple(self)[key]

    def to_dict(self) -> dict:
        return {
            "values": self.values,
            "y": self.values,
            "quality": self.quality,
            "quality_score": self.quality_score,
            "quality_labels": self.quality_labels,
            "support": self.support,
            "unrecoverable_mask": self.unrecoverable_mask,
            "unrecoverable_intervals": self.unrecoverable_intervals,
            "missing_intervals": self.missing_intervals,
            "output_times": self.output_times,
            "sr_orig": self.sr_orig,
            "sr_new": self.sr_new,
        }


@numba.njit(nogil=True, cache=True)
def _quality_kernel(
    x,
    valid,
    t_out,
    interp_win,
    interp_delta,
    num_table,
    scale,
    y,
    weight_sum,
    kernel_weight_sum,
    valid_abs_weight,
    total_abs_weight,
    valid_count,
    total_count,
    support_start,
    support_stop,
):
    batch = x.shape[0]
    n_in = x.shape[1]
    n_out = t_out.shape[0]
    n_win = interp_win.shape[0]
    index_step = int(scale * num_table)

    for batch_index in range(batch):
        for output_index in range(n_out):
            time_register = t_out[output_index]
            center = int(time_register)

            frac = scale * (time_register - center)
            index_frac = frac * num_table
            offset = int(index_frac)
            eta = index_frac - offset

            accumulated = 0.0
            signed_weight = 0.0
            all_signed_weight = 0.0
            abs_valid_weight = 0.0
            abs_total_weight = 0.0
            n_valid = 0
            n_total = 0
            first_source = center
            last_source = center + 1

            left_max = min(center + 1, (n_win - offset) // index_step)
            for tap in range(left_max):
                table_index = offset + tap * index_step
                weight = (
                    interp_win[table_index]
                    + eta * interp_delta[table_index]
                )
                source_index = center - tap

                n_total += 1
                abs_total_weight += abs(weight)
                all_signed_weight += weight
                if source_index < first_source:
                    first_source = source_index
                if source_index + 1 > last_source:
                    last_source = source_index + 1

                accumulated += weight * x[batch_index, source_index]
                if valid[batch_index, source_index]:
                    signed_weight += weight
                    abs_valid_weight += abs(weight)
                    n_valid += 1

            frac = scale - frac
            index_frac = frac * num_table
            offset = int(index_frac)
            eta = index_frac - offset

            right_max = min(
                n_in - center - 1,
                (n_win - offset) // index_step,
            )
            for tap in range(right_max):
                table_index = offset + tap * index_step
                weight = (
                    interp_win[table_index]
                    + eta * interp_delta[table_index]
                )
                source_index = center + tap + 1

                n_total += 1
                abs_total_weight += abs(weight)
                all_signed_weight += weight
                if source_index < first_source:
                    first_source = source_index
                if source_index + 1 > last_source:
                    last_source = source_index + 1

                accumulated += weight * x[batch_index, source_index]
                if valid[batch_index, source_index]:
                    signed_weight += weight
                    abs_valid_weight += abs(weight)
                    n_valid += 1

            y[batch_index, output_index] = accumulated
            weight_sum[batch_index, output_index] = signed_weight
            kernel_weight_sum[batch_index, output_index] = all_signed_weight
            valid_abs_weight[batch_index, output_index] = abs_valid_weight
            total_abs_weight[batch_index, output_index] = abs_total_weight
            valid_count[batch_index, output_index] = n_valid
            total_count[batch_index, output_index] = n_total
            support_start[batch_index, output_index] = first_source
            support_stop[batch_index, output_index] = last_source


def _broadcast_time_mask(mask, x, axis, name):
    mask_array = np.asarray(mask, dtype=bool)
    if mask_array.shape == x.shape:
        return mask_array

    if mask_array.ndim == 1 and mask_array.shape[0] == x.shape[axis]:
        shape = [1] * x.ndim
        shape[axis] = x.shape[axis]
        return np.broadcast_to(mask_array.reshape(shape), x.shape)

    raise ValueError(
        f"{name} must have shape {x.shape} or be a one-dimensional mask "
        f"along axis {axis}"
    )


def _intervals_from_mask(mask, rate, channel_count):
    return _runs_to_intervals(mask, rate, channel_count)


def _runs_to_intervals(mask, rate, channel_count):
    intervals = []
    for channel in range(mask.shape[0]):
        indices = np.flatnonzero(mask[channel])
        if indices.size == 0:
            continue

        start = int(indices[0])
        previous = start
        for value in indices[1:]:
            current = int(value)
            if current == previous + 1:
                previous = current
                continue

            stop = previous + 1
            intervals.append(
                Interval(
                    start,
                    stop,
                    start / float(rate),
                    stop / float(rate),
                    None if channel_count == 1 else channel,
                )
            )
            start = current
            previous = current

        stop = previous + 1
        intervals.append(
            Interval(
                start,
                stop,
                start / float(rate),
                stop / float(rate),
                None if channel_count == 1 else channel,
            )
        )

    return tuple(intervals)


def _fill_gaps_2d(x, valid, dtype):
    """Bridge short gaps with endpoint interpolation for the shared kernel."""

    filled = x.copy()
    n_input = x.shape[1]

    for row in range(x.shape[0]):
        missing = ~valid[row]
        indices = np.flatnonzero(missing)
        if indices.size == 0:
            continue

        start = int(indices[0])
        previous = start
        runs = []
        for value in indices[1:]:
            current = int(value)
            if current == previous + 1:
                previous = current
            else:
                runs.append((start, previous + 1))
                start = current
                previous = current
        runs.append((start, previous + 1))

        observed = np.flatnonzero(valid[row])
        for gap_start, gap_stop in runs:
            if gap_start == 0:
                if observed.size:
                    filled[row, gap_start:gap_stop] = x[row, observed[0]]
                continue
            if gap_stop == n_input:
                if observed.size:
                    filled[row, gap_start:gap_stop] = x[row, observed[-1]]
                continue

            left_value = x[row, gap_start - 1]
            right_value = x[row, gap_stop]
            positions = np.arange(gap_start, gap_stop, dtype=np.float64)
            fraction = (positions - (gap_start - 1)) / float(
                gap_stop - (gap_start - 1)
            )
            filled[row, gap_start:gap_stop] = (
                left_value + fraction * (right_value - left_value)
            ).astype(dtype, copy=False)

    return filled


def resample_quality(
    x,
    sr_orig,
    sr_new,
    axis=-1,
    filter="kaiser_fast",
    valid=None,
    missing_mask=None,
    thresholds=None,
    parallel=False,
    **kwargs,
):
    """Resample with explicit missing-data support and quality reporting.

    Parameters
    ----------
    x : np.ndarray
        Input signal. NaN and infinite values are treated as missing.

    sr_orig, sr_new : int > 0
        Original and target sample rates.

    axis : int
        Time axis to resample.

    filter : str or callable
        Filter accepted by :func:`resampy.filters.get_filter`.

    valid : np.ndarray, optional
        Boolean mask with ``True`` for observed samples. May be one
        dimensional along ``axis`` or have the same shape as ``x``.

    missing_mask : np.ndarray, optional
        Boolean mask with ``True`` for missing samples. It is combined with
        ``valid`` and non-finite input values.

    thresholds : QualityThresholds, optional
        Quality classification thresholds.

    parallel : bool
        Accepted for API compatibility. The quality kernel currently uses the
        sequential Numba path, matching the default ``resample`` path.

    **kwargs
        Additional filter keyword arguments.

    Returns
    -------
    QualityResampleResult
        ``values`` contains the resampled signal. Short gaps are bridged with
        endpoint interpolation before the shared filter; strict constant
        channels are DC-normalized. Outputs with no valid kernel support are
        NaN.
        ``quality`` and ``quality_score`` mark each output, while ``support``
        reports the actual kernel support and weighted validity.

    Examples
    --------
    >>> import numpy as np
    >>> import resampy
    >>> n = 62000
    >>> x = np.cos(2 * np.pi * 8 * np.arange(n) / 48000)
    >>> for start, stop in [(15500, 15502), (31000, 31002), (46500, 46502)]:
    ...     x[start:stop] = np.nan
    >>> report = resampy.resample_quality(x, 48000, 22050, filter="kaiser_fast")
    >>> report.values.shape
    (28481,)
    >>> bool(np.all(report.quality == resampy.QUALITY_HIGH))
    True
    >>> report.unrecoverable_intervals
    ()
    """
    if sr_orig <= 0:
        raise ValueError("Invalid sample rate: sr_orig={}".format(sr_orig))
    if sr_new <= 0:
        raise ValueError("Invalid sample rate: sr_new={}".format(sr_new))

    x = np.asarray(x)
    if x.ndim == 0:
        raise ValueError("x must be at least one-dimensional")

    axis = int(axis)
    if axis < 0:
        axis += x.ndim
    if not 0 <= axis < x.ndim:
        raise ValueError(f"Invalid axis={axis} for x with ndim={x.ndim}")

    if thresholds is None:
        thresholds = QualityThresholds()
    elif not isinstance(thresholds, QualityThresholds):
        raise TypeError("thresholds must be a QualityThresholds instance")

    if valid is None:
        valid_mask = np.isfinite(x)
    else:
        valid_mask = np.array(
            _broadcast_time_mask(valid, x, axis, "valid"), dtype=bool, copy=True
        )
        valid_mask &= np.isfinite(x)

    if missing_mask is not None:
        missing_mask = _broadcast_time_mask(
            missing_mask, x, axis, "missing_mask"
        )
        valid_mask &= ~np.asarray(missing_mask, dtype=bool)

    if np.issubdtype(x.dtype, np.integer):
        work_dtype = np.float32
    else:
        work_dtype = x.dtype

    x_time_last = np.swapaxes(x, axis, x.ndim - 1)
    valid_time_last = np.swapaxes(valid_mask, axis, x.ndim - 1)
    batch_shape = x_time_last.shape[:-1]
    n_input = x_time_last.shape[-1]
    batch_count = int(np.prod(batch_shape)) if batch_shape else 1

    x_2d = np.ascontiguousarray(
        x_time_last.reshape(batch_count, n_input), dtype=work_dtype
    )
    valid_2d = np.ascontiguousarray(
        valid_time_last.reshape(batch_count, n_input), dtype=bool
    )

    values_2d_source = _fill_gaps_2d(x_2d, valid_2d, work_dtype)

    sample_ratio = float(sr_new) / float(sr_orig)
    n_output = int(x.shape[axis] * float(sr_new) / float(sr_orig))
    if n_output < 1:
        raise ValueError(
            "Input signal length={} is too small to resample from {}->{}".format(
                x.shape[axis], sr_orig, sr_new
            )
        )

    interp_win, num_table, _ = get_filter(filter, **kwargs)
    if sample_ratio < 1.0:
        interp_win = sample_ratio * interp_win
    interp_delta = np.diff(interp_win, append=interp_win[-1])

    scale = min(1.0, sample_ratio)
    time_increment = 1.0 / sample_ratio
    t_out = np.arange(n_output, dtype=np.float64) * time_increment

    y_2d = np.empty((batch_count, n_output), dtype=work_dtype)
    weight_sum_2d = np.empty((batch_count, n_output), dtype=np.float64)
    kernel_weight_sum_2d = np.empty((batch_count, n_output), dtype=np.float64)
    valid_abs_2d = np.empty((batch_count, n_output), dtype=np.float64)
    total_abs_2d = np.empty((batch_count, n_output), dtype=np.float64)
    valid_count_2d = np.empty((batch_count, n_output), dtype=np.int64)
    total_count_2d = np.empty((batch_count, n_output), dtype=np.int64)
    support_start_2d = np.empty((batch_count, n_output), dtype=np.int64)
    support_stop_2d = np.empty((batch_count, n_output), dtype=np.int64)

    _quality_kernel(
        values_2d_source,
        valid_2d,
        t_out,
        interp_win,
        interp_delta,
        int(num_table),
        scale,
        y_2d,
        weight_sum_2d,
        kernel_weight_sum_2d,
        valid_abs_2d,
        total_abs_2d,
        valid_count_2d,
        total_count_2d,
        support_start_2d,
        support_stop_2d,
    )

    coverage = np.divide(
        valid_abs_2d,
        total_abs_2d,
        out=np.zeros_like(total_abs_2d),
        where=total_abs_2d > 0.0,
    )
    tap_fraction = valid_count_2d / np.maximum(total_count_2d, 1)
    missing_taps = total_count_2d - valid_count_2d
    affected = missing_taps > 0
    unrecoverable = valid_count_2d == 0

    high_quality = (
        affected
        & ~unrecoverable
        & (missing_taps <= thresholds.high_max_missing_taps)
        & (valid_count_2d >= thresholds.high_min_valid)
        & (tap_fraction >= thresholds.high_min_tap_fraction)
        & (coverage >= thresholds.high_min_coverage)
    )
    limited_quality = (
        affected
        & ~unrecoverable
        & ~high_quality
        & (valid_count_2d >= thresholds.limited_min_valid)
        & (coverage >= thresholds.limited_coverage)
        & (tap_fraction >= thresholds.limited_tap_fraction)
    )

    quality_2d = np.full(
        (batch_count, n_output), QUALITY_HIGH, dtype=np.int8
    )
    quality_2d[affected] = QUALITY_LOW
    quality_2d[limited_quality] = QUALITY_LIMITED
    quality_2d[high_quality] = QUALITY_HIGH
    quality_2d[unrecoverable] = QUALITY_UNRECOVERABLE

    quality_score_2d = np.clip(
        coverage / float(thresholds.high_min_coverage), 0.0, 1.0
    )
    quality_score_2d[~affected] = 1.0
    quality_score_2d[unrecoverable] = 0.0

    quality_labels_2d = np.full(
        (batch_count, n_output), "high", dtype=np.dtype("U12")
    )
    quality_labels_2d[quality_2d == QUALITY_LIMITED] = QUALITY_LABELS[
        QUALITY_LIMITED
    ]
    quality_labels_2d[quality_2d == QUALITY_LOW] = QUALITY_LABELS[
        QUALITY_LOW
    ]
    quality_labels_2d[quality_2d == QUALITY_UNRECOVERABLE] = QUALITY_LABELS[
        QUALITY_UNRECOVERABLE
    ]

    values_2d = y_2d.copy()
    normalized = np.divide(
        y_2d,
        kernel_weight_sum_2d,
        out=np.full_like(y_2d, np.nan),
        where=np.abs(kernel_weight_sum_2d) > np.finfo(np.float64).tiny,
    )
    constant_rows = np.zeros(batch_count, dtype=bool)
    for row in range(batch_count):
        observed_values = x_2d[row][valid_2d[row]]
        if observed_values.size:
            constant_rows[row] = bool(
                np.all(observed_values == observed_values[0])
            )

    normalize_mask = (
        affected
        & (quality_2d != QUALITY_UNRECOVERABLE)
        & constant_rows[:, None]
    )
    safe_normalization = np.abs(kernel_weight_sum_2d) > np.finfo(
        np.float64
    ).tiny
    values_2d[normalize_mask & safe_normalization] = normalized[
        normalize_mask & safe_normalization
    ].astype(work_dtype)
    values_2d[quality_2d == QUALITY_UNRECOVERABLE] = np.nan

    def restore_time_axis(array_2d):
        array_time_last = array_2d.reshape(batch_shape + (n_output,))
        return np.swapaxes(array_time_last, axis, x.ndim - 1)

    values = restore_time_axis(values_2d)
    quality = restore_time_axis(quality_2d)
    quality_score = restore_time_axis(quality_score_2d)
    quality_labels = restore_time_axis(quality_labels_2d)
    used_count = restore_time_axis(valid_count_2d)
    total_count = restore_time_axis(total_count_2d)
    weight_sum = restore_time_axis(weight_sum_2d)
    kernel_weight_sum = restore_time_axis(kernel_weight_sum_2d)
    valid_abs_weight = restore_time_axis(valid_abs_2d)
    total_abs_weight = restore_time_axis(total_abs_2d)
    weight_coverage = restore_time_axis(coverage)
    support_start = restore_time_axis(support_start_2d)
    support_stop = restore_time_axis(support_stop_2d)

    output_times = np.arange(n_output, dtype=np.float64) / float(sr_new)
    unrecoverable_intervals = _intervals_from_mask(
        quality_2d == QUALITY_UNRECOVERABLE, sr_new, batch_count
    )
    missing_intervals = _intervals_from_mask(~valid_2d, sr_orig, batch_count)

    support = SupportReport(
        valid_mask=valid_mask,
        used_count=used_count,
        total_count=total_count,
        weight_sum=weight_sum,
        kernel_weight_sum=kernel_weight_sum,
        valid_abs_weight=valid_abs_weight,
        total_abs_weight=total_abs_weight,
        weight_coverage=weight_coverage,
        support_start=support_start,
        support_stop=support_stop,
        input_intervals=missing_intervals,
    )

    unrecoverable_mask = quality == QUALITY_UNRECOVERABLE

    return QualityResampleResult(
        values=values,
        quality=quality,
        quality_score=quality_score,
        quality_labels=quality_labels,
        support=support,
        unrecoverable_mask=unrecoverable_mask,
        unrecoverable_intervals=unrecoverable_intervals,
        missing_intervals=missing_intervals,
        output_times=output_times,
        sr_orig=float(sr_orig),
        sr_new=float(sr_new),
        thresholds=thresholds,
    )


resample_missing = resample_quality
resample_with_quality = resample_quality
