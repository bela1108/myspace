"""
Derived module from dmdbase.py for dmd with control.

Reference:
- Proctor, J.L., Brunton, S.L. and Kutz, J.N., 2016. Dynamic mode decomposition
with control. SIAM Journal on Applied Dynamical Systems, 15(1), pp.142-161.
"""

import bisect
import numbers
import pickle

import numpy as np

from .dmdbase import DMDBase
from .dmdoperator import DMDOperator
from .snapshots import Snapshots
from .utils import compute_svd, compute_tlsq


_MISSING = object()


def _reciprocal_singular_values(singular_values):
    singular_values = np.asarray(singular_values)
    if singular_values.size == 0:
        return singular_values
    cutoff = (
        np.finfo(float).eps
        * max(singular_values.shape)
        * np.max(np.abs(singular_values))
    )
    with np.errstate(divide="ignore", invalid="ignore"):
        reciprocal = np.reciprocal(singular_values)
    return np.where(np.abs(singular_values) > cutoff, reciprocal, 0.0)

_TIME_KEYS = (
    "time",
    "t",
    "timestamp",
    "timestamps",
    "logical_time",
    "logical_tick",
    "tick",
    "step",
)
_STATE_KEYS = ("state", "x", "snapshot", "observation", "value")
_CONTROL_KEYS = ("control", "u", "input", "command", "actuation", "value")


def _time_key(value):
    """Return a hashable key for a logical time value."""
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, bool):
        return value
    return value


def _is_time_like(value):
    if isinstance(value, np.generic):
        value = value.item()
    return isinstance(value, (numbers.Real, numbers.Integral)) or hasattr(
        value, "isoformat"
    )


def _is_missing(value):
    if value is None or value is _MISSING or value is np.ma.masked:
        return True
    try:
        array = np.asarray(value)
    except (TypeError, ValueError):
        return False
    if array.dtype.kind in "fc":
        return bool(np.any(np.isnan(array)))
    return False


def _values_equal(left, right):
    if _is_missing(left) and _is_missing(right):
        return True
    if _is_missing(left) or _is_missing(right):
        return False
    try:
        return bool(
            np.array_equal(
                np.asarray(left), np.asarray(right), equal_nan=True
            )
        )
    except TypeError:
        return bool(np.array_equal(np.asarray(left), np.asarray(right)))


def _as_value(value):
    if _is_missing(value):
        return _MISSING
    array = np.asarray(value)
    if array.dtype.kind in "OUSV":
        array = np.asarray(array.tolist(), dtype=float)
    return np.array(array, copy=True)


def _compact_value(value):
    """Store one record value without per-record NumPy object overhead."""
    if isinstance(value, np.generic):
        value = value.item()
    if value is None or value is _MISSING or value is np.ma.masked:
        return _MISSING
    if isinstance(value, (bool, int, float, complex)):
        return value
    array = np.asarray(value)
    if array.dtype.kind in "OUSV":
        array = np.asarray(array.tolist(), dtype=float)
    if array.ndim == 0:
        return array.item()
    return tuple(array.reshape(-1).tolist())


def _object_field(obj, names):
    for name in names:
        if isinstance(obj, dict) and name in obj:
            return obj[name]
        if hasattr(obj, name):
            return getattr(obj, name)
    return _MISSING


def _is_named_record(obj):
    return isinstance(obj, dict) or (
        not isinstance(obj, (np.ndarray, list, tuple))
        and _object_field(obj, _TIME_KEYS) is not _MISSING
    )


def _looks_like_snapshot_rows(values, allow_scalar=False):
    """Decide whether rows are (time, value) records."""
    if len(values) < 2:
        return False
    rows = list(values)
    if not all(isinstance(row, (list, tuple)) and len(row) >= 2 for row in rows):
        return False
    if not all(_is_time_like(row[0]) for row in rows):
        return False
    # A state vector row is normally a homogeneous numeric vector. A record
    # has a scalar time followed by a scalar or an array value.
    if any(not np.isscalar(row[1]) for row in rows):
        return True
    if not allow_scalar:
        return False
    times = [_time_key(row[0]) for row in rows]
    try:
        ordered = sorted(set(times))
    except (TypeError, ValueError):
        return False
    if not ordered:
        return False
    integral = []
    for value in ordered:
        if isinstance(value, np.generic):
            value = value.item()
        integral.append(
            isinstance(value, numbers.Real)
            and float(value).is_integer()
        )
    if all(integral):
        return True
    try:
        steps = [
            ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)
        ]
    except (TypeError, ValueError):
        return False
    return bool(steps) and all(step > 0 for step in steps)


def _records_to_timeline(records):
    """Sort records by logical time and make duplicate delivery idempotent."""
    timeline = {}
    duplicates = 0
    for time, value in records:
        key = _time_key(time)
        if key in timeline:
            duplicates += 1
            old = timeline[key]
            if _values_equal(old, value):
                continue
            if _is_missing(old) and not _is_missing(value):
                timeline[key] = _as_value(value)
            else:
                timeline[key] = _as_value(value)
        else:
            timeline[key] = _as_value(value)
    try:
        ordered = sorted(timeline.items(), key=lambda item: item[0])
    except TypeError as error:
        raise ValueError("Logical times must be mutually comparable.") from error
    return ordered, duplicates


def _stack_records(records):
    values = [value for _, value in records]
    if not values:
        return np.empty((0, 0))
    if all(value is not _MISSING and value is not None for value in values):
        try:
            array = np.asarray(values)
        except (TypeError, ValueError):
            array = None
        if array is not None and array.dtype.kind not in "OUSV":
            if array.ndim == 1:
                return array.reshape(1, -1)
            if array.ndim == 2:
                return array.T
    first = next(
        (value for value in values if value is not _MISSING and value is not None),
        None,
    )
    if first is None:
        return np.full((1, len(values)), np.nan)
    first_array = np.asarray(first)
    if first_array.ndim == 0:
        first_array = first_array.reshape(1)
    shape = first_array.shape
    dtype = first_array.dtype
    if dtype.kind in "OUSV":
        return np.stack(
            [np.asarray(value).reshape(-1) for value in values], axis=1
        )
    output = np.empty((shape[0], len(values)), dtype=dtype)
    for column, value in enumerate(values):
        if value is _MISSING or value is None:
            output[:, column] = np.nan
            continue
        array = np.asarray(value)
        if array.ndim == 0:
            array = array.reshape(1)
        if array.shape != shape:
            raise ValueError(
                "All state or control records must have the same value shape."
            )
        output[:, column] = array.reshape(-1)
    return output


def _sorted_unique_records(records, copy_values=True):
    """Sort records by time and collapse duplicate delivery without a dict."""
    try:
        ordered = sorted(records, key=lambda item: _time_key(item[0]))
    except TypeError as error:
        raise ValueError("Logical times must be mutually comparable.") from error
    result = []
    duplicates = 0
    for time, value in ordered:
        key = _time_key(time)
        if result and result[-1][0] == key:
            duplicates += 1
            old = result[-1][1]
            if _values_equal(old, value):
                continue
            if _is_missing(old) and not _is_missing(value):
                result[-1] = (key, _as_value(value) if copy_values else value)
            else:
                result[-1] = (key, _as_value(value) if copy_values else value)
        else:
            result.append((key, _as_value(value) if copy_values else value))
    return result, duplicates


def _parse_state_records(data):
    """Return ``(times, values, is_record_stream)`` for state input."""
    columns = getattr(data, "columns", None)
    if columns is not None and hasattr(data, "to_numpy"):
        names = list(columns)
        time_name = next((name for name in _TIME_KEYS if name in names), None)
        if time_name is not None:
            value_names = [
                name for name in names if name in _STATE_KEYS
            ] or [name for name in names if name != time_name]
            records = [
                (row[time_name], row[value_names].to_numpy())
                for _, row in data.iterrows()
            ]
            return [t for t, _ in records], _stack_records(records), True
    if isinstance(data, dict):
        records = list(data.items())
        return [t for t, _ in records], _stack_records(records), True

    if isinstance(data, np.ndarray) and data.dtype.names:
        names = set(data.dtype.names)
        time_name = next((name for name in _TIME_KEYS if name in names), None)
        value_name = next((name for name in _STATE_KEYS if name in names), None)
        if time_name and value_name:
            records = [(row[time_name], row[value_name]) for row in data]
            return [t for t, _ in records], _stack_records(records), True

    if isinstance(data, (list, tuple)) and data:
        if all(_is_named_record(item) for item in data):
            records = []
            for item in data:
                time = _object_field(item, _TIME_KEYS)
                value = _object_field(item, _STATE_KEYS)
                if time is _MISSING or value is _MISSING:
                    raise ValueError(
                        "Every state record needs a time and a state value."
                    )
                records.append((time, value))
            return [t for t, _ in records], _stack_records(records), True
        if _looks_like_snapshot_rows(data):
            records = [(item[0], item[1]) for item in data]
            return [t for t, _ in records], _stack_records(records), True

    array = np.asarray(data)
    if array.ndim == 0:
        array = array.reshape(1, 1)
    if array.ndim == 1:
        array = array.reshape(-1, 1)
    if array.ndim != 2:
        raise ValueError("State input must be a 2D matrix or a record stream.")
    if isinstance(data, (list, tuple)) and array.shape[0] > array.shape[1]:
        array = array.T
    return None, array, False


def _parse_control_records(data):
    """Return ``(times, values, is_record_stream)`` for control input."""
    columns = getattr(data, "columns", None)
    if columns is not None and hasattr(data, "to_numpy"):
        names = list(columns)
        time_name = next((name for name in _TIME_KEYS if name in names), None)
        if time_name is not None:
            value_names = [
                name for name in names if name in _CONTROL_KEYS
            ] or [name for name in names if name != time_name]
            records = [
                (row[time_name], row[value_names].to_numpy())
                for _, row in data.iterrows()
            ]
            return [t for t, _ in records], _stack_records(records), True
    if isinstance(data, dict):
        records = list(data.items())
        return [t for t, _ in records], _stack_records(records), True

    if isinstance(data, np.ndarray) and data.dtype.names:
        names = set(data.dtype.names)
        time_name = next((name for name in _TIME_KEYS if name in names), None)
        value_name = next((name for name in _CONTROL_KEYS if name in names), None)
        if time_name and value_name:
            records = [(row[time_name], row[value_name]) for row in data]
            return [t for t, _ in records], _stack_records(records), True

    if isinstance(data, (list, tuple)) and data:
        if all(_is_named_record(item) for item in data):
            records = []
            for item in data:
                time = _object_field(item, _TIME_KEYS)
                value = _object_field(item, _CONTROL_KEYS)
                if time is _MISSING or value is _MISSING:
                    raise ValueError(
                        "Every control record needs a time and a control value."
                    )
                records.append((time, value))
            return [t for t, _ in records], _stack_records(records), True
        if _looks_like_snapshot_rows(data, allow_scalar=True):
            records = [(item[0], item[1]) for item in data]
            return [t for t, _ in records], _stack_records(records), True

    array = np.asarray(data)
    if array.ndim == 0:
        return None, array.reshape(1, 1), False
    if array.ndim == 1:
        return None, array.reshape(1, -1), False
    if array.ndim != 2:
        raise ValueError("Control input must be a 2D matrix or a record stream.")
    if isinstance(data, (list, tuple)) and array.shape[0] > array.shape[1]:
        array = array.T
    return None, array, False


def _orient_control_matrix(matrix, expected_columns):
    if matrix.shape[1] == expected_columns:
        return matrix
    if matrix.shape[0] == expected_columns:
        return matrix.T
    return matrix


def _find_index(times, value, tolerance):
    if not times:
        return None
    if tolerance is None or tolerance <= 0:
        index = bisect.bisect_left(times, value)
        if index < len(times) and times[index] == value:
            return index
        return None
    index = bisect.bisect_left(times, value)
    candidates = [i for i in (index - 1, index) if 0 <= i < len(times)]
    if not candidates:
        return None
    try:
        best = min(candidates, key=lambda i: abs(times[i] - value))
        if abs(times[best] - value) <= tolerance:
            return best
    except TypeError:
        for index in candidates:
            if times[index] == value:
                return index
    return None


def _transition_times(state_times, lag, side):
    if lag < 1:
        raise ValueError("Time lag must be positive.")
    if len(state_times) <= lag:
        raise ValueError("At least two snapshots are required.")
    if side in ("start", "source", "left", "previous", "pre"):
        return np.asarray(state_times[:-lag])
    if side in ("end", "target", "right", "next", "post"):
        return np.asarray(state_times[lag:])
    raise ValueError(
        "control_time_side must be 'start', 'end', or 'auto'."
    )


def _strictly_increasing(times):
    array = np.asarray(times)
    if array.ndim == 1 and array.size <= 1:
        return True
    if array.dtype.kind in "iufcM":
        try:
            return bool(np.all(array[1:] > array[:-1]))
        except (TypeError, ValueError):
            pass
    try:
        return all(times[i] < times[i + 1] for i in range(len(times) - 1))
    except (TypeError, ValueError):
        return False


class _StreamBuffer:
    """Compact append-only storage for one event stream."""

    def __init__(self):
        self.times = []
        self.values = None
        self.size = 0
        self.capacity = 0
        self.dim = None
        self.dtype = None
        self.pending = []

    def __len__(self):
        return self.size + len(self.pending)

    def _allocate(self, capacity, dim, dtype):
        values = np.empty((dim, capacity), dtype=dtype)
        if self.values is not None and self.size:
            values[:, : self.size] = self.values[:, : self.size]
        self.values = values
        self.capacity = capacity
        self.dim = dim
        self.dtype = dtype

    def _ensure(self, dim, dtype):
        if dtype.kind not in "fc":
            dtype = np.dtype(float)
        if self.dim is None:
            self._allocate(16, dim, dtype)
            return
        if dim != self.dim:
            raise ValueError(
                "All state or control records must have the same value shape."
            )
        needs_complex = dtype.kind == "c" and self.dtype.kind != "c"
        if needs_complex:
            self._allocate(self.capacity, self.dim, np.dtype(complex))

    def _grow(self):
        if self.size < self.capacity:
            return
        self._allocate(max(16, self.capacity * 2), self.dim, self.dtype)

    def _write(self, time, value):
        self._grow()
        if value is _MISSING:
            self.values[:, self.size] = np.nan
        else:
            self.values[:, self.size] = np.asarray(value).reshape(-1)
        self.times.append(time)
        self.size += 1

    def append(self, time, value):
        if value is _MISSING or value is None:
            if self.dim is None:
                self.pending.append((time, _MISSING))
                return
            self._write(time, _MISSING)
            return
        if isinstance(value, np.generic):
            value = value.item()
        if isinstance(value, (bool, int, float, complex)):
            if self.dim is None:
                dtype = complex if isinstance(value, complex) else float
                self._allocate(16, 1, np.dtype(dtype))
            elif self.dim != 1:
                raise ValueError(
                    "All state or control records must have the same value shape."
                )
            elif self.dtype.kind != "c" and isinstance(value, complex):
                self._allocate(self.capacity, 1, np.dtype(complex))
            if self.pending:
                pending = self.pending
                self.pending = []
                for pending_time, _ in pending:
                    self._write(pending_time, _MISSING)
            self._grow()
            self.values[0, self.size] = value
            self.times.append(time)
            self.size += 1
            return
        array = np.asarray(value)
        if array.ndim == 0:
            array = array.reshape(1)
        array = array.reshape(-1)
        self._ensure(array.size, array.dtype)
        if self.pending:
            pending = self.pending
            self.pending = []
            for pending_time, _ in pending:
                self._write(pending_time, _MISSING)
        self._write(time, array)

    def extend(self, times, values):
        values = np.asarray(values)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if values.shape[1] != len(times):
            if values.shape[0] == len(times):
                values = values.T
            else:
                raise ValueError(
                    "The number of event times and value columns must match."
                )
        if values.dtype.kind in "OUSV":
            for column, time in enumerate(times):
                column_values = values[:, column]
                if column_values.size == 1:
                    value = column_values[0]
                    if isinstance(value, np.generic):
                        value = value.item()
                else:
                    value = tuple(column_values.tolist())
                self.append(time, value)
            return
        self._ensure(values.shape[0], values.dtype)
        if self.pending:
            pending = self.pending
            self.pending = []
            for pending_time, _ in pending:
                self._write(pending_time, _MISSING)
        required = self.size + values.shape[1]
        if required > self.capacity:
            capacity = max(16, self.capacity)
            while capacity < required:
                capacity *= 2
            self._allocate(capacity, self.dim, self.dtype)
        self.values[:, self.size : required] = values
        self.times.extend(list(times))
        self.size = required

    def arrays(self):
        if self.pending and self.dim is not None:
            pending = self.pending
            self.pending = []
            for pending_time, _ in pending:
                self._write(pending_time, _MISSING)
        count = self.size
        if count == 0 and self.pending:
            times = [time for time, _ in self.pending]
            self.pending = []
            return (
                np.asarray(times),
                np.full((1, len(times)), np.nan),
                0,
            )
        if count == 0:
            return (
                np.asarray([], dtype=float),
                np.empty((0, 0)),
                0,
            )
        times = np.asarray(self.times[:count])
        values = self.values[:, :count]
        order = np.argsort(times, kind="stable")
        sorted_times = times[order]
        if count > 1:
            duplicate_positions = np.flatnonzero(
                sorted_times[1:] == sorted_times[:-1]
            )
            if duplicate_positions.size == 0:
                return times[order], values[:, order], 0
            indices = []
            duplicates = 0
            start = 0
            while start < count:
                end = start + 1
                while (
                    end < count
                    and sorted_times[end] == sorted_times[start]
                ):
                    end += 1
                group = order[start:end]
                if end - start > 1:
                    duplicates += end - start - 1
                    valid = [
                        index
                        for index in group
                        if not _is_missing(values[:, index])
                    ]
                    indices.append(valid[-1] if valid else group[-1])
                else:
                    indices.append(group[0])
                start = end
            indices = np.asarray(indices, dtype=int)
            return times[indices], values[:, indices], duplicates
        return times, values, 0

    def records(self):
        result = []
        for index, time in enumerate(self.times[: self.size]):
            value = self.values[:, index]
            if value.size == 1:
                result.append((time, value[0].item()))
            else:
                result.append((time, tuple(value.tolist())))
        for time, _ in self.pending:
            result.append((time, _MISSING))
        return result

    def clear(self):
        self.times = []
        self.values = None
        self.size = 0
        self.capacity = 0
        self.dim = None
        self.dtype = None
        self.pending = []


def _detect_control_side(state_times, control_times, lag):
    if control_times is None or len(control_times) == 0:
        return "start"
    start = set(state_times[:-lag])
    end = set(state_times[lag:])
    keys = set(control_times)
    start_hits = len(keys & start)
    end_hits = len(keys & end)
    if end_hits > start_hits:
        return "end"
    return "start"


class AlignedControlInput:
    """Aligned control input with an explicit missing-value mask.

    Missing controls are represented by ``NaN`` columns and a ``False`` entry
    in :attr:`mask`. An explicitly delivered zero is stored as ``0.0`` and has
    a ``True`` entry in the mask.
    """

    def __init__(self, values, mask, times):
        self.values = np.asarray(values)
        self.mask = np.asarray(mask, dtype=bool)
        self.times = np.asarray(times)

    @property
    def control_input(self):
        return self.values

    @property
    def aligned_controls(self):
        return self.values

    @property
    def control_mask(self):
        return self.mask

    @property
    def valid_control_mask(self):
        return self.mask

    @property
    def missing_control_mask(self):
        return ~self.mask

    @property
    def missing_controls(self):
        return ~self.mask

    @property
    def has_missing_controls(self):
        return bool(np.any(~self.mask))

    def filled(self, fill_value=0.0):
        values = np.array(self.values, copy=True)
        values[:, ~self.mask] = fill_value
        return values

    def __array__(self, dtype=None):
        return self.values if dtype is None else self.values.astype(dtype)

    def __iter__(self):
        yield self.values
        yield self.mask

    def __len__(self):
        return self.values.shape[-1]

    def __getitem__(self, item):
        if isinstance(item, tuple) or isinstance(item, str):
            return self.values[item]
        return self.values[item]


def align_control_inputs(
    state_times,
    control_times,
    controls,
    lag=1,
    side="auto",
    time_tolerance=1e-12,
):
    """Align controls to transitions using their logical times.

    :param state_times: times of the state observations.
    :param control_times: times owned by each control record.
    :param controls: control matrix with one column per control record.
    :param int lag: transition lag used by :class:`DMDc`.
    :param str side: ``"start"`` attaches a control to the transition that
        starts at its time; ``"end"`` attaches it to the transition that ends
        at its time; ``"auto"`` resolves unambiguous cases.
    :param float time_tolerance: absolute tolerance for matching float times.
    :return: :class:`AlignedControlInput`.
    :rtype: AlignedControlInput
    """
    state_times = [_time_key(value) for value in state_times]
    if len(control_times) != np.asarray(controls).shape[1]:
        raise ValueError(
            "The number of control times and control columns must match."
        )
    if side == "auto":
        side = _detect_control_side(state_times, control_times, lag)
    target = _transition_times(state_times, lag, side)
    matrix = np.asarray(controls)
    if len(control_times) == len(target) and all(
        left == right
        for left, right in zip(control_times, target)
    ):
        if matrix.dtype.kind in "fc":
            mask = ~np.any(np.isnan(matrix), axis=0)
        else:
            mask = np.asarray(
                [not _is_missing(column) for column in matrix.T], dtype=bool
            )
        return AlignedControlInput(matrix, mask, target)
    timeline, _ = _records_to_timeline(
        list(zip(control_times, matrix.T))
    )
    times = [time for time, _ in timeline]
    values = [value for _, value in timeline]
    control_dim = matrix.shape[0]
    aligned = np.full((control_dim, len(target)), np.nan)
    mask = np.zeros(len(target), dtype=bool)
    for column, time in enumerate(target):
        index = _find_index(times, time, time_tolerance)
        if index is None:
            continue
        aligned[:, column] = np.asarray(values[index]).reshape(-1)
        mask[column] = not _is_missing(values[index])
    return AlignedControlInput(aligned, mask, target)


align_controls = align_control_inputs
align_control_stream = align_control_inputs
compose_control_input = align_control_inputs


class DMDControlOperator(DMDOperator):
    """
    DMD with control base operator. This should be subclassed in order to
    implement the appropriate features.

    :param svd_rank: the rank for the truncation; If 0, the method computes the
        optimal rank and uses it for truncation; if positive interger, the
        method uses the argument for the truncation; if float between 0 and 1,
        the rank is the number of the biggest singular values that are needed
        to reach the 'energy' specified by `svd_rank`; if -1, the method does
        not compute truncation.
    :type svd_rank: int or float
    :param svd_rank_omega: the rank for the truncation of the aumented matrix
        omega composed by the left snapshots matrix and the control. Used only
        for the `_fit_B_unknown` method of this class. It should be greater or
        equal than `svd_rank`. For the possible values please refer to the
        `svd_rank` parameter description above.
    :type svd_rank_omega: int or float
    :param int tlsq_rank: rank truncation computing Total Least Square. Default
        is 0, that means no truncation.
    """

    def __init__(self, svd_rank, svd_rank_omega, tlsq_rank):
        super(DMDControlOperator, self).__init__(
            svd_rank=svd_rank,
            exact=True,
            rescale_mode=None,
            forward_backward=False,
            sorted_eigs=False,
            tikhonov_regularization=None,
        )
        self._svd_rank_omega = svd_rank_omega
        self._tlsq_rank = tlsq_rank


class DMDBKnownOperator(DMDControlOperator):
    """
    DMD with control base operator when B is given.

    :param svd_rank: the rank for the truncation; If 0, the method computes the
        optimal rank and uses it for truncation; if positive interger, the
        method uses the argument for the truncation; if float between 0 and 1,
        the rank is the number of the biggest singular values that are needed
        to reach the 'energy' specified by `svd_rank`; if -1, the method does
        not compute truncation.
    :type svd_rank: int or float
    :param svd_rank_omega: the rank for the truncation of the aumented matrix
        omega composed by the left snapshots matrix and the control. Used only
        for the `_fit_B_unknown` method of this class. It should be greater or
        equal than `svd_rank`. For the possible values please refer to the
        `svd_rank` parameter description above.
    :type svd_rank_omega: int or float
    :param int tlsq_rank: rank truncation computing Total Least Square. Default
        is 0, that means no truncation.
    """

    def compute_operator(self, X, Y, B, controlin):
        """
        Compute the low-rank operator. This is the standard version of the DMD
        operator, with a correction which depends on B.

        :param numpy.ndarray X: matrix containing the snapshots x0,..x{n-1} by
            column.
        :param numpy.ndarray Y: matrix containing the snapshots x1,..x{n} by
            column.
        :param numpy.ndarray B: the matrix B.
        :param numpy.ndarray control: the control input.
        :return: the (truncated) left-singular vectors matrix, the (truncated)
            singular values array, the (truncated) right-singular vectors
            matrix of X.
        :rtype: numpy.ndarray, numpy.ndarray, numpy.ndarray
        """
        X, Y = compute_tlsq(X, Y, self._tlsq_rank)
        Y = Y - B.dot(controlin)
        return super(DMDBKnownOperator, self).compute_operator(X, Y)


class DMDBUnknownOperator(DMDControlOperator):
    """
    DMD with control base operator when B is unknown.

    :param svd_rank: the rank for the truncation; If 0, the method computes the
        optimal rank and uses it for truncation; if positive interger, the
        method uses the argument for the truncation; if float between 0 and 1,
        the rank is the number of the biggest singular values that are needed
        to reach the 'energy' specified by `svd_rank`; if -1, the method does
        not compute truncation.
    :type svd_rank: int or float
    :param svd_rank_omega: the rank for the truncation of the aumented matrix
        omega composed by the left snapshots matrix and the control. Used only
        for the `_fit_B_unknown` method of this class. It should be greater or
        equal than `svd_rank`. For the possible values please refer to the
        `svd_rank` parameter description above.
    :type svd_rank_omega: int or float
    :param int tlsq_rank: rank truncation computing Total Least Square. Default
        is 0, that means no truncation.
    """

    def compute_operator(self, X, Y, controlin):
        """
        Compute the low-rank operator.

        :param numpy.ndarray X: matrix containing the snapshots x0,..x{n-1} by
            column.
        :param numpy.ndarray Y: matrix containing the snapshots x1,..x{n} by
            column.
        :param numpy.ndarray control: the control input.
        :return: the (truncated) left-singular vectors matrix of Y, and
            the product between the left-singular vectors of Y and Btilde.
        :rtype: numpy.ndarray, numpy.ndarray
        """
        snapshots_rows = X.shape[0]

        omega = np.vstack([X, controlin])

        Up, sp, Vp = compute_svd(omega, self._svd_rank_omega)

        Up1 = Up[:snapshots_rows, :]
        Up2 = Up[snapshots_rows:, :]

        Ur, _, _ = compute_svd(Y, self._svd_rank)

        self._Atilde = np.linalg.multi_dot(
            [
                Ur.T.conj(),
                Y,
                Vp,
                np.diag(_reciprocal_singular_values(sp)),
                Up1.T.conj(),
                Ur,
            ]
        )
        self._compute_eigenquantities()
        self._compute_modes(Y, sp, Vp, Up1, Ur)

        Btilde = np.linalg.multi_dot(
            [
                Ur.T.conj(),
                Y,
                Vp,
                np.diag(_reciprocal_singular_values(sp)),
                Up2.T.conj(),
            ]
        )

        return Ur, Ur.dot(Btilde)

    def _compute_modes(self, Y, sp, Vp, Up1, Ur):
        """
        Private method that computes eigenvalues and eigenvectors of the
        high-dimensional operator (stored in self.modes and self.Lambda).
        """

        self._modes = np.linalg.multi_dot(
            [
                Y,
                Vp,
                np.diag(_reciprocal_singular_values(sp)),
                Up1.T.conj(),
                Ur,
                self.eigenvectors,
            ]
        )
        self._Lambda = self.eigenvalues


class DMDc(DMDBase):
    """
    Dynamic Mode Decomposition with control.
    This version does not allow to manipulate the temporal window within the
    system is reconstructed.

    :param svd_rank: the rank for the truncation; If 0, the method computes the
        optimal rank and uses it for truncation; if positive interger, the
        method uses the argument for the truncation; if float between 0 and 1,
        the rank is the number of the biggest singular values that are needed
        to reach the 'energy' specified by `svd_rank`; if -1, the method does
        not compute truncation.
    :type svd_rank: int or float
    :param int tlsq_rank: rank truncation computing Total Least Square. Default
        is 0, that means no truncation.
    :param opt: argument to control the computation of DMD modes amplitudes.
        See :class:`DMDBase`. Default is False.
    :type opt: bool or int
    :param svd_rank_omega: the rank for the truncation of the aumented matrix
        omega composed by the left snapshots matrix and the control. Used only
        for the `_fit_B_unknown` method of this class. It should be greater or
        equal than `svd_rank`. For the possible values please refer to the
        `svd_rank` parameter description above.
    :type svd_rank_omega: int or float
    :param lag: the time lag for the snapshots. Used in fit method to generate
        X and Y.
    :type lag: int
    :param control_time_side: ``"start"`` owns a control by the transition
        that starts at its logical time, ``"end"`` by the transition that
        ends at its time, and ``"auto"`` resolves unambiguous inputs.
    :type control_time_side: str
    :param time_tolerance: absolute tolerance used to match floating logical
        times. Default is ``1e-12``.
    :type time_tolerance: float
    :param drop_missing: exclude transitions without a delivered control from
        operator fitting. Missing controls remain visible through
        :attr:`missing_control_mask`; explicit zeros remain valid controls.
    :type drop_missing: bool

    Controls may also be supplied as ``{time: value}`` mappings, lists of
    ``(time, value)`` records, or records exposing ``time``/``state`` or
    ``time``/``control`` fields. :meth:`add_state`, :meth:`add_control`, and
    :meth:`fit` without arguments support event-by-event fitting.
    """

    def __init__(
        self,
        svd_rank=0,
        tlsq_rank=0,
        opt=False,
        svd_rank_omega=-1,
        lag=1,
        control_time_side="auto",
        time_tolerance=1e-12,
        drop_missing=True,
    ):
        # we're going to initialize Atilde when we know if B is known
        self._Atilde = None
        # remember the arguments for when we'll need them
        self._dmd_operator_kwargs = {
            "svd_rank": svd_rank,
            "svd_rank_omega": svd_rank_omega,
            "tlsq_rank": tlsq_rank,
        }

        self._opt = opt
        self._exact = False

        self._B = None
        self._snapshots_holder = None
        self._snapshots_holder_y = None
        self._controlin = None
        self._control_mask = None
        self._control_times = None
        self._state_times = None
        self._state_records = []
        self._control_records = []
        self._paused = False
        self._basis = None
        self._lag = lag
        self._control_time_side = control_time_side
        self._time_tolerance = time_tolerance
        self._drop_missing = drop_missing

        self._modes_activation_bitmask_proxy = None

    @property
    def svd_rank_omega(self):
        return self.operator._svd_rank_omega

    @property
    def B(self):
        """
        Get the operator B.

        :return: the operator B.
        :rtype: numpy.ndarray
        """
        return self._B

    @property
    def basis(self):
        """
        Get the basis used to reduce the linear operator to the low dimensional
        space.

        :return: the matrix which columns are the basis vectors.
        :rtype: numpy.ndarray
        """
        return self._basis

    @property
    def control_input(self):
        """Aligned control input used by the most recent fit or replay."""
        return self._controlin

    @property
    def aligned_controls(self):
        """Alias for :attr:`control_input`."""
        return self._controlin

    @property
    def control_times(self):
        """Logical time of every aligned control column."""
        return self._control_times

    @property
    def state_times(self):
        """Logical time of every state observation."""
        return self._state_times

    @property
    def control_mask(self):
        """Boolean mask, ``False`` for a missing control record."""
        return self._control_mask

    @property
    def valid_control_mask(self):
        return self._control_mask

    @property
    def missing_control_mask(self):
        if self._control_mask is None:
            return None
        return ~self._control_mask

    @property
    def missing_controls(self):
        return self.missing_control_mask

    @property
    def has_missing_controls(self):
        return bool(
            self._control_mask is not None
            and np.any(~self._control_mask)
        )

    @staticmethod
    def _uniform_time_dictionary(times, n_samples):
        try:
            numeric = np.asarray(times, dtype=float)
        except (TypeError, ValueError):
            return {"t0": 0, "tend": n_samples - 1, "dt": 1}
        if numeric.shape != (n_samples,):
            return {"t0": 0, "tend": n_samples - 1, "dt": 1}
        differences = np.diff(numeric)
        if differences.size == 0:
            return {"t0": 0, "tend": n_samples - 1, "dt": 1}
        dt = differences[0]
        if not np.allclose(differences, dt):
            return {"t0": 0, "tend": n_samples - 1, "dt": 1}
        return {"t0": numeric[0], "tend": numeric[-1], "dt": dt}

    def _normalise_states(self, X, state_times):
        times, values, is_stream = _parse_state_records(X)
        if is_stream:
            timeline, duplicates = _records_to_timeline(
                list(zip(times, np.asarray(values).T))
            )
            times = [time for time, _ in timeline]
            values = _stack_records(timeline)
        else:
            values = np.asarray(values)
            if state_times is None:
                times = list(range(values.shape[1]))
                duplicates = 0
            else:
                if len(state_times) != values.shape[1]:
                    raise ValueError(
                        "The number of state times and state columns must match."
                    )
                if _strictly_increasing(state_times):
                    times = list(state_times)
                    duplicates = 0
                else:
                    timeline, duplicates = _records_to_timeline(
                        list(zip(state_times, values.T))
                    )
                    times = [time for time, _ in timeline]
                    values = _stack_records(timeline)
        return times, values, duplicates

    def _normalise_controls(self, I, control_times):
        times, values, is_stream = _parse_control_records(I)
        if is_stream:
            timeline, duplicates = _records_to_timeline(
                list(zip(times, np.asarray(values).T))
            )
            times = [time for time, _ in timeline]
            values = _stack_records(timeline)
        else:
            values = np.asarray(values)
            if np.asarray(values).ndim == 1:
                values = values.reshape(1, -1)
            if control_times is None:
                times = None
                duplicates = 0
            else:
                if len(control_times) == values.shape[1]:
                    pass
                elif len(control_times) == values.shape[0]:
                    values = values.T
                else:
                    raise ValueError(
                        "The number of control times and control columns "
                        "must match."
                    )
                if _strictly_increasing(control_times):
                    times = list(control_times)
                    duplicates = 0
                else:
                    timeline, duplicates = _records_to_timeline(
                        list(zip(control_times, values.T))
                    )
                    times = [time for time, _ in timeline]
                    values = _stack_records(timeline)
        return times, values, duplicates

    def _replay_controls(self, control_input, control_times):
        needed = self.dynamics.shape[-1] - self._lag
        if control_input is None:
            controlin = self._controlin
            if controlin is None:
                raise RuntimeError("No control input is available for replay.")
            controlin = np.array(controlin, copy=True)
        else:
            times, values, is_stream = _parse_control_records(control_input)
            values = np.asarray(values)
            if values.ndim == 1:
                values = values.reshape(1, -1)
            if values.shape[1] != needed and values.shape[0] == needed:
                values = values.T
            has_times = is_stream or control_times is not None
            if has_times:
                if times is None:
                    times = control_times
                elif control_times is not None:
                    if len(control_times) != len(times):
                        raise ValueError(
                            "The number of control times and records must "
                            "match."
                        )
                    times = control_times
                state_times = (
                    self._state_times
                    if self._state_times is not None
                    else list(range(self.snapshots.shape[1]))
                )
                if len(times) == values.shape[0]:
                    values = values.T
                aligned = align_control_inputs(
                    state_times,
                    times,
                    values,
                    lag=self._lag,
                    side=self._control_time_side,
                    time_tolerance=self._time_tolerance,
                )
                controlin = aligned.filled(0.0)[:, :needed]
            else:
                if values.shape[1] == self.snapshots.shape[1]:
                    side = self._control_time_side
                    if side == "auto":
                        side = "start"
                    if side in ("start", "source", "left", "previous", "pre"):
                        controlin = values[:, :needed]
                    else:
                        controlin = values[:, self._lag :]
                else:
                    controlin = values
        if controlin.shape[-1] != needed:
            raise RuntimeError(
                "The number of control inputs and the number of snapshots to "
                "reconstruct has to be the same"
            )
        controlin = np.asarray(controlin, dtype=float)
        return np.nan_to_num(controlin, nan=0.0)

    def reconstructed_data(self, control_input=None, control_times=None):
        """
        Return the reconstructed data, computed using the `control_input`
        argument. If the `control_input` is not passed, the original input (in
        the `fit` method) is used. The input dimension has to be consistent
        with the dynamics.

        :param numpy.ndarray control_input: the input control matrix.
        :return: the matrix that contains the reconstructed snapshots.
        :rtype: numpy.ndarray
        """
        controlin = self._replay_controls(control_input, control_times)

        eigs = np.power(
            self.eigs, self.dmd_time["dt"] // self.original_time["dt"]
        )

        pinv_modes = np.linalg.pinv(self.modes)
        data = [self.snapshots[:, i] for i in range(self._lag)]
        expected_shape = data[0].shape

        for i, u in enumerate(controlin.T):
            arr = np.linalg.multi_dot(
                [self.modes, np.diag(eigs), pinv_modes, data[i]]
            ) + self._B.dot(u)
            if arr.shape != expected_shape:
                raise ValueError(
                    f"Invalid shape: expected {expected_shape}, got {arr.shape}"
                )
            data.append(arr)

        data = np.array(data).T
        return data

    def one_step(self, state, control_input):
        """Advance one state by one logical DMDc step."""
        if not self.fitted:
            raise RuntimeError("This DMDc instance has not been fitted.")
        eigs = np.power(
            self.eigs, self.dmd_time["dt"] // self.original_time["dt"]
        )
        pinv_modes = np.linalg.pinv(self.modes)
        control = np.asarray(control_input)
        if control.ndim == 0:
            control = control.reshape(1)
        elif control.ndim > 1:
            control = control.reshape(-1)
        return np.linalg.multi_dot(
            [self.modes, np.diag(eigs), pinv_modes, np.asarray(state)]
        ) + self._B.dot(control)

    def predict(
        self,
        x0=None,
        control_input=None,
        control_times=None,
        steps=None,
        return_all=False,
    ):
        """Predict future states by applying controls at logical steps."""
        if not self.fitted:
            raise RuntimeError("This DMDc instance has not been fitted.")
        if x0 is None:
            x0 = self.snapshots[:, -1]
        if control_input is None:
            if steps is None:
                steps = 1
            controls = np.zeros((self._B.shape[1], steps))
        else:
            times, values, is_stream = _parse_control_records(control_input)
            values = np.asarray(values)
            if values.ndim == 1:
                values = values.reshape(1, -1)
            if is_stream or control_times is not None:
                if times is not None and len(times) == values.shape[0]:
                    values = values.T
                order = np.argsort(
                    times if is_stream and times is not None else control_times
                )
                values = values[:, order]
            if values.shape[1] != values.shape[0] and values.shape[0] > values.shape[1]:
                values = values.T
            controls = values
            if steps is not None:
                controls = controls[:, :steps]
            else:
                steps = controls.shape[1]
        states = [np.asarray(x0)]
        current = np.asarray(x0)
        for index in range(steps):
            current = self.one_step(current, controls[:, index])
            states.append(current)
        if return_all:
            return np.asarray(states).T
        return current

    def replay(self, control_input=None, control_times=None):
        """Replay the stored state trajectory using logical control times."""
        return self.reconstructed_data(control_input, control_times)

    def add_state(self, time, state=_MISSING):
        """Buffer a state observation owned by ``time``."""
        if state is _MISSING:
            if isinstance(time, dict):
                if (
                    _object_field(time, _TIME_KEYS) is not _MISSING
                    and _object_field(time, _STATE_KEYS) is not _MISSING
                ):
                    key = _object_field(time, _TIME_KEYS)
                    value = _object_field(time, _STATE_KEYS)
                    self.add_state(key, value)
                    return self
                for key, value in time.items():
                    self.add_state(key, value)
                return self
            if _is_named_record(time):
                key = _object_field(time, _TIME_KEYS)
                value = _object_field(time, _STATE_KEYS)
                return self.add_state(key, value)
            if isinstance(time, (list, tuple)) and len(time) == 2:
                return self.add_state(time[0], time[1])
            raise ValueError("A state record needs a time and a state value.")
        self._state_records.append((_time_key(time), _compact_value(state)))
        return self

    def add_control(self, time, control=_MISSING):
        """Buffer a control record owned by ``time``."""
        if control is _MISSING:
            if isinstance(time, dict):
                if (
                    _object_field(time, _TIME_KEYS) is not _MISSING
                    and _object_field(time, _CONTROL_KEYS) is not _MISSING
                ):
                    key = _object_field(time, _TIME_KEYS)
                    value = _object_field(time, _CONTROL_KEYS)
                    self.add_control(key, value)
                    return self
                for key, value in time.items():
                    self.add_control(key, value)
                return self
            if _is_named_record(time):
                key = _object_field(time, _TIME_KEYS)
                value = _object_field(time, _CONTROL_KEYS)
                return self.add_control(key, value)
            if isinstance(time, (list, tuple)) and len(time) == 2:
                return self.add_control(time[0], time[1])
            raise ValueError(
                "A control record needs a time and a control value."
            )
        self._control_records.append((_time_key(time), _compact_value(control)))
        return self

    def add_states(self, times, states=None):
        """Buffer several state observations."""
        if states is None:
            records = times
            if isinstance(records, dict):
                for key, value in records.items():
                    self.add_state(key, value)
                return self
            parsed_times, values, is_stream = _parse_state_records(records)
            if not is_stream:
                for column in range(values.shape[1]):
                    self.add_state(column, values[:, column])
                return self
            for key, value in zip(parsed_times, np.asarray(values).T):
                self.add_state(key, value)
            return self
        values = np.asarray(states)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if len(times) == values.shape[1]:
            for key, value in zip(times, values.T):
                self.add_state(key, value)
        elif len(times) == values.shape[0]:
            for key, value in zip(times, values):
                self.add_state(key, value)
        else:
            raise ValueError(
                "The number of state times and state columns must match."
            )
        return self

    def add_controls(self, times, controls=None):
        """Buffer several control records."""
        if controls is None:
            records = times
            if isinstance(records, dict):
                for key, value in records.items():
                    self.add_control(key, value)
                return self
            parsed_times, values, is_stream = _parse_control_records(records)
            if not is_stream:
                for column in range(values.shape[1]):
                    self.add_control(column, values[:, column])
                return self
            for key, value in zip(parsed_times, np.asarray(values).T):
                self.add_control(key, value)
            return self
        values = np.asarray(controls)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if len(times) == values.shape[1]:
            for key, value in zip(times, values.T):
                self.add_control(key, value)
        elif len(times) == values.shape[0]:
            for key, value in zip(times, values):
                self.add_control(key, value)
        else:
            raise ValueError(
                "The number of control times and control columns must match."
            )
        return self

    def add(self, time=None, state=_MISSING, control=_MISSING, **kwargs):
        """Add one event, or a state and control owned by the same time."""
        state = kwargs.pop("x", state)
        control = kwargs.pop("u", control)
        if kwargs:
            raise TypeError(f"Unexpected arguments: {sorted(kwargs)}")
        if time is None:
            raise ValueError("An event needs a logical time.")
        if isinstance(time, dict) or _is_named_record(time):
            event_time = _object_field(time, _TIME_KEYS)
            event_state = _object_field(time, _STATE_KEYS)
            event_control = _object_field(time, _CONTROL_KEYS)
            if event_state is not _MISSING:
                self.add_state(event_time, event_state)
            if event_control is not _MISSING:
                self.add_control(event_time, event_control)
            return self
        if state is not _MISSING:
            self.add_state(time, state)
        if control is not _MISSING:
            self.add_control(time, control)
        return self

    observe = add_state
    append_state = add_state
    push_state = add_state
    update_state = add_state
    state = add_state
    command = add_control
    append_control = add_control
    push_control = add_control
    update_control = add_control
    control = add_control
    ingest = add
    append = add
    feed = add
    record = add

    def update(self, *args, **kwargs):
        """Accept either an event or a bulk state/control pair."""
        if "state" in kwargs or "control" in kwargs or "x" in kwargs or "u" in kwargs:
            return self.add(*args, **kwargs)
        if len(args) == 1:
            return self.add(args[0])
        if len(args) == 3 and _is_time_like(args[0]):
            return self.add(args[0], state=args[1], control=args[2])
        if len(args) == 2 and not _is_time_like(args[0]):
            return self.fit(args[0], args[1], **kwargs)
        return self.add(*args, **kwargs)

    def pause(self):
        """Pause consumption without dropping already buffered records."""
        self._paused = True
        return self

    def resume(self, checkpoint=None):
        """Resume consumption after a pause."""
        if checkpoint is not None:
            self.restore(checkpoint)
        self._paused = False
        return self

    @property
    def paused(self):
        return self._paused

    def checkpoint(self):
        """Return a restartable, value-owning copy of buffered events."""
        return {
            "states": [
                (time, np.array(value, copy=True))
                for time, value in self._state_records
            ],
            "controls": [
                (time, np.array(value, copy=True))
                for time, value in self._control_records
            ],
            "paused": self._paused,
        }

    def restore(self, checkpoint):
        """Restore buffered events from :meth:`checkpoint`."""
        self._state_records = [
            (time, _compact_value(value))
            for time, value in checkpoint.get("states", [])
        ]
        self._control_records = [
            (time, _compact_value(value))
            for time, value in checkpoint.get("controls", [])
        ]
        self._paused = bool(checkpoint.get("paused", False))
        self._reset_model()
        return self

    def _reset_model(self):
        self._Atilde = None
        self._B = None
        self._basis = None
        self._b = None
        self._snapshots_holder = None
        self._snapshots_holder_y = None
        self._controlin = None
        self._control_mask = None
        self._control_times = None
        self._state_times = None
        self._modes_activation_bitmask_proxy = None

    def reset_events(self):
        """Discard buffered events and any fitted model."""
        self._state_records = []
        self._control_records = []
        self._reset_model()
        return self

    def fit(self, X=None, I=None, B=None, *fit_args, **kwargs):
        """
        Compute the Dynamic Modes Decomposition with control given the original
        snapshots and the control input data. The matrix `B` that controls how
        the control input influences the system evolution can be provided by
        the user; otherwise, it is computed by the algorithm.

        :param X: the input snapshots.
        :type X: numpy.ndarray or iterable
        :param I: the control input.
        :type I: numpy.ndarray or iterable
        :param numpy.ndarray B: matrix that controls the control input
            influences the system evolution.
        :type B: numpy.ndarray or iterable
        """
        if X is None:
            X = kwargs.pop(
                "states",
                kwargs.pop(
                    "state_records",
                    kwargs.pop(
                        "observations", kwargs.pop("snapshots", None)
                    ),
                ),
            )
        if I is None:
            I = kwargs.pop(
                "controls",
                kwargs.pop(
                    "control_records",
                    kwargs.pop(
                        "control_input",
                        kwargs.pop("U", kwargs.pop("inputs", None)),
                    ),
                ),
            )
        state_times = kwargs.pop(
            "state_times",
            kwargs.pop(
                "state_time",
                kwargs.pop(
                    "sample_times",
                    kwargs.pop(
                        "observation_times",
                        kwargs.pop(
                            "timestamps",
                            kwargs.pop(
                                "logical_times",
                                kwargs.pop(
                                    "times",
                                    kwargs.pop("time", kwargs.pop("t", None)),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )
        control_times = kwargs.pop(
            "control_times",
            kwargs.pop(
                "control_time",
                kwargs.pop(
                    "u_times",
                    kwargs.pop(
                        "input_times",
                        kwargs.pop(
                            "command_times",
                            kwargs.pop("control_timestamps", None),
                        ),
                    ),
                ),
            ),
        )
        side = kwargs.pop(
            "control_time_side", kwargs.pop("control_side", self._control_time_side)
        )
        tolerance = kwargs.pop("time_tolerance", self._time_tolerance)
        transition_mask = kwargs.pop(
            "transition_mask", kwargs.pop("valid_transitions", None)
        )
        drop_missing = kwargs.pop("drop_missing", self._drop_missing)
        if kwargs:
            raise TypeError(f"Unexpected arguments: {sorted(kwargs)}")
        if fit_args:
            if state_times is None:
                state_times = fit_args[0]
            if len(fit_args) > 1 and control_times is None:
                control_times = fit_args[1]
            if len(fit_args) > 2:
                raise TypeError("Too many positional time arguments.")

        if X is None:
            if not self._state_records:
                raise ValueError("No state records have been buffered.")
            X = list(self._state_records)
            if I is None and self._control_records:
                I = list(self._control_records)
        elif (
            I is None
            and isinstance(X, (tuple, list))
            and len(X) == 2
            and not _looks_like_snapshot_rows(X)
            and isinstance(X[0], (dict, list, tuple, np.ndarray))
            and isinstance(X[1], (dict, list, tuple, np.ndarray))
            and not np.isscalar(X[0])
        ):
            X, I = X

        times, states, _ = self._normalise_states(X, state_times)
        n_samples = states.shape[1]
        if self._lag < 1:
            raise ValueError("Time lag must be positive.")
        if n_samples <= self._lag:
            raise ValueError("At least two snapshots are required.")

        if side == "auto":
            if I is None or control_times is None or len(control_times) == 0:
                side = "start"
            else:
                first = _time_key(control_times[0])
                last = _time_key(control_times[-1])
                if first == _time_key(times[0]) and last == _time_key(
                    times[n_samples - self._lag - 1]
                ):
                    side = "start"
                elif first == _time_key(times[self._lag]) and last == _time_key(
                    times[-1]
                ):
                    side = "end"
                else:
                    side = _detect_control_side(times, control_times, self._lag)
        target_times = _transition_times(times, self._lag, side)
        needed = len(target_times)

        if I is None:
            if B is None:
                raise ValueError(
                    "A control input is required when B is not provided."
                )
            controlin = np.zeros((B.shape[1], needed))
            mask = np.ones(needed, dtype=bool)
            aligned_control_times = target_times
        else:
            parsed_times, controls, _ = self._normalise_controls(
                I, control_times
            )
            controls = np.asarray(controls)
            if parsed_times is None:
                if controls.shape[1] == n_samples:
                    if side in ("start", "source", "left", "previous", "pre"):
                        controls = controls[:, :needed]
                        parsed_times = target_times
                    else:
                        controls = controls[:, self._lag :]
                        parsed_times = target_times
                elif controls.shape[1] == needed:
                    parsed_times = target_times
                else:
                    raise RuntimeError(
                        "The number of control inputs and the number of "
                        "snapshots to fit has to be the same"
                    )
            if len(parsed_times) == needed and np.array_equal(
                np.asarray(parsed_times), np.asarray(target_times)
            ):
                controlin = controls
                if controlin.dtype.kind in "fc":
                    mask = ~np.any(np.isnan(controlin), axis=0)
                else:
                    mask = np.asarray(
                        [not _is_missing(column) for column in controlin.T],
                        dtype=bool,
                    )
                aligned_control_times = target_times
            else:
                aligned = align_control_inputs(
                    times,
                    parsed_times,
                    controls,
                    lag=self._lag,
                    side=side,
                    time_tolerance=tolerance,
                )
                controlin = aligned.values
                mask = aligned.mask
                aligned_control_times = aligned.times

        if transition_mask is not None:
            transition_mask = np.asarray(transition_mask, dtype=bool)
            if transition_mask.shape != (needed,):
                raise ValueError(
                    "transition_mask must have one entry per transition."
                )
            mask = mask & transition_mask

        if drop_missing and not np.any(mask):
            raise ValueError("No valid control input is available for fitting.")

        self._reset_model()
        self._snapshots_holder = Snapshots(states)
        self._state_times = np.asarray(times)
        self._control_times = np.asarray(aligned_control_times)
        self._control_mask = mask
        self._controlin = controlin
        self._control_time_side = side
        self._time_tolerance = tolerance
        self._drop_missing = drop_missing

        X = self.snapshots[:, : -self._lag]
        Y = self.snapshots[:, self._lag :]
        if drop_missing:
            X_fit = X[:, mask]
            Y_fit = Y[:, mask]
            U_fit = controlin[:, mask]
        else:
            X_fit = X
            Y_fit = Y
            U_fit = np.nan_to_num(controlin, nan=0.0)

        time_dictionary = self._uniform_time_dictionary(self._state_times, n_samples)
        self._set_initial_time_dictionary(time_dictionary)

        if B is None:
            self._Atilde = DMDBUnknownOperator(**self._dmd_operator_kwargs)
            self._basis, self._B = self.operator.compute_operator(
                X_fit, Y_fit, U_fit
            )
        else:
            self._Atilde = DMDBKnownOperator(**self._dmd_operator_kwargs)
            U, _, _ = self.operator.compute_operator(X_fit, Y_fit, B, U_fit)

            self._basis = U
            self._B = B

        self._b = self._compute_amplitudes()

        return self

    fit_events = fit
    fit_records = fit
    fit_stream = fit


class DMDcStream:
    """Event-driven DMDc whose inputs are owned by logical time.

    State observations and control commands may be delivered separately, in
    any order, more than once, or with gaps. :meth:`fit` sorts both streams by
    their logical times, attaches each control to the transition that starts
    (or ends) at that time, and fits the same :class:`DMDc` operator that the
    aligned offline path uses. A missing control is kept as ``NaN`` with a
    ``False`` entry in :attr:`control_mask`; an explicit zero is kept as
    ``0.0`` with a ``True`` entry.

    :param svd_rank: DMDc rank parameter.
    :param tlsq_rank: DMDc total-least-squares rank.
    :param opt: DMDc amplitude option.
    :param svd_rank_omega: DMDc augmented rank parameter.
    :param lag: DMDc transition lag.
    :param B: optional known control matrix.
    :param control_time_side: ``"start"``, ``"end"``, or ``"auto"``.
    :param time_tolerance: absolute tolerance for matching floating times.
    :param drop_missing: exclude transitions whose control is missing.
    """

    def __init__(
        self,
        svd_rank=0,
        tlsq_rank=0,
        opt=False,
        svd_rank_omega=-1,
        lag=1,
        B=None,
        control_time_side="auto",
        time_tolerance=1e-12,
        drop_missing=True,
        model=None,
        **kwargs,
    ):
        if kwargs:
            raise TypeError(f"Unexpected arguments: {sorted(kwargs)}")
        self._params = {
            "svd_rank": svd_rank,
            "tlsq_rank": tlsq_rank,
            "opt": opt,
            "svd_rank_omega": svd_rank_omega,
            "lag": lag,
            "control_time_side": control_time_side,
            "time_tolerance": time_tolerance,
            "drop_missing": drop_missing,
        }
        self._known_B = B
        self._model = model
        self._state_records = _StreamBuffer()
        self._control_records = _StreamBuffer()
        self._paused = False
        self._duplicate_states = 0
        self._duplicate_controls = 0

    def _new_model(self):
        return DMDc(**self._params)

    def _ensure_fitted(self):
        if self._model is None or not self._model.fitted:
            self.fit()
        return self._model

    @property
    def model(self):
        return self._model

    @property
    def fitted(self):
        return bool(self._model is not None and self._model.fitted)

    @property
    def paused(self):
        return self._paused

    @property
    def n_states(self):
        return len(self._state_records)

    @property
    def n_controls(self):
        return len(self._control_records)

    state_count = n_states
    control_count = n_controls

    @property
    def unique_state_count(self):
        return len(set(self._state_records.times)) + len(
            self._state_records.pending
        )

    @property
    def unique_control_count(self):
        return len(set(self._control_records.times)) + len(
            self._control_records.pending
        )

    @property
    def state_progress(self):
        if len(self._state_records) == 0:
            return 0
        return len(set(self._state_records.times)) + len(
            self._state_records.pending
        )

    @property
    def progress(self):
        return self.state_progress

    @property
    def last_state_time(self):
        if len(self._state_records) == 0:
            return None
        pending = [time for time, _ in self._state_records.pending]
        return max(self._state_records.times + pending)

    @property
    def last_control_time(self):
        if len(self._control_records) == 0:
            return None
        pending = [time for time, _ in self._control_records.pending]
        return max(self._control_records.times + pending)

    @property
    def duplicate_state_count(self):
        return self._duplicate_states

    @property
    def duplicate_control_count(self):
        return self._duplicate_controls

    def _records(self):
        state_times, _, state_duplicates = self._state_records.arrays()
        control_times, _, control_duplicates = self._control_records.arrays()
        self._duplicate_states = state_duplicates
        self._duplicate_controls = control_duplicates
        return state_times, control_times

    @property
    def state_times(self):
        if self._model is not None and self._model.state_times is not None:
            return self._model.state_times
        return self._state_records.arrays()[0]

    @property
    def control_times(self):
        if self._model is not None and self._model.control_times is not None:
            return self._model.control_times
        states, controls = self._records()
        if len(states) == 0:
            return np.asarray([])
        state_times = list(states)
        control_times = list(controls)
        try:
            side = self._params["control_time_side"]
            if side == "auto":
                side = _detect_control_side(
                    state_times, control_times, self._params["lag"]
                )
            return _transition_times(state_times, self._params["lag"], side)
        except ValueError:
            return np.asarray([])

    @property
    def control_input(self):
        return self._ensure_fitted().control_input

    @property
    def aligned_controls(self):
        return self.control_input

    @property
    def control_mask(self):
        return self._ensure_fitted().control_mask

    @property
    def valid_control_mask(self):
        return self.control_mask

    @property
    def missing_control_mask(self):
        model = self._ensure_fitted()
        return model.missing_control_mask

    @property
    def missing_controls(self):
        return self.missing_control_mask

    @property
    def has_missing_controls(self):
        return self._ensure_fitted().has_missing_controls

    def add_state(self, time, state=_MISSING):
        if state is _MISSING:
            if isinstance(time, dict):
                if (
                    _object_field(time, _TIME_KEYS) is not _MISSING
                    and _object_field(time, _STATE_KEYS) is not _MISSING
                ):
                    key = _object_field(time, _TIME_KEYS)
                    value = _object_field(time, _STATE_KEYS)
                    self.add_state(key, value)
                    return self
                for key, value in time.items():
                    self.add_state(key, value)
                return self
            if _is_named_record(time):
                key = _object_field(time, _TIME_KEYS)
                value = _object_field(time, _STATE_KEYS)
                self.add_state(key, value)
                return self
            if isinstance(time, (list, tuple)) and len(time) == 2:
                self.add_state(time[0], time[1])
                return self
            raise ValueError("A state record needs a time and a state value.")
        self._state_records.append(_time_key(time), state)
        self._model = None
        return self

    def add_states(self, times, states=None):
        if states is None:
            if isinstance(times, dict):
                for key, value in times.items():
                    self.add_state(key, value)
                return self
            parsed_times, values, is_stream = _parse_state_records(times)
            if not is_stream:
                self._state_records.extend(
                    range(values.shape[1]), values
                )
                self._model = None
                return self
            self._state_records.extend(parsed_times, values)
            self._model = None
            return self
        values = np.asarray(states)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if len(times) == values.shape[1]:
            self._state_records.extend(times, values)
        elif len(times) == values.shape[0]:
            self._state_records.extend(times, values.T)
        else:
            raise ValueError(
                "The number of state times and state columns must match."
            )
        self._model = None
        return self

    def add_control(self, time, control=_MISSING):
        if control is _MISSING:
            if isinstance(time, dict):
                if (
                    _object_field(time, _TIME_KEYS) is not _MISSING
                    and _object_field(time, _CONTROL_KEYS) is not _MISSING
                ):
                    key = _object_field(time, _TIME_KEYS)
                    value = _object_field(time, _CONTROL_KEYS)
                    self.add_control(key, value)
                    return self
                for key, value in time.items():
                    self.add_control(key, value)
                return self
            if _is_named_record(time):
                key = _object_field(time, _TIME_KEYS)
                value = _object_field(time, _CONTROL_KEYS)
                self.add_control(key, value)
                return self
            if isinstance(time, (list, tuple)) and len(time) == 2:
                self.add_control(time[0], time[1])
                return self
            raise ValueError(
                "A control record needs a time and a control value."
            )
        self._control_records.append(_time_key(time), control)
        self._model = None
        return self

    def add_controls(self, times, controls=None):
        if controls is None:
            if isinstance(times, dict):
                for key, value in times.items():
                    self.add_control(key, value)
                return self
            parsed_times, values, is_stream = _parse_control_records(times)
            if not is_stream:
                self._control_records.extend(
                    range(values.shape[1]), values
                )
                self._model = None
                return self
            self._control_records.extend(parsed_times, values)
            self._model = None
            return self
        values = np.asarray(controls)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if len(times) == values.shape[1]:
            self._control_records.extend(times, values)
        elif len(times) == values.shape[0]:
            self._control_records.extend(times, values.T)
        else:
            raise ValueError(
                "The number of control times and control columns must match."
            )
        self._model = None
        return self

    def add(self, *args, **kwargs):
        if len(args) == 1 and not kwargs:
            event = args[0]
            if isinstance(event, dict) or _is_named_record(event):
                time = _object_field(event, _TIME_KEYS)
                state = _object_field(event, _STATE_KEYS)
                control = _object_field(event, _CONTROL_KEYS)
                if state is not _MISSING:
                    self.add_state(time, state)
                if control is not _MISSING:
                    self.add_control(time, control)
                return self
            if isinstance(event, (list, tuple)) and len(event) == 2:
                return self.add(event[0], event[1])
        time = args[0] if args else kwargs.pop("time", None)
        state = kwargs.pop("state", kwargs.pop("x", _MISSING))
        control = kwargs.pop("control", kwargs.pop("u", _MISSING))
        if len(args) > 2:
            raise TypeError("add() accepts an event or time with state/control.")
        if len(args) == 2:
            state = args[1]
        if kwargs:
            raise TypeError(f"Unexpected arguments: {sorted(kwargs)}")
        if time is None:
            raise ValueError("An event needs a logical time.")
        if state is not _MISSING:
            self.add_state(time, state)
        if control is not _MISSING:
            self.add_control(time, control)
        return self

    def update(self, *args, **kwargs):
        if "state" in kwargs or "control" in kwargs or "x" in kwargs or "u" in kwargs:
            return self.add(*args, **kwargs)
        if len(args) == 1:
            return self.add(args[0])
        if len(args) == 3 and _is_time_like(args[0]):
            return self.add(args[0], state=args[1], control=args[2])
        if len(args) == 2 and not _is_time_like(args[0]):
            return self.fit(args[0], args[1], **kwargs)
        return self.add(*args, **kwargs)

    observe = add_state
    append_state = add_state
    push_state = add_state
    update_state = add_state
    state = add_state
    command = add_control
    append_control = add_control
    push_control = add_control
    update_control = add_control
    control = add_control
    ingest = add
    append = add
    feed = add
    record = add

    def fit(
        self,
        X=None,
        I=None,
        B=_MISSING,
        *fit_args,
        **kwargs,
    ):
        """Fit from buffered events, or from supplied bulk data plus events."""
        states = kwargs.pop(
            "states",
            kwargs.pop(
                "state_records",
                kwargs.pop("observations", kwargs.pop("snapshots", None)),
            ),
        )
        controls = kwargs.pop(
            "control_input",
            kwargs.pop(
                "control_records",
                kwargs.pop(
                    "controls", kwargs.pop("U", kwargs.pop("inputs", None))
                ),
            ),
        )
        if states is not None:
            if X is not None:
                raise TypeError("Pass states either as X or states, not both.")
            X = states
        if controls is not None:
            if I is not None:
                raise TypeError("Pass controls either as I or controls, not both.")
            I = controls
        if B is _MISSING:
            B = self._known_B
        else:
            self._known_B = B
        if X is not None:
            state_times = kwargs.pop(
                "state_times",
                kwargs.pop("times", kwargs.pop("time", kwargs.pop("t", None))),
            )
            if state_times is None:
                self.add_states(X)
            else:
                self.add_states(state_times, X)
        if I is not None:
            control_times = kwargs.pop(
                "control_times",
                kwargs.pop(
                    "control_time",
                    kwargs.pop("u_times", kwargs.pop("input_times", None)),
                ),
            )
            if control_times is None:
                self.add_controls(I)
            else:
                self.add_controls(control_times, I)
        if len(self._state_records) == 0:
            raise ValueError("No state records have been buffered.")
        state_times, states, self._duplicate_states = self._state_records.arrays()
        if len(self._control_records):
            (
                control_times,
                controls,
                self._duplicate_controls,
            ) = self._control_records.arrays()
        else:
            control_times = None
            controls = None
        kwargs.setdefault("state_times", state_times)
        if control_times is not None:
            kwargs.setdefault("control_times", control_times)
        self._model = self._new_model()
        self._model.fit(
            states,
            controls,
            B,
            *fit_args,
            **kwargs,
        )
        return self

    train = fit
    commit = fit
    complete = fit
    finalize = fit
    build = fit
    fit_events = fit
    fit_records = fit

    def reconstructed_data(self, control_input=None, control_times=None):
        return self._ensure_fitted().reconstructed_data(
            control_input, control_times
        )

    def replay(self, control_input=None, control_times=None):
        return self.reconstructed_data(control_input, control_times)

    def one_step(self, state, control_input):
        return self._ensure_fitted().one_step(state, control_input)

    def predict(self, *args, **kwargs):
        return self._ensure_fitted().predict(*args, **kwargs)

    def pause(self):
        self._paused = True
        return self

    def resume(self, checkpoint=None):
        if checkpoint is not None:
            self.restore(checkpoint)
        self._paused = False
        return self

    def flush(self):
        """Finalize buffered events into a fitted DMDc model."""
        return self.fit()

    def checkpoint(self):
        return {
            "states": self._state_records.records(),
            "controls": self._control_records.records(),
            "paused": self._paused,
        }

    def restore(self, checkpoint):
        self._state_records = _StreamBuffer()
        for time, value in checkpoint.get("states", []):
            self._state_records.append(time, value)
        self._control_records = _StreamBuffer()
        for time, value in checkpoint.get("controls", []):
            self._control_records.append(time, value)
        self._paused = bool(checkpoint.get("paused", False))
        self._model = None
        return self

    snapshot = checkpoint
    save_state = checkpoint
    load_state = restore
    stop = pause
    start = resume

    def reset(self):
        self._state_records = _StreamBuffer()
        self._control_records = _StreamBuffer()
        self._model = None
        self._paused = False
        self._duplicate_states = 0
        self._duplicate_controls = 0
        return self

    clear = reset
    reset_events = reset

    def save(self, fname):
        with open(fname, "wb") as output:
            pickle.dump(self, output, pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def load(fname):
        with open(fname, "rb") as source:
            return pickle.load(source)

    def __len__(self):
        return self.n_states

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        model = self.__dict__.get("_model")
        if model is not None and hasattr(model, name):
            return getattr(model, name)
        if name in {
            "B",
            "basis",
            "eigs",
            "modes",
            "amplitudes",
            "snapshots",
            "snapshots_shape",
            "operator",
            "dmd_time",
            "original_time",
            "dynamics",
            "reconstructed_data",
        }:
            return getattr(self._ensure_fitted(), name)
        raise AttributeError(name)


StreamingDMDc = DMDcStream
OnlineDMDc = DMDcStream
DMDcOnline = DMDcStream
DMDcStreaming = DMDcStream
EventDMDc = DMDcStream
DMDcEvents = DMDcStream
AlignedDMDc = DMDcStream
DMDcAligned = DMDcStream
DMDcControlStream = DMDcStream
ControlStream = DMDcStream
ControlAligner = DMDcStream
ControlInputAligner = DMDcStream
StreamingControlDMDc = DMDcStream
DMDcEventStream = DMDcStream
EventStreamDMDc = DMDcStream
DMDcRecordStream = DMDcStream
AsyncDMDc = DMDcStream
DMDcAsync = DMDcStream
ControlDMDc = DMDcStream
DMDcControl = DMDcStream

__all__ = [
    "DMDc",
    "DMDcStream",
    "StreamingDMDc",
    "OnlineDMDc",
    "DMDcOnline",
    "DMDcStreaming",
    "EventDMDc",
    "DMDcEvents",
    "DMDcEventStream",
    "EventStreamDMDc",
    "DMDcRecordStream",
    "AsyncDMDc",
    "DMDcAsync",
    "AlignedDMDc",
    "DMDcAligned",
    "DMDcControlStream",
    "StreamingControlDMDc",
    "ControlStream",
    "ControlAligner",
    "ControlInputAligner",
    "ControlDMDc",
    "DMDcControl",
    "AlignedControlInput",
    "align_control_inputs",
    "align_controls",
    "align_control_stream",
    "compose_control_input",
]
