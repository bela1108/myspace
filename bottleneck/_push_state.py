"""Stateful, distance-limited forward filling.

The ordinary :func:`bottleneck.push` is a whole-array operation.  This module
adds a small state object for callers that receive one logical series in
several chunks.  The state keeps one last genuine observation per channel and
its logical position; it never keeps the input chunks or a full history mask.
"""

from __future__ import annotations

from collections.abc import Mapping
import math

import numpy as np

try:
    from . import _push_ext as _native_push
except ImportError:  # pragma: no cover - source tree without a built extension
    _native_push = None

__all__ = [
    "PushResult",
    "PushState",
    "Push",
    "PushAccumulator",
    "PushContext",
    "PushPartitionState",
    "StatefulPush",
    "push_partition",
    "push_partitioned",
    "partition_push",
    "push_stream",
    "push_chunks",
    "push_chunked",
    "push_channels",
    "push_fill",
    "push_state",
    "push_update",
    "push_with_state",
]


def _normalize_n(n):
    if n is None:
        return math.inf
    if isinstance(n, np.generic):
        n = n.item()
    try:
        value = float(n)
    except (TypeError, ValueError) as exc:
        raise TypeError("`n` must be a number or None") from exc
    if math.isnan(value):
        raise ValueError("`n` must not be NaN")
    if value < 0:
        return math.inf
    return value


def _public_n(value):
    if math.isinf(value) or value > np.iinfo(np.int64).max:
        return None
    if float(value).is_integer():
        return int(value)
    return float(value)


def _is_inexact(dtype):
    return np.issubdtype(dtype, np.inexact)


def _missing_value(dtype):
    if np.issubdtype(dtype, np.complexfloating):
        return np.nan + 0j
    if np.issubdtype(dtype, np.floating):
        return np.nan
    return 0


def _missing_mask(a):
    if _is_inexact(a.dtype):
        return np.isnan(a)
    try:
        return np.isnan(a)
    except TypeError:
        return np.zeros(a.shape, dtype=bool)


def _normalize_axis(axis, ndim):
    if isinstance(axis, np.generic):
        axis = axis.item()
    if not isinstance(axis, (int, np.integer)):
        raise TypeError("axis must be an integer")
    axis = int(axis)
    if axis < -ndim or axis >= ndim:
        error = getattr(np, "exceptions", np).AxisError
        raise error(axis, ndim)
    return axis % ndim


class PushResult:
    """Values, validity flags and reuse sources from one push call.

    ``source`` is an absolute position along the pushed axis.  Observed
    positions point at themselves, filled positions point at the genuine
    observation that was reused, and positions that could not be filled use
    ``-1``.  ``observed`` separates fresh data from filled data.
    """

    __slots__ = ("values", "valid", "source", "observed", "age")

    def __init__(self, values, valid, source, observed=None, age=None):
        self.values = values
        self.valid = valid
        self.source = source
        self.observed = observed
        self.age = age

    @property
    def value(self):
        return self.values

    @property
    def y(self):
        return self.values

    @property
    def output(self):
        return self.values

    @property
    def mask(self):
        return self.valid

    @property
    def is_valid(self):
        return self.valid

    @property
    def reuse_source(self):
        return self.source

    @property
    def source_index(self):
        return self.source

    @property
    def origin(self):
        return self.source

    @property
    def is_observed(self):
        return self.observed

    @property
    def new_observation(self):
        return self.observed

    @property
    def is_new(self):
        return self.observed

    @property
    def new(self):
        return self.observed

    @property
    def from_input(self):
        return self.observed

    @property
    def filled(self):
        if self.observed is None:
            return ~self.valid
        return self.valid & ~self.observed

    @property
    def reused(self):
        return self.filled

    def __iter__(self):
        yield self.values
        yield self.valid
        yield self.source

    def __len__(self):
        return 3

    def __getitem__(self, index):
        return (self.values, self.valid, self.source)[index]

    def __array__(self, dtype=None, copy=None):
        array = np.asarray(self.values, dtype=dtype)
        if copy:
            array = array.copy()
        return array

    @property
    def shape(self):
        return self.values.shape

    @property
    def dtype(self):
        return self.values.dtype

    @property
    def ndim(self):
        return self.values.ndim

    @property
    def size(self):
        return self.values.size

    def as_tuple(self):
        """Return ``(values, valid, source)``."""
        return self.values, self.valid, self.source

    def __repr__(self):
        return (
            f"PushResult(values={self.values!r}, valid={self.valid!r}, "
            f"source={self.source!r})"
        )


class PushState:
    """Persistent state for distance-limited forward filling.

    Parameters
    ----------
    n : {int, float, None}, optional
        Maximum distance, in logical positions, from a genuine observation to
        a position that may reuse it.  ``None`` or a negative value means no
        limit.
    axis : int, optional
        Logical time axis.  Later calls must use the same normalized axis.
    """

    _STATE_VERSION = 1

    def __init__(
        self, n=None, axis=-1, *, limit=None, lookback=None, position=0, offset=None
    ):
        if limit is not None:
            n = limit
        if lookback is not None:
            n = lookback
        self._n = _normalize_n(n)
        self.axis = axis
        self.position = 0 if offset is None else int(offset)
        self.position = int(position) if position else self.position
        self._channel_shape = None
        self._dtype = None
        self._last_value = None
        self._last_index = None
        self.calls = 0

    @property
    def n(self):
        return _public_n(self._n)

    @n.setter
    def n(self, value):
        self._n = _normalize_n(value)

    @property
    def limit(self):
        return self.n

    @limit.setter
    def limit(self, value):
        self.n = value

    @property
    def lookback(self):
        return self.n

    @lookback.setter
    def lookback(self, value):
        self.n = value

    @property
    def max_distance(self):
        return self.n

    @max_distance.setter
    def max_distance(self, value):
        self.n = value

    @property
    def max_age(self):
        return self.n

    @max_age.setter
    def max_age(self, value):
        self.n = value

    @property
    def last_value(self):
        if self._last_value is None:
            return None
        if self._last_value.size == 1:
            return self._last_value[0]
        return self._last_value

    @property
    def last_index(self):
        if self._last_index is None:
            return None
        if self._last_index.size == 1:
            return int(self._last_index[0])
        return self._last_index

    @property
    def last_position(self):
        return self.last_index

    @property
    def last(self):
        return self.last_value

    @property
    def index(self):
        return self.last_index

    @property
    def source(self):
        return self.last_index

    @property
    def offset(self):
        return self.position

    @offset.setter
    def offset(self, value):
        self.position = int(value)

    @property
    def logical_position(self):
        return self.position

    @property
    def global_position(self):
        return self.position

    @property
    def next_position(self):
        return self.position

    @property
    def dtype(self):
        return self._dtype

    def reset(self):
        """Clear all observations while retaining the configured channels."""
        self.position = 0
        self.calls = 0
        if self._last_index is not None:
            self._last_index.fill(-1)
        if self._last_value is not None:
            self._last_value.fill(_missing_value(self._last_value.dtype))

    def copy(self):
        other = type(self)(self.n, self.axis)
        other.position = self.position
        other._channel_shape = self._channel_shape
        other._dtype = self._dtype
        other.calls = self.calls
        if self._last_value is not None:
            other._last_value = self._last_value.copy()
            other._last_index = self._last_index.copy()
        return other

    clone = copy

    def clear(self):
        self.reset()
        return self

    def state_dict(self):
        return {
            "version": self._STATE_VERSION,
            "n": self.n,
            "axis": self.axis,
            "position": int(self.position),
            "channel_shape": None if self._channel_shape is None else tuple(self._channel_shape),
            "dtype": None if self._dtype is None else self._dtype.str,
            "last_value": None if self._last_value is None else self._last_value.copy(),
            "last_index": None if self._last_index is None else self._last_index.copy(),
            "calls": self.calls,
        }

    @property
    def state(self):
        return self.state_dict()

    @property
    def snapshot(self):
        return self.state_dict()

    def load_state_dict(self, state):
        other = type(self).from_state(state)
        self._n = other._n
        self.axis = other.axis
        self.position = other.position
        self._channel_shape = other._channel_shape
        self._dtype = other._dtype
        self._last_value = other._last_value
        self._last_index = other._last_index
        self.calls = other.calls
        return self

    @classmethod
    def from_state(cls, state, *, n=None, axis=-1):
        if isinstance(state, cls):
            return state.copy()
        if isinstance(state, Mapping):
            if n is None:
                for key in ("n", "limit", "lookback"):
                    if key in state:
                        n = state[key]
                        break
            if "axis" in state:
                axis = state["axis"]
            last_value = state.get("last_value", state.get("value", state.get("last")))
            last_index = state.get(
                "last_index", state.get("last_position", state.get("index"))
            )
            position = state.get("position", state.get("next_position"))
            channel_shape = state.get("channel_shape", state.get("shape"))
            dtype = state.get("dtype")
        elif isinstance(state, (tuple, list)) and len(state) == 3:
            last_value, last_index, position = state
            channel_shape = None
            dtype = None
        else:
            raise TypeError("state must be a PushState, mapping, or three-item tuple")
        other = cls(n, axis)
        if position is None:
            position = 0
        other.position = int(position)
        if last_index is not None:
            other._last_index = np.asarray(last_index, dtype=np.int64).reshape(-1)
        if last_value is not None:
            other._last_value = np.asarray(last_value).reshape(-1)
        if channel_shape is not None:
            other._channel_shape = tuple(channel_shape)
        if dtype is not None:
            other._dtype = np.dtype(dtype)
        elif other._last_value is not None:
            other._dtype = other._last_value.dtype
        return other

    def __getstate__(self):
        return self.state_dict()

    def __setstate__(self, state):
        self.load_state_dict(state)

    def __repr__(self):
        return (
            f"PushState(n={self.n!r}, axis={self.axis!r}, "
            f"position={self.position!r}, channels={self._channel_shape!r})"
        )

    def __iter__(self):
        yield self.last_value
        yield self.last_index
        yield self.position

    def __len__(self):
        return 3

    def __getitem__(self, index):
        return (self.last_value, self.last_index, self.position)[index]

    def _initialize(self, channel_shape, dtype):
        dtype = np.dtype(dtype)
        if self._channel_shape is None:
            self._channel_shape = tuple(channel_shape)
        elif tuple(channel_shape) != self._channel_shape:
            raise ValueError(
                f"channel shape changed from {self._channel_shape} to {tuple(channel_shape)}"
            )
        channels = int(np.prod(channel_shape, dtype=np.int64)) if channel_shape else 1
        if self._dtype is None:
            self._dtype = dtype
        if self._last_index is None:
            self._last_index = np.full(channels, -1, dtype=np.int64)
        elif self._last_index.size != channels:
            raise ValueError("state channel count does not match the input")
        if self._last_value is None:
            value_dtype = dtype if _is_inexact(dtype) else np.dtype(np.float64)
            self._last_value = np.full(channels, _missing_value(value_dtype), dtype=value_dtype)
        return channels

    def _prepare(self, a, axis):
        arr = np.asarray(a)
        if (
            arr.ndim == 1
            and arr.size == 0
            and self._channel_shape not in (None, ())
        ):
            requested_axis = self.axis if axis is None else axis
            ndim = len(self._channel_shape) + 1
            if _normalize_axis(requested_axis, ndim) == 0:
                arr = np.empty((0,) + self._channel_shape, dtype=arr.dtype)
            else:
                arr = np.empty(self._channel_shape + (0,), dtype=arr.dtype)
        scalar = arr.ndim == 0
        if scalar:
            arr = arr.reshape(1)
            axis = 0
        else:
            axis = _normalize_axis(axis, arr.ndim)
        if self.axis != axis:
            if self._channel_shape is None:
                self.axis = axis
            else:
                previous = _normalize_axis(self.axis, arr.ndim)
                if previous != axis:
                    raise ValueError(f"axis changed from {self.axis} to {axis}")
        moved = np.moveaxis(arr, axis, -1)
        channel_shape = moved.shape[:-1]
        channels = self._initialize(channel_shape, arr.dtype)
        flat = np.reshape(moved, (channels, moved.shape[-1]))
        return arr, scalar, axis, moved, flat

    def _native_chunk(self, flat, position, return_info):
        if _native_push is None or flat.size == 0:
            return None
        dtype = flat.dtype
        if dtype == np.dtype(np.float64):
            expected = np.dtype(np.float64)
        elif dtype == np.dtype(np.float32):
            expected = np.dtype(np.float32)
        elif dtype in (np.dtype(np.int64), np.dtype(np.int32)):
            expected = np.dtype(np.float64)
        else:
            return None
        if self._last_value.dtype != expected:
            return None
        if not self._last_value.flags.c_contiguous or not self._last_index.flags.c_contiguous:
            return None
        if not flat.flags.c_contiguous:
            flat = np.ascontiguousarray(flat)
        return _native_push.push_state_chunk(
            flat,
            float(self._n),
            self._last_value,
            self._last_index,
            int(position),
            bool(return_info),
        )

    def push(
        self,
        a,
        n=None,
        axis=None,
        *,
        return_info=False,
        out=None,
        valid_out=None,
        source_out=None,
        observed_out=None,
        age_out=None,
        **kwargs,
    ):
        """Push one chunk and update this state in place.

        Empty chunks leave the logical position unchanged.  A chunk with no
        observation still advances time, so an old observation keeps its
        original age.  The state itself retains only one observation per
        channel and evicts observations that have become too old to reuse.
        """
        if "limit" in kwargs:
            n = kwargs.pop("limit")
        if "lookback" in kwargs:
            n = kwargs.pop("lookback")
        for key in (
            "return_markers",
            "return_valid",
            "return_mask",
            "return_source",
            "return_sources",
            "return_observed",
            "return_age",
            "with_info",
            "with_source",
        ):
            if key in kwargs:
                value = bool(kwargs.pop(key))
                if value:
                    return_info = True
        if kwargs:
            key = next(iter(kwargs))
            raise TypeError(f"push() got an unexpected keyword argument {key!r}")
        if any(
            item is not None
            for item in (valid_out, source_out, observed_out, age_out)
        ):
            return_info = True
        if n is not None:
            self._n = _normalize_n(n)
        if axis is None:
            axis = self.axis
        arr, scalar, axis, moved, flat = self._prepare(a, axis)
        channels, length = flat.shape
        if length == 0:
            result = self._empty_result(moved, scalar, return_info)
            if not scalar:
                result.values = np.moveaxis(result.values, -1, axis)
                if return_info:
                    result.valid = np.moveaxis(result.valid, -1, axis)
                    result.source = np.moveaxis(result.source, -1, axis)
                    result.observed = np.moveaxis(result.observed, -1, axis)
                    result.age = np.moveaxis(result.age, -1, axis)
            if return_info:
                return result
            return result.values

        base = self.position
        native = self._native_chunk(flat, base, return_info)
        if native is not None:
            if return_info:
                (
                    values_flat,
                    valid_flat,
                    source_flat,
                    observed_flat,
                    age_flat,
                    next_position,
                ) = native
            else:
                values_flat, next_position = native
            self.position = int(next_position)
            self.calls += 1
        else:
            positions = base + np.arange(length, dtype=np.int64)
            observed = ~_missing_mask(flat)
            index = np.arange(length, dtype=np.int64)
            candidate = np.where(observed, index, -1)
            latest = np.maximum.accumulate(candidate, axis=1)

            state_index = self._last_index
            state_value = self._last_value
            has_local = latest >= 0
            source_abs = np.where(has_local, base + latest, state_index[:, None])
            distance = positions[None, :] - source_abs
            usable = (source_abs >= 0) & (distance <= self._n)

            local_source = np.maximum(latest, 0)
            local_value = np.take_along_axis(flat, local_source, axis=1)
            source_value = np.where(has_local, local_value, state_value[:, None])
            missing = _missing_value(arr.dtype)
            values_flat = np.where(observed, flat, np.where(usable, source_value, missing))
            values_flat = np.asarray(values_flat, dtype=arr.dtype)

            if return_info:
                valid_flat = usable.copy()
                source_flat = np.where(usable, source_abs, -1).astype(np.int64, copy=False)
                age_flat = np.where(usable, distance, -1).astype(np.int64, copy=False)
                observed_flat = observed.copy()

            last_local = latest[:, -1]
            has_new = last_local >= 0
            if np.any(has_new):
                new_positions = base + last_local[has_new]
                new_values = np.take_along_axis(
                    flat, np.maximum(last_local, 0)[:, None], axis=1
                )[:, 0]
                self._last_index[has_new] = new_positions
                self._last_value[has_new] = new_values[has_new].astype(
                    self._last_value.dtype, copy=False
                )

            self.position = base + length
            self.calls += 1
            if not math.isinf(self._n):
                keep = (self._last_index >= 0) & (
                    self.position - self._last_index <= self._n
                )
                self._last_index[~keep] = -1
                self._last_value[~keep] = _missing_value(self._last_value.dtype)

        values = values_flat.reshape(moved.shape)
        if return_info:
            valid = valid_flat.reshape(moved.shape)
            source = source_flat.reshape(moved.shape)
            observed_shape = observed_flat.reshape(moved.shape)
            age = age_flat.reshape(moved.shape)
        values = np.moveaxis(values, -1, axis)
        if scalar:
            values = values.reshape(())
        if out is not None:
            np.copyto(np.asarray(out), values, casting="same_kind")
            values = np.asarray(out)
        if not return_info:
            return values
        valid = np.moveaxis(valid, -1, axis)
        source = np.moveaxis(source, -1, axis)
        observed_shape = np.moveaxis(observed_shape, -1, axis)
        age = np.moveaxis(age, -1, axis)
        if scalar:
            valid = valid.reshape(())
            source = source.reshape(())
            observed_shape = observed_shape.reshape(())
            age = age.reshape(())
        if valid_out is not None:
            np.copyto(np.asarray(valid_out), valid, casting="unsafe")
            valid = np.asarray(valid_out)
        if source_out is not None:
            np.copyto(np.asarray(source_out), source, casting="unsafe")
            source = np.asarray(source_out)
        if observed_out is not None:
            np.copyto(np.asarray(observed_out), observed_shape, casting="unsafe")
            observed_shape = np.asarray(observed_out)
        if age_out is not None:
            np.copyto(np.asarray(age_out), age, casting="unsafe")
            age = np.asarray(age_out)
        return PushResult(values, valid, source, observed_shape, age)

    def _empty_result(self, moved, scalar, return_info):
        values = np.empty(moved.shape, dtype=moved.dtype)
        values[...] = moved
        if scalar:
            values = values.reshape(())
        if not return_info:
            return PushResult(values, None, None, None, None)
        valid = np.zeros(moved.shape, dtype=bool)
        source = np.full(moved.shape, -1, dtype=np.int64)
        observed = np.zeros(moved.shape, dtype=bool)
        age = np.full(moved.shape, -1, dtype=np.int64)
        if scalar:
            values = values.reshape(())
            valid = valid.reshape(())
            source = source.reshape(())
            observed = observed.reshape(())
            age = age.reshape(())
        return PushResult(values, valid, source, observed, age)

    update = push
    __call__ = push


Push = PushState
PushAccumulator = PushState
PushContext = PushState
PushPartitionState = PushState
StatefulPush = PushState


def _coerce_state(state, n, axis):
    if isinstance(state, PushState):
        return state, None
    if isinstance(state, Mapping) or (
        isinstance(state, (tuple, list)) and len(state) == 3
    ):
        return PushState.from_state(state, n=n, axis=axis), state
    return PushState(n, axis), None


def _write_mapping_state(mapping, state):
    if isinstance(mapping, list):
        mapping[:] = [
            None if state._last_value is None else state._last_value.copy(),
            None if state._last_index is None else state._last_index.copy(),
            int(state.position),
        ]
        return
    if not isinstance(mapping, dict):
        return
    mapping.update(
        {
            "version": PushState._STATE_VERSION,
            "n": state.n,
            "axis": state.axis,
            "position": int(state.position),
            "channel_shape": state._channel_shape,
            "dtype": None if state._dtype is None else state._dtype.str,
            "last_value": None if state._last_value is None else state._last_value.copy(),
            "last_index": None if state._last_index is None else state._last_index.copy(),
            "calls": state.calls,
        }
    )


def push(
    a,
    n=None,
    axis=-1,
    *,
    state=None,
    return_info=False,
    return_state=False,
    out=None,
    valid_out=None,
    source_out=None,
    observed_out=None,
    age_out=None,
    **kwargs,
):
    """Fill NaNs from the most recent observation, optionally across chunks.

    This keeps the fast whole-array path when no state or extra outputs are
    requested.  Supplying ``state`` processes one chunk and advances that
    state.  ``return_info`` returns a :class:`PushResult` carrying values, an
    ``valid`` mask, a reuse-source index, an ``observed`` mask and the age of
    each reused observation.
    """
    aliases = {
        "limit": n,
        "lookback": n,
        "max_distance": n,
        "max_age": n,
    }
    for key, value in aliases.items():
        if key in kwargs:
            n = kwargs.pop(key)
    if "return_markers" in kwargs:
        return_info = return_info or bool(kwargs.pop("return_markers"))
    if "return_valid" in kwargs:
        return_info = return_info or bool(kwargs.pop("return_valid"))
    for key in (
        "return_mask",
        "return_source",
        "return_sources",
        "return_observed",
        "return_age",
        "with_info",
        "with_source",
    ):
        if key in kwargs:
            value = bool(kwargs.pop(key))
            if value:
                return_info = True
    if "return_state" in kwargs:
        return_state = return_state or bool(kwargs.pop("return_state"))
    for key in ("partitions", "partition", "parts"):
        if key in kwargs:
            partitions = kwargs.pop(key)
            return push_partition(
                a,
                n,
                axis,
                partitions=partitions,
                state=state,
                return_info=return_info,
                return_state=return_state,
            )
    if "chunks" in kwargs:
        return push_partition(
            a,
            n,
            axis,
            chunks=kwargs.pop("chunks"),
            state=state,
            return_info=return_info,
            return_state=return_state,
        )
    if "offset" in kwargs:
        offset = int(kwargs.pop("offset"))
    elif "position" in kwargs:
        offset = int(kwargs.pop("position"))
    else:
        offset = 0
    if kwargs:
        key = next(iter(kwargs))
        raise TypeError(f"push() got an unexpected keyword argument {key!r}")

    if any(
        item is not None
        for item in (valid_out, source_out, observed_out, age_out)
    ):
        return_info = True

    if (
        isinstance(a, (list, tuple))
        and len(a) > 0
        and all(isinstance(item, np.ndarray) for item in a)
    ):
        return push_chunks(
            a,
            n,
            axis,
            state=state,
            return_info=return_info,
            return_state=return_state,
        )

    if state is None and not (return_info or return_state or out is not None):
        from . import _c_push

        return _c_push(a, n, axis)

    push_state_obj, mapping = _coerce_state(state, n, axis)
    if n is not None:
        push_state_obj._n = _normalize_n(n)
    if offset:
        if push_state_obj.position not in (0, offset):
            raise ValueError("offset conflicts with the state position")
        push_state_obj.position = offset
    result = push_state_obj.push(
        a,
        axis=axis,
        return_info=True,
        out=out,
        valid_out=valid_out,
        source_out=source_out,
        observed_out=observed_out,
        age_out=age_out,
    )
    _write_mapping_state(mapping, push_state_obj)
    values = result if return_info else result.values
    if return_state:
        return values, push_state_obj
    return values


def push_state(a, state, n=None, axis=-1, **kwargs):
    return push(a, n=n, axis=axis, state=state, **kwargs)


def push_update(a, state, n=None, axis=-1, **kwargs):
    return push(a, n=n, axis=axis, state=state, **kwargs)


def push_with_state(a, state, n=None, axis=-1, **kwargs):
    return push(a, n=n, axis=axis, state=state, **kwargs)


def _combine_results(results, axis=-1):
    if not results:
        return None
    values = np.concatenate([r.values for r in results], axis=axis)
    valid = np.concatenate([r.valid for r in results], axis=axis)
    source = np.concatenate([r.source for r in results], axis=axis)
    observed = np.concatenate([r.observed for r in results], axis=axis)
    age = np.concatenate([r.age for r in results], axis=axis)
    return PushResult(values, valid, source, observed, age)


def _split_lengths(length, partitions):
    if partitions is None:
        return [length]
    if isinstance(partitions, (int, np.integer)):
        count = int(partitions)
        if count <= 0:
            raise ValueError("partitions must be positive")
        if count > length:
            return [1] * length + [0] * (count - length)
        base, extra = divmod(length, count)
        return [base + (i < extra) for i in range(count)]
    parts = list(partitions)
    if not parts:
        return []
    if all(isinstance(x, (int, np.integer)) for x in parts):
        numbers = [int(x) for x in parts]
        if sum(numbers) == length:
            return numbers
        boundaries = sorted(set([0, length] + [x for x in numbers if 0 <= x <= length]))
        return [b - a for a, b in zip(boundaries[:-1], boundaries[1:])]
    raise TypeError("partitions must be an integer or a sequence of integers")


def _partition_axis(a, axis, lengths):
    axis = _normalize_axis(axis, a.ndim)
    moved = np.moveaxis(a, axis, -1)
    start = 0
    for length in lengths:
        yield np.moveaxis(moved[..., start : start + length], -1, axis)
        start += length


def _nested_partitions(partitions):
    if partitions is None or isinstance(partitions, (int, np.integer)):
        return None
    parts = list(partitions)
    nested = bool(parts) and all(
        not isinstance(item, (int, np.integer)) for item in parts
    )
    return parts if nested else None


def _channel_chunks(a, axis, partitions):
    axis = _normalize_axis(axis, a.ndim)
    channels = a.shape[1] if axis == 0 else a.shape[0]
    if len(partitions) != channels:
        raise ValueError("one partition sequence is required per channel")
    chunks = []
    for channel, parts in enumerate(partitions):
        row = a[channel] if axis == 1 else a[:, channel]
        lengths = _split_lengths(row.shape[0], parts)
        chunks.append(list(_partition_axis(row, 0, lengths)))
    return chunks


def push_channels(
    channel_chunks,
    n=None,
    axis=-1,
    *,
    state=None,
    return_info=False,
    return_state=False,
):
    """Push independently sharded channels and combine their results.

    ``channel_chunks`` contains one sequence of one-dimensional chunks per
    channel.  Each channel has its own state, so changing the cut points of
    one channel cannot move the source positions of another channel.
    """
    chunks = [list(parts) for parts in channel_chunks]
    if not chunks:
        empty = PushState(n, axis)
        result = empty.push(np.empty(0), return_info=True)
        return result if return_info else result.values
    if any(len(parts) == 0 for parts in chunks):
        raise ValueError("each channel needs at least one chunk")
    lengths = [sum(len(piece) for piece in parts) for parts in chunks]
    if len(set(lengths)) != 1:
        raise ValueError("all channels must have the same total length")

    mapping = None
    if isinstance(state, Mapping):
        mapping = state
        state = PushState.from_state(state, n=n, axis=axis)
    if isinstance(state, PushState):
        if state._last_index is not None and state._last_index.size != len(chunks):
            raise ValueError("state channel count does not match the chunk list")
        base_position = state.position
        parent = state
    else:
        base_position = 0
        parent = None

    child_states = []
    results = []
    child_n = n
    if child_n is None and parent is not None:
        child_n = parent.n
    for channel, parts in enumerate(chunks):
        child = PushState(child_n, 0, position=base_position)
        if parent is not None and parent._last_index is not None:
            child._channel_shape = ()
            child._dtype = parent._dtype
            child._last_index = np.array([parent._last_index[channel]], dtype=np.int64)
            child._last_value = np.array([parent._last_value[channel]], dtype=parent._last_value.dtype)
        for piece in parts:
            results.append((channel, child.push(np.asarray(piece), axis=0, return_info=True)))
        child_states.append(child)

    values = [None] * len(chunks)
    valid = [None] * len(chunks)
    source = [None] * len(chunks)
    observed = [None] * len(chunks)
    age = [None] * len(chunks)
    for channel in range(len(chunks)):
        selected = [res for ch, res in results if ch == channel]
        combined = _combine_results(selected, axis=0)
        values[channel] = combined.values
        valid[channel] = combined.valid
        source[channel] = combined.source
        observed[channel] = combined.observed
        age[channel] = combined.age

    axis = _normalize_axis(axis, 2)
    stack_axis = 0 if axis == 1 else 1
    combined = PushResult(
        np.stack(values, axis=stack_axis),
        np.stack(valid, axis=stack_axis),
        np.stack(source, axis=stack_axis),
        np.stack(observed, axis=stack_axis),
        np.stack(age, axis=stack_axis),
    )
    merged = PushState(n, axis, position=child_states[0].position)
    merged._channel_shape = (len(chunks),)
    merged.axis = _normalize_axis(axis, 2)
    merged._dtype = child_states[0]._dtype
    merged._last_index = np.array(
        [child._last_index[0] for child in child_states], dtype=np.int64
    )
    merged._last_value = np.array(
        [child._last_value[0] for child in child_states]
    )
    merged.calls = max(child.calls for child in child_states)
    if parent is not None:
        parent.axis = merged.axis
        parent._channel_shape = merged._channel_shape
        parent._dtype = merged._dtype
        parent._last_index = merged._last_index
        parent._last_value = merged._last_value
        parent.position = merged.position
        parent.calls = merged.calls
        merged = parent
    if mapping is not None:
        _write_mapping_state(mapping, merged)
    if return_state:
        return (combined if return_info else combined.values), merged
    return combined if return_info else combined.values


def push_partition(
    a,
    n=None,
    axis=-1,
    *,
    partitions=None,
    cuts=None,
    splits=None,
    chunk_sizes=None,
    chunks=None,
    state=None,
    return_info=False,
    return_state=False,
):
    """Process one logical series through explicitly chosen chunk boundaries."""
    if partitions is None:
        partitions = cuts if cuts is not None else splits
    if chunk_sizes is not None:
        partitions = chunk_sizes
    arr = np.asarray(a)
    nested = _nested_partitions(partitions)
    if nested is not None and arr.ndim == 2:
        channel_chunks = _channel_chunks(arr, axis, nested)
        return push_channels(
            channel_chunks,
            n,
            axis,
            state=state,
            return_info=return_info,
            return_state=return_state,
        )
    if chunks is not None:
        pieces = [np.asarray(piece) for piece in chunks]
    else:
        if arr.ndim == 0:
            pieces = [arr]
        else:
            lengths = _split_lengths(arr.shape[axis], partitions)
            if state is None and not return_info and sum(lengths) == arr.shape[axis]:
                return push(arr, n, axis)
            pieces = list(_partition_axis(arr, axis, lengths))
    push_state_obj, mapping = _coerce_state(state, n, axis)
    results = []
    for piece in pieces:
        results.append(
            push_state_obj.push(piece, axis=axis, return_info=return_info)
        )
    _write_mapping_state(mapping, push_state_obj)
    if results:
        if return_info:
            combined = results[0] if len(results) == 1 else _combine_results(results, axis=axis)
            values = combined
        else:
            values = results[0] if len(results) == 1 else np.concatenate(results, axis=axis)
    else:
        if arr.ndim == 0:
            empty_piece = arr.reshape(0)
        else:
            empty_piece = np.take(arr, np.empty(0, dtype=np.intp), axis=axis)
        result = push_state_obj.push(empty_piece, axis=axis, return_info=return_info)
        values = result
    if return_state:
        return values, push_state_obj
    return values


push_partitioned = push_partition
partition_push = push_partition
push_chunked = push_partition
push_fill = push


def push_stream(chunks, n=None, axis=-1, *, state=None, return_info=False):
    """Yield one result per chunk while carrying state between chunks."""
    push_state_obj, mapping = _coerce_state(state, n, axis)
    if n is not None:
        push_state_obj._n = _normalize_n(n)
    for chunk in chunks:
        yield push_state_obj.push(chunk, axis=axis, return_info=return_info)
    _write_mapping_state(mapping, push_state_obj)


def push_chunks(
    chunks, n=None, axis=-1, *, state=None, return_info=False, return_state=False
):
    """Process an iterable of chunks and return the concatenated result."""
    materialized = list(chunks)
    if not materialized:
        empty = PushState(n, axis)
        arr = np.empty(0, dtype=float)
        result = empty.push(arr, axis=axis, return_info=True)
        return result if return_info else result.values
    arrays = [np.asarray(chunk) for chunk in materialized]
    return push_partition(
        np.concatenate(arrays, axis=axis),
        n,
        axis,
        chunks=arrays,
        state=state,
        return_info=return_info,
        return_state=return_state,
    )
