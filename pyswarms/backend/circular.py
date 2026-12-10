# -*- coding: utf-8 -*-

"""Deterministic periodic projection for circular swarm dimensions.

The functions in this module project arbitrary signed coordinates (including
coordinates reached after several full cycles) into a per-dimension periodic
coordinate system.  The hot path is vectorized and keeps only one reusable
work vector in addition to the caller-supplied or returned position buffer.
"""

from hashlib import sha256
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence, Tuple

import numpy as np


OK = 0
NON_FINITE_POSITION = 1 << 0
NON_FINITE_LOWER = 1 << 1
NON_FINITE_UPPER = 1 << 2
NON_FINITE_PERIOD = 1 << 3
INVALID_INTERVAL_ORDER = 1 << 4
NON_POSITIVE_PERIOD = 1 << 5
ZERO_SPAN = 1 << 6

__all__ = [
    "OK",
    "NON_FINITE_POSITION",
    "NON_FINITE_LOWER",
    "NON_FINITE_UPPER",
    "NON_FINITE_PERIOD",
    "INVALID_INTERVAL_ORDER",
    "NON_POSITIVE_PERIOD",
    "ZERO_SPAN",
    "CircularSpec",
    "CircularUpdateResult",
    "make_circular_checkpoint",
    "normalize_circular_spec",
    "wrap_circular_positions",
    "update_circular_positions",
    "shard_circular_positions",
    "merge_circular_positions",
    "circular_wrap",
    "periodic_wrap_positions",
]


class CircularSpec(NamedTuple):
    """Normalized per-dimension periodic specification."""

    lower: np.ndarray
    upper: np.ndarray
    periods: np.ndarray
    reasons: np.ndarray
    digest: str

    @property
    def valid_dimensions(self) -> np.ndarray:
        return self.reasons == OK


class CircularUpdateResult(NamedTuple):
    """Projected positions and per-particle validity diagnostics."""

    positions: np.ndarray
    valid: np.ndarray
    reasons: np.ndarray
    lower: np.ndarray
    upper: np.ndarray
    periods: np.ndarray
    checkpoint: Optional[Dict[str, Any]]

    @property
    def valid_dimensions(self) -> np.ndarray:
        return np.all(self.reasons == OK, axis=0)

    def as_array(self) -> np.ndarray:
        return self.positions

    def __array__(self, dtype=None, copy=None):
        if dtype is None:
            return np.asarray(self.positions)
        return np.asarray(self.positions, dtype=dtype)


def _dimension_vector(value: Any, dimensions: int, name: str) -> np.ndarray:
    array = np.asarray(value, dtype=np.float64)
    if array.ndim == 0:
        return np.full(dimensions, float(array), dtype=np.float64)
    if array.shape != (dimensions,):
        raise ValueError(
            f"{name} must be a scalar or have shape ({dimensions},), "
            f"got shape {array.shape}"
        )
    return array.copy()


def normalize_circular_spec(
    bounds: Any = None,
    lower: Any = None,
    upper: Any = None,
    periods: Any = None,
    dimensions: Optional[int] = None,
) -> CircularSpec:
    """Normalize bounds and per-dimension periods.

    ``bounds`` follows PySwarms' ``(lower, upper)`` convention.  A third
    sequence entry may supply ``periods`` when ``periods`` is not given
    separately.  When periods are omitted, the legacy period is
    ``abs(upper - lower)`` for every dimension.
    """
    if bounds is not None and lower is None and upper is None:
        if isinstance(bounds, Mapping):
            lower = bounds.get("lower")
            upper = bounds.get("upper")
            if periods is None:
                periods = bounds.get("periods")
        else:
            try:
                bound_tuple = tuple(bounds)
            except TypeError as exc:
                raise TypeError(
                    "bounds must be a (lower, upper) tuple"
                ) from exc
            if len(bound_tuple) == 2:
                lower, upper = bound_tuple
            elif len(bound_tuple) == 3 and periods is None:
                lower, upper, periods = bound_tuple
            else:
                raise ValueError(
                    "bounds must contain (lower, upper) or "
                    "(lower, upper, periods)"
                )

    if lower is None or upper is None:
        raise ValueError("Both lower and upper bounds are required")

    lower_raw = np.asarray(lower)
    upper_raw = np.asarray(upper)
    period_raw = None if periods is None else np.asarray(periods)
    inferred_dimensions = max(
        lower_raw.size,
        upper_raw.size,
        0 if period_raw is None else period_raw.size,
    )
    if dimensions is None:
        dimensions = int(inferred_dimensions)
    dimensions = int(dimensions)
    if dimensions <= 0:
        raise ValueError("dimensions must be positive")

    lower_array = _dimension_vector(lower, dimensions, "lower")
    upper_array = _dimension_vector(upper, dimensions, "upper")
    if periods is None:
        period_array = np.abs(upper_array - lower_array)
    else:
        period_array = _dimension_vector(periods, dimensions, "periods")

    reasons = np.zeros(dimensions, dtype=np.int32)
    reasons[~np.isfinite(lower_array)] |= NON_FINITE_LOWER
    reasons[~np.isfinite(upper_array)] |= NON_FINITE_UPPER
    reasons[~np.isfinite(period_array)] |= NON_FINITE_PERIOD
    reasons[lower_array > upper_array] |= INVALID_INTERVAL_ORDER
    reasons[lower_array == upper_array] |= ZERO_SPAN
    reasons[period_array <= 0.0] |= NON_POSITIVE_PERIOD

    digest_material = b"".join(
        (
            lower_array.astype(np.float64).tobytes(),
            upper_array.astype(np.float64).tobytes(),
            period_array.astype(np.float64).tobytes(),
            reasons.astype(np.int32).tobytes(),
        )
    )
    digest = sha256(digest_material).hexdigest()

    return CircularSpec(
        lower=lower_array,
        upper=upper_array,
        periods=period_array,
        reasons=reasons,
        digest=digest,
    )


def make_circular_checkpoint(
    n_rows: int,
    shard_size: int,
    spec: Optional[CircularSpec] = None,
) -> Dict[str, Any]:
    """Create deterministic row-major recovery state."""
    return {
        "version": 1,
        "order": "row-major",
        "n_rows": int(n_rows),
        "shard_size": int(shard_size),
        "next_index": 0,
        "spec_digest": None if spec is None else spec.digest,
    }


def _wrap_chunk(
    positions: np.ndarray,
    spec: CircularSpec,
    output: np.ndarray,
    reasons: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, Optional[np.ndarray]]:
    n_rows, n_dimensions = positions.shape
    if reasons is not None:
        reasons[:] = spec.reasons[np.newaxis, :]
        non_finite = ~np.isfinite(positions)
        if np.any(non_finite):
            reasons[non_finite] |= NON_FINITE_POSITION

    work = np.empty_like(positions, dtype=np.float64)
    periods_row = spec.periods[np.newaxis, :]
    lower_row = spec.lower[np.newaxis, :]

    with np.errstate(all="ignore"):
        np.subtract(positions, lower_row, out=work)
        np.mod(work, periods_row, out=work)
        np.add(lower_row, work, out=output)

    invalid_period_dimension = ~np.isfinite(spec.periods) | (
        spec.periods <= 0.0
    )
    if np.any(invalid_period_dimension):
        output[:, invalid_period_dimension] = np.nan

    return output, reasons


def _validate_checkpoint(
    checkpoint: Mapping[str, Any], n_rows: int, spec: CircularSpec
) -> int:
    if checkpoint.get("order", "row-major") != "row-major":
        raise ValueError("Only row-major circular checkpoints are supported")
    recorded_rows = checkpoint.get("n_rows")
    if recorded_rows is not None and int(recorded_rows) != n_rows:
        raise ValueError("Checkpoint row count does not match positions")
    recorded_digest = checkpoint.get("spec_digest")
    if recorded_digest is not None and recorded_digest != spec.digest:
        raise ValueError("Checkpoint specification does not match positions")
    next_index = int(checkpoint.get("next_index", 0))
    if not 0 <= next_index <= n_rows:
        raise ValueError(
            "Checkpoint next_index is outside the position matrix"
        )
    return next_index


def wrap_circular_positions(
    positions: Any,
    bounds: Any = None,
    periods: Any = None,
    *,
    lower: Any = None,
    upper: Any = None,
    shard_size: Optional[int] = None,
    checkpoint: Optional[Dict[str, Any]] = None,
    out: Optional[np.ndarray] = None,
    reasons_out: Optional[np.ndarray] = None,
    return_markers: bool = False,
    return_result: bool = False,
) -> Any:
    """Wrap positions using each dimension's domain anchor and period.

    The reference mapping for one finite coordinate is

    ``lower_d + mod(x_d - lower_d, period_d)``.

    Signed coordinates and displacements spanning any number of cycles use
    the same floor-modulo operation.  Non-finite coordinates and dimensions
    with non-finite or non-positive periods are reported in ``reasons`` and
    receive ``NaN`` outputs.  Shards are processed in increasing row order;
    splitting a matrix or resuming from a row checkpoint therefore returns
    the same row-ordered result as one full call.
    """
    spec = normalize_circular_spec(
        bounds=bounds,
        lower=lower,
        upper=upper,
        periods=periods,
    )
    matrix = np.asarray(positions, dtype=np.float64)
    squeezed = matrix.ndim == 1
    if squeezed:
        matrix = matrix[np.newaxis, :]
    if matrix.ndim != 2:
        raise ValueError("positions must be a 1D or 2D array")

    n_rows, n_dimensions = matrix.shape
    if n_dimensions != len(spec.lower):
        raise ValueError(
            f"positions has {n_dimensions} dimensions but bounds have "
            f"{len(spec.lower)}"
        )

    if out is None:
        output = np.empty_like(matrix)
    else:
        output = np.asarray(out, dtype=np.float64)
        if output.shape != matrix.shape:
            raise ValueError("out shape must match positions shape")

    wants_reasons = return_markers or return_result or reasons_out is not None
    if reasons_out is None:
        reasons = (
            np.zeros((n_rows, n_dimensions), dtype=np.int32)
            if wants_reasons
            else None
        )
    else:
        reasons = np.asarray(reasons_out, dtype=np.int32)
        if reasons.shape != matrix.shape:
            raise ValueError("reasons_out shape must match positions shape")

    start_index = 0
    if checkpoint is not None:
        start_index = _validate_checkpoint(checkpoint, n_rows, spec)
        if start_index > 0 and out is None:
            raise ValueError(
                "Resuming from a checkpoint requires a preallocated out array"
            )

    effective_shard_size = shard_size
    if effective_shard_size is None and checkpoint is not None:
        effective_shard_size = checkpoint.get("shard_size")

    if effective_shard_size is None:
        ranges = [(start_index, n_rows)]
    else:
        effective_shard_size = max(1, int(effective_shard_size))
        ranges = [
            (start, min(start + effective_shard_size, n_rows))
            for start in range(start_index, n_rows, effective_shard_size)
        ]

    for start, stop in ranges:
        chunk_reasons = None if reasons is None else reasons[start:stop, :]
        _wrap_chunk(
            matrix[start:stop, :],
            spec,
            output[start:stop, :],
            chunk_reasons,
        )
        if checkpoint is not None:
            checkpoint["version"] = 1
            checkpoint["order"] = "row-major"
            checkpoint["n_rows"] = n_rows
            checkpoint["shard_size"] = effective_shard_size
            checkpoint["next_index"] = stop
            checkpoint["spec_digest"] = spec.digest

    result_positions = output[0, :] if squeezed else output
    result_reasons = (
        None if reasons is None else (reasons[0, :] if squeezed else reasons)
    )

    if return_markers or return_result:
        valid = np.all(result_reasons == OK, axis=0 if squeezed else 1)
        return CircularUpdateResult(
            positions=result_positions,
            valid=valid,
            reasons=result_reasons,
            lower=spec.lower,
            upper=spec.upper,
            periods=spec.periods,
            checkpoint=checkpoint,
        )

    return result_positions


def update_circular_positions(
    position: Any,
    velocity: Any,
    bounds: Any = None,
    periods: Any = None,
    *,
    base_positions: Any = None,
    **kwargs: Any,
) -> Any:
    """Add signed velocity/displacement and then apply periodic wrapping."""
    base = np.asarray(
        position if base_positions is None else base_positions,
        dtype=np.float64,
    )
    step = np.asarray(velocity, dtype=np.float64)
    candidate = base + step
    return wrap_circular_positions(candidate, bounds, periods, **kwargs)


def shard_circular_positions(
    positions: Any,
    bounds: Any = None,
    periods: Any = None,
    *,
    shard_size: int = 4096,
    **kwargs: Any,
) -> Any:
    """Process a matrix in deterministic row shards."""
    return wrap_circular_positions(
        positions,
        bounds,
        periods,
        shard_size=shard_size,
        **kwargs,
    )


def merge_circular_positions(chunks: Sequence[Any]) -> np.ndarray:
    """Concatenate row-ordered circular update chunks."""
    arrays = []
    for chunk in chunks:
        if isinstance(chunk, CircularUpdateResult):
            arrays.append(np.asarray(chunk.positions))
        else:
            arrays.append(np.asarray(chunk))
    return np.concatenate(arrays, axis=0)


circular_wrap = wrap_circular_positions
periodic_wrap_positions = wrap_circular_positions
