from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class ReleaseReport:
    """Record-level decisions made before a release."""

    compliant: bool
    released_indices: tuple[int, ...]
    violating_indices: tuple[int, ...]
    anomalous_indices: tuple[int, ...]
    contribution_norms: tuple[float, ...]
    excess: tuple[float, ...]

    @property
    def anomaly_ledger(self) -> tuple[int, ...]:
        return self.anomalous_indices

    @property
    def violations(self) -> tuple[int, ...]:
        return self.violating_indices

    @property
    def anomalies(self) -> tuple[int, ...]:
        return self.anomalous_indices

    @property
    def total_excess(self) -> float:
        return float(sum(self.excess))

    def can_release(self) -> bool:
        return self.compliant


def _finite_vector(value: np.ndarray, name: str) -> np.ndarray:
    array = np.asarray(value, dtype=np.float64)
    if array.ndim != 2:
        raise ValueError(f"{name} must be a two-dimensional array")
    if array.shape[1] == 0:
        raise ValueError(f"{name} must contain at least one dimension")
    return array


def clip_record_update(gradient: np.ndarray, weight: float, limit: float) -> np.ndarray:
    """Clip one weighted record contribution to its per-record L2 limit."""

    gradient = np.asarray(gradient, dtype=np.float64)
    if gradient.ndim != 1 or gradient.size == 0:
        raise ValueError("gradient must be a non-empty one-dimensional array")
    if not np.isfinite(weight):
        raise ValueError("weight must be finite")
    if limit <= 0 or not np.isfinite(limit):
        raise ValueError("limit must be a positive finite number")

    contribution = np.asarray(gradient * weight, dtype=np.float64)
    if not np.all(np.isfinite(contribution)):
        raise OverflowError("weighted contribution is not finite")
    norm = float(np.linalg.norm(contribution))
    if norm <= limit:
        return contribution
    return contribution * (limit / norm)


def private_gradient_update(
    gradients: np.ndarray,
    limit: float,
    weights: np.ndarray | None = None,
    *,
    chunk_size: int = 256,
) -> tuple[np.ndarray, ReleaseReport]:
    """Sum per-record clipped weighted contributions without batch-level cancellation."""

    gradients = _finite_vector(gradients, "gradients")
    record_count, dimension = gradients.shape
    if limit <= 0 or not np.isfinite(limit):
        raise ValueError("limit must be a positive finite number")
    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    if weights is None:
        weight_values = np.ones(record_count, dtype=np.float64)
    else:
        weight_values = np.asarray(weights, dtype=np.float64)
        if weight_values.shape != (record_count,):
            raise ValueError("weights must have one value for each record")

    update = np.zeros(dimension, dtype=np.float64)
    released: list[int] = []
    violating: list[int] = []
    anomalous: list[int] = []
    norms = [0.0] * record_count
    excess = [0.0] * record_count

    for start in range(0, record_count, chunk_size):
        stop = min(start + chunk_size, record_count)
        for index in range(start, stop):
            weight = float(weight_values[index])
            if not np.isfinite(weight) or weight <= 0.0:
                anomalous.append(index)
                continue

            contribution = gradients[index] * weight
            if not np.all(np.isfinite(contribution)):
                anomalous.append(index)
                continue
            norm = float(np.linalg.norm(contribution))
            norms[index] = norm
            if norm > limit:
                violating.append(index)
                excess[index] = norm - limit
                scale = limit / norm
            else:
                scale = 1.0
                released.append(index)

            if norm > limit:
                contribution = contribution * scale
            update += contribution

    report = ReleaseReport(
        compliant=not violating and not anomalous,
        released_indices=tuple(released),
        violating_indices=tuple(violating),
        anomalous_indices=tuple(anomalous),
        contribution_norms=tuple(norms),
        excess=tuple(excess),
    )
    return update, report


def clipped_gradient_update(
    gradients: np.ndarray,
    limit: float,
    weights: np.ndarray | None = None,
    *,
    chunk_size: int = 256,
) -> tuple[np.ndarray, ReleaseReport]:
    return private_gradient_update(gradients, limit, weights, chunk_size=chunk_size)


def private_updates(
    gradients: np.ndarray,
    limit: float,
    weights: np.ndarray | None = None,
    *,
    chunk_size: int = 256,
) -> tuple[np.ndarray, ReleaseReport]:
    return private_gradient_update(gradients, limit, weights, chunk_size=chunk_size)
