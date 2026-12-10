# -*- coding: utf-8 -*-
"""Order-aware fusion for observations shared by one reference source.

The linear Kalman filter is exact when every measurement contributes new
information.  Two probes attached to the same reference can nevertheless
deliver the same scalar constraint in different numerical units, in a
different order, or as an apparently full-rank stacked vector.  Scaling a
singular covariance can make a dense inverse return a large but incorrect
update.  This module canonicalizes units, collapses exactly repeated
reference constraints, isolates inconsistent records, and keeps an ordered
journal so rejected records can be skipped during deterministic replay.

The numerical update used by ReferenceFusionFilter is the same correlated
measurement model as KalmanFilter.update_correlated, but its innovation
covariance is solved through a symmetric rank-revealing factorization.
"""

from __future__ import absolute_import, division

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Union

import numpy as np

from filterpy.kalman.kalman_filter import KalmanFilter


__all__ = [
    "FusionObservation",
    "FusionStepResult",
    "ReferenceFusionFilter",
    "fuse_reference_sequence",
    "replay_reference_sequence",
    "rank_aware_correlated_update",
    "symmetric_rank_inverse",
]


Number = Union[int, float, np.number]
ArrayLike = Any


def _column_vector(value: ArrayLike) -> np.ndarray:
    array = np.asarray(value, dtype=float)
    if array.ndim == 0:
        return array.reshape(1, 1)
    if array.ndim == 1:
        return array.reshape(-1, 1)
    return array.reshape(array.shape[0], -1)


def _matrix(value: ArrayLike, shape: tuple, default: ArrayLike = None,
            scalar_diagonal: bool = False) -> np.ndarray:
    if value is None:
        if default is not None:
            default_array = np.asarray(default, dtype=float)
            if default_array.shape == shape:
                return default_array.copy()
        if shape[0] == shape[1]:
            return np.eye(shape[0], dtype=float)
        return np.zeros(shape, dtype=float)

    array = np.asarray(value, dtype=float)
    if array.ndim == 0:
        if scalar_diagonal and shape[0] == shape[1]:
            return np.eye(shape[0], dtype=float) * float(array)
        return np.full(shape, float(array), dtype=float)
    if array.ndim == 1 and array.size == shape[0] and shape[0] == shape[1]:
        return np.diag(array).astype(float, copy=False)
    if array.shape != shape:
        raise ValueError(
            "matrix shape {} does not match required shape {}".format(
                array.shape, shape))
    return array.astype(float, copy=False)


def symmetric_rank_inverse(S: np.ndarray, rcond: float = 1e-12):
    """Return a symmetric inverse/pseudoinverse, rank and eigen values."""
    matrix = np.asarray(S, dtype=float)
    if matrix.ndim == 0:
        matrix = matrix.reshape(1, 1)
    matrix = 0.5 * (matrix + matrix.T)
    dimension = matrix.shape[0]

    if dimension == 1:
        value = float(matrix[0, 0])
        eigenvalues = np.array([value], dtype=float)
        tolerance = float(rcond) * max(dimension, 1) * max(
            abs(value), np.finfo(float).eps)
        if value > tolerance:
            return np.array([[1.0 / value]], dtype=float), 1, eigenvalues, tolerance
        return np.zeros((1, 1), dtype=float), 0, eigenvalues, tolerance

    if dimension == 2:
        a = float(matrix[0, 0])
        b = float(matrix[0, 1])
        d = float(matrix[1, 1])
        trace = a + d
        discriminant = np.sqrt(max(0.0, (a - d) ** 2 + 4.0 * b * b))
        eigenvalues = np.array([
            0.5 * (trace - discriminant),
            0.5 * (trace + discriminant)], dtype=float)
        largest = max(abs(float(eigenvalues[-1])), np.finfo(float).eps)
        tolerance = float(rcond) * dimension * largest
        mask = eigenvalues > tolerance
        rank = int(np.count_nonzero(mask))
        determinant = a * d - b * b
        if rank == 2 and abs(determinant) > np.finfo(float).eps:
            inverse = np.array([[d, -b], [-b, a]], dtype=float) / determinant
            return inverse, 2, eigenvalues, tolerance

    eigenvalues, eigenvectors = np.linalg.eigh(matrix)
    largest = max(float(eigenvalues[-1]), np.finfo(float).eps)
    tolerance = float(rcond) * max(matrix.shape) * largest
    mask = eigenvalues > tolerance
    rank = int(np.count_nonzero(mask))

    if rank == matrix.shape[0]:
        return np.linalg.inv(matrix), rank, eigenvalues, tolerance

    retained_values = eigenvalues[mask]
    retained_vectors = eigenvectors[:, mask]
    inverse = (retained_vectors / retained_values) @ retained_vectors.T
    return inverse, rank, eigenvalues, tolerance


def rank_aware_correlated_update(kf: KalmanFilter, z: ArrayLike,
                                 R: ArrayLike = None, H: ArrayLike = None,
                                 M: ArrayLike = None,
                                 rcond: float = 1e-12) -> Dict[str, Any]:
    """Apply one correlated Kalman update with rank-safe diagnostics."""
    kf._log_likelihood = None
    kf._likelihood = None
    kf._mahalanobis = None

    z_column = _column_vector(z)
    measurement_dim = z_column.shape[0]
    state_dim = int(kf.dim_x)

    x = kf.x
    x_column = x.reshape(state_dim, 1) if np.asarray(x).ndim == 1 else x
    P = np.asarray(kf.P, dtype=float)
    H_matrix = _matrix(H, (measurement_dim, state_dim), getattr(kf, "H", None))
    R_matrix = _matrix(R, (measurement_dim, measurement_dim),
                       getattr(kf, "R", None), scalar_diagonal=True)
    M_matrix = _matrix(M, (state_dim, measurement_dim), getattr(kf, "M", None))

    PHT = P @ H_matrix.T
    S = (H_matrix @ PHT
         + H_matrix @ M_matrix
         + M_matrix.T @ H_matrix.T
         + R_matrix)
    S = 0.5 * (S + S.T)
    SI, rank, eigenvalues, rank_tolerance = symmetric_rank_inverse(S, rcond)

    gain = (PHT + M_matrix) @ SI
    residual = z_column - H_matrix @ x_column
    x_new = x_column + gain @ residual
    P_new = P - gain @ (H_matrix @ P + M_matrix.T)
    P_new = 0.5 * (P_new + P_new.T)

    kf.x = x_new if np.asarray(kf.x).ndim == 2 else x_new.ravel()
    kf.P = P_new
    kf.y = residual
    kf.S = S
    kf.SI = SI
    kf.K = gain
    kf.z = z_column.copy()
    kf.x_post = kf.x.copy()
    kf.P_post = kf.P.copy()
    kf.effective_dimension = rank

    finite_eigenvalues = eigenvalues[np.isfinite(eigenvalues)]
    condition = float(
        abs(finite_eigenvalues[-1] / max(abs(finite_eigenvalues[0]),
                                          np.finfo(float).eps))
    ) if finite_eigenvalues.size else float("inf")
    innovation_distance = float((residual.T @ SI @ residual).item())
    mahalanobis = float(np.sqrt(max(0.0, innovation_distance)))
    diagnostics = {
        "status": "updated",
        "measurement_dimension": int(measurement_dim),
        "effective_dimension": rank,
        "rank": rank,
        "singular_values": [float(value) for value in eigenvalues],
        "rank_tolerance": float(rank_tolerance),
        "condition": condition,
        "mahalanobis": mahalanobis,
        "innovation": residual.ravel().tolist(),
    }
    kf.fusion_diagnostics = diagnostics
    return diagnostics


@dataclass
class FusionObservation:
    """One probe/measurement record in caller-defined original order.

    unit_scale is the multiplier that maps canonical/reference units to the
    raw numerical units stored in z.  For a vector measurement it may be one
    scale per measurement component.
    """

    z: Any
    H: Any = None
    R: Any = None
    M: Any = None
    unit_scale: Any = 1.0
    observation_id: Optional[str] = None
    probe_id: Optional[str] = None
    reference_id: Optional[str] = None
    epoch: Any = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FusionStepResult:
    sequence: int
    status: str
    effective_dimension: Optional[int] = None
    measurement_dimension: Optional[int] = None
    rank: Optional[int] = None
    condition: Optional[float] = None
    mahalanobis: Optional[float] = None
    epoch: Any = None
    accepted_ids: List[str] = field(default_factory=list)
    duplicate_ids: List[Dict[str, Any]] = field(default_factory=list)
    conflict_ids: List[Dict[str, Any]] = field(default_factory=list)
    diagnostics: Dict[str, Any] = field(default_factory=dict)
    innovation: List[float] = field(default_factory=list)
    x_before: Optional[np.ndarray] = None
    P_before: Optional[np.ndarray] = None
    x_after: Optional[np.ndarray] = None
    P_after: Optional[np.ndarray] = None

    def to_dict(self) -> Dict[str, Any]:
        result = dict(self.__dict__)
        for key in ("x_before", "P_before", "x_after", "P_after"):
            value = result.get(key)
            if isinstance(value, np.ndarray):
                result[key] = value.tolist()
        return result


def _coerce_observation(item: Any) -> FusionObservation:
    if isinstance(item, FusionObservation):
        return item
    if isinstance(item, dict):
        aliases = {
            "z": ("z", "measurement", "value", "observation"),
            "H": ("H", "H_matrix", "observation_matrix", "measurement_matrix"),
            "R": ("R", "R_matrix", "measurement_covariance", "noise_covariance"),
            "M": ("M", "M_matrix", "cross_covariance",
                  "process_measurement_cross"),
            "unit_scale": ("unit_scale", "scale", "conversion_factor",
                           "unit_factor", "units_scale"),
            "observation_id": ("observation_id", "id", "record_id"),
            "probe_id": ("probe_id", "sensor_id", "probe"),
            "reference_id": ("reference_id", "source_id", "reference_source"),
            "epoch": ("epoch", "time", "timestamp", "group_id"),
        }
        kwargs: Dict[str, Any] = {"metadata": {}}
        used_names = set()
        for field_name, names in aliases.items():
            used_names.update(names)
            for name in names:
                if name in item and item[name] is not None:
                    kwargs[field_name] = item[name]
                    break
        if "z" not in kwargs:
            raise ValueError("fusion observation dictionary requires z")
        extra = {key: value for key, value in item.items()
                 if key not in used_names}
        kwargs["metadata"].update(extra)
        return FusionObservation(**kwargs)
    if isinstance(item, (list, tuple, np.ndarray)):
        return FusionObservation(z=np.asarray(item, dtype=float))
    return FusionObservation(z=item)


def _coerce_group(observations: Any) -> List[FusionObservation]:
    if isinstance(observations, FusionObservation) or isinstance(observations, dict):
        return [_coerce_observation(observations)]
    if isinstance(observations, (list, tuple)):
        if len(observations) == 0:
            return []
        if all(isinstance(item, (int, float, np.number)) for item in observations):
            return [FusionObservation(z=np.asarray(observations, dtype=float))]
        return [_coerce_observation(item) for item in observations]
    if isinstance(observations, np.ndarray):
        return [FusionObservation(z=observations)]
    return [FusionObservation(z=observations)]


@dataclass
class _CanonicalObservation:
    observation: FusionObservation
    observation_id: str
    z: np.ndarray
    H: np.ndarray
    R: np.ndarray
    M: np.ndarray
    scales: np.ndarray


def _canonicalize(observation: FusionObservation, state_dim: int,
                  default_H: np.ndarray, default_R: np.ndarray,
                  default_M: np.ndarray) -> _CanonicalObservation:
    z = _column_vector(observation.z)
    measurement_dim = z.shape[0]
    scales = np.atleast_1d(np.asarray(observation.unit_scale, dtype=float)).ravel()
    if scales.size == 1:
        scales = np.full(measurement_dim, float(scales[0]), dtype=float)
    if scales.size != measurement_dim:
        raise ValueError("unit_scale length must match observation dimension")
    if np.any(~np.isfinite(scales)) or np.any(scales == 0.0):
        raise ValueError("unit scales must be finite and non-zero")

    H = _matrix(observation.H, (measurement_dim, state_dim), default_H)
    R = _matrix(observation.R, (measurement_dim, measurement_dim), default_R,
                scalar_diagonal=True)
    M = _matrix(observation.M, (state_dim, measurement_dim), default_M)

    scale_column = scales.reshape(-1, 1)
    z_canonical = z / scale_column
    H_canonical = H / scale_column
    R_canonical = R / np.outer(scales, scales)
    M_canonical = M / scales.reshape(1, -1)

    observation_id = observation.observation_id or "observation-{}".format(
        id(observation))
    return _CanonicalObservation(
        observation=observation,
        observation_id=str(observation_id),
        z=z_canonical, H=H_canonical, R=R_canonical, M=M_canonical,
        scales=scales)


def _innovation_info(item: _CanonicalObservation, x: np.ndarray,
                     P: np.ndarray, rcond: float) -> Dict[str, Any]:
    residual = item.z - item.H @ x
    S = (item.H @ P @ item.H.T
         + item.H @ item.M
         + item.M.T @ item.H.T
         + item.R)
    S = 0.5 * (S + S.T)
    dimension = S.shape[0]
    if dimension == 1:
        variance = max(float(S[0, 0]), np.finfo(float).eps)
        innovation_distance = float(residual[0, 0] ** 2) / variance
        SI = np.array([[1.0 / variance]], dtype=float)
        return {"residual": residual, "S": S, "SI": SI, "rank": 1,
                "eigenvalues": np.array([S[0, 0]]),
                "mahalanobis": float(np.sqrt(max(0.0, innovation_distance)))}
    try:
        SI = np.linalg.inv(S)
        innovation_distance = float((residual.T @ SI @ residual).item())
        rank = dimension
        eigenvalues = None
    except np.linalg.LinAlgError:
        SI, rank, eigenvalues, _ = symmetric_rank_inverse(S, rcond)
        innovation_distance = float((residual.T @ SI @ residual).item())
    mahalanobis = float(np.sqrt(max(0.0, innovation_distance)))
    return {"residual": residual, "S": S, "SI": SI, "rank": rank,
            "eigenvalues": eigenvalues, "mahalanobis": mahalanobis}


def _small_median(values: Sequence[float]) -> float:
    ordered = sorted(float(value) for value in values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return 0.5 * (ordered[middle - 1] + ordered[middle])


def _parallel_scalar_rows(left: _CanonicalObservation,
                           right: _CanonicalObservation) -> bool:
    if left.z.shape[0] != 1 or right.z.shape[0] != 1:
        return False
    left_row = left.H[0]
    right_row = right.H[0]
    left_norm = float(np.linalg.norm(left_row))
    right_norm = float(np.linalg.norm(right_row))
    if left_norm <= np.finfo(float).eps or right_norm <= np.finfo(float).eps:
        return False
    cosine = abs(float(np.dot(left_row / left_norm, right_row / right_norm)))
    return cosine > 1.0 - 1e-8


def _aligned_scalar_coordinate(item: _CanonicalObservation,
                              reference_row: np.ndarray) -> tuple:
    row = item.H[0]
    norm = float(np.linalg.norm(row))
    direction = row / norm
    reference_direction = reference_row / np.linalg.norm(reference_row)
    sign = 1.0 if float(np.dot(direction, reference_direction)) >= 0.0 else -1.0
    coordinate = sign * float(item.z[0, 0]) / norm
    variance = float(item.S[0, 0]) / (norm * norm)
    return coordinate, max(variance, np.finfo(float).eps), sign


class ReferenceFusionFilter(object):
    """Ordered fusion backend for duplicate and conflicting references."""

    def __init__(self, kf: Optional[KalmanFilter] = None, dim_x: int = 2,
                 x0: ArrayLike = None, P0: ArrayLike = None,
                 duplicate_atol: float = 1e-10, duplicate_rtol: float = 1e-12,
                 conflict_mahalanobis: float = 6.0,
                 rank_rcond: float = 1e-12,
                 deduplicate_across_calls: bool = True):
        if kf is None:
            kf = KalmanFilter(dim_x=dim_x, dim_z=1)
            kf.x = np.zeros((dim_x, 1), dtype=float)
            kf.P = np.eye(dim_x, dtype=float)
        if x0 is not None:
            kf.x = np.asarray(x0, dtype=float).reshape(int(kf.dim_x), 1)
        if P0 is not None:
            kf.P = np.asarray(P0, dtype=float)
        if np.asarray(kf.x).ndim == 1:
            kf.x = np.asarray(kf.x, dtype=float).reshape(int(kf.dim_x), 1)

        self.kf = kf
        self.initial_x = kf.x.copy()
        self.initial_P = kf.P.copy()
        self.duplicate_atol = float(duplicate_atol)
        self.duplicate_rtol = float(duplicate_rtol)
        self.conflict_mahalanobis = float(conflict_mahalanobis)
        self.rank_rcond = float(rank_rcond)
        self.deduplicate_across_calls = bool(deduplicate_across_calls)
        self.journal: List[FusionStepResult] = []
        self.events: List[FusionStepResult] = []
        self._input_groups: List[Any] = []
        self._seen_signatures = set()
        self._sequence = 0

    @property
    def x(self) -> np.ndarray:
        return self.kf.x

    @property
    def P(self) -> np.ndarray:
        return self.kf.P

    def predict(self, *args: Any, **kwargs: Any) -> None:
        self.kf.predict(*args, **kwargs)

    def replay(self) -> "ReferenceFusionFilter":
        """Replay all submitted input groups from the initial filter state."""
        return replay_reference_sequence(
            self._input_groups,
            x0=self.initial_x, P0=self.initial_P,
            duplicate_atol=self.duplicate_atol,
            duplicate_rtol=self.duplicate_rtol,
            conflict_mahalanobis=self.conflict_mahalanobis,
            rank_rcond=self.rank_rcond,
            deduplicate_across_calls=self.deduplicate_across_calls)

    def update(self, observations: Any, epoch: Any = None) -> FusionStepResult:
        sequence = self._sequence
        self._sequence += 1
        group = _coerce_group(observations)
        self._input_groups.append(observations)

        if not group:
            result = FusionStepResult(sequence=sequence, status="empty",
                                      epoch=epoch)
            self.events.append(result)
            return result

        state_dim = int(self.kf.dim_x)
        default_H = np.asarray(getattr(self.kf, "H", np.zeros((1, state_dim))),
                               dtype=float)
        default_R = np.asarray(getattr(self.kf, "R", np.eye(1)), dtype=float)
        default_M = np.asarray(getattr(self.kf, "M", np.zeros((state_dim, 1))),
                               dtype=float)

        canonical = [
            _canonicalize(item, state_dim, default_H, default_R, default_M)
            for item in group
        ]
        current_epoch = epoch
        if current_epoch is None:
            current_epoch = next((item.epoch for item in group
                                  if item.epoch is not None), None)

        x = self.kf.x.reshape(state_dim, 1)
        P = np.asarray(self.kf.P, dtype=float)
        info = [_innovation_info(item, x, P, self.rank_rcond)
                for item in canonical]
        for item, item_info in zip(canonical, info):
            item.S = item_info["S"]

        conflict_indices = {
            index for index, item_info in enumerate(info)
            if np.isfinite(item_info["mahalanobis"])
            and item_info["mahalanobis"] > self.conflict_mahalanobis
        }

        duplicate_records: List[Dict[str, Any]] = []
        conflict_records: List[Dict[str, Any]] = [
            self._decision(canonical[index], "conflict",
                           "innovation exceeds the contradiction gate",
                           info[index])
            for index in sorted(conflict_indices)
        ]
        selected_indices: List[int] = []

        if self.deduplicate_across_calls and current_epoch is not None:
            for index, item in enumerate(canonical):
                signature = self._signature(item, current_epoch)
                if signature in self._seen_signatures:
                    duplicate_records.append(self._decision(
                        item, "duplicate",
                        "same reference and epoch already committed", info[index]))
                    conflict_indices.add(index)

        clusters = self._geometry_clusters(canonical)
        handled = set()
        for cluster in clusters:
            scalar_cluster = all(
                canonical[index].z.shape[0] == 1
                and canonical[index].H.shape[0] == 1
                for index in cluster)
            if not scalar_cluster:
                for index in cluster:
                    handled.add(index)
                    if index in conflict_indices:
                        continue
                    selected_indices.append(index)
                continue

            reference_row = canonical[cluster[0]].H[0]
            coordinates = {}
            variances = {}
            for index in cluster:
                coordinate, variance, _ = _aligned_scalar_coordinate(
                    canonical[index], reference_row)
                coordinates[index] = coordinate
                variances[index] = variance

            equivalence = {index: {index} for index in cluster}
            for position, left in enumerate(cluster):
                for right in cluster[position + 1:]:
                    tolerance = (self.duplicate_atol
                                 + self.duplicate_rtol
                                 * max(abs(coordinates[left]),
                                       abs(coordinates[right]), 1.0))
                    if abs(coordinates[left] - coordinates[right]) <= tolerance:
                        equivalence[left].update(equivalence[right])
                        for member in equivalence[right]:
                            equivalence[member] = equivalence[left]

            classes = []
            seen_classes = set()
            for index in cluster:
                root = min(equivalence[index])
                if root not in seen_classes:
                    seen_classes.add(root)
                    classes.append(sorted(equivalence[index]))

            consensus_values = [coordinates[index] for class_members in classes
                                for index in class_members if len(class_members) >= 2]
            consensus = _small_median(consensus_values) if consensus_values else None
            noise_scale = float(np.sqrt(_small_median(list(variances.values()))))
            disagreement_tolerance = max(
                self.duplicate_atol * 100.0,
                6.0 * noise_scale,
                1e-8)

            for class_members in classes:
                representative = min(class_members)
                for index in class_members:
                    handled.add(index)
                    if index in conflict_indices:
                        continue
                    if len(class_members) >= 2:
                        if index == representative:
                            selected_indices.append(index)
                        else:
                            duplicate_records.append(self._decision(
                                canonical[index], "duplicate",
                                "canonical reference observation is identical",
                                info[index],
                                duplicate_of=canonical[representative].observation_id))
                    elif (consensus is not None
                          and abs(coordinates[index] - consensus)
                          > disagreement_tolerance):
                        conflict_records.append(self._decision(
                            canonical[index], "conflict",
                            "measurement disagrees with the repeated reference consensus",
                            info[index]))
                        conflict_indices.add(index)
                    else:
                        selected_indices.append(index)

        for index in range(len(canonical)):
            if index not in handled and index not in conflict_indices:
                selected_indices.append(index)

        selected_indices = sorted(set(selected_indices))
        conflict_ids = [item["observation_id"] for item in conflict_records]
        duplicate_ids = [item["observation_id"] for item in duplicate_records]

        x_before = self.kf.x.copy()
        P_before = np.asarray(self.kf.P, dtype=float).copy()

        if not selected_indices:
            result = FusionStepResult(
                sequence=sequence, status="conflict", epoch=current_epoch,
                conflict_ids=conflict_records, duplicate_ids=duplicate_records,
                x_before=x_before, P_before=P_before,
                diagnostics={"conflict_ids": conflict_ids,
                             "duplicate_ids": duplicate_ids})
            self.events.append(result)
            return result

        selected = [canonical[index] for index in selected_indices]
        z_stack = np.vstack([item.z for item in selected])
        H_stack = np.vstack([item.H for item in selected])
        M_stack = np.hstack([item.M for item in selected])
        R_stack = np.zeros((z_stack.shape[0], z_stack.shape[0]), dtype=float)
        offset = 0
        for item in selected:
            dimension = item.z.shape[0]
            R_stack[offset:offset + dimension, offset:offset + dimension] = item.R
            offset += dimension

        diagnostics = rank_aware_correlated_update(
            self.kf, z_stack, R=R_stack, H=H_stack, M=M_stack,
            rcond=self.rank_rcond)
        diagnostics.update({
            "accepted_ids": [item.observation_id for item in selected],
            "duplicate_ids": duplicate_ids,
            "conflict_ids": conflict_ids,
        })

        if self.deduplicate_across_calls and current_epoch is not None:
            for item in selected:
                self._seen_signatures.add(self._signature(item, current_epoch))

        result = FusionStepResult(
            sequence=sequence, status="updated",
            effective_dimension=diagnostics["effective_dimension"],
            measurement_dimension=diagnostics["measurement_dimension"],
            rank=diagnostics["rank"], condition=diagnostics["condition"],
            mahalanobis=diagnostics["mahalanobis"], epoch=current_epoch,
            accepted_ids=[item.observation_id for item in selected],
            duplicate_ids=duplicate_records,
            conflict_ids=conflict_records,
            diagnostics=diagnostics,
            innovation=diagnostics["innovation"],
            x_before=x_before, P_before=P_before,
            x_after=self.kf.x.copy(), P_after=self.kf.P.copy())
        self.journal.append(result)
        self.events.append(result)
        return result

    @staticmethod
    def _decision(item: _CanonicalObservation, status: str, reason: str,
                  info: Dict[str, Any], duplicate_of: Optional[str] = None) -> Dict[str, Any]:
        decision = {
            "observation_id": item.observation_id,
            "probe_id": item.observation.probe_id,
            "reference_id": item.observation.reference_id,
            "status": status,
            "reason": reason,
            "mahalanobis": info["mahalanobis"],
            "residual": info["residual"].ravel().tolist(),
        }
        if duplicate_of is not None:
            decision["duplicate_of"] = duplicate_of
        return decision

    @staticmethod
    def _signature(item: _CanonicalObservation, epoch: Any) -> tuple:
        geometry = np.round(item.H.ravel(), 12).tobytes()
        values = np.round(item.z.ravel(), 12).tobytes()
        return (str(item.observation.reference_id), str(epoch), geometry, values)

    @staticmethod
    def _geometry_clusters(canonical: List[_CanonicalObservation]) -> List[List[int]]:
        parent = list(range(len(canonical)))

        def find(index: int) -> int:
            while parent[index] != index:
                parent[index] = parent[parent[index]]
                index = parent[index]
            return index

        def union(left: int, right: int) -> None:
            left_root = find(left)
            right_root = find(right)
            if left_root != right_root:
                parent[right_root] = left_root

        for left in range(len(canonical)):
            for right in range(left + 1, len(canonical)):
                if _parallel_scalar_rows(canonical[left], canonical[right]):
                    union(left, right)

        clusters: Dict[int, List[int]] = {}
        for index in range(len(canonical)):
            clusters.setdefault(find(index), []).append(index)
        return list(clusters.values())


def fuse_reference_sequence(sequence: Sequence[Any], dim_x: int = 2,
                             x0: ArrayLike = None, P0: ArrayLike = None,
                             kf: Optional[KalmanFilter] = None,
                             **kwargs: Any) -> tuple:
    """Process an ordered sequence of observation groups."""
    engine = ReferenceFusionFilter(kf=kf, dim_x=dim_x, x0=x0, P0=P0, **kwargs)
    reports = [engine.update(group) for group in sequence]
    return engine, reports


def replay_reference_sequence(sequence: Sequence[Any], dim_x: int = 2,
                             x0: ArrayLike = None, P0: ArrayLike = None,
                             kf: Optional[KalmanFilter] = None,
                             **kwargs: Any) -> ReferenceFusionFilter:
    """Replay a sequence and return the fresh engine with ordered reports."""
    engine, _ = fuse_reference_sequence(
        sequence, dim_x=dim_x, x0=x0, P0=P0, kf=kf, **kwargs)
    return engine
