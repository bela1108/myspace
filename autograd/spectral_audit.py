"""Order-invariant spectral evidence for feature-audit matrices.

A column permutation changes the coordinates of a feature matrix but not its
spectrum.  Individual eigenvectors inside a repeated or numerically unresolved
eigenvalue cluster are arbitrary rotations, so an exporter must not attribute
evidence to one selected vector in that cluster.  This module groups nearby
eigenvalues into identifiable subspaces, maps those subspaces back to the
original field order, and keeps clearly separated directions individually
attributed.
"""

from __future__ import annotations

import gc
import tracemalloc
from dataclasses import dataclass, replace
from typing import Any, Iterator, Sequence

import numpy as np

DEFAULT_SPECTRAL_TOLERANCE = 1e-7
DEFAULT_PROJECTION_TOLERANCE = 1e-7
MEMORY_LIMIT_BYTES = 12 * 1024**2
_NUMERICAL_GAP_SCALE = 1e-12


@dataclass(frozen=True, eq=False)
class SpectralGroup:
    """One identifiable spectral direction or unresolved subspace."""

    group_id: int
    eigenvalue_indices: tuple[int, ...]
    eigenvalues: tuple[float, ...]
    basis: np.ndarray
    field_energy: np.ndarray
    granularity: str
    cluster_gap: float

    @property
    def dimension(self) -> int:
        return int(self.basis.shape[1])

    @property
    def is_subspace(self) -> bool:
        return self.dimension > 1


@dataclass(frozen=True, eq=False)
class SpectralAuditReport:
    """Audit result for one matrix in the supplied field order."""

    matrix_id: Any
    matrix_kind: str
    feature_names: tuple[str, ...]
    eigenvalues: tuple[float, ...]
    groups: tuple[SpectralGroup, ...]
    tolerance: float
    status: str = "supported"

    def group(self, group_id: int) -> SpectralGroup:
        for group in self.groups:
            if group.group_id == group_id:
                return group
        raise KeyError(f"unknown spectral group: {group_id}")

    def projector(self, group_id: int) -> np.ndarray:
        basis = self.group(group_id).basis
        return basis @ basis.T

    def evidence_rows(self, top_fields: int | None = None) -> list[dict[str, Any]]:
        """Build export rows at the legally attributable granularity."""
        rows: list[dict[str, Any]] = []
        for group in self.groups:
            energies = [
                (name, float(group.field_energy[index])) for index, name in enumerate(self.feature_names)
            ]
            dominant = [name for name, _ in sorted(energies, key=lambda item: (-item[1], item[0]))[:5]]

            if group.is_subspace:
                rows.append(
                    {
                        "evidence_id": f"{self.matrix_id}:subspace:{group.group_id}",
                        "scope": "identifiable_subspace",
                        "status": "indistinguishable_directions",
                        "group_id": group.group_id,
                        "eigenvalue_indices": list(group.eigenvalue_indices),
                        "eigenvalues": list(group.eigenvalues),
                        "subspace_dimension": group.dimension,
                        "cluster_gap": group.cluster_gap,
                        "field_energy": {name: energy for name, energy in energies},
                        "dominant_fields": dominant,
                        "direction_attributions": None,
                    }
                )
                continue

            loading = group.basis[:, 0]
            attributions = [
                {
                    "field": name,
                    "loading": float(loading[index]),
                    "squared_loading": float(group.field_energy[index]),
                }
                for index, name in enumerate(self.feature_names)
            ]
            attributions.sort(key=lambda item: (-abs(item["loading"]), item["field"]))
            if top_fields is not None:
                attributions = attributions[:top_fields]

            rows.append(
                {
                    "evidence_id": f"{self.matrix_id}:direction:{group.group_id}",
                    "scope": "distinct_direction",
                    "status": "supported",
                    "group_id": group.group_id,
                    "eigenvalue_index": group.eigenvalue_indices[0],
                    "eigenvalue": group.eigenvalues[0],
                    "field_attributions": attributions,
                    "dominant_fields": [item["field"] for item in attributions[:5]],
                }
            )
        return rows

    def to_dict(self, include_basis: bool = False) -> dict[str, Any]:
        result = {
            "matrix_id": self.matrix_id,
            "matrix_kind": self.matrix_kind,
            "status": self.status,
            "tolerance": self.tolerance,
            "feature_names": list(self.feature_names),
            "eigenvalues": list(self.eigenvalues),
            "groups": [],
            "evidence_rows": self.evidence_rows(),
        }
        for group in self.groups:
            item = {
                "group_id": group.group_id,
                "eigenvalue_indices": list(group.eigenvalue_indices),
                "eigenvalues": list(group.eigenvalues),
                "granularity": group.granularity,
                "cluster_gap": group.cluster_gap,
                "dimension": group.dimension,
                "field_energy": group.field_energy.tolist(),
            }
            if include_basis:
                item["basis"] = group.basis.tolist()
            result["groups"].append(item)
        return result


@dataclass(frozen=True)
class GroupProjectionComparison:
    group_id: int
    eigenvalue_indices: tuple[int, ...]
    projection_operator_error: float
    projection_frobenius_error: float
    projection_max_abs_error: float
    field_energy_error: float
    granularity_match: bool


@dataclass(frozen=True)
class ReorderComparison:
    consistent: bool
    projection_error: float
    max_projection_operator_error: float
    max_projection_frobenius_error: float
    max_projection_max_abs_error: float
    max_field_energy_error: float
    max_eigenvalue_error: float
    status_match: bool
    group_count_match: bool
    groups: tuple[GroupProjectionComparison, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "consistent": self.consistent,
            "projection_error": self.projection_error,
            "max_projection_operator_error": self.max_projection_operator_error,
            "max_projection_frobenius_error": self.max_projection_frobenius_error,
            "max_projection_max_abs_error": self.max_projection_max_abs_error,
            "max_field_energy_error": self.max_field_energy_error,
            "max_eigenvalue_error": self.max_eigenvalue_error,
            "status_match": self.status_match,
            "group_count_match": self.group_count_match,
            "groups": [group.__dict__ for group in self.groups],
        }


@dataclass(frozen=True)
class ReorderAuditResult:
    original: SpectralAuditReport
    reordered: SpectralAuditReport
    mapped_reordered: SpectralAuditReport
    comparison: ReorderComparison
    permutation: tuple[int, ...]


def _validate_feature_names(feature_names: Sequence[str] | None, dimension: int) -> tuple[str, ...]:
    if feature_names is None:
        return tuple(f"field_{index:02d}" for index in range(dimension))
    names = tuple(str(name) for name in feature_names)
    if len(names) != dimension:
        raise ValueError(f"expected {dimension} feature names, got {len(names)}")
    if len(set(names)) != len(names):
        raise ValueError("feature names must be unique")
    return names


def _spectrum_from_matrix(matrix: np.ndarray, matrix_kind: str) -> tuple[tuple[int, ...], str, np.ndarray]:
    array = np.asarray(matrix, dtype=float)
    if array.ndim != 2:
        raise ValueError("spectral audit expects a two-dimensional matrix")

    if matrix_kind == "auto":
        kind = "spectral" if array.shape[0] == array.shape[1] else "feature_rows"
    elif matrix_kind in ("spectral", "feature_rows"):
        kind = matrix_kind
    else:
        raise ValueError("matrix_kind must be 'auto', 'spectral', or 'feature_rows'")

    spectrum = array.T @ array if kind == "feature_rows" else array
    if not np.all(np.isfinite(spectrum)):
        raise ValueError("spectral matrix contains NaN or infinite values")

    spectrum = 0.5 * (spectrum + spectrum.T)
    return array.shape, kind, spectrum


def _cluster_eigenvalue_indices(eigenvalues: np.ndarray, tolerance: float) -> tuple[tuple[int, ...], ...]:
    clusters: list[tuple[int, ...]] = []
    start = 0
    for position in range(eigenvalues.shape[0] - 1):
        gap = float(eigenvalues[position + 1] - eigenvalues[position])
        scale = max(
            1.0,
            abs(float(eigenvalues[position])),
            abs(float(eigenvalues[position + 1])),
        )
        effective_tolerance = tolerance + _NUMERICAL_GAP_SCALE * scale
        if gap > effective_tolerance:
            clusters.append(tuple(range(start, position + 1)))
            start = position + 1
    clusters.append(tuple(range(start, eigenvalues.shape[0])))
    return tuple(clusters)


def audit_matrix(
    matrix: np.ndarray,
    feature_names: Sequence[str] | None = None,
    *,
    tolerance: float = DEFAULT_SPECTRAL_TOLERANCE,
    matrix_id: Any = "matrix",
    matrix_kind: str = "auto",
) -> SpectralAuditReport:
    """Audit one matrix and group eigenvalues unresolved at tolerance.

    A square matrix is treated as the symmetric spectral matrix.  A
    (rows, features) matrix is audited through the Gram spectrum X.T @ X.
    Eigenvalues are ascending, as returned by numpy.linalg.eigh.
    """
    if tolerance < 0:
        raise ValueError("tolerance must be nonnegative")

    _, kind, spectrum = _spectrum_from_matrix(matrix, matrix_kind)
    dimension = spectrum.shape[0]
    names = _validate_feature_names(feature_names, dimension)
    eigenvalues, eigenvectors = np.linalg.eigh(spectrum)

    groups: list[SpectralGroup] = []
    for group_id, indices in enumerate(_cluster_eigenvalue_indices(eigenvalues, tolerance)):
        index_tuple = tuple(int(index) for index in indices)
        values = tuple(float(eigenvalues[index]) for index in index_tuple)
        basis = np.array(eigenvectors[:, list(index_tuple)], dtype=float, copy=True)
        field_energy = np.sum(basis * basis, axis=1)

        if len(index_tuple) == 1:
            granularity = "distinct_direction"
            cluster_gap = 0.0
        else:
            cluster_gap = max(values[index + 1] - values[index] for index in range(len(values) - 1))
            granularity = "exact_subspace" if cluster_gap == 0.0 else "tolerance_subspace"

        groups.append(
            SpectralGroup(
                group_id=group_id,
                eigenvalue_indices=index_tuple,
                eigenvalues=values,
                basis=basis,
                field_energy=field_energy,
                granularity=granularity,
                cluster_gap=float(cluster_gap),
            )
        )

    return SpectralAuditReport(
        matrix_id=matrix_id,
        matrix_kind=kind,
        feature_names=names,
        eigenvalues=tuple(float(value) for value in eigenvalues),
        groups=tuple(groups),
        tolerance=float(tolerance),
    )


def map_report_to_order(
    report: SpectralAuditReport,
    permutation: Sequence[int],
    feature_names: Sequence[str] | None = None,
) -> SpectralAuditReport:
    """Map a reordered report back to the original field order.

    permutation[new_index] = old_index means
    reordered[:, new_index] = original[:, permutation[new_index]].
    """
    perm = np.asarray(permutation, dtype=int)
    dimension = len(report.feature_names)
    if perm.shape != (dimension,) or np.any(perm < 0) or np.any(perm >= dimension):
        raise ValueError("permutation must contain exactly one index for each field")
    if len(np.unique(perm)) != dimension:
        raise ValueError("permutation must be a permutation of the field indices")

    if feature_names is None:
        mapped_names: list[str | None] = [None] * dimension
        for new_index, old_index in enumerate(perm):
            mapped_names[int(old_index)] = report.feature_names[new_index]
        names = tuple(name for name in mapped_names if name is not None)
    else:
        names = _validate_feature_names(feature_names, dimension)

    mapped_groups: list[SpectralGroup] = []
    for group in report.groups:
        basis = np.empty_like(group.basis)
        field_energy = np.empty_like(group.field_energy)
        basis[perm, :] = group.basis
        field_energy[perm] = group.field_energy
        mapped_groups.append(replace(group, basis=basis, field_energy=field_energy))

    return replace(
        report,
        matrix_id=f"{report.matrix_id}:mapped",
        feature_names=names,
        groups=tuple(mapped_groups),
    )


def _projector_errors(basis_a: np.ndarray, basis_b: np.ndarray) -> tuple[float, float, float]:
    projector_a = basis_a @ basis_a.T
    projector_b = basis_b @ basis_b.T
    difference = projector_a - projector_b
    return (
        float(np.linalg.norm(difference, ord=2)),
        float(np.linalg.norm(difference, ord="fro")),
        float(np.max(np.abs(difference))),
    )


def compare_reports(
    original: SpectralAuditReport,
    reordered: SpectralAuditReport,
    *,
    projection_tolerance: float = DEFAULT_PROJECTION_TOLERANCE,
    field_tolerance: float = DEFAULT_PROJECTION_TOLERANCE,
    eigenvalue_tolerance: float = DEFAULT_PROJECTION_TOLERANCE,
) -> ReorderComparison:
    """Compare reports after both are in original field coordinates."""
    original_groups = {group.eigenvalue_indices: group for group in original.groups}
    group_comparisons: list[GroupProjectionComparison] = []

    max_operator = 0.0
    max_frobenius = 0.0
    max_max_abs = 0.0
    max_field_error = 0.0

    for reordered_group in reordered.groups:
        original_group = original_groups.get(reordered_group.eigenvalue_indices)
        if original_group is None:
            raise ValueError("reports have different spectral cluster structure")

        operator_error, frobenius_error, max_abs_error = _projector_errors(
            original_group.basis, reordered_group.basis
        )
        field_error = float(np.max(np.abs(original_group.field_energy - reordered_group.field_energy)))
        max_operator = max(max_operator, operator_error)
        max_frobenius = max(max_frobenius, frobenius_error)
        max_max_abs = max(max_max_abs, max_abs_error)
        max_field_error = max(max_field_error, field_error)

        group_comparisons.append(
            GroupProjectionComparison(
                group_id=reordered_group.group_id,
                eigenvalue_indices=reordered_group.eigenvalue_indices,
                projection_operator_error=operator_error,
                projection_frobenius_error=frobenius_error,
                projection_max_abs_error=max_abs_error,
                field_energy_error=field_error,
                granularity_match=original_group.granularity == reordered_group.granularity,
            )
        )

    if len(original.eigenvalues) == len(reordered.eigenvalues):
        eigenvalue_error = max(
            abs(left - right)
            for left, right in zip(original.eigenvalues, reordered.eigenvalues, strict=True)
        )
    else:
        eigenvalue_error = float("inf")

    status_match = original.status == reordered.status
    group_count_match = len(original.groups) == len(reordered.groups)
    granularity_match = all(item.granularity_match for item in group_comparisons)
    consistent = (
        status_match
        and group_count_match
        and granularity_match
        and max_operator < projection_tolerance
        and max_max_abs < projection_tolerance
        and max_frobenius < projection_tolerance
        and max_field_error < field_tolerance
        and eigenvalue_error < eigenvalue_tolerance
    )

    return ReorderComparison(
        consistent=consistent,
        projection_error=max_operator,
        max_projection_operator_error=max_operator,
        max_projection_frobenius_error=max_frobenius,
        max_projection_max_abs_error=max_max_abs,
        max_field_energy_error=max_field_error,
        max_eigenvalue_error=eigenvalue_error,
        status_match=status_match,
        group_count_match=group_count_match,
        groups=tuple(group_comparisons),
    )


def audit_column_reorder(
    original: np.ndarray,
    reordered: np.ndarray,
    permutation: Sequence[int] | None = None,
    *,
    original_names: Sequence[str] | None = None,
    reordered_names: Sequence[str] | None = None,
    tolerance: float = DEFAULT_SPECTRAL_TOLERANCE,
    projection_tolerance: float = DEFAULT_PROJECTION_TOLERANCE,
) -> ReorderAuditResult:
    """Audit an original/reordered pair and map reordered evidence back."""
    original_report = audit_matrix(original, original_names, tolerance=tolerance, matrix_id="original")

    if permutation is None:
        if original_names is None or reordered_names is None:
            raise ValueError("provide permutation or both name sequences")
        original_name_list = tuple(str(name) for name in original_names)
        reordered_name_list = tuple(str(name) for name in reordered_names)
        permutation = tuple(original_name_list.index(name) for name in reordered_name_list)
    else:
        permutation = tuple(int(index) for index in permutation)

    if reordered_names is None:
        reordered_names = tuple(original_report.feature_names[index] for index in permutation)

    reordered_report = audit_matrix(reordered, reordered_names, tolerance=tolerance, matrix_id="reordered")
    mapped_report = map_report_to_order(reordered_report, permutation, original_names)
    comparison = compare_reports(
        original_report,
        mapped_report,
        projection_tolerance=projection_tolerance,
    )
    return ReorderAuditResult(
        original=original_report,
        reordered=reordered_report,
        mapped_reordered=mapped_report,
        comparison=comparison,
        permutation=permutation,
    )


def _iter_matrices(matrices: Any) -> Iterator[np.ndarray]:
    if isinstance(matrices, np.ndarray):
        if matrices.ndim == 2:
            yield matrices
        elif matrices.ndim == 3:
            for matrix in matrices:
                yield matrix
        else:
            raise ValueError("batch matrices must have shape (batch, rows, features)")
        return

    for matrix in matrices:
        yield np.asarray(matrix, dtype=float)


def iter_spectral_audits(
    matrices: Any,
    feature_names: Sequence[str] | None = None,
    *,
    tolerance: float = DEFAULT_SPECTRAL_TOLERANCE,
    matrix_ids: Sequence[Any] | None = None,
) -> Iterator[SpectralAuditReport]:
    """Yield audits one matrix at a time so eigensolver state is released."""
    for index, matrix in enumerate(_iter_matrices(matrices)):
        matrix_id = matrix_ids[index] if matrix_ids is not None else index
        yield audit_matrix(matrix, feature_names, tolerance=tolerance, matrix_id=matrix_id)


def audit_batch(
    matrices: Any,
    feature_names: Sequence[str] | None = None,
    *,
    tolerance: float = DEFAULT_SPECTRAL_TOLERANCE,
    matrix_ids: Sequence[Any] | None = None,
) -> tuple[SpectralAuditReport, ...]:
    """Audit a batch without retaining raw per-matrix eigensolver state."""
    return tuple(
        iter_spectral_audits(
            matrices,
            feature_names,
            tolerance=tolerance,
            matrix_ids=matrix_ids,
        )
    )


def build_gap_matrix(
    gap: float,
    dimension: int = 16,
    rotation: np.ndarray | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Build a symmetric matrix with one prescribed top eigenvalue gap."""
    if dimension < 3:
        raise ValueError("dimension must be at least 3")
    lower_values = np.linspace(0.2, 1.8, dimension - 2)
    eigenvalues = np.concatenate((lower_values, np.asarray([2.0, 2.0 + gap])))
    if rotation is None:
        generator = np.random.default_rng(20261209)
        rotation, _ = np.linalg.qr(generator.normal(size=(dimension, dimension)))
    return rotation @ np.diag(eigenvalues) @ rotation.T, eigenvalues


def run_replay() -> dict[str, Any]:
    """Run the required gap, reorder-invariance, and batch-memory replay."""
    dimension = 16
    names = tuple(f"field_{index:02d}" for index in range(dimension))
    generator = np.random.default_rng(20261209)
    rotation, _ = np.linalg.qr(generator.normal(size=(dimension, dimension)))
    permutation = np.arange(dimension)
    permutation[dimension - 2], permutation[dimension - 1] = (
        dimension - 1,
        dimension - 2,
    )

    worst_projection_error = 0.0
    gap_results: list[dict[str, Any]] = []
    for gap in (0.0, 1e-10, 1e-4):
        original, _ = build_gap_matrix(gap, dimension, rotation)
        reordered = original[np.ix_(permutation, permutation)]
        result = audit_column_reorder(
            original,
            reordered,
            permutation=permutation,
            original_names=names,
            tolerance=DEFAULT_SPECTRAL_TOLERANCE,
        )
        comparison = result.comparison
        merged_cluster = any(group.is_subspace for group in result.original.groups)
        expected_merged = gap <= DEFAULT_SPECTRAL_TOLERANCE
        if comparison.projection_error >= DEFAULT_PROJECTION_TOLERANCE:
            raise RuntimeError(
                f"gap={gap}: projection error {comparison.projection_error} "
                f"exceeds {DEFAULT_PROJECTION_TOLERANCE}"
            )
        if comparison.max_projection_frobenius_error >= DEFAULT_PROJECTION_TOLERANCE:
            raise RuntimeError("gap=" + str(gap) + ": Frobenius projection error")
        if merged_cluster != expected_merged or not comparison.consistent:
            raise RuntimeError(f"gap={gap}: grouping/reorder state is inconsistent")

        worst_projection_error = max(
            worst_projection_error,
            comparison.projection_error,
            comparison.max_projection_max_abs_error,
            comparison.max_projection_frobenius_error,
            comparison.max_field_energy_error,
        )
        gap_results.append(
            {
                "gap": gap,
                "groups": len(result.original.groups),
                "merged_subspace": merged_cluster,
                "projection_operator_error": comparison.projection_error,
                "projection_frobenius_error": comparison.max_projection_frobenius_error,
                "projection_max_abs_error": comparison.max_projection_max_abs_error,
                "field_energy_error": comparison.max_field_energy_error,
            }
        )
        print(
            f"gap={gap:<8.0e} groups={len(result.original.groups):2d} "
            f"merged={merged_cluster} projection_err={comparison.projection_error:.3e} "
            f"field_err={comparison.max_field_energy_error:.3e}"
        )

    batch_generator = np.random.default_rng(20261210)
    batch = batch_generator.normal(size=(256, 128, dimension))
    gc.collect()
    tracemalloc.start()
    reports = audit_batch(batch, names)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    if len(reports) != 256:
        raise RuntimeError("batch did not return 256 reports")
    if any(report.status != "supported" for report in reports):
        raise RuntimeError("batch contains unsupported reports")
    if peak_bytes >= MEMORY_LIMIT_BYTES:
        raise RuntimeError(f"batch traced peak {peak_bytes} bytes exceeds {MEMORY_LIMIT_BYTES}")

    print(
        f"batch=256x128x16 reports={len(reports)} "
        f"traced_peak={peak_bytes / 1024**2:.3f} MiB "
        f"limit={MEMORY_LIMIT_BYTES / 1024**2:.0f} MiB"
    )
    print(f"worst_replay_error={worst_projection_error:.3e}")

    return {
        "gaps": gap_results,
        "worst_projection_error": worst_projection_error,
        "batch_reports": len(reports),
        "batch_traced_peak_bytes": peak_bytes,
        "memory_limit_bytes": MEMORY_LIMIT_BYTES,
    }


def main() -> int:
    run_replay()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
