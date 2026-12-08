import gc
import json
import tracemalloc

import numpy as np
import pytest

import autograd as ag
from autograd.spectral_audit import (
    DEFAULT_PROJECTION_TOLERANCE,
    MEMORY_LIMIT_BYTES,
    audit_batch,
    audit_column_reorder,
    audit_matrix,
    build_gap_matrix,
    run_replay,
)

DIMENSION = 16
NAMES = tuple(f"field_{index:02d}" for index in range(DIMENSION))
SWAP_LAST_TWO = np.arange(DIMENSION)
SWAP_LAST_TWO[DIMENSION - 2], SWAP_LAST_TWO[DIMENSION - 1] = (
    DIMENSION - 1,
    DIMENSION - 2,
)


@pytest.fixture(scope="module")
def rotation():
    generator = np.random.default_rng(110)
    orthogonal, _ = np.linalg.qr(generator.normal(size=(DIMENSION, DIMENSION)))
    return orthogonal


@pytest.mark.parametrize("gap", [0.0, 1e-10, 1e-4])
def test_prescribed_16d_gaps_are_reorder_invariant(gap, rotation):
    original, _ = build_gap_matrix(gap, DIMENSION, rotation)
    reordered = original[np.ix_(SWAP_LAST_TWO, SWAP_LAST_TWO)]

    result = audit_column_reorder(
        original,
        reordered,
        permutation=SWAP_LAST_TWO,
        original_names=NAMES,
        tolerance=1e-7,
    )
    comparison = result.comparison

    assert comparison.consistent
    assert comparison.projection_error < DEFAULT_PROJECTION_TOLERANCE
    assert comparison.max_projection_max_abs_error < DEFAULT_PROJECTION_TOLERANCE
    assert comparison.max_projection_frobenius_error < DEFAULT_PROJECTION_TOLERANCE
    assert comparison.max_field_energy_error < DEFAULT_PROJECTION_TOLERANCE
    assert result.mapped_reordered.feature_names == NAMES

    report = result.original
    groups_by_indices = {group.eigenvalue_indices: group for group in report.groups}
    unresolved_expected = gap <= 1e-7
    assert len(report.groups) == (15 if unresolved_expected else 16)

    evidence_rows = report.evidence_rows()
    if unresolved_expected:
        cluster = groups_by_indices[(14, 15)]
        assert cluster.is_subspace
        assert cluster.dimension == 2
        assert cluster.granularity in {"exact_subspace", "tolerance_subspace"}

        cluster_rows = [
            row
            for row in evidence_rows
            if row["scope"] == "identifiable_subspace" and row["group_id"] == cluster.group_id
        ]
        assert len(cluster_rows) == 1
        assert cluster_rows[0]["direction_attributions"] is None
        assert len(cluster_rows[0]["field_energy"]) == DIMENSION
        assert sum(row["scope"] == "distinct_direction" for row in evidence_rows) == 14
    else:
        close_groups = [groups_by_indices[(14,)], groups_by_indices[(15,)]]
        assert all(not group.is_subspace for group in close_groups)
        assert all(group.granularity == "distinct_direction" for group in close_groups)
        assert sum(row["scope"] == "distinct_direction" for row in evidence_rows) == 16
        close_rows = [
            row
            for row in evidence_rows
            if row["scope"] == "distinct_direction" and abs(row["eigenvalue"] - 2.0) < 1e-12
        ]
        assert len(close_rows) == 1


def test_128_row_feature_matrices_have_same_gram_subspace_contract():
    generator = np.random.default_rng(20261209)
    orthonormal_rows, _ = np.linalg.qr(generator.normal(size=(128, DIMENSION)))
    rotation, _ = np.linalg.qr(generator.normal(size=(DIMENSION, DIMENSION)))

    for gap in (0.0, 1e-10, 1e-4):
        eigenvalues = np.concatenate((np.linspace(0.2, 1.8, DIMENSION - 2), [2.0, 2.0 + gap]))
        feature_matrix = (orthonormal_rows * np.sqrt(eigenvalues)) @ rotation.T
        reordered = feature_matrix[:, SWAP_LAST_TWO]

        result = audit_column_reorder(
            feature_matrix,
            reordered,
            permutation=SWAP_LAST_TWO,
            original_names=NAMES,
        )
        assert result.original.matrix_kind == "feature_rows"
        assert result.comparison.consistent
        assert result.comparison.projection_error < 1e-7


def test_name_order_inference_maps_separated_directions_to_fields():
    names = ("alpha", "beta", "high_a", "high_b")
    original = np.diag([0.1, 0.2, 2.0, 2.0 + 1e-4])
    permutation = np.array([0, 1, 3, 2])
    reordered_names = tuple(names[index] for index in permutation)
    reordered = original[np.ix_(permutation, permutation)]

    result = audit_column_reorder(
        original,
        reordered,
        original_names=names,
        reordered_names=reordered_names,
    )

    assert result.permutation == tuple(int(index) for index in permutation)
    assert result.comparison.consistent
    rows = result.mapped_reordered.evidence_rows()
    low_gap_row = next(
        row for row in rows if row["scope"] == "distinct_direction" and abs(row["eigenvalue"] - 2.0) < 1e-12
    )
    high_gap_row = next(
        row
        for row in rows
        if row["scope"] == "distinct_direction" and abs(row["eigenvalue"] - (2.0 + 1e-4)) < 1e-12
    )
    assert low_gap_row["dominant_fields"][0] == "high_a"
    assert high_gap_row["dominant_fields"][0] == "high_b"


def test_tied_columns_are_reported_only_as_a_subspace():
    names = ("alpha", "beta", "high_a", "high_b")
    original = np.diag([0.1, 0.2, 2.0, 2.0])
    permutation = np.array([0, 1, 3, 2])
    reordered = original[np.ix_(permutation, permutation)]

    result = audit_column_reorder(
        original,
        reordered,
        permutation=permutation,
        original_names=names,
    )
    cluster = next(group for group in result.mapped_reordered.groups if group.is_subspace)
    energy = dict(zip(names, cluster.field_energy, strict=True))

    assert cluster.eigenvalue_indices == (2, 3)
    assert energy["high_a"] == pytest.approx(1.0, abs=1e-12)
    assert energy["high_b"] == pytest.approx(1.0, abs=1e-12)
    row = next(row for row in result.mapped_reordered.evidence_rows() if row["group_id"] == cluster.group_id)
    assert row["scope"] == "identifiable_subspace"
    assert row["direction_attributions"] is None


def test_batch_of_256_matrices_with_128_rows_stays_under_memory_limit():
    generator = np.random.default_rng(20261209)
    batch = generator.normal(size=(256, 128, DIMENSION))

    gc.collect()
    tracemalloc.start()
    try:
        reports = audit_batch(batch, NAMES)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(reports) == 256
    assert all(report.status == "supported" for report in reports)
    assert all(report.matrix_kind == "feature_rows" for report in reports)
    assert peak_bytes < MEMORY_LIMIT_BYTES


def test_batch_accepts_list_and_preserves_identifiers():
    matrices = [np.random.default_rng(index).normal(size=(32, DIMENSION)) for index in range(4)]
    reports = audit_batch(matrices, NAMES, matrix_ids=["a", "b", "c", "d"])

    assert [report.matrix_id for report in reports] == ["a", "b", "c", "d"]
    assert all(report.matrix_kind == "feature_rows" for report in reports)


def test_exported_report_is_json_serializable():
    rotation, _ = np.linalg.qr(np.random.default_rng(8).normal(size=(4, 4)))
    matrix, _ = build_gap_matrix(0.0, dimension=4, rotation=rotation)
    report = audit_matrix(matrix, ["a", "b", "c", "d"])

    serialized = json.dumps(report.to_dict(), ensure_ascii=False)
    assert "identifiable_subspace" in serialized
    assert json.loads(serialized)["status"] == "supported"


def test_invalid_inputs_and_permutations_raise():
    report = audit_matrix(np.eye(4), ["a", "b", "c", "d"])

    with pytest.raises(ValueError, match="exactly one index"):
        from autograd.spectral_audit import map_report_to_order

        map_report_to_order(report, [0, 1, 2])
    with pytest.raises(ValueError, match="permutation"):
        from autograd.spectral_audit import map_report_to_order

        map_report_to_order(report, [0, 1, 2, 2])
    with pytest.raises(ValueError, match="feature names"):
        audit_matrix(np.ones((3, 3)), ["a", "b"])
    with pytest.raises(ValueError, match="NaN or infinite"):
        audit_matrix(np.full((2, 2), np.nan))


def test_package_exports_public_audit_api():
    assert ag.audit_matrix is audit_matrix
    assert ag.audit_column_reorder is audit_column_reorder
    assert ag.audit_batch is audit_batch
    assert ag.run_replay is run_replay


def test_acceptance_replay_function_meets_contract():
    result = run_replay()

    assert len(result["gaps"]) == 3
    assert result["worst_projection_error"] < DEFAULT_PROJECTION_TOLERANCE
    assert result["batch_reports"] == 256
    assert result["batch_traced_peak_bytes"] < MEMORY_LIMIT_BYTES
