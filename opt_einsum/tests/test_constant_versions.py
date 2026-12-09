"""Tests for versioned static constants in reusable contractions."""

from __future__ import annotations

import numpy as np
import pytest

import opt_einsum as oe
from opt_einsum import ConstantVersionRegistry

EQUATION = "ab,bc,cd->ad"
DIMENSION = 8
MIB = 1024 * 1024


@pytest.fixture
def calibration_versions() -> tuple[list[tuple[str, np.ndarray, np.ndarray]], np.ndarray]:
    rng = np.random.default_rng(20261209)
    versions = []
    for revision in range(9):
        matrix_a = rng.normal(size=(DIMENSION, DIMENSION)) * (1.0 + 0.1 * revision)
        matrix_b = rng.normal(size=(DIMENSION, DIMENSION)) * (1.0 - 0.025 * revision)
        versions.append((f"cal-{revision:02d}", matrix_a, matrix_b))
    return versions, rng.normal(size=(DIMENSION, DIMENSION))


@pytest.fixture
def expression(calibration_versions):
    versions, _ = calibration_versions
    _, initial_a, initial_b = versions[0]
    return oe.contract_expression(EQUATION, initial_a, initial_b, (DIMENSION, DIMENSION), constants=[0, 1])


def test_switch_first_request_matches_fresh_run(expression, calibration_versions):
    versions, dynamic_input = calibration_versions
    assert expression(dynamic_input)[0, 0] == pytest.approx((versions[0][1] @ versions[0][2] @ dynamic_input)[0, 0])

    for version_id, matrix_a, matrix_b in versions[1:]:
        expression.register_constant_version(version_id, [matrix_a, matrix_b])
        first_result = expression(dynamic_input)
        independent = oe.contract(EQUATION, matrix_a, matrix_b, dynamic_input)
        fresh = oe.contract_expression(EQUATION, matrix_a, matrix_b, (DIMENSION, DIMENSION), constants=[0, 1])(
            dynamic_input
        )
        np.testing.assert_allclose(first_result, independent, rtol=1e-12, atol=1e-12)
        np.testing.assert_allclose(first_result, fresh, rtol=1e-12, atol=1e-12)
        assert expression.active_constant_version_id == version_id


def test_256_inputs_interleaved_with_eight_switches(expression, calibration_versions):
    versions, _ = calibration_versions
    rng = np.random.default_rng(20261210)
    inputs = [rng.normal(size=(DIMENSION, DIMENSION)) for _ in range(256)]
    switch_at = {28 + 28 * index: revision for index, revision in enumerate(range(1, 9))}
    active_revision = 0
    switch_checks = 0

    expression.register_constant_version("cal-00", versions[0][1:], activate=True)
    for request_index, dynamic_input in enumerate(inputs):
        if request_index in switch_at:
            active_revision = switch_at[request_index]
            version_id, matrix_a, matrix_b = versions[active_revision]
            expression.register_constant_version(version_id, [matrix_a, matrix_b], activate=True)
            switched_result = expression(dynamic_input)
            np.testing.assert_allclose(switched_result, matrix_a @ matrix_b @ dynamic_input, rtol=1e-10, atol=1e-10)
            switch_checks += 1

        _, matrix_a, matrix_b = versions[active_revision]
        result = expression(dynamic_input)
        np.testing.assert_allclose(result, matrix_a @ matrix_b @ dynamic_input, rtol=1e-10, atol=1e-10)

    assert switch_checks == 8
    assert active_revision == 8
    assert expression.active_constant_version_id == versions[8][0]


def test_failed_registration_does_not_pollute_active_version(expression, calibration_versions):
    versions, dynamic_input = calibration_versions
    expression.register_constant_version("cal-01", [versions[1][1], versions[1][2]], activate=True)
    previous_result = expression(dynamic_input).copy()

    with pytest.raises(ValueError, match="shape"):
        expression.register_constant_version("invalid", [np.eye(7), np.eye(8)], activate=True)
    with pytest.raises(ValueError, match="already registered with different constants"):
        expression.register_constant_version("cal-01", [versions[2][1], versions[2][2]])
    with pytest.raises(KeyError, match="Unknown constant version"):
        expression.activate_constant_version("missing")

    assert expression.active_constant_version_id == "cal-01"
    np.testing.assert_allclose(expression(dynamic_input), previous_result, rtol=1e-12, atol=1e-12)


def test_duplicate_registration_is_idempotent(expression, calibration_versions):
    versions, dynamic_input = calibration_versions
    version_id, matrix_a, matrix_b = versions[1]
    first = expression.register_constant_version(version_id, [matrix_a, matrix_b])
    ids = expression.constant_version_registry.version_ids()
    expression(dynamic_input)
    cache_entries = len(expression._version_preparations[version_id]["numpy"])

    duplicate = expression.register_constant_version(version_id, [matrix_a.copy(), matrix_b.copy()], activate=True)
    expression(dynamic_input)

    assert duplicate is first
    assert expression.constant_version_registry.version_ids() == ids
    assert len(expression._version_preparations[version_id]["numpy"]) == cache_entries


def test_rollback_retains_immediate_previous_preparation(expression, calibration_versions):
    versions, dynamic_input = calibration_versions
    for revision in (1, 2, 3):
        version_id, matrix_a, matrix_b = versions[revision]
        expression.register_constant_version(version_id, [matrix_a, matrix_b])
        expression(dynamic_input)

    registry = expression.constant_version_registry
    assert registry.active_id == "cal-03"
    assert registry.previous_id == "cal-02"
    assert set(expression._version_preparations) == {"cal-02", "cal-03"}

    assert expression.rollback_constant_version().version_id == "cal-02"
    _, matrix_a, matrix_b = versions[2]
    np.testing.assert_allclose(expression(dynamic_input), matrix_a @ matrix_b @ dynamic_input, rtol=1e-12, atol=1e-12)
    assert registry.active_id == "cal-02"
    assert registry.previous_id == "cal-03"


def test_retained_state_below_six_mib_for_64_by_64_versions():
    dimension = 64
    rng = np.random.default_rng(20261211)
    expression = oe.contract_expression(
        EQUATION,
        rng.normal(size=(dimension, dimension)),
        rng.normal(size=(dimension, dimension)),
        (dimension, dimension),
        constants=[0, 1],
    )
    dynamic_input = rng.normal(size=(dimension, dimension))
    for revision in range(1, 9):
        expression.register_constant_version(
            f"cal-{revision:02d}",
            [rng.normal(size=(dimension, dimension)), rng.normal(size=(dimension, dimension))],
        )
        expression(dynamic_input)

    registry = expression.constant_version_registry
    retained_bytes = sum(array.nbytes for version in registry._versions.values() for _, array in version.constants)
    for version_id in (registry.active_id, registry.previous_id):
        for prepared_ops in expression._version_preparations.get(version_id, {}).values():
            retained_bytes += sum(op.nbytes for op in prepared_ops[0] if op is not None)
    assert retained_bytes < 6 * MIB


def test_object_backend_version_switch_and_rollback():
    dimension = 4
    identity = np.eye(dimension, dtype=object)
    dynamic_input = np.ones((dimension, dimension), dtype=object)
    expression = oe.contract_expression(EQUATION, identity, identity, (dimension, dimension), constants=[0, 1])
    expression.register_constant_version("identity", [identity, identity], activate=True)
    assert expression(dynamic_input, backend="object")[0, 0] == 1

    scaled = np.full((dimension, dimension), 2, dtype=object)
    expression.register_constant_version("scaled", [scaled, identity], activate=True)
    result = expression(dynamic_input, backend="object")
    np.testing.assert_array_equal(result, scaled @ identity @ dynamic_input)

    expression.rollback_constant_version()
    assert expression(dynamic_input, backend="object")[0, 0] == 1


def test_torch_backend_version_switch():
    torch = pytest.importorskip("torch")
    rng = np.random.default_rng(20261212)
    initial_a = rng.normal(size=(DIMENSION, DIMENSION))
    initial_b = rng.normal(size=(DIMENSION, DIMENSION))
    next_a = rng.normal(size=(DIMENSION, DIMENSION))
    next_b = rng.normal(size=(DIMENSION, DIMENSION))
    numpy_input = rng.normal(size=(DIMENSION, DIMENSION))

    expression = oe.contract_expression(EQUATION, initial_a, initial_b, (DIMENSION, DIMENSION), constants=[0, 1])
    expression.register_constant_version("torch-v2", [next_a, next_b], activate=True)
    result = expression(torch.from_numpy(numpy_input), backend="torch")

    assert isinstance(result, torch.Tensor)
    np.testing.assert_allclose(result.detach().cpu().numpy(), next_a @ next_b @ numpy_input, rtol=1e-10, atol=1e-10)


def test_registry_position_validation_and_rollback_without_previous():
    registry = ConstantVersionRegistry([0, 2], {0: (2, 2), 2: (3, 3)})
    registry.register("v1", {0: np.eye(2), 2: np.eye(3)}, activate=True)
    with pytest.raises(ValueError, match="Constant mapping keys"):
        registry.register("bad", {0: np.eye(2), 1: np.eye(3)})
    with pytest.raises(ValueError, match="shape"):
        registry.register("bad-shape", {0: np.eye(3), 2: np.eye(3)})

    fresh = ConstantVersionRegistry([0])
    fresh.register("only", [np.eye(2)], activate=True)
    with pytest.raises(LookupError, match="No previous"):
        fresh.rollback()
