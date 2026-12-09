"""Tests for quota-aware contraction planning and batch review."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

import opt_einsum as oe
from opt_einsum.quota import (
    DEFAULT_QUOTA_BYTES,
    MiB,
    QuotaBatchItem,
    QuotaPlanCache,
    WorkQuota,
    plan_quota_batch,
    plan_quota_contract,
)

ROOT = Path(__file__).resolve().parents[2]
VALIDATION_SCRIPT = ROOT / "scripts" / "quota_plan_validation.py"


def test_work_quota_byte_boundary() -> None:
    quota = WorkQuota(limit_bytes=12 * MiB, itemsize=8)
    assert quota.max_elements == 1_572_864
    assert quota.allows_elements(1_572_864)
    assert not quota.allows_elements(1_572_865)

    with pytest.raises(ValueError, match="positive"):
        WorkQuota(limit_bytes=0)
    with pytest.raises(ValueError, match="positive"):
        WorkQuota(itemsize=0)


def test_quota_plan_selects_original_path_when_it_fits() -> None:
    decision = plan_quota_contract("ab,bc,cd->ad", ((3, 5), (5, 7), (7, 4)), WorkQuota(12 * MiB))

    assert decision.status == "selected"
    assert decision.selected is not None
    assert decision.selected.compliant
    assert decision.selected.max_bytes <= 12 * MiB
    assert decision.selected.path == ((0, 1), (0, 1))


def test_no_compliant_path_is_pending_review() -> None:
    quota = WorkQuota(limit_bytes=1, itemsize=8)
    decision = plan_quota_contract("ab,bc->ac", ((4, 4), (4, 4)), quota)

    assert decision.status == "pending_review"
    assert decision.selected is None
    assert decision.reason is not None
    assert "No evaluated contraction plan" in decision.reason


def test_batch_items_are_reviewed_independently() -> None:
    items = [
        QuotaBatchItem("healthy", "ab,bc->ac", ((4, 4), (4, 4))),
        QuotaBatchItem("blocked", "ab,bc->ac", ((4, 4), (4, 4)), WorkQuota(limit_bytes=1)),
    ]
    decisions = plan_quota_batch(items, cache=QuotaPlanCache())

    assert [decision.status for decision in decisions] == ["selected", "pending_review"]
    assert decisions[0].selected is not None
    assert decisions[1].selected is None


def test_shape_cache_reuses_decision_for_same_logical_shape() -> None:
    cache = QuotaPlanCache()
    equation = "ab,bc,cd->ad"
    shapes = ((3, 5), (5, 7), (7, 4))

    first = cache.plan(equation, shapes, quota=WorkQuota(12 * MiB))
    second = cache.plan(equation, shapes, quota=WorkQuota(12 * MiB))

    assert first.cache_hit is False
    assert second.cache_hit is True
    assert first.selected is not None and second.selected is not None
    assert first.selected.path == second.selected.path
    assert len(cache) == 1


def test_quota_reroutes_six_term_boundary_case() -> None:
    np = pytest.importorskip("numpy")

    equation = "bfa,a,agh,ac,cgb,chb->cfh"
    shapes = (
        (1, 8, 256),
        (256,),
        (256, 3, 4),
        (256, 1600),
        (1600, 3, 1),
        (1600, 4, 1),
    )
    quota = WorkQuota(limit_bytes=DEFAULT_QUOTA_BYTES, itemsize=8)
    decision = plan_quota_contract(equation, shapes, quota)

    assert decision.status == "selected"
    assert decision.selected is not None
    assert decision.selected.max_bytes <= DEFAULT_QUOTA_BYTES
    assert all(footprint.allocated_bytes <= DEFAULT_QUOTA_BYTES for footprint in decision.selected.footprints)

    _, info = oe.contract_path(equation, *shapes, shapes=True, optimize="auto")
    assert int(info.largest_intermediate) * quota.itemsize > DEFAULT_QUOTA_BYTES

    rng = np.random.default_rng(20261209)
    arrays = [rng.normal(size=shape) for shape in shapes]
    actual = oe.contract(equation, *arrays, optimize=decision.selected.path)
    reference = np.einsum(equation, *arrays, optimize=True)
    assert np.allclose(actual, reference, rtol=1e-8, atol=1e-8)


@pytest.mark.parametrize("layout", ["C", "F", "transposed"])
def test_selected_path_matches_reference_for_layouts(layout: str) -> None:
    np = pytest.importorskip("numpy")

    equation = "ik,ki->i"
    shapes = ((64, 64), (64, 64))
    decision = plan_quota_contract(equation, shapes, WorkQuota(12 * MiB, itemsize=8))
    assert decision.selected is not None

    rng = np.random.default_rng(7)
    first = rng.normal(size=shapes[0])
    second = rng.normal(size=shapes[1])
    if layout == "C":
        arrays = [np.ascontiguousarray(first), np.ascontiguousarray(second)]
    elif layout == "F":
        arrays = [np.asfortranarray(first), np.asfortranarray(second)]
    else:
        arrays = [first.T, second.T]

    actual = oe.contract(equation, *arrays, optimize=decision.selected.path)
    reference = np.einsum(equation, *arrays, optimize=True)
    assert np.allclose(actual, reference, rtol=1e-10, atol=1e-10)


def test_validation_script_registry_has_twelve_groups_and_three_layouts() -> None:
    pytest.importorskip("numpy")

    spec = importlib.util.spec_from_file_location("quota_plan_validation_for_tests", VALIDATION_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)

    assert len(module.SHAPE_CASES) == 12
    assert module.LAYOUTS == ("C", "F", "transposed")
    assert len({case.name for case in module.SHAPE_CASES}) == 12

    for case in module.SHAPE_CASES:
        decision = plan_quota_contract(case.equation, case.shapes, module.QUOTA)
        assert decision.status == "selected"
        assert decision.selected is not None
        assert decision.selected.max_bytes <= module.QUOTA.limit_bytes
