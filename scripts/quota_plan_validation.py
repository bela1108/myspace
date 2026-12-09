#!/usr/bin/env python3
# ruff: noqa: E402, T201
"""Validate quota-aware contraction plans across fixed shapes and layouts.

The replay covers exactly 12 shape groups and three array layouts: C-order,
Fortran-order, and strided transposed views.  For every observation it checks
the selected path against NumPy's optimized einsum reference, records the
largest ndarray returned by NumPy contraction entry points, and compares
median execution time with an independent quota-feasible reference plan.
The hard allocation contract is 12 MiB for every contraction result or
operation allocation.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import numpy as np

import opt_einsum as oe
from opt_einsum.backends import dispatch
from opt_einsum.quota import (
    DEFAULT_QUOTA_BYTES,
    MiB,
    QuotaPlanCache,
    WorkQuota,
    _evaluate_candidate,
    parse_contract_spec,
    plan_quota_contract,
)

LAYOUTS = ("C", "F", "transposed")
QUOTA = WorkQuota(limit_bytes=DEFAULT_QUOTA_BYTES, itemsize=np.dtype(np.float64).itemsize)


@dataclass(frozen=True)
class ShapeCase:
    """One fixed logical contraction shape group."""

    name: str
    equation: str
    shapes: tuple[tuple[int, ...], ...]
    seed: int
    note: str = ""


SHAPE_CASES: tuple[ShapeCase, ...] = (
    ShapeCase(
        "author-chain-heterogeneous",
        "ab,bc,cd,de->ae",
        ((12, 700), (700, 19), (19, 900), (900, 50)),
        1101,
        "Probe from the resource-reviewed-plan authoring case.",
    ),
    ShapeCase(
        "author-chain-budget-probe",
        "ab,bc,cd,de->ae",
        ((12, 120), (120, 19), (19, 140), (140, 50)),
        1102,
        "Smaller budget probe from the same chain family.",
    ),
    ShapeCase(
        "chain-eight-mib-output",
        "ab,bc,cd,de->ae",
        ((1024, 1024), (1024, 2), (2, 1024), (1024, 1024)),
        1103,
        "The final GEMM output is exactly 8 MiB.",
    ),
    ShapeCase(
        "chain-twelve-mib-boundary",
        "ab,bc,cd,de->ae",
        ((1024, 4), (4, 8), (8, 4), (4, 1536)),
        1104,
        "The retained output is exactly 12 MiB for float64.",
    ),
    ShapeCase(
        "cycle-small-connectors",
        "ab,bc,cd,da->",
        ((1500, 2), (2, 1500), (1500, 2), (2, 1500)),
        1105,
        "Large labels connected through small connector axes.",
    ),
    ShapeCase(
        "cycle-near-quota-alternative",
        "ab,bc,cd,da->a",
        ((1200, 3), (3, 1400), (1400, 4), (4, 1200)),
        1106,
        "An unconstrained candidate can form a 12.82 MiB intermediate.",
    ),
    ShapeCase(
        "five-term-chain",
        "ab,bc,cd,de,ef->af",
        ((12, 700), (700, 19), (19, 900), (900, 50), (50, 8)),
        1107,
        "Five-term extension with exhaustive binary path enumeration.",
    ),
    ShapeCase(
        "batched-three-dimensional",
        "bij,bjk->bik",
        ((64, 32, 48), (64, 48, 24)),
        1108,
        "Batched three-dimensional contraction and strided layouts.",
    ),
    ShapeCase(
        "diagonal-cross-layout",
        "ik,ki->i",
        ((1200, 1200), (1200, 1200)),
        1109,
        "Diagonal-style contraction with large square operands.",
    ),
    ShapeCase(
        "reroute-boundary-12mib",
        "bfa,a,agh,ac,cgb,chb->cfh",
        ((128, 1, 4), (4,), (4, 2, 4), (4, 1600), (1600, 2, 128), (1600, 4, 128)),
        1110,
        "The FLOP-min auto candidate peaks at 12.5 MiB; quota plan reroutes.",
    ),
    ShapeCase(
        "reroute-near-10mib-frontier",
        "bfa,a,agh,ac,cgb,chb->cfh",
        ((192, 3, 3), (3,), (3, 2, 4), (3, 1200), (1200, 2, 192), (1200, 4, 192)),
        1111,
        "The selected safe frontier retains a 10.55 MiB result.",
    ),
    ShapeCase(
        "reroute-light-six-term",
        "bfa,a,agh,ac,cgb,chb->cfh",
        ((1, 8, 256), (256,), (256, 3, 4), (256, 1600), (1600, 3, 1), (1600, 4, 1)),
        1112,
        "A compact six-term reroute with a 12.5 MiB default peak.",
    ),
)


class AllocationRecorder:
    """Record the largest ndarray returned by NumPy contraction entry points."""

    def __init__(self) -> None:
        self.max_allocation_bytes = 0
        self.operations: list[dict[str, Any]] = []
        self._saved: dict[tuple[str, str], Any] = {}

    def __enter__(self) -> AllocationRecorder:
        for key, operation in (
            (("einsum", "numpy"), "einsum"),
            (("tensordot", "numpy"), "tensordot"),
            (("transpose", "numpy"), "transpose"),
        ):
            original = dispatch._cached_funcs[key]
            self._saved[key] = original

            def wrapped(
                *args: Any,
                _operation: str = operation,
                _original: Any = original,
                **kwargs: Any,
            ) -> Any:
                result = _original(*args, **kwargs)
                if isinstance(result, np.ndarray):
                    size_bytes = int(result.nbytes)
                    self.max_allocation_bytes = max(self.max_allocation_bytes, size_bytes)
                    self.operations.append(
                        {
                            "operation": _operation,
                            "bytes": size_bytes,
                            "shape": tuple(int(dim) for dim in result.shape),
                        }
                    )
                return result

            dispatch._cached_funcs[key] = wrapped
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        for key, original in self._saved.items():
            dispatch._cached_funcs[key] = original


def make_arrays(case: ShapeCase, layout: str) -> list[np.ndarray]:
    """Create deterministic float64 arrays in the requested memory layout."""
    layout_index = LAYOUTS.index(layout)
    rng = np.random.default_rng(case.seed * 1009 + layout_index * 97_001)
    arrays: list[np.ndarray] = []
    for shape in case.shapes:
        values = rng.normal(size=shape).astype(np.float64, copy=False)
        if layout == "C":
            array = np.ascontiguousarray(values)
        elif layout == "F":
            array = np.asfortranarray(values)
        elif layout == "transposed":
            base = rng.normal(size=tuple(reversed(shape))).astype(np.float64, copy=False)
            array = base.transpose(*reversed(range(len(shape))))
        else:  # pragma: no cover - guarded by argparse choices
            raise ValueError(f"Unknown layout: {layout}")
        arrays.append(array)
    return arrays


def time_path(
    equation: str,
    path: Any,
    arrays: list[np.ndarray],
    repeats: int,
    warmup: int,
) -> dict[str, float | int]:
    """Time repeated contract calls using an explicit planned path."""
    for _ in range(warmup):
        oe.contract(equation, *arrays, optimize=path)
    samples: list[float] = []
    for _ in range(repeats):
        started = time.perf_counter()
        oe.contract(equation, *arrays, optimize=path)
        samples.append((time.perf_counter() - started) * 1_000.0)
    return {
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
        "repeats": repeats,
    }


def measure_execution(equation: str, path: Any, arrays: list[np.ndarray]) -> dict[str, Any]:
    """Run one monitored execution and collect allocation data."""
    tracemalloc.start(25)
    recorder = AllocationRecorder()
    with recorder:
        result = oe.contract(equation, *arrays, optimize=path)
    _, traced_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    largest_operations = sorted(recorder.operations, key=lambda item: item["bytes"], reverse=True)[:5]
    return {
        "result_shape": tuple(int(dim) for dim in result.shape),
        "tracemalloc_peak_bytes": int(traced_peak),
        "observed_max_allocation_bytes": int(recorder.max_allocation_bytes),
        "largest_operation_allocations": largest_operations,
    }


def numerical_difference(actual: np.ndarray, reference: np.ndarray) -> dict[str, float]:
    difference = np.abs(actual - reference)
    scale = max(float(np.max(np.abs(reference))), 1.0)
    return {
        "max_abs_diff": float(np.max(difference)),
        "max_relative_diff": float(np.max(difference) / scale),
    }


def candidate_summary(candidate: Any) -> dict[str, Any]:
    return {
        "path": [list(step) for step in candidate.path],
        "source": candidate.source,
        "flops": candidate.flops,
        "max_elements": candidate.max_elements,
        "max_bytes": candidate.max_bytes,
        "max_mib": candidate.max_bytes / MiB,
        "compliant": candidate.compliant,
    }


def validate_case(
    case: ShapeCase,
    cache: QuotaPlanCache,
    repeats: int,
    warmup: int,
    threshold: float,
) -> dict[str, Any]:
    decision = cache.plan(case.equation, case.shapes, QUOTA)
    if decision.status != "selected" or decision.selected is None:
        raise RuntimeError(f"Expected a compliant plan for {case.name}: {decision.reason}")

    spec = parse_contract_spec(case.equation, case.shapes)
    default_path, _ = oe.contract_path(case.equation, *case.shapes, shapes=True, optimize="auto")
    default_candidate = _evaluate_candidate(spec, default_path, QUOTA, "auto-scorer")
    compliant_candidates = [candidate for candidate in decision.candidates if candidate.compliant]
    pairwise_compliant = [
        candidate for candidate in compliant_candidates if all(len(step) == 2 for step in candidate.path)
    ]
    practical_multi = [
        candidate
        for candidate in compliant_candidates
        if candidate.source != "direct-all-terms"
        and not (len(candidate.path) == 1 and len(candidate.path[0]) == len(case.shapes))
    ]
    reference_pool = pairwise_compliant or practical_multi or compliant_candidates
    reference_candidate = min(
        reference_pool,
        key=lambda candidate: (candidate.max_bytes, candidate.flops, candidate.path),
    )
    selection_pool = pairwise_compliant or compliant_candidates
    lowest_flops = min(
        selection_pool,
        key=lambda candidate: (candidate.flops, candidate.max_bytes, candidate.path),
    )

    case_report: dict[str, Any] = {
        "name": case.name,
        "equation": case.equation,
        "shapes": [list(shape) for shape in case.shapes],
        "note": case.note,
        "planning_cache_hit": bool(decision.cache_hit),
        "candidate_count": len(decision.candidates),
        "frontier_count": len(decision.frontier),
        "default_auto": candidate_summary(default_candidate),
        "selected": candidate_summary(decision.selected),
        "feasible_reference": candidate_summary(reference_candidate),
        "layouts": [],
        "checks": {
            "planning_compliant": all(
                footprint.allocated_bytes <= QUOTA.limit_bytes for footprint in decision.selected.footprints
            ),
            "selected_is_lowest_flops_compliant": decision.selected == lowest_flops,
        },
    }

    ratios: list[float] = []
    all_correct = True
    all_memory_ok = True
    for layout in LAYOUTS:
        arrays = make_arrays(case, layout)
        reference = np.einsum(case.equation, *arrays, optimize=True)
        actual = oe.contract(case.equation, *arrays, optimize=decision.selected.path)
        differences = numerical_difference(actual, reference)
        correct = bool(np.allclose(actual, reference, rtol=1e-8, atol=1e-8))
        all_correct &= correct

        memory = measure_execution(case.equation, decision.selected.path, arrays)
        memory_ok = memory["observed_max_allocation_bytes"] <= QUOTA.limit_bytes
        all_memory_ok &= memory_ok

        selected_timing = time_path(case.equation, decision.selected.path, arrays, repeats=repeats, warmup=warmup)
        reference_timing = time_path(case.equation, reference_candidate.path, arrays, repeats=repeats, warmup=warmup)
        ratio = float(selected_timing["median_ms"] / max(reference_timing["median_ms"], 1e-12))
        ratios.append(ratio)

        case_report["layouts"].append(
            {
                "layout": layout,
                "array_strides": [list(array.strides) for array in arrays],
                "correctness": {**differences, "passed": correct, "rtol": 1e-8, "atol": 1e-8},
                "memory": memory,
                "memory_within_12mib": memory_ok,
                "selected_timing_ms": selected_timing,
                "reference_timing_ms": reference_timing,
                "median_ratio": ratio,
                "within_threshold": ratio <= threshold,
            }
        )

    case_report["checks"]["numerical_reference"] = all_correct
    case_report["checks"]["runtime_allocation_limit"] = all_memory_ok
    case_report["median_ratio_across_layouts"] = statistics.median(ratios)
    case_report["max_layout_ratio"] = max(ratios)
    case_report["performance_within_threshold"] = case_report["median_ratio_across_layouts"] <= threshold
    return case_report


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    cache = QuotaPlanCache()
    cases: list[dict[str, Any]] = []
    for index, case in enumerate(SHAPE_CASES, start=1):
        print(f"[{index:02d}/{len(SHAPE_CASES)}] {case.name}", flush=True)
        cases.append(validate_case(case, cache, args.repeats, args.warmup, args.threshold))
    all_ratios = [observation["median_ratio"] for case in cases for observation in case["layouts"]]
    group_ratios = [case["median_ratio_across_layouts"] for case in cases]

    negative_quota = WorkQuota(limit_bytes=1, itemsize=8)
    negative = plan_quota_contract(SHAPE_CASES[0].equation, SHAPE_CASES[0].shapes, negative_quota)

    max_logical_bytes = max(case["selected"]["max_bytes"] for case in cases)
    max_observed_bytes = max(
        observation["memory"]["observed_max_allocation_bytes"] for case in cases for observation in case["layouts"]
    )
    max_traced_peak = max(
        observation["memory"]["tracemalloc_peak_bytes"] for case in cases for observation in case["layouts"]
    )
    checks = {
        "twelve_shape_groups": len(SHAPE_CASES) == 12 and len(cases) == 12,
        "three_layouts_each": all(len(case["layouts"]) == 3 for case in cases),
        "all_numerical_references": all(case["checks"]["numerical_reference"] for case in cases),
        "all_logical_intermediates_within_quota": max_logical_bytes <= QUOTA.limit_bytes,
        "all_runtime_allocations_within_quota": max_observed_bytes <= QUOTA.limit_bytes,
        "performance_median_ratio": statistics.median(all_ratios) <= args.threshold,
        "all_group_median_ratios": all(ratio <= args.threshold for ratio in group_ratios),
        "negative_control_marked_pending": (negative.status == "pending_review" and negative.selected is None),
    }
    checks["all_passed"] = all(checks.values())

    return {
        "schema": "opt-einsum-quota-validation/v1",
        "quota_bytes": QUOTA.limit_bytes,
        "quota_mib": QUOTA.limit_bytes / MiB,
        "dtype_itemsize": QUOTA.itemsize,
        "timing": {"repeats": args.repeats, "warmup": args.warmup, "threshold": args.threshold},
        "summary": {
            "shape_groups": len(cases),
            "layout_observations": len(all_ratios),
            "overall_median_ratio": statistics.median(all_ratios),
            "median_of_group_median_ratios": statistics.median(group_ratios),
            "worst_layout_ratio": max(all_ratios),
            "worst_group_median_ratio": max(group_ratios),
            "max_logical_intermediate_bytes": max_logical_bytes,
            "max_logical_intermediate_mib": max_logical_bytes / MiB,
            "max_observed_allocation_bytes": max_observed_bytes,
            "max_observed_allocation_mib": max_observed_bytes / MiB,
            "max_tracemalloc_peak_bytes": max_traced_peak,
            "max_tracemalloc_peak_mib": max_traced_peak / MiB,
        },
        "checks": checks,
        "negative_control": {
            "status": negative.status,
            "reason": negative.reason,
            "candidate_count": len(negative.candidates),
        },
        "cases": cases,
    }


def print_summary(report: dict[str, Any]) -> None:
    summary = report["summary"]
    print(f"Quota validation: {summary['shape_groups']} shapes x {len(LAYOUTS)} layouts, quota=12 MiB")
    print(
        f"Median ratio vs feasible reference: {summary['overall_median_ratio']:.3f} "
        f"(threshold {report['timing']['threshold']:.2f}); "
        f"worst layout {summary['worst_layout_ratio']:.3f}"
    )
    print(
        f"Max logical intermediate: {summary['max_logical_intermediate_mib']:.3f} MiB; "
        f"max observed operation allocation: {summary['max_observed_allocation_mib']:.3f} MiB"
    )
    print(f"Negative control: {report['negative_control']['status']}")
    header = f"{'case':<34} {'layout':<11} {'selMiB':>8} {'obsMiB':>8} {'maxDiff':>10} {'selMs':>9} {'refMs':>9} {'ratio':>7}"
    print(header)
    for case in report["cases"]:
        for observation in case["layouts"]:
            memory = observation["memory"]
            correctness = observation["correctness"]
            print(
                f"{case['name']:<34} {observation['layout']:<11} "
                f"{case['selected']['max_mib']:>8.3f} "
                f"{memory['observed_max_allocation_bytes'] / MiB:>8.3f} "
                f"{correctness['max_abs_diff']:>10.2e} "
                f"{observation['selected_timing_ms']['median_ms']:>9.3f} "
                f"{observation['reference_timing_ms']['median_ms']:>9.3f} "
                f"{observation['median_ratio']:>7.3f}"
            )
    for name, passed in report["checks"].items():
        print(f"CHECK {name}: {'PASS' if passed else 'FAIL'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=15, help="Timed samples per plan/layout.")
    parser.add_argument("--warmup", type=int, default=3, help="Warmup calls before timing.")
    parser.add_argument("--threshold", type=float, default=1.4, help="Allowed median time ratio.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(os.environ.get("TMPDIR", "/tmp")) / "opt_einsum_quota_validation.json",
        help="JSON report path.",
    )
    args = parser.parse_args(argv)
    if args.repeats < 1 or args.warmup < 0 or args.threshold <= 0:
        parser.error("repeats must be positive, warmup nonnegative, and threshold positive")

    report = build_report(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print_summary(report)
    print(f"Report: {args.output}")
    return 0 if report["checks"]["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
