#!/usr/bin/env python3
"""Offline replay for the refinement-correlated audit case.

The script reproduces the two motivating mpmath finite-difference probes
and then recomputes 100 deterministic paired observation groups with lengths
from 256 through 32768. Each group uses at most six grid levels and checks
forward/reverse record order. Peak allocations made by the certificate call
are measured with tracemalloc against the 4 MiB additional-memory budget.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mpmath as mp
from mpmath.calculus.refinement import (
    MAX_EVALUATION_LEVELS,
    RefinementDecision,
    certify_independent_difference,
    certify_refinement_difference,
)


DEFAULT_SEED = 20261209
MEMORY_BUDGET_BYTES = 4 * 1024 * 1024


def digits(value: Any) -> str:
    return mp.nstr(value, 12)


def run_stock_probes() -> None:
    print("stock probe 1: shared perturbation points and shrinking steps")
    x = mp.mpf("1")
    for step in map(mp.mpf, ("0.01", "1e-5", "1e-8")):
        forward = (mp.exp(x + step) - mp.exp(x)) / step
        central = (mp.exp(x + step) - mp.exp(x - step)) / (2 * step)
        print(step, digits(forward - mp.e), digits(central - mp.e))

    print("stock probe 2: precision-dependent cancellation near zero curvature")
    for precision in (15, 38):
        with mp.workdps(precision):
            center = mp.mpf(1)
            step = mp.mpf("1e-11")
            risk = lambda value: mp.exp(value) - mp.mpf("0.5") * mp.e * value * value
            naive = (risk(center + step) - 2 * risk(center) + risk(center - step)) / step**2
            adaptive = mp.diff(risk, center, 2)
            print(precision, digits(naive), digits(adaptive))


def group_length(index: int, group_count: int) -> int:
    if group_count == 1:
        return 32768
    multiplier = 1 + round(127 * index / (group_count - 1))
    return 256 * multiplier


def build_groups(group_count: int, seed: int) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    for index in range(group_count):
        length = group_length(index, group_count)
        rng = random.Random(seed + 100003 * (index + 1))
        phase = rng.uniform(0.0, 2.0 * math.pi)
        true_difference = rng.uniform(-0.006, 0.006)
        common_scale = rng.uniform(0.01, 0.10)
        noise_scale = rng.uniform(0.0003, 0.0010)
        left: list[float] = []
        right: list[float] = []
        for record_index in range(length):
            shared_noise = rng.gauss(0.0, 1.0)
            common = common_scale * (0.55 * math.sin(record_index / 41.0 + phase) + 0.45 * shared_noise)
            left_noise = rng.gauss(0.0, noise_scale)
            right_noise = rng.gauss(0.0, noise_scale)
            left.append(0.5 + common + true_difference + left_noise)
            right.append(0.5 + common + right_noise)
        groups.append({
            "index": index,
            "length": length,
            "true_difference": true_difference,
            "common_scale": common_scale,
            "noise_scale": noise_scale,
            "left": left,
            "right": right,
        })
    return groups


def measured_call(function: Any, *args: Any, **kwargs: Any) -> tuple[Any, int, float]:
    tracemalloc.start(25)
    started = time.perf_counter()
    try:
        result = function(*args, **kwargs)
        elapsed = time.perf_counter() - started
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak_bytes, elapsed


def measure_peak(function: Any, *args: Any, **kwargs: Any) -> int:
    tracemalloc.start(1)
    try:
        function(*args, **kwargs)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak_bytes


def run_replay(group_count: int, seed: int, confidence: float, max_levels: int) -> dict[str, Any]:
    groups = build_groups(group_count, seed)
    paired_counts: Counter[str] = Counter()
    independent_counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    max_peak = 0
    total_seconds = 0.0
    level_violations = 0
    order_violations = 0
    memory_violations = 0
    inconsistency_count = 0

    for group in groups:
        left = group["left"]
        right = group["right"]
        started = time.perf_counter()
        report = certify_refinement_difference(
            left,
            right,
            paired=True,
            threshold=0.0,
            confidence=confidence,
            max_levels=max_levels,
        )
        elapsed = time.perf_counter() - started
        started = time.perf_counter()
        independent = certify_independent_difference(
            left,
            right,
            threshold=0.0,
            confidence=confidence,
            max_levels=max_levels,
        )
        independent_seconds = time.perf_counter() - started
        total_seconds += elapsed + independent_seconds
        paired_counts[report.decision.value] += 1
        independent_counts[independent.decision.value] += 1
        level_violations += int(report.evaluation_levels > MAX_EVALUATION_LEVELS)
        order_decisions = {order.decision for order in report.orders}
        order_violations += int(len(order_decisions) != 1 or next(iter(order_decisions)) is not report.decision)
        inconsistency_count += int(not report.consistent)

        rows.append({
            "index": group["index"],
            "length": group["length"],
            "true_difference": group["true_difference"],
            "paired_decision": report.decision.value,
            "paired_interval": report.interval,
            "paired_reasons": report.reasons,
            "independent_decision": independent.decision.value,
            "independent_interval": independent.interval,
            "evaluation_levels": report.evaluation_levels,
            "order_decisions": [order.decision.value for order in report.orders],
            "seconds": elapsed,
        })

    lengths = [group["length"] for group in groups]
    largest = max(groups, key=lambda group: group["length"])
    paired_peak = measure_peak(
        certify_refinement_difference,
        largest["left"],
        largest["right"],
        paired=True,
        threshold=0.0,
        confidence=confidence,
        max_levels=max_levels,
    )
    independent_peak = measure_peak(
        certify_independent_difference,
        largest["left"],
        largest["right"],
        threshold=0.0,
        confidence=confidence,
        max_levels=max_levels,
    )
    max_peak = max(paired_peak, independent_peak)
    memory_violations = int(max_peak >= MEMORY_BUDGET_BYTES)
    summary = {
        "case": "refinement-correlated",
        "group_count": group_count,
        "seed": seed,
        "confidence": confidence,
        "max_requested_levels": max_levels,
        "maximum_allowed_levels": MAX_EVALUATION_LEVELS,
        "length_min": min(lengths),
        "length_max": max(lengths),
        "paired_decision_counts": dict(sorted(paired_counts.items())),
        "independent_decision_counts": dict(sorted(independent_counts.items())),
        "max_additional_peak_bytes": max_peak,
        "max_additional_peak_mib": max_peak / (1024 * 1024),
        "memory_budget_bytes": MEMORY_BUDGET_BYTES,
        "memory_budget_mib": 4,
        "memory_measurement_group": largest["index"],
        "paired_peak_bytes": paired_peak,
        "independent_peak_bytes": independent_peak,
        "total_seconds": total_seconds,
        "level_violations": level_violations,
        "order_violations": order_violations,
        "inconsistency_count": inconsistency_count,
        "memory_violations": memory_violations,
        "groups": rows,
    }
    return summary


def print_summary(summary: dict[str, Any]) -> None:
    print("refinement-correlated replay")
    print(f"groups={summary['group_count']} lengths={summary['length_min']}-{summary['length_max']} confidence={summary['confidence']}")
    print(f"paired decisions: {summary['paired_decision_counts']}")
    print(f"independent decisions: {summary['independent_decision_counts']}")
    print(f"max additional peak: {summary['max_additional_peak_mib']:.3f} MiB (budget {summary['memory_budget_mib']} MiB)")
    print(f"runtime: {summary['total_seconds']:.2f}s")
    print(f"violations: levels={summary['level_violations']} orders={summary['order_violations']} inconsistent={summary['inconsistency_count']} memory={summary['memory_violations']}")
    print("first ten groups:")
    for row in summary["groups"][:10]:
        interval = row["paired_interval"]
        print(
            f"{row['index']:03d} n={row['length']:5d} "
            f"true={row['true_difference']:+.6f} "
            f"paired={row['paired_decision']:18s} "
            f"interval=[{interval[0]:+.6g}, {interval[1]:+.6g}] "
            f"independent={row['independent_decision']}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--groups", type=int, default=100)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--confidence", type=float, default=0.95)
    parser.add_argument("--max-levels", type=int, default=MAX_EVALUATION_LEVELS)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--stock-probes", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args(argv)

    if args.groups <= 0:
        parser.error("--groups must be positive")
    if not 0.0 < args.confidence < 1.0:
        parser.error("--confidence must be between 0 and 1")
    if not 1 <= args.max_levels <= MAX_EVALUATION_LEVELS:
        parser.error(f"--max-levels must be between 1 and {MAX_EVALUATION_LEVELS}")

    if args.stock_probes:
        run_stock_probes()

    summary = run_replay(args.groups, args.seed, args.confidence, args.max_levels)
    print_summary(summary)

    if args.output is not None:
        args.output.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        print(f"wrote {args.output}")

    if summary["level_violations"] or summary["order_violations"] or summary["memory_violations"] or summary["inconsistency_count"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
