#!/usr/bin/env python3
"""Offline replay for dependency-aware interval conservation.

This script reproduces the two exploratory interval cases from the task and
runs the fixed 4096-record, at-most-48-variable resource check.  It compares
the dependency-aware batch certificate with the stock mpmath interval path and
verifies that changing adjacent block sizes does not change decisions.
"""

from __future__ import annotations

import argparse
import random
import sys
import time
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mpmath import iv  # noqa: E402
from mpmath.interval_evidence import (  # noqa: E402
    MAX_VARIABLES_PER_RECORD,
    RiskRecord,
    Status,
    verify_risk_batch,
)


def show_stock_interval_probes() -> None:
    print("stock mpmath interval behavior")
    a = iv.mpf([0.9, 1.1])
    b = iv.mpf([0.9, 1.1])
    print("  a-a        =", a - a)
    print("  a-b        =", a - b)
    print("  (a+a)-a    =", (a + a) - a)
    for steps in (16, 256):
        source = iv.mpf([0.99, 1.01])
        total = iv.mpf(0)
        for _ in range(steps):
            total += source - source
        print(f"  repeated a-a x{steps:<3} =", total)


def check_correlation_scenarios() -> None:
    from mpmath.interval_evidence import CorrelationLedger

    ledger = CorrelationLedger({"shared": (0.9, 1.1), "independent": (0.9, 1.1)})
    shared = ledger.source_interval("shared")
    independent = ledger.source_interval("independent")

    same_source = ledger.certify(shared - shared, 0.15, "same-source-cancellation")
    independent_pair = ledger.certify(shared - independent, 0.15, "independent-sources")
    nested = ledger.certify((shared + shared) - shared, 1.2, "nested-dependency")

    print("dependency-aware certificates")
    print(
        "  same source x-x      :",
        same_source.status.value,
        same_source.lower,
        same_source.upper,
        same_source.reasons,
    )
    print(
        "  independent x-y      :",
        independent_pair.status.value,
        independent_pair.lower,
        independent_pair.upper,
        independent_pair.reasons,
    )
    print(
        "  nested (x+x)-x       :",
        nested.status.value,
        nested.lower,
        nested.upper,
        nested.reasons,
    )

    assert same_source.status is Status.SIGNED
    assert same_source.lower == same_source.upper == 0.0
    assert independent_pair.status is Status.REVIEW
    assert nested.status is Status.SIGNED


def build_scale_workload(interval_count: int, variable_count: int, seed: int) -> list[RiskRecord]:
    rng = random.Random(seed)
    records: list[RiskRecord] = []
    for record_index in range(interval_count):
        source_ids = [f"v{variable_index}" for variable_index in range(variable_count)]
        sources = {}
        for variable_index, source_id in enumerate(source_ids):
            center = 0.05 + 0.001 * ((record_index + variable_index) % 7)
            radius = 0.0001 + 0.00001 * ((record_index * variable_index) % 13)
            sources[source_id] = (center - radius, center + radius)
        terms = [
            (source_id, 1.0 if (record_index + variable_index) % 3 else -1.0)
            for variable_index, source_id in enumerate(source_ids)
        ]
        limit = 2.8 + rng.uniform(-0.2, 0.2)
        records.append(RiskRecord(f"interval-{record_index:04d}", limit, terms, sources))
    return records


def run_dependency_batch(records: list[RiskRecord], block_size: int) -> tuple[float, object]:
    started = time.perf_counter()
    report = verify_risk_batch(records, block_size=block_size)
    elapsed = time.perf_counter() - started
    return elapsed, report


def run_stock_interval_baseline(records: list[RiskRecord]) -> tuple[float, int]:
    started = time.perf_counter()
    signed = 0
    for record in records:
        total = iv.mpf(0)
        for source_id, coefficient in record.terms:
            lower, upper = record.sources[source_id]
            total = total + iv.mpf([lower, upper]) * coefficient
        if float(total.b) < float(record.limit):
            signed += 1
    return time.perf_counter() - started, signed


def measure_additional_peak(records: list[RiskRecord], block_size: int) -> tuple[float, object]:
    tracemalloc.start(25)
    report = verify_risk_batch(records, block_size=block_size)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak_bytes / (1024 * 1024), report


def check_packing_invariance(records: list[RiskRecord], block_sizes: list[int]) -> str:
    fingerprints = {
        block_size: verify_risk_batch(records, block_size=block_size).fingerprint()
        for block_size in block_sizes
    }
    if len(set(fingerprints.values())) != 1:
        raise AssertionError(f"block packing changed decisions: {fingerprints}")
    return next(iter(fingerprints.values()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--intervals", type=int, default=4096)
    parser.add_argument("--variables", type=int, default=MAX_VARIABLES_PER_RECORD)
    parser.add_argument("--block-size", type=int, default=128)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--memory-limit-mib", type=float, default=6.0)
    parser.add_argument("--time-ratio-limit", type=float, default=1.5)
    args = parser.parse_args(argv)

    if args.intervals <= 0 or args.variables <= 0 or args.block_size <= 0:
        parser.error("intervals, variables, and block-size must be positive")
    if args.variables > MAX_VARIABLES_PER_RECORD:
        parser.error(f"variables cannot exceed {MAX_VARIABLES_PER_RECORD}")

    show_stock_interval_probes()
    check_correlation_scenarios()

    records = build_scale_workload(args.intervals, args.variables, args.seed)
    print(
        f"scale workload: {args.intervals} intervals, "
        f"up to {args.variables} variables each"
    )

    ours_seconds, report = run_dependency_batch(records, args.block_size)
    baseline_seconds, baseline_signed = run_stock_interval_baseline(records)
    peak_mib, measured_report = measure_additional_peak(records, args.block_size)
    fingerprint = check_packing_invariance(
        records, [1, 2, 7, args.block_size, 256, args.intervals]
    )

    counts = report.counts
    ratio = ours_seconds / baseline_seconds if baseline_seconds else float("inf")
    print("batch result:", counts)
    print(f"dependency batch time: {ours_seconds:.6f}s")
    print(f"stock interval baseline time: {baseline_seconds:.6f}s (point-wise signed={baseline_signed})")
    print(f"time ratio dependency/baseline: {ratio:.3f} (limit {args.time_ratio_limit:.2f})")
    print(f"additional tracemalloc peak: {peak_mib:.3f} MiB (limit {args.memory_limit_mib:.1f})")
    print("packing fingerprint:", fingerprint)
    print("packing invariance: OK")

    if peak_mib >= args.memory_limit_mib:
        print("RESOURCE CHECK FAILED: memory peak exceeds budget", file=sys.stderr)
        return 1
    if ratio > args.time_ratio_limit:
        print("RESOURCE CHECK FAILED: time ratio exceeds budget", file=sys.stderr)
        return 1
    if report.fingerprint() != measured_report.fingerprint():
        print("RESOURCE CHECK FAILED: measured report differs", file=sys.stderr)
        return 1
    print("REPLAY CHECKS PASSED")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
