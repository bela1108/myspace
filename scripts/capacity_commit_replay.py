#!/usr/bin/env python3
"""Deterministic local replay for capacity-edge commitment semantics.

The replay exercises two required routes:

1. A 64-bin fixed-capacity edge where a registration is rejected, a normal
   request is deferred, the mode switches to expansion, and the queue flushes.
2. A scalable 64-to-32768 Cuckoo ladder with 32768 registered members,
   interleaved mode switches, reconciliation against the exact ledger, and a
   controlled expansion failure with rollback verification.

The script exits non-zero when any history, rollback, memory-ratio, or P95
overhead invariant is violated.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
import time
import traceback
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from probables.cuckoo.commit import (  # noqa: E402
    AUTO_EXPAND,
    CONFIRMED,
    FIXED_REJECT,
    REJECTED,
    CapacityCommitError,
    CapacityCommitRegistry,
    ConfirmationLedger,
    approximate_bytes,
)
from probables.cuckoo.cuckoo import CuckooFilter  # noqa: E402

START_CAPACITY = 64
TARGET_CAPACITY = 32768
SCALE_KEY_COUNT = 32768
BUCKET_SIZE = 2
MAX_SWAPS = 16
SEED = 20261209
MEMORY_RATIO_LIMIT = 2.0
P95_OVERHEAD_LIMIT = 0.25
QUERY_HIT_COUNT = 4096
QUERY_MISS_COUNT = 4096
BENCH_ROUNDS = 3


class FaultInjectingCuckoo(CuckooFilter):
    """Cuckoo filter that injects one relocation fault during expansion."""

    def __init__(self, *args: Any, fail_on_relocation: int = 2, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fail_on_relocation = fail_on_relocation
        self.relocation_calls = 0
        self.fault_armed = False
        self.fault_enabled = True

    def _expand_logic(self, extra_fingerprint: Any) -> Any:
        self.fault_armed = True
        try:
            return super()._expand_logic(extra_fingerprint)
        finally:
            self.fault_armed = False

    def _insert_fingerprint(self, fingerprint: int, idx_1: int, idx_2: int) -> Any:
        if self.fault_armed and self.fault_enabled:
            self.relocation_calls += 1
            if self.relocation_calls == self.fail_on_relocation:
                raise MemoryError("injected expansion relocation failure")
        return super()._insert_fingerprint(fingerprint, idx_1, idx_2)


def record_check(checks: list[dict[str, Any]], name: str, ok: bool, **details: Any) -> bool:
    checks.append({"name": name, "ok": bool(ok), "details": details})
    status = "PASS" if ok else "FAIL"
    rendered = ", ".join(f"{key}={value}" for key, value in details.items())
    print(f"{status} {name} {rendered}")
    return bool(ok)


def percentile_ns(samples: list[int], percentile: float) -> int:
    ordered = sorted(samples)
    rank = math.ceil(percentile / 100.0 * len(ordered))
    return ordered[min(max(rank, 1), len(ordered)) - 1]


def structure_bytes(filter_obj: CuckooFilter) -> int:
    return sys.getsizeof(filter_obj) + approximate_bytes(filter_obj.buckets)


def benchmark_query_p95(registry: CapacityCommitRegistry, keys: list[str]) -> dict[str, Any]:
    hit_keys = keys[:: SCALE_KEY_COUNT // QUERY_HIT_COUNT][:QUERY_HIT_COUNT]
    miss_keys = [f"p95-miss-{index:05d}" for index in range(QUERY_MISS_COUNT)]
    query_keys = [*hit_keys, *miss_keys]

    for key in query_keys[:256]:
        registry.cuckoo_filter.check(key)
        registry.check_candidate(key)

    rounds = []
    for round_index in range(BENCH_ROUNDS):
        baseline_samples: list[int] = []
        registry_samples: list[int] = []
        for key in query_keys:
            started = time.perf_counter_ns()
            registry.cuckoo_filter.check(key)
            baseline_samples.append(time.perf_counter_ns() - started)

            started = time.perf_counter_ns()
            registry.check_candidate(key)
            registry_samples.append(time.perf_counter_ns() - started)

        baseline_p95 = percentile_ns(baseline_samples, 95)
        registry_p95 = percentile_ns(registry_samples, 95)
        rounds.append(
            {
                "round": round_index + 1,
                "query_count": len(query_keys),
                "baseline_p95_ns": baseline_p95,
                "registry_p95_ns": registry_p95,
                "overhead_ratio": (registry_p95 - baseline_p95) / max(1, baseline_p95),
            }
        )

    overhead_ratios = [round_result["overhead_ratio"] for round_result in rounds]
    baseline_p95_us = statistics.median(round_result["baseline_p95_ns"] for round_result in rounds) / 1000
    registry_p95_us = statistics.median(round_result["registry_p95_ns"] for round_result in rounds) / 1000
    return {
        "query_count_per_round": len(query_keys),
        "rounds": rounds,
        "baseline_p95_us_median": baseline_p95_us,
        "registry_p95_us_median": registry_p95_us,
        "median_overhead_ratio": statistics.median(overhead_ratios),
        "max_overhead_ratio": max(overhead_ratios),
        "limit_ratio": P95_OVERHEAD_LIMIT,
    }


def run_small_edge(checks: list[dict[str, Any]]) -> dict[str, Any]:
    random.seed(SEED + 1)
    registry = CapacityCommitRegistry(
        capacity=START_CAPACITY,
        bucket_size=1,
        max_swaps=64,
        mode=FIXED_REJECT,
    )
    accepted_keys: list[str] = []
    rejected_receipt = None
    rejected_key = ""

    for index in range(128):
        key = f"edge-{index}"
        receipt = registry.register(key)
        if receipt.status == CONFIRMED:
            accepted_keys.append(key)
        elif receipt.status == REJECTED:
            rejected_receipt = receipt
            rejected_key = key
            break
        else:
            record_check(
                checks,
                "small-edge-unexpected-status",
                False,
                key=key,
                status=receipt.status,
                error=receipt.error_message,
            )
            raise RuntimeError("small-edge route did not reach rejection cleanly")

    assert rejected_receipt is not None
    deferred = registry.defer("edge-deferred-normal")
    mode_event = registry.set_mode(AUTO_EXPAND)
    flushed = registry.flush_deferred()
    adjacent_keys = [f"adjacent-{index}" for index in range(3)]
    adjacent_receipts = [registry.register(key) for key in adjacent_keys]

    expected = set(accepted_keys)
    expected.add("edge-deferred-normal")
    expected.update(adjacent_keys)
    report = registry.reconcile(expected)

    record_check(
        checks,
        "small-edge-rejection-keeps-history",
        rejected_receipt.confirmed_after == len(accepted_keys)
        and registry.confirmed_count == len(accepted_keys) + 1 + len(adjacent_keys)
        and report.ok,
        accepted_before_rejection=len(accepted_keys),
        rejected_key=rejected_key,
        rejection_error=rejected_receipt.error_type,
        confirmed_after_rejection=rejected_receipt.confirmed_after,
        reconcile_ok=report.ok,
        missing_candidate=len(report.missing_candidate),
    )
    record_check(
        checks,
        "small-edge-deferred-flushed",
        deferred.status == "deferred"
        and len(flushed) == 1
        and flushed[0].status == CONFIRMED
        and flushed[0].capacity_after > flushed[0].capacity_before
        and all(receipt.status == CONFIRMED for receipt in adjacent_receipts),
        deferred_id=deferred.deferred_id,
        flush_status=flushed[0].status if flushed else None,
        capacity_before=flushed[0].capacity_before if flushed else None,
        capacity_after=flushed[0].capacity_after if flushed else None,
        adjacent_statuses=[receipt.status for receipt in adjacent_receipts],
    )
    record_check(
        checks,
        "small-edge-mode-switch-event",
        mode_event is not None
        and mode_event.kind == "mode_changed"
        and mode_event.mode_before == FIXED_REJECT
        and mode_event.mode_after == AUTO_EXPAND,
        event=mode_event.kind if mode_event else None,
    )

    return {
        "route": "forced-small-capacity-edge",
        "start_capacity": START_CAPACITY,
        "bucket_size": 1,
        "accepted_before_rejection": len(accepted_keys),
        "rejected_key": rejected_key,
        "rejection_error": rejected_receipt.error_type,
        "deferred_key": "edge-deferred-normal",
        "final_capacity": registry.capacity,
        "confirmed_count": registry.confirmed_count,
        "digest": report.digest,
        "stats": registry.stats(),
    }


def run_failure_rollback(checks: list[dict[str, Any]]) -> dict[str, Any]:
    random.seed(SEED + 2)
    fault = FaultInjectingCuckoo(
        capacity=START_CAPACITY,
        bucket_size=BUCKET_SIZE,
        max_swaps=32,
        auto_expand=True,
        fail_on_relocation=2,
    )
    ledger = ConfirmationLedger()
    registry = CapacityCommitRegistry(cuckoo_filter=fault, ledger=ledger, mode=AUTO_EXPAND)
    seed_keys = [f"failure-seed-{index:03d}" for index in range(96)]
    for key in seed_keys:
        receipt = registry.register(key)
        if receipt.status != CONFIRMED:
            raise RuntimeError(f"seed registration failed: {receipt.status} {receipt.error_message}")

    failure_cause = None
    try:
        registry.expand()
    except CapacityCommitError as exc:
        failure_cause = type(exc.__cause__).__name__ if exc.__cause__ else None
    else:
        record_check(checks, "failure-rollback-injected", False, reason="expansion did not fail")
        raise RuntimeError("injected expansion failure was not raised")

    report = registry.reconcile(seed_keys)
    structure_bytes_value = structure_bytes(fault)
    added_state_bytes_value = registry.estimated_state_bytes()
    structure_entry_total = max(fault.capacity * fault.bucket_size, fault.elements_added)
    added_state_entries = registry.confirmed_count + registry.deferred_count + len(registry.events)
    byte_ratio = added_state_bytes_value / max(1, structure_bytes_value)
    entry_ratio = added_state_entries / max(1, structure_entry_total)

    record_check(
        checks,
        "failure-rollback-restores-structure-and-ledger",
        failure_cause == "MemoryError"
        and fault.capacity == START_CAPACITY
        and fault.elements_added == len(seed_keys)
        and registry.confirmed_count == len(seed_keys)
        and report.ok,
        injected_cause=failure_cause,
        restored_capacity=fault.capacity,
        restored_stored=fault.elements_added,
        confirmed_count=registry.confirmed_count,
        reconcile_ok=report.ok,
        last_event=registry.events[-1].kind if registry.events else None,
    )
    record_check(
        checks,
        "failure-state-peak-below-two-structure-total",
        byte_ratio < MEMORY_RATIO_LIMIT and entry_ratio < MEMORY_RATIO_LIMIT,
        added_state_bytes=added_state_bytes_value,
        structure_bytes=structure_bytes_value,
        byte_ratio=round(byte_ratio, 4),
        added_state_entries=added_state_entries,
        structure_entry_total=structure_entry_total,
        entry_ratio=round(entry_ratio, 4),
        limit=MEMORY_RATIO_LIMIT,
    )

    fault.fault_enabled = False
    recovery_event = registry.expand()
    recovery_report = registry.reconcile(seed_keys)
    record_check(
        checks,
        "failure-recovery-expansion-succeeds",
        recovery_event.kind == "expanded"
        and recovery_event.capacity_after == START_CAPACITY * 2
        and recovery_report.ok,
        capacity_after=recovery_event.capacity_after,
        reconcile_ok=recovery_report.ok,
    )

    return {
        "route": "controlled-failure-rollback",
        "failure_cause": failure_cause,
        "restored_capacity": fault.capacity,
        "byte_ratio": round(byte_ratio, 4),
        "entry_ratio": round(entry_ratio, 4),
        "recovery_capacity": recovery_event.capacity_after,
    }


def run_scalable_ladder(checks: list[dict[str, Any]]) -> dict[str, Any]:
    random.seed(SEED)
    registry = CapacityCommitRegistry(
        capacity=START_CAPACITY,
        bucket_size=BUCKET_SIZE,
        max_swaps=MAX_SWAPS,
        mode=AUTO_EXPAND,
    )
    keys = [f"ladder-member-{index:05d}" for index in range(SCALE_KEY_COUNT)]
    oracle: set[str] = set()

    for index, key in enumerate(keys):
        receipt = registry.register(key)
        if receipt.status != CONFIRMED:
            record_check(
                checks,
                "scalable-registration",
                False,
                index=index,
                key=key,
                status=receipt.status,
                error=receipt.error_message,
            )
            raise RuntimeError("scalable ladder registration failed")
        oracle.add(key)
        if receipt.capacity_after != receipt.capacity_before:
            rung_report = registry.reconcile(oracle)
            record_check(
                checks,
                f"ladder-rung-{receipt.capacity_after}-history",
                rung_report.ok,
                before=receipt.capacity_before,
                after=receipt.capacity_after,
                confirmed=len(oracle),
                missing_candidate=len(rung_report.missing_candidate),
            )

    expansion_rungs = [event.capacity_after for event in registry.events if event.kind == "expanded"]
    final_report = registry.reconcile(keys)
    registry.set_mode(FIXED_REJECT)
    fixed_mode_report = registry.reconcile(keys)
    registry.set_mode(AUTO_EXPAND)
    auto_mode_report = registry.reconcile(keys)
    benchmark = benchmark_query_p95(registry, keys)

    structure_bytes_value = structure_bytes(registry.cuckoo_filter)
    added_state_bytes_value = registry.estimated_state_bytes()
    state_byte_ratio = added_state_bytes_value / max(1, structure_bytes_value)

    record_check(
        checks,
        "scalable-capacity-ladder-64-to-32768",
        expansion_rungs == [128, 256, 512, 1024, 2048, 4096, 8192, 16384, TARGET_CAPACITY]
        and registry.capacity == TARGET_CAPACITY,
        start=START_CAPACITY,
        rungs=expansion_rungs,
        final_capacity=registry.capacity,
        registered=SCALE_KEY_COUNT,
    )
    record_check(
        checks,
        "scalable-confirmed-set-matches-offline-ledger",
        final_report.ok and fixed_mode_report.ok and auto_mode_report.ok,
        final_ok=final_report.ok,
        fixed_mode_ok=fixed_mode_report.ok,
        auto_mode_ok=auto_mode_report.ok,
        digest=final_report.digest,
        missing_candidate=len(final_report.missing_candidate),
    )
    record_check(
        checks,
        "scalable-state-growth-bound",
        state_byte_ratio < MEMORY_RATIO_LIMIT,
        added_state_bytes=added_state_bytes_value,
        structure_bytes=structure_bytes_value,
        byte_ratio=round(state_byte_ratio, 4),
        limit=MEMORY_RATIO_LIMIT,
    )
    record_check(
        checks,
        "normal-query-p95-overhead-below-25-percent",
        benchmark["max_overhead_ratio"] < P95_OVERHEAD_LIMIT,
        baseline_p95_us=round(benchmark["baseline_p95_us_median"], 3),
        registry_p95_us=round(benchmark["registry_p95_us_median"], 3),
        median_overhead_ratio=round(benchmark["median_overhead_ratio"], 4),
        max_overhead_ratio=round(benchmark["max_overhead_ratio"], 4),
        limit_ratio=P95_OVERHEAD_LIMIT,
    )

    return {
        "route": "scalable-64-to-32768",
        "capacity_rungs": [START_CAPACITY, *expansion_rungs],
        "final_capacity": registry.capacity,
        "confirmed_count": registry.confirmed_count,
        "digest": final_report.digest,
        "memory": {
            "added_state_bytes": added_state_bytes_value,
            "structure_bytes": structure_bytes_value,
            "byte_ratio": round(state_byte_ratio, 4),
            "limit": MEMORY_RATIO_LIMIT,
        },
        "p95_query": benchmark,
        "stats": registry.stats(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=str, default=None, help="write a JSON report to this path")
    args = parser.parse_args(argv)

    started = time.perf_counter()
    checks: list[dict[str, Any]] = []
    routes: dict[str, Any] = {}
    try:
        routes["small_edge"] = run_small_edge(checks)
        routes["failure_rollback"] = run_failure_rollback(checks)
        routes["scalable_ladder"] = run_scalable_ladder(checks)
    except Exception:
        traceback.print_exc()
        print("CAPACITY_COMMIT_REPLAY_ERROR")
        return 1

    elapsed = time.perf_counter() - started
    ok = all(check["ok"] for check in checks)
    report = {
        "ok": ok,
        "seed": SEED,
        "elapsed_seconds": round(elapsed, 3),
        "thresholds": {
            "state_growth_ratio_max": MEMORY_RATIO_LIMIT,
            "p95_overhead_ratio_max": P95_OVERHEAD_LIMIT,
        },
        "checks": checks,
        "routes": routes,
    }
    if args.json:
        report_path = Path(args.json)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + chr(10))

    failed = [check["name"] for check in checks if not check["ok"]]
    print(json.dumps({"ok": ok, "check_count": len(checks), "failed": failed}, ensure_ascii=False))
    print(f"elapsed_seconds={elapsed:.3f}")
    if ok:
        print("CAPACITY_COMMIT_REPLAY_OK")
        return 0
    print("CAPACITY_COMMIT_REPLAY_FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
