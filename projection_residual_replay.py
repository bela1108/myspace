#!/usr/bin/env python3
"""Fixed 128-case replay for projection-residual compliance audit.

The replay checks three evidence classes:

* 96 explicitly full-column-rank groups against a 100-digit mpmath reference.
* 32 rank-unidentifiable groups, including exact dependencies and
  1e-24/1e-25 near-parallel directions, which must remain pending.
* invariance under equivalent column units, column permutations and batch
  chunking, plus a timing comparison with the direct 24-digit QR path.

Run from the repository root:

    .venv/bin/python projection_residual_replay.py

The JSON report is written to artifacts/projection_residual_report.json.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
import time
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import mpmath as mp
from mpmath import matrix

SEED = 20261209
CASE_COUNT = 128
ROBUST_FULL_COUNT = 64
NEAR_FULL_COUNT = 32
EXACT_PENDING_COUNT = 16
NEAR_PENDING_COUNT = 16
MAX_ROWS = 48
MAX_COLS = 16
RESIDUAL_ERROR_LIMIT = 1e-8
TIME_RATIO_LIMIT = 2.0
CHUNK_SIZES = (1, 8, 32, 128)
ARTIFACT_PATH = ROOT / "artifacts" / "projection_residual_report.json"


def perturb_decimal(value, weight, exponent):
    delta = Decimal(10) ** exponent
    return format(Decimal(value) + delta * Decimal(weight), "f")


def shape_for(rng, column_count, index):
    if index % 9 == 0:
        row_count = MAX_ROWS
    else:
        row_count = min(MAX_ROWS, column_count + 4 + index % 11)
    return max(row_count, column_count), column_count


def structured_integer_matrix(rng, row_count, column_count):
    values = [[rng.randint(-3, 3) for _ in range(column_count)]
              for _ in range(row_count)]
    for j in range(column_count):
        for i in range(column_count):
            values[i][j] = (rng.randint(-1, 1) if i != j
                            else rng.randint(column_count + 3, 2 * column_count + 5))
    return values


def make_robust_full(index):
    rng = random.Random(SEED + index)
    column_count = 2 + index % 15
    row_count, column_count = shape_for(rng, column_count, index)
    values = structured_integer_matrix(rng, row_count, column_count)
    coefficients = [rng.randint(-3, 3) for _ in range(column_count)]
    return {
        "id": f"PR-{index:03d}",
        "kind": "full-robust",
        "expected_status": "confirmed",
        "rows": row_count,
        "cols": column_count,
        "A": values,
        "x_true": coefficients,
        "separation": 1.0,
    }


def make_near_full(index, local_index):
    rng = random.Random(SEED + index)
    column_count = 2 + local_index % 6
    row_count = min(MAX_ROWS, column_count + 8 + local_index % 18)
    exponent = (-4, -6, -8, -10)[local_index % 4]
    values = [[0 for _ in range(column_count)] for _ in range(row_count)]

    base = [rng.choice((-3, -2, -1, 1, 2, 3)) for _ in range(row_count)]
    weights = [rng.choice((-2, -1, 1, 2)) for _ in range(row_count)]
    for i in range(row_count):
        values[i][0] = base[i]
        values[i][1] = perturb_decimal(base[i], weights[i], exponent)

    for j in range(2, column_count):
        for i in range(row_count):
            values[i][j] = rng.randint(-3, 3)
        values[j][j] = rng.randint(column_count + 3, 2 * column_count + 5)

    coefficients = [rng.randint(-3, 3) for _ in range(column_count)]
    return {
        "id": f"PR-{ROBUST_FULL_COUNT + local_index:03d}",
        "kind": "full-near-distinguishable",
        "expected_status": "confirmed",
        "rows": row_count,
        "cols": column_count,
        "A": values,
        "x_true": coefficients,
        "separation": 10.0 ** exponent,
    }


def make_exact_pending(index, local_index):
    rng = random.Random(SEED + index)
    column_count = 3 + local_index % 8
    row_count = min(MAX_ROWS, column_count + 6 + local_index % 20)
    base_columns = column_count - 1
    base = structured_integer_matrix(rng, row_count, base_columns)
    coefficients = [rng.randint(-3, 3) for _ in range(base_columns)]
    values = [row[:] + [0] for row in base]

    if local_index % 2 == 0:
        for i in range(row_count):
            values[i][-1] = sum(coefficients[j] * base[i][j]
                                for j in range(base_columns))

    x_true = [rng.randint(-3, 3) for _ in range(column_count)]
    return {
        "id": f"PR-{ROBUST_FULL_COUNT + NEAR_FULL_COUNT + local_index:03d}",
        "kind": "pending-exact-dependency",
        "expected_status": "pending",
        "rows": row_count,
        "cols": column_count,
        "A": values,
        "x_true": x_true,
        "separation": 0.0,
    }


def make_near_pending(index, local_index):
    rng = random.Random(SEED + index)
    column_count = 2 + local_index % 5
    row_count = min(MAX_ROWS, column_count + 10 + local_index % 25)
    exponent = -24 if local_index % 2 == 0 else -25
    values = [[0 for _ in range(column_count)] for _ in range(row_count)]

    base = [rng.choice((-3, -2, -1, 1, 2, 3)) for _ in range(row_count)]
    weights = [rng.choice((-2, -1, 1, 2)) for _ in range(row_count)]
    for i in range(row_count):
        values[i][0] = base[i]
        values[i][1] = perturb_decimal(base[i], weights[i], exponent)

    for j in range(2, column_count):
        for i in range(row_count):
            values[i][j] = rng.randint(-3, 3)
        values[j][j] = rng.randint(column_count + 3, 2 * column_count + 5)

    coefficients = [rng.randint(-3, 3) for _ in range(column_count)]
    return {
        "id": f"PR-{ROBUST_FULL_COUNT + NEAR_FULL_COUNT + EXACT_PENDING_COUNT + local_index:03d}",
        "kind": "pending-near-unidentifiable",
        "expected_status": "pending",
        "rows": row_count,
        "cols": column_count,
        "A": values,
        "x_true": coefficients,
        "separation": 10.0 ** exponent,
    }


def build_cases():
    cases = [make_robust_full(i) for i in range(ROBUST_FULL_COUNT)]
    cases.extend(make_near_full(ROBUST_FULL_COUNT + i, i)
                 for i in range(NEAR_FULL_COUNT))
    cases.extend(make_exact_pending(2000 + i, i)
                 for i in range(EXACT_PENDING_COUNT))
    cases.extend(make_near_pending(3000 + i, i)
                 for i in range(NEAR_PENDING_COUNT))
    assert len(cases) == CASE_COUNT
    assert len({case["id"] for case in cases}) == CASE_COUNT
    for case in cases:
        assert case["rows"] <= MAX_ROWS
        assert case["cols"] <= MAX_COLS
        assert len(case["A"]) == case["rows"]
        assert all(len(row) == case["cols"] for row in case["A"])
    return cases


def float_matrix(case):
    return [[float(value) for value in row] for row in case["A"]]


def float_target(A_float, coefficients):
    return [math.fsum(row[j] * coefficients[j] for j in range(len(coefficients)))
            for row in A_float]


def high_precision_reference(case):
    with mp.workdps(100):
        A = matrix([[mp.mpf(value) if isinstance(value, str) else value
                     for value in row] for row in case["A"]])
        x = matrix(case["x_true"])
        b = A * x
        x_hat, qr_residual = mp.qr_solve(A, b)
        fit_residual = mp.norm(mp.residual(A, x_hat, b), 2)
        singular_values = [abs(value) for value in mp.svd(A, compute_uv=False)]
    return {
        "fit_residual": float(fit_residual),
        "projection_residual": float(qr_residual),
        "largest_singular": float(max(singular_values)),
        "smallest_singular": float(min(singular_values)),
    }


def mp24_audit(case):
    with mp.workdps(24):
        A = matrix([[mp.mpf(value) if isinstance(value, str) else value
                     for value in row] for row in case["A"]])
        b = A * matrix(case["x_true"])
        return mp.projection_audit(A, b)


def variant_matrices(case, A_float):
    n = case["cols"]
    rng = random.Random(SEED + int(case["id"].split("-")[1]))
    permutation = list(range(n))
    rng.shuffle(permutation)
    units = (0.01, 0.1, 1.0, 10.0, 100.0)
    unit_factors = [units[j % len(units)] for j in range(n)]

    unit_A = [[value * unit_factors[j] for j, value in enumerate(row)]
              for row in A_float]
    permuted_A = [[row[j] for j in permutation] for row in A_float]
    unit_permuted_A = [
        [permuted_row[k] * unit_factors[permutation[k]] for k in range(n)]
        for permuted_row in permuted_A
    ]
    return {
        "units": unit_A,
        "permutation": permuted_A,
        "units_permutation": unit_permuted_A,
    }


def sharded_row_residual(A_float, b_float, coefficients):
    residual = []
    for i, row in enumerate(A_float):
        prediction = math.fsum(row[j] * coefficients[j]
                              for j in range(len(coefficients)))
        residual.append(b_float[i] - prediction)
    block_size = max(1, len(residual) // 8)
    block_norms = []
    for start in range(0, len(residual), block_size):
        block = residual[start:start + block_size]
        block_norms.append(math.sqrt(math.fsum(value * value for value in block)))
    return math.sqrt(math.fsum(value * value for value in block_norms))


def benchmark_baseline_24(cases):
    times = []
    for case in cases:
        with mp.workdps(24):
            A = matrix([[mp.mpf(value) if isinstance(value, str) else value
                         for value in row] for row in case["A"]])
            b = A * matrix(case["x_true"])
            start = time.perf_counter()
            x_hat, _ = mp.qr_solve(A, b)
            mp.norm(mp.residual(A, x_hat, b), 2)
            times.append(time.perf_counter() - start)
    return times


def benchmark_fast_audit(cases, prepared):
    times = []
    for case, (A_float, b_float) in zip(cases, prepared):
        start = time.perf_counter()
        mp.projection_audit(A_float, b_float, fast=True)
        times.append(time.perf_counter() - start)
    return times


def run(args):
    failures = []
    cases = build_cases()
    prepared = []
    base_reports = {}
    results = []
    requests = []

    for index, case in enumerate(cases):
        A_float = float_matrix(case)
        b_float = float_target(A_float, case["x_true"])
        prepared.append((A_float, b_float))
        requests.append({"id": case["id"], "A": A_float, "b": b_float})

        fast_report = mp.projection_audit(A_float, b_float, fast=True)
        report24 = mp24_audit(case)
        base_reports[case["id"]] = fast_report

        if fast_report["status"] != case["expected_status"]:
            failures.append(
                f"{case['id']} fast status {fast_report['status']} "
                f"!= {case['expected_status']}")
        if report24["status"] != case["expected_status"]:
            failures.append(
                f"{case['id']} mp24 status {report24['status']} "
                f"!= {case['expected_status']}")

        result = {
            "id": case["id"],
            "kind": case["kind"],
            "shape": [case["rows"], case["cols"]],
            "expected_status": case["expected_status"],
            "fast_status": fast_report["status"],
            "mp24_status": report24["status"],
            "effective_rank": fast_report["effective_rank"],
            "separation": case["separation"],
        }

        if case["expected_status"] == "confirmed":
            reference = high_precision_reference(case)
            fast_error = abs(fast_report["fit_residual"] - reference["fit_residual"])
            fast_projection_error = abs(
                fast_report["projection_residual"] - reference["projection_residual"])
            mp24_error = abs(float(report24["fit_residual"])
                             - reference["fit_residual"])
            result.update({
                "reference_fit_residual": reference["fit_residual"],
                "fast_fit_residual": fast_report["fit_residual"],
                "mp24_fit_residual": float(report24["fit_residual"]),
                "fast_residual_error": fast_error,
                "fast_projection_error": fast_projection_error,
                "mp24_residual_error": mp24_error,
                "max_residual_error": max(fast_error, fast_projection_error, mp24_error),
            })
            if result["max_residual_error"] >= RESIDUAL_ERROR_LIMIT:
                failures.append(
                    f"{case['id']} residual error {result['max_residual_error']:.3e} "
                    f">= {RESIDUAL_ERROR_LIMIT:.0e}")

            coefficients = [row[0] for row in fast_report["fit_coefficients"]]
            sharded_norm = sharded_row_residual(A_float, b_float, coefficients)
            shard_error = abs(sharded_norm - fast_report["fit_residual"])
            result["sharded_row_residual_error"] = shard_error
            if shard_error > 1e-10:
                failures.append(f"{case['id']} row-shard residual mismatch {shard_error:.3e}")
        else:
            reference = None
            result["fast_fit_residual"] = None
            result["mp24_fit_residual"] = None

        variant_diffs = {}
        for variant_name, A_variant in variant_matrices(case, A_float).items():
            variant_report = mp.projection_audit(A_variant, b_float, fast=True)
            if variant_report["status"] != fast_report["status"]:
                failures.append(
                    f"{case['id']} {variant_name} status changed to "
                    f"{variant_report['status']}")
            if variant_report["effective_rank"] != fast_report["effective_rank"]:
                failures.append(
                    f"{case['id']} {variant_name} rank changed "
                    f"{fast_report['effective_rank']} -> "
                    f"{variant_report['effective_rank']}")
            if fast_report["status"] == "confirmed":
                diff = abs(variant_report["fit_residual"]
                           - fast_report["fit_residual"])
                variant_diffs[variant_name] = diff
                if diff > 1e-9:
                    failures.append(
                        f"{case['id']} {variant_name} residual drift {diff:.3e}")
        result["variant_max_residual_drift"] = max(variant_diffs.values(), default=0.0)
        results.append(result)

    chunk_checks = {}
    for chunk_size in CHUNK_SIZES:
        batch = mp.projection_audit_batch(requests, chunk_size=chunk_size, fast=True)
        if batch["count"] != CASE_COUNT:
            failures.append(f"chunk {chunk_size} returned {batch['count']} reports")
        max_status_mismatches = 0
        max_residual_drift = 0.0
        for report in batch["reports"]:
            base = base_reports[report["request_id"]]
            if report["status"] != base["status"]:
                max_status_mismatches += 1
            if base["status"] == "confirmed":
                max_residual_drift = max(
                    max_residual_drift,
                    abs(report["fit_residual"] - base["fit_residual"]))
        chunk_checks[str(chunk_size)] = {
            "status_mismatches": max_status_mismatches,
            "max_residual_drift": max_residual_drift,
            "status_counts": batch["status_counts"],
        }
        if max_status_mismatches:
            failures.append(f"chunk size {chunk_size} changed {max_status_mismatches} statuses")
        if max_residual_drift > 1e-12:
            failures.append(f"chunk size {chunk_size} residual drift {max_residual_drift:.3e}")

    full_cases = [case for case in cases if case["expected_status"] == "confirmed"]
    full_prepared = [prepared[i] for i, case in enumerate(cases)
                     if case["expected_status"] == "confirmed"]
    baseline_times = benchmark_baseline_24(full_cases)
    fast_times = benchmark_fast_audit(full_cases, full_prepared)
    baseline_total = sum(baseline_times)
    fast_total = sum(fast_times)
    total_ratio = fast_total / baseline_total
    median_ratio = statistics.median(
        new / old for new, old in zip(fast_times, baseline_times))
    within_ratio = sum(new <= TIME_RATIO_LIMIT * old
                       for new, old in zip(fast_times, baseline_times)) / len(full_cases)

    timing = {
        "full_case_count": len(full_cases),
        "baseline_24_total_seconds": baseline_total,
        "fast_audit_total_seconds": fast_total,
        "total_time_ratio_fast_over_baseline": total_ratio,
        "median_per_case_ratio": median_ratio,
        "fraction_cases_within_2x": within_ratio,
        "baseline_median_seconds": statistics.median(baseline_times),
        "fast_median_seconds": statistics.median(fast_times),
        "limit": TIME_RATIO_LIMIT,
    }
    if total_ratio > TIME_RATIO_LIMIT:
        failures.append(f"total fast/baseline time ratio {total_ratio:.3f} > 2")
    if median_ratio > TIME_RATIO_LIMIT:
        failures.append(f"median per-case ratio {median_ratio:.3f} > 2")
    if within_ratio < 0.9:
        failures.append(f"only {within_ratio:.1%} healthy cases are within 2x")

    max_error = max(item["max_residual_error"] for item in results
                    if "max_residual_error" in item)
    max_projection_error = max(item["fast_projection_error"] for item in results
                               if "fast_projection_error" in item)
    max_variant_drift = max(item["variant_max_residual_drift"] for item in results)
    status_counts = {}
    for result in results:
        status_counts[result["fast_status"]] = status_counts.get(result["fast_status"], 0) + 1

    summary = {
        "name": "projection-residual",
        "seed": SEED,
        "case_count": CASE_COUNT,
        "full_rank_count": len(full_cases),
        "pending_count": CASE_COUNT - len(full_cases),
        "max_full_rank_residual_error": max_error,
        "max_full_rank_projection_error": max_projection_error,
        "max_variant_residual_drift": max_variant_drift,
        "status_counts": status_counts,
        "chunk_checks": chunk_checks,
        "timing": timing,
        "failures": failures,
        "passed": not failures,
        "results": results,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    def json_default(value):
        if hasattr(value, "_mpf_"):
            return float(value)
        return str(value)

    args.output.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=json_default) + "\n"
    )

    print("projection-residual replay")
    print(f"cases: {CASE_COUNT} ({len(full_cases)} explicit full rank, "
          f"{CASE_COUNT - len(full_cases)} pending)")
    print(f"status counts: {status_counts}")
    print(f"max full-rank residual error vs 100-digit reference: {max_error:.3e}")
    print(f"max projection residual error: {max_projection_error:.3e}")
    print(f"max unit/permutation residual drift: {max_variant_drift:.3e}")
    for chunk_size, check in chunk_checks.items():
        print(f"chunk {chunk_size:>3}: status mismatches="
              f"{check['status_mismatches']}, max drift={check['max_residual_drift']:.3e}")
    print(f"timing baseline24 total={baseline_total:.3f}s, "
          f"fast audit total={fast_total:.3f}s, ratio={total_ratio:.3f}")
    print(f"median per-case ratio={median_ratio:.3f}, "
          f"cases within 2x={within_ratio:.1%}")
    print(f"report: {args.output}")
    if failures:
        print("VALIDATION FAILED")
        for failure in failures[:30]:
            print(" -", failure)
        return 1
    print("VALIDATION PASSED")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ARTIFACT_PATH)
    args = parser.parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
