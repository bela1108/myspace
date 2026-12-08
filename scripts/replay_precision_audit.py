#!/usr/bin/env python3
"""Replay 24 mixed-precision HDR summaries and verify permit evidence."""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hdrh.histogram import HdrHistogram
from hdrh.precision_audit import (
    ALLOWED,
    DENIED,
    PrecisionAuditor,
    UNCERTAIN,
    evaluate_permit,
    interval_masses,
    percentile_interval,
    target_rank,
)

RECORD_COUNT = 5000
SIGNIFICANT_FIGURES = (1, 2, 3, 4)
HIGHEST_TRACKABLE = 100_000
SEED = 20261209
STABLE_SCENARIOS = {
    "clear-allow",
    "clear-deny",
    "rolling-range",
    "skewed-tail",
    "near-clear-allow",
}


@dataclass(frozen=True)
class Scenario:
    name: str
    threshold: int
    percentile: float
    rows: tuple[int, ...]


@dataclass(frozen=True)
class ReplayArchive:
    scenario: str
    significant_figures: int
    threshold: int
    percentile: float
    histogram: HdrHistogram
    rows: tuple[int, ...]


def pattern_rows(start: int, span: int, multiplier: int, offset: int) -> tuple[int, ...]:
    return tuple(
        start + ((index * multiplier + offset) % span)
        for index in range(RECORD_COUNT)
    )


def edge_threshold_rows() -> tuple[int, ...]:
    rng = random.Random(SEED)
    rows = [rng.randint(9700, 10000) for _ in range(4950)]
    rows.extend(rng.randint(10001, 10800) for _ in range(50))
    rng.shuffle(rows)
    return tuple(rows)


def skewed_tail_rows() -> tuple[int, ...]:
    rng = random.Random(SEED + 1)
    rows = [rng.randint(9000, 9499) for _ in range(4990)]
    rows.extend(rng.randint(20000, 30000) for _ in range(10))
    rng.shuffle(rows)
    return tuple(rows)


def build_scenarios() -> tuple[Scenario, ...]:
    return (
        Scenario("clear-allow", 9000, 99.0,
                 pattern_rows(7600, 501, 37, 0)),
        Scenario("clear-deny", 11000, 99.0,
                 pattern_rows(11800, 601, 41, 7)),
        Scenario("edge-threshold-middle", 10000, 99.0,
                 edge_threshold_rows()),
        Scenario("rolling-range", 10000, 99.0,
                 tuple(range(8000, 8000 + RECORD_COUNT))),
        Scenario("skewed-tail", 10000, 99.0, skewed_tail_rows()),
        Scenario("near-clear-allow", 10300, 99.0,
                 pattern_rows(9900, 151, 13, 3)),
    )


def build_archives() -> tuple[ReplayArchive, ...]:
    archives = []
    for scenario in build_scenarios():
        for significant_figures in SIGNIFICANT_FIGURES:
            histogram = HdrHistogram(1, HIGHEST_TRACKABLE, significant_figures)
            for value in scenario.rows:
                if not histogram.record_value(value):
                    raise RuntimeError(
                        "replay rejected %s sig=%d value=%d"
                        % (scenario.name, significant_figures, value)
                    )
            archives.append(ReplayArchive(
                scenario=scenario.name,
                significant_figures=significant_figures,
                threshold=scenario.threshold,
                percentile=scenario.percentile,
                histogram=histogram,
                rows=scenario.rows,
            ))
    return tuple(archives)


def reference_rank_value(rows: tuple[int, ...], percentile: float) -> tuple[int, int]:
    rank = target_rank(len(rows), percentile)
    return sorted(rows)[rank - 1], rank


def run_replay_checks(archives: tuple[ReplayArchive, ...]) -> dict[str, Any]:
    errors = []
    archive_reports = []
    scenario_reports: dict[str, list[dict[str, Any]]] = {}
    all_masses = []
    all_rows = []
    total_count = 0

    for archive in archives:
        source = "%s-sig%d" % (archive.scenario, archive.significant_figures)
        masses = interval_masses(archive.histogram, source)
        all_masses.extend(masses)
        all_rows.extend(archive.rows)
        total_count += int(archive.histogram.get_total_count())

        report: dict[str, Any] = {
            "scenario": archive.scenario,
            "significant_figures": archive.significant_figures,
            "total_count": archive.histogram.get_total_count(),
            "bucket_count": len(masses),
            "threshold": archive.threshold,
            "percentiles": {},
            "decision": None,
        }

        for percentile in (50.0, 99.0):
            interval = percentile_interval(masses, percentile)
            reference, rank = reference_rank_value(archive.rows, percentile)
            midpoint = (interval.lower + interval.upper) / 2.0
            midpoint_error = abs(midpoint - reference)
            relative_error = midpoint_error / max(1, abs(reference))
            contains = interval.lower <= reference <= interval.upper
            if not contains:
                errors.append("%s p%.0f reference %d outside %s"
                              % (source, percentile, reference, interval))
            report["percentiles"][str(int(percentile))] = {
                "rank": rank,
                "reference": reference,
                "interval": interval.to_dict(),
                "contains_reference": contains,
                "midpoint_absolute_error": midpoint_error,
                "midpoint_relative_error": relative_error,
            }

        decision = evaluate_permit(
            masses,
            archive.threshold,
            archive.percentile,
            minimum_count=RECORD_COUNT,
        )
        report["decision"] = decision.to_dict()
        archive_reports.append(report)
        scenario_reports.setdefault(archive.scenario, []).append(report)

    scenario_summary = []
    for scenario in build_scenarios():
        entries = sorted(
            scenario_reports[scenario.name],
            key=lambda item: item["significant_figures"],
        )
        statuses = [entry["decision"]["status"] for entry in entries]
        reference_p99, _ = reference_rank_value(scenario.rows, scenario.percentile)
        reference_status = ALLOWED if reference_p99 <= scenario.threshold else DENIED
        decisive = [status for status in statuses if status in (ALLOWED, DENIED)]
        stable = len(set(statuses)) == 1 and len(decisive) == len(statuses)
        matches_reference = all(status == reference_status for status in decisive)
        if scenario.name in STABLE_SCENARIOS:
            if not stable:
                errors.append("%s unstable statuses %s" % (scenario.name, statuses))
            if not matches_reference:
                errors.append("%s statuses %s mismatch reference %s"
                              % (scenario.name, statuses, reference_status))
        scenario_summary.append({
            "scenario": scenario.name,
            "threshold": scenario.threshold,
            "reference_p99": reference_p99,
            "reference_status": reference_status,
            "statuses_by_significant_figures": {
                str(sig): status
                for sig, status in zip(SIGNIFICANT_FIGURES, statuses)
            },
            "stable_decision": stable,
            "matches_row_reference": matches_reference,
            "uncertain_resolutions": [
                sig for sig, status in zip(SIGNIFICANT_FIGURES, statuses)
                if status == UNCERTAIN
            ],
        })

    pooled = {}
    for percentile in (50.0, 99.0):
        interval = percentile_interval(all_masses, percentile)
        reference, rank = reference_rank_value(all_rows, percentile)
        contains = interval.lower <= reference <= interval.upper
        if not contains:
            errors.append("pooled p%.0f reference outside interval" % percentile)
        pooled[str(int(percentile))] = {
            "rank": rank,
            "reference": reference,
            "interval": interval.to_dict(),
            "contains_reference": contains,
        }

    expected_total = len(archives) * RECORD_COUNT
    mass_total = sum(mass.count for mass in all_masses)
    if total_count != expected_total:
        errors.append("archive total %d != %d" % (total_count, expected_total))
    if mass_total != expected_total:
        errors.append("interval mass total %d != %d" % (mass_total, expected_total))

    max_relative_error = max(
        entry["percentiles"][key]["midpoint_relative_error"]
        for entry in archive_reports
        for key in ("50", "99")
    )

    return {
        "ok": not errors,
        "errors": errors,
        "archive_count": len(archives),
        "record_count_per_archive": RECORD_COUNT,
        "significant_figures": list(SIGNIFICANT_FIGURES),
        "total_count": total_count,
        "max_midpoint_relative_error": max_relative_error,
        "scenarios": scenario_summary,
        "archives": archive_reports,
        "pooled": pooled,
    }


def benchmark_same_precision_merge() -> dict[str, dict[str, float]]:
    result = {}
    rows = list(range(8000, 8000 + RECORD_COUNT))
    for significant_figures in SIGNIFICANT_FIGURES:
        source = HdrHistogram(1, HIGHEST_TRACKABLE, significant_figures)
        for value in rows:
            source.record_value(value)
        warmup = HdrHistogram(1, HIGHEST_TRACKABLE, significant_figures)
        warmup.add(source)

        samples = []
        for _ in range(7):
            target = HdrHistogram(1, HIGHEST_TRACKABLE, significant_figures)
            started = time.perf_counter()
            for _ in range(24):
                target.add(source)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            samples.append(elapsed_ms / 24.0)
        result[str(significant_figures)] = {
            "mean_avg_ms": statistics.mean(samples),
            "median_avg_ms": statistics.median(samples),
        }
    return result


def benchmark_ledger_ingestion(archives: tuple[ReplayArchive, ...]) -> dict[str, float]:
    samples = []
    for _ in range(21):
        auditor = PrecisionAuditor()
        started = time.perf_counter()
        for archive in archives:
            auditor.add_archive(
                archive.histogram,
                "%s-sig%d" % (archive.scenario, archive.significant_figures),
            )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        samples.append(elapsed_ms / len(archives))
    return {
        "mean_avg_ms": statistics.mean(samples),
        "median_avg_ms": statistics.median(samples),
    }


def benchmark_evidence_materialization(archives: tuple[ReplayArchive, ...]) -> dict[str, float]:
    auditor = PrecisionAuditor()
    for archive in archives:
        auditor.add_archive(archive.histogram)
    samples = []
    masses = ()
    for _ in range(5):
        started = time.perf_counter()
        masses = auditor.masses()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        samples.append(elapsed_ms)
    return {
        "mean_total_ms": statistics.mean(samples),
        "median_total_ms": statistics.median(samples),
        "mass_count": len(masses),
    }


def build_performance_report(archives: tuple[ReplayArchive, ...]) -> dict[str, Any]:
    baseline = benchmark_same_precision_merge()
    ingestion = benchmark_ledger_ingestion(archives)
    materialization = benchmark_evidence_materialization(archives)
    baseline_average = statistics.mean(
        item["median_avg_ms"] for item in baseline.values()
    )
    ratio = ingestion["median_avg_ms"] / baseline_average if baseline_average else float("inf")
    budget_ok = ratio <= 2.0
    return {
        "merge_rounds_per_measurement": 24,
        "archives_per_ingestion_round": len(archives),
        "same_precision_baseline_by_significant_figures": baseline,
        "same_precision_baseline_average_median_ms": baseline_average,
        "precision_aware_ingestion": ingestion,
        "ingestion_to_baseline_ratio": ratio,
        "max_allowed_ratio": 2.0,
        "budget_ok": budget_ok,
        "interval_evidence_materialization": materialization,
    }


def print_summary(report: dict[str, Any], performance: dict[str, Any]) -> None:
    print("Precision overlap replay")
    print("  archives=%d records/archive=%d total=%d"
          % (report["archive_count"], report["record_count_per_archive"], report["total_count"]))
    print("  max midpoint relative error=%.6g" % report["max_midpoint_relative_error"])
    for scenario in report["scenarios"]:
        statuses = scenario["statuses_by_significant_figures"]
        print("  %-28s T=%-5d refP99=%-6d %s stable=%s uncertain=%s"
              % (scenario["scenario"], scenario["threshold"], scenario["reference_p99"],
                 [statuses[str(sig)] for sig in SIGNIFICANT_FIGURES],
                 scenario["stable_decision"], scenario["uncertain_resolutions"]))
    for percentile, value in report["pooled"].items():
        interval = value["interval"]
        print("  pooled p%s reference=%d interval=[%d,%d] contains=%s"
              % (percentile, value["reference"], interval["lower"], interval["upper"],
                 value["contains_reference"]))
    print("  baseline same-precision median ms by sig:",
          {sig: round(item["median_avg_ms"], 6) for sig, item in
           performance["same_precision_baseline_by_significant_figures"].items()})
    print("  precision-aware ingestion median ms=%.6f ratio=%.3f budget_ok=%s"
          % (performance["precision_aware_ingestion"]["median_avg_ms"],
             performance["ingestion_to_baseline_ratio"],
             performance["budget_ok"]))
    print("  evidence materialization median total ms=%.3f masses=%d"
          % (performance["interval_evidence_materialization"]["median_total_ms"],
             performance["interval_evidence_materialization"]["mass_count"]))
    if report["errors"]:
        print("  ERRORS:")
        for error in report["errors"]:
            print("   -", error)
    print("REPLAY_CHECK_OK" if report["ok"] and performance["budget_ok"] else "REPLAY_CHECK_FAILED")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(ROOT / "artifacts" / "precision-audit-replay.json"),
        help="write the full JSON report to this path",
    )
    args = parser.parse_args(argv)

    archives = build_archives()
    report = run_replay_checks(archives)
    performance = build_performance_report(archives)
    report["performance"] = performance
    print_summary(report, performance)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    print("  report=%s" % output_path)
    return 0 if report["ok"] and performance["budget_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
