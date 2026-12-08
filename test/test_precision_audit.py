"""Regression tests for precision-overlap interval permits."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hdrh.histogram import HdrHistogram
from hdrh.precision_audit import (
    ALLOWED,
    DENIED,
    UNCERTAIN,
    PrecisionAuditor,
    evaluate_permit,
    index_interval_bounds,
    interval_masses,
    merge_interval_evidence,
    percentile_interval,
    target_rank,
)

ROOT = Path(__file__).resolve().parents[1]
REPLAY_SCRIPT = ROOT / "scripts" / "replay_precision_audit.py"


def make_histogram(values, significant_figures=3, highest=100_000):
    histogram = HdrHistogram(1, highest, significant_figures)
    for value in values:
        assert histogram.record_value(value)
    return histogram


def test_probe_bucket_intervals_and_merged_uncertainty():
    coarse = make_histogram([9990, 10001, 10100], significant_figures=1)
    fine = make_histogram([10001], significant_figures=3)

    coarse_masses = interval_masses(coarse, "old-sig1")
    fine_masses = interval_masses(fine, "new-sig3")
    assert len(coarse_masses) == 1
    assert (coarse_masses[0].low, coarse_masses[0].high) == (9728, 10239)
    assert (fine_masses[0].low, fine_masses[0].high) == (10000, 10007)

    legacy_fine = make_histogram([10001], significant_figures=3)
    legacy_coarse = make_histogram([9990], significant_figures=1)
    legacy_merged = legacy_fine
    legacy_merged.add(legacy_coarse)
    assert legacy_merged.get_total_count() == 2

    masses, total = merge_interval_evidence([fine, legacy_coarse], ["new", "old"])
    assert total == 2
    median = percentile_interval(masses, 50.0)
    assert (median.lower, median.upper) == (9728, 10007)
    assert median.rank == target_rank(2, 50.0) == 1

    median_decision = evaluate_permit(masses, 10000, 50.0, minimum_count=1)
    assert median_decision.status == UNCERTAIN
    assert median_decision.interval is not None
    assert (median_decision.interval.lower, median_decision.interval.upper) == (9728, 10007)

    p99 = percentile_interval(masses, 99.0)
    assert p99.rank == 2
    assert (p99.lower, p99.upper) == (10000, 10239)
    p99_decision = evaluate_permit(masses, 10000, 99.0, minimum_count=1)
    assert p99_decision.status == UNCERTAIN
    assert p99_decision.threshold_evidence.uncertain_count == 2


def test_decisive_resolutions_remain_stable_against_rows():
    safe_rows = [7600 + (index * 37 % 501) for index in range(5000)]
    safe_reference = sorted(safe_rows)[target_rank(5000, 99.0) - 1]
    assert safe_reference <= 9000

    for significant_figures in range(1, 5):
        histogram = make_histogram(safe_rows, significant_figures)
        decision = evaluate_permit(
            interval_masses(histogram),
            threshold=9000,
            percentile=99.0,
            minimum_count=5000,
        )
        assert decision.status == ALLOWED

    deny_rows = [11800 + ((index * 41 + 7) % 601) for index in range(5000)]
    deny_reference = sorted(deny_rows)[target_rank(5000, 99.0) - 1]
    assert deny_reference > 11000

    for significant_figures in range(1, 5):
        histogram = make_histogram(deny_rows, significant_figures)
        decision = evaluate_permit(
            interval_masses(histogram),
            threshold=11000,
            percentile=99.0,
            minimum_count=5000,
        )
        assert decision.status == DENIED


def test_old_crossing_interval_is_uncertain_while_fine_resolution_decides():
    rows = [9990] * 2500 + [10001] * 2499 + [10100]

    coarse = make_histogram(rows, significant_figures=1)
    coarse_decision = evaluate_permit(
        interval_masses(coarse), 10000, 99.0, minimum_count=5000
    )
    assert coarse_decision.status == UNCERTAIN
    assert coarse_decision.threshold_evidence.uncertain_count == 5000

    fine = make_histogram(rows, significant_figures=4)
    fine_decision = evaluate_permit(
        interval_masses(fine), 10000, 99.0, minimum_count=5000
    )
    assert fine_decision.status == DENIED
    assert fine_decision.interval is not None
    assert fine_decision.interval.lower == 10001


def test_count_conservation_and_order_independent_evidence():
    first = make_histogram(range(8000, 13000), significant_figures=1)
    second = make_histogram(range(8000, 13000), significant_figures=4)

    masses, total = merge_interval_evidence([first, second], ["old", "new"])
    assert total == 10000
    assert sum(mass.count for mass in masses) == 10000

    auditor = PrecisionAuditor()
    assert auditor.add_archive(first, "old") == 0
    assert auditor.add_archive(second, "new") == 1
    assert auditor.total_count == 10000

    reversed_auditor = PrecisionAuditor()
    reversed_auditor.add_archive(second, "new")
    reversed_auditor.add_archive(first, "old")

    def signature(evidence):
        return sorted(
            (mass.low, mass.high, mass.count, mass.significant_figures)
            for mass in evidence
        )

    assert signature(auditor.masses()) == signature(reversed_auditor.masses())


def test_same_precision_add_keeps_native_array_response():
    rows = list(range(1000, 2000))
    target = make_histogram(rows, significant_figures=3)
    source = make_histogram(rows, significant_figures=3)
    before = [int(count) for count in target.counts]

    target.add(source)

    assert target.get_total_count() == 2000
    for index, source_count in enumerate(source.counts):
        assert int(target.counts[index]) == before[index] + int(source_count)


def test_empty_and_invalid_evidence():
    empty = HdrHistogram(1, 100_000, 3)
    decision = evaluate_permit((), 10000, 99.0, minimum_count=1)
    assert decision.status == "insufficient_samples"
    assert decision.total_count == 0

    with pytest.raises(ValueError):
        percentile_interval((), 99.0)

    histogram = make_histogram([1, 2, 3], significant_figures=3)
    masses = interval_masses(histogram)
    with pytest.raises(ValueError):
        percentile_interval(masses, 101.0)


def test_index_interval_matches_public_equivalent_bounds():
    histogram = HdrHistogram(1, 100_000, 2)
    for value in range(0, 13000, 37):
        histogram.record_value(value, (value % 5) + 1)

    for index in range(histogram.counts_len):
        lower, upper = index_interval_bounds(histogram, index)
        reference_lower = histogram.get_value_from_index(index)
        reference_upper = histogram.get_highest_equivalent_value(reference_lower)
        assert (lower, upper) == (int(reference_lower), int(reference_upper))


def test_replay_script_writes_verified_report(tmp_path):
    report_path = tmp_path / "precision-audit-replay.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    process = subprocess.run(
        [sys.executable, str(REPLAY_SCRIPT), "--output", str(report_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert process.returncode == 0, process.stdout + process.stderr

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["archive_count"] == 24
    assert report["record_count_per_archive"] == 5000
    assert report["total_count"] == 120_000
    assert report["performance"]["budget_ok"] is True

    for archive in report["archives"]:
        for percentile in archive["percentiles"].values():
            assert percentile["contains_reference"] is True

    edge = next(
        scenario for scenario in report["scenarios"]
        if scenario["scenario"] == "edge-threshold-middle"
    )
    assert 1 in edge["uncertain_resolutions"]
    assert edge["statuses_by_significant_figures"]["1"] == UNCERTAIN
