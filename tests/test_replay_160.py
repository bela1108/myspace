import json
import subprocess
import sys
from pathlib import Path

import pytest

from archive_audit.replay import N_LEVELS, P_LEVELS, build_dataset, run_replay

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_dataset_is_exactly_160_groups_with_required_ranges():
    dataset = build_dataset()
    groups = dataset["groups"]
    assert len(groups) == 160
    assert len(P_LEVELS) == 16
    assert N_LEVELS[0] == 10**4 and N_LEVELS[-1] == 10**7
    observed_n = sorted({group["n"] for group in groups})
    assert observed_n == N_LEVELS
    assert [group["group_id"] for group in groups[:3]] == ["G000", "G001", "G002"]
    assert all(len(group["batches"]) >= 3 for group in groups)
    assert all(sum(b["n"] for b in group["batches"]) == group["n"] for group in groups)
    assert all(sum(b["k"] for b in group["batches"]) == group["observed_k"]
               for group in groups)


def test_full_160_replay_meets_accuracy_consistency_and_complexity(tmp_path):
    dataset = build_dataset()
    payload = run_replay(
        dataset,
        outdir=tmp_path,
        write_artifacts=True,
        render_markdown=False,
        reference_dps=60,
    )
    summary = payload["summary"]
    assert summary["groups_total"] == 160
    assert summary["accuracy_pass_groups"] == 160
    assert summary["max_overall_rel_error"] < 1e-8
    assert summary["invariance_failures"] == 0
    assert summary["count_verdict_counts"] == {
        "within_proportion": 80,
        "over_proportion": 80,
    }

    for group in payload["groups"]:
        assert group["binomial"]["max_relative_error"] < 1e-8
        assert group["hypergeometric"]["max_relative_error"] < 1e-8
        assert group["binomial"]["reference_covered"] is True
        assert group["hypergeometric"]["reference_covered"] is True
        assert group["invariance"]["ok"] is True
        assert group["binomial"]["terms"] <= 30_000
        assert group["hypergeometric"]["terms"] <= 30_000

    complexity = {row["N"]: row["terms"] for row in payload["complexity"]}
    assert complexity[10**9] == complexity[10**12] == complexity[10**15] == complexity[10**18]
    assert complexity[10**9] == 1710

    for record in payload["edge_cases"]:
        if record["name"] in {
            "missing_k", "missing_n", "percentage_only", "non_discrete_count",
            "negative_count", "k_exceeds_n", "empty_batches",
            "limit_over_range", "hyper_missing_K",
        }:
            assert record["status"] == "inconclusive"
            assert record["reason_code"]
            assert record["reference_covered"] is False

    for filename in [
        "replay_results_160.json", "replay_results_160.csv", "replay_summary.json",
        "complexity_probe.json", "naive_contrast.json", "cross_validation.json",
        "edge_cases.json",
    ]:
        assert (tmp_path / filename).exists()

    written = json.loads((tmp_path / "replay_summary.json").read_text(encoding="utf-8"))
    assert written["summary"]["accuracy_pass_groups"] == 160


def test_cli_audit_example():
    example = REPO_ROOT / "examples" / "audit_material.json"
    result = subprocess.run(
        [sys.executable, "-m", "archive_audit", "audit", "--input", str(example)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "reject_over_limit"
    assert payload["reference_covered"] is True
    assert payload["max_reference_relative_error"] < 1e-8
