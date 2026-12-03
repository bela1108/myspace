"""
Tests for the synthetic hook order release-check helper.

These tests pin the two acceptance outcomes required for a release:

1. a commutable plugin insertion that reorders calls but keeps the approval
   verdict is reported as no impact;
2. a tryfirst veto that changes the winning firstresult decision is reported
   as real approval drift.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hook_order_audit import ALLOW
from hook_order_audit import DENY
from hook_order_audit import ImplSpec
from hook_order_audit import Scenario
from hook_order_audit import approval_drift_scenario
from hook_order_audit import compare_scenario
from hook_order_audit import default_scenarios
from hook_order_audit import no_impact_scenario
from hook_order_audit import render_report
from hook_order_audit import run_trace
from hook_order_audit import wrapper_order_scenario
from hook_order_audit import write_archive


def test_default_scenarios_cover_acceptance_pair() -> None:
    scenarios = {scenario.name: scenario for scenario in default_scenarios()}
    assert "no_impact_commutable_reorder" in scenarios
    assert "real_approval_drift_tryfirst_veto" in scenarios


def test_no_impact_keeps_approval_verdict() -> None:
    report = compare_scenario(no_impact_scenario())

    assert report.approval_drift is False
    assert report.verdict_changed is False
    assert report.baseline.verdict == ALLOW
    assert report.candidate.verdict == ALLOW
    assert report.sequence_diff.commutable_only is True
    assert report.sequence_diff.changed_labels == {"impl-new"}
    assert "impl-new" in report.candidate.commutable


def test_no_impact_report_highlights_minimal_diff() -> None:
    report = compare_scenario(no_impact_scenario())
    text = render_report(report)

    assert "status: NO IMPACT" in text
    assert "+impl-new" in text
    assert "commutable implementations only" in text


def test_wrapper_order_change_is_commutable_and_preserves_result() -> None:
    report = compare_scenario(wrapper_order_scenario())

    assert report.approval_drift is False
    assert report.baseline.result == ALLOW
    assert report.candidate.result == ALLOW
    assert report.sequence_diff.commutable_only is True
    assert report.sequence_diff.changed_labels == {"wrap-new"}
    wrapper_events = [
        event
        for event in report.candidate.sequence
        if event.kind in ("wrapper_enter", "wrapper_exit")
    ]
    assert [event.label for event in wrapper_events] == [
        "wrap-new",
        "wrap-outer",
        "wrap-outer",
        "wrap-new",
    ]


def test_real_approval_drift_is_flagged() -> None:
    report = compare_scenario(approval_drift_scenario())

    assert report.approval_drift is True
    assert report.verdict_changed is True
    assert report.baseline.verdict == ALLOW
    assert report.candidate.verdict == DENY
    assert report.baseline.result == ALLOW
    assert report.candidate.result == DENY
    assert report.sequence_diff.commutable_only is False
    assert report.sequence_diff.changed_labels == {
        "impl-allow",
        "impl-new-veto",
    }


def test_drift_report_points_at_minimal_sequence_diff() -> None:
    report = compare_scenario(approval_drift_scenario())
    text = render_report(report)

    assert "status: APPROVAL DRIFT" in text
    assert "-impl-allow" in text
    assert "+impl-new-veto" in text
    assert "non-commutable" in text


def test_trylast_moves_implementation_to_end_of_nonwrappers() -> None:
    specs = (
        ImplSpec("impl-late", trylast=True, token=DENY),
        ImplSpec("impl-first", token=ALLOW),
    )
    trace = run_trace(specs, firstresult=False)

    assert trace.as_dict()["ordered_labels"] == [
        "impl-first",
        "impl-late",
    ]
    assert trace.result == [ALLOW, DENY]


def test_archive_separates_sequences_results_and_commutable(
    tmp_path: Path,
) -> None:
    reports = [compare_scenario(scenario) for scenario in default_scenarios()]
    archive_paths = write_archive(reports, tmp_path)
    assert set(archive_paths) == {"sequences", "results", "commutable"}
    results = json.loads(
        archive_paths["results"].read_text(encoding="utf-8")
    )
    sequences = json.loads(
        archive_paths["sequences"].read_text(encoding="utf-8")
    )
    commutable = json.loads(
        archive_paths["commutable"].read_text(encoding="utf-8")
    )
    drift = results["real_approval_drift_tryfirst_veto"]
    assert drift["approval_drift"] is True
    assert drift["baseline"]["verdict"] == ALLOW
    assert drift["candidate"]["verdict"] == DENY
    no_impact = sequences["no_impact_commutable_reorder"]
    assert "impl-new" in no_impact["candidate"]
    assert no_impact["minimal_diff"]
    assert commutable["no_impact_commutable_reorder"][
        "change_is_commutable_only"
    ] is True


@pytest.mark.parametrize(
    "scenario",
    [no_impact_scenario(), wrapper_order_scenario(), approval_drift_scenario()],
)
def test_archive_contains_only_synthetic_labels(scenario: Scenario) -> None:
    report = compare_scenario(scenario)
    serialized = json.dumps(report.as_dict())

    assert "SyntheticPlugin" not in serialized
    assert "testing/" not in serialized
    assert "hook_order_audit" not in serialized
    for event in report.baseline.sequence + report.candidate.sequence:
        assert event.label.startswith(("impl-", "wrap-"))
