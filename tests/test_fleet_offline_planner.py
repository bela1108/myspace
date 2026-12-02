"""Tests for the offline fleet planning and shift reconfirmation scenario."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest

from fleet_offline.cli import main as cli_main
from fleet_offline.planner import (
    OfflinePlanner,
    reconfirm_plan,
    replay_plan,
)
from fleet_offline.reporting import build_phase_report, write_report_files
from fleet_offline.scenario import (
    CONFIRM_AT,
    LATE_REPLAY_AT,
    METADATA_EXPIRED_PROBE_AT,
    PLAN_AT,
    PLAN_VALID_UNTIL,
    build_scenario,
)
from tuf.api import exceptions as tuf_exceptions

if TYPE_CHECKING:
    from datetime import datetime
    from pathlib import Path

    from fleet_offline.model import DeviceDecision, UpdatePlan
    from fleet_offline.scenario import ScenarioBundle

APPROVABLE_IDS = [
    "VX100-B09-01",
    "VX100-B09-02",
    "VX100-B10-01",
    "VX100-B10-02",
    "VX200-B09-01",
    "VX200-B10-01",
    "VX200-B11-01",
    "VX200-B11-02",
]

AFFECTED_BY_MISSING_ROLE = ["VX300-B11-01", "VX300-B11-02"]


@pytest.fixture
def bundle(tmp_path: Path) -> ScenarioBundle:
    return build_scenario(tmp_path / "shift")


def _plan_for(
    bundle: ScenarioBundle, now: datetime = PLAN_AT
) -> tuple[OfflinePlanner, list[DeviceDecision], UpdatePlan]:
    planner = OfflinePlanner(bundle, now)
    decisions = planner.evaluate(bundle.devices)
    plan = planner.build_plan(
        bundle.plan_id, PLAN_AT, bundle.plan_valid_until, decisions
    )
    return planner, decisions, plan


def test_temporary_cache_contains_verified_chain_but_missing_role(
    bundle: ScenarioBundle,
) -> None:
    assert (bundle.cache_dir / "root.json").is_file()
    assert (bundle.cache_dir / "timestamp.json").is_file()
    assert (bundle.cache_dir / "snapshot.json").is_file()
    assert (bundle.cache_dir / "targets.json").is_file()
    assert (bundle.cache_dir / "vx100-release.json").is_file()
    assert (bundle.cache_dir / "vx200-release.json").is_file()
    assert not (bundle.cache_dir / "vx300-release.json").exists()
    assert bundle.missing_roles == ("vx300-release",)

    manifest = json.loads(
        (bundle.cache_dir / "cache_manifest.json").read_text()
    )
    delegated = {role["role"]: role for role in manifest["delegated_roles"]}
    assert delegated["vx300-release"]["cached"] is False
    assert delegated["vx300-release"]["paths"] == [
        "firmware/vx300/b2026-11/fw-1.0.5.bin"
    ]


def test_before_handover_plan_lists_eight_approvable_devices(
    bundle: ScenarioBundle,
) -> None:
    planner, decisions, plan = _plan_for(bundle)
    by_id = {decision.device_id: decision for decision in decisions}

    assert [d.device_id for d in decisions if d.status == "approvable"] == (
        APPROVABLE_IDS
    )
    assert len(plan.entries) == 8
    assert [entry.device_id for entry in plan.entries] == APPROVABLE_IDS
    assert plan.valid_until == PLAN_VALID_UNTIL
    assert plan.valid_until - plan.created_at == timedelta(hours=15)
    assert all(entry.approval_id for entry in plan.entries)
    assert all(entry.target_sha256 for entry in plan.entries)

    assert by_id["VX100-B11-01"].status == "blocked_scope"
    assert by_id["VX200-B12-01"].status == "blocked_approval"
    assert by_id["VX400-B12-01"].status == "no_target"
    for device_id in AFFECTED_BY_MISSING_ROLE:
        decision = by_id[device_id]
        assert decision.status == "blocked_missing_role"
        assert decision.affected_role == "vx300-release"

    missing = planner.role_infos["vx300-release"]
    assert missing.cached is False
    assert missing.verified is False
    assert planner.role_infos["vx100-release"].verified is True
    assert planner.role_infos["vx200-release"].verified is True


def test_real_updater_queries_return_targets_and_missing_role_error(
    bundle: ScenarioBundle,
) -> None:
    planner = OfflinePlanner(bundle, PLAN_AT)
    outcomes = {query.path: query for query in planner.query_outcomes}

    stable = outcomes["firmware/vx100/b2026-09/fw-2.4.1.bin"]
    assert stable.returned is True
    assert stable.role == "vx100-release"
    assert stable.approval_status == "approved"

    stable_200 = outcomes["firmware/vx200/b2026-09/fw-3.1.2.bin"]
    assert stable_200.returned is True
    assert stable_200.approval_status == "approved"

    rc = outcomes["firmware/vx200/b2026-12/fw-3.1.3-rc.bin"]
    assert rc.returned is True
    assert rc.approval_status == "pending"

    missing = outcomes["firmware/vx300/b2026-11/fw-1.0.5.bin"]
    assert missing.returned is False
    assert missing.error_type == "DownloadHTTPError"
    assert "vx300-release.json" in (missing.error_message or "")


def test_next_day_reconfirmation_rechecks_all_gates(
    bundle: ScenarioBundle,
) -> None:
    _, _, plan = _plan_for(bundle)

    result = reconfirm_plan(bundle, plan, CONFIRM_AT, bundle.devices)

    assert result.summary.plan_window_accepted is True
    assert result.summary.entry_mismatches == []
    assert result.summary.confirmed_device_ids == APPROVABLE_IDS
    assert result.replay.accepted is True
    assert result.replay.valid_until == PLAN_VALID_UNTIL
    assert plan.valid_until == PLAN_VALID_UNTIL

    by_id = {d.device_id: d for d in result.decisions}
    for device_id in AFFECTED_BY_MISSING_ROLE:
        assert by_id[device_id].status == "blocked_missing_role"


def test_late_replay_is_expired_and_never_extends_deadline(
    bundle: ScenarioBundle,
) -> None:
    _, _, plan = _plan_for(bundle)

    late = replay_plan(plan, LATE_REPLAY_AT)

    assert late.accepted is False
    assert late.expired is True
    assert late.valid_until == PLAN_VALID_UNTIL
    assert plan.valid_until == PLAN_VALID_UNTIL
    assert plan.is_valid_at(CONFIRM_AT) is True
    assert plan.is_valid_at(LATE_REPLAY_AT) is False

    # The TUF cache metadata is still valid at the late clock, so the only
    # failing gate is the fixed plan window.
    late_planner = OfflinePlanner(
        bundle, LATE_REPLAY_AT, run_updater_queries=False
    )
    decisions = late_planner.evaluate(bundle.devices)
    assert sum(d.status == "approvable" for d in decisions) == 8
    assert {
        d.device_id for d in decisions if d.status == "blocked_missing_role"
    } == set(AFFECTED_BY_MISSING_ROLE)


def test_logical_clock_enforces_tuf_metadata_expiry(
    bundle: ScenarioBundle,
) -> None:
    with pytest.raises(tuf_exceptions.ExpiredMetadataError):
        OfflinePlanner(
            bundle, METADATA_EXPIRED_PROBE_AT, run_updater_queries=False
        )


def test_reports_are_written_as_markdown_and_json(
    bundle: ScenarioBundle, tmp_path: Path
) -> None:
    planner, decisions, plan = _plan_for(bundle)
    report = build_phase_report(
        phase_key="before_handover",
        title="test before",
        generated_at=PLAN_AT,
        logical_now=PLAN_AT,
        bundle=bundle,
        roles=list(planner.role_infos.values()),
        queries=list(planner.query_outcomes),
        decisions=decisions,
        plan=plan,
        replays=[plan.replay(PLAN_AT)],
    )
    markdown_path, json_path = write_report_files(
        report, tmp_path / "reports", "before"
    )

    markdown = markdown_path.read_text(encoding="utf-8")
    for token in (
        "交班前",
        "可批准设备清单",
        "vx300-release",
        "VX300-B11-01",
        "APV-2026-118",
        "2026-12-04T09:00:00+08:00",
    ):
        assert token in markdown

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["phase_key"] == "before_handover"
    assert data["summary"]["approvable_device_ids"] == APPROVABLE_IDS
    assert data["summary"]["affected_by_missing_role"]["vx300-release"] == (
        AFFECTED_BY_MISSING_ROLE
    )
    assert data["plan"]["valid_until"] == "2026-12-04T09:00:00+08:00"


def test_cli_generates_both_shift_reports(tmp_path: Path) -> None:
    output_dir = tmp_path / "shift-reports"
    exit_code = cli_main(["--output-dir", str(output_dir)])

    assert exit_code == 0
    assert (output_dir / "before_handover_plan.md").is_file()
    assert (output_dir / "before_handover_plan.json").is_file()
    assert (output_dir / "after_shift_reconfirmation.md").is_file()
    assert (output_dir / "after_shift_reconfirmation.json").is_file()
    manifest = json.loads((output_dir / "run_manifest.json").read_text())
    assert manifest["plan"]["entry_count"] == 8
    assert manifest["late_replay"]["expired"] is True
    assert manifest["after_summary"]["reconfirmed_device_ids"] == APPROVABLE_IDS
