"""Command line entry point for the two-shift offline planning demo.

Run from the repository root with the project virtualenv::

    .venv/bin/python -m fleet_offline

The command builds a deterministic TUF repository state, seeds a temporary
cache under ``$TMPDIR``, produces the before-handover plan report at the
planning logical time and the after-reconfirmation report at the next-day
confirmation logical time, including an explicit expired-plan replay probe.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

import tuf
from fleet_offline.model import as_jsonable
from fleet_offline.planner import (
    OfflinePlanner,
    reconfirm_plan,
    replay_plan,
)
from fleet_offline.reporting import build_phase_report, write_report_files
from fleet_offline.scenario import (
    CONFIRM_AT,
    LATE_REPLAY_AT,
    PLAN_AT,
    build_scenario,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = REPO_ROOT / "reports" / "fleet_shift"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m fleet_offline",
        description=(
            "Offline vehicle-fleet TUF planning and next-day reconfirmation "
            "with a temporary cache and logical clock."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for the two Markdown/JSON reports (default: %(default)s)",
    )
    parser.add_argument(
        "--skip-updater-queries",
        action="store_true",
        help="Skip the real ngclient Updater cross-check (faster debug run)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    bundle = build_scenario()

    # --- Phase 1: operations proposes the plan before shift handover ------
    planner_before = OfflinePlanner(
        bundle, PLAN_AT, run_updater_queries=not args.skip_updater_queries
    )
    decisions_before = planner_before.evaluate(bundle.devices)
    plan = planner_before.build_plan(
        bundle.plan_id, PLAN_AT, bundle.plan_valid_until, decisions_before
    )
    report_before = build_phase_report(
        phase_key="before_handover",
        title="车载更新离线策划报告（交班前后：交班前）",
        generated_at=PLAN_AT,
        logical_now=PLAN_AT,
        bundle=bundle,
        roles=list(planner_before.role_infos.values()),
        queries=list(planner_before.query_outcomes),
        decisions=decisions_before,
        plan=plan,
        replays=[plan.replay(PLAN_AT)],
    )
    before_md, before_json = write_report_files(
        report_before, output_dir, "before_handover_plan"
    )

    # --- Phase 2: field worker reconfirms next morning -------------------
    reconfirmation = reconfirm_plan(bundle, plan, CONFIRM_AT, bundle.devices)
    planner_after = reconfirmation.planner

    # Replay after the fixed deadline to prove replay never extends it.
    late_replay = replay_plan(plan, LATE_REPLAY_AT)
    planner_late = OfflinePlanner(
        bundle, LATE_REPLAY_AT, run_updater_queries=False
    )
    decisions_late = planner_late.evaluate(bundle.devices)
    late_counts = dict(Counter(d.status for d in decisions_late))

    report_after = build_phase_report(
        phase_key="after_reconfirmation",
        title="车载更新再确认报告（交班前后：次日现场确认）",
        generated_at=CONFIRM_AT,
        logical_now=CONFIRM_AT,
        bundle=bundle,
        roles=list(planner_after.role_infos.values()),
        queries=list(planner_after.query_outcomes),
        decisions=reconfirmation.decisions,
        plan=plan,
        replays=[reconfirmation.replay, late_replay],
        reconfirmation=reconfirmation.summary,
    )
    after_md, after_json = write_report_files(
        report_after, output_dir, "after_shift_reconfirmation"
    )

    manifest = {
        "command": "python -m fleet_offline",
        "tuf_version": getattr(tuf, "__version__", "unknown"),
        "real_run_clock": datetime.now().astimezone().isoformat(),
        "temporary_workdir": str(bundle.workdir),
        "temporary_cache_dir": str(bundle.cache_dir),
        "outputs": {
            "before_markdown": str(before_md),
            "before_json": str(before_json),
            "after_markdown": str(after_md),
            "after_json": str(after_json),
        },
        "logical_times": bundle.times,
        "plan": {
            "plan_id": plan.plan_id,
            "created_at": plan.created_at.isoformat(),
            "valid_until": plan.valid_until.isoformat(),
            "entry_count": len(plan.entries),
            "device_ids": [entry.device_id for entry in plan.entries],
        },
        "before_summary": report_before.summary,
        "after_summary": report_after.summary,
        "late_replay": as_jsonable(late_replay),
        "late_clock_decision_counts": late_counts,
        "missing_cache_roles": list(bundle.missing_roles),
    }
    manifest_path = output_dir / "run_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print("Fleet offline shift reports generated:")
    print(f"  before handover : {before_md}")
    print(f"  after confirm   : {after_md}")
    print(f"  run manifest    : {manifest_path}")
    print(f"  temporary cache : {bundle.cache_dir}")
    print(
        f"  approvable      : {len(plan.entries)} devices "
        f"{[entry.device_id for entry in plan.entries]}"
    )
    missing_affected = report_before.summary["affected_by_missing_role"]
    print(f"  missing-role affected: {missing_affected}")
    print(
        "  late replay     : "
        f"accepted={late_replay.accepted} expired={late_replay.expired} "
        f"valid_until={late_replay.valid_until.isoformat()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
