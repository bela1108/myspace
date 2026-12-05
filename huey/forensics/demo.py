"""End-to-end local timeline review demo on the canonical incident case.

Runs the three evidence batches from huey.forensics.case_data through the
session pipeline, writes JSON/Markdown/delta artefacts and verifies the
discipline outcomes required by the task brief.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

from huey.forensics.case_data import (
    CASE_ID,
    DIGEST_T1_CORROBORATED,
    ITEM_CONFIDENTIAL,
    ITEM_OTHER,
    T1_CONFIDENTIAL,
    T2_REQUEUE,
    T3_REVOKE,
    T4_CHAIN_PARENT,
    T5_CHAIN_CHILD,
    T7_RETRY,
    T9_SAME_NAME_OTHER,
    WORKER_LONG,
    WORKER_SHORT,
    build_batch_specs,
    materialize,
)
from huey.forensics.render import render_delta, render_markdown
from huey.forensics.review import ReviewSession


def _case_map(report: Any) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in report.cases}


def _finding_map(report: Any) -> dict[str, Any]:
    return {finding.id: finding for finding in report.findings}


def run_demo(
    out_dir: Optional[Any] = None, print_transcript: bool = True
) -> dict[str, Any]:
    if out_dir is None:
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        out_path = Path(tempfile.mkdtemp(prefix="huey-timeline-demo-", dir=base))
    else:
        out_path = Path(out_dir)
    evidence_dir = out_path / "evidence"
    review_dir = out_path / "review"
    review_dir.mkdir(parents=True, exist_ok=True)

    roots = materialize(evidence_dir)
    specs = {batch.batch_id: batch for batch in build_batch_specs()}

    session = ReviewSession.start(
        [roots["batch-1"]],
        batch_id="batch-1",
        label=specs["batch-1"].label,
        received_at=specs["batch-1"].received_at,
        case_id=CASE_ID,
    )
    report1 = session.report
    assert report1 is not None
    cases1 = _case_map(report1)
    findings1 = _finding_map(report1)

    artefacts: dict[str, str] = {}
    artefacts["report_batch_1.json"] = str(review_dir / "report_batch_1.json")
    artefacts["report_batch_1.md"] = str(review_dir / "report_batch_1.md")
    (review_dir / "report_batch_1.json").write_text(report1.to_json(), encoding="utf-8")
    (review_dir / "report_batch_1.md").write_text(
        render_markdown(report1), encoding="utf-8"
    )

    deltas: dict[str, Any] = {}
    for batch_id in ("batch-2", "batch-3"):
        delta = session.ingest_paths(
            [roots[batch_id]],
            batch_id=batch_id,
            label=specs[batch_id].label,
            received_at=specs[batch_id].received_at,
        )
        deltas[batch_id] = delta.to_dict()
        (review_dir / ("report_%s.json" % batch_id)).write_text(
            session.report.to_json(), encoding="utf-8"
        )
        (review_dir / ("report_%s.md" % batch_id)).write_text(
            render_markdown(session.report), encoding="utf-8"
        )
        (review_dir / ("delta_%s.json" % batch_id)).write_text(
            json.dumps(delta.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (review_dir / ("delta_%s.md" % batch_id)).write_text(
            render_delta(delta), encoding="utf-8"
        )

    final_report = session.report
    assert final_report is not None
    (review_dir / "report_final.md").write_text(
        render_markdown(final_report), encoding="utf-8"
    )
    (review_dir / "report_final.json").write_text(
        final_report.to_json(), encoding="utf-8"
    )
    session.save_state(review_dir / "review_state.json")
    artefacts["report_final.md"] = str(review_dir / "report_final.md")
    artefacts["report_final.json"] = str(review_dir / "report_final.json")
    artefacts["state"] = str(review_dir / "review_state.json")
    artefacts["evidence_dir"] = str(evidence_dir)

    cases = _case_map(final_report)
    findings = _finding_map(final_report)
    t1 = cases[T1_CONFIDENTIAL]
    t2 = cases[T2_REQUEUE]
    t3 = cases[T3_REVOKE]
    t7 = cases[T7_RETRY]
    t9 = cases[T9_SAME_NAME_OTHER]

    attr_short = findings.get("AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL))
    attr_long_same = findings.get("AT:worker:%s::%s" % (WORKER_LONG, ITEM_CONFIDENTIAL))
    attr_long_other = findings.get("AT:worker:%s::%s" % (WORKER_LONG, ITEM_OTHER))
    rk_t1 = findings.get("RK:" + T1_CONFIDENTIAL)
    chain_finding = findings.get("CH:%s->%s" % (T4_CHAIN_PARENT, T5_CHAIN_CHILD))
    gap_short_id = "GAP:worker:" + WORKER_SHORT
    gap_short = findings.get(gap_short_id)
    attr_short_b1 = findings1.get(
        "AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL)
    )
    rk_t1_b1 = findings1.get("RK:" + T1_CONFIDENTIAL)
    t1_corr_ok = bool(
        rk_t1 is not None
        and any(
            candidate.get("digest") == DIGEST_T1_CORROBORATED
            and candidate["fid"] in rk_t1.detail["corroborated_candidate_fids"]
            for candidate in rk_t1.detail["candidates"]
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "name": "batch1_t1_execution_pending_with_two_candidates",
            "passed": cases1[T1_CONFIDENTIAL]["status"] == "execution_pending"
            and rk_t1_b1 is not None
            and rk_t1_b1.status == "ambiguous"
            and rk_t1_b1.detail["candidate_count"] == 2,
        },
        {
            "name": "batch1_short_worker_dequeued_only",
            "passed": attr_short_b1 is not None
            and attr_short_b1.detail["verdict"] == "dequeued_only"
            and attr_short_b1.status == "pending",
        },
        {
            "name": "t1_completed_after_batch3",
            "passed": t1["status"] == "completed"
            and t1["completed_at"] == "2026-12-04T08:06:38.902000+08:00",
            "detail": t1.get("completed_at"),
        },
        {
            "name": "planned_time_not_completion_for_t1",
            "passed": t1["completed_at"] != "2026-12-04T08:05:00+08:00",
        },
        {
            "name": "t2_dequeue_requeue_still_pending",
            "passed": t2["status"] == "execution_pending"
            and t2["status_reason"] == "dequeue_and_requeue_without_execution",
        },
        {
            "name": "t3_revoked_with_link",
            "passed": t3["status"] == "revoked"
            and any(
                link["type"] == "revocation" and link["proven"]
                for link in final_report.links
            ),
        },
        {
            "name": "chain_t4_t5_explicit",
            "passed": chain_finding is not None and chain_finding.status == "proven",
        },
        {
            "name": "proximity_decoy_not_proven_chain",
            "passed": any(
                f.kind == "possible_chain" and f.subject.startswith(T4_CHAIN_PARENT)
                for f in final_report.findings
            ),
        },
        {
            "name": "t7_failed_after_retry_chain",
            "passed": t7["status"] == "failed"
            and len(t7["attempts"]) == 2
            and any(link["type"] == "retry" for link in final_report.links),
        },
        {
            "name": "t9_same_name_other_instance_completed",
            "passed": t9["status"] == "completed"
            and t9["task_name"] == "process_confidential_brief",
        },
        {
            "name": "result_key_t1_candidates_retained_and_corroborated",
            "passed": rk_t1 is not None
            and rk_t1.detail["candidate_count"] == 2
            and rk_t1.status == "proven"
            and t1_corr_ok
            and len(rk_t1.detail["corroborated_candidate_fids"]) == 1,
        },
        {
            "name": "short_worker_attribution_proven_after_batch3",
            "passed": attr_short is not None
            and attr_short.status == "proven"
            and attr_short.detail["verdict"] == "proven",
        },
        {
            "name": "long_worker_same_name_not_attributed",
            "passed": attr_long_same is not None
            and attr_long_same.detail["verdict"] == "same_name_unrelated"
            and attr_long_same.status == "pending",
        },
        {
            "name": "long_worker_attributed_to_other_item",
            "passed": attr_long_other is not None
            and attr_long_other.status == "proven",
        },
        {
            "name": "short_worker_gap_resolved_in_delta3",
            "passed": gap_short_id in deltas["batch-3"]["resolved_findings"]
            and gap_short is None,
        },
        {
            "name": "batch2_adds_same_name_finding_without_resolving_t1",
            "passed": "AT:worker:%s::%s" % (WORKER_LONG, ITEM_CONFIDENTIAL)
            in deltas["batch-2"]["new_findings"]
            and "TS:" + T1_CONFIDENTIAL
            not in [item["id"] for item in deltas["batch-2"]["updated_findings"]],
        },
        {
            "name": "all_citations_resolve",
            "passed": final_report.citation_check["valid"],
        },
        {
            "name": "delta3_updates_t1_and_attribution",
            "passed": any(
                change["id"] == "TS:" + T1_CONFIDENTIAL
                and change["before_status"] == "pending"
                and change["after_status"] == "proven"
                for change in deltas["batch-3"]["updated_findings"]
            )
            and any(
                change["id"] == "AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL)
                for change in deltas["batch-3"]["updated_findings"]
            ),
        },
        {
            "name": "state_roundtrip_preserves_report",
            "passed": ReviewSession.load_state(review_dir / "review_state.json").report
            is not None,
        },
    ]

    demo_ok = all(check["passed"] for check in checks)
    summary = {
        "case_id": CASE_ID,
        "out_dir": str(out_path),
        "artefacts": artefacts,
        "deltas": deltas,
        "checks": checks,
        "demo_ok": demo_ok,
        "final_statuses": {cid: case["status"] for cid, case in cases.items()},
        "finding_count": len(final_report.findings),
        "fragment_count": final_report.bundle_summary["fragment_count"],
    }

    if print_transcript:
        _print_transcript(summary)
    return summary


def _print_transcript(summary: dict[str, Any]) -> None:
    print("=" * 72)
    print("Huey 本地时间线复核 · 规范案例 %s" % summary["case_id"])
    print("输出目录: %s" % summary["out_dir"])
    print(
        "证据片段: %d；结论: %d" % (summary["fragment_count"], summary["finding_count"])
    )
    print("-" * 72)
    for check in summary["checks"]:
        print(
            "[%s] %s%s"
            % (
                "PASS" if check["passed"] else "FAIL",
                check["name"],
                (" - " + str(check.get("detail"))) if check.get("detail") else "",
            )
        )
    print("-" * 72)
    print("最终任务状态:")
    for case_id, status in summary["final_statuses"].items():
        print("  %s -> %s" % (case_id, status))
    print("=" * 72)
    print("DEMO_OK" if summary["demo_ok"] else "DEMO_FAILED")


def main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the canonical timeline demo.")
    parser.add_argument("--out", default=None, help="output directory")
    parser.add_argument("--json", action="store_true", help="print JSON summary")
    args = parser.parse_args(argv)
    summary = run_demo(args.out, print_transcript=not args.json)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["demo_ok"] else 1
