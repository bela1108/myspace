"""Orchestrate the local-domain article: preview -> query -> approval -> publish.

Running the python -m notify_receipt demo command writes:

* artifacts/preview.html / artifacts/published.html  (final serialized HTML)
* artifacts/receipts.json                           (queryable receipt store)
* artifacts/comparison.json / comparison.md         (preview vs publish table)
* artifacts/edge_cases.json                        (empty/punctuation/existing)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from notify_receipt.model import (
    DECISION_PENDING_APPROVAL,
    STAGE_PREVIEW,
    ApprovalLedger,
    utc_now_iso,
)
from notify_receipt.pipeline import NotifyLinkPipeline, ProcessResult
from notify_receipt.scenario import (
    DEMO_APPROVAL_PLAN,
    DEMO_ARTICLE_ID,
    DEMO_BODY,
    DEMO_TITLE,
    EMPTY_BODY,
    EXISTING_LINKS_BODY,
    PUNCTUATION_BODY,
    ComparisonRow,
    build_comparison,
    render_comparison_markdown,
)
from notify_receipt.store import ReceiptStore


@dataclass
class DemoReport:
    """Everything the demo run produced (also used by the test suite)."""

    out_dir: Path
    preview: ProcessResult
    publish: ProcessResult
    store: ReceiptStore
    ledger: ApprovalLedger
    rows: list[ComparisonRow]
    approval_events: list[dict[str, Any]] = field(default_factory=list)
    edge_results: list[dict[str, Any]] = field(default_factory=list)
    artifact_paths: dict[str, str] = field(default_factory=dict)


def run_edge_cases(pipeline: NotifyLinkPipeline) -> list[dict[str, Any]]:
    """Run the three required edge inputs through the preview pipeline."""
    cases = [
        ("empty_text", EMPTY_BODY),
        ("pure_punctuation", PUNCTUATION_BODY),
        ("existing_links", EXISTING_LINKS_BODY),
    ]
    results: list[dict[str, Any]] = []
    for name, body in cases:
        result = pipeline.process(body, article_id=f"EDGE-{name}", stage=STAGE_PREVIEW)
        results.append(
            {
                "case": name,
                "input": body,
                "output_html": result.html,
                "clickable_texts": result.clickable_texts(),
                "actions": [action.to_dict() for action in result.receipt.actions],
                "summary": result.receipt.summary(),
            }
        )
    return results


def run_demo(out_dir: str | Path = "artifacts", *, clock=None) -> DemoReport:
    """Run the full preview/approval/publish comparison and write artifacts."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pipeline = NotifyLinkPipeline(clock=clock or utc_now_iso)

    # --- preview: same editor HTML, recorded callbacks, serialization ------
    preview = pipeline.process(
        DEMO_BODY, article_id=DEMO_ARTICLE_ID, stage=STAGE_PREVIEW
    )
    store = ReceiptStore()
    store.add(preview.receipt)

    # --- publishing system queries the receipt for pending editor approvals -
    pending = store.query(
        article_id=DEMO_ARTICLE_ID,
        stage=STAGE_PREVIEW,
        decision=DECISION_PENDING_APPROVAL,
    )
    ledger = ApprovalLedger()
    approval_events: list[dict[str, Any]] = []
    for action in pending:
        plan = next(
            (
                item
                for item in DEMO_APPROVAL_PLAN
                if action.href_redacted.startswith(item["href_prefix"])
            ),
            None,
        )
        if plan is None:
            continue
        record = ledger.record(
            action.action_id,
            plan["decision"],
            approver=plan["approver"],
            reason=plan["reason"],
            record_id=plan["record_id"],
        )
        approval_events.append(
            {
                "action_id": action.action_id,
                "anchor_text": action.anchor_text,
                "href_redacted": action.href_redacted,
                **record.to_dict(),
            }
        )

    # --- publish: same article, publish stage with the approval ledger -----
    publish = pipeline.process(
        DEMO_BODY,
        article_id=DEMO_ARTICLE_ID,
        stage="publish",
        approvals=ledger,
    )
    store.add(publish.receipt)

    rows = build_comparison(preview.receipt, publish.receipt)
    edge_results = run_edge_cases(pipeline)

    artifact_paths = {
        "preview_html": str(out / "preview.html"),
        "published_html": str(out / "published.html"),
        "receipts_json": str(out / "receipts.json"),
        "comparison_json": str(out / "comparison.json"),
        "comparison_md": str(out / "comparison.md"),
        "edge_cases_json": str(out / "edge_cases.json"),
    }

    (out / "preview.html").write_text(preview.html + "\n", encoding="utf-8")
    (out / "published.html").write_text(publish.html + "\n", encoding="utf-8")
    store.save_json(out / "receipts.json")
    (out / "comparison.json").write_text(
        json.dumps(
            {
                "article_id": DEMO_ARTICLE_ID,
                "title": DEMO_TITLE,
                "approval_events": approval_events,
                "rows": [row.to_dict() for row in rows],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (out / "comparison.md").write_text(
        render_comparison_markdown(rows) + "\n", encoding="utf-8"
    )
    (out / "edge_cases.json").write_text(
        json.dumps({"cases": edge_results}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    report = DemoReport(
        out_dir=out,
        preview=preview,
        publish=publish,
        store=store,
        ledger=ledger,
        rows=rows,
        approval_events=approval_events,
        edge_results=edge_results,
        artifact_paths=artifact_paths,
    )
    print_report(report)
    return report


def print_report(report: DemoReport) -> None:
    print("=" * 86)
    print(f"文章 {DEMO_ARTICLE_ID} {DEMO_TITLE}")
    print(
        "完全本地域名: notice.notify.local / status.alert.localhost / "
        "review.docs.test / archive.notify.local / track.third-party.test"
    )
    print("=" * 86)
    print("预审可点击文字:", report.preview.clickable_texts())
    print("发布可点击文字:", report.publish.clickable_texts())
    print("-" * 86)
    print(f"{'#':>2} | {'可点击文字':<20} | {'预审':<26} | {'发布':<26} | 拒绝来源")
    for row in report.rows:
        preview_state = (
            f"{'可点击' if row.preview_clickable else '纯文本'}/{row.preview_decision}"
        )
        publish_state = (
            f"{'可点击' if row.publish_clickable else '纯文本'}/{row.publish_decision}"
        )
        source = row.publish_source or row.preview_source or "-"
        print(
            f"{row.order:>2} | {row.anchor_text[:20]:<20} | "
            f"{preview_state:<26} | {publish_state:<26} | {source}"
        )
    print("-" * 86)
    print("发布系统查询预审收据后写入的审批决定:")
    for event in report.approval_events:
        print(
            f"  - {event['record_id']} {event['decision']} "
            f"by {event['approver']} -> {event['anchor_text']} "
            f"({event['href_redacted']})"
        )
    print("产物目录:", report.out_dir.resolve())
    for key, path in report.artifact_paths.items():
        print(f"  {key}: {path}")
    print("收据查询示例: ReceiptStore.query(decision='rejected', stage='publish')")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Run the local-domain notification link receipt demo."
    )
    parser.add_argument("--out", default="artifacts", help="artifact output directory")
    args = parser.parse_args(argv)
    run_demo(args.out)
    return 0
