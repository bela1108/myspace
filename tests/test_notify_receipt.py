"""Tests for the notify_receipt Bleach linkifier/callback/serialization pipeline.

Covers the task contract:
* editor-annotated external jumps and auto-recognized plain URLs share one
  editor input but use different approval routes;
* multiple callbacks run in order and a rejection keeps the deciding source;
* empty text, existing links and pure punctuation have sensible results;
* the fully-local-domain article produces a preview vs publish comparison
  with clickable text and audit reasons, and the receipt is queryable and
  low-sensitivity.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from notify_receipt.demo import run_demo  # noqa: E402
from notify_receipt.model import (  # noqa: E402
    DECISION_PENDING_APPROVAL,
    DECISION_REJECTED,
    STAGE_PREVIEW,
    STAGE_PUBLISH,
    ApprovalLedger,
)
from notify_receipt.pipeline import NotifyLinkPipeline, extract_anchors  # noqa: E402
from notify_receipt.scenario import (  # noqa: E402
    DEMO_ARTICLE_ID,
    DEMO_BODY,
    EMPTY_BODY,
    EXISTING_LINKS_BODY,
    PUNCTUATION_BODY,
)
from notify_receipt.store import ReceiptStore  # noqa: E402
from notify_receipt.__main__ import main as cli_main  # noqa: E402


@pytest.fixture
def pipeline() -> NotifyLinkPipeline:
    return NotifyLinkPipeline(clock=lambda: "2026-12-03T08:00:00+00:00")


def action_by_order(receipt, order):
    return next(action for action in receipt.actions if action.order == order)


class TestEdgeInputs:
    def test_empty_text_produces_empty_receipt(self, pipeline):
        result = pipeline.process(
            EMPTY_BODY, article_id="EDGE-EMPTY", stage=STAGE_PREVIEW
        )

        assert result.html == ""
        assert result.linkified_html == ""
        assert result.anchors == []
        assert result.receipt.actions == []
        summary = result.receipt.summary()
        assert summary == {
            "action_count": 0,
            "clickable_count": 0,
            "rejected_count": 0,
            "pending_count": 0,
            "decision_counts": {},
            "reject_sources": [],
        }
        parsed = json.loads(result.receipt.to_json())
        assert parsed["article_id"] == "EDGE-EMPTY"
        assert parsed["actions"] == []

        store = ReceiptStore()
        store.add(result.receipt)
        assert store.get("EDGE-EMPTY", STAGE_PREVIEW).actions == []
        assert store.query(article_id="EDGE-EMPTY") == []

    def test_pure_punctuation_has_no_actions(self, pipeline):
        result = pipeline.process(
            PUNCTUATION_BODY, article_id="EDGE-PUNCT", stage=STAGE_PREVIEW
        )

        assert result.receipt.actions == []
        assert result.clickable_texts() == []
        assert extract_anchors(result.html) == []
        for fragment in ("……", "！！？？", "???", "...", ",,,", "——"):
            assert fragment in result.html

    def test_existing_links_are_evaluated_not_relinkified(self, pipeline):
        result = pipeline.process(
            EXISTING_LINKS_BODY, article_id="EDGE-EXIST", stage=STAGE_PREVIEW
        )

        assert len(result.receipt.actions) == 2
        help_action = result.receipt.actions[0]
        rules_action = result.receipt.actions[1]

        assert help_action.kind == "editor_external"
        assert help_action.route == "editor_reason_approval"
        assert help_action.decision == DECISION_PENDING_APPROVAL
        assert help_action.rendered_as_link is True
        assert help_action.anchor_text == "使用帮助"

        assert rules_action.kind == "existing_link"
        assert rules_action.route == "editor_reason_approval"
        assert rules_action.decision == DECISION_REJECTED
        assert rules_action.reject_source == "EditorReasonGate"
        assert rules_action.reason_code == "missing_editor_reason"
        assert rules_action.rendered_as_link is False

        anchors = extract_anchors(result.html)
        assert [anchor.text for anchor in anchors] == ["使用帮助"]
        assert result.html.count("<a ") == 1
        assert "https://review.docs.test/rules" in result.html

    def test_existing_url_text_single_anchor_after_approval(self, pipeline):
        body = (
            '<p><a href="https://review.docs.test/self" '
            'data-link-reason="自引用规则文档">https://review.docs.test/self</a></p>'
        )
        preview = pipeline.process(body, article_id="EDGE-SELF", stage=STAGE_PREVIEW)
        action = preview.receipt.actions[0]
        assert preview.html.count("<a ") == 1
        assert preview.clickable_texts() == ["https://review.docs.test/self"]

        ledger = ApprovalLedger()
        ledger.record(
            action.action_id,
            "approved",
            approver="editor-zhao",
            reason="规则文档自引用",
            record_id="APR-SELF-1",
        )
        published = pipeline.process(
            body, article_id="EDGE-SELF", stage=STAGE_PUBLISH, approvals=ledger
        )

        assert published.html.count("<a ") == 1
        assert "<a><a" not in published.html
        anchors = extract_anchors(published.html)
        assert len(anchors) == 1
        assert anchors[0].text == "https://review.docs.test/self"
        assert published.receipt.actions[0].decision == "approved"
        assert published.receipt.actions[0].approval.record_id == "APR-SELF-1"

    def test_non_text_body_rejected(self, pipeline):
        with pytest.raises(TypeError):
            pipeline.process(b"<p>x</p>", article_id="BAD", stage=STAGE_PREVIEW)


class TestRoutesAndCallbacks:
    def test_auto_url_uses_different_route_and_auto_approval(self, pipeline):
        body = "状态见 https://status.alert.localhost/incident/1 即可。"
        preview = pipeline.process(body, article_id="ROUTE-AUTO", stage=STAGE_PREVIEW)
        published = pipeline.process(body, article_id="ROUTE-AUTO", stage=STAGE_PUBLISH)

        action = preview.receipt.actions[0]
        assert action.kind == "auto_url"
        assert action.route == "auto_url_policy"
        assert action.decision == "auto_approved"
        assert action.reject_source is None
        assert action.rendered_as_link is True
        assert preview.clickable_texts() == [
            "https://status.alert.localhost/incident/1"
        ]
        assert 'target="_blank"' in preview.html
        assert 'rel="nofollow noopener noreferrer"' in preview.html

        publish_action = published.receipt.actions[0]
        assert publish_action.decision == "approved"
        assert publish_action.approval is not None
        assert publish_action.approval.record_id == "AUTO-POLICY"
        assert published.clickable_texts() == [action.anchor_text]

    def test_multiple_callbacks_preserve_rejection_source_and_trail(self, pipeline):
        result = pipeline.process(
            DEMO_BODY, article_id=DEMO_ARTICLE_ID, stage=STAGE_PREVIEW
        )

        missing_reason = action_by_order(result.receipt, 3)
        assert missing_reason.reject_source == "EditorReasonGate"
        assert missing_reason.reason_code == "missing_editor_reason"
        assert [d.callback for d in missing_reason.callback_trail] == [
            "ChainBegin",
            "EditorReasonGate",
        ]

        blocked_domain = action_by_order(result.receipt, 5)
        assert blocked_domain.reject_source == "LocalDomainAllowlist"
        assert blocked_domain.reason_code == "domain_not_allowlisted"
        trail_names = [d.callback for d in blocked_domain.callback_trail]
        assert trail_names == [
            "ChainBegin",
            "EditorReasonGate",
            "ProtocolSafetyCallback",
            "LocalDomainAllowlist",
        ]
        assert blocked_domain.callback_trail[-1].outcome == "rejected"
        assert "ApprovalGate" not in trail_names
        assert "ReceiptStamp" not in trail_names

        bad_scheme = action_by_order(result.receipt, 6)
        assert bad_scheme.reject_source == "ProtocolSafetyCallback"
        assert bad_scheme.reason_code == "scheme_not_allowed"
        assert bad_scheme.host is None

        # The two policy-passing editor links carry the full successful trail.
        approved_preview = action_by_order(result.receipt, 1)
        assert [d.callback for d in approved_preview.callback_trail][-1] == (
            "ReceiptStamp"
        )
        assert approved_preview.decision == DECISION_PENDING_APPROVAL


class TestDemoComparisonAndReceipt:
    def test_demo_preview_vs_publish_comparison(self, tmp_path):
        report = run_demo(tmp_path / "demo-out")

        assert report.preview.clickable_texts() == [
            "查看取件详情",
            "https://status.alert.localhost/incident/20261203",
            "2025 年 12 月归档",
        ]
        assert report.publish.clickable_texts() == [
            "查看取件详情",
            "https://status.alert.localhost/incident/20261203",
        ]

        rows = {row.order: row for row in report.rows}

        first = rows[1]
        assert first.preview_clickable is True
        assert first.preview_decision == "pending_editor_approval"
        assert first.publish_clickable is True
        assert first.publish_decision == "approved"
        assert first.approval_record is not None
        assert first.approval_record["record_id"] == "APR-20261203-01"
        assert first.approval_record["approver"] == "reviewer-lin"

        auto = rows[2]
        assert auto.preview_clickable is True
        assert auto.publish_clickable is True
        assert auto.route == "auto_url_policy"

        archive = rows[4]
        assert archive.preview_clickable is True
        assert archive.preview_decision == "pending_editor_approval"
        assert archive.publish_clickable is False
        assert archive.publish_decision == DECISION_REJECTED
        assert archive.publish_source == "ApprovalGate"
        assert archive.approval_record is not None
        assert archive.approval_record["decision"] == "rejected"
        assert archive.approval_record["record_id"] == "APR-20261203-02"
        assert "APR-20261203-02" in archive.publish_reason
        assert "reviewer-lin" in archive.publish_reason
        assert archive.approval_record["approver"] == "reviewer-lin"

        expected_sources = {
            3: "EditorReasonGate",
            5: "LocalDomainAllowlist",
            6: "ProtocolSafetyCallback",
        }
        for order, source in expected_sources.items():
            row = rows[order]
            assert row.preview_clickable is False
            assert row.publish_clickable is False
            assert row.preview_source == source
            assert row.publish_source == source

        out = tmp_path / "demo-out"
        for filename in (
            "preview.html",
            "published.html",
            "receipts.json",
            "comparison.json",
            "comparison.md",
            "edge_cases.json",
        ):
            assert (out / filename).is_file()

        store = ReceiptStore.load_json(out / "receipts.json")
        assert len(store.all_receipts()) == 2
        assert (
            len(
                store.query(
                    article_id=DEMO_ARTICLE_ID,
                    stage=STAGE_PUBLISH,
                    decision=DECISION_REJECTED,
                )
            )
            == 4
        )
        assert (
            len(
                store.query(
                    article_id=DEMO_ARTICLE_ID,
                    reject_source="LocalDomainAllowlist",
                )
            )
            == 2
        )

        preview_html = (out / "preview.html").read_text(encoding="utf-8")
        published_html = (out / "published.html").read_text(encoding="utf-8")
        assert preview_html.count("<a ") == 3
        assert published_html.count("<a ") == 2
        assert "javascript:" not in published_html
        published_hosts = set(re.findall(r'href="https?://([^/"]+)', published_html))
        assert published_hosts == {
            "notice.notify.local",
            "status.alert.localhost",
        }

        comparison_md = (out / "comparison.md").read_text(encoding="utf-8")
        assert "预审 / 发布对比" in comparison_md
        assert "EditorReasonGate" in comparison_md
        assert "APR-20261203-02" in comparison_md

    def test_receipt_is_low_sensitivity(self, pipeline):
        result = pipeline.process(
            DEMO_BODY, article_id=DEMO_ARTICLE_ID, stage=STAGE_PREVIEW
        )
        receipt_json = result.receipt.to_json()

        # Query strings and the article body prose never enter the receipt.
        assert "station=west" not in receipt_json
        assert "今日通知中的外部跳转" not in receipt_json

        first = action_by_order(result.receipt, 1)
        assert first.href_redacted == ("https://notice.notify.local/parcel/8848")
        assert first.url_digest
        assert len(first.url_digest) == 16
        assert result.receipt.article_fingerprint.startswith("sha256:")
        assert result.receipt.generated_at == "2026-12-03T08:00:00+00:00"

    def test_store_json_roundtrip_and_filters(self, pipeline, tmp_path):
        body = "<p>see https://example.test/path?q=1 now</p>"
        preview = pipeline.process(body, article_id="STORE-1", stage=STAGE_PREVIEW)
        published = pipeline.process(body, article_id="STORE-1", stage=STAGE_PUBLISH)
        store = ReceiptStore()
        store.add(preview.receipt)
        store.add(published.receipt)

        snapshot = tmp_path / "receipts.json"
        store.save_json(snapshot)
        loaded = ReceiptStore.load_json(snapshot)

        assert len(loaded.get("STORE-1")) == 2
        assert loaded.get("STORE-1", STAGE_PREVIEW).stage == STAGE_PREVIEW
        assert len(loaded.query(article_id="STORE-1")) == 2
        assert len(loaded.query(article_id="STORE-1", stage=STAGE_PUBLISH)) == 1
        auto_preview = loaded.query(decision="auto_approved")
        assert len(auto_preview) == 1
        assert auto_preview[0].stage == STAGE_PREVIEW
        assert auto_preview[0].href_redacted == ("https://example.test/path")
        assert loaded.query(rendered_as_link=True) == [
            action
            for receipt in loaded.all_receipts()
            for action in receipt.actions
            if action.rendered_as_link
        ]

    def test_cli_demo_and_query(self, tmp_path, capsys):
        out_dir = tmp_path / "cli-demo"
        exit_code = cli_main(["demo", "--out", str(out_dir)])
        assert exit_code == 0
        assert (out_dir / "receipts.json").is_file()

        capsys.readouterr()
        query_code = cli_main(
            [
                "query",
                "--store",
                str(out_dir / "receipts.json"),
                "--stage",
                "publish",
                "--decision",
                "rejected",
            ]
        )
        assert query_code == 0
        payload = json.loads(capsys.readouterr().out)
        assert len(payload) == 4
        assert {item["reject_source"] for item in payload} == {
            "EditorReasonGate",
            "ApprovalGate",
            "LocalDomainAllowlist",
            "ProtocolSafetyCallback",
        }
