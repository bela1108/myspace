"""Tests for the handoff preview merge, routing and acceptance behavior."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from handoff_preview.acceptance import verify_demo
from handoff_preview.pipeline import ROUTE_TRANSFER, ROUTE_WAIT_ORIGINAL, build_preview
from handoff_preview.report import write_outputs

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def make_row(path: str, line: int, hashed: str, secret_type: str = "Secret Keyword") -> dict:
    return {
        "type": secret_type,
        "filename": path,
        "hashed_secret": hashed,
        "is_verified": False,
        "line_number": line,
    }


def make_item(
    item_id: str,
    path: str,
    line: int,
    hashed: str,
    owner_team: str,
    delegated_teams: list[str],
    entry_version: int,
    secret_type: str = "Secret Keyword",
    annotation: dict | None = None,
    approval: dict | None = None,
) -> dict:
    return {
        "item_id": item_id,
        "match": {
            "type": secret_type,
            "filename": path,
            "hashed_secret": hashed,
        },
        "line_number_hint": line,
        "owner_team": owner_team,
        "delegated_teams": delegated_teams,
        "entry_version": entry_version,
        "annotation": annotation,
        "approval": approval,
    }


def make_packet(
    packet_id: str,
    submitted_at: str,
    entry_version: int,
    results: dict,
    items: list[dict],
) -> dict:
    return {
        "version": "1.5.0",
        "generated_at": "2026-12-01T00:00:00Z",
        "plugins_used": [{"name": "KeywordDetector"}],
        "results": results,
        "handoff": {
            "packet_id": packet_id,
            "submitted_by": "tester-placeholder",
            "submitted_at": submitted_at,
            "entry_record_version": entry_version,
            "items": items,
        },
    }


class DemoScenarioTests(unittest.TestCase):
    def test_demo_acceptance_roster(self) -> None:
        result = build_preview(FIXTURES_DIR, "2026-12-04")
        summary = verify_demo(result)
        self.assertEqual(summary["transfer_count"], 8)
        self.assertEqual(summary["wait_original_count"], 4)

    def test_outputs_written_and_parseable(self) -> None:
        result = build_preview(FIXTURES_DIR, "2026-12-04")
        with tempfile.TemporaryDirectory() as tmp:
            written = write_outputs(result, tmp)
            for path in written.values():
                self.assertTrue(Path(path).exists())
            transfer = json.loads(
                Path(written["transfer_to_successor_json"]).read_text(encoding="utf-8")
            )
            waiting = json.loads(
                Path(written["wait_original_team_json"]).read_text(encoding="utf-8")
            )
            self.assertEqual(transfer["count"], 8)
            self.assertEqual(waiting["count"], 4)
            preview_md = Path(written["preview_md"]).read_text(encoding="utf-8")
            for item_id in ("ITEM-01", "ITEM-07", "ITEM-08", "ITEM-10", "ITEM-12"):
                self.assertIn(item_id, preview_md)


class MergeRuleTests(unittest.TestCase):
    def build_from_packets(self, packets: dict[str, dict]):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for filename, payload in packets.items():
                (directory / filename).write_text(
                    json.dumps(payload, ensure_ascii=False), encoding="utf-8"
                )
            return build_preview(directory, "2026-12-04")

    def test_line_drift_merges_identity_newest_wins_and_flags_conflict(self) -> None:
        hashed = "a" * 40
        packet_a = make_packet(
            "PKT-TEST-A",
            "2026-11-20T10:00:00+08:00",
            2,
            {"src/x.py": [make_row("src/x.py", 10, hashed)]},
            [
                make_item(
                    "ITEM-X1", "src/x.py", 10, hashed,
                    "team-successor-placeholder", ["team-successor-placeholder"], 2,
                    annotation={
                        "annotation_id": "ANN-OLD",
                        "disposition": "confirmed_false_positive",
                        "reason_code": "R-OLD",
                        "reason_text": "old placeholder reason",
                        "annotator": "reviewer-old-placeholder",
                        "annotated_at": "2026-11-20T09:00:00+08:00",
                        "annotation_version": 1,
                    },
                )
            ],
        )
        packet_b = make_packet(
            "PKT-TEST-B",
            "2026-12-02T10:00:00+08:00",
            3,
            {"src/x.py": [make_row("src/x.py", 14, hashed)]},
            [
                make_item(
                    "ITEM-X1", "src/x.py", 14, hashed,
                    "team-successor-placeholder", ["team-successor-placeholder"], 3,
                    annotation={
                        "annotation_id": "ANN-NEW",
                        "disposition": "placeholder_test_fixture",
                        "reason_code": "R-NEW",
                        "reason_text": "new placeholder reason",
                        "annotator": "reviewer-new-placeholder",
                        "annotated_at": "2026-12-02T09:00:00+08:00",
                        "annotation_version": 2,
                    },
                )
            ],
        )
        result = self.build_from_packets({"a.json": packet_a, "b.json": packet_b})
        self.assertEqual(len(result.items), 1)
        item = result.items[0]
        self.assertTrue(item.line_drift)
        self.assertEqual(item.line_numbers, [10, 14])
        self.assertEqual(item.effective_annotation.annotation_id, "ANN-NEW")
        self.assertTrue(item.conflict)
        self.assertEqual(item.entry_version, 3)
        self.assertEqual(item.route, ROUTE_TRANSFER)

    def test_permission_boundary_and_expired_approval_go_waiting(self) -> None:
        hash_one = "b" * 40
        hash_two = "c" * 40
        packet = make_packet(
            "PKT-TEST-C",
            "2026-12-01T10:00:00+08:00",
            3,
            {
                "legacy/y.py": [make_row("legacy/y.py", 1, hash_one, "Stripe Access Key")],
                "ops/z.sh": [
                    make_row("ops/z.sh", 2, hash_two, "Basic Auth Credentials")
                ],
            },
            [
                make_item(
                    "ITEM-W1", "legacy/y.py", 1, hash_one,
                    "team-original-placeholder", [], 3,
                    secret_type="Stripe Access Key",
                    annotation={
                        "annotation_id": "ANN-W1",
                        "disposition": "confirmed_real_needs_rotation",
                        "reason_code": "R-W1",
                        "reason_text": "original team only placeholder reason",
                        "annotator": "reviewer-original-placeholder",
                        "annotated_at": "2026-11-25T09:00:00+08:00",
                        "annotation_version": 1,
                    },
                ),
                make_item(
                    "ITEM-W2", "ops/z.sh", 2, hash_two,
                    "team-original-placeholder", [], 3,
                    secret_type="Basic Auth Credentials",
                    annotation={
                        "annotation_id": "ANN-W2",
                        "disposition": "accepted_risk_exception",
                        "reason_code": "R-W2",
                        "reason_text": "expired placeholder exception",
                        "annotator": "approver-original-placeholder",
                        "annotated_at": "2025-12-01T09:00:00+08:00",
                        "annotation_version": 1,
                    },
                    approval={
                        "approval_id": "APR-PLACEHOLDER-TEST-EXPIRED",
                        "approved_by": "approver-original-placeholder",
                        "approved_at": "2025-12-01T09:00:00+08:00",
                        "expires_at": "2026-11-30",
                        "scope": "team-original-placeholder-only",
                        "delegated_teams": [],
                        "handoff_delegation": False,
                    },
                ),
            ],
        )
        result = self.build_from_packets({"c.json": packet})
        by_id = {item.item_id: item for item in result.items}
        self.assertEqual(by_id["ITEM-W1"].route, ROUTE_WAIT_ORIGINAL)
        self.assertIn("permission_boundary", by_id["ITEM-W1"].block_reasons)
        self.assertEqual(by_id["ITEM-W2"].route, ROUTE_WAIT_ORIGINAL)
        self.assertIn("approval_expired", by_id["ITEM-W2"].block_reasons)
        self.assertIn("approved_exception_blocked", by_id["ITEM-W2"].flags)

    def test_stale_successor_scan_item_still_transfers_with_flag(self) -> None:
        hashed = "d" * 40
        packet = make_packet(
            "PKT-TEST-D",
            "2026-11-01T10:00:00+08:00",
            2,
            {"src/stale.py": [make_row("src/stale.py", 3, hashed)]},
            [
                make_item(
                    "ITEM-S1", "src/stale.py", 3, hashed,
                    "team-successor-placeholder", ["team-successor-placeholder"], 1,
                )
            ],
        )
        result = self.build_from_packets({"d.json": packet})
        self.assertEqual(len(result.items), 1)
        item = result.items[0]
        self.assertTrue(item.stale_version)
        self.assertEqual(item.record_class, "scan_auto")
        self.assertEqual(item.route, ROUTE_TRANSFER)

    def test_row_without_handoff_metadata_is_conservatively_waited(self) -> None:
        hashed = "e" * 40
        packet = make_packet(
            "PKT-TEST-E",
            "2026-12-01T10:00:00+08:00",
            3,
            {"src/unknown.py": [make_row("src/unknown.py", 9, hashed)]},
            [],
        )
        result = self.build_from_packets({"e.json": packet})
        self.assertEqual(len(result.items), 1)
        self.assertEqual(result.items[0].route, ROUTE_WAIT_ORIGINAL)
        self.assertIn("ownership_unresolved", result.items[0].block_reasons)


if __name__ == "__main__":
    unittest.main()
