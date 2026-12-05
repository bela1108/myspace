"""Tests for the conservative TinyDB backup-field disappearance audit.

All fixtures are generated under the pytest tmp_path directory; the tests
never modify the shipped evidence files except for one read-only consistency
check of the committed evidence directory.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from backup_field_audit.core import (
    APPROVALS_FILENAME,
    CLASS_PROTECTED_SURVIVING,
    CLASS_REMOVED_APPROVED_FIELD,
    CLASS_REMOVED_APPROVED_RECORD,
    CLASS_REMOVED_UNATTRIBUTED,
    EARLIER_FILENAME,
    LATER_FILENAME,
    Material,
    analyze,
    analyze_directory,
    approval_covers_change,
    load_approvals,
    parse_timestamp,
    render_markdown,
)
from backup_field_audit.cli import main as cli_main
from backup_field_audit.evidence_builder import (
    EARLIER_REWRITE_TIME,
    LATER_REWRITE_TIME,
    build_evidence,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_EVIDENCE = REPO_ROOT / "backup_field_audit" / "evidence"


def _build_and_analyze(tmp_path: Path):
    paths = build_evidence(tmp_path)
    result = analyze_directory(tmp_path)
    return paths, result


def test_build_evidence_writes_real_tinydb_dumps_with_frozen_witness_times(tmp_path):
    paths = build_evidence(tmp_path)

    assert paths["earlier"].name == EARLIER_FILENAME
    assert paths["later"].name == LATER_FILENAME
    assert paths["approvals"].name == APPROVALS_FILENAME

    earlier_data = json.loads(paths["earlier"].read_text(encoding="utf-8"))
    later_data = json.loads(paths["later"].read_text(encoding="utf-8"))

    assert set(earlier_data) == {"records"}
    assert set(earlier_data["records"]) == {"1", "2", "3", "4", "5"}
    assert all("id_card" in doc for doc in earlier_data["records"].values())

    assert set(later_data["records"]) == {"1", "2", "3", "4", "6"}
    assert "id_card" in later_data["records"]["1"]
    assert "id_card" in later_data["records"]["4"]
    assert "id_card" not in later_data["records"]["2"]
    assert "id_card" not in later_data["records"]["3"]
    assert "5" not in later_data["records"]
    assert later_data["records"]["6"]["case_no"] == "MY-2026-0106"

    earlier_epoch = parse_timestamp(EARLIER_REWRITE_TIME).timestamp()
    later_epoch = parse_timestamp(LATER_REWRITE_TIME).timestamp()
    assert abs(paths["earlier"].stat().st_mtime - earlier_epoch) < 1.0
    assert abs(paths["later"].stat().st_mtime - later_epoch) < 1.0

    register = json.loads(paths["approvals"].read_text(encoding="utf-8"))
    assert {item["approval_no"] for item in register["approvals"]} == {
        "APPR-2026-1127-001",
        "APPR-2026-1201-002",
        "APPR-2026-1128-003",
    }


def test_analysis_separates_surviving_testimony_window_and_approved_scope(tmp_path):
    _, result = _build_and_analyze(tmp_path)

    surviving_docs = sorted(row.doc_id for row in result.protected_surviving_rows())
    assert surviving_docs == [1, 4]
    assert all(
        row.classification == CLASS_PROTECTED_SURVIVING
        for row in result.protected_surviving_rows()
    )

    unattributed = result.protected_unattributed_rows()
    assert sorted(row.doc_id for row in unattributed) == [2, 3]
    for row in unattributed:
        assert row.classification == CLASS_REMOVED_UNATTRIBUTED
        assert row.responsible is None
        assert row.action_time is None
        assert row.matched_approvals == []
        assert row.window_start == parse_timestamp(EARLIER_REWRITE_TIME)
        assert row.window_end == parse_timestamp(LATER_REWRITE_TIME)

    display_notes = [
        row
        for row in result.field_rows
        if row.field == "display_note" and row.transition == "removed"
    ]
    assert {row.doc_id for row in display_notes} == {2, 3}
    assert all(row.classification == CLASS_REMOVED_APPROVED_FIELD for row in display_notes)
    assert all(row.matched_approvals == ["APPR-2026-1127-001"] for row in display_notes)

    record_5 = next(row for row in result.record_rows if row.doc_id == 5)
    assert record_5.transition == "record_removed"
    assert record_5.matched_approvals == ["APPR-2026-1201-002"]

    protected_doc5 = next(
        row for row in result.field_rows if row.doc_id == 5 and row.field == "id_card"
    )
    assert protected_doc5.classification == CLASS_REMOVED_APPROVED_RECORD
    assert protected_doc5.matched_approvals == ["APPR-2026-1201-002"]

    doc6 = next(row for row in result.record_rows if row.doc_id == 6)
    assert doc6.transition == "record_added"

    approval_by_no = {row.approval.approval_no: row for row in result.approval_rows}
    assert len(approval_by_no["APPR-2026-1127-001"].matched_changes) == 2
    assert approval_by_no["APPR-2026-1201-002"].matched_changes
    assert approval_by_no["APPR-2026-1128-003"].matched_changes == []


def test_report_states_window_and_refuses_actor_or_exact_time(tmp_path):
    _, result = _build_and_analyze(tmp_path)
    report = render_markdown(
        result, report_generated_at=parse_timestamp("2026-12-06T00:00:00+08:00")
    )

    assert "2026-11-20 02:14:37+08:00" in report
    assert "2026-12-02 03:07:12+08:00" in report
    assert "APPR-2026-1127-001" in report
    assert "APPR-2026-1201-002" in report
    assert "APPR-2026-1128-003" in report
    assert "不指定删除责任人" in report
    assert "不得给责任人或准确时刻" in report
    assert "它**不是**任何字段被删除的动作时间" in report
    assert "受保护字段并未从整库整体消失" in report


def test_bytes_api_uses_supplied_witness_times_and_never_invents_action_time():
    earlier_raw = json.dumps(
        {"records": {"1": {"case_no": "C-1", "secret": "value"}}},
        ensure_ascii=False,
    ).encode("utf-8")
    later_raw = json.dumps(
        {"records": {"1": {"case_no": "C-1"}}}, ensure_ascii=False
    ).encode("utf-8")

    earlier = Material.from_bytes(
        earlier_raw, role="earlier", rewrite_time="2026-01-01T00:00:00+08:00"
    )
    later = Material.from_bytes(
        later_raw, role="later", rewrite_time="2026-01-10T00:00:00+08:00"
    )
    approvals = load_approvals(
        [
            {
                "approval_no": "APPR-DECOY",
                "issued_at": "2026-01-05T00:00:00+08:00",
                "status": "approved",
                "scope": {
                    "table": "records",
                    "doc_ids": [2],
                    "fields": ["secret"],
                    "record_action": "field_remove",
                },
            }
        ]
    )

    result = analyze(earlier, later, approvals)
    secret_row = next(row for row in result.field_rows if row.field == "secret")
    assert secret_row.classification == CLASS_REMOVED_UNATTRIBUTED
    assert secret_row.window_start == parse_timestamp("2026-01-01T00:00:00+08:00")
    assert secret_row.window_end == parse_timestamp("2026-01-10T00:00:00+08:00")
    assert secret_row.action_time is None
    assert secret_row.responsible is None

    matching_approvals = load_approvals(
        [
            {
                "approval_no": "APPR-COVERS",
                "issued_at": "2026-01-05T00:00:00+08:00",
                "status": "approved",
                "scope": {
                    "table": "records",
                    "doc_ids": [1],
                    "fields": ["secret"],
                    "record_action": "field_remove",
                },
            }
        ]
    )
    covered = analyze(earlier, later, matching_approvals)
    covered_secret = next(row for row in covered.field_rows if row.field == "secret")
    assert covered_secret.classification == CLASS_REMOVED_APPROVED_FIELD
    assert covered_secret.matched_approvals == ["APPR-COVERS"]


def test_rejected_approval_does_not_attribute_change():
    earlier = Material.from_bytes(
        json.dumps({"records": {"1": {"secret": "x"}}}).encode(),
        role="earlier",
        rewrite_time="2026-01-01T00:00:00+08:00",
    )
    later = Material.from_bytes(
        json.dumps({"records": {"1": {}}}).encode(),
        role="later",
        rewrite_time="2026-01-02T00:00:00+08:00",
    )
    rejected = load_approvals(
        [
            {
                "approval_no": "APPR-REJECTED",
                "issued_at": "2026-01-01T12:00:00+08:00",
                "status": "rejected",
                "scope": {
                    "table": "records",
                    "doc_ids": [1],
                    "fields": ["secret"],
                    "record_action": "field_remove",
                },
            }
        ]
    )
    result = analyze(earlier, later, rejected)
    row = next(item for item in result.field_rows if item.field == "secret")
    assert row.classification == CLASS_REMOVED_UNATTRIBUTED
    assert row.matched_approvals == []


def test_record_mapping_is_identity_based_and_survives_reordering(tmp_path):
    build_evidence(tmp_path)
    later_path = tmp_path / LATER_FILENAME
    later_data = json.loads(later_path.read_text(encoding="utf-8"))
    rows = later_data["records"]
    reordered = {key: rows[key] for key in reversed(list(rows))}
    variant_path = tmp_path / "backup_B_reordered.json"
    variant_path.write_text(
        json.dumps({"records": reordered}, ensure_ascii=False, indent=4),
        encoding="utf-8",
    )
    variant_time = parse_timestamp("2026-12-03T00:00:00+08:00").timestamp()
    os.utime(variant_path, (variant_time, variant_time))

    result = analyze_directory(tmp_path, later_path=variant_path)

    doc2_id_card = next(
        row for row in result.field_rows if row.doc_id == 2 and row.field == "id_card"
    )
    assert doc2_id_card.case_no == "MY-2026-0102"
    assert doc2_id_card.classification == CLASS_REMOVED_UNATTRIBUTED
    assert doc2_id_card.window_end == parse_timestamp("2026-12-03T00:00:00+08:00")

    assert next(row for row in result.record_rows if row.doc_id == 5).transition == "record_removed"
    assert next(row for row in result.record_rows if row.doc_id == 6).transition == "record_added"
    surviving = sorted(row.doc_id for row in result.protected_surviving_rows())
    assert surviving == [1, 4]


def test_approval_scope_matching_is_exact():
    approvals = load_approvals(
        [
            {
                "approval_no": "FIELD",
                "issued_at": "2026-11-27T10:05:00+08:00",
                "status": "approved",
                "scope": {
                    "table": "records",
                    "doc_ids": [2, 3],
                    "fields": ["display_note"],
                    "record_action": "field_remove",
                },
            },
            {
                "approval_no": "RECORD",
                "issued_at": "2026-12-01T16:40:00+08:00",
                "status": "approved",
                "scope": {
                    "table": "records",
                    "doc_ids": [5],
                    "fields": None,
                    "record_action": "record_remove",
                },
            },
        ]
    )
    field_approval, record_approval = approvals

    assert approval_covers_change(
        field_approval, table="records", doc_id=2, field="display_note"
    )
    assert not approval_covers_change(
        field_approval, table="records", doc_id=2, field="id_card"
    )
    assert not approval_covers_change(
        field_approval, table="records", doc_id=4, field="display_note"
    )
    assert not approval_covers_change(
        field_approval, table="drafts", doc_id=2, field="display_note"
    )
    assert not approval_covers_change(
        field_approval, table="records", doc_id=5, record_removed=True
    )
    assert approval_covers_change(
        record_approval, table="records", doc_id=5, record_removed=True
    )
    assert not approval_covers_change(
        record_approval, table="records", doc_id=5, field="id_card"
    )


def test_cli_analyze_writes_report_and_machine_readable_result(tmp_path):
    build_evidence(tmp_path)
    report_path = tmp_path / "report.md"
    json_path = tmp_path / "result.json"

    exit_code = cli_main(
        [
            "analyze",
            "--evidence-dir",
            str(tmp_path),
            "--out",
            str(report_path),
            "--json-out",
            str(json_path),
        ]
    )

    assert exit_code == 0
    report = report_path.read_text(encoding="utf-8")
    assert "受保护字段消失的保守取证审计报告" in report
    assert "APPR-2026-1127-001" in report

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert "field_rows" in payload and "record_rows" in payload
    assert "raw" not in payload["earlier"]
    assert len(payload["earlier"]["sha256"]) == 64
    assert payload["earlier"]["rewrite_time"].startswith("2026-11-20T02:14:37")


def test_committed_evidence_matches_the_design():
    if not PACKAGE_EVIDENCE.exists():
        import pytest

        pytest.skip("committed evidence directory is not present")
    result = analyze_directory(PACKAGE_EVIDENCE)
    assert sorted(row.doc_id for row in result.protected_surviving_rows()) == [1, 4]
    assert sorted(row.doc_id for row in result.protected_unattributed_rows()) == [2, 3]
    approval_by_no = {row.approval.approval_no: row for row in result.approval_rows}
    assert approval_by_no["APPR-2026-1127-001"].matched_changes
    assert approval_by_no["APPR-2026-1201-002"].matched_changes
    assert approval_by_no["APPR-2026-1128-003"].matched_changes == []
