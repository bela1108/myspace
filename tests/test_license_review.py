"""Tests for the offline CFB stream license-follow review interface."""

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from olefile.cfb_writer import CfbNode, write_cfb
from olefile.license_review import (
    BundleError,
    GrantAnchorError,
    main,
    normalize_path,
    render_text,
    review_bundle,
    review_scenario,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

SHARED_STREAM = b"MYSPACE-CFB-SHARED-STREAM-032 | normal small shared stream"
ORIGINAL_PATH = "Reports/Shared/SharedNote"
PUBLISHED_RELEASE = "report-2026.01"
NEW_RELEASE = "report-2026.02"
INDIE_OWNER = "owner-indie-vault"
PUBLISHER_OWNER = "owner-report-publisher"
APPROVAL_ID = "APPROVAL-032"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def published_tree():
    return [
        CfbNode.storage(
            "Reports",
            [CfbNode.storage("Shared", [CfbNode.stream("SharedNote", SHARED_STREAM)])],
        )
    ]


def moved_tree():
    return [
        CfbNode.storage(
            "Reports",
            [CfbNode.stream("Changelog", b"report 2026.02 changelog: stream relocated")],
        ),
        CfbNode.storage(
            "IndependentVault",
            [CfbNode.storage("Moved", [CfbNode.stream("SharedNote", SHARED_STREAM)])],
        ),
    ]


def duplicate_tree():
    return [
        CfbNode.storage(
            "Reports",
            [CfbNode.storage("Shared", [CfbNode.stream("SharedNote", SHARED_STREAM)])],
        ),
        CfbNode.storage(
            "IndependentVault",
            [CfbNode.storage("Moved", [CfbNode.stream("SharedNote", SHARED_STREAM)])],
        ),
        CfbNode.storage(
            "Scratch",
            [CfbNode.storage("Backup", [CfbNode.stream("SharedNote", SHARED_STREAM)])],
        ),
    ]


def ownership_rules():
    return [
        {"storage": "Reports", "owner": PUBLISHER_OWNER},
        {"storage": "IndependentVault", "owner": INDIE_OWNER},
        {"storage": "Scratch", "owner": "owner-scratch"},
    ]


def explicit_approval(stream_hash=None, **overrides):
    approval = {
        "approval_id": APPROVAL_ID,
        "decision": "approved",
        "owner": INDIE_OWNER,
        "storage": "IndependentVault",
        "published_release": PUBLISHED_RELEASE,
        "source_path": ORIGINAL_PATH,
        "content_sha256": stream_hash or sha256(SHARED_STREAM),
        "target_release": NEW_RELEASE,
        "scope": ["use"],
        "issued_at": "2026-12-01T10:00:00+08:00",
        "note": "Independent storage owner explicitly approves the relocated stream.",
    }
    approval.update(overrides)
    return approval


def make_bundle(tmp_path, *, target_file="new_report_v2.cfb", target_tree=None,
                approvals=None, ownership=None, pinned_hash=None,
                target_release=NEW_RELEASE):
    published_path = write_cfb(tmp_path / "published_report_v1.cfb", published_tree())
    if target_tree is None:
        target_tree = moved_tree()
    target_path = write_cfb(tmp_path / target_file, target_tree)
    bundle = {
        "schema": "cfb-license-review-bundle/1",
        "published": {
            "release": PUBLISHED_RELEASE,
            "artifact": published_path.name,
            "original_path": ORIGINAL_PATH,
            "content_sha256": pinned_hash if pinned_hash is not None else sha256(SHARED_STREAM),
            "owner": PUBLISHER_OWNER,
            "license": {"id": "PUBLISHED-REPORT-LICENSE-032", "permission": "use"},
        },
        "targets": [
            {"release": target_release, "artifact": target_path.name,
             "label": "new version under review"}
        ],
        "ownership": ownership if ownership is not None else ownership_rules(),
        "approvals": approvals if approvals is not None else [explicit_approval()],
        "options": {"now": "2026-12-02T09:00:00+08:00"},
    }
    return bundle


def test_cfb_writer_roundtrip(tmp_path):
    path = write_cfb(
        tmp_path / "roundtrip.cfb",
        [CfbNode.storage("A", [CfbNode.storage("B", [CfbNode.stream("s.bin", SHARED_STREAM)])])],
    )
    import olefile

    with olefile.OleFileIO(str(path)) as ole:
        assert ole.listdir() == [["A", "B", "s.bin"]]
        assert ole.openstream(["A", "B", "s.bin"]).read() == SHARED_STREAM
        assert ole.get_type("A/B/s.bin") == olefile.STGTY_STREAM
        assert ole.get_type("A/B") == olefile.STGTY_STORAGE


def test_normalize_path_variants():
    assert normalize_path("/Reports/Shared/SharedNote/") == ("Reports", "Shared", "SharedNote")
    assert normalize_path(["Reports", "Shared", "SharedNote"]) == ("Reports", "Shared", "SharedNote")
    assert normalize_path(r"Reports\Shared\SharedNote") == ("Reports", "Shared", "SharedNote")


def test_canonical_move_license_follows_with_explicit_approval(tmp_path):
    bundle = make_bundle(tmp_path)
    report = review_bundle(bundle, base_dir=tmp_path)

    assert report.summary["moved_targets"] == [NEW_RELEASE]
    assert report.summary["duplicate_targets"] == []
    target = report.targets[0]
    topology = target.topology
    assert topology["kind"] == "moved"
    assert topology["move_detected"] is True
    assert topology["duplicate_detected"] is False
    assert topology["original_state"] == "absent"
    assert topology["occurrence_count"] == 1

    occurrence = target.occurrences[0]
    assert occurrence.path == "IndependentVault/Moved/SharedNote"
    assert occurrence.owner == INDIE_OWNER
    assert occurrence.role == "relocated"
    assert occurrence.licensed is True
    assert occurrence.approval_id == APPROVAL_ID
    assert "owner_approval:%s" % APPROVAL_ID in occurrence.basis
    assert any(code.startswith("published_report_grant") for code in occurrence.basis)
    assert occurrence.blockers == []
    assert "真正发生搬迁" in topology["explanation"]
    assert APPROVAL_ID in occurrence.explanation

    licensed = report.licensed_sources
    assert len(licensed) == 2
    assert {source.context for source in licensed} == {"published_anchor", "target_occurrence"}
    target_licensed = [s for s in licensed if s.context == "target_occurrence"]
    assert len(target_licensed) == 1
    assert target_licensed[0].path == "IndependentVault/Moved/SharedNote"
    assert report.unlicensed_sources == []

    serialized = json.dumps(report.to_dict(), ensure_ascii=False)
    assert "IndependentVault/Moved/SharedNote" in serialized
    text = render_text(report)
    assert "真正搬迁" in text and APPROVAL_ID in text and "有许可" in text


def test_duplicate_content_twice_is_distinct_from_move(tmp_path):
    bundle = make_bundle(tmp_path, target_file="duplicate.cfb", target_tree=duplicate_tree())
    report = review_bundle(bundle, base_dir=tmp_path)

    target = report.targets[0]
    topology = target.topology
    assert topology["kind"] == "duplicate"
    assert topology["duplicate_detected"] is True
    assert topology["move_detected"] is False
    assert topology["occurrence_count"] == 3
    assert "出现 3 次" in topology["explanation"]
    assert "不是流的真正搬迁" in topology["explanation"]

    by_path = {verdict.path: verdict for verdict in target.occurrences}
    original = by_path["Reports/Shared/SharedNote"]
    indie = by_path["IndependentVault/Moved/SharedNote"]
    scratch = by_path["Scratch/Backup/SharedNote"]

    assert original.role == "original_location" and original.licensed is True
    assert indie.role == "duplicate" and indie.licensed is True
    assert indie.approval_id == APPROVAL_ID
    assert scratch.role == "duplicate" and scratch.licensed is False
    assert "no_matching_owner_approval" in scratch.blockers

    licensed_target_paths = {
        source.path for source in report.licensed_sources
        if source.context == "target_occurrence"
    }
    assert licensed_target_paths == {
        "Reports/Shared/SharedNote",
        "IndependentVault/Moved/SharedNote",
    }
    assert [source.path for source in report.unlicensed_sources] == [
        "Scratch/Backup/SharedNote"
    ]


def test_genuine_move_without_approval_is_not_licensed(tmp_path):
    bundle = make_bundle(tmp_path, approvals=[])
    report = review_bundle(bundle, base_dir=tmp_path)

    target = report.targets[0]
    assert target.topology["kind"] == "moved"
    occurrence = target.occurrences[0]
    assert occurrence.licensed is False
    assert occurrence.blockers == ["missing_explicit_owner_approval"]
    assert occurrence.approval_id is None

    assert len(report.licensed_sources) == 1
    assert report.licensed_sources[0].context == "published_anchor"
    assert len(report.unlicensed_sources) == 1
    assert "缺少独立 storage 拥有者的明确批准" in occurrence.explanation


def test_approval_owner_mismatch_rejected(tmp_path):
    bundle = make_bundle(
        tmp_path,
        approvals=[explicit_approval(owner="owner-someone-else")],
    )
    report = review_bundle(bundle, base_dir=tmp_path)
    occurrence = report.targets[0].occurrences[0]
    assert occurrence.licensed is False
    assert "approval_owner_mismatch" in occurrence.blockers
    check = occurrence.approval_checks[0]
    assert check["covers"] is False
    assert "approval_owner_mismatch" in check["failure_codes"]


def test_approval_content_binding_mismatch_rejected(tmp_path):
    bundle = make_bundle(
        tmp_path,
        approvals=[explicit_approval(content_sha256="0" * 64)],
    )
    report = review_bundle(bundle, base_dir=tmp_path)
    occurrence = report.targets[0].occurrences[0]
    assert occurrence.licensed is False
    assert "approval_content_mismatch" in occurrence.blockers


def test_approval_release_binding_mismatch_rejected(tmp_path):
    bundle = make_bundle(
        tmp_path,
        approvals=[explicit_approval(published_release="some-other-release")],
    )
    report = review_bundle(bundle, base_dir=tmp_path)
    occurrence = report.targets[0].occurrences[0]
    assert occurrence.licensed is False
    assert "approval_release_mismatch" in occurrence.blockers


def test_denied_approval_does_not_license(tmp_path):
    bundle = make_bundle(
        tmp_path,
        approvals=[explicit_approval(decision="denied")],
    )
    report = review_bundle(bundle, base_dir=tmp_path)
    occurrence = report.targets[0].occurrences[0]
    assert occurrence.licensed is False
    assert "approval_decision_not_approved" in occurrence.blockers


def test_missing_original_path_raises_anchor_error(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle["published"]["original_path"] = "Reports/Missing/Stream"
    with pytest.raises(GrantAnchorError):
        review_bundle(bundle, base_dir=tmp_path)


def test_content_hash_pin_mismatch_raises(tmp_path):
    bundle = make_bundle(tmp_path, pinned_hash="f" * 64)
    with pytest.raises(GrantAnchorError):
        review_bundle(bundle, base_dir=tmp_path)


def test_missing_artifact_raises_bundle_error(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle["targets"][0]["artifact"] = "does-not-exist.cfb"
    with pytest.raises(BundleError):
        review_bundle(bundle, base_dir=tmp_path)


def test_review_scenario_direct_api(tmp_path):
    published = write_cfb(tmp_path / "pub.cfb", published_tree())
    moved = write_cfb(tmp_path / "move.cfb", moved_tree())
    report = review_scenario(
        published_cfb=published,
        published_release=PUBLISHED_RELEASE,
        original_path=ORIGINAL_PATH,
        targets=[(NEW_RELEASE, moved)],
        ownership=ownership_rules(),
        approvals=[explicit_approval()],
        now=datetime(2026, 12, 2, tzinfo=timezone.utc),
    )
    assert report.targets[0].topology["kind"] == "moved"
    assert report.targets[0].occurrences[0].licensed is True


def test_cli_writes_report_and_licensed_only(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle_path = tmp_path / "review_bundle.json"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    report_path = tmp_path / "nested" / "review_report.json"
    licensed_path = tmp_path / "licensed_sources.json"

    exit_code = main([
        "--bundle", str(bundle_path),
        "--report-out", str(report_path),
        "--licensed-out", str(licensed_path),
        "--format", "text",
    ])
    assert exit_code == 0

    full_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert full_report["targets"][0]["topology"]["kind"] == "moved"
    licensed_payload = json.loads(licensed_path.read_text(encoding="utf-8"))
    assert licensed_payload["count"] == 2
    assert all(source["licensed"] is True for source in licensed_payload["licensed_sources"])
    target_sources = [
        source for source in licensed_payload["licensed_sources"]
        if source["context"] == "target_occurrence"
    ]
    assert len(target_sources) == 1
    assert target_sources[0]["approval_id"] == APPROVAL_ID


def test_cli_json_stdout_and_fail_flag(tmp_path, capsys):
    bundle = make_bundle(tmp_path, approvals=[])
    bundle_path = tmp_path / "review_bundle.json"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

    assert main(["--bundle", str(bundle_path)]) == 0
    stdout = capsys.readouterr().out
    payload = json.loads(stdout)
    assert payload["summary"]["unlicensed_sources"] == 1

    assert main(["--bundle", str(bundle_path), "--fail-on-unlicensed"]) == 3


def test_module_entrypoint_subprocess(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle_path = tmp_path / "review_bundle.json"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "olefile.license_review", "--bundle", str(bundle_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["targets"][0]["topology"]["kind"] == "moved"


def test_root_shim_entrypoint_subprocess(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle_path = tmp_path / "review_bundle.json"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    shim = REPO_ROOT / "license_review.py"
    result = subprocess.run(
        [sys.executable, str(shim), "--bundle", str(bundle_path), "--format", "text"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "CFB 流许可跟随离线审查报告" in result.stdout


def test_demo_script_builds_canonical_artifacts(tmp_path):
    demo_script = REPO_ROOT / "scripts" / "license_review_demo.py"
    out_dir = tmp_path / "review_demo"
    result = subprocess.run(
        [sys.executable, str(demo_script), "--out", str(out_dir)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr

    assert (out_dir / "published_report_v1.cfb").is_file()
    assert (out_dir / "new_report_v2.cfb").is_file()
    assert (out_dir / "review_bundle.json").is_file()
    assert (out_dir / "review_report.json").is_file()
    assert (out_dir / "licensed_sources.json").is_file()
    assert (out_dir / "review_report.txt").is_file()

    bundle = json.loads((out_dir / "review_bundle.json").read_text(encoding="utf-8"))
    assert len(bundle["approvals"]) == 1
    assert bundle["approvals"][0]["approval_id"] == APPROVAL_ID
    assert bundle["published"]["original_path"] == ORIGINAL_PATH

    licensed = json.loads((out_dir / "licensed_sources.json").read_text(encoding="utf-8"))
    assert licensed["count"] == 2
    target_sources = [
        source for source in licensed["licensed_sources"]
        if source["context"] == "target_occurrence"
    ]
    assert len(target_sources) == 1
    assert target_sources[0]["path"] == "IndependentVault/Moved/SharedNote"
    assert target_sources[0]["approval_id"] == APPROVAL_ID
    assert all(source["licensed"] for source in licensed["licensed_sources"])

    report = json.loads((out_dir / "review_report.json").read_text(encoding="utf-8"))
    assert report["targets"][0]["topology"]["kind"] == "moved"
    assert report["summary"]["unlicensed_sources"] == 0
