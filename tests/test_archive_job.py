"""Tests for the resumable encrypted-archive requisition and key-free receipts.

The core scenario uses the two normal OOXML samples shipped with the repo
(example.docx / example.xlsx): the first run only succeeds for one file after a
simulated interruption; the rerun keeps the original confirmation for the
successful item and books the second item only after verification.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from msoffcrypto.archive_job import (
    ArchiveIntegrityError,
    ArchiveJobRunner,
    ArchivePolicy,
    ArchiveReceipt,
    DuplicateConfirmationError,
    LedgerTamperedError,
    MsoffcryptoArchiveConverter,
    PolicyError,
    ReceiptLedger,
    ReceiptService,
    RunReport,
    TaskInterrupted,
    sha256_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DOCX = REPO_ROOT / "tests" / "outputs" / "example.docx"
SAMPLE_XLSX = REPO_ROOT / "tests" / "outputs" / "example.xlsx"
DEMO_SCRIPT = REPO_ROOT / "examples" / "archive_resume_demo.py"
PASSWORD = "Archive-Job-Test-Password-2026!"
APPLICATION_ID = "app-py150-myspace-081"


class ScriptedInterruptConverter:
    """Wrap the real converter with a one-shot interruption for one source."""

    def __init__(self, target_name: str) -> None:
        self.real = MsoffcryptoArchiveConverter()
        self.target_name = target_name
        self.fired = False

    def convert(self, source_path, password, out_path, policy) -> None:
        if Path(source_path).name == self.target_name and not self.fired:
            self.fired = True
            raise TaskInterrupted(f"simulated task interruption on {self.target_name}")
        self.real.convert(source_path, password, out_path, policy)

    def verify(self, archive_path, password, expected_source_sha256):
        return self.real.verify(archive_path, password, expected_source_sha256)


class WrongPasswordVerifyConverter:
    """Convert with the real password but verify with a wrong one."""

    def __init__(self) -> None:
        self.real = MsoffcryptoArchiveConverter()

    def convert(self, source_path, password, out_path, policy) -> None:
        self.real.convert(source_path, password, out_path, policy)

    def verify(self, archive_path, password, expected_source_sha256):
        return self.real.verify(archive_path, "wrong-verification-password", expected_source_sha256)


def stage_samples(tmp_path: Path) -> tuple[Path, Path]:
    sources = tmp_path / "sources"
    sources.mkdir(exist_ok=True)
    docx = sources / "sample-word.docx"
    xlsx = sources / "sample-sheet.xlsx"
    shutil.copy(SAMPLE_DOCX, docx)
    shutil.copy(SAMPLE_XLSX, xlsx)
    return docx, xlsx


def run_phase_one(tmp_path: Path, *, fault: bool = True) -> dict:
    """Stage samples and run the first, interrupted pass."""
    workdir = tmp_path / "task"
    docx, xlsx = stage_samples(tmp_path)
    fault_converter = ScriptedInterruptConverter("sample-sheet.xlsx") if fault else None
    runner1 = ArchiveJobRunner(workdir, converter=fault_converter)
    application = runner1.submit([docx, xlsx], application_id=APPLICATION_ID)
    report1 = runner1.run(application, password=PASSWORD, fail_fast=True)
    return {
        "workdir": workdir,
        "docx": docx,
        "xlsx": xlsx,
        "report1": report1,
        "application": application,
    }


def run_phase_two(workdir: Path) -> RunReport:
    """Reopen the workdir with a fresh runner and resume the task."""
    runner2 = ArchiveJobRunner(workdir)
    resumed_application = runner2.ledger.load_application()
    assert resumed_application is not None
    return runner2.run(resumed_application, password=PASSWORD)


def run_two_phase_scenario(tmp_path: Path, *, fault: bool = True):
    """Run phase 1 (one failure) and phase 2 (resume) against one workdir."""
    phase1 = run_phase_one(tmp_path, fault=fault)
    report2 = run_phase_two(phase1["workdir"])
    return phase1["workdir"], phase1["docx"], phase1["xlsx"], phase1["report1"], report2

    runner2 = ArchiveJobRunner(workdir)
    resumed_application = runner2.ledger.load_application()
    assert resumed_application is not None
    report2 = runner2.run(resumed_application, password=PASSWORD)
    return workdir, docx, xlsx, report1, report2


def test_policy_fingerprint_commits_strategy() -> None:
    policy = ArchivePolicy()
    assert policy.fingerprint() == ArchivePolicy().fingerprint()
    assert len(policy.fingerprint()) == 64
    assert policy.fingerprint() != ArchivePolicy(spin_count=1).fingerprint()
    assert policy.policy_id == "ecma376-agile-aes256-sha512-spin100000"
    with pytest.raises(PolicyError):
        ArchivePolicy(scheme="standard")
    with pytest.raises(PolicyError):
        ArchivePolicy(spin_count=0)


def test_two_samples_one_success_then_resume_preserves_confirmation(tmp_path) -> None:
    phase1 = run_phase_one(tmp_path)
    workdir = phase1["workdir"]
    docx = phase1["docx"]
    xlsx = phase1["xlsx"]
    report1 = phase1["report1"]

    word_first = report1.outcomes[0]
    sheet_first = report1.outcomes[1]
    assert word_first.name == "sample-word.docx"
    assert word_first.status == "booked"
    assert word_first.confirmation_id and word_first.confirmation_id.startswith("cfm_")
    assert sheet_first.name == "sample-sheet.xlsx"
    assert sheet_first.status == "failed"
    assert sheet_first.interrupted is True
    assert report1.interrupted is True
    assert len(ReceiptService(workdir).list_receipts()) == 1
    preserved_confirmation = word_first.confirmation_id

    report2 = run_phase_two(workdir)
    assert report2.all_booked()
    word_rerun = next(o for o in report2.outcomes if o.name == "sample-word.docx")
    sheet_rerun = next(o for o in report2.outcomes if o.name == "sample-sheet.xlsx")
    assert word_rerun.status == "already_booked"
    assert word_rerun.confirmation_id == preserved_confirmation
    assert sheet_rerun.status == "booked"
    assert sheet_rerun.confirmation_id
    assert sheet_rerun.confirmation_id != preserved_confirmation

    service = ReceiptService(workdir)
    entries = service.verify_chain()
    assert [entry["seq"] for entry in entries] == [1, 2]
    receipts = service.list_receipts()
    assert [receipt.seq for receipt in receipts] == [1, 2]
    assert [receipt.item_id for receipt in receipts] == [
        word_first.item_id,
        sheet_rerun.item_id,
    ]

    source_digests = {
        docx.name: sha256_file(docx)[0],
        xlsx.name: sha256_file(xlsx)[0],
    }
    ledger = ReceiptLedger(workdir)
    for receipt in receipts:
        assert ReceiptService.verify_receipt(receipt)
        assert receipt.policy_fingerprint == ArchivePolicy().fingerprint()
        assert receipt.policy["spin_count"] == 100_000
        assert receipt.source["name"] in source_digests
        assert receipt.source["sha256"] == source_digests[receipt.source["name"]]
        assert receipt.source["size"] == Path(
            tmp_path / "sources" / receipt.source["name"]
        ).stat().st_size
        assert receipt.verification["verified"] is True
        assert receipt.verification["password_verified"] is True
        assert receipt.verification["payload_integrity_verified"] is True
        assert receipt.verification["roundtrip_sha256"] == receipt.source["sha256"]
        item_state = ledger.get_item_state(receipt.item_id)
        assert item_state is not None and item_state["status"] == "booked"
        archive_path = Path(item_state["archive_path"])
        assert archive_path.is_file()
        archive_digest, archive_size = sha256_file(archive_path)
        assert archive_digest == receipt.archive["sha256"]
        assert archive_size == receipt.archive["size"]


def test_receipts_and_ledger_never_contain_password(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    service = ReceiptService(workdir)
    for receipt in service.list_receipts():
        receipt.assert_key_free()
        serialized = receipt.to_json().lower()
        assert PASSWORD not in serialized
        data = receipt.to_dict()
        assert "password" not in data
        assert "secret_key" not in data

    for path in workdir.rglob("*"):
        if path.is_file():
            assert PASSWORD.encode("utf-8") not in path.read_bytes(), path


def test_third_run_is_idempotent_and_journal_has_two_entries(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    before = [r.confirmation_id for r in ReceiptService(workdir).list_receipts()]

    report3 = ArchiveJobRunner(workdir).run(password=PASSWORD)

    assert report3.all_booked()
    assert all(outcome.status == "already_booked" for outcome in report3.outcomes)
    after = [r.confirmation_id for r in ReceiptService(workdir).list_receipts()]
    assert before == after
    journal_lines = (workdir / "ledger" / "receipts.journal.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(journal_lines) == 2


def test_replaying_same_binding_is_rejected(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    ledger = ReceiptLedger(workdir)
    original = ledger.all_receipts()[0]

    replay_new_confirmation = ArchiveReceipt(
        receipt_id="rcp_replay",
        confirmation_id="cfm_replay_attempt",
        application_id=original.application_id,
        item_id="itm_some_other_item",
        seq=0,
        issued_at="2026-01-01T00:00:00.000Z",
        policy=original.policy,
        policy_fingerprint=original.policy_fingerprint,
        source=original.source,
        archive=original.archive,
        verification=original.verification,
        binding_hash="",
    )
    with pytest.raises(DuplicateConfirmationError):
        ledger.record_booking(replay_new_confirmation)

    replay_same_item = ArchiveReceipt(
        receipt_id="rcp_replay_2",
        confirmation_id="cfm_replay_attempt_2",
        application_id=original.application_id,
        item_id=original.item_id,
        seq=0,
        issued_at="2026-01-01T00:00:00.000Z",
        policy=original.policy,
        policy_fingerprint=original.policy_fingerprint,
        source=original.source,
        archive=original.archive,
        verification=original.verification,
        binding_hash="",
    )
    with pytest.raises(DuplicateConfirmationError):
        ledger.record_booking(replay_same_item)

    assert len(ledger.all_receipts()) == 2


def test_second_file_books_only_after_verification(tmp_path) -> None:
    workdir = tmp_path / "verify-gate"
    docx, _ = stage_samples(tmp_path)

    runner_bad = ArchiveJobRunner(workdir, converter=WrongPasswordVerifyConverter())
    application = runner_bad.submit([docx], application_id="app-verify-gate")
    report_bad = runner_bad.run(application, password=PASSWORD)

    assert not report_bad.all_booked()
    failed = report_bad.outcomes[0]
    assert failed.status == "failed"
    assert "verification" in (failed.error or "")
    ledger = ReceiptLedger(workdir)
    assert ledger.all_receipts() == []
    assert ledger.get_item_state(application.items[0].item_id)["status"] == "failed"
    journal = workdir / "ledger" / "receipts.journal.jsonl"
    assert not journal.exists() or journal.read_text(encoding="utf-8").strip() == ""

    runner_good = ArchiveJobRunner(workdir)
    resumed = runner_good.ledger.load_application()
    assert resumed is not None
    report_good = runner_good.run(resumed, password=PASSWORD)
    assert report_good.all_booked()
    assert report_good.outcomes[0].status == "booked"
    receipts = ReceiptService(workdir).list_receipts()
    assert len(receipts) == 1
    assert ReceiptService.verify_receipt(receipts[0])


def test_journal_tampering_is_detected(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    journal = workdir / "ledger" / "receipts.journal.jsonl"
    lines = journal.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["receipt"]["source"]["size"] += 1
    lines[0] = json.dumps(entry, sort_keys=True)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(LedgerTamperedError):
        ReceiptService(workdir)


def test_tampered_booked_archive_is_detected(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    ledger = ReceiptLedger(workdir)
    booked = ledger.booked_item_states()[0]
    archive_path = Path(booked["archive_path"])
    archive_path.write_bytes(b"not the encrypted archive anymore")

    with pytest.raises(ArchiveIntegrityError):
        ArchiveJobRunner(workdir).run(password=PASSWORD)


def test_cli_receipts_and_verify(tmp_path) -> None:
    workdir, _, _, _, _ = run_two_phase_scenario(tmp_path)
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}

    receipts = subprocess.run(
        [sys.executable, "-m", "msoffcrypto.archive_job", "receipts", "--workdir", str(workdir), "--json"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=120,
    )
    assert receipts.returncode == 0, receipts.stderr
    data = json.loads(receipts.stdout)
    assert len(data) == 2
    assert all("password" not in receipt for receipt in data)

    verify = subprocess.run(
        [sys.executable, "-m", "msoffcrypto.archive_job", "verify", "--workdir", str(workdir)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=120,
    )
    assert verify.returncode == 0, verify.stderr
    summary = json.loads(verify.stdout)
    assert summary["ok"] is True
    assert summary["receipts"] == 2
    assert summary["journal_entries"] == 2


def test_demo_script_enacts_the_requested_scenario(tmp_path) -> None:
    workdir = tmp_path / "demo-run"
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    completed = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT), "--workdir", str(workdir), "--password", PASSWORD],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=300,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "DEMO_OK" in completed.stdout
    assert "原确认" in completed.stdout
    assert "验证后入账" in completed.stdout

    service = ReceiptService(workdir)
    receipts = service.list_receipts()
    assert len(receipts) == 2
    assert len(service.verify_chain()) == 2
    for path in workdir.rglob("*"):
        if path.is_file():
            assert PASSWORD.encode("utf-8") not in path.read_bytes(), path
