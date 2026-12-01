"""Tests for the offline COSE approval responsibility verification layer.

The synthetic scenario builds two teams, a rolled-back/resend payload,
a duplicate-role credential and old-document receipts.  These tests pin down
the key guarantee: cryptographically valid signatures do not automatically
count toward the current approval.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pycose.approval import (
    ArchivedPackage,
    AuditInput,
    HashChainLedger,
    OfflineAuditor,
    Roster,
    Identity,
    RoleGrant,
    RoleSlot,
    ApprovalPolicy,
    render_markdown,
)
from pycose.approval.canonical import kid_label
from pycose.approval.cosebridge import (
    assemble_sign_package,
    decode_sign_package,
    extract_raw_signer_blocks,
    safe_verify_signer,
)
from pycose.approval.model import RoleStatus, SlotResolution, Verdict
from pycose.approval.receipts import verify_receipt
from pycose.approval.scenario import (
    KID_ALPHA,
    KID_BETA_DUP,
    KID_BETA_OLD,
    KID_BETA_PRIMARY,
    KID_CUSTODIAN,
    PACKAGE_ID,
    build_synthetic_scenario,
    check_scenario,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SLOT_BETA = RoleSlot(team="beta", role="countersign_approver", quorum=1)
SLOT_ALPHA = RoleSlot(team="alpha", role="countersign_approver", quorum=1)


@pytest.fixture
def bundle(tmp_path):
    return build_synthetic_scenario(out_dir=tmp_path / "bundle")


def _archive(bundle):
    return [ArchivedPackage(
        package_id=PACKAGE_ID, revision=1,
        package_cbor=bundle.rev1_cbor,
        artifact="packages/package_rev1.cbor",
        payload=bundle.payloads[1])]


def test_scenario_self_check_passes(bundle):
    assert check_scenario(bundle) == []


def test_canonical_helpers_and_kid_label():
    from pycose.approval.canonical import canonical_bytes, digest_bytes, signature_ref

    assert canonical_bytes({"b": 1, "a": [2, 3]}) == \
        b'{"a":[2,3],"b":1}'
    assert digest_bytes(b"abc").startswith("sha256:")
    assert signature_ref(b"sig").startswith("sig:sha256:")
    assert kid_label(KID_ALPHA.hex()) == "team-alpha-lead"
    assert kid_label(None) == "—"
    assert len(kid_label("00" * 20)) > 0


def test_ledger_chain_append_reload_and_tamper(tmp_path):
    ledger = HashChainLedger()
    ledger.append("package_registered", {"revision": 1}, timestamp="t1")
    ledger.append("receipt_issued", {"receipt_id": "R1"}, timestamp="t2")
    ok, broken_seq, error = ledger.verify_chain()
    assert ok and broken_seq is None and error is None

    path = tmp_path / "ledger.jsonl"
    ledger.save_jsonl(path)
    reloaded = HashChainLedger.load_jsonl(path)
    assert len(reloaded) == 2
    assert reloaded.verify_chain()[0] is True

    lines = path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["data"]["revision"] = 99
    lines[0] = json.dumps(first, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered = HashChainLedger.load_jsonl(path)
    ok, broken_seq, _ = tampered.verify_chain()
    assert ok is False
    assert broken_seq == 1


def test_duplicate_role_fail_closed_then_resolution():
    roster = Roster(version="r-t")
    roster.add_identity(Identity(
        principal_id="p1", team="beta", display_name="one",
        kid_hex=b"kid-one".hex()))
    roster.add_identity(Identity(
        principal_id="p2", team="beta", display_name="two",
        kid_hex=b"kid-two".hex()))
    policy = ApprovalPolicy(PACKAGE_ID, 2, "r-t", [SLOT_BETA])
    roster.add_grant(RoleGrant(
        grant_id="G-1", kid_hex=b"kid-one".hex(), principal_id="p1",
        team="beta", role="countersign_approver", roster_version="r-t",
        status="active", covers_revisions=[2]))
    roster.add_grant(RoleGrant(
        grant_id="G-2", kid_hex=b"kid-two".hex(), principal_id="p2",
        team="beta", role="countersign_approver", roster_version="r-t",
        status="active", covers_revisions=[2]))

    resolution = roster.resolve_slot(SLOT_BETA, policy)
    assert resolution.duplicate is True
    assert resolution.resolution == SlotResolution.DUPLICATE_CONFLICT.value

    status, kid_grants, conflicting = roster.role_status_for_kid(
        b"kid-two".hex(), SLOT_BETA, policy)
    assert status == RoleStatus.DUPLICATE_CONFLICT.value
    assert [g.grant_id for g in kid_grants] == ["G-2"]
    assert [g.grant_id for g in conflicting] == ["G-1"]

    roster.grants[1].status = "superseded"
    roster.grants[1].superseded_by = "G-1"
    resolved = roster.resolve_slot(SLOT_BETA, policy)
    assert resolved.resolution == SlotResolution.SINGLE.value
    assert resolved.resolved_grant.grant_id == "G-1"


def test_incident_audit_separates_crypto_role_and_version(bundle):
    report = bundle.incident_report

    assert report.package_id == PACKAGE_ID
    assert report.current_revision == 2
    assert report.payload_digest_matches_expected is True
    assert report.ledger_integrity.ok is True
    assert report.ledger_integrity.event_count == 7
    assert report.decision.approved is False
    assert report.decision.satisfied_slots == 1

    by_kid = {finding.kid_hex: finding for finding in report.findings}
    alpha = by_kid[KID_ALPHA.hex()]
    beta_old = by_kid[KID_BETA_OLD.hex()]
    beta_dup = by_kid[KID_BETA_DUP.hex()]

    assert alpha.verdict == Verdict.COUNTED.value
    assert alpha.crypto_valid_current is True
    assert alpha.counts_toward_current is True
    assert alpha.grant_ids == ["G-ALPHA-1"]

    # Old signature: cryptographically valid against the archived rev1 payload,
    # but invalid against the replaced rev2 payload.
    assert beta_old.verdict == Verdict.SUPERSEDED_PAYLOAD.value
    assert beta_old.crypto_valid_current is False
    assert beta_old.crypto_valid_archived is True
    assert beta_old.bound_revision == 1
    assert beta_old.bound_payload_digest == bundle.digests[1]
    assert beta_old.archived_artifact == "packages/package_rev1.cbor"
    assert beta_old.receipt_ids == ["RCPT-REV1-BETA-OLD-0001"]
    assert beta_old.receipts_valid is True
    assert beta_old.grant_ids == ["G-BETA-OLD-1"]
    assert beta_old.counts_toward_current is False

    # Duplicate role: pycose verifies the current payload, but role resolution
    # is ambiguous and fail-closed excludes it.
    assert beta_dup.verdict == Verdict.DUPLICATE_ROLE.value
    assert beta_dup.crypto_valid_current is True
    assert beta_dup.duplicate_role is True
    assert beta_dup.grant_ids == ["G-BETA-DUP"]
    assert beta_dup.conflicting_grant_ids == ["G-BETA-1"]
    assert beta_dup.counts_toward_current is False

    slots = {(slot.team, slot.role): slot for slot in report.slot_decisions}
    alpha_slot = slots[("alpha", "countersign_approver")]
    beta_slot = slots[("beta", "countersign_approver")]
    assert alpha_slot.satisfied is True
    assert alpha_slot.counted_finding_ids == ["signer-0"]
    assert beta_slot.satisfied is False
    assert beta_slot.resolution == SlotResolution.DUPLICATE_CONFLICT.value
    assert set(beta_slot.duplicate_grant_ids) == {"G-BETA-1", "G-BETA-DUP"}

    assert len(report.receipt_checks) == 2
    assert all(check.valid for check in report.receipt_checks)
    assert len(report.history) == 1
    assert report.history[0].revision == 1
    archived_kids = {signer["kid_hex"] for signer in report.history[0].signers}
    assert archived_kids == {KID_ALPHA.hex(), KID_BETA_OLD.hex()}
    assert all(signer["crypto_valid"] is True
               for signer in report.history[0].signers)

    # Report is JSON-serializable and the Chinese Markdown carries the story.
    parsed = json.loads(report.to_json())
    assert parsed["decision"]["approved"] is False
    markdown = render_markdown(report)
    assert "本次批准不成立" in markdown
    assert "team-beta-dup" in markdown
    assert "旧件回单" in markdown


def test_final_corrected_flow_approves_and_keeps_history(bundle):
    report = bundle.final_report

    assert report.decision.approved is True
    assert report.decision.satisfied_slots == 2
    assert report.decision.teams_represented == ["alpha", "beta"]
    assert len(report.decision.counted_signature_refs) == 2

    by_kid = {finding.kid_hex: finding for finding in report.findings}
    assert KID_BETA_DUP.hex() not in by_kid
    assert by_kid[KID_ALPHA.hex()].verdict == Verdict.COUNTED.value
    primary = by_kid[KID_BETA_PRIMARY.hex()]
    assert primary.verdict == Verdict.COUNTED.value
    assert primary.crypto_valid_current is True
    assert primary.grant_ids == ["G-BETA-1"]

    beta_slot = next(s for s in report.slot_decisions if s.team == "beta")
    assert beta_slot.satisfied is True
    assert beta_slot.resolution == SlotResolution.SINGLE.value
    assert beta_slot.resolved_kid_hex == KID_BETA_PRIMARY.hex()

    # The ledger grew through correction/final closure and stays chain-valid.
    assert len(bundle.ledger) == 10
    assert bundle.ledger.verify_chain()[0] is True
    event_types = [event.event_type for event in bundle.ledger.events]
    assert "rollback_resend" in event_types
    assert "roster_corrected" in event_types
    assert event_types.count("receipt_issued") == 2
    assert event_types.count("approval_closed") == 2

    reloaded = HashChainLedger.load_jsonl(bundle.out_dir / "ledger.jsonl")
    assert len(reloaded) == 10
    assert reloaded.verify_chain()[0] is True

    markdown = render_markdown(report)
    assert "本次批准成立" in markdown


def test_evidence_bundle_files_are_written(bundle):
    out = bundle.out_dir
    expected = [
        "manifest.json", "keyring.json", "roster_r3.json", "roster_r4.json",
        "ledger.jsonl",
        "payloads/payload_rev1.json", "payloads/payload_rev2.json",
        "packages/package_rev1.cbor",
        "packages/package_rev2_incident.cbor",
        "packages/package_rev2_final.cbor",
        "receipts/RCPT-REV1-BETA-OLD-0001.cbor",
        "receipts/RCPT-REV1-BETA-OLD-0001.claims.json",
        "audit_report_incident.json", "audit_report_incident.md",
        "audit_report_final.json", "audit_report_final.md",
    ]
    for relative in expected:
        assert (out / relative).exists(), relative

    keyring_material = json.loads((out / "keyring.json").read_text(encoding="utf-8"))
    assert {item["kid_hex"] for item in keyring_material} == {
        KID_ALPHA.hex(), KID_BETA_OLD.hex(), KID_BETA_PRIMARY.hex(),
        KID_BETA_DUP.hex(), KID_CUSTODIAN.hex()}


def test_pycose_verification_is_the_crypto_base(bundle):
    incident = decode_sign_package(bundle.incident_cbor)
    assert len(incident.signers) == 3

    # The grafted old block fails against the current (replaced) payload.
    old_current = incident.signers[1]
    from pycose.headers import KID as COSE_KID

    assert old_current.get_attr(COSE_KID) == KID_BETA_OLD
    ok, error = safe_verify_signer(old_current, bundle.keyring.get(KID_BETA_OLD))
    assert ok is False and error is None  # pycose returns False, not raise

    # The same block verifies against the archived revision-1 package.
    archived = decode_sign_package(bundle.rev1_cbor)
    old_archived = archived.signers[1]
    ok, _ = safe_verify_signer(old_archived, bundle.keyring.get(KID_BETA_OLD))
    assert ok is True

    # A valid current signature does not verify under a different team key.
    dup_signer = incident.signers[2]
    ok, _ = safe_verify_signer(dup_signer, bundle.keyring.get(KID_ALPHA))
    assert ok is False


def test_corrupted_current_signature_is_crypto_invalid(bundle):
    blocks = extract_raw_signer_blocks(bundle.incident_cbor)
    corrupted = [list(block) for block in blocks]
    bad_signature = bytearray(corrupted[2][2])
    bad_signature[0] ^= 0xFF
    corrupted[2][2] = bytes(bad_signature)
    corrupted_cbor = assemble_sign_package(bundle.payloads[2], corrupted)

    audit_input = AuditInput(
        policy=bundle.policy_incident,
        current_package_cbor=corrupted_cbor,
        keyring=bundle.keyring,
        roster=bundle.roster_incident,
        ledger=bundle.ledger,
        archives=_archive(bundle),
        receipts=bundle.receipts,
        generated_at="2026-12-02T10:30:00+0800",
    )
    report = OfflineAuditor(audit_input).audit()
    dup = next(f for f in report.findings if f.kid_hex == KID_BETA_DUP.hex())
    assert dup.crypto_valid_current is False
    assert dup.verdict == Verdict.CRYPTO_INVALID.value
    assert dup.counts_toward_current is False
    assert report.decision.approved is False


def test_tampered_ledger_chain_blocks_approval(bundle):
    import copy

    tampered_events = copy.deepcopy(bundle.ledger.events)
    tampered_events[0].data["package_id"] = "APPR-TAMPERED"
    tampered_ledger = HashChainLedger(events=tampered_events)

    ok, broken_seq, _ = tampered_ledger.verify_chain()
    assert ok is False and broken_seq == 1

    audit_input = AuditInput(
        policy=bundle.policy_final,
        current_package_cbor=bundle.final_cbor,
        keyring=bundle.keyring,
        roster=bundle.roster_final,
        ledger=tampered_ledger,
        archives=_archive(bundle),
        receipts=bundle.receipts,
        generated_at="2026-12-02T10:30:00+0800",
    )
    report = OfflineAuditor(audit_input).audit()
    assert report.ledger_integrity.ok is False
    assert report.decision.approved is False
    assert any("Ledger chain" in reason or "账" in reason
               for reason in report.decision.reasons)


def test_tampered_old_receipt_is_rejected(bundle):
    target_id = "RCPT-REV1-BETA-OLD-0001"
    tampered_receipts = []
    for receipt in bundle.receipts:
        if receipt.receipt_id == target_id:
            mutated = receipt.cose_cbor[:-1] + bytes([receipt.cose_cbor[-1] ^ 0xFF])
            tampered_receipts.append(dataclasses.replace(receipt, cose_cbor=mutated))
        else:
            tampered_receipts.append(receipt)

    check = verify_receipt(
        tampered_receipts[1], bundle.keyring, bundle.ledger,
        archived_digests={(PACKAGE_ID, 1): bundle.digests[1]},
        archived_signature_refs={bundle.receipts[1].signature_ref: 1},
    )
    assert check.cose_signature_valid is False
    assert check.valid is False

    audit_input = AuditInput(
        policy=bundle.policy_incident,
        current_package_cbor=bundle.incident_cbor,
        keyring=bundle.keyring,
        roster=bundle.roster_incident,
        ledger=bundle.ledger,
        archives=_archive(bundle),
        receipts=tampered_receipts,
        generated_at="2026-12-02T10:30:00+0800",
    )
    report = OfflineAuditor(audit_input).audit()
    receipt_check = next(c for c in report.receipt_checks
                         if c.receipt_id == target_id)
    assert receipt_check.valid is False
    old_finding = next(f for f in report.findings
                       if f.kid_hex == KID_BETA_OLD.hex())
    assert old_finding.receipts_valid is False
    # The payload-superseded classification itself still stands.
    assert old_finding.verdict == Verdict.SUPERSEDED_PAYLOAD.value


def test_cli_check_end_to_end(tmp_path):
    out_dir = tmp_path / "cli_demo"
    proc = subprocess.run(
        [sys.executable, "-m", "pycose.approval",
         "--out", str(out_dir), "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    assert "invariant check passed" in proc.stdout
    assert (out_dir / "audit_report_incident.md").exists()
    assert (out_dir / "audit_report_final.md").exists()
