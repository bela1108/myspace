"""Synthetic two-team countersign scenario.

Constructs a complete, offline, reproducible evidence bundle for the story:

1. Two signing teams (alpha and beta) countersign approval package
   ``APPR-COSE-2026-001`` revision 1 with ES256 COSE_Sign signatures.
2. The package is rolled back and re-sent as revision 2 with a replaced
   payload.  The re-sent COSE_Sign envelope carries:
     - a fresh, fully authorized alpha signature over rev2;
     - the *old* beta signature block (over rev1) grafted into the envelope -
       pycose verification against the current payload fails, while the
       archived rev1 package plus a custodian-signed old-document receipt
       (旧件回单) prove the historical responsibility;
     - a fresh beta signature made by a duplicate-role credential whose
       cryptographic verification over rev2 succeeds but whose role slot has
       two active grants (duplicate role); the fail-closed responsibility
       layer does not count it.
3. The incident audit therefore rejects the current approval even though one
   signature is cryptographically valid.  After a roster correction
   (duplicate grant superseded) the designated beta approver signs rev2 and
   the final audit approves; the hash-chained ledger retains every event.

All key material is synthetic and generated in-process; no network is used.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from pycose.keys.ec2 import EC2Key

from .auditor import ArchivedPackage, AuditInput, OfflineAuditor
from .canonical import digest_bytes
from .cosebridge import (
    assemble_sign_package,
    compute_signer_block,
)
from .keyring import Keyring
from .ledger import HashChainLedger
from .model import AuditReport, Verdict
from .receipts import Receipt, build_receipt
from .roster import ApprovalPolicy, Identity, RoleGrant, RoleSlot, Roster
from .report import render_markdown

PACKAGE_ID = "APPR-COSE-2026-001"

TS_REV1 = "2026-12-01T09:05:00+0800"
TS_RECEIPT = "2026-12-01T09:12:00+0800"
TS_CLOSED_V1 = "2026-12-01T09:20:00+0800"
TS_ROLLBACK = "2026-12-02T08:30:00+0800"
TS_INCIDENT = "2026-12-02T09:00:00+0800"
TS_CORRECTION = "2026-12-02T09:40:00+0800"
TS_FINAL = "2026-12-02T10:05:00+0800"
TS_AUDIT = "2026-12-02T10:30:00+0800"

KID_ALPHA = b"team-alpha-lead"
KID_BETA_OLD = b"team-beta-old"
KID_BETA_PRIMARY = b"team-beta-primary"
KID_BETA_DUP = b"team-beta-dup"
KID_CUSTODIAN = b"ledger-custodian"

SLOT_ALPHA = RoleSlot(team="alpha", role="countersign_approver", quorum=1)
SLOT_BETA = RoleSlot(team="beta", role="countersign_approver", quorum=1)


def _payload_rev1() -> bytes:
    doc = {
        "package_id": PACKAGE_ID,
        "revision": 1,
        "title": "COSE 审批包双团队会签（合成材料）",
        "scenario": "two-team-countersign-rollback-resend",
        "approval_item": "跨团队发布审批",
        "amount_cny": 120000,
        "status": "countersigned",
        "note": "初版载荷：甲团队与乙团队各自会签后归档",
    }
    return (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True)
            + "\n").encode("utf-8")


def _payload_rev2() -> bytes:
    doc = {
        "package_id": PACKAGE_ID,
        "revision": 2,
        "title": "COSE 审批包双团队会签（合成材料）",
        "scenario": "two-team-countersign-rollback-resend",
        "approval_item": "跨团队发布审批",
        "amount_cny": 98000,
        "status": "resubmitted-after-rollback",
        "note": "回退重发后的替换载荷：修订2；重发 envelope 中仍夹带指向修订1的旧签名块",
    }
    return (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True)
            + "\n").encode("utf-8")


def _make_key(kid: bytes) -> EC2Key:
    return EC2Key.generate_key(crv="P_256", optional_params={"ALG": "ES256",
                                                              "KID": kid})


def _build_roster_r3() -> Roster:
    roster = Roster(version="r3")
    roster.add_identity(Identity(
        principal_id="u_alpha_chen", team="alpha",
        display_name="甲团队签署人·陈", kid_hex=KID_ALPHA.hex()))
    roster.add_identity(Identity(
        principal_id="u_beta_wang_old", team="beta",
        display_name="乙团队签署人·王（旧钥，修订1）", kid_hex=KID_BETA_OLD.hex()))
    roster.add_identity(Identity(
        principal_id="u_beta_li", team="beta",
        display_name="乙团队现任批准人·李", kid_hex=KID_BETA_PRIMARY.hex()))
    roster.add_identity(Identity(
        principal_id="u_beta_zhao_dup", team="beta",
        display_name="乙团队备份钥·赵（重复建档）", kid_hex=KID_BETA_DUP.hex()))
    roster.add_identity(Identity(
        principal_id="u_ledger_custodian", team="ledger",
        display_name="审批台账保管人", kid_hex=KID_CUSTODIAN.hex()))

    roster.add_grant(RoleGrant(
        grant_id="G-ALPHA-1", kid_hex=KID_ALPHA.hex(),
        principal_id="u_alpha_chen", team="alpha",
        role="countersign_approver", roster_version="r3",
        scope_package=PACKAGE_ID, status="active",
        covers_revisions=[1, 2],
        note="甲团队唯一现任会签批准授权"))
    roster.add_grant(RoleGrant(
        grant_id="G-BETA-OLD-1", kid_hex=KID_BETA_OLD.hex(),
        principal_id="u_beta_wang_old", team="beta",
        role="countersign_approver", roster_version="r1",
        scope_package=PACKAGE_ID, status="superseded",
        covers_revisions=[1], superseded_by="G-BETA-1",
        note="乙团队旧钥授权，仅覆盖修订1，换钥后被 G-BETA-1 接替"))
    roster.add_grant(RoleGrant(
        grant_id="G-BETA-1", kid_hex=KID_BETA_PRIMARY.hex(),
        principal_id="u_beta_li", team="beta",
        role="countersign_approver", roster_version="r3",
        scope_package=PACKAGE_ID, status="active",
        covers_revisions=[1, 2],
        note="乙团队现任唯一指定会签批准授权"))
    roster.add_grant(RoleGrant(
        grant_id="G-BETA-DUP", kid_hex=KID_BETA_DUP.hex(),
        principal_id="u_beta_zhao_dup", team="beta",
        role="countersign_approver", roster_version="r3",
        scope_package=PACKAGE_ID, status="active",
        covers_revisions=[1, 2],
        note="重复角色：换钥登记时重复建档，与 G-BETA-1 同时活跃且无接替关系"))
    roster.add_grant(RoleGrant(
        grant_id="G-CUSTODIAN-1", kid_hex=KID_CUSTODIAN.hex(),
        principal_id="u_ledger_custodian", team="ledger",
        role="ledger_custodian", roster_version="r3",
        scope_package="*", status="active",
        covers_revisions=["*"], note="台账回单签署/账链保管"))
    return roster


def _build_roster_r4(roster_r3: Roster) -> Roster:
    """Corrected roster: the duplicate beta grant is retired."""
    roster = Roster(version="r4",
                    identities=copy.deepcopy(list(roster_r3.identities.values())),
                    grants=copy.deepcopy(roster_r3.grants))
    for grant in roster.grants:
        if grant.grant_id == "G-BETA-DUP":
            grant.status = "superseded"
            grant.superseded_by = "G-BETA-1"
            grant.note += "；离线责任核验拦截重复角色后，名册整改将其注销（r4）"
    return roster


@dataclass
class ScenarioBundle:
    out_dir: Optional[Path]
    package_id: str
    payloads: dict[int, bytes]
    digests: dict[int, str]
    kids: dict[str, bytes]
    private_keys: dict[str, EC2Key]
    keyring: Keyring
    roster_incident: Roster
    roster_final: Roster
    policy_incident: ApprovalPolicy
    policy_final: ApprovalPolicy
    ledger: HashChainLedger
    receipts: list[Receipt]
    rev1_cbor: bytes
    incident_cbor: bytes
    final_cbor: bytes
    incident_report: AuditReport
    final_report: AuditReport
    files: dict[str, bytes] = field(default_factory=dict)

    def write_artifacts(self) -> Path:
        if self.out_dir is None:
            raise ValueError("No output directory configured")
        out = self.out_dir
        (out / "payloads").mkdir(parents=True, exist_ok=True)
        (out / "packages").mkdir(parents=True, exist_ok=True)
        (out / "receipts").mkdir(parents=True, exist_ok=True)

        for revision, payload in self.payloads.items():
            (out / "payloads" / f"payload_rev{revision}.json").write_bytes(payload)

        (out / "packages" / "package_rev1.cbor").write_bytes(self.rev1_cbor)
        (out / "packages" / "package_rev2_incident.cbor").write_bytes(
            self.incident_cbor)
        (out / "packages" / "package_rev2_final.cbor").write_bytes(self.final_cbor)

        for receipt in self.receipts:
            rid = receipt.receipt_id
            (out / "receipts" / f"{rid}.cbor").write_bytes(receipt.cose_cbor)
            (out / "receipts" / f"{rid}.claims.json").write_text(
                json.dumps(receipt.claims, indent=2, ensure_ascii=False,
                           sort_keys=True) + "\n", encoding="utf-8")

        self.keyring.write_json(out / "keyring.json")
        (out / "roster_r3.json").write_text(
            json.dumps(self.roster_incident.to_dict(), indent=2,
                        ensure_ascii=False) + "\n", encoding="utf-8")
        (out / "roster_r4.json").write_text(
            json.dumps(self.roster_final.to_dict(), indent=2,
                        ensure_ascii=False) + "\n", encoding="utf-8")
        self.ledger.save_jsonl(out / "ledger.jsonl")

        (out / "audit_report_incident.json").write_text(
            self.incident_report.to_json(), encoding="utf-8")
        (out / "audit_report_incident.md").write_text(
            render_markdown(self.incident_report), encoding="utf-8")
        (out / "audit_report_final.json").write_text(
            self.final_report.to_json(), encoding="utf-8")
        (out / "audit_report_final.md").write_text(
            render_markdown(self.final_report), encoding="utf-8")

        manifest = {
            "package_id": self.package_id,
            "engine": "pycose-approval-audit",
            "synthetic": True,
            "story": "Two teams countersign; rollback/resend replaces payload; "
                    "old signature block and duplicate-role signature are audited",
            "revisions": {
                str(rev): {"payload_digest": digest,
                           "payload_file": f"payloads/payload_rev{rev}.json"}
                for rev, digest in self.digests.items()
            },
            "kids": {name: kid.hex() for name, kid in self.kids.items()},
            "artifacts": {
                "rev1_package": "packages/package_rev1.cbor",
                "incident_resend_package": "packages/package_rev2_incident.cbor",
                "final_corrected_package": "packages/package_rev2_final.cbor",
                "ledger": "ledger.jsonl",
                "roster_incident": "roster_r3.json",
                "roster_final": "roster_r4.json",
                "keyring_public": "keyring.json",
                "incident_report": "audit_report_incident.md",
                "final_report": "audit_report_final.md",
            },
            "expected_incident_decision": False,
            "expected_final_decision": True,
        }
        (out / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        return out


def build_synthetic_scenario(out_dir: Optional[Path | str] = None,
                            write: bool = True) -> ScenarioBundle:
    """Build the full synthetic case and run both audits.

    When ``out_dir`` is given (and ``write`` is true) the evidence bundle and
    rendered reports are written there.  The returned bundle always contains
    the two :class:`AuditReport` objects for programmatic assertions.
    """
    out_path = Path(out_dir) if out_dir is not None else None

    # ---- synthetic signing material -------------------------------------
    keys = {
        "alpha": _make_key(KID_ALPHA),
        "beta_old": _make_key(KID_BETA_OLD),
        "beta_primary": _make_key(KID_BETA_PRIMARY),
        "beta_dup": _make_key(KID_BETA_DUP),
        "custodian": _make_key(KID_CUSTODIAN),
    }
    kids = {
        "alpha": KID_ALPHA,
        "beta_old": KID_BETA_OLD,
        "beta_primary": KID_BETA_PRIMARY,
        "beta_dup": KID_BETA_DUP,
        "custodian": KID_CUSTODIAN,
    }

    keyring = Keyring()
    for name, key in keys.items():
        keyring.add_signing_key_public(key, kids[name])

    payloads = {1: _payload_rev1(), 2: _payload_rev2()}
    digests = {rev: digest_bytes(payload) for rev, payload in payloads.items()}

    roster_r3 = _build_roster_r3()
    roster_r4 = _build_roster_r4(roster_r3)

    policy_incident = ApprovalPolicy(
        package_id=PACKAGE_ID, revision=2, roster_version="r3",
        slots=[SLOT_ALPHA, SLOT_BETA], duplicate_policy="fail_closed",
        expected_payload_digest=digests[2])
    policy_final = ApprovalPolicy(
        package_id=PACKAGE_ID, revision=2, roster_version="r4",
        slots=[SLOT_ALPHA, SLOT_BETA], duplicate_policy="fail_closed",
        expected_payload_digest=digests[2])

    ledger = HashChainLedger()

    # ---- revision 1: genuine two-team countersign ----------------------
    ledger.append("package_registered", {
        "package_id": PACKAGE_ID, "revision": 1,
        "payload_digest": digests[1],
        "payload_file": "payloads/payload_rev1.json",
        "title": "COSE 审批包双团队会签（合成材料）",
    }, timestamp=TS_REV1)

    block_a1 = compute_signer_block(payloads[1], KID_ALPHA, keys["alpha"])
    block_b0 = compute_signer_block(payloads[1], KID_BETA_OLD, keys["beta_old"])
    rev1_cbor = assemble_sign_package(payloads[1], [block_a1, block_b0])

    rev1_signer_records = [
        {"kid_hex": KID_ALPHA.hex(), "principal_id": "u_alpha_chen",
         "team": "alpha", "signature_ref": _block_ref(block_a1)},
        {"kid_hex": KID_BETA_OLD.hex(), "principal_id": "u_beta_wang_old",
         "team": "beta", "signature_ref": _block_ref(block_b0)},
    ]
    ledger.append("package_archived", {
        "package_id": PACKAGE_ID, "revision": 1,
        "artifact": "packages/package_rev1.cbor",
        "payload_digest": digests[1],
        "package_cose_sha256": digest_bytes(rev1_cbor),
        "signers": rev1_signer_records,
    }, timestamp=TS_REV1)

    receipts: list[Receipt] = []
    for record, block, kid, key_name, receipt_id in (
        (rev1_signer_records[0], block_a1, KID_ALPHA, "alpha",
         "RCPT-REV1-ALPHA-0001"),
        (rev1_signer_records[1], block_b0, KID_BETA_OLD, "beta_old",
         "RCPT-REV1-BETA-OLD-0001"),
    ):
        receipt = build_receipt(
            receipt_id=receipt_id, package_id=PACKAGE_ID, revision=1,
            payload=payloads[1], signature=block[2], signer_kid=kid,
            custodian_kid=KID_CUSTODIAN, custodian_key=keys["custodian"],
            issued_at=TS_RECEIPT)
        receipt.artifact = f"receipts/{receipt_id}.cbor"
        event = ledger.append("receipt_issued", {
            "receipt_id": receipt.receipt_id,
            "kind": receipt.kind,
            "package_id": PACKAGE_ID, "revision": 1,
            "artifact": receipt.artifact,
            "payload_digest": receipt.payload_digest,
            "signature_ref": receipt.signature_ref,
            "signer_kid_hex": receipt.signer_kid_hex,
            "custodian_kid_hex": receipt.custodian_kid_hex,
            "receipt_cose_sha256": digest_bytes(receipt.cose_cbor),
        }, timestamp=TS_RECEIPT)
        receipt.ledger_seq = event.seq
        receipts.append(receipt)

    ledger.append("approval_closed", {
        "package_id": PACKAGE_ID, "revision": 1, "decision": "approved",
        "basis_roster": "r1",
        "counted_kid_hex": [KID_ALPHA.hex(), KID_BETA_OLD.hex()],
        "note": "初版双团队会签齐备，签名与修订1载荷绑定，归档并出具回单",
    }, timestamp=TS_CLOSED_V1)

    # ---- rollback / resend with replaced payload ------------------------
    ledger.append("rollback_resend", {
        "package_id": PACKAGE_ID,
        "from_revision": 1, "to_revision": 2,
        "reason": "回退重发：修订2载荷替换修订1；重发流程夹带了旧签名块",
        "old_payload_digest": digests[1],
        "new_payload_digest": digests[2],
    }, timestamp=TS_ROLLBACK)

    block_a2 = compute_signer_block(payloads[2], KID_ALPHA, keys["alpha"])
    block_b2 = compute_signer_block(payloads[2], KID_BETA_DUP, keys["beta_dup"])
    incident_cbor = assemble_sign_package(
        payloads[2], [block_a2, block_b0, block_b2])
    incident_signer_records = [
        {"kid_hex": KID_ALPHA.hex(), "team": "alpha",
         "signature_ref": _block_ref(block_a2), "origin_revision": 2},
        {"kid_hex": KID_BETA_OLD.hex(), "team": "beta",
         "signature_ref": _block_ref(block_b0), "origin_revision": 1,
         "note": "旧件签名块被原样夹带到修订2 envelope"},
        {"kid_hex": KID_BETA_DUP.hex(), "team": "beta",
         "signature_ref": _block_ref(block_b2), "origin_revision": 2},
    ]
    ledger.append("package_received", {
        "package_id": PACKAGE_ID, "revision": 2,
        "artifact": "packages/package_rev2_incident.cbor",
        "payload_digest": digests[2],
        "package_cose_sha256": digest_bytes(incident_cbor),
        "signers": incident_signer_records,
        "incident": True,
    }, timestamp=TS_INCIDENT)

    # ---- incident offline audit (roster r3, duplicate role live) --------
    incident_input = AuditInput(
        policy=policy_incident,
        current_package_cbor=incident_cbor,
        keyring=keyring,
        roster=roster_r3,
        ledger=ledger,
        current_artifact="packages/package_rev2_incident.cbor",
        archives=[ArchivedPackage(
            package_id=PACKAGE_ID, revision=1, package_cbor=rev1_cbor,
            artifact="packages/package_rev1.cbor", payload=payloads[1])],
        receipts=receipts,
        generated_at=TS_AUDIT,
    )
    incident_report = OfflineAuditor(incident_input).audit()

    # ---- roster correction + proper beta re-sign -----------------------
    ledger.append("roster_corrected", {
        "from_roster": "r3", "to_roster": "r4",
        "changes": [{
            "grant_id": "G-BETA-DUP", "field": "status",
            "old": "active", "new": "superseded",
            "superseded_by": "G-BETA-1",
            "reason": "重复角色：同一 beta/countersign_approver 槽位两个活跃凭据；"
                      "责任核验 fail-closed 拦截后整改",
        }],
    }, timestamp=TS_CORRECTION)

    block_a2_final = compute_signer_block(payloads[2], KID_ALPHA,
                                          keys["alpha"])
    block_b1 = compute_signer_block(payloads[2], KID_BETA_PRIMARY,
                                     keys["beta_primary"])
    final_cbor = assemble_sign_package(
        payloads[2], [block_a2_final, block_b1])
    ledger.append("package_received", {
        "package_id": PACKAGE_ID, "revision": 2,
        "artifact": "packages/package_rev2_final.cbor",
        "payload_digest": digests[2],
        "package_cose_sha256": digest_bytes(final_cbor),
        "signers": [
            {"kid_hex": KID_ALPHA.hex(), "team": "alpha",
             "signature_ref": _block_ref(block_a2_final), "origin_revision": 2},
            {"kid_hex": KID_BETA_PRIMARY.hex(), "team": "beta",
             "signature_ref": _block_ref(block_b1), "origin_revision": 2},
        ],
        "corrected": True,
    }, timestamp=TS_FINAL)

    final_input = AuditInput(
        policy=policy_final,
        current_package_cbor=final_cbor,
        keyring=keyring,
        roster=roster_r4,
        ledger=ledger,
        current_artifact="packages/package_rev2_final.cbor",
        archives=[ArchivedPackage(
            package_id=PACKAGE_ID, revision=1, package_cbor=rev1_cbor,
            artifact="packages/package_rev1.cbor", payload=payloads[1])],
        receipts=receipts,
        generated_at=TS_AUDIT,
    )
    final_report = OfflineAuditor(final_input).audit()

    ledger.append("approval_closed", {
        "package_id": PACKAGE_ID, "revision": 2, "decision": "approved",
        "basis_roster": "r4",
        "counted_kid_hex": [KID_ALPHA.hex(), KID_BETA_PRIMARY.hex()],
        "audit_report": "audit_report_final.json",
        "note": "重复角色整改后，甲与乙现任批准人对修订2当前载荷完成会签",
    }, timestamp=TS_FINAL)

    bundle = ScenarioBundle(
        out_dir=out_path,
        package_id=PACKAGE_ID,
        payloads=payloads,
        digests=digests,
        kids=kids,
        private_keys=keys,
        keyring=keyring,
        roster_incident=roster_r3,
        roster_final=roster_r4,
        policy_incident=policy_incident,
        policy_final=policy_final,
        ledger=ledger,
        receipts=receipts,
        rev1_cbor=rev1_cbor,
        incident_cbor=incident_cbor,
        final_cbor=final_cbor,
        incident_report=incident_report,
        final_report=final_report,
    )

    if out_path is not None and write:
        bundle.write_artifacts()

    return bundle


def _block_ref(block: list) -> str:
    from .canonical import signature_ref

    return signature_ref(block[2])


def check_scenario(bundle: ScenarioBundle) -> list[str]:
    """Assert the pedagogical invariants; return a list of problems."""
    problems: list[str] = []
    incident = bundle.incident_report
    final = bundle.final_report

    def finding_by_kid(report: AuditReport, kid: bytes):
        target = kid.hex()
        for finding in report.findings:
            if finding.kid_hex == target:
                return finding
        return None

    # Ledger integrity across the whole retained history.
    ok, broken_seq, error = bundle.ledger.verify_chain()
    if not ok:
        problems.append(f"ledger chain broken at seq {broken_seq}: {error}")

    # Incident decision must be rejected.
    if incident.decision.approved:
        problems.append("incident report unexpectedly approved")

    alpha = finding_by_kid(incident, bundle.kids["alpha"])
    beta_old = finding_by_kid(incident, bundle.kids["beta_old"])
    beta_dup = finding_by_kid(incident, bundle.kids["beta_dup"])

    if alpha is None or alpha.verdict != Verdict.COUNTED.value \
            or not alpha.counts_toward_current:
        problems.append(f"alpha should be counted, got {alpha}")
    if beta_old is None or beta_old.verdict != Verdict.SUPERSEDED_PAYLOAD.value:
        problems.append(f"beta-old should be payload_superseded, got {beta_old}")
    else:
        if beta_old.crypto_valid_current is not False:
            problems.append("beta-old must fail pycose verification on current payload")
        if beta_old.crypto_valid_archived is not True:
            problems.append("beta-old must verify against archived rev1 payload")
        if beta_old.bound_revision != 1:
            problems.append("beta-old binding revision must be 1")
        if beta_old.receipts_valid is not True:
            problems.append("beta-old old-document receipt must verify")
        if beta_old.counts_toward_current:
            problems.append("beta-old must not count for rev2")

    if beta_dup is None or beta_dup.verdict != Verdict.DUPLICATE_ROLE.value:
        problems.append(f"beta-dup should be duplicate_role_conflict, got {beta_dup}")
    else:
        if beta_dup.crypto_valid_current is not True:
            problems.append("beta-dup signature must be cryptographically valid on P2")
        if not beta_dup.duplicate_role:
            problems.append("beta-dup must be flagged duplicate role")
        if "G-BETA-1" not in beta_dup.conflicting_grant_ids:
            problems.append("beta-dup conflict must name G-BETA-1")
        if beta_dup.counts_toward_current:
            problems.append("beta-dup valid signature must not count under conflict")

    beta_slot = next((s for s in incident.slot_decisions if s.team == "beta"), None)
    alpha_slot = next((s for s in incident.slot_decisions if s.team == "alpha"), None)
    if alpha_slot is None or not alpha_slot.satisfied:
        problems.append("alpha slot must be satisfied in incident audit")
    if beta_slot is None or beta_slot.satisfied:
        problems.append("beta slot must be unmet due to stale+duplicate failures")
    if beta_slot is not None and beta_slot.resolution != "duplicate_role_conflict":
        problems.append("beta slot resolution must be duplicate_role_conflict")

    if any(not check.valid for check in incident.receipt_checks):
        problems.append("all receipt checks must be valid")
    if len(incident.history) != 1 or incident.history[0].revision != 1:
        problems.append("history must reconstruct revision 1")
    archived = incident.history[0].signers
    if {s.get("kid_hex") for s in archived} != {
            KID_ALPHA.hex(), KID_BETA_OLD.hex()}:
        problems.append("rev1 archive must contain alpha and beta-old signers")
    if any(s.get("crypto_valid") is not True for s in archived):
        problems.append("all rev1 archived signatures must verify offline")

    # Final corrected decision must be approved.
    if not final.decision.approved:
        problems.append(f"final report should approve: {final.decision.reasons}")
    final_alpha = finding_by_kid(final, bundle.kids["alpha"])
    final_primary = finding_by_kid(final, bundle.kids["beta_primary"])
    if final_alpha is None or final_alpha.verdict != Verdict.COUNTED.value:
        problems.append("final alpha must be counted")
    if final_primary is None or final_primary.verdict != Verdict.COUNTED.value:
        problems.append("final beta-primary must be counted")
    final_beta = next((s for s in final.slot_decisions if s.team == "beta"), None)
    if final_beta is None or not final_beta.satisfied:
        problems.append("final beta slot must be satisfied by beta-primary")
    if final.decision.counted_signature_refs and len(
            final.decision.counted_signature_refs) != 2:
        problems.append("final approval must count exactly two signatures")

    return problems
