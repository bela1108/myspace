"""Offline responsibility verifier built on top of pycose verification.

The auditor consumes a self-contained :class:`AuditInput` (current COSE_Sign
envelope, public keyring, versioned roster/policy, hash-chained ledger,
archived revision packages and old-document receipts) and produces an
:class:`~pycose.approval.model.AuditReport` that answers, for every signature:

* whether pycose cryptographic verification succeeds (and against which
  payload revision);
* whether the signer holds an unambiguous role grant for the current revision;
* whether the signature therefore counts toward the current approval.

No network access and no mutation of the ledger or materials is performed.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from .canonical import digest_bytes, kid_label, signature_ref
from .cosebridge import (
    decode_sign_package,
    safe_verify_signer,
    signer_kid,
)
from .keyring import Keyring
from .ledger import HashChainLedger
from .model import (
    ApprovalDecision,
    AuditReport,
    HistoricalRevision,
    LedgerIntegrity,
    ReceiptCheck,
    RoleStatus,
    SignatureFinding,
    SlotDecision,
    Verdict,
)
from .receipts import Receipt, verify_receipt
from .roster import ApprovalPolicy, Roster


@dataclass
class ArchivedPackage:
    """A preserved COSE package for a superseded/historical revision."""

    package_id: str
    revision: int
    package_cbor: bytes
    artifact: Optional[str] = None
    payload: Optional[bytes] = None


@dataclass
class AuditInput:
    policy: ApprovalPolicy
    current_package_cbor: bytes
    keyring: Keyring
    roster: Roster
    ledger: Optional[HashChainLedger] = None
    current_artifact: Optional[str] = None
    archives: list[ArchivedPackage] = field(default_factory=list)
    receipts: list[Receipt] = field(default_factory=list)
    generated_at: Optional[str] = None


@dataclass
class _ArchivedBinding:
    signature_ref: str
    revision: int
    payload_digest: str
    artifact: Optional[str]
    kid_hex: Optional[str]
    crypto_valid: Optional[bool]
    crypto_error: Optional[str]
    signer_index: int


class OfflineAuditor:
    def __init__(self, audit_input: AuditInput):
        self.inp = audit_input
        self.policy = audit_input.policy
        self.roster = audit_input.roster
        self.keyring = audit_input.keyring

    def audit(self) -> AuditReport:
        generated_at = self.inp.generated_at or time.strftime(
            "%Y-%m-%dT%H:%M:%S%z")
        integrity = self._ledger_integrity()

        current_msg, decode_error = self._decode_current()
        if current_msg is not None and isinstance(current_msg.payload, bytes):
            current_digest = digest_bytes(current_msg.payload)
        else:
            current_digest = ""

        expected = self.policy.expected_payload_digest
        expected_match = None if expected is None else expected == current_digest

        bindings, digest_by_rev, sigref_to_rev, history = self._build_history()
        receipt_checks = [
            verify_receipt(
                receipt, self.keyring, self.inp.ledger,
                archived_digests=digest_by_rev,
                archived_signature_refs=sigref_to_rev,
            )
            for receipt in self.inp.receipts
        ]

        findings = self._build_findings(
            current_msg, decode_error, current_digest, bindings, receipt_checks)
        slot_decisions = self._build_slot_decisions(findings)
        decision = self._build_decision(slot_decisions, integrity, findings)
        summary = self._build_summary(findings, receipt_checks, history, integrity)

        return AuditReport(
            package_id=self.policy.package_id,
            current_revision=self.policy.revision,
            policy_roster_version=self.policy.roster_version,
            generated_at=generated_at,
            current_package_artifact=self.inp.current_artifact,
            current_payload_digest=current_digest,
            expected_payload_digest=expected,
            payload_digest_matches_expected=expected_match,
            ledger_integrity=integrity,
            findings=findings,
            receipt_checks=receipt_checks,
            slot_decisions=slot_decisions,
            history=history,
            decision=decision,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Ledger / current package
    # ------------------------------------------------------------------

    def _ledger_integrity(self) -> LedgerIntegrity:
        ledger = self.inp.ledger
        if ledger is None:
            return LedgerIntegrity(ok=True, event_count=0,
                                   error="no ledger supplied")
        ok, broken_seq, error = ledger.verify_chain()
        return LedgerIntegrity(ok=ok, event_count=len(ledger),
                                broken_seq=broken_seq, error=error)

    def _decode_current(self):
        try:
            return decode_sign_package(self.inp.current_package_cbor), None
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"

    def _find_archive_ledger_seq(self, archive: ArchivedPackage) -> Optional[int]:
        ledger = self.inp.ledger
        if ledger is None:
            return None
        for event in ledger.events:
            if event.event_type == "package_archived" and \
                    event.data.get("artifact") == archive.artifact:
                return event.seq
        for event in ledger.events:
            if event.event_type in ("package_registered", "package_archived") and \
                    event.data.get("package_id") == archive.package_id and \
                    event.data.get("revision") == archive.revision:
                return event.seq
        return None

    # ------------------------------------------------------------------
    # Historical reconstruction
    # ------------------------------------------------------------------

    def _build_history(self):
        bindings: dict[str, _ArchivedBinding] = {}
        digest_by_rev: dict[tuple[str, int], str] = {}
        sigref_to_rev: dict[str, int] = {}
        history: list[HistoricalRevision] = []

        for archive in self.inp.archives:
            receipt_ids = [
                receipt.receipt_id for receipt in self.inp.receipts
                if receipt.package_id == archive.package_id
                and receipt.revision == archive.revision
            ]
            try:
                message = decode_sign_package(archive.package_cbor)
            except Exception as exc:  # noqa: BLE001
                history.append(HistoricalRevision(
                    package_id=archive.package_id, revision=archive.revision,
                    payload_digest="", artifact=archive.artifact or "",
                    signers=[{"decode_error": f"{type(exc).__name__}: {exc}"}],
                    receipt_ids=receipt_ids,
                    ledger_seq=self._find_archive_ledger_seq(archive)))
                continue

            payload = archive.payload if archive.payload is not None \
                else message.payload
            payload_digest = digest_bytes(payload)
            digest_by_rev[(archive.package_id, archive.revision)] = payload_digest

            signer_summaries: list[dict] = []
            for index, signer in enumerate(message.signers):
                signature = signer.signature or b""
                sig_ref = signature_ref(signature)
                kid = signer_kid(signer)
                kid_hex = kid.hex() if kid else None
                key = self.keyring.get(kid)
                if key is None:
                    crypto_valid: Optional[bool] = None
                    crypto_error = "KID not in keyring"
                else:
                    crypto_valid, crypto_error = safe_verify_signer(signer, key)

                binding = _ArchivedBinding(
                    signature_ref=sig_ref, revision=archive.revision,
                    payload_digest=payload_digest,
                    artifact=archive.artifact,
                    kid_hex=kid_hex, crypto_valid=crypto_valid,
                    crypto_error=crypto_error, signer_index=index)
                bindings[sig_ref] = binding
                sigref_to_rev[sig_ref] = archive.revision
                signer_summaries.append({
                    "index": index,
                    "kid_hex": kid_hex,
                    "signature_ref": sig_ref,
                    "crypto_valid": crypto_valid,
                    "crypto_error": crypto_error,
                })

            history.append(HistoricalRevision(
                package_id=archive.package_id, revision=archive.revision,
                payload_digest=payload_digest,
                artifact=archive.artifact or f"revision-{archive.revision}.cbor",
                signers=signer_summaries, receipt_ids=receipt_ids,
                ledger_seq=self._find_archive_ledger_seq(archive)))

        return bindings, digest_by_rev, sigref_to_rev, history

    # ------------------------------------------------------------------
    # Current-package findings
    # ------------------------------------------------------------------

    def _build_findings(self, current_msg, decode_error, current_digest,
                        bindings: dict[str, _ArchivedBinding],
                        receipt_checks: list[ReceiptCheck]
                        ) -> list[SignatureFinding]:
        if current_msg is None:
            return [SignatureFinding(
                finding_id="current-package-decode-error",
                source="current_package", signer_index=None,
                signature_ref="", signature_hex="", kid_hex=None,
                principal_id=None, team=None, role=None,
                current_payload_digest=current_digest or None,
                verdict=Verdict.CRYPTO_ERROR.value,
                reasons=[f"current COSE_Sign could not be decoded: {decode_error}"])]

        findings: list[SignatureFinding] = []
        for index, signer in enumerate(current_msg.signers):
            findings.append(self._build_one_finding(
                index, signer, current_digest, bindings, receipt_checks))
        return findings

    def _slot_contexts(self, kid_hex: Optional[str], identity_team: Optional[str]):
        contexts = []
        if not kid_hex:
            return contexts
        for slot in self.policy.slots:
            status, kid_grants, conflicting = self.roster.role_status_for_kid(
                kid_hex, slot, self.policy)
            relevant = bool(kid_grants) or (
                identity_team is not None and identity_team == slot.team)
            if relevant:
                contexts.append((slot, status, kid_grants, conflicting))
        return contexts

    @staticmethod
    def _choose_primary_context(contexts):
        preference = (
            RoleStatus.UNAMBIGUOUS.value,
            RoleStatus.DUPLICATE_CONFLICT.value,
            RoleStatus.INACTIVE_GRANT.value,
            RoleStatus.NO_ACTIVE_GRANT.value,
            RoleStatus.UNKNOWN_IDENTITY.value,
        )
        for wanted in preference:
            for context in contexts:
                if context[1] == wanted:
                    return context
        return contexts[0] if contexts else None

    def _build_one_finding(self, index, signer, current_digest,
                           bindings, receipt_checks) -> SignatureFinding:
        signature = signer.signature or b""
        sig_ref = signature_ref(signature) if signature else f"empty-signature-{index}"
        kid = signer_kid(signer)
        kid_hex = kid.hex() if kid else None
        identity = self.roster.identity_for_kid(kid)
        team = identity.team if identity else None
        principal_id = identity.principal_id if identity else None

        key = self.keyring.get(kid)
        if key is None:
            crypto_current: Optional[bool] = None
            crypto_error: Optional[str] = "KID not present in offline keyring"
        else:
            crypto_current, crypto_error = safe_verify_signer(signer, key)

        contexts = self._slot_contexts(kid_hex, team)
        primary = self._choose_primary_context(contexts)
        slot = primary[0] if primary else None
        role_status = primary[1] if primary else RoleStatus.UNKNOWN_IDENTITY.value
        kid_grants = primary[2] if primary else []
        conflicting = primary[3] if primary else []

        role = slot.role if slot is not None else None
        if team is None and slot is not None:
            team = slot.team
        grant_ids = [grant.grant_id for grant in kid_grants]
        conflict_ids = [grant.grant_id for grant in conflicting]

        related_receipts = [check for check in receipt_checks
                            if check.signature_ref == sig_ref]
        receipt_ids = [check.receipt_id for check in related_receipts]
        receipts_valid = (
            all(check.valid for check in related_receipts)
            if related_receipts else None)

        finding = SignatureFinding(
            finding_id=f"signer-{index}",
            source="current_package",
            signer_index=index,
            signature_ref=sig_ref,
            signature_hex=signature.hex(),
            kid_hex=kid_hex,
            principal_id=principal_id,
            team=team,
            role=role,
            crypto_valid_current=crypto_current,
            crypto_error=crypto_error,
            current_payload_digest=current_digest,
            receipt_ids=receipt_ids,
            receipts_valid=receipts_valid,
            grant_ids=grant_ids,
            role_status=role_status,
            duplicate_role=(role_status == RoleStatus.DUPLICATE_CONFLICT.value),
            conflicting_grant_ids=conflict_ids,
        )

        self._adjudicate_finding(
            finding, crypto_current, crypto_error, sig_ref,
            bindings, related_receipts, slot)
        return finding

    def _adjudicate_finding(self, finding: SignatureFinding,
                            crypto_current: Optional[bool],
                            crypto_error: Optional[str], sig_ref: str,
                            bindings: dict[str, _ArchivedBinding],
                            related_receipts: list[ReceiptCheck], slot) -> None:
        reasons: list[str] = []

        if finding.kid_hex is not None and self.keyring.get(
                bytes.fromhex(finding.kid_hex)) is None:
            finding.verdict = Verdict.UNKNOWN_KEY.value
            finding.counts_toward_current = False
            reasons.append("签署 KID 不在离线公钥环中，无法执行验签")
            finding.reasons = reasons
            return

        if crypto_current is False:
            binding = bindings.get(sig_ref)
            if binding is not None and binding.crypto_valid:
                finding.bound_revision = binding.revision
                finding.bound_payload_digest = binding.payload_digest
                finding.crypto_valid_archived = True
                finding.archived_artifact = binding.artifact
                finding.verdict = Verdict.SUPERSEDED_PAYLOAD.value
                finding.counts_toward_current = False
                reasons.append(
                    f"对当前修订 {self.policy.revision} 载荷的 pycose 验签未通过"
                    f"（{crypto_error or '签名不匹配'}）")
                reasons.append(
                    f"同一签名对归档的修订 {binding.revision} 载荷"
                    f" {binding.payload_digest} 验签通过")
                if binding.revision != self.policy.revision:
                    reasons.append(
                        f"该签名绑定修订 {binding.revision} 而非本次修订 "
                        f"{self.policy.revision}，属于已被替换的旧件签名")
                if related_receipts:
                    if all(check.valid for check in related_receipts):
                        reasons.append(
                            "旧件回单的 COSE 签名、声明与账链锚定均核验通过")
                    else:
                        reasons.append(
                            "旧件回单核验失败：" +
                            "; ".join(check.detail for check in related_receipts))
            else:
                finding.verdict = Verdict.CRYPTO_INVALID.value
                finding.counts_toward_current = False
                reasons.append(
                    f"对当前载荷的 pycose 验签失败："
                    f"{crypto_error or '签名无效'}")
                if binding is not None:
                    finding.bound_revision = binding.revision
                    finding.bound_payload_digest = binding.payload_digest
                    finding.crypto_valid_archived = binding.crypto_valid
                    finding.archived_artifact = binding.artifact
                    reasons.append("归档副本中也不存在可挽救该签名的有效绑定")
            finding.reasons = reasons
            return

        if crypto_current is True:
            if slot is None or finding.role_status == RoleStatus.UNKNOWN_IDENTITY.value:
                finding.verdict = Verdict.ROLE_NOT_GRANTED.value
                finding.counts_toward_current = False
                reasons.append(
                    "密码学验签通过，但该 KID/身份在治理名册中没有任何"
                    "本次所需角色槽的授权")
            elif finding.role_status == RoleStatus.UNAMBIGUOUS.value:
                active = [gid for gid in finding.grant_ids]
                finding.verdict = Verdict.COUNTED.value
                finding.counts_toward_current = True
                reasons.append(
                    "pycose 已对当前载荷完成 COSE 验签且通过")
                reasons.append(
                    f"治理名册 {self.policy.roster_version} 中 "
                    f"{slot.team}/{slot.role} 槽位存在唯一活跃授权 {active}")
                reasons.append("该签名满足本次修订的批准角色要求，计入本次批准")
            elif finding.role_status == RoleStatus.DUPLICATE_CONFLICT.value:
                finding.verdict = Verdict.DUPLICATE_ROLE.value
                finding.counts_toward_current = False
                finding.duplicate_role = True
                reasons.append(
                    "该签名对当前载荷的密码学验签是通过的")
                reasons.append(
                    f"角色槽 {slot.team}/{slot.role} 存在多个活跃凭据"
                    f"（授权 {finding.grant_ids + finding.conflicting_grant_ids}），"
                    "重复角色无法唯一归属")
                reasons.append(
                    f"重复角色策略为 {self.policy.duplicate_policy}（fail-closed）："
                    "技术验签通过的签名仍不计入本次批准")
            elif finding.role_status == RoleStatus.INACTIVE_GRANT.value:
                finding.verdict = Verdict.GRANT_INACTIVE.value
                finding.counts_toward_current = False
                reasons.append(
                    f"密码学验签通过，但授权 {finding.grant_ids} 已撤销/被接替，"
                    "或其覆盖范围不包含本修订版本")
            else:
                finding.verdict = Verdict.ROLE_NOT_GRANTED.value
                finding.counts_toward_current = False
                reasons.append(
                    f"密码学验签通过，但没有活跃授权覆盖 "
                    f"{slot.team}/{slot.role} 的修订 {self.policy.revision}")
            finding.reasons = reasons
            return

        finding.verdict = Verdict.CRYPTO_ERROR.value
        finding.counts_toward_current = False
        finding.reasons = [f"无法执行 COSE 验签：{crypto_error}"]

    # ------------------------------------------------------------------
    # Slots and decision
    # ------------------------------------------------------------------

    def _build_slot_decisions(self, findings: list[SignatureFinding]
                              ) -> list[SlotDecision]:
        decisions: list[SlotDecision] = []
        for slot in self.policy.slots:
            resolution = self.roster.resolve_slot(slot, self.policy)
            slot_findings = [
                finding for finding in findings
                if finding.team == slot.team and finding.role == slot.role
            ]
            counted = [finding for finding in slot_findings
                       if finding.counts_toward_current]
            candidates = [finding.finding_id for finding in slot_findings
                          if finding.crypto_valid_current is True]
            satisfied = len(counted) >= slot.quorum

            reasons: list[str] = []
            if resolution.duplicate and \
                    self.policy.duplicate_policy == "fail_closed":
                reasons.append(
                    "同一角色槽存在多个活跃授权：" +
                    ", ".join(grant.grant_id for grant in resolution.active_grants))
            if satisfied:
                reasons.append(
                    f"法定人数 {slot.quorum} 由以下签名满足：" +
                    ", ".join(finding.signature_ref for finding in counted))
            else:
                if not slot_findings:
                    reasons.append("该角色槽没有任何签名提交")
                for finding in slot_findings:
                    if not finding.counts_toward_current:
                        reasons.append(
                            f"{kid_label(finding.kid_hex)}（{finding.finding_id}）"
                            f" → {finding.verdict}")

            resolved_kid = resolution.resolved_grant.kid_hex \
                if resolution.resolved_grant is not None else None
            if counted and counted[0].kid_hex:
                resolved_kid = counted[0].kid_hex

            decisions.append(SlotDecision(
                team=slot.team,
                role=slot.role,
                quorum=slot.quorum,
                satisfied=satisfied,
                resolution=resolution.resolution,
                counted_finding_ids=[finding.finding_id for finding in counted],
                candidate_finding_ids=candidates,
                active_grant_ids=[grant.grant_id for grant in resolution.active_grants],
                duplicate_grant_ids=[
                    grant.grant_id for grant in resolution.active_grants
                    if resolution.duplicate],
                resolved_kid_hex=resolved_kid,
                reasons=reasons,
            ))
        return decisions

    def _build_decision(self, slot_decisions: list[SlotDecision],
                        integrity: LedgerIntegrity,
                        findings: list[SignatureFinding]) -> ApprovalDecision:
        slots_ok = bool(slot_decisions) and all(
            decision.satisfied for decision in slot_decisions)
        approved = slots_ok and integrity.ok

        reasons: list[str] = []
        for decision in slot_decisions:
            if not decision.satisfied:
                reasons.extend(
                    f"slot {decision.team}/{decision.role}: {reason}"
                    for reason in decision.reasons)
        if not integrity.ok:
            reasons.append(
                f"历史账哈希链校验失败（seq={integrity.broken_seq}）：{integrity.error}")
        if approved:
            reasons.append(
                "所有要求的团队/角色槽均由“对当前载荷验签通过且具备唯一当前授权”"
                "的签名满足，本次批准成立")

        teams = sorted({finding.team for finding in findings
                        if finding.counts_toward_current and finding.team})
        counted_refs = [finding.signature_ref for finding in findings
                         if finding.counts_toward_current]
        satisfied_slots = sum(1 for decision in slot_decisions if decision.satisfied)
        return ApprovalDecision(
            approved=approved,
            required_slots=len(slot_decisions),
            satisfied_slots=satisfied_slots,
            teams_represented=teams,
            counted_signature_refs=counted_refs,
            reasons=reasons,
        )

    @staticmethod
    def _build_summary(findings: list[SignatureFinding],
                        receipt_checks: list[ReceiptCheck],
                        history: list[HistoricalRevision],
                        integrity: LedgerIntegrity) -> dict:
        verdict_counts = Counter(finding.verdict for finding in findings)
        return {
            "current_signers": len(findings),
            "crypto_valid_current": sum(
                1 for f in findings if f.crypto_valid_current is True),
            "crypto_invalid_current": sum(
                1 for f in findings if f.crypto_valid_current is False),
            "counted_toward_current": sum(
                1 for f in findings if f.counts_toward_current),
            "duplicate_role_findings": sum(
                1 for f in findings if f.duplicate_role),
            "superseded_payload_findings": sum(
                1 for f in findings
                if f.verdict == Verdict.SUPERSEDED_PAYLOAD.value),
            "verdict_counts": dict(sorted(verdict_counts.items())),
            "receipts_total": len(receipt_checks),
            "receipts_valid": sum(1 for check in receipt_checks if check.valid),
            "historical_revisions": len(history),
            "ledger_events": integrity.event_count,
            "ledger_chain_ok": integrity.ok,
        }
