"""
Optional certificate-purpose adjudication rules for SignXML.

SignXML's :class:`signxml.XMLVerifier` establishes cryptographic signature validity and
X.509 chain trust. It does **not** decide whether a certificate's extended key usage is
appropriate for the upper-layer admission use case. The same organization may issue one
certificate for document receipt (``document_receipt``) and another for device
registration (``device_registration``); both signatures verify against the same local CA,
but the two purposes are not interchangeable. An application must therefore run a separate
purpose gate after ordinary verification.

This module is an opt-in, additive rule layer. It never changes the verification path:
:meth:`signxml.XMLVerifier.verify` is called with the same arguments whether or not the
approval layer is enabled. The main entry points are:

* :func:`load_certificate` and :func:`load_certificate_chain` inspect local PEM/DER fixtures.
* :class:`PurposeRule` evaluates a loaded certificate against the OIDs allowed for a purpose.
* :class:`LegacyChainApproval` models a time-bounded, explicitly recorded exception for an
  old chain that predates the current purpose claims.
* :class:`PurposeAdjudicator` combines the purpose rule and the optional legacy approval.
* :func:`extract_signing_certificate` recovers the leaf certificate from a
  :class:`signxml.VerifyResult`.
* :func:`build_evidence_record`, :func:`render_evidence_markdown` and
  :func:`write_evidence` persist a clear, machine-readable proof of a scenario run.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree

from .exceptions import InvalidCertificate, InvalidInput
from .util import add_pem_header, namespaces

if TYPE_CHECKING:
    from .verifier import VerifyResult

#: Private enterprise OID arc used by the local certificate fixtures for the
#: ``ds20261205-myspace-py140-053`` scenario. These OIDs are synthetic and local-only.
DOCUMENT_RECEIPT_OID = "1.3.6.1.4.1.49999.140.53.1"
DEVICE_REGISTRATION_OID = "1.3.6.1.4.1.49999.140.53.2"

#: Standard Extended Key Usage OIDs that also express the two admission purposes.
STANDARD_CODE_SIGNING_OID = "1.3.6.1.5.5.7.3.3"
STANDARD_CLIENT_AUTH_OID = "1.3.6.1.5.5.7.3.2"

#: Schema marker embedded in every evidence record written by this module.
EVIDENCE_SCHEMA_VERSION = "signxml.purpose-evidence/v1"


class CertificatePurpose(str, Enum):
    """Upper-layer admission use cases whose certificate purpose must be enforced."""

    DOCUMENT_RECEIPT = "document_receipt"
    """Document signing and receipt acknowledgment (文档签收)."""

    DEVICE_REGISTRATION = "device_registration"
    """Device registration and enrollment (设备登记)."""


#: Default ExtendedKeyUsage OIDs accepted for each admission purpose. The custom scenario
#: OIDs make the purpose explicit; the standard EKU OIDs keep the rules interoperable with
#: ordinary certificate tooling.
DEFAULT_PURPOSE_OIDS: Mapping[CertificatePurpose, frozenset[str]] = MappingProxyType(
    {
        CertificatePurpose.DOCUMENT_RECEIPT: frozenset({DOCUMENT_RECEIPT_OID, STANDARD_CODE_SIGNING_OID}),
        CertificatePurpose.DEVICE_REGISTRATION: frozenset({DEVICE_REGISTRATION_OID, STANDARD_CLIENT_AUTH_OID}),
    }
)


def bytes_sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def certificate_sha256_fingerprint(certificate: x509.Certificate) -> str:
    """Return the lowercase hex SHA-256 fingerprint of the DER-encoded certificate."""
    return bytes_sha256_hex(certificate.public_bytes(Encoding.DER))


def _coerce_certificate(source: str | bytes | Path | x509.Certificate) -> x509.Certificate:
    if isinstance(source, x509.Certificate):
        return source
    if isinstance(source, Path):
        try:
            source = source.read_bytes()
        except OSError as exc:
            raise InvalidInput(f"Cannot read certificate file {source!r}: {exc}") from exc
    if isinstance(source, str):
        if "-----BEGIN CERTIFICATE-----" in source:
            source = source.encode("utf-8")
        else:
            try:
                source = Path(source).read_bytes()
            except OSError as exc:
                raise InvalidInput(f"Cannot read certificate file {source!r}: {exc}") from exc
    if isinstance(source, bytes):
        try:
            return x509.load_pem_x509_certificate(source)
        except ValueError:
            try:
                return x509.load_der_x509_certificate(source)
            except ValueError as exc:
                raise InvalidInput("Certificate source is neither PEM nor DER X.509 data") from exc
    raise InvalidInput(f"Unsupported certificate source type: {type(source).__name__}")


def _source_label(source: Any) -> str:
    if isinstance(source, (str, Path)) and "-----BEGIN CERTIFICATE-----" not in str(source):
        return str(source)
    if isinstance(source, x509.Certificate):
        return "x509.Certificate"
    if isinstance(source, bytes):
        return "pem-or-der-bytes"
    return type(source).__name__


def _extract_extended_key_usage(
    certificate: x509.Certificate,
) -> tuple[tuple[str, ...], bool]:
    try:
        extension = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return (), False
    return tuple(oid.dotted_string for oid in extension.value), True


@dataclass(frozen=True)
class LoadedCertificate:
    """A loaded X.509 certificate together with the purpose-relevant facts extracted from it."""

    certificate: x509.Certificate
    """The parsed ``cryptography`` certificate object."""

    source: str
    """Human-readable description of where the certificate was loaded from."""

    pem: bytes
    """The certificate re-encoded as PEM."""

    sha256_fingerprint: str
    """SHA-256 fingerprint of the DER certificate (lowercase hex)."""

    subject_rfc4514: str
    """Subject distinguished name in RFC 4514 string form."""

    issuer_rfc4514: str
    """Issuer distinguished name in RFC 4514 string form."""

    serial_number: int
    """Certificate serial number."""

    not_valid_before_utc: datetime
    """Start of the validity period (UTC)."""

    not_valid_after_utc: datetime
    """End of the validity period (UTC)."""

    eku_oids: tuple[str, ...]
    """ExtendedKeyUsage OIDs present in the certificate, in encoding order."""

    has_extended_key_usage: bool
    """Whether an ExtendedKeyUsage extension is present at all."""

    purposes: frozenset[CertificatePurpose]
    """Admission purposes implied by the certificate's ExtendedKeyUsage."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the loaded certificate."""
        return {
            "source": self.source,
            "sha256_fingerprint": self.sha256_fingerprint,
            "subject": self.subject_rfc4514,
            "issuer": self.issuer_rfc4514,
            "serial_number": self.serial_number,
            "not_valid_before_utc": self.not_valid_before_utc.isoformat(),
            "not_valid_after_utc": self.not_valid_after_utc.isoformat(),
            "extended_key_usage_oids": list(self.eku_oids),
            "has_extended_key_usage": self.has_extended_key_usage,
            "purposes": sorted(purpose.value for purpose in self.purposes),
        }


def load_certificate(
    source: str | bytes | Path | x509.Certificate | LoadedCertificate,
    *,
    source_label: str | None = None,
) -> LoadedCertificate:
    """Load one certificate from a PEM/DER file path, PEM/DER bytes, or a certificate object.

    The returned :class:`LoadedCertificate` carries the parsed ExtendedKeyUsage OIDs and the
    admission purposes they imply. This is the first of the three checked stages:
    certificate loading.
    """
    if isinstance(source, LoadedCertificate):
        return source
    certificate = _coerce_certificate(source)
    eku_oids, has_eku = _extract_extended_key_usage(certificate)
    purposes = frozenset(
        purpose for purpose, allowed_oids in DEFAULT_PURPOSE_OIDS.items() if set(eku_oids) & allowed_oids
    )
    try:
        subject = certificate.subject.rfc4514_string()
    except ValueError:
        subject = "<invalid subject>"
    try:
        issuer = certificate.issuer.rfc4514_string()
    except ValueError:
        issuer = "<invalid issuer>"
    return LoadedCertificate(
        certificate=certificate,
        source=source_label or _source_label(source),
        pem=certificate.public_bytes(Encoding.PEM),
        sha256_fingerprint=certificate_sha256_fingerprint(certificate),
        subject_rfc4514=subject,
        issuer_rfc4514=issuer,
        serial_number=certificate.serial_number,
        not_valid_before_utc=certificate.not_valid_before_utc,
        not_valid_after_utc=certificate.not_valid_after_utc,
        eku_oids=eku_oids,
        has_extended_key_usage=has_eku,
        purposes=purposes,
    )


def load_certificate_chain(
    source: str | bytes | Path | Sequence[str | bytes | Path | x509.Certificate],
) -> list[LoadedCertificate]:
    """Load every certificate from a PEM bundle/path or from a sequence of certificate sources."""
    if isinstance(source, Sequence) and not isinstance(source, (str, bytes, Path)):
        return [load_certificate(item) for item in source]
    if isinstance(source, Path):
        data = source.read_bytes()
        label = str(source)
    elif isinstance(source, str) and "-----BEGIN CERTIFICATE-----" not in source:
        data = Path(source).read_bytes()
        label = source
    elif isinstance(source, str):
        data = source.encode("utf-8")
        label = "pem-bundle"
    else:
        data = source
        label = "pem-bytes"
    certificates = x509.load_pem_x509_certificates(data)
    if not certificates:
        return [load_certificate(data, source_label=label)]
    return [load_certificate(cert, source_label=f"{label}#{index}") for index, cert in enumerate(certificates)]


def extract_signing_certificate(signature_xml: etree._Element) -> x509.Certificate:
    """Extract the first ``X509Certificate`` leaf certificate from a parsed ``ds:Signature``.

    The ``signature_xml`` attribute of a :class:`signxml.VerifyResult` is the parsed signature
    element, so this recovers the certificate that ordinary verification used without
    re-parsing the original envelope.
    """
    node = signature_xml.find("ds:KeyInfo/ds:X509Data/ds:X509Certificate", namespaces=namespaces)
    if node is None or not node.text:
        raise InvalidCertificate("Signature KeyInfo/X509Data contains no X509Certificate element")
    return x509.load_pem_x509_certificate(add_pem_header(node.text))


def verify_signature(data: Any, *, ca_pem_file: str | bytes | Path, **verify_kwargs: Any) -> "VerifyResult":
    """Run the stock SignXML verification path against a local CA PEM bundle.

    This wrapper intentionally exposes no approval or purpose parameter: ordinary signature
    verification is identical regardless of whether the upper-layer approval rules are enabled.
    """
    from .verifier import XMLVerifier

    return XMLVerifier().verify(data, ca_pem_file=ca_pem_file, **verify_kwargs)


@dataclass(frozen=True)
class PurposeDecision:
    """The verdict of one purpose rule evaluation."""

    rule_name: str
    purpose: CertificatePurpose
    allowed: bool
    mode: str
    """One of ``purpose_match``, ``legacy_approval`` or ``denied``."""
    certificate_sha256: str
    eku_oids: tuple[str, ...]
    matched_oids: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the decision."""
        return {
            "rule": self.rule_name,
            "purpose": self.purpose.value,
            "allowed": self.allowed,
            "mode": self.mode,
            "certificate_sha256": self.certificate_sha256,
            "eku_oids": list(self.eku_oids),
            "matched_oids": list(self.matched_oids),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class PurposeRule:
    """An optional rule that admits a certificate only when its EKU intersects ``allowed_oids``."""

    purpose: CertificatePurpose
    allowed_oids: frozenset[str]
    name: str = "purpose-rule"

    @classmethod
    def for_purpose(
        cls,
        purpose: CertificatePurpose,
        *,
        additional_oids: Sequence[str] = (),
        allowed_oids: Sequence[str] | None = None,
        name: str | None = None,
    ) -> "PurposeRule":
        """Build the default rule for ``purpose``, optionally adding or replacing OIDs."""
        base = frozenset(allowed_oids) if allowed_oids is not None else DEFAULT_PURPOSE_OIDS[purpose]
        return cls(
            purpose=purpose,
            allowed_oids=base | frozenset(additional_oids),
            name=name or f"{purpose.value}-eku-rule",
        )

    def evaluate(self, loaded: LoadedCertificate) -> PurposeDecision:
        """Evaluate ``loaded`` against this rule and return a :class:`PurposeDecision`."""
        eku_oids = frozenset(loaded.eku_oids)
        matched = tuple(sorted(eku_oids & self.allowed_oids))
        if matched:
            reasons = (f"Certificate EKU contains an OID allowed for {self.purpose.value}: {', '.join(matched)}",)
            return PurposeDecision(
                rule_name=self.name,
                purpose=self.purpose,
                allowed=True,
                mode="purpose_match",
                certificate_sha256=loaded.sha256_fingerprint,
                eku_oids=loaded.eku_oids,
                matched_oids=matched,
                reasons=reasons,
            )
        if not loaded.has_extended_key_usage:
            reason = (
                "Certificate has no ExtendedKeyUsage extension; its admission purpose is "
                "unclassified and it cannot satisfy this purpose rule"
            )
        else:
            reason = (
                f"Certificate ExtendedKeyUsage OIDs {sorted(eku_oids)} do not include any OID allowed for "
                f"{self.purpose.value} ({sorted(self.allowed_oids)})"
            )
        return PurposeDecision(
            rule_name=self.name,
            purpose=self.purpose,
            allowed=False,
            mode="denied",
            certificate_sha256=loaded.sha256_fingerprint,
            eku_oids=loaded.eku_oids,
            matched_oids=(),
            reasons=(reason,),
        )


@dataclass(frozen=True)
class LegacyChainApproval:
    """A recorded, time-bounded exception that temporarily enables an old certificate chain.

    The approval is an upper-layer authorization artifact. It is never passed to
    :meth:`signxml.XMLVerifier.verify`; it only changes the purpose adjudication after ordinary
    signature and chain verification have succeeded.
    """

    approval_id: str
    approver: str
    reason: str
    activated_at: datetime
    scopes: frozenset[CertificatePurpose]
    approved_leaf_fingerprints: frozenset[str] = field(default_factory=frozenset)
    approved_issuer_subjects: frozenset[str] = field(default_factory=frozenset)
    approved_ca_fingerprints: frozenset[str] = field(default_factory=frozenset)
    expires_at: datetime | None = None
    enabled: bool = True

    @classmethod
    def temporary(
        cls,
        *,
        approval_id: str,
        approver: str,
        reason: str,
        leaf: LoadedCertificate,
        scopes: Sequence[CertificatePurpose],
        ca: LoadedCertificate | None = None,
        valid_for: Any = None,
        now: datetime | None = None,
        enabled: bool = True,
    ) -> "LegacyChainApproval":
        """Create a short-lived approval for the exact legacy leaf/chain materials."""
        moment = now or datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        window = valid_for if valid_for is not None else timedelta(hours=24)
        return cls(
            approval_id=approval_id,
            approver=approver,
            reason=reason,
            activated_at=moment,
            expires_at=moment + window,
            scopes=frozenset(scopes),
            approved_leaf_fingerprints=frozenset({leaf.sha256_fingerprint}),
            approved_issuer_subjects=frozenset({leaf.issuer_rfc4514}),
            approved_ca_fingerprints=frozenset({ca.sha256_fingerprint}) if ca is not None else frozenset(),
            enabled=enabled,
        )

    def is_active(self, at: datetime | None = None) -> bool:
        """Return whether the toggle is enabled and ``at`` lies inside the approval window."""
        if not self.enabled:
            return False
        moment = at or datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        if moment < self.activated_at:
            return False
        if self.expires_at is not None and moment > self.expires_at:
            return False
        return True

    def covers(self, purpose: CertificatePurpose, loaded: LoadedCertificate, *, at: datetime | None = None) -> bool:
        """Return whether this approval authorizes ``loaded`` for ``purpose`` at ``at``."""
        if not self.is_active(at):
            return False
        if purpose not in self.scopes:
            return False
        if self.approved_leaf_fingerprints and loaded.sha256_fingerprint in self.approved_leaf_fingerprints:
            return True
        return bool(self.approved_issuer_subjects and loaded.issuer_rfc4514 in self.approved_issuer_subjects)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable record of the temporary approval."""
        return {
            "approval_id": self.approval_id,
            "approver": self.approver,
            "reason": self.reason,
            "enabled": self.enabled,
            "activated_at_utc": self.activated_at.isoformat(),
            "expires_at_utc": self.expires_at.isoformat() if self.expires_at is not None else None,
            "scopes": sorted(purpose.value for purpose in self.scopes),
            "approved_leaf_fingerprints_sha256": sorted(self.approved_leaf_fingerprints),
            "approved_issuer_subjects": sorted(self.approved_issuer_subjects),
            "approved_ca_fingerprints_sha256": sorted(self.approved_ca_fingerprints),
        }


@dataclass(frozen=True)
class AdjudicationResult:
    """The combined result of loading a certificate, ordinary verification and purpose ruling."""

    purpose: CertificatePurpose
    loaded: LoadedCertificate
    decision: PurposeDecision
    verification_valid: bool
    verification_summary: Mapping[str, Any]
    approval: LegacyChainApproval | None = None
    verify_result: "VerifyResult | None" = None

    @property
    def allowed(self) -> bool:
        """Whether the upper-layer gate admits the signature for this purpose."""
        return self.decision.allowed

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the three-stage adjudication."""
        return {
            "purpose": self.purpose.value,
            "allowed": self.allowed,
            "verification_valid": self.verification_valid,
            "verification": dict(self.verification_summary),
            "certificate": self.loaded.to_dict(),
            "decision": self.decision.to_dict(),
            "legacy_approval": self.approval.to_dict() if self.approval is not None else None,
        }


def summarize_verification(result: "VerifyResult") -> dict[str, Any]:
    """Build a compact, hash-based summary of a :class:`signxml.VerifyResult`."""
    signed_data = result.signed_data or b""
    signature_key = result.signature_key or b""
    return {
        "verified": True,
        "signed_data_bytes": len(signed_data),
        "signed_data_sha256": bytes_sha256_hex(signed_data),
        "signature_key_sha256": bytes_sha256_hex(signature_key),
    }


class PurposeAdjudicator:
    """Upper-layer purpose gate combining :class:`PurposeRule` and optional legacy approvals.

    Create one adjudicator per deployment policy (for example a document admission gate and
    a device registration gate may share the same rule set but keep independent state). Use
    :meth:`with_legacy_approval` to derive a copy with a temporary old-chain exception; the
    original adjudicator remains the approval-disabled baseline.
    """

    def __init__(
        self,
        rules: Mapping[CertificatePurpose, PurposeRule] | None = None,
        legacy_approvals: Sequence[LegacyChainApproval] = (),
    ) -> None:
        self._rules: dict[CertificatePurpose, PurposeRule] = dict(rules or {})
        self._approvals: tuple[LegacyChainApproval, ...] = tuple(legacy_approvals)
        for purpose in CertificatePurpose:
            self._rules.setdefault(purpose, PurposeRule.for_purpose(purpose))

    @property
    def rules(self) -> Mapping[CertificatePurpose, PurposeRule]:
        """The active purpose rules (read-only mapping)."""
        return MappingProxyType(self._rules)

    @property
    def legacy_approvals(self) -> tuple[LegacyChainApproval, ...]:
        """The legacy-chain approvals consulted after a normal rule denial."""
        return self._approvals

    def with_legacy_approval(self, approval: LegacyChainApproval) -> "PurposeAdjudicator":
        """Return a new adjudicator that additionally consults ``approval``."""
        return PurposeAdjudicator(self._rules, (*self._approvals, approval))

    def adjudicate(
        self,
        purpose: CertificatePurpose,
        certificate: str | bytes | Path | x509.Certificate | LoadedCertificate,
        *,
        verification_result: "VerifyResult | None" = None,
        now: datetime | None = None,
        verification_valid: bool | None = None,
    ) -> AdjudicationResult:
        """Load ``certificate`` (stage 1) and apply the purpose rule plus legacy approvals
        (stage 3). Pass a ``verification_result`` from the stock verifier (stage 2) to record
        the cryptographic result alongside the ruling.
        """
        loaded = certificate if isinstance(certificate, LoadedCertificate) else load_certificate(certificate)
        rule = self._rules[purpose]
        decision = rule.evaluate(loaded)
        used_approval: LegacyChainApproval | None = None
        if not decision.allowed:
            for approval in self._approvals:
                if approval.covers(purpose, loaded, at=now):
                    used_approval = approval
                    reasons = decision.reasons + (
                        f"Legacy chain approval {approval.approval_id} granted by {approval.approver} "
                        f"temporarily admits this chain for {purpose.value}: {approval.reason}",
                    )
                    decision = replace(decision, allowed=True, mode="legacy_approval", reasons=reasons)
                    break
        if verification_result is not None:
            summary = summarize_verification(verification_result)
            valid = True
        else:
            summary = {"verified": False, "reason": "no VerifyResult supplied"}
            valid = bool(verification_valid) if verification_valid is not None else False
        return AdjudicationResult(
            purpose=purpose,
            loaded=loaded,
            decision=decision,
            verification_valid=valid,
            verification_summary=summary,
            approval=used_approval,
            verify_result=verification_result,
        )

    def adjudicate_verified_signature(
        self,
        purpose: CertificatePurpose,
        verify_result: "VerifyResult",
        *,
        now: datetime | None = None,
    ) -> AdjudicationResult:
        """Extract the signing certificate from a :class:`signxml.VerifyResult` and adjudicate."""
        certificate = extract_signing_certificate(verify_result.signature_xml)
        loaded = load_certificate(certificate, source_label="VerifyResult.signature_xml/X509Data")
        return self.adjudicate(purpose, loaded, verification_result=verify_result, now=now)

    def adjudicate_xml_signature(
        self,
        purpose: CertificatePurpose,
        data: Any,
        *,
        ca_pem_file: str | bytes | Path,
        now: datetime | None = None,
        verify_kwargs: Mapping[str, Any] | None = None,
    ) -> AdjudicationResult:
        """Run ordinary verification (stage 2) and then the purpose adjudication (stage 3)."""
        verify_result = verify_signature(data, ca_pem_file=ca_pem_file, **dict(verify_kwargs or {}))
        return self.adjudicate_verified_signature(purpose, verify_result, now=now)


def build_evidence_record(
    *,
    scenario_id: str,
    title: str,
    generated_at: datetime | str,
    cases: Sequence[Mapping[str, Any]],
    byte_identity_swap_proof: Mapping[str, Any],
    legacy_chain_approval: Mapping[str, Any] | None = None,
    chain_materials: Sequence[Mapping[str, Any]] = (),
    verification_independence: Mapping[str, Any] | None = None,
    reproduce: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the structured proof record persisted as JSON and Markdown."""
    generated = generated_at.isoformat() if isinstance(generated_at, datetime) else generated_at
    return {
        "schema": EVIDENCE_SCHEMA_VERSION,
        "scenario_id": scenario_id,
        "title": title,
        "generated_at_utc": generated,
        "cases": list(cases),
        "byte_identity_swap_proof": dict(byte_identity_swap_proof),
        "legacy_chain_approval": dict(legacy_chain_approval) if legacy_chain_approval is not None else None,
        "chain_materials": list(chain_materials),
        "verification_independence": dict(verification_independence or {}),
        "reproduce": dict(
            reproduce
            or {
                "generate_fixtures": "python test/generate_purpose_fixtures.py --force",
                "run_scenario": "python test/run_purpose_scenario.py",
                "run_tests": "python test/test_purpose_rules.py -v",
            }
        ),
    }


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, frozenset, set)):
        return [_jsonable(item) for item in value]
    return value


def render_evidence_markdown(record: Mapping[str, Any]) -> str:
    """Render a human-readable Chinese/English proof report from an evidence record."""
    lines: list[str] = []
    lines.append("# 证书用途隔离与临时旧链启用证明")
    lines.append("")
    lines.append(f"- 场景编号 / Scenario: `{record.get('scenario_id', '')}`")
    lines.append(f"- 标题 / Title: {record.get('title', '')}")
    lines.append(f"- 生成时间 (UTC) / Generated at: `{record.get('generated_at_utc', '')}`")
    lines.append(f"- 证据模式 / Schema: `{record.get('schema', '')}`")
    lines.append("")
    lines.append(
        "本证明由本地证书夹具与 SignXML 验证流程自动生成。同一机构的本地 CA 分别为"
        "**文档签收 (`document_receipt`)** 与 **设备登记 (`device_registration`)** 签发证书；"
        "两类证书的密码学签名与链校验都能通过，但 ExtendedKeyUsage 用途互不接受。"
    )
    lines.append("")
    swap = record.get("byte_identity_swap_proof") or {}
    lines.append("## 1. 消息字节不变、仅更换签署证书用途")
    lines.append("")
    lines.append("| 核对项 / Check | 结果 / Result |")
    lines.append("| --- | --- |")
    swap_rows = [
        ("原始消息 SHA-256", swap.get("message_bytes_sha256"), f"{swap.get('message_bytes_length')} bytes"),
        (
            "文档用途证书指纹",
            swap.get("doc_certificate_sha256"),
            _format_oid_list(swap.get("doc_certificate_eku", ())),
        ),
        (
            "设备用途证书指纹",
            swap.get("device_certificate_sha256"),
            _format_oid_list(swap.get("device_certificate_eku", ())),
        ),
        ("文档信封 SignatureValue SHA-256", swap.get("doc_signature_value_sha256"), ""),
        ("设备信封 SignatureValue SHA-256", swap.get("device_signature_value_sha256"), ""),
        (
            "实际签名字节(signed_data) SHA-256",
            swap.get("doc_signed_data_sha256"),
            f"doc={swap.get('doc_signed_data_sha256', '')[:16]}… device={swap.get('device_signed_data_sha256', '')[:16]}…",
        ),
    ]
    for label, digest, extra in swap_rows:
        lines.append(f"| {label} | `{digest or ''}` | {extra} |")
    lines.append("")
    lines.append(f"- 两条 SignatureValue 完全相同: **{_yes_no(swap.get('signature_values_identical'))}**")
    lines.append(f"- 实际被签字节(signed_data)完全相同: **{_yes_no(swap.get('signed_bytes_identical'))}**")
    lines.append(
        f"- 归一化（遮蔽 X509Certificate）后信封完全相同: **{_yes_no(swap.get('normalized_envelopes_identical_except_certificate'))}**"
    )
    lines.append(f"- 结论: {swap.get('conclusion', '')}")
    lines.append("")
    lines.append("## 2. 三阶段核对矩阵（加载证书 → 普通验签 → 上层用途裁决）")
    lines.append("")
    lines.append(
        "| 签署材料 | 普通验签 | 文档签收闸门(审批关) | 文档签收闸门(旧链审批开) | 设备登记闸门(审批关) | 设备登记闸门(旧链审批开) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for case in record.get("cases", []):
        rulings = case.get("rulings", {})
        doc_off = rulings.get("document_receipt", {}).get("approval_disabled", {})
        doc_on = rulings.get("document_receipt", {}).get("legacy_approval_enabled", {})
        dev_off = rulings.get("device_registration", {}).get("approval_disabled", {})
        dev_on = rulings.get("device_registration", {}).get("legacy_approval_enabled", {})
        verify = case.get("ordinary_verification", {})
        lines.append(
            f"| `{case.get('case_id', '')}` {case.get('label', '')} | "
            f"{'✅ 通过' if verify.get('ok') else '❌ 失败'} | "
            f"{_decision_cell(doc_off)} | {_decision_cell(doc_on)} | {_decision_cell(dev_off)} | {_decision_cell(dev_on)} |"
        )
    lines.append("")
    lines.append(
        "裁决模式: `purpose_match` = 证书 EKU 直接命中用途规则；`legacy_approval` = 命中临时旧链审批；"
        "`denied` = 用途不符且无有效审批。"
    )
    lines.append("")
    approval = record.get("legacy_chain_approval")
    lines.append("## 3. 临时启用的旧链审批证明")
    lines.append("")
    if approval:
        lines.append(f"- 审批编号 / Approval ID: `{approval.get('approval_id', '')}`")
        lines.append(f"- 批准人 / Approver: {approval.get('approver', '')}")
        lines.append(f"- 事由 / Reason: {approval.get('reason', '')}")
        lines.append(f"- 启用开关 / Enabled: **{_yes_no(approval.get('enabled'))}**")
        lines.append(f"- 生效时间 (UTC): `{approval.get('activated_at_utc', '')}`")
        lines.append(f"- 失效时间 (UTC): `{approval.get('expires_at_utc', '')}`")
        lines.append(f"- 适用用途 / Scopes: `{', '.join(approval.get('scopes', []))}`")
        lines.append(f"- 旧链叶子指纹 SHA-256: `{', '.join(approval.get('approved_leaf_fingerprints_sha256', []))}`")
        lines.append(f"- 旧链签发者主题: `{', '.join(approval.get('approved_issuer_subjects', []))}`")
        lines.append(f"- 旧链 CA 指纹 SHA-256: `{', '.join(approval.get('approved_ca_fingerprints_sha256', []))}`")
        lines.append("")
        lines.append(
            "该审批仅在时间窗口内、且仅对登记的旧链材料与 `document_receipt` 用途生效；"
            "审批层不参与 `XMLVerifier.verify`，普通验签结果不受开关影响。"
        )
    else:
        lines.append("- 本记录未包含旧链审批。")
    lines.append("")
    materials = record.get("chain_materials", [])
    if materials:
        lines.append("## 4. 本地证书夹具清单")
        lines.append("")
        lines.append("| 文件 | 主体 | 签发者 | SHA-256 指纹 | EKU 用途 OID | 推断用途 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for material in materials:
            lines.append(
                f"| `{material.get('file', '')}` | {material.get('subject', '')} | {material.get('issuer', '')} | "
                f"`{material.get('sha256_fingerprint', '')[:23]}…` | "
                f"{', '.join(material.get('extended_key_usage_oids', [])) or '（无 EKU）'} | "
                f"{', '.join(material.get('purposes', [])) or '未分类/旧链'} |"
            )
        lines.append("")
    independence = record.get("verification_independence") or {}
    if independence:
        lines.append("## 5. 普通验签与审批层解耦")
        lines.append("")
        for key, value in independence.items():
            lines.append(f"- {key}: {value}")
        lines.append("")
    reproduce = record.get("reproduce") or {}
    lines.append("## 6. 复现方式")
    lines.append("")
    for label, command in reproduce.items():
        lines.append(f"- {label}: `{command}`")
    lines.append("")
    lines.append("---")
    lines.append(
        "本文件与同名 `.json` 机器可读记录由 `signxml.purpose.render_evidence_markdown` 生成；"
        "所有证书均为本地合成夹具，不含真实机构材料。"
    )
    return "\n".join(lines) + "\n"


def _yes_no(value: Any) -> str:
    if isinstance(value, str):
        return value
    return "是 (yes)" if bool(value) else "否 (no)"


def _format_oid_list(value: Any) -> str:
    if isinstance(value, (list, tuple, frozenset, set)):
        return ", ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _decision_cell(decision: Mapping[str, Any]) -> str:
    if not decision:
        return "—"
    if decision.get("allowed"):
        return f"✅ 允许 ({decision.get('mode', '')})"
    return f"⛔ 拒绝 ({decision.get('mode', 'denied')})"


def write_evidence(
    record: Mapping[str, Any],
    directory: str | Path,
    *,
    basename: str = "legacy-chain-evidence",
) -> tuple[Path, Path]:
    """Write the JSON record and rendered Markdown proof into ``directory``.

    Returns the ``(json_path, markdown_path)`` pair. The directory is created if needed.
    """
    output_dir = Path(directory)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{basename}.json"
    markdown_path = output_dir / f"{basename}.md"
    json_path.write_text(
        json.dumps(_jsonable(record), ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(render_evidence_markdown(record), encoding="utf-8")
    return json_path, markdown_path
