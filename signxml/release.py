"""Offline reconciliation for signed release approval documents."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable, Mapping, Sequence, Union

from cryptography import x509
from lxml import etree

from .exceptions import InvalidInput
from .verifier import SignatureConfiguration, VerifyResult, XMLVerifier

TrustedCertificate = Union[str, bytes, x509.Certificate]
ApprovalInput = Union[str, bytes, etree._Element, etree._ElementTree]


@dataclass(frozen=True)
class BatchSignatureEntry:
    """A signed item in a release batch signature list."""

    item_id: str
    batch_id: str
    attachment_ids: tuple[str, ...]


@dataclass(frozen=True)
class AttachmentDiagnostic:
    """Diagnostic information for an attachment expected by a release."""

    attachment_id: str
    present_in_quality_approval: bool
    present_in_legal_approval: bool


@dataclass(frozen=True)
class BatchMismatch:
    """A batch item whose signed quality and legal records do not match."""

    item_id: str
    quality_batch_id: str | None
    legal_batch_id: str | None
    quality_attachment_ids: tuple[str, ...]
    legal_attachment_ids: tuple[str, ...]


@dataclass(frozen=True)
class ReleaseApproval:
    """The release content covered by one signed approval document."""

    party: str
    release_version: str
    batch_entries: tuple[BatchSignatureEntry, ...]
    verify_result: VerifyResult


@dataclass(frozen=True)
class ReleaseReconciliationReport:
    """Result of reconciling the quality and legal approvals for one release."""

    release_allowed: bool
    expected_release_version: str
    quality_approval: ReleaseApproval
    legal_approval: ReleaseApproval
    release_version_matches: bool
    batch_mismatches: tuple[BatchMismatch, ...] = field(default_factory=tuple)
    missing_attachments: tuple[AttachmentDiagnostic, ...] = field(default_factory=tuple)

    @property
    def mismatched_batch_item_ids(self) -> tuple[str, ...]:
        """Item IDs whose signed batch records differ between the two approvals."""
        return tuple(mismatch.item_id for mismatch in self.batch_mismatches)


class ReleaseApprovalVerifier:
    """Verify and reconcile two signed XML approvals for a release without network access."""

    def __init__(
        self,
        *,
        quality_certificate: TrustedCertificate,
        legal_certificate: TrustedCertificate,
        signature_configuration: SignatureConfiguration | None = None,
        xml_verifier: XMLVerifier | None = None,
    ) -> None:
        self.quality_certificate = quality_certificate
        self.legal_certificate = legal_certificate
        self.signature_configuration = signature_configuration or SignatureConfiguration()
        self.xml_verifier = xml_verifier or XMLVerifier()

    def verify(
        self,
        *,
        quality_approval: ApprovalInput,
        legal_approval: ApprovalInput,
        expected_release_version: str,
        required_attachment_ids: Iterable[str],
    ) -> ReleaseReconciliationReport:
        """Verify both approvals and determine whether they approve the same release content."""
        if not isinstance(expected_release_version, str) or not expected_release_version.strip():
            raise InvalidInput("expected_release_version must not be empty")
        expected_release_version = expected_release_version.strip()

        required_ids = tuple(dict.fromkeys(required_attachment_ids))
        if any(not isinstance(attachment_id, str) or not attachment_id.strip() for attachment_id in required_ids):
            raise InvalidInput("Attachment identifiers must not be empty")
        required_ids = tuple(attachment_id.strip() for attachment_id in required_ids)

        quality = self._verify_approval(
            approval=quality_approval,
            party="quality",
            certificate=self.quality_certificate,
        )
        legal = self._verify_approval(
            approval=legal_approval,
            party="legal",
            certificate=self.legal_certificate,
        )

        version_matches = (
            quality.release_version == expected_release_version
            and legal.release_version == expected_release_version
            and quality.release_version == legal.release_version
        )
        batch_mismatches = tuple(_find_batch_mismatches(quality.batch_entries, legal.batch_entries))
        missing_attachments = tuple(
            _find_missing_attachments(required_ids, quality.batch_entries, legal.batch_entries)
        )

        return ReleaseReconciliationReport(
            release_allowed=version_matches and not batch_mismatches and not missing_attachments,
            expected_release_version=expected_release_version,
            quality_approval=quality,
            legal_approval=legal,
            release_version_matches=version_matches,
            batch_mismatches=batch_mismatches,
            missing_attachments=missing_attachments,
        )

    def _verify_approval(
        self,
        *,
        approval: ApprovalInput,
        party: str,
        certificate: TrustedCertificate,
    ) -> ReleaseApproval:
        configuration = self.signature_configuration
        if type(configuration.expect_references) is not int or configuration.expect_references != 1:
            configuration = replace(configuration, expect_references=1)

        result = self.xml_verifier.verify(
            approval,
            x509_cert=certificate,
            expect_config=configuration,
        )
        if isinstance(result, list):
            raise InvalidInput("Expected one signed release approval reference")
        if result.signed_xml is None:
            raise InvalidInput("The signed release approval must be XML")

        parsed = _parse_release_approval(result, expected_party=party)
        return parsed


def verify_release_approvals(
    *,
    quality_approval: ApprovalInput,
    legal_approval: ApprovalInput,
    quality_certificate: TrustedCertificate,
    legal_certificate: TrustedCertificate,
    expected_release_version: str,
    required_attachment_ids: Iterable[str],
    signature_configuration: SignatureConfiguration | None = None,
) -> ReleaseReconciliationReport:
    """Verify two release approvals offline and reconcile their signed release content."""
    return ReleaseApprovalVerifier(
        quality_certificate=quality_certificate,
        legal_certificate=legal_certificate,
        signature_configuration=signature_configuration,
    ).verify(
        quality_approval=quality_approval,
        legal_approval=legal_approval,
        expected_release_version=expected_release_version,
        required_attachment_ids=required_attachment_ids,
    )


def _parse_release_approval(result: VerifyResult, expected_party: str) -> ReleaseApproval:
    root = result.signed_xml
    if root is None or etree.QName(root).localname != "ReleaseApproval":
        raise InvalidInput("Expected a signed ReleaseApproval element")
    namespace = etree.QName(root).namespace
    if namespace is None:
        raise InvalidInput("ReleaseApproval must use a namespace")

    party = _required_child_text(root, "Party")
    if party != expected_party:
        raise InvalidInput(f"Expected a {expected_party} approval, got a {party} approval")

    release_version = _required_child_text(root, "ReleaseVersion")
    batch_list = _find_unique_child(root, "BatchSignatureList")
    batch_nodes = _find_children(batch_list, "BatchSignature")
    entries: list[BatchSignatureEntry] = []
    seen_item_ids: set[str] = set()

    for batch_node in batch_nodes:
        item_id = _required_child_text(batch_node, "ItemId")
        if item_id in seen_item_ids:
            raise InvalidInput(f"Duplicate batch signature item identifier: {item_id}")
        seen_item_ids.add(item_id)

        batch_id = _required_child_text(batch_node, "BatchId")
        attachment_ids = tuple(_parse_attachment_ids(batch_node))
        entries.append(
            BatchSignatureEntry(
                item_id=item_id,
                batch_id=batch_id,
                attachment_ids=attachment_ids,
            )
        )

    if not entries:
        raise InvalidInput("A release approval must contain at least one batch signature")

    return ReleaseApproval(
        party=party,
        release_version=release_version,
        batch_entries=tuple(entries),
        verify_result=result,
    )


def _parse_attachment_ids(batch_node: etree._Element) -> list[str]:
    attachment_list = _find_unique_child(batch_node, "AttachmentList")
    attachment_ids = [
        _required_child_text(attachment_node, "AttachmentId")
        for attachment_node in _find_children(attachment_list, "Attachment")
    ]
    if not attachment_ids:
        raise InvalidInput("Each batch signature must contain at least one attachment")
    if len(attachment_ids) != len(set(attachment_ids)):
        item_id = _required_child_text(batch_node, "ItemId")
        raise InvalidInput(f"Duplicate attachment identifier in batch item {item_id}")
    return attachment_ids


def _find_batch_mismatches(
    quality_entries: Sequence[BatchSignatureEntry],
    legal_entries: Sequence[BatchSignatureEntry],
) -> list[BatchMismatch]:
    quality_by_item = {entry.item_id: entry for entry in quality_entries}
    legal_by_item = {entry.item_id: entry for entry in legal_entries}
    mismatches: list[BatchMismatch] = []

    for item_id in sorted(quality_by_item.keys() | legal_by_item.keys()):
        quality_entry = quality_by_item.get(item_id)
        legal_entry = legal_by_item.get(item_id)
        if quality_entry is None or legal_entry is None:
            mismatches.append(
                BatchMismatch(
                    item_id=item_id,
                    quality_batch_id=quality_entry.batch_id if quality_entry is not None else None,
                    legal_batch_id=legal_entry.batch_id if legal_entry is not None else None,
                    quality_attachment_ids=quality_entry.attachment_ids if quality_entry is not None else (),
                    legal_attachment_ids=legal_entry.attachment_ids if legal_entry is not None else (),
                )
            )
        elif (
            quality_entry.batch_id != legal_entry.batch_id
            or quality_entry.attachment_ids != legal_entry.attachment_ids
        ):
            mismatches.append(
                BatchMismatch(
                    item_id=item_id,
                    quality_batch_id=quality_entry.batch_id,
                    legal_batch_id=legal_entry.batch_id,
                    quality_attachment_ids=quality_entry.attachment_ids,
                    legal_attachment_ids=legal_entry.attachment_ids,
                )
            )

    return mismatches


def _find_missing_attachments(
    required_attachment_ids: Sequence[str],
    quality_entries: Sequence[BatchSignatureEntry],
    legal_entries: Sequence[BatchSignatureEntry],
) -> list[AttachmentDiagnostic]:
    quality_attachments = _attachment_presence(quality_entries)
    legal_attachments = _attachment_presence(legal_entries)
    diagnostics: list[AttachmentDiagnostic] = []

    for attachment_id in required_attachment_ids:
        in_quality = quality_attachments.get(attachment_id, False)
        in_legal = legal_attachments.get(attachment_id, False)
        if not in_quality or not in_legal:
            diagnostics.append(
                AttachmentDiagnostic(
                    attachment_id=attachment_id,
                    present_in_quality_approval=in_quality,
                    present_in_legal_approval=in_legal,
                )
            )

    return diagnostics


def _attachment_presence(entries: Sequence[BatchSignatureEntry]) -> Mapping[str, bool]:
    return {
        attachment_id: True
        for entry in entries
        for attachment_id in entry.attachment_ids
    }


def _required_child_text(parent: etree._Element, local_name: str) -> str:
    return _required_text(_find_unique_child(parent, local_name), local_name)


def _required_text(element: etree._Element, description: str) -> str:
    text = element.text
    if text is None or not text.strip():
        raise InvalidInput(f"{description} must not be empty")
    return text.strip()


def _find_unique_child(parent: etree._Element, local_name: str) -> etree._Element:
    children = _find_children(parent, local_name)
    if len(children) != 1:
        raise InvalidInput(f"Expected exactly one {local_name} element")
    if etree.QName(children[0]).namespace != etree.QName(parent).namespace:
        raise InvalidInput(f"{local_name} must use the release approval namespace")
    return children[0]


def _find_children(parent: etree._Element, local_name: str) -> list[etree._Element]:
    return parent.xpath("./*[local-name() = $local_name]", local_name=local_name)
