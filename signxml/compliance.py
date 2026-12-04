"""
Compliance release support layered on top of SignXML.

A compliance release publishes two artefacts from the same SignXML results:

* A **read-only review view** (:class:`ReviewView`) that exposes only signature
  summaries. Signatures are presented through a stable, document-order index
  (:class:`SignatureIndex` / :class:`SignatureSummary`); raw ``SignatureValue``
  bytes and private key material are never included.
* A **machine-verifiable sealed package** (:class:`SealedPackage` /
  :class:`SealManifest`) containing the authoritative signed XML, the trusted
  certificate used for offline verification, a SignXML verification report and
  the review view. Every member is pinned with a SHA-256 hash, delivery
  completeness is recorded, and every XML signature reference is attributed to
  a backend object and to the package member carrying its authoritative bytes
  (:class:`ReferenceAttribution`).

:class:`OfflineIntegrityChecker` adds the offline integrity re-check: package
member hashes are recomputed and SignXML verification is re-run using the
certificate bundled in the package (no network access). Arbitrary review
documents can be re-checked and the result classifies whether an omitted tag
removes the verification credential itself (a ``ds:Signature`` tag) or merely
removes an ordinary decorative tag outside the signed reference scope.

The module builds on :class:`signxml.XMLVerifier` results; it does not replace
SignXML's signature verification.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from lxml import etree

from .exceptions import InvalidCertificate, InvalidDigest, InvalidInput, InvalidSignature, SignXMLException
from .processor import XMLSignatureProcessor
from .util import add_pem_header, namespaces
from .verifier import SignatureConfiguration, XMLVerifier

SEAL_FORMAT = "signxml-compliance-seal/1"
REVIEW_VIEW_FORMAT = "signxml-review-view/1"
MANIFEST_NAME = "manifest.json"
REVIEW_VIEW_JSON_MEMBER = "review/review-view.json"
REVIEW_VIEW_XML_MEMBER = "review/review-view.xml"
SIGNED_DOCUMENT_MEMBER = "artifacts/signed-document.xml"
TRUST_ANCHOR_MEMBER = "trust/signer-cert.pem"
VERIFICATION_REPORT_MEMBER = "reports/verification-report.json"

_XML_MEDIA_TYPES = {"application/xml", "text/xml"}

_xml_processor = XMLSignatureProcessor()


class CredentialImpact(str, Enum):
    """Classification of the effect a review-document change has on verification credentials."""

    VERIFIED = "verified"
    """The signature tag is present and SignXML verification succeeds."""

    SIGNATURE_TAG_MISSING = "signature_tag_missing"
    """The ``ds:Signature`` tag was omitted; the verification credential itself is absent."""

    DIGEST_MISMATCH = "digest_mismatch"
    """The signature credential is present, but a referenced digest no longer matches the data."""

    SIGNATURE_INVALID = "signature_invalid"
    """The signature value does not verify against the canonicalized SignedInfo."""

    CERTIFICATE_INVALID = "certificate_invalid"
    """The signing certificate or its trust/validity check failed during offline verification."""

    MALFORMED_DOCUMENT = "malformed_document"
    """The review document could not be parsed as XML."""

    VERIFICATION_FAILED = "verification_failed"
    """Verification failed for another SignXML-reported reason."""


class CompliancePackageError(SignXMLException):
    """Raised when a sealed package or its manifest is missing, malformed or unsafe."""


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in value)


def _media_suffix(media_type: str | None) -> str:
    if media_type in _XML_MEDIA_TYPES:
        return ".xml"
    if media_type == "application/json":
        return ".json"
    if media_type == "application/x-pem-file" or (media_type or "").startswith("application/x-pem"):
        return ".pem"
    return ".bin"


def _as_bytes(document: str | bytes | etree._Element) -> bytes:
    if isinstance(document, bytes):
        return document
    if isinstance(document, str):
        return document.encode("utf-8")
    return etree.tostring(document, xml_declaration=True, encoding="UTF-8")


def _parse_root(document: str | bytes | etree._Element) -> etree._Element:
    return _xml_processor.get_root(document)


def _coerce_cert_pem(certificate: bytes | str | x509.Certificate) -> bytes:
    """Return the PEM encoding of a trusted certificate, accepting PEM bytes/str, bare base64 or a Certificate."""
    if isinstance(certificate, x509.Certificate):
        return certificate.public_bytes(serialization.Encoding.PEM)
    if isinstance(certificate, str):
        certificate = certificate.encode("utf-8")
    return add_pem_header(certificate)


def _load_certificate(certificate: bytes | str | x509.Certificate) -> x509.Certificate:
    if isinstance(certificate, x509.Certificate):
        return certificate
    return x509.load_pem_x509_certificate(_coerce_cert_pem(certificate))


def _element_local_name(element: etree._Element) -> str:
    tag = element.tag
    if isinstance(tag, str) and tag.startswith("{"):
        return tag.partition("}")[2]
    return str(tag)


def _element_path(element: etree._Element) -> str:
    """Build a deterministic, namespace-agnostic positional path for an element."""
    segments: list[str] = []
    current: etree._Element | None = element
    while current is not None and isinstance(current.tag, str):
        name = _element_local_name(current)
        position = 1
        previous = current.getprevious()
        while previous is not None:
            if isinstance(previous.tag, str) and _element_local_name(previous) == name:
                position += 1
            previous = previous.getprevious()
        segments.append(f"{name}[{position}]")
        current = current.getparent()
    return "/" + "/".join(reversed(segments))


def _canonical_element_fingerprint(element: etree._Element) -> str:
    try:
        canonical = etree.tostring(element, method="c14n")
    except etree.C14NError:
        canonical = etree.tostring(element)
    return _sha256_hex(canonical)


@dataclass(frozen=True)
class BackendObject:
    """An authoritative object held by the backend store.

    The content is treated as immutable: the compliance publisher reads it and
    copies hash-pinned representations into the sealed package, but never
    moves or modifies the backend object itself.
    """

    object_id: str
    """Stable backend identifier, for example ``case-2026-0001/review-document``."""

    content: bytes
    """Raw object bytes as stored by the backend."""

    media_type: str = "application/xml"
    """IANA media type of the content."""

    source_uri: str | None = None
    """Optional origin URI recorded for reference attribution."""

    sha256: str = field(init=False)
    """SHA-256 hex digest of :attr:`content`."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "sha256", _sha256_hex(self.content))

    def to_dict(self) -> dict[str, Any]:
        return {
            "object_id": self.object_id,
            "media_type": self.media_type,
            "source_uri": self.source_uri,
            "size": len(self.content),
            "sha256": self.sha256,
        }


class ComplianceBackend:
    """A small in-memory backend registry for the original compliance objects.

    Publishing a review view or sealed package only reads from the registry;
    after publication every registered object is still available and can be
    verified directly with SignXML.
    """

    def __init__(self, objects: Iterable[BackendObject] | Mapping[str, bytes] | None = None) -> None:
        self._objects: dict[str, BackendObject] = {}
        if objects is None:
            return
        if isinstance(objects, Mapping):
            for object_id, content in objects.items():
                self.add(object_id, content)
        else:
            for backend_object in objects:
                self.add_object(backend_object)

    def add(
        self,
        object_id: str,
        content: bytes,
        *,
        media_type: str = "application/xml",
        source_uri: str | None = None,
    ) -> BackendObject:
        """Register an object from raw bytes and return the stored :class:`BackendObject`."""
        return self.add_object(
            BackendObject(object_id=object_id, content=content, media_type=media_type, source_uri=source_uri)
        )

    def add_object(self, backend_object: BackendObject) -> BackendObject:
        """Register an existing :class:`BackendObject`."""
        if backend_object.object_id in self._objects:
            raise CompliancePackageError(f"Backend object id already registered: {backend_object.object_id}")
        self._objects[backend_object.object_id] = backend_object
        return backend_object

    def get(self, object_id: str) -> BackendObject:
        """Return the registered object or raise ``KeyError`` if it is unknown."""
        return self._objects[object_id]

    def get_bytes(self, object_id: str) -> bytes:
        """Return the raw bytes of a registered object."""
        return self.get(object_id).content

    def ids(self) -> list[str]:
        """Return all registered object ids in insertion order."""
        return list(self._objects)

    def __contains__(self, object_id: object) -> bool:
        return object_id in self._objects

    def __len__(self) -> int:
        return len(self._objects)


@dataclass(frozen=True)
class CertificateSummary:
    """Non-sensitive X.509 metadata used to identify the signing credential offline."""

    subject: str
    issuer: str
    serial_number: str
    fingerprint_sha256: str
    not_before: str
    not_after: str

    @classmethod
    def from_certificate(cls, certificate: x509.Certificate) -> CertificateSummary:
        return cls(
            subject=certificate.subject.rfc4514_string(),
            issuer=certificate.issuer.rfc4514_string(),
            serial_number=str(certificate.serial_number),
            fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
            not_before=certificate.not_valid_before_utc.isoformat(),
            not_after=certificate.not_valid_after_utc.isoformat(),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReferenceSummary:
    """Summary of one ``ds:Reference`` covered by a signature."""

    index: int
    """Zero-based reference position within the signature."""

    uri: str
    """The reference URI (for example ``#signed-payload-0001`` or ``""`` for the document root)."""

    digest_algorithm: str | None
    """Digest algorithm URI declared on the reference."""

    digest_value: str | None
    """Base64 digest value declared in the signature (a content summary, not a secret)."""

    transforms: tuple[str, ...]
    """Transform algorithm URIs applied to the referenced data."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "uri": self.uri,
            "digest_algorithm": self.digest_algorithm,
            "digest_value": self.digest_value,
            "transforms": list(self.transforms),
        }


@dataclass(frozen=True)
class SignatureSummary:
    """A stable, redacted summary of one ``ds:Signature`` for the read-only review view.

    The raw ``SignatureValue`` is intentionally absent; only its SHA-256
    fingerprint is exposed so reviewers can correlate signatures without
    accessing the cryptographic credential bytes.
    """

    index: int
    """One-based stable display ordinal in document order."""

    stable_id: str
    """Stable cross-artefact identifier: the signature ``Id`` when present, otherwise a content fingerprint."""

    signature_id: str | None
    """The raw ``Id`` attribute of the ``ds:Signature`` element, if any."""

    location_path: str
    """Deterministic positional path of the signature in the document."""

    signature_algorithm: str | None
    """Signature method algorithm URI."""

    canonicalization_algorithm: str | None
    """SignedInfo canonicalization algorithm URI."""

    signature_value_fingerprint: str | None
    """SHA-256 hex digest of the decoded ``SignatureValue`` bytes."""

    references: tuple[ReferenceSummary, ...]
    """Summaries of the signature's references."""

    certificate: CertificateSummary | None
    """Signing certificate metadata embedded in the signature or supplied as trust anchor."""

    verification_valid: bool | None
    """Offline SignXML verification outcome at view build time (``None`` when verification was not run)."""

    verification_detail: str | None
    """Human-readable verification detail or failure reason."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "stable_id": self.stable_id,
            "signature_id": self.signature_id,
            "location_path": self.location_path,
            "signature_algorithm": self.signature_algorithm,
            "canonicalization_algorithm": self.canonicalization_algorithm,
            "signature_value_fingerprint": self.signature_value_fingerprint,
            "references": [reference.to_dict() for reference in self.references],
            "certificate": self.certificate.to_dict() if self.certificate is not None else None,
            "verification_valid": self.verification_valid,
            "verification_detail": self.verification_detail,
        }


@dataclass(frozen=True)
class SignatureIndex:
    """The stable display index of signatures in one signed document."""

    document_sha256: str
    """SHA-256 of the exact signed document bytes indexed."""

    root_tag: str
    """Clark-notation tag of the document root."""

    entries: tuple[SignatureSummary, ...]
    """Signature summaries in stable document order."""

    def __len__(self) -> int:
        return len(self.entries)

    def by_stable_id(self, stable_id: str) -> SignatureSummary | None:
        """Return the entry with the given :attr:`SignatureSummary.stable_id`, if any."""
        for entry in self.entries:
            if entry.stable_id == stable_id:
                return entry
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "document_sha256": self.document_sha256,
            "root_tag": self.root_tag,
            "signature_count": len(self.entries),
            "signatures": [entry.to_dict() for entry in self.entries],
        }


@dataclass(frozen=True)
class ReviewView:
    """The read-only signature review view: a deterministic, summary-only projection.

    Serialize with :meth:`to_json` for publication as ``review/review-view.json``.
    The view never contains raw signature values or private material.
    """

    document_object_id: str | None
    """Backend object id of the signed document this view projects."""

    document_sha256: str
    """SHA-256 of the projected signed document bytes."""

    root_tag: str
    """Clark-notation tag of the signed document root."""

    signatures: tuple[SignatureSummary, ...]
    """Stable signature index entries shown to reviewers."""

    generated_at: str | None = None
    """ISO-8601 UTC generation timestamp (injectable for reproducible builds)."""

    view_format: str = REVIEW_VIEW_FORMAT
    """View format identifier."""

    redacted_fields: tuple[str, ...] = ("signature_value", "signature_raw_bytes", "private_key_material")
    """Fields deliberately omitted from the read-only view."""

    @property
    def signature_count(self) -> int:
        return len(self.signatures)

    @property
    def all_verified(self) -> bool:
        """True when at least one signature is indexed and every entry verified at build time."""
        return bool(self.signatures) and all(entry.verification_valid is True for entry in self.signatures)

    def to_dict(self) -> dict[str, Any]:
        return {
            "view_format": self.view_format,
            "generated_at": self.generated_at,
            "document_object_id": self.document_object_id,
            "document_sha256": self.document_sha256,
            "root_tag": self.root_tag,
            "signature_count": self.signature_count,
            "all_verified": self.all_verified,
            "redacted_fields": list(self.redacted_fields),
            "signatures": [entry.to_dict() for entry in self.signatures],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the view to deterministic JSON text."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"

    def canonical_bytes(self) -> bytes:
        """Return canonical (key-sorted) JSON bytes suitable for hashing the view."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"

    def write(self, path: str | Path) -> Path:
        """Write the JSON view to ``path`` and return the path."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReviewView:
        signatures = tuple(
            SignatureSummary(
                index=item["index"],
                stable_id=item["stable_id"],
                signature_id=item.get("signature_id"),
                location_path=item["location_path"],
                signature_algorithm=item.get("signature_algorithm"),
                canonicalization_algorithm=item.get("canonicalization_algorithm"),
                signature_value_fingerprint=item.get("signature_value_fingerprint"),
                references=tuple(
                    ReferenceSummary(
                        index=ref["index"],
                        uri=ref["uri"],
                        digest_algorithm=ref.get("digest_algorithm"),
                        digest_value=ref.get("digest_value"),
                        transforms=tuple(ref.get("transforms", ())),
                    )
                    for ref in item.get("references", ())
                ),
                certificate=CertificateSummary(**item["certificate"]) if item.get("certificate") else None,
                verification_valid=item.get("verification_valid"),
                verification_detail=item.get("verification_detail"),
            )
            for item in data.get("signatures", ())
        )
        return cls(
            document_object_id=data.get("document_object_id"),
            document_sha256=data["document_sha256"],
            root_tag=data["root_tag"],
            signatures=signatures,
            generated_at=data.get("generated_at"),
            view_format=data.get("view_format", REVIEW_VIEW_FORMAT),
            redacted_fields=tuple(
                data.get("redacted_fields", ("signature_value", "signature_raw_bytes", "private_key_material"))
            ),
        )


@dataclass(frozen=True)
class PackageMember:
    """One file delivered inside a sealed package, pinned by hash and size."""

    path: str
    role: str
    sha256: str
    size: int
    source_object_id: str | None = None
    media_type: str = "application/octet-stream"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "role": self.role,
            "sha256": self.sha256,
            "size": self.size,
            "source_object_id": self.source_object_id,
            "media_type": self.media_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackageMember:
        return cls(
            path=data["path"],
            role=data["role"],
            sha256=data["sha256"],
            size=data["size"],
            source_object_id=data.get("source_object_id"),
            media_type=data.get("media_type", "application/octet-stream"),
        )


@dataclass(frozen=True)
class ReferenceAttribution:
    """Attribution of one XML signature reference to delivered bytes and a backend object."""

    signature_index: int
    signature_stable_id: str
    reference_index: int
    reference_uri: str
    resolution: str
    member_path: str
    target_object_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature_index": self.signature_index,
            "signature_stable_id": self.signature_stable_id,
            "reference_index": self.reference_index,
            "reference_uri": self.reference_uri,
            "resolution": self.resolution,
            "member_path": self.member_path,
            "target_object_id": self.target_object_id,
        }


@dataclass(frozen=True)
class SealManifest:
    """The machine-readable manifest of a sealed package."""

    seal_format: str
    seal_id: str
    created_at: str
    signed_document_member: str
    review_view_member: str
    review_xml_member: str
    trust_anchor_member: str
    verification_report_member: str
    members: tuple[PackageMember, ...]
    attributions: tuple[ReferenceAttribution, ...]
    signature_index: dict[str, Any]
    delivery: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seal_format": self.seal_format,
            "seal_id": self.seal_id,
            "created_at": self.created_at,
            "members": [member.to_dict() for member in self.members],
            "attributions": [attribution.to_dict() for attribution in self.attributions],
            "signature_index": self.signature_index,
            "delivery": self.delivery,
            "paths": {
                "signed_document": self.signed_document_member,
                "review_view": self.review_view_member,
                "review_xml": self.review_xml_member,
                "trust_anchor": self.trust_anchor_member,
                "verification_report": self.verification_report_member,
                "manifest": MANIFEST_NAME,
            },
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SealManifest:
        paths = data.get("paths", {})
        return cls(
            seal_format=data["seal_format"],
            seal_id=data["seal_id"],
            created_at=data["created_at"],
            signed_document_member=paths.get("signed_document", SIGNED_DOCUMENT_MEMBER),
            review_view_member=paths.get("review_view", REVIEW_VIEW_JSON_MEMBER),
            review_xml_member=paths.get("review_xml", REVIEW_VIEW_XML_MEMBER),
            trust_anchor_member=paths.get("trust_anchor", TRUST_ANCHOR_MEMBER),
            verification_report_member=paths.get("verification_report", VERIFICATION_REPORT_MEMBER),
            members=tuple(PackageMember.from_dict(item) for item in data.get("members", ())),
            attributions=tuple(
                ReferenceAttribution(
                    signature_index=item["signature_index"],
                    signature_stable_id=item["signature_stable_id"],
                    reference_index=item["reference_index"],
                    reference_uri=item["reference_uri"],
                    resolution=item["resolution"],
                    member_path=item["member_path"],
                    target_object_id=item.get("target_object_id"),
                )
                for item in data.get("attributions", ())
            ),
            signature_index=dict(data.get("signature_index", {})),
            delivery=dict(data.get("delivery", {})),
        )


@dataclass(frozen=True)
class MemberIntegrity:
    """Integrity result for one manifest member."""

    path: str
    role: str | None
    expected_sha256: str
    actual_sha256: str | None
    expected_size: int
    actual_size: int | None
    present: bool
    hash_match: bool
    size_match: bool

    @property
    def ok(self) -> bool:
        return self.present and self.hash_match and self.size_match

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SignatureRecheck:
    """Offline re-verification outcome for one indexed signature."""

    index: int
    stable_id: str
    present: bool
    verified: bool
    impact: CredentialImpact
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "stable_id": self.stable_id,
            "present": self.present,
            "verified": self.verified,
            "impact": self.impact.value,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ReviewRecheck:
    """Outcome of re-checking one review document (for example a mutated review view)."""

    label: str
    signature_count: int
    verified: bool
    impact: CredentialImpact
    detail: str
    stable_ids: tuple[str, ...] = ()
    signatures: tuple[SignatureRecheck, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "signature_count": self.signature_count,
            "verified": self.verified,
            "impact": self.impact.value,
            "detail": self.detail,
            "stable_ids": list(self.stable_ids),
            "signatures": [signature.to_dict() for signature in self.signatures],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"


@dataclass(frozen=True)
class SealVerificationReport:
    """Result of an offline integrity verification of a sealed package."""

    package_location: str
    package_format: str
    manifest_present: bool
    complete: bool
    valid: bool
    checked_at: str
    member_checks: tuple[MemberIntegrity, ...]
    missing_members: tuple[str, ...]
    hash_mismatches: tuple[str, ...]
    attribution_checks: tuple[dict[str, Any], ...]
    signature_checks: tuple[SignatureRecheck, ...]
    review_view_check: ReviewRecheck | None
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_location": self.package_location,
            "package_format": self.package_format,
            "checked_at": self.checked_at,
            "manifest_present": self.manifest_present,
            "delivery_complete": self.complete,
            "valid": self.valid,
            "missing_members": list(self.missing_members),
            "hash_mismatches": list(self.hash_mismatches),
            "member_checks": [member.to_dict() for member in self.member_checks],
            "attribution_checks": list(self.attribution_checks),
            "signature_checks": [signature.to_dict() for signature in self.signature_checks],
            "review_view_check": self.review_view_check.to_dict() if self.review_view_check is not None else None,
            "errors": list(self.errors),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"

    def write(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")
        return target


@dataclass
class SealedPackage:
    """An in-memory sealed package: manifest plus the bytes of every member file."""

    manifest: SealManifest
    files: dict[str, bytes]

    def write_directory(self, directory: str | Path) -> Path:
        """Write the package as a directory tree including ``manifest.json``."""
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True)
        for path, content in self.files.items():
            target = _safe_output_path(root, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        manifest_path = _safe_output_path(root, MANIFEST_NAME)
        manifest_path.write_text(self.manifest.to_json(), encoding="utf-8")
        return root

    def write_archive(self, archive_path: str | Path) -> Path:
        """Write the package as a deterministic ZIP archive including ``manifest.json``."""
        target = Path(archive_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(self.files):
                info = zipfile.ZipInfo(filename=path, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, self.files[path])
            manifest_info = zipfile.ZipInfo(filename=MANIFEST_NAME, date_time=(1980, 1, 1, 0, 0, 0))
            manifest_info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(manifest_info, self.manifest.to_json().encode("utf-8"))
        return target


def _safe_output_path(root: Path, relative_path: str) -> Path:
    parts = PurePosixPath(relative_path).parts
    if not parts or PurePosixPath(relative_path).is_absolute() or ".." in parts:
        raise CompliancePackageError(f"Unsafe package member path: {relative_path!r}")
    target = root.joinpath(*parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise CompliancePackageError(f"Package member path escapes package root: {relative_path!r}")
    return target


def _signature_elements(root: etree._Element) -> list[etree._Element]:
    return root.findall(".//ds:Signature", namespaces=namespaces)


def _extract_certificate(signature: etree._Element) -> CertificateSummary | None:
    certificate_text = signature.find("ds:KeyInfo/ds:X509Data/ds:X509Certificate", namespaces=namespaces)
    if certificate_text is None or not certificate_text.text:
        return None
    try:
        certificate = x509.load_pem_x509_certificate(add_pem_header(certificate_text.text.strip()))
    except (ValueError, TypeError):
        return None
    return CertificateSummary.from_certificate(certificate)


def extract_signature_summaries(document: str | bytes | etree._Element) -> tuple[SignatureSummary, ...]:
    """Extract stable, redacted :class:`SignatureSummary` records without verifying signatures."""
    root = _parse_root(document)
    summaries: list[SignatureSummary] = []
    for ordinal, signature in enumerate(_signature_elements(root), start=1):
        signature_id = signature.get("Id")
        stable_id = signature_id if signature_id else f"sig-{_canonical_element_fingerprint(signature)[:16]}"

        signed_info = signature.find("ds:SignedInfo", namespaces=namespaces)
        signature_algorithm = None
        c14n_algorithm = None
        if signed_info is not None:
            method = signed_info.find("ds:SignatureMethod", namespaces=namespaces)
            if method is not None:
                signature_algorithm = method.get("Algorithm")
            c14n_method = signed_info.find("ds:CanonicalizationMethod", namespaces=namespaces)
            if c14n_method is not None:
                c14n_algorithm = c14n_method.get("Algorithm")

        signature_value = signature.find("ds:SignatureValue", namespaces=namespaces)
        value_fingerprint = None
        if signature_value is not None and signature_value.text:
            try:
                raw_value = base64.b64decode("".join(signature_value.text.split()), validate=True)
            except (ValueError, base64.binascii.Error):
                raw_value = signature_value.text.encode("utf-8")
            value_fingerprint = _sha256_hex(raw_value)

        references: list[ReferenceSummary] = []
        if signed_info is not None:
            for ref_index, reference in enumerate(signed_info.findall("ds:Reference", namespaces=namespaces)):
                digest_method = reference.find("ds:DigestMethod", namespaces=namespaces)
                digest_value = reference.find("ds:DigestValue", namespaces=namespaces)
                transforms_node = reference.find("ds:Transforms", namespaces=namespaces)
                transforms: tuple[str, ...] = ()
                if transforms_node is not None:
                    transforms = tuple(
                        transform.get("Algorithm", "")
                        for transform in transforms_node.findall("ds:Transform", namespaces=namespaces)
                    )
                references.append(
                    ReferenceSummary(
                        index=ref_index,
                        uri=reference.get("URI", ""),
                        digest_algorithm=digest_method.get("Algorithm") if digest_method is not None else None,
                        digest_value=digest_value.text if digest_value is not None else None,
                        transforms=transforms,
                    )
                )

        summaries.append(
            SignatureSummary(
                index=ordinal,
                stable_id=stable_id,
                signature_id=signature_id,
                location_path=_element_path(signature),
                signature_algorithm=signature_algorithm,
                canonicalization_algorithm=c14n_algorithm,
                signature_value_fingerprint=value_fingerprint,
                references=tuple(references),
                certificate=_extract_certificate(signature),
                verification_valid=None,
                verification_detail=None,
            )
        )
    return tuple(summaries)


def _classify_verification_error(exc: Exception) -> CredentialImpact:
    if isinstance(exc, InvalidDigest):
        return CredentialImpact.DIGEST_MISMATCH
    if isinstance(exc, InvalidCertificate):
        return CredentialImpact.CERTIFICATE_INVALID
    if isinstance(exc, InvalidSignature):
        return CredentialImpact.SIGNATURE_INVALID
    if isinstance(exc, InvalidInput) and "Expected to find XML element Signature" in str(exc):
        return CredentialImpact.SIGNATURE_TAG_MISSING
    return CredentialImpact.VERIFICATION_FAILED


def _verify_indexed_signature(
    document: str | bytes | etree._Element,
    ordinal: int,
    *,
    trusted_cert: bytes | str | x509.Certificate | None,
    verification_time: datetime | None,
) -> tuple[bool, str, CredentialImpact]:
    root = _parse_root(document)
    signatures = _signature_elements(root)
    if ordinal < 1 or ordinal > len(signatures):
        return (
            False,
            f"Signature index {ordinal} is out of range (found {len(signatures)})",
            CredentialImpact.SIGNATURE_TAG_MISSING,
        )

    # Verify exactly this signature: isolate it by removing the other signature tags from a copy.
    for index, signature in enumerate(signatures):
        if index != ordinal - 1:
            parent = signature.getparent()
            if parent is not None:
                parent.remove(signature)

    isolated_bytes = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
    config = SignatureConfiguration(expect_references=False)
    if verification_time is not None:
        config = replace(config, verification_time=verification_time)
    verifier = XMLVerifier()
    verify_kwargs: dict[str, Any] = {"expect_config": config}
    if trusted_cert is not None:
        verify_kwargs["x509_cert"] = trusted_cert
    try:
        verifier.verify(isolated_bytes, **verify_kwargs)
    except SignXMLException as exc:
        impact = _classify_verification_error(exc)
        return False, f"{type(exc).__name__}: {exc}", impact
    except Exception as exc:  # pragma: no cover - defensive classifier for unexpected parser/crypto errors
        return False, f"{type(exc).__name__}: {exc}", CredentialImpact.VERIFICATION_FAILED
    return True, "SignXML verification succeeded offline", CredentialImpact.VERIFIED


def build_signature_index(
    document: str | bytes | etree._Element,
    *,
    trusted_cert: bytes | str | x509.Certificate | None = None,
    verification_time: datetime | None = None,
    verify: bool = True,
) -> SignatureIndex:
    """Build the stable signature index for a signed XML document.

    Entries are ordered by document order and keyed by the signature ``Id``
    (or a deterministic content fingerprint). When ``trusted_cert`` is given
    (or ``verify`` is true), each signature is re-verified with SignXML and the
    outcome is recorded on the summary.
    """
    document_bytes = _as_bytes(document)
    root = _parse_root(document_bytes)
    summaries = extract_signature_summaries(root)
    if verify:
        enriched: list[SignatureSummary] = []
        for summary in summaries:
            valid, detail, _impact = _verify_indexed_signature(
                root,
                summary.index,
                trusted_cert=trusted_cert,
                verification_time=verification_time,
            )
            enriched.append(replace(summary, verification_valid=valid, verification_detail=detail))
        summaries = tuple(enriched)
    return SignatureIndex(
        document_sha256=_sha256_hex(document_bytes),
        root_tag=root.tag if isinstance(root.tag, str) else str(root.tag),
        entries=summaries,
    )


def build_review_view(
    document: str | bytes | etree._Element,
    *,
    document_object_id: str | None = None,
    trusted_cert: bytes | str | x509.Certificate | None = None,
    verification_time: datetime | None = None,
    generated_at: str | None = None,
    verify: bool = True,
) -> ReviewView:
    """Build the read-only, summary-only :class:`ReviewView` for a signed document."""
    index = build_signature_index(
        document,
        trusted_cert=trusted_cert,
        verification_time=verification_time,
        verify=verify,
    )
    return ReviewView(
        document_object_id=document_object_id,
        document_sha256=index.document_sha256,
        root_tag=index.root_tag,
        signatures=index.entries,
        generated_at=generated_at or _utc_now_iso(),
    )


def build_attributions(
    signatures: Sequence[SignatureSummary],
    *,
    member_path: str,
    reference_object_map: Mapping[str, str] | None = None,
) -> tuple[ReferenceAttribution, ...]:
    """Attribute every signature reference to the delivered member and optional backend object id."""
    reference_object_map = reference_object_map or {}
    attributions: list[ReferenceAttribution] = []
    for signature in signatures:
        for reference in signature.references:
            uri = reference.uri
            if uri == "":
                resolution = "document-root"
            elif uri.startswith("#xpointer("):
                resolution = "xpointer"
            elif uri.startswith("#"):
                resolution = "id-reference"
            else:
                resolution = "external-uri"
            attributions.append(
                ReferenceAttribution(
                    signature_index=signature.index,
                    signature_stable_id=signature.stable_id,
                    reference_index=reference.index,
                    reference_uri=uri,
                    resolution=resolution,
                    member_path=member_path,
                    target_object_id=reference_object_map.get(uri),
                )
            )
    return tuple(attributions)


def _resolve_reference_exists(root: etree._Element, uri: str) -> bool:
    if uri == "":
        return True
    if not uri.startswith("#") or uri.startswith("#xpointer("):
        return False
    target_id = uri.lstrip("#")
    for id_attribute in ("Id", "ID", "id", "xml:id"):
        results = root.xpath(f"//*[@*[local-name() = '{id_attribute}']=$target]", target=target_id)
        if results:
            return True
    return False


class OfflineIntegrityChecker:
    """Offline integrity verification for review documents and sealed packages.

    The checker never performs network access: package members are checked by
    hash and SignXML verification uses the pinned certificate supplied to the
    checker or bundled in the package.
    """

    def __init__(
        self,
        *,
        trusted_cert: bytes | str | x509.Certificate | None = None,
        verification_time: datetime | None = None,
    ) -> None:
        self.trusted_cert = trusted_cert
        self.verification_time = verification_time

    def recheck_review_document(
        self,
        document: str | bytes | etree._Element,
        *,
        label: str = "review-view",
        trusted_cert: bytes | str | x509.Certificate | None = None,
        verification_time: datetime | None = None,
    ) -> ReviewRecheck:
        """Re-check one review document and classify the credential impact of any omission."""
        cert = trusted_cert if trusted_cert is not None else self.trusted_cert
        check_time = verification_time if verification_time is not None else self.verification_time
        try:
            root = _parse_root(document)
            summaries = extract_signature_summaries(root)
        except (etree.XMLSyntaxError, SignXMLException, ValueError) as exc:
            return ReviewRecheck(
                label=label,
                signature_count=0,
                verified=False,
                impact=CredentialImpact.MALFORMED_DOCUMENT,
                detail=f"{type(exc).__name__}: {exc}",
            )

        stable_ids = tuple(summary.stable_id for summary in summaries)
        if not summaries:
            return ReviewRecheck(
                label=label,
                signature_count=0,
                verified=False,
                impact=CredentialImpact.SIGNATURE_TAG_MISSING,
                detail="No ds:Signature element found: the verification credential (signature tag) was omitted.",
                stable_ids=(),
                signatures=(),
            )

        checks: list[SignatureRecheck] = []
        aggregate_impact = CredentialImpact.VERIFIED
        for summary in summaries:
            valid, detail, impact = _verify_indexed_signature(
                root,
                summary.index,
                trusted_cert=cert,
                verification_time=check_time,
            )
            checks.append(
                SignatureRecheck(
                    index=summary.index,
                    stable_id=summary.stable_id,
                    present=True,
                    verified=valid,
                    impact=impact if not valid else CredentialImpact.VERIFIED,
                    detail=detail,
                )
            )
            if not valid and aggregate_impact == CredentialImpact.VERIFIED:
                aggregate_impact = impact

        verified = all(check.verified for check in checks)
        if verified:
            detail = f"All {len(checks)} signature credential(s) verified offline; omitted non-signed tags do not affect verification."
        else:
            failed = next(check for check in checks if not check.verified)
            detail = f"Signature {failed.stable_id} failed: {failed.detail}"
        return ReviewRecheck(
            label=label,
            signature_count=len(summaries),
            verified=verified,
            impact=aggregate_impact,
            detail=detail,
            stable_ids=stable_ids,
            signatures=tuple(checks),
        )

    def verify_package(self, package: str | Path) -> SealVerificationReport:
        """Verify a sealed package directory or ZIP archive offline.

        Recomputes every member hash, checks delivery completeness and
        attribution resolution, and re-runs SignXML verification on the
        authoritative signed document and the published XML review view using
        the bundled trust anchor.
        """
        location = Path(package)
        package_format, manifest_data, read_member, package_errors = _open_package_source(location)
        checked_at = _utc_now_iso()
        errors = list(package_errors)

        if manifest_data is None:
            return SealVerificationReport(
                package_location=str(location),
                package_format=package_format,
                manifest_present=False,
                complete=False,
                valid=False,
                checked_at=checked_at,
                member_checks=(),
                missing_members=(),
                hash_mismatches=(),
                attribution_checks=(),
                signature_checks=(),
                review_view_check=None,
                errors=tuple(errors + [f"{MANIFEST_NAME} not found or unreadable"]),
            )

        try:
            manifest = SealManifest.from_dict(manifest_data)
        except (KeyError, TypeError, ValueError) as exc:
            return SealVerificationReport(
                package_location=str(location),
                package_format=package_format,
                manifest_present=True,
                complete=False,
                valid=False,
                checked_at=checked_at,
                member_checks=(),
                missing_members=(),
                hash_mismatches=(),
                attribution_checks=(),
                signature_checks=(),
                review_view_check=None,
                errors=tuple(errors + [f"Invalid manifest: {type(exc).__name__}: {exc}"]),
            )

        member_checks: list[MemberIntegrity] = []
        member_bytes: dict[str, bytes] = {}
        for member in manifest.members:
            actual = read_member(member.path)
            if actual is None:
                member_checks.append(
                    MemberIntegrity(
                        path=member.path,
                        role=member.role,
                        expected_sha256=member.sha256,
                        actual_sha256=None,
                        expected_size=member.size,
                        actual_size=None,
                        present=False,
                        hash_match=False,
                        size_match=False,
                    )
                )
                continue
            member_bytes[member.path] = actual
            actual_hash = _sha256_hex(actual)
            member_checks.append(
                MemberIntegrity(
                    path=member.path,
                    role=member.role,
                    expected_sha256=member.sha256,
                    actual_sha256=actual_hash,
                    expected_size=member.size,
                    actual_size=len(actual),
                    present=True,
                    hash_match=actual_hash == member.sha256,
                    size_match=len(actual) == member.size,
                )
            )

        missing_members = tuple(check.path for check in member_checks if not check.present)
        hash_mismatches = tuple(check.path for check in member_checks if check.present and not check.hash_match)
        complete = not missing_members and not hash_mismatches and all(check.size_match for check in member_checks)

        cert_bytes = member_bytes.get(manifest.trust_anchor_member)
        cert_for_checks: bytes | str | x509.Certificate | None = (
            cert_bytes if cert_bytes is not None else self.trusted_cert
        )

        attribution_checks: list[dict[str, Any]] = []
        signed_bytes = member_bytes.get(manifest.signed_document_member)
        signed_root: etree._Element | None = None
        if signed_bytes is not None:
            try:
                signed_root = _parse_root(signed_bytes)
            except (etree.XMLSyntaxError, SignXMLException, ValueError) as exc:
                errors.append(f"Signed document is unparseable: {type(exc).__name__}: {exc}")

        integrity_by_path = {check.path: check for check in member_checks}
        for attribution in manifest.attributions:
            integrity = integrity_by_path.get(attribution.member_path)
            resolves = False
            if signed_root is not None:
                try:
                    resolves = _resolve_reference_exists(signed_root, attribution.reference_uri)
                except etree.XPathError as exc:
                    errors.append(f"Reference resolution failed for {attribution.reference_uri}: {exc}")
            attribution_checks.append(
                {
                    **attribution.to_dict(),
                    "member_present": integrity is not None and integrity.present,
                    "member_hash_match": integrity is not None and integrity.hash_match,
                    "reference_resolves": resolves,
                }
            )

        signature_checks: tuple[SignatureRecheck, ...] = ()
        if signed_bytes is not None:
            signed_recheck = self.recheck_review_document(
                signed_bytes,
                label=manifest.signed_document_member,
                trusted_cert=cert_for_checks,
            )
            signature_checks = signed_recheck.signatures

        review_view_check: ReviewRecheck | None = None
        review_xml_bytes = member_bytes.get(manifest.review_xml_member)
        if review_xml_bytes is not None:
            review_view_check = self.recheck_review_document(
                review_xml_bytes,
                label=manifest.review_xml_member,
                trusted_cert=cert_for_checks,
            )

        attributions_ok = all(
            item["member_present"] and item["member_hash_match"] and item["reference_resolves"]
            for item in attribution_checks
        )
        signatures_ok = bool(signature_checks) and all(check.verified for check in signature_checks)
        review_ok = review_view_check is None or review_view_check.verified
        valid = complete and attributions_ok and signatures_ok and review_ok

        return SealVerificationReport(
            package_location=str(location),
            package_format=package_format,
            manifest_present=True,
            complete=complete,
            valid=valid,
            checked_at=checked_at,
            member_checks=tuple(member_checks),
            missing_members=missing_members,
            hash_mismatches=hash_mismatches,
            attribution_checks=tuple(attribution_checks),
            signature_checks=signature_checks,
            review_view_check=review_view_check,
            errors=tuple(errors),
        )


def _open_package_source(location: Path) -> tuple[str, dict[str, Any] | None, Any, list[str]]:
    """Open a package directory or ZIP and return (format, manifest data, member reader, errors)."""
    errors: list[str] = []
    if location.is_dir():
        root = location.resolve()
        manifest_path = root / MANIFEST_NAME
        manifest_data: dict[str, Any] | None = None
        if manifest_path.is_file():
            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"Cannot read {MANIFEST_NAME}: {type(exc).__name__}: {exc}")

        def read_directory_member(path: str) -> bytes | None:
            try:
                target = _safe_output_path(root, path)
            except CompliancePackageError:
                return None
            if not target.is_file():
                return None
            return target.read_bytes()

        return "directory", manifest_data, read_directory_member, errors

    if location.is_file() and zipfile.is_zipfile(location):
        try:
            with zipfile.ZipFile(location) as archive:
                zip_members = {name: archive.read(name) for name in archive.namelist()}
        except (OSError, zipfile.BadZipFile) as exc:
            return "zip", None, (lambda _path: None), [f"Cannot open ZIP package: {type(exc).__name__}: {exc}"]
        manifest_data = None
        if MANIFEST_NAME in zip_members:
            try:
                manifest_data = json.loads(zip_members[MANIFEST_NAME].decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                errors.append(f"Cannot read {MANIFEST_NAME}: {type(exc).__name__}: {exc}")

        def read_zip_member(path: str) -> bytes | None:
            if path in zip_members:
                return zip_members[path]
            normalized = path.lstrip("./").lstrip("/")
            return zip_members.get(normalized)

        return "zip", manifest_data, read_zip_member, errors

    return (
        "unknown",
        None,
        (lambda _path: None),
        [f"Package location is neither a directory nor a ZIP archive: {location}"],
    )


def verify_sealed_package(
    package: str | Path,
    *,
    trusted_cert: bytes | str | x509.Certificate | None = None,
    verification_time: datetime | None = None,
) -> SealVerificationReport:
    """Convenience wrapper around :class:`OfflineIntegrityChecker.verify_package`."""
    return OfflineIntegrityChecker(trusted_cert=trusted_cert, verification_time=verification_time).verify_package(
        package
    )


def recheck_review_document(
    document: str | bytes | etree._Element,
    *,
    trusted_cert: bytes | str | x509.Certificate | None = None,
    verification_time: datetime | None = None,
    label: str = "review-view",
) -> ReviewRecheck:
    """Convenience wrapper around :meth:`OfflineIntegrityChecker.recheck_review_document`."""
    return OfflineIntegrityChecker(
        trusted_cert=trusted_cert, verification_time=verification_time
    ).recheck_review_document(document, label=label)


class CompliancePublisher:
    """Build the read-only review view and the machine-verifiable sealed package.

    The publisher reads authoritative objects from a :class:`ComplianceBackend`
    and does not mutate them. The signed document is expected to be an existing
    SignXML result (produced by :class:`signxml.XMLSigner`); this class adds the
    summary view, stable index, hash-pinned manifest, attribution and offline
    verification report around it.
    """

    def __init__(
        self,
        backend: ComplianceBackend,
        *,
        trusted_cert: bytes | str | x509.Certificate,
        created_at: str | None = None,
        verification_time: datetime | None = None,
    ) -> None:
        self.backend = backend
        self.certificate_pem = _coerce_cert_pem(trusted_cert)
        self.certificate_summary = CertificateSummary.from_certificate(_load_certificate(self.certificate_pem))
        self.created_at = created_at or _utc_now_iso()
        self.verification_time = verification_time

    def publish(
        self,
        signed_object_id: str,
        *,
        reference_object_map: Mapping[str, str] | None = None,
        include_backend_copies: bool = True,
    ) -> SealedPackage:
        """Publish the review view and sealed package for the signed backend object ``signed_object_id``."""
        try:
            signed_object = self.backend.get(signed_object_id)
        except KeyError as exc:
            raise CompliancePackageError(f"Unknown signed backend object id: {signed_object_id}") from exc
        signed_bytes = signed_object.content

        view = build_review_view(
            signed_bytes,
            document_object_id=signed_object_id,
            trusted_cert=self.certificate_pem,
            verification_time=self.verification_time,
            generated_at=self.created_at,
        )
        index = SignatureIndex(
            document_sha256=view.document_sha256,
            root_tag=view.root_tag,
            entries=view.signatures,
        )

        files: dict[str, bytes] = {}
        members: list[PackageMember] = []

        def add_member(
            path: str,
            role: str,
            content: bytes,
            *,
            source_object_id: str | None = None,
            media_type: str = "application/octet-stream",
        ) -> PackageMember:
            if path in files:
                raise CompliancePackageError(f"Duplicate package member path: {path}")
            member = PackageMember(
                path=path,
                role=role,
                sha256=_sha256_hex(content),
                size=len(content),
                source_object_id=source_object_id,
                media_type=media_type,
            )
            files[path] = content
            members.append(member)
            return member

        add_member(
            REVIEW_VIEW_JSON_MEMBER,
            "read-only-signature-review-view",
            view.to_json().encode("utf-8"),
            source_object_id=signed_object_id,
            media_type="application/json",
        )
        add_member(
            REVIEW_VIEW_XML_MEMBER,
            "read-only-review-xml",
            signed_bytes,
            source_object_id=signed_object_id,
            media_type=signed_object.media_type,
        )
        add_member(
            SIGNED_DOCUMENT_MEMBER,
            "authoritative-signxml-signed-document",
            signed_bytes,
            source_object_id=signed_object_id,
            media_type=signed_object.media_type,
        )
        add_member(
            TRUST_ANCHOR_MEMBER,
            "offline-verification-trust-anchor",
            self.certificate_pem,
            media_type="application/x-pem-file",
        )

        report = {
            "report_format": "signxml-offline-verification-report/1",
            "generated_at": self.created_at,
            "document_object_id": signed_object_id,
            "document_sha256": view.document_sha256,
            "signature_count": view.signature_count,
            "all_verified": view.all_verified,
            "trust_anchor": self.certificate_summary.to_dict(),
            "signatures": [entry.to_dict() for entry in view.signatures],
        }
        add_member(
            VERIFICATION_REPORT_MEMBER,
            "signxml-verification-result",
            (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
            source_object_id=signed_object_id,
            media_type="application/json",
        )

        reference_object_map = reference_object_map or {}
        if include_backend_copies:
            for reference_uri, target_object_id in reference_object_map.items():
                try:
                    backend_object = self.backend.get(target_object_id)
                except KeyError as exc:
                    raise CompliancePackageError(
                        f"Attributed backend object {target_object_id!r} for reference {reference_uri!r} is not registered"
                    ) from exc
                member_path = f"backend/objects/{_slug(target_object_id)}{_media_suffix(backend_object.media_type)}"
                add_member(
                    member_path,
                    "backend-original-object-copy",
                    backend_object.content,
                    source_object_id=target_object_id,
                    media_type=backend_object.media_type,
                )

        attributions = build_attributions(
            view.signatures,
            member_path=SIGNED_DOCUMENT_MEMBER,
            reference_object_map=reference_object_map,
        )

        seal_id_material = json.dumps(
            {
                "document_sha256": view.document_sha256,
                "certificate_fingerprint": self.certificate_summary.fingerprint_sha256,
                "index": index.to_dict(),
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        seal_id = f"seal-{_sha256_hex(seal_id_material)[:16]}"

        manifest = SealManifest(
            seal_format=SEAL_FORMAT,
            seal_id=seal_id,
            created_at=self.created_at,
            signed_document_member=SIGNED_DOCUMENT_MEMBER,
            review_view_member=REVIEW_VIEW_JSON_MEMBER,
            review_xml_member=REVIEW_VIEW_XML_MEMBER,
            trust_anchor_member=TRUST_ANCHOR_MEMBER,
            verification_report_member=VERIFICATION_REPORT_MEMBER,
            members=tuple(members),
            attributions=attributions,
            signature_index=index.to_dict(),
            delivery={
                "declared_complete": True,
                "expected_member_count": len(members),
                "manifest": MANIFEST_NAME,
                "note": "All declared members were written and hash-pinned at sealing time.",
            },
        )
        return SealedPackage(manifest=manifest, files=files)


def publish_compliance_release(
    backend: ComplianceBackend,
    signed_object_id: str,
    trusted_cert: bytes | str | x509.Certificate,
    output_directory: str | Path,
    *,
    reference_object_map: Mapping[str, str] | None = None,
    created_at: str | None = None,
    archive_path: str | Path | None = None,
) -> SealedPackage:
    """Build a compliance release and write it to ``output_directory`` (and optional ZIP archive)."""
    publisher = CompliancePublisher(backend, trusted_cert=trusted_cert, created_at=created_at)
    package = publisher.publish(signed_object_id, reference_object_map=reference_object_map)
    package.write_directory(output_directory)
    if archive_path is not None:
        package.write_archive(archive_path)
    return package


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m signxml.compliance",
        description="Publish and offline-verify SignXML compliance review views and sealed packages.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    publish_parser = subparsers.add_parser("publish", help="Build a review view and sealed package.")
    publish_parser.add_argument("--signed", required=True, help="Path to the existing SignXML-signed XML document.")
    publish_parser.add_argument("--cert", required=True, help="Path to the trusted signer certificate PEM.")
    publish_parser.add_argument("--out", required=True, help="Output directory for the sealed package.")
    publish_parser.add_argument(
        "--object-id", default="signed-document", help="Backend object id for the signed document."
    )
    publish_parser.add_argument("--created-at", default=None, help="Fixed ISO-8601 timestamp (reproducible builds).")
    publish_parser.add_argument("--zip", default=None, help="Optional path for a deterministic ZIP archive.")

    verify_parser = subparsers.add_parser("verify", help="Offline-verify a package directory or ZIP archive.")
    verify_parser.add_argument("--package", required=True, help="Package directory or .zip archive.")

    recheck_parser = subparsers.add_parser(
        "recheck", help="Re-check a review XML document against a trusted certificate."
    )
    recheck_parser.add_argument("--document", required=True, help="Path to the review XML document to re-check.")
    recheck_parser.add_argument("--cert", default=None, help="Path to the trusted signer certificate PEM.")
    recheck_parser.add_argument("--label", default="review-view", help="Label for the recheck report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point for the compliance tool."""
    args = _build_cli_parser().parse_args(argv)

    if args.command == "publish":
        signed_bytes = Path(args.signed).read_bytes()
        cert_pem = Path(args.cert).read_bytes()
        backend = ComplianceBackend({args.object_id: signed_bytes})
        package = publish_compliance_release(
            backend,
            args.object_id,
            cert_pem,
            args.out,
            created_at=args.created_at,
            archive_path=args.zip,
        )
        print(
            json.dumps(
                {
                    "command": "publish",
                    "package_directory": str(Path(args.out)),
                    "seal_id": package.manifest.seal_id,
                    "member_count": len(package.manifest.members),
                    "archive": str(args.zip) if args.zip else None,
                },
                indent=2,
            )
        )
        return 0

    if args.command == "verify":
        report = verify_sealed_package(args.package)
        print(report.to_json(), end="")
        return 0 if report.valid else 2

    if args.command == "recheck":
        document = Path(args.document).read_bytes()
        cert = Path(args.cert).read_bytes() if args.cert else None
        result = recheck_review_document(document, trusted_cert=cert, label=args.label)
        print(result.to_json(), end="")
        return 0 if result.verified else 3

    return 1


if __name__ == "__main__":
    sys.exit(main())
