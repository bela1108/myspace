"""Forensic receipt layer wrapping msoffcrypto-tool decryptions.

Archival scenario: an old case record only says "document decryptable", yet
the decrypted output that was supposedly handed over cannot be located.  This
module wraps a decryption run in a *forensic receipt* that keeps three-party
provenance for every claim it makes:

1. ``container_observation`` -- a strictly read-only observation of the
   encrypted container (kind, size, SHA-256, format/encryption facts).  The
   container is only read; it is never modified, truncated, or closed by
   this layer, and a stream's position is restored.
2. ``authorized_verification`` -- the outcome of verifying the supplied key
   against the container.  Callers must explicitly attest authorization.
3. ``output_delivery`` -- the exact plaintext byte ranges that were actually
   handed over, with a per-range digest for later re-checking.

When a complete copy of the plaintext was not delivered, the receipt states
which ranges are missing and which ranges remain re-examinable (they can be
re-derived from the retained container and the authorized key).  The receipt
deliberately exposes no single "success" flag: consumers must inspect
``output_delivery.complete_copy_delivered`` and the range lists, so a missing
output can never be hidden behind one line of "success".

Examples:
    >>> plaintext, receipt = decrypt_with_receipt(
    ...     "tests/inputs/example_password.docx", password="Password1234_", authorized=True)
    >>> d = receipt.to_dict()
    >>> d["container_observation"]["kind"]
    'file'
    >>> d["authorized_verification"]["verified"]
    True
    >>> d["output_delivery"]["complete_copy_delivered"]
    True
    >>> d["output_delivery"]["delivered_ranges"] == [[0, len(plaintext)]]
    True

    A partial handover is reported as ranges, never as "success":

    >>> _, partial = decrypt_with_receipt(
    ...     "tests/inputs/example_password.docx", password="Password1234_", authorized=True,
    ...     handover_ranges=[(0, 64)])
    >>> od = partial.to_dict()["output_delivery"]
    >>> od["complete_copy_delivered"]
    False
    >>> od["delivered_ranges"]
    [[0, 64]]
    >>> od["re_examinable_ranges"] == od["missing_ranges"]
    True
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from dataclasses import dataclass

import msoffcrypto
from msoffcrypto import exceptions

__all__ = [
    "ForensicError",
    "ContainerObservation",
    "VerificationResult",
    "OutputDelivery",
    "ForensicReceipt",
    "decrypt_with_receipt",
    "parse_ranges",
]

#: Provenance tags identifying which party each receipt section stems from.
PROVENANCE_CONTAINER = "container_observation"
PROVENANCE_VERIFICATION = "authorized_verification"
PROVENANCE_OUTPUT = "output_delivery"


class ForensicError(Exception):
    """Raised when a forensic receipt cannot be produced as requested."""

    pass


def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _tool_version():
    try:
        from importlib import metadata

        return metadata.version("msoffcrypto-tool")
    except Exception:
        return None


def _normalize_ranges(ranges, total):
    """Validate and merge half-open [start, end) ranges against a total size."""
    normalized = []
    for start, end in ranges:
        start, end = int(start), int(end)
        if start < 0 or end > total or start >= end:
            raise ForensicError("invalid handover range ({}, {}) for output of {} bytes".format(start, end, total))
        normalized.append((start, end))
    normalized.sort()
    merged = []
    for start, end in normalized:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def _subtract_ranges(total, delivered):
    """Return the ranges of [0, total) not covered by sorted merged *delivered*."""
    missing = []
    cursor = 0
    for start, end in delivered:
        if cursor < start:
            missing.append([cursor, start])
        cursor = max(cursor, end)
    if cursor < total:
        missing.append([cursor, total])
    return missing


def _read_container(source):
    """Read *source* completely without mutating or closing it.

    Returns ``(data, kind, name)`` where kind is "file" (path given),
    "memory" (in-memory stand-in), or "stream" (any other file-like, whose
    position is restored afterwards).
    """
    if isinstance(source, (str, os.PathLike)):
        path = os.fspath(source)
        with open(path, "rb") as f:
            return f.read(), "file", path
    name = getattr(source, "name", None)
    if isinstance(source, io.BytesIO):
        # getvalue() does not move the stream position: truly read-only.
        return source.getvalue(), "memory", name
    position = source.tell()
    try:
        source.seek(0)
        data = source.read()
    finally:
        source.seek(position)
    return data, "stream", name


@dataclass
class ContainerObservation:
    """Read-only facts about the encrypted container (provenance: observer)."""

    kind: str
    size: int
    sha256: str
    name: str | None = None
    format: str | None = None
    is_encrypted: bool | None = None
    key_types: tuple = ()
    provenance: str = PROVENANCE_CONTAINER

    def to_dict(self):
        return {
            "provenance": self.provenance,
            "kind": self.kind,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "format": self.format,
            "is_encrypted": self.is_encrypted,
            "key_types": list(self.key_types),
            "access": "read-only",
        }


@dataclass
class VerificationResult:
    """Outcome of the authorized key verification (provenance: verifier)."""

    authorized: bool
    verified: bool
    detail: str
    provenance: str = PROVENANCE_VERIFICATION

    def to_dict(self):
        return {
            "provenance": self.provenance,
            "authorized": self.authorized,
            "verified": self.verified,
            "detail": self.detail,
        }


@dataclass
class OutputDelivery:
    """Which plaintext byte ranges were handed over (provenance: deliverer)."""

    total_size: int
    plaintext_sha256: str
    delivered_ranges: list
    range_hashes: list
    provenance: str = PROVENANCE_OUTPUT

    @classmethod
    def from_plaintext(cls, plaintext, handover_ranges=None):
        total = len(plaintext)
        if handover_ranges is None:
            merged = [[0, total]] if total else []
        else:
            merged = _normalize_ranges(handover_ranges, total)
        range_hashes = [{"range": [start, end], "sha256": _sha256_hex(plaintext[start:end])} for start, end in merged]
        return cls(total, _sha256_hex(plaintext), merged, range_hashes)

    @property
    def delivered_size(self):
        return sum(end - start for start, end in self.delivered_ranges)

    @property
    def missing_ranges(self):
        return _subtract_ranges(self.total_size, self.delivered_ranges)

    @property
    def complete_copy_delivered(self):
        return not self.missing_ranges

    def to_dict(self, container_sha256=None):
        missing = self.missing_ranges
        return {
            "provenance": self.provenance,
            "total_size": self.total_size,
            "plaintext_sha256": self.plaintext_sha256,
            "complete_copy_delivered": self.complete_copy_delivered,
            "delivered_ranges": [list(r) for r in self.delivered_ranges],
            "delivered_size": self.delivered_size,
            "range_hashes": self.range_hashes,
            "missing_ranges": missing,
            "re_examinable_ranges": missing,
            "re_examination_method": (
                "re-run msoffcrypto-tool decryption on container sha256={} "
                "with the authorized key recorded under authorized_verification".format(container_sha256)
            )
            if missing
            else None,
        }


@dataclass
class ForensicReceipt:
    """A decryption receipt with three-party provenance and no bare "success"."""

    container: ContainerObservation
    verification: VerificationResult
    output: OutputDelivery | None

    def findings(self):
        notes = []
        container = self.container
        notes.append(
            "container observed read-only: kind={} size={} sha256={}".format(container.kind, container.size, container.sha256)
        )
        if self.verification.verified:
            notes.append("authorized key verification succeeded")
        else:
            notes.append("AUTHORIZED KEY VERIFICATION FAILED: {}".format(self.verification.detail))
        if self.output is None:
            notes.append("no plaintext output produced; nothing was handed over")
        elif self.output.complete_copy_delivered:
            notes.append(
                "complete plaintext copy delivered: {} bytes in range [0, {})".format(
                    self.output.total_size, self.output.total_size
                )
            )
        else:
            notes.append(
                "INCOMPLETE HANDOVER: delivered {} of {} plaintext bytes; missing ranges {}; "
                "those ranges remain re-examinable by re-decrypting container sha256={} with the authorized key".format(
                    self.output.delivered_size, self.output.total_size, self.output.missing_ranges, container.sha256
                )
            )
        return notes

    def to_dict(self):
        return {
            "receipt_type": "msoffcrypto-forensic-receipt",
            "receipt_version": 1,
            "tool": {"name": "msoffcrypto-tool", "version": _tool_version()},
            "container_observation": self.container.to_dict(),
            "authorized_verification": self.verification.to_dict(),
            "output_delivery": self.output.to_dict(self.container.sha256) if self.output else None,
            "findings": self.findings(),
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def write_json(self, path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.to_json())
            f.write("\n")


def parse_ranges(text):
    """Parse a range spec like "0:1024,4096:8192" into [(0, 1024), (4096, 8192)]."""
    ranges = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        start_text, sep, end_text = part.partition(":")
        if not sep:
            raise ForensicError("invalid range {!r}: expected start:end".format(part))
        try:
            ranges.append((int(start_text), int(end_text)))
        except ValueError:
            raise ForensicError("invalid range {!r}: expected integer start:end".format(part))
    if not ranges:
        raise ForensicError("no ranges parsed from {!r}".format(text))
    return ranges


def decrypt_with_receipt(source, *, password=None, secret_key=None, authorized=False, handover_ranges=None):
    """Decrypt *source* and return ``(plaintext, ForensicReceipt)``.

    Args:
        source: Path of the container, an in-memory stand-in
            (:obj:`io.BytesIO`), or any binary stream.  It is only read.
        password: Password for key derivation (authorized use required).
        secret_key: Intermediate secret key, as an alternative to *password*.
        authorized: Must be True to attest that key use is authorized;
            otherwise :obj:`ForensicError` is raised.
        handover_ranges: Plaintext [start, end) ranges actually handed over.
            None (default) means the complete output was delivered.

    Returns:
        ``(plaintext, receipt)`` on successful verification, or
        ``(None, receipt)`` when key verification failed -- the failure is
        recorded in the receipt instead of being raised away.
    """
    if not authorized:
        raise ForensicError("explicit authorization is required: pass authorized=True to attest that key use is authorized")

    data, kind, name = _read_container(source)
    observation = ContainerObservation(kind=kind, size=len(data), sha256=_sha256_hex(data), name=name)

    probe = msoffcrypto.OfficeFile(io.BytesIO(data))
    observation.format = type(probe).__name__
    observation.is_encrypted = bool(probe.is_encrypted())
    observation.key_types = tuple(probe.keyTypes)

    office_file = msoffcrypto.OfficeFile(io.BytesIO(data))
    try:
        office_file.load_key(password=password, secret_key=secret_key, verify_password=True)
    except exceptions.InvalidKeyError as exc:
        verification = VerificationResult(authorized=True, verified=False, detail=str(exc) or type(exc).__name__)
        return None, ForensicReceipt(observation, verification, None)
    verification = VerificationResult(authorized=True, verified=True, detail="key verified against the container")

    buffer = io.BytesIO()
    office_file.decrypt(buffer)
    plaintext = buffer.getvalue()
    delivery = OutputDelivery.from_plaintext(plaintext, handover_ranges)
    return plaintext, ForensicReceipt(observation, verification, delivery)
