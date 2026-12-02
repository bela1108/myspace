# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  evidence.py

<Purpose>
  Build an offline, three-state evidence ledger from one or more copies of
  the same in-toto link metadata.

  The ledger deliberately separates three things that are often conflated in
  CI postmortems:

  * an exit declaration, i.e. the 'byproducts["return-value"]' claim,
  * the signable content, i.e. the exact bytes covered by a signature, and
  * confirmed evidence, i.e. signatures and artifact digest claims that were
    checked against an explicitly supplied verifier set.

  Every record has one of the states 'confirmed', 'refuted' or 'unknown'.
  Unknown records carry a JSON path that identifies the gap, so that a stale
  link missing 'byproducts' does not erase conclusions that can still be
  established from its artifacts or signature.

  The module works entirely offline. Artifact bytes are never read; artifact
  evidence means that signed digest *claims* agree across copies.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import attr
import securesystemslib._gpg.functions
import securesystemslib.formats
from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.signer import Key, Signature

from in_toto.exceptions import SignatureVerificationError
from in_toto.models._signer import load_public_key_from_file
from in_toto.models.layout import Layout
from in_toto.models.link import Link
from in_toto.models.metadata import Envelope, Metablock, Metadata

SCHEMA = "in-toto-evidence-ledger/v1"

CONFIRMED = "confirmed"
REFUTED = "refuted"
UNKNOWN = "unknown"
STATES = (CONFIRMED, REFUTED, UNKNOWN)

DEFAULT_EXPORT_FIELDS = (
    "link_name",
    "exit_declaration",
    "signable_content",
    "confirmed_evidence",
    "gaps",
)

_MISSING = object()


def _sha256(data: bytes | None) -> str | None:
    """Return the hexadecimal SHA-256 digest of *data*, or None."""
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    """Return a stable JSON representation used for comparing values."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _state_for_items(states: Iterable[str]) -> str:
    """Aggregate record states: any refutation wins, then confirmation."""
    states = list(states)
    if REFUTED in states:
        return REFUTED
    if CONFIRMED in states:
        return CONFIRMED
    return UNKNOWN


def _worst_state(states: Iterable[str]) -> str:
    """Aggregate record states conservatively: unknown before confirmed."""
    states = list(states)
    if REFUTED in states:
        return REFUTED
    if UNKNOWN in states:
        return UNKNOWN
    if CONFIRMED in states:
        return CONFIRMED
    return UNKNOWN


def _clean_paths(paths: Iterable[str | None]) -> list[str]:
    """Return sorted, unique, non-empty gap paths."""
    return sorted({path for path in paths if path})


@dataclass
class SignatureEvidence:
    """Result of checking one signature against the supplied verifiers."""

    keyid: str
    source: str
    state: str
    authorized: bool | None
    detail: str = ""
    gaps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation."""
        return {
            "kind": "signature",
            "subject": self.keyid,
            "source": self.source,
            "state": self.state,
            "authorized": self.authorized,
            "detail": self.detail,
            "gaps": _clean_paths(self.gaps),
        }


@dataclass
class LinkCopy:
    """Normalized view of one link metadata file.

    'payload' keeps the payload as it appeared on disk, including missing
    fields, so gap paths stay meaningful. 'link' is a best-effort Link model
    used only for observation, never as proof.
    """

    source: str
    format: str
    path_prefix: str
    payload: dict[str, Any] | None
    link: Link | None
    metadata: Metadata | None
    signable_bytes: bytes | None
    signable_scope: str
    payload_bytes: bytes | None = None
    raw_signatures: list[dict[str, Any]] = field(default_factory=list)
    parse_error: str | None = None
    signatures: list[SignatureEvidence] = field(default_factory=list)
    signature_state: str = UNKNOWN

    def exit_value(self) -> Any:
        """Return byproducts["return-value"] or the missing sentinel."""
        if not isinstance(self.payload, dict):
            return _MISSING
        byproducts = self.payload.get("byproducts")
        if not isinstance(byproducts, dict):
            return _MISSING
        if "return-value" not in byproducts:
            return _MISSING
        return byproducts["return-value"]

    def exit_gap(self) -> str | None:
        """Return the exact JSON location where an exit claim is missing."""
        prefix = f"{self.path_prefix}." if self.path_prefix else ""
        if not isinstance(self.payload, dict):
            return self.path_prefix or "payload"
        byproducts = self.payload.get("byproducts")
        if not isinstance(byproducts, dict):
            return f"{prefix}byproducts"
        if "return-value" not in byproducts:
            return f"{prefix}byproducts.return-value"
        return None

    def signature_gaps(self) -> list[str]:
        """Return the locations where signature evidence is missing."""
        gaps = [gap for sig in self.signatures for gap in sig.gaps]
        if not self.raw_signatures:
            gaps.append("signatures")
        if not gaps:
            gaps.append("signatures")
        return _clean_paths(gaps)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation."""
        payload = self.payload if isinstance(self.payload, dict) else {}
        byproducts = payload.get("byproducts")
        exit_value = self.exit_value()
        signature_gaps = (
            [gap for sig in self.signatures for gap in sig.gaps]
            if self.raw_signatures
            else ["signatures"]
        )
        return {
            "source": self.source,
            "format": self.format,
            "step_name": payload.get("name"),
            "signable_scope": self.signable_scope,
            "signable_sha256": _sha256(self.signable_bytes),
            "payload_sha256": _sha256(self.payload_bytes),
            "payload_fields": sorted(payload),
            "byproducts_keys": (
                sorted(byproducts) if isinstance(byproducts, dict) else []
            ),
            "exit": {
                "value": None if exit_value is _MISSING else exit_value,
                "gap": self.exit_gap(),
            },
            "signature_state": self.signature_state,
            "signatures": [sig.to_dict() for sig in self.signatures],
            "gaps": _clean_paths([self.exit_gap()] + signature_gaps),
            "parse_error": self.parse_error,
        }


@dataclass
class VerifierSet:
    """Public keys and, optionally, the subset authorized to sign a link."""

    keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    authorized: set[str] | None = None
    source: str = "verifiers"

    def verification_key_for(self, keyid: str | None) -> dict[str, Any] | None:
        """Find the key or parent key that can verify *keyid*."""
        if keyid is None:
            return None
        if keyid in self.keys:
            return self.keys[keyid]
        for key in self.keys.values():
            if keyid in key.get("subkeys", {}):
                return key
        return None

    def is_authorized(self, keyid: str | None) -> bool:
        """Return whether *keyid* is in the authorized set."""
        if keyid is None:
            return False
        if self.authorized is None:
            return True
        if keyid in self.authorized:
            return True
        for authorized_keyid in self.authorized:
            key = self.keys.get(authorized_keyid)
            if key and keyid in key.get("subkeys", {}):
                return True
        return False


@dataclass
class EvidenceRecord:
    """One three-state entry in the evidence ledger."""

    kind: str
    subject: str
    state: str
    value: Any = None
    detail: str = ""
    gaps: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError(f"invalid evidence state: {self.state}")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation."""
        return {
            "kind": self.kind,
            "subject": self.subject,
            "state": self.state,
            "value": self.value,
            "detail": self.detail,
            "gaps": _clean_paths(self.gaps),
            "sources": sorted(set(self.sources)),
        }


@dataclass
class EvidenceLedger:
    """Offline three-state ledger for copies of one link."""

    link_name: str | None
    copies: list[LinkCopy]
    exit_declaration: EvidenceRecord
    signable_content: EvidenceRecord
    confirmed_evidence: dict[str, Any]
    records: list[EvidenceRecord]
    gaps: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable ledger."""
        record_states = {
            state: sum(record.state == state for record in self.records)
            for state in STATES
        }
        return {
            "schema": SCHEMA,
            "link_name": self.link_name,
            "summary": {
                "exit_declaration": self.exit_declaration.state,
                "signable_content": self.signable_content.state,
                "confirmed_evidence": self.confirmed_evidence["state"],
                "records": record_states,
            },
            "copies": [copy.to_dict() for copy in self.copies],
            "exit_declaration": self.exit_declaration.to_dict(),
            "signable_content": self.signable_content.to_dict(),
            "confirmed_evidence": self.confirmed_evidence,
            "records": [record.to_dict() for record in self.records],
            "gaps": _clean_paths(self.gaps),
        }

    def export(
        self,
        fields: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Project the ledger onto fields needed by a downstream reviewer.

        'fields' accepts dotted paths, e.g. 'exit_declaration.state'.
        Passing a comma-separated string is also supported.
        """
        return export_ledger(self, fields)

    def to_json(self, indent: int | None = 2) -> str:
        """Return the ledger as a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def dump(
        self,
        path: str | os.PathLike[str],
        fields: Sequence[str] | str | None = None,
    ) -> None:
        """Write the ledger, or a field projection of it, to *path*."""
        data = self.to_dict() if fields is None else self.export(fields)
        with open(path, "w", encoding="utf8") as file_object:
            json.dump(data, file_object, indent=2, sort_keys=True)
            file_object.write("\n")


def _load_json(path: str | os.PathLike[str]) -> Any:
    with open(path, encoding="utf8") as file_object:
        return json.load(file_object)


def _metadata_payload(metadata: Metadata) -> dict[str, Any]:
    """Return the payload dictionary without losing unknown template fields."""
    return attr.asdict(metadata.get_payload())


def _raw_signatures(metadata: Metadata) -> list[dict[str, Any]]:
    if isinstance(metadata, Metablock):
        return [deepcopy(signature) for signature in metadata.signatures]

    signatures = metadata.signatures.values()  # type: ignore[attr-defined]
    return [signature.to_dict() for signature in signatures]


def _copy_from_metadata(source: str, metadata: Metadata) -> LinkCopy:
    payload = _metadata_payload(metadata)
    signatures = _raw_signatures(metadata)

    if isinstance(metadata, Metablock):
        fmt = "metablock"
        prefix = "signed"
        signable_bytes = metadata.get_payload().signable_bytes
        signable_scope = "signed.canonical-json"
    else:
        fmt = "envelope"
        prefix = "payload"
        signable_bytes = metadata.pae()  # type: ignore[attr-defined]
        signable_scope = "dsse.pae"

    payload_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    link = None if isinstance(metadata, Envelope) else metadata.get_payload()
    if link is not None and not isinstance(link, Link):
        link = None

    return LinkCopy(
        source=source,
        format=fmt,
        path_prefix=prefix,
        payload=payload,
        link=link,
        metadata=metadata,
        signable_bytes=signable_bytes,
        signable_scope=signable_scope,
        payload_bytes=payload_bytes,
        raw_signatures=signatures,
    )


def _decode_envelope_payload(
    data: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bytes | None, str | None]:
    payload_b64 = data.get("payload")
    if not isinstance(payload_b64, str):
        return None, None, "envelope payload is not a string"

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, None, f"envelope payload is not valid JSON: {exc}"

    if not isinstance(payload, dict):
        return None, payload_bytes, "envelope payload is not an object"
    return payload, payload_bytes, None


def _copy_from_dict(source: str, data: Mapping[str, Any]) -> LinkCopy:
    data = deepcopy(dict(data))
    fmt = "link"
    prefix = ""
    payload: dict[str, Any] | None = None
    payload_bytes: bytes | None = None
    metadata: Metadata | None = None
    parse_error: str | None = None

    if "signed" in data:
        fmt = "metablock"
        prefix = "signed"
        signed = data.get("signed")
        if isinstance(signed, dict):
            payload = signed
        else:
            parse_error = "signed is not an object"
        try:
            metadata = Metadata.from_dict(data)
        except Exception as exc:  # noqa: BLE001
            parse_error = parse_error or f"metadata could not be loaded: {exc}"

    elif "payload" in data:
        fmt = "envelope"
        prefix = "payload"
        payload, payload_bytes, parse_error = _decode_envelope_payload(data)
        try:
            metadata = Envelope.from_dict(data)
        except Exception as exc:  # noqa: BLE001
            parse_error = parse_error or f"envelope could not be loaded: {exc}"

    else:
        payload = data

    link: Link | None = None
    if isinstance(payload, dict):
        payload_type = payload.get("_type")
        if payload_type not in (None, "link"):
            parse_error = parse_error or (
                f"payload is not a link (got _type={payload_type!r})"
            )
        else:
            link_data = dict(payload)
            link_data.setdefault("_type", "link")
            try:
                link = Link.read(link_data)
            except Exception as exc:  # noqa: BLE001
                parse_error = parse_error or f"link fields are invalid: {exc}"

    raw_signatures: list[dict[str, Any]] = []
    if fmt == "metablock":
        signatures = data.get("signatures", [])
        if isinstance(signatures, list):
            raw_signatures = [
                deepcopy(signature)
                for signature in signatures
                if isinstance(signature, dict)
            ]
    elif fmt == "envelope":
        signatures = data.get("signatures", [])
        if isinstance(signatures, list):
            raw_signatures = [
                {
                    "keyid": signature.get("keyid"),
                    "sig": signature.get("sig"),
                }
                for signature in signatures
                if isinstance(signature, dict)
            ]

    signable_bytes: bytes | None = None
    signable_scope = "none"
    if fmt == "metablock" and payload is not None:
        try:
            signable_bytes = securesystemslib.formats.encode_canonical(
                payload
            ).encode("utf-8")
        except Exception:  # noqa: BLE001
            signable_bytes = None
        signable_scope = "signed.canonical-json"
    elif isinstance(metadata, Envelope):
        signable_bytes = metadata.pae()
        signable_scope = "dsse.pae"
    elif payload is not None:
        try:
            signable_bytes = securesystemslib.formats.encode_canonical(
                payload
            ).encode("utf-8")
            signable_scope = "payload.canonical-json"
        except Exception:  # noqa: BLE001
            signable_bytes = None

    if payload_bytes is None and payload is not None:
        payload_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    return LinkCopy(
        source=source,
        format=fmt,
        path_prefix=prefix,
        payload=payload,
        link=link,
        metadata=metadata,
        signable_bytes=signable_bytes,
        signable_scope=signable_scope,
        payload_bytes=payload_bytes,
        raw_signatures=raw_signatures,
        parse_error=parse_error,
    )


def _coerce_copy(source: str, value: Any) -> LinkCopy:
    if isinstance(value, Metadata):
        return _copy_from_metadata(source, value)
    if isinstance(value, (str, os.PathLike)):
        return _copy_from_dict(source, _load_json(value))
    if isinstance(value, Mapping):
        return _copy_from_dict(source, value)
    raise TypeError(f"unsupported link copy: {type(value).__name__}")


def _normalize_copies(copies: Any) -> list[LinkCopy]:
    if isinstance(copies, (Metadata, Mapping, str, os.PathLike)):
        copies = [copies]

    normalized = []
    for index, item in enumerate(copies):
        if (
            isinstance(item, tuple)
            and len(item) == 2
            and isinstance(item[0], (str, os.PathLike))
        ):
            source, value = item
        else:
            source = (
                str(item)
                if isinstance(item, (str, os.PathLike))
                else f"copy-{index}"
            )
            value = item
        normalized.append(_coerce_copy(str(source), value))

    return normalized


def _verify_one(
    copy: LinkCopy,
    keyid: str,
    verification_key: dict[str, Any],
) -> None:
    if copy.metadata is not None and copy.format != "metablock":
        copy.metadata.verify_signature(verification_key)
        return

    # Validate raw signed bytes instead of a model-serialized payload, because
    # model defaults reinsert fields that a stale link may never have carried.
    signature_dict = None
    for candidate in copy.raw_signatures:
        if candidate.get("keyid") == keyid:
            signature_dict = candidate
            break
    if signature_dict is None or copy.signable_bytes is None:
        raise SignatureVerificationError(
            f"No verifiable signature found for keyid '{keyid}'"
        )

    if "other_headers" in signature_dict:
        if not securesystemslib._gpg.functions.verify_signature(  # noqa: SLF001
            signature_dict, verification_key, copy.signable_bytes
        ):
            raise SignatureVerificationError(
                f"Invalid GPG signature for keyid '{keyid}'"
            )
        return

    key = Key.from_dict(keyid, deepcopy(verification_key))
    signature = Signature.from_dict(deepcopy(signature_dict))
    key.verify_signature(signature, copy.signable_bytes)


def _verify_copy_signatures(
    copy: LinkCopy,
    verifiers: VerifierSet,
) -> None:
    signatures = []
    for signature_dict in copy.raw_signatures:
        keyid = signature_dict.get("keyid")
        keyid_text = keyid or "<missing>"
        verification_key = verifiers.verification_key_for(keyid)

        if verification_key is None:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=UNKNOWN,
                    authorized=None,
                    detail="No verifier key was supplied for this signature",
                    gaps=[f"verifiers.{keyid_text}"],
                )
            )
            continue

        if copy.metadata is None and copy.format == "envelope":
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=UNKNOWN,
                    authorized=None,
                    detail=(
                        "DSSE envelope could not be modelled; its PAE bytes"
                        " are unavailable"
                    ),
                    gaps=["payload"],
                )
            )
            continue

        if copy.signable_bytes is None:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=UNKNOWN,
                    authorized=None,
                    detail="Signable bytes are unavailable",
                    gaps=["payload"],
                )
            )
            continue

        authorized = verifiers.is_authorized(keyid)
        if not authorized:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=REFUTED,
                    authorized=False,
                    detail="Signature key is not authorized to sign this link",
                )
            )
            continue

        try:
            _verify_one(copy, keyid_text, verification_key)
        except SignatureVerificationError as exc:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=REFUTED,
                    authorized=True,
                    detail=f"Signature verification failed: {exc}",
                )
            )
        except (
            KeyError,
            TypeError,
            ValueError,
            UnverifiedSignatureError,
        ) as exc:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=REFUTED,
                    authorized=True,
                    detail=f"Signature is invalid: {exc}",
                )
            )
        except Exception as exc:  # noqa: BLE001
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=UNKNOWN,
                    authorized=True,
                    detail=f"Verifier failed to process signature: {exc}",
                    gaps=[f"verifiers.{keyid_text}"],
                )
            )
        else:
            signatures.append(
                SignatureEvidence(
                    keyid=keyid_text,
                    source=copy.source,
                    state=CONFIRMED,
                    authorized=True,
                    detail=(
                        "Signature verifies over the signable content and the"
                        " key is authorized"
                    ),
                )
            )

    copy.signatures = signatures
    if not signatures:
        copy.signature_state = UNKNOWN
    else:
        copy.signature_state = _state_for_items(
            signature.state for signature in signatures
        )


def _diff_paths(left: Any, right: Any, prefix: str = "") -> list[str]:
    """Return dotted paths where two payload trees differ."""
    if isinstance(left, dict) and isinstance(right, dict):
        paths = []
        for key in sorted(set(left) | set(right)):
            path = f"{prefix}.{key}" if prefix else key
            if key not in left or key not in right:
                paths.append(path)
                continue
            paths.extend(_diff_paths(left[key], right[key], path))
        return paths

    if isinstance(left, list) and isinstance(right, list):
        if left == right:
            return []
        return [prefix] if prefix else []

    if left != right:
        return [prefix] if prefix else []

    return []


def _payload_differences(copies: Sequence[LinkCopy]) -> list[str]:
    if not copies:
        return []

    base = copies[0].payload
    differences = []
    for copy in copies[1:]:
        for path in _diff_paths(base, copy.payload):
            if path not in differences:
                differences.append(path)
    return sorted(differences)


def _declaration_entries(copies: Sequence[LinkCopy]) -> list[dict[str, Any]]:
    entries = []
    for copy in copies:
        value = copy.exit_value()
        gap = copy.exit_gap()

        if value is _MISSING:
            state = UNKNOWN
            gaps = [gap] if gap else ["byproducts.return-value"]
            detail = "Exit declaration is absent from this link copy"
        elif copy.signature_state == CONFIRMED:
            state = CONFIRMED
            gaps = []
            detail = "Exit declaration is covered by a verified signature"
        elif copy.signature_state == REFUTED:
            state = REFUTED
            gaps = []
            detail = "Exit declaration is covered only by rejected signatures"
        else:
            state = UNKNOWN
            gaps = copy.signature_gaps()
            detail = (
                "Exit declaration exists but is not cryptographically"
                " confirmed"
            )

        entries.append(
            {
                "source": copy.source,
                "present": value is not _MISSING,
                "value": None if value is _MISSING else value,
                "state": state,
                "detail": detail,
                "gap": gaps[0] if gaps else None,
                "gaps": gaps,
            }
        )
    return entries


def _build_exit_record(copies: Sequence[LinkCopy]) -> EvidenceRecord:
    declarations = _declaration_entries(copies)
    declared = [
        declaration
        for declaration in declarations
        if declaration["present"]
    ]
    confirmed = [
        declaration
        for declaration in declarations
        if declaration["state"] == CONFIRMED
    ]
    declared_values = {_canonical(item["value"]) for item in declared}
    conflicting = len(declared) > 0 and len(declared_values) > 1

    if confirmed:
        values = {_canonical(item["value"]) for item in confirmed}
        if len(values) == 1:
            state = CONFIRMED
            detail = "All verified copies agree on the signed exit declaration"
            if conflicting:
                detail += "; a differing declaration is not verified"
            gaps = []
        else:
            state = REFUTED
            detail = "Verified copies carry conflicting exit declarations"
            gaps = []
    elif declared:
        values = {_canonical(item["value"]) for item in declared}
        state = UNKNOWN
        if len(values) > 1:
            detail = (
                "Exit declarations conflict, but none is covered by a"
                " verified authorized signature"
            )
        else:
            detail = (
                "Exit declaration is consistent but has no verified"
                " authorized signature"
            )
        gaps = _clean_paths(
            gap for declaration in declared for gap in declaration["gaps"]
        )
        if not gaps:
            gaps = ["signatures"]
    else:
        state = UNKNOWN
        detail = "No copy contains an exit declaration"
        gaps = _clean_paths(
            declaration["gap"] for declaration in declarations
        )
        if not gaps:
            gaps = ["byproducts.return-value"]

    return EvidenceRecord(
        kind="exit-declaration",
        subject="exit",
        state=state,
        value={
            "declarations": declarations,
            "verified_values": [
                declaration["value"] for declaration in confirmed
            ],
            "conflicting": conflicting,
        },
        detail=detail,
        gaps=gaps,
        sources=[declaration["source"] for declaration in declarations],
    )


def _build_signable_record(copies: Sequence[LinkCopy]) -> EvidenceRecord:
    parseable = [
        copy
        for copy in copies
        if copy.payload is not None and copy.signable_bytes is not None
    ]
    gaps = _clean_paths(
        f"{copy.source}:payload"
        for copy in copies
        if copy.payload is None or copy.signable_bytes is None
    )

    if not parseable:
        return EvidenceRecord(
            kind="signable-content",
            subject="signable",
            state=UNKNOWN,
            value={"digests": [], "differences": []},
            detail="No copy yielded signable content",
            gaps=gaps or ["payload"],
            sources=[copy.source for copy in copies],
        )

    digests = {_sha256(copy.signable_bytes) for copy in parseable}
    differences = _payload_differences(parseable)
    scopes = sorted({copy.signable_scope for copy in parseable})
    digest_entries = [
        {
            "source": copy.source,
            "sha256": _sha256(copy.signable_bytes),
            "scope": copy.signable_scope,
        }
        for copy in parseable
    ]
    value = {
        "digests": digest_entries,
        "scopes": scopes,
        "fields": sorted(parseable[0].payload or {}),
        "differences": differences,
    }

    if len(digests) > 1:
        return EvidenceRecord(
            kind="signable-content",
            subject="signable",
            state=REFUTED,
            value=value,
            detail=(
                "Copies have different signable bytes; no single signed"
                " content describes both"
            ),
            gaps=gaps,
            sources=[copy.source for copy in parseable],
        )

    signable_state = _state_for_items(
        copy.signature_state for copy in parseable
    )
    if signable_state == CONFIRMED:
        detail = (
            "All parseable copies share the same signable bytes and those"
            " bytes are verified"
        )
        record_gaps = gaps
    elif signable_state == REFUTED:
        detail = (
            "All parseable copies share the same bytes, but the signature"
            " covering them was rejected"
        )
        record_gaps = gaps
    else:
        detail = (
            "All parseable copies share the same bytes, but signature"
            " confirmation is unavailable"
        )
        record_gaps = _clean_paths(
            gaps
            + [gap for copy in parseable for gap in copy.signature_gaps()]
        )

    state = signable_state
    if gaps and state == CONFIRMED and len(parseable) != len(copies):
        state = UNKNOWN
        detail = (
            "Signable bytes are verified for parseable copies, but at least"
            " one copy could not be read"
        )

    return EvidenceRecord(
        kind="signable-content",
        subject="signable",
        state=state,
        value=value,
        detail=detail,
        gaps=record_gaps,
        sources=[copy.source for copy in parseable],
    )


def _artifact_records(copies: Sequence[LinkCopy]) -> list[EvidenceRecord]:
    records = []
    for artifact_type in ("materials", "products"):
        payloads = [
            (copy, copy.payload.get(artifact_type, {}))
            for copy in copies
            if isinstance(copy.payload, dict)
        ]
        paths = sorted(
            {
                path
                for _, artifacts in payloads
                if isinstance(artifacts, dict)
                for path in artifacts
            }
        )

        for path in paths:
            present = [
                (copy, artifacts[path])
                for copy, artifacts in payloads
                if isinstance(artifacts, dict) and path in artifacts
            ]
            canonical_hashes = {
                _canonical(hashes) for _, hashes in present
            }
            gaps = []

            if len(canonical_hashes) > 1:
                state = REFUTED
                detail = "Artifact digest claims differ across copies"
            elif any(
                copy.signature_state == CONFIRMED for copy, _ in present
            ):
                state = CONFIRMED
                detail = (
                    "Artifact digest claims agree and at least one copy is"
                    " covered by a verified authorized signature"
                )
            elif any(
                copy.signature_state == REFUTED for copy, _ in present
            ):
                state = REFUTED
                detail = (
                    "Artifact digest claim is covered only by rejected"
                    " signatures"
                )
            else:
                state = UNKNOWN
                detail = (
                    "Artifact digest claim has no verified authorized"
                    " signature"
                )
                gaps = _clean_paths(
                    gap for copy, _ in present for gap in copy.signature_gaps()
                )

            records.append(
                EvidenceRecord(
                    kind="artifact",
                    subject=f"{artifact_type}/{path}",
                    state=state,
                    value={
                        "artifact_type": artifact_type,
                        "path": path,
                        "hashes": {
                            copy.source: hashes
                            for copy, hashes in present
                        },
                    },
                    detail=detail,
                    gaps=gaps,
                    sources=[copy.source for copy, _ in present],
                )
            )

    return records


def _signature_records(copies: Sequence[LinkCopy]) -> list[EvidenceRecord]:
    records = []
    for copy in copies:
        if not copy.raw_signatures:
            records.append(
                EvidenceRecord(
                    kind="signature",
                    subject="signatures",
                    state=UNKNOWN,
                    value={"source": copy.source, "signatures": []},
                    detail="Copy has no signatures",
                    gaps=["signatures"],
                    sources=[copy.source],
                )
            )
            continue

        for signature in copy.signatures:
            records.append(
                EvidenceRecord(
                    kind="signature",
                    subject=signature.keyid,
                    state=signature.state,
                    value={
                        "source": copy.source,
                        "keyid": signature.keyid,
                        "authorized": signature.authorized,
                    },
                    detail=signature.detail,
                    gaps=signature.gaps,
                    sources=[copy.source],
                )
            )
    return records


def _link_name(copies: Sequence[LinkCopy]) -> str | None:
    names = sorted(
        {
            str(copy.payload.get("name"))
            for copy in copies
            if isinstance(copy.payload, dict)
            and copy.payload.get("name") is not None
        }
    )
    return names[0] if names else None


def _normalize_verifiers(
    verifiers: VerifierSet
    | Mapping[str, Mapping[str, Any]]
    | Sequence[Mapping[str, Any]]
    | None,
    authorized_keyids: Iterable[str] | None = None,
) -> VerifierSet:
    if isinstance(verifiers, VerifierSet):
        if authorized_keyids is not None:
            verifiers.authorized = set(authorized_keyids)
        return verifiers

    if isinstance(verifiers, (str, os.PathLike)):
        verifiers = load_verifiers(verifiers)
    elif (
        isinstance(verifiers, Sequence)
        and verifiers
        and all(
            isinstance(item, (str, os.PathLike)) for item in verifiers
        )
    ):
        verifiers = load_verifiers(verifiers)

    if verifiers is None:
        keys = {}
    elif isinstance(verifiers, Mapping):
        if "keyid" in verifiers:
            keys = {str(verifiers["keyid"]): dict(verifiers)}
        else:
            keys = {
                str(keyid): dict(key)
                for keyid, key in verifiers.items()
                if isinstance(key, Mapping)
            }
    else:
        keys = {
            str(key["keyid"]): dict(key)
            for key in verifiers
            if isinstance(key, Mapping) and "keyid" in key
        }

    return VerifierSet(
        keys=keys,
        authorized=set(authorized_keyids)
        if authorized_keyids is not None
        else None,
    )


def verifiers_from_layout(
    layout: Layout | Metadata,
    link_name: str | None = None,
) -> VerifierSet:
    """Build a verifier set from a layout, optionally scoped to one step."""
    if isinstance(layout, Metadata):
        payload = layout.get_payload()
        if not isinstance(payload, Layout):
            raise TypeError("metadata does not contain a layout")
        layout = payload

    if not isinstance(layout, Layout):
        raise TypeError("layout must be a Layout or layout metadata")

    keys = {str(keyid): dict(key) for keyid, key in layout.keys.items()}
    step = layout.get_step_by_name(link_name) if link_name else None
    if step is None:
        authorized = set(keys)
    else:
        authorized = set(step.pubkeys)

    return VerifierSet(keys=keys, authorized=authorized, source="layout")


def load_verifiers(
    paths: str | os.PathLike[str] | Sequence[str | os.PathLike[str]],
) -> dict[str, dict[str, Any]]:
    """Load public keys from PEM files, key JSON, or layout metadata."""
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]

    keys = {}
    for path_value in paths:
        path = str(path_value)
        if os.path.isdir(path):
            directory_keys = load_verifiers(
                [
                    os.path.join(path, name)
                    for name in sorted(os.listdir(path))
                    if name.endswith((".pem", ".json", ".pub"))
                ]
            )
            keys.update(directory_keys)
            continue

        try:
            data = _load_json(path)
        except (json.JSONDecodeError, UnicodeDecodeError):
            key = load_public_key_from_file(path)
            keys[str(key["keyid"])] = key
            continue

        if isinstance(data, Mapping) and "signed" in data:
            metadata = Metadata.from_dict(data)
            payload = metadata.get_payload()
            if isinstance(payload, Layout):
                keys.update(
                    {
                        str(keyid): dict(key)
                        for keyid, key in payload.keys.items()
                    }
                )
            continue

        if isinstance(data, Mapping) and "payload" in data:
            metadata = Metadata.from_dict(data)
            payload = metadata.get_payload()
            if isinstance(payload, Layout):
                keys.update(
                    {
                        str(keyid): dict(key)
                        for keyid, key in payload.keys.items()
                    }
                )
            continue

        if isinstance(data, Mapping) and "keys" in data:
            key_map = data["keys"]
        elif isinstance(data, list):
            key_map = {str(key["keyid"]): key for key in data}
        elif isinstance(data, Mapping) and "keyid" in data:
            key_map = {str(data["keyid"]): data}
        elif isinstance(data, Mapping):
            key_map = data
        else:
            raise ValueError(f"unsupported verifier file: {path}")

        for keyid, key in key_map.items():
            if not isinstance(key, Mapping):
                continue
            key_dict = dict(key)
            key_dict.setdefault("keyid", str(keyid))
            keys[str(key_dict["keyid"])] = key_dict

    return keys


def _resolve(data: Mapping[str, Any], path: str) -> Any:
    current: Any = data
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _assign(target: dict[str, Any], path: str, value: Any) -> None:
    current = target
    parts = path.split(".")
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value


def export_ledger(
    ledger: EvidenceLedger | Mapping[str, Any],
    fields: Sequence[str] | str | None = None,
) -> dict[str, Any]:
    """Export only selected dotted paths from a ledger.

    This is intended for handing a small review packet to a third party without
    disclosing stdout/stderr or unrelated link fields.
    """
    data = ledger.to_dict() if isinstance(ledger, EvidenceLedger) else ledger
    if fields is None:
        fields = DEFAULT_EXPORT_FIELDS
    elif isinstance(fields, str):
        fields = [field.strip() for field in fields.split(",") if field.strip()]

    exported: dict[str, Any] = {}
    for path in fields:
        value = _resolve(data, path)
        _assign(exported, path, None if value is _MISSING else value)
    return exported


def build_evidence_ledger(
    copies: Any,
    verifiers: VerifierSet
    | Mapping[str, Mapping[str, Any]]
    | Sequence[Mapping[str, Any]]
    | None = None,
    *,
    authorized_keyids: Iterable[str] | None = None,
    layout: Layout | Metadata | None = None,
    link_name: str | None = None,
) -> EvidenceLedger:
    """Build an offline three-state evidence ledger for link copies.

    Arguments:
      copies: Metadata objects, paths, JSON dictionaries, or (source, value)
          tuples. Values may be stale links with missing fields.
      verifiers: A VerifierSet, a {keyid: key_dict} mapping, or a sequence of
          public key dictionaries. Without verifiers, signatures remain
          'unknown' rather than being trusted because they exist.
      authorized_keyids: Optional subset of key ids allowed to sign the link.
      layout: Optional layout used to derive verifier keys and authorization.
      link_name: Optional link name override used with 'layout'.

    Returns:
      An EvidenceLedger.
    """
    normalized_copies = _normalize_copies(copies)
    resolved_name = link_name or _link_name(normalized_copies)

    if layout is None and isinstance(verifiers, (Layout, Metadata)):
        layout = verifiers
        verifiers = None

    if layout is not None:
        verifier_set = verifiers_from_layout(layout, resolved_name)
        if verifiers is not None:
            supplied = _normalize_verifiers(verifiers)
            verifier_set.keys.update(supplied.keys)
            if authorized_keyids is not None:
                verifier_set.authorized = set(authorized_keyids)
    else:
        verifier_set = _normalize_verifiers(verifiers, authorized_keyids)

    for copy in normalized_copies:
        _verify_copy_signatures(copy, verifier_set)

    exit_record = _build_exit_record(normalized_copies)
    signable_record = _build_signable_record(normalized_copies)
    signature_records = _signature_records(normalized_copies)
    artifact_records = _artifact_records(normalized_copies)
    evidence_records = signature_records + artifact_records

    evidence_state = _worst_state(
        record.state for record in evidence_records
    )
    confirmed_evidence = {
        "state": evidence_state,
        "detail": (
            f"{sum(record.state == CONFIRMED for record in evidence_records)}"
            " confirmed, "
            f"{sum(record.state == REFUTED for record in evidence_records)}"
            " refuted, "
            f"{sum(record.state == UNKNOWN for record in evidence_records)}"
            " unknown evidence record(s)"
        ),
        "signatures": [
            record.to_dict()
            for record in signature_records
            if record.state == CONFIRMED
        ],
        "artifacts": [
            record.to_dict()
            for record in artifact_records
            if record.state == CONFIRMED
        ],
        "refuted": [
            record.to_dict()
            for record in evidence_records
            if record.state == REFUTED
        ],
        "unknown": [
            record.to_dict()
            for record in evidence_records
            if record.state == UNKNOWN
        ],
    }

    copy_records = [
        EvidenceRecord(
            kind="copy",
            subject=copy.source,
            state=_worst_state(
                [copy.signature_state]
                + ([UNKNOWN] if copy.exit_gap() else [])
            ),
            value={
                "format": copy.format,
                "step_name": (
                    copy.payload.get("name")
                    if isinstance(copy.payload, dict)
                    else None
                ),
                "signable_sha256": _sha256(copy.signable_bytes),
                "exit_value": (
                    None
                    if copy.exit_value() is _MISSING
                    else copy.exit_value()
                ),
            },
            detail=copy.parse_error or "Copy inspected offline",
            gaps=_clean_paths(
                [copy.exit_gap()]
                + (
                    copy.signature_gaps()
                    if copy.signature_state != CONFIRMED
                    else []
                )
            ),
            sources=[copy.source],
        )
        for copy in normalized_copies
    ]

    declaration_records = [
        EvidenceRecord(
            kind="exit-declaration",
            subject=f"{declaration['source']}:exit",
            state=declaration["state"],
            value={
                "source": declaration["source"],
                "present": declaration["present"],
                "value": declaration["value"],
            },
            detail=declaration["detail"],
            gaps=declaration["gaps"],
            sources=[declaration["source"]],
        )
        for declaration in exit_record.value["declarations"]
    ]

    records = (
        [exit_record, signable_record]
        + declaration_records
        + copy_records
        + signature_records
        + artifact_records
    )
    gaps = _clean_paths(
        gap
        for record in records
        for gap in record.gaps
    )

    return EvidenceLedger(
        link_name=resolved_name,
        copies=normalized_copies,
        exit_declaration=exit_record,
        signable_content=signable_record,
        confirmed_evidence=confirmed_evidence,
        records=records,
        gaps=gaps,
    )


# Descriptive aliases for callers that prefer a verb-oriented name.
compare_link_metadata = build_evidence_ledger
create_evidence_ledger = build_evidence_ledger


def ledger_from_files(
    first_path: str | os.PathLike[str],
    second_path: str | os.PathLike[str],
    verifiers: Any = None,
    **kwargs: Any,
) -> EvidenceLedger:
    """Convenience wrapper for the common two-copy CI postmortem case."""
    return build_evidence_ledger(
        [
            (str(first_path), first_path),
            (str(second_path), second_path),
        ],
        verifiers,
        **kwargs,
    )
