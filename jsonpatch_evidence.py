# -*- coding: utf-8 -*-
"""Versioned, offline evidence descriptors for JSON Patch sign-off receipts.

The approval workflow behind ``python-json-patch`` stores only two kinds of
records for a manually approved configuration update:

* the JSON Patch document itself (an ordered array of RFC 6902 operations);
* a sign-off receipt (who approved it, when, and a digest of the patch).

Transport compression and formatting tools may reorder JSON object members
(including the keys nested inside ``value``) and change whitespace, so a
byte-level hash of the stored text is unstable. Older receipts also only
attested the patch array and ignored the envelope/outer fields carried alongside
it (change id, environment, approver, ticket, ...).

This module adds a versioned *evidence descriptor* that makes the signed scope
explicit:

* the patch is canonicalized with sorted object keys and compact separators,
  while the order of operations is preserved exactly (RFC 6902 executes them
  sequentially);
* ``path`` and ``from`` members are normalized through the JSON Pointer grammar
  so equivalent legal spellings (plain pointers, ``JsonPointer`` instances and
  RFC 6901 URI-fragment pointers such as ``#/a~1b``) share one fingerprint;
* every outer/envelope field is fingerprinted separately and listed as covered
  by the descriptor, so a comparison can tell covered-and-unchanged fields from
  changed, missing or never-covered ones;
* :func:`compare_evidence` returns a structured :class:`EvidenceVerdict` with a
  stable status and the exact scope items that still match the existing
  sign-off versus the fields that require a new approval.

Only the standard library ``hashlib`` (SHA-256 by default) is used: the
descriptor is an offline integrity/comparison layer, not a signature scheme.
Cryptographic signing of the receipt itself remains the responsibility of the
approval system.

The on-disk descriptor shape is versioned via :data:`EVIDENCE_VERSION` and
identifies its canonicalization via :data:`CANONICALIZATION_ID`; readers reject
newer major versions with :class:`UnsupportedEvidenceVersion` instead of
guessing.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping
from urllib.parse import unquote

from jsonpointer import JsonPointer, JsonPointerException

#: Name of the evidence format embedded in every descriptor.
SCHEMA_NAME = "jsonpatch-evidence"

#: Evidence descriptor format version. Bump when the canonical form changes.
EVIDENCE_VERSION = 1

#: Identifier of the canonicalization rules implemented by this module.
CANONICALIZATION_ID = "jsonpatch-canonical-v1"

#: Digest algorithm used for every fingerprint (standard library, no custom
#: cryptography).
DIGEST_ALGORITHM = "sha256"

#: Key of the patch array inside a company envelope record.
PATCH_ENVELOPE_KEY = "patch"

#: Operation members that carry JSON Pointers and are normalized.
POINTER_MEMBERS = ("path", "from")

#: Receipt metadata keys that may be echoed into a descriptor's ``voucher``
#: block. They are descriptive only and never participate in digests.
VOUCHER_MEMBERS = (
    "receipt_id",
    "id",
    "receipt",
    "signer",
    "signed_by",
    "approver",
    "signed_at",
    "timestamp",
    "issued_at",
    "note",
    "comment",
)


class EvidenceError(ValueError):
    """Raised when a patch or evidence descriptor cannot be interpreted."""


class UnsupportedEvidenceVersion(EvidenceError):
    """Raised when a descriptor uses a format version this build cannot read."""

    def __init__(self, version: Any, supported: int = EVIDENCE_VERSION) -> None:
        self.version = version
        self.supported = supported
        super().__init__(
            f"Unsupported {SCHEMA_NAME} version {version!r}; "
            f"this build supports version {supported}."
        )


class PatchState(str, Enum):
    """Canonical comparison state of the ordered patch sequence."""

    #: Canonical patch digest matches the evidence.
    MATCH = "match"

    #: Canonical content matches; only presentation (whitespace/key order or
    #: equivalent pointer spelling) differs between the two live documents.
    FORMAT_EQUIVALENT = "format_equivalent"

    #: The same operation fingerprints occur, but in a different order.
    ORDER_CHANGED = "order_changed"

    #: The canonical patch content differs (values, pointers, members or size).
    CHANGED = "changed"


class OuterFieldState(str, Enum):
    """Coverage state of one outer/envelope field versus the descriptor."""

    #: The field is covered by the descriptor and its digest matches.
    COVERED_MATCH = "covered_match"

    #: The field is covered by the descriptor but its canonical value changed.
    CHANGED = "changed"

    #: A covered field is absent from the candidate envelope.
    MISSING = "missing"

    #: The field is present but was not covered by the existing sign-off.
    UNCOVERED = "uncovered"


class VerdictStatus(str, Enum):
    """Overall evidence status returned by :func:`compare_evidence`."""

    #: Patch and every covered outer field match the existing sign-off.
    MATCH = "match"

    #: Two live patch documents are canonically equal but formatted differently.
    FORMAT_EQUIVALENT = "format_equivalent"

    #: Operation order was swapped; the ordered executable patch differs.
    ORDER_CHANGED = "order_changed"

    #: The canonical patch content no longer matches the sign-off.
    PATCH_CHANGED = "patch_changed"

    #: A field covered by the receipt changed or went missing.
    OUTER_CHANGED = "outer_changed"

    #: The patch matches, but candidate outer fields are outside the old scope;
    #: they need a new approval to be bound into the evidence.
    OUTER_SCOPE_EXTENSION = "outer_scope_extension"

    #: The descriptor format version is unknown or too new.
    VERSION_UNSUPPORTED = "version_unsupported"

    #: The receipt/descriptor or candidate input is malformed.
    INVALID = "invalid"


def digest_text(text: str | bytes, algorithm: str = DIGEST_ALGORITHM) -> str:
    """Return the hex digest of ``text`` using a standard hashlib algorithm.

    Text is encoded as UTF-8 so results are independent of the host locale.
    """
    if isinstance(text, str):
        text = text.encode("utf-8")
    try:
        return hashlib.new(algorithm, text).hexdigest()
    except (ValueError, TypeError) as exc:
        raise EvidenceError(f"Unsupported digest algorithm {algorithm!r}: {exc}") from exc


def _json_safe(value: Any) -> Any:
    """Recursively coerce mappings/sequences to JSON-native containers.

    ``json.dumps`` only serializes concrete ``dict``/``list`` (plus tuples),
    while callers may pass ``Mapping``/``Sequence`` implementations such as
    ``MappingProxyType``. JSON data parsed from text already uses plain types.
    """
    if isinstance(value, Mapping):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    """Serialize ``value`` into the stable canonical JSON text.

    Object members are sorted by key and separators are compact, so dictionary
    insertion order and whitespace do not affect the result. Array order is
    preserved (it carries meaning for both patch operations and JSON arrays).
    Non-finite floats (``NaN``/``Infinity``) are rejected because they are not
    legal JSON.
    """
    try:
        return json.dumps(
            _json_safe(value),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"Value is not canonically JSON-serializable: {exc}") from exc


def normalize_pointer(value: Any) -> str:
    """Return the canonical escaped JSON Pointer string for ``value``.

    Accepts:

    * a plain RFC 6901 pointer string (````, ``/a/b``, ``/a~1b``);
    * a :class:`~jsonpointer.JsonPointer` instance (including subclasses);
    * an RFC 6901 section 6 URI-fragment pointer, with a leading ``#`` and
      percent-encoding (``#/a%20b``, ``#/a~1b``).

    The pointer is parsed into reference tokens and re-emitted with canonical
    ``~0``/``~1`` escaping, so equivalent legal spellings compare equal.
    """
    if isinstance(value, JsonPointer):
        return value.path
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvidenceError(f"JSON Pointer is not valid UTF-8: {exc}") from exc
    if not isinstance(value, str):
        raise EvidenceError("A JSON Pointer must be a string or JsonPointer instance")

    pointer_text = value
    if pointer_text.startswith("#"):
        # URI fragment representation: percent-decode before pointer parsing.
        pointer_text = unquote(pointer_text[1:])
    try:
        return JsonPointer(pointer_text).path
    except JsonPointerException as exc:
        raise EvidenceError(f"Invalid JSON Pointer {value!r}: {exc}") from exc


def normalize_operation(operation: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of one operation with canonical ``path``/``from`` strings."""
    if not isinstance(operation, Mapping):
        raise EvidenceError("Each JSON Patch operation must be a JSON object")
    normalized = dict(operation)
    for member in POINTER_MEMBERS:
        if member in normalized:
            normalized[member] = normalize_pointer(normalized[member])
    return normalized


def _operation_from(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise EvidenceError("Each JSON Patch operation must be a JSON object")
    return dict(value)


def load_patch_document(patch: Any) -> list[dict[str, Any]]:
    """Materialize a patch document as a list of operation dictionaries.

    Accepted inputs:

    * a :class:`jsonpatch.JsonPatch` instance (uses its validated ``.patch``);
    * a JSON string/bytes document (the patch array, or an envelope object with
      a ``patch`` member);
    * an envelope mapping ``{"patch": [...], ...outer fields}``;
    * any iterable of operation mappings.
    """
    if isinstance(patch, (str, bytes, bytearray)):
        if isinstance(patch, (bytes, bytearray)):
            try:
                patch = patch.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise EvidenceError(f"Patch document is not valid UTF-8: {exc}") from exc
        try:
            parsed = json.loads(patch)
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"Patch document is not valid JSON: {exc}") from exc
        return _operations_from_document(parsed)

    patch_attr = getattr(patch, "patch", None)
    if isinstance(patch_attr, list):
        return [_operation_from(operation) for operation in patch_attr]

    if isinstance(patch, Mapping):
        if PATCH_ENVELOPE_KEY in patch:
            return _operations_from_document(patch[PATCH_ENVELOPE_KEY])
        raise EvidenceError("A JSON Patch document must be a JSON array of operations")

    try:
        return [_operation_from(operation) for operation in patch]
    except TypeError as exc:
        raise EvidenceError("Patch document must be a sequence of operations") from exc


def _operations_from_document(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, list):
        raise EvidenceError("A JSON Patch document must be a JSON array of operations")
    return [_operation_from(operation) for operation in document]


@dataclass(frozen=True)
class CanonicalPatch:
    """Canonical form of one ordered patch document."""

    #: Normalized operation objects, in execution order.
    operations: tuple[dict[str, Any], ...]
    #: Canonical JSON text of the whole ordered operation array.
    text: str
    #: Digest of :attr:`text`; binds content and operation order.
    digest: str
    #: One digest per operation, in order; each digest covers that operation's
    #: canonical object but not its position.
    operation_digests: tuple[str, ...]


def canonicalize_patch(
    patch: Any, algorithm: str = DIGEST_ALGORITHM
) -> CanonicalPatch:
    """Return the canonical, order-preserving form and fingerprints of ``patch``."""
    operations = [normalize_operation(op) for op in load_patch_document(patch)]
    text = canonical_json(operations)
    operation_digests = tuple(
        digest_text(canonical_json(operation), algorithm) for operation in operations
    )
    return CanonicalPatch(
        operations=tuple(operations),
        text=text,
        digest=digest_text(text, algorithm),
        operation_digests=operation_digests,
    )


@dataclass(frozen=True)
class OperationEvidence:
    """Fingerprint of a single operation at a fixed position."""

    index: int
    op: str | None
    path: str
    digest: str
    from_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "index": self.index,
            "op": self.op,
            "path": self.path,
            "digest": self.digest,
        }
        if self.from_path is not None:
            result["from"] = self.from_path
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OperationEvidence:
        if not isinstance(data, Mapping):
            raise EvidenceError("Operation evidence must be a JSON object")
        index = data.get("index")
        digest = data.get("digest")
        path = data.get("path")
        if not isinstance(index, int) or isinstance(index, bool):
            raise EvidenceError("Operation evidence is missing an integer 'index'")
        if not isinstance(digest, str) or not digest:
            raise EvidenceError(f"Operation {index} evidence is missing 'digest'")
        if not isinstance(path, str) or not path:
            # Root pointers are the empty string; path is still present.
            if path != "":
                raise EvidenceError(f"Operation {index} evidence has an invalid 'path'")
        op = data.get("op")
        from_path = data.get("from")
        return cls(
            index=index,
            op=op if isinstance(op, str) else None,
            path=path if isinstance(path, str) else "",
            digest=digest,
            from_path=from_path if isinstance(from_path, str) else None,
        )


@dataclass(frozen=True)
class OuterFieldEvidence:
    """Fingerprint of one outer/envelope field covered by a descriptor."""

    name: str
    digest: str


@dataclass
class PatchComparison:
    """Result of comparing two ordered patch sequences."""

    status: PatchState
    canonical_equal: bool
    order_preserved: bool
    order_swapped: bool
    changed_indices: list[int]
    added_indices: list[int]
    removed_indices: list[int]
    expected_digests: list[str]
    actual_digests: list[str]
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "canonical_equal": self.canonical_equal,
            "order_preserved": self.order_preserved,
            "order_swapped": self.order_swapped,
            "changed_indices": self.changed_indices,
            "added_indices": self.added_indices,
            "removed_indices": self.removed_indices,
            "expected_operation_digests": self.expected_digests,
            "actual_operation_digests": self.actual_digests,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class OuterFieldVerdict:
    """Comparison state for one outer field."""

    name: str
    state: OuterFieldState
    expected_digest: str | None
    actual_digest: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "expected_digest": self.expected_digest,
            "actual_digest": self.actual_digest,
        }


@dataclass
class EvidenceVerdict:
    """Structured comparison of a candidate record against an evidence descriptor."""

    status: VerdictStatus
    receipt_reusable: bool
    fields_requiring_approval: list[str]
    reasons: list[str]
    patch: PatchComparison | None = None
    outer_fields: dict[str, OuterFieldVerdict] = field(default_factory=dict)
    changed_outer_fields: list[str] = field(default_factory=list)
    uncovered_outer_fields: list[str] = field(default_factory=list)
    missing_outer_fields: list[str] = field(default_factory=list)
    descriptor_version: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "receipt_reusable": self.receipt_reusable,
            "fields_requiring_approval": list(self.fields_requiring_approval),
            "reasons": list(self.reasons),
            "patch": self.patch.to_dict() if self.patch is not None else None,
            "outer_fields": {
                name: verdict.to_dict() for name, verdict in self.outer_fields.items()
            },
            "changed_outer_fields": list(self.changed_outer_fields),
            "uncovered_outer_fields": list(self.uncovered_outer_fields),
            "missing_outer_fields": list(self.missing_outer_fields),
            "descriptor_version": self.descriptor_version,
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize the verdict as deterministic-ish indented JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def _build_patch_comparison(
    expected_digests: list[str],
    actual_digests: list[str],
    *,
    expected_digest: str | None = None,
    actual_digest: str | None = None,
) -> PatchComparison:
    """Compare recorded/expected operation fingerprints with candidate ones."""
    canonical_equal = (
        expected_digest is not None
        and actual_digest is not None
        and expected_digest == actual_digest
    )
    order_preserved = expected_digests == actual_digests

    changed_indices: list[int] = []
    added_indices: list[int] = []
    removed_indices: list[int] = []
    for index in range(max(len(expected_digests), len(actual_digests))):
        if index >= len(expected_digests):
            added_indices.append(index)
        elif index >= len(actual_digests):
            removed_indices.append(index)
        elif expected_digests[index] != actual_digests[index]:
            changed_indices.append(index)

    order_swapped = (
        not order_preserved and Counter(expected_digests) == Counter(actual_digests)
    )

    if canonical_equal:
        status = PatchState.MATCH
        reasons = ["Ordered canonical patch matches the existing evidence."]
    elif order_swapped:
        status = PatchState.ORDER_CHANGED
        reasons = [
            "The same operation fingerprints are present but their execution "
            f"order differs at positions {changed_indices}. RFC 6902 applies "
            "operations sequentially, so the reordered patch is not the "
            "approved patch and requires re-review."
        ]
    else:
        status = PatchState.CHANGED
        details = []
        if changed_indices:
            details.append(f"changed positions {changed_indices}")
        if added_indices:
            details.append(f"added positions {added_indices}")
        if removed_indices:
            details.append(f"removed positions {removed_indices}")
        reasons = [
            "Canonical patch content differs from the existing evidence"
            + (f" ({'; '.join(details)})." if details else ".")
            + " The patch requires a new approval."
        ]

    return PatchComparison(
        status=status,
        canonical_equal=canonical_equal,
        order_preserved=order_preserved,
        order_swapped=order_swapped,
        changed_indices=changed_indices,
        added_indices=added_indices,
        removed_indices=removed_indices,
        expected_digests=list(expected_digests),
        actual_digests=list(actual_digests),
        reasons=reasons,
    )


def _presentation_text(patch: Any) -> str:
    """Best-effort serialization of the input as received, for format detection."""
    if isinstance(patch, (str, bytes, bytearray)):
        if isinstance(patch, (bytes, bytearray)):
            return patch.decode("utf-8")
        return patch
    document = load_patch_document(patch)
    return json.dumps(_json_safe(document), ensure_ascii=False)


def compare_patches(baseline: Any, candidate: Any, *,
                    algorithm: str = DIGEST_ALGORITHM) -> PatchComparison:
    """Compare two live patch documents at the canonical evidence level.

    Returns :class:`PatchComparison`; when the canonical forms are equal but
    the received presentations differ (whitespace, member ordering, equivalent
    pointer spellings), the status is :attr:`PatchState.FORMAT_EQUIVALENT`.
    Operation order is always significant.
    """
    baseline_canonical = canonicalize_patch(baseline, algorithm=algorithm)
    candidate_canonical = canonicalize_patch(candidate, algorithm=algorithm)
    comparison = _build_patch_comparison(
        expected_digests=list(baseline_canonical.operation_digests),
        actual_digests=list(candidate_canonical.operation_digests),
        expected_digest=baseline_canonical.digest,
        actual_digest=candidate_canonical.digest,
    )
    if comparison.canonical_equal and _presentation_text(baseline) != _presentation_text(candidate):
        comparison.status = PatchState.FORMAT_EQUIVALENT
        comparison.reasons.append(
            "Canonical evidence is identical; only the presentation differs "
            "(formatting, dictionary order, or equivalent pointer spelling)."
        )
    return comparison


@dataclass
class EvidenceDescriptor:
    """Versioned offline evidence description for one approved patch record.

    The descriptor is JSON-serializable via :meth:`to_dict`/:meth:`to_json`
    and can be stored next to the patch document and sign-off receipt. It
    carries content digests and per-operation fingerprints rather than the
    patch payload itself; comparison is performed offline by recomputing the
    same canonical fingerprints from a candidate record.
    """

    patch_digest: str
    operations: list[OperationEvidence]
    version: int = EVIDENCE_VERSION
    schema: str = SCHEMA_NAME
    canonicalization: str = CANONICALIZATION_ID
    digest_algorithm: str = DIGEST_ALGORITHM
    outer_fields: dict[str, OuterFieldEvidence] = field(default_factory=dict)
    voucher: Mapping[str, Any] | None = None
    legacy: Mapping[str, Any] | None = None

    @property
    def covered_outer_fields(self) -> list[str]:
        """Names of outer fields attested by this descriptor, in stored order."""
        return list(self.outer_fields)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "version": self.version,
            "canonicalization": self.canonicalization,
            "digest_algorithm": self.digest_algorithm,
            "patch_digest": self.patch_digest,
            "operations": [operation.to_dict() for operation in self.operations],
            "outer_fields": {
                name: {"digest": field_evidence.digest}
                for name, field_evidence in self.outer_fields.items()
            },
            "voucher": dict(self.voucher) if self.voucher is not None else None,
            "legacy": dict(self.legacy) if self.legacy is not None else None,
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize the descriptor to JSON text."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvidenceDescriptor:
        """Parse a descriptor mapping, validating its version and shape."""
        if not isinstance(data, Mapping):
            raise EvidenceError("Evidence descriptor must be a JSON object")

        version = data.get("version", EVIDENCE_VERSION)
        if not isinstance(version, int) or isinstance(version, bool):
            raise EvidenceError("Evidence descriptor 'version' must be an integer")
        if version > EVIDENCE_VERSION:
            raise UnsupportedEvidenceVersion(version)

        schema = data.get("schema", SCHEMA_NAME)
        if schema != SCHEMA_NAME:
            raise EvidenceError(f"Unknown evidence schema {schema!r}")

        algorithm = data.get("digest_algorithm", DIGEST_ALGORITHM)
        if not isinstance(algorithm, str) or not algorithm:
            raise EvidenceError("Evidence descriptor has an invalid 'digest_algorithm'")

        patch_digest = data.get("patch_digest")
        if not isinstance(patch_digest, str) or not patch_digest:
            raise EvidenceError("Evidence descriptor is missing 'patch_digest'")

        operations_data = data.get("operations", [])
        if not isinstance(operations_data, list):
            raise EvidenceError("Evidence descriptor 'operations' must be a list")
        operations = [OperationEvidence.from_dict(item) for item in operations_data]

        outer_data = data.get("outer_fields", {})
        if not isinstance(outer_data, Mapping):
            raise EvidenceError("Evidence descriptor 'outer_fields' must be an object")
        outer_fields: dict[str, OuterFieldEvidence] = {}
        for name, item in outer_data.items():
            if not isinstance(name, str):
                raise EvidenceError("Outer field names must be strings")
            if isinstance(item, str):
                field_digest = item
            elif isinstance(item, Mapping):
                field_digest = item.get("digest") or item.get("sha256")
            else:
                field_digest = None
            if not isinstance(field_digest, str) or not field_digest:
                raise EvidenceError(f"Outer field {name!r} is missing a digest")
            outer_fields[name] = OuterFieldEvidence(name, field_digest)

        voucher = data.get("voucher")
        legacy = data.get("legacy")
        return cls(
            patch_digest=patch_digest,
            operations=operations,
            version=version,
            schema=schema,
            canonicalization=data.get("canonicalization", CANONICALIZATION_ID),
            digest_algorithm=algorithm,
            outer_fields=outer_fields,
            voucher=dict(voucher) if isinstance(voucher, Mapping) else None,
            legacy=dict(legacy) if isinstance(legacy, Mapping) else None,
        )

    @classmethod
    def from_json(cls, text: str | bytes | bytearray) -> EvidenceDescriptor:
        """Parse a descriptor from JSON text/bytes."""
        if isinstance(text, (bytes, bytearray)):
            text = text.decode("utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"Evidence descriptor is not valid JSON: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_legacy_receipt(
        cls,
        receipt: Mapping[str, Any],
        patch: Any,
        *,
        algorithm: str = DIGEST_ALGORITHM,
    ) -> EvidenceDescriptor:
        """Adapt an old patch-only sign-off receipt to a versioned descriptor.

        Legacy receipts recorded a digest of the patch document and signer
        metadata but did not cover outer/envelope fields. The returned v1
        descriptor recomputes the stable canonical patch digest from the saved
        patch and keeps the original receipt in ``legacy`` for provenance.
        Outer fields are intentionally left uncovered; comparing a candidate
        envelope against the descriptor reports them as ``uncovered`` and thus
        as items requiring a new approval if the current policy binds them.
        """
        if not isinstance(receipt, Mapping):
            raise EvidenceError("Legacy receipt must be a JSON object")

        descriptor = build_evidence(patch, outer=None, algorithm=algorithm)
        voucher = {key: receipt[key] for key in VOUCHER_MEMBERS if key in receipt}
        descriptor.voucher = voucher or None

        recorded_digest = (
            receipt.get("patch_digest")
            or receipt.get("patch_sha256")
            or receipt.get("digest")
            or receipt.get("sha256")
        )
        legacy_algorithm = receipt.get("algorithm") or receipt.get("digest_algorithm")
        descriptor.legacy = {
            "kind": "legacy-patch-only-signoff",
            "note": (
                "Old sign-offs attested the JSON Patch document only; "
                "outer/envelope fields were not covered."
            ),
            "digest_algorithm": legacy_algorithm if isinstance(legacy_algorithm, str) else DIGEST_ALGORITHM,
            "patch_digest": recorded_digest if isinstance(recorded_digest, str) else None,
            "receipt": dict(receipt),
        }
        return descriptor

    def compare(self, patch: Any = None, outer: Mapping[str, Any] | None = None) -> EvidenceVerdict:
        """Compare a candidate patch and outer fields against this descriptor."""
        patch_comparison: PatchComparison | None = None
        if patch is not None:
            canonical = canonicalize_patch(patch, algorithm=self.digest_algorithm)
            patch_comparison = _build_patch_comparison(
                expected_digests=[operation.digest for operation in self.operations],
                actual_digests=list(canonical.operation_digests),
                expected_digest=self.patch_digest,
                actual_digest=canonical.digest,
            )

        actual_outer: dict[str, str] = {}
        if outer is not None:
            if not isinstance(outer, Mapping):
                raise EvidenceError("Outer fields must be provided as a mapping")
            for name, value in outer.items():
                if not isinstance(name, str):
                    raise EvidenceError("Outer field names must be strings")
                actual_outer[name] = digest_text(
                    canonical_json(value), self.digest_algorithm
                )

        outer_verdicts: dict[str, OuterFieldVerdict] = {}
        for name, field_evidence in self.outer_fields.items():
            actual_digest = actual_outer.get(name)
            if name not in actual_outer:
                state = OuterFieldState.MISSING
            elif actual_digest == field_evidence.digest:
                state = OuterFieldState.COVERED_MATCH
            else:
                state = OuterFieldState.CHANGED
            outer_verdicts[name] = OuterFieldVerdict(
                name=name,
                state=state,
                expected_digest=field_evidence.digest,
                actual_digest=actual_digest,
            )
        for name, actual_digest in actual_outer.items():
            if name not in self.outer_fields:
                outer_verdicts[name] = OuterFieldVerdict(
                    name=name,
                    state=OuterFieldState.UNCOVERED,
                    expected_digest=None,
                    actual_digest=actual_digest,
                )

        changed_outer = sorted(
            name for name, verdict in outer_verdicts.items()
            if verdict.state is OuterFieldState.CHANGED
        )
        missing_outer = sorted(
            name for name, verdict in outer_verdicts.items()
            if verdict.state is OuterFieldState.MISSING
        )
        uncovered_outer = sorted(
            name for name, verdict in outer_verdicts.items()
            if verdict.state is OuterFieldState.UNCOVERED
        )

        patch_signed = patch_comparison is None or patch_comparison.canonical_equal
        covered_outer_ok = not changed_outer and not missing_outer
        receipt_reusable = patch_signed and covered_outer_ok

        fields_requiring_approval: list[str] = []
        if patch_comparison is not None and not patch_comparison.canonical_equal:
            fields_requiring_approval.append("patch")
        fields_requiring_approval.extend(changed_outer)
        fields_requiring_approval.extend(missing_outer)
        fields_requiring_approval.extend(uncovered_outer)

        reasons: list[str] = []
        if patch_comparison is not None:
            reasons.extend(patch_comparison.reasons)
        for name in changed_outer:
            reasons.append(f"Covered outer field {name!r} changed and needs new approval.")
        for name in missing_outer:
            reasons.append(f"Covered outer field {name!r} is missing and needs new approval.")
        for name in uncovered_outer:
            reasons.append(
                f"Outer field {name!r} was not covered by the existing sign-off; "
                "it must be explicitly approved and bound to a new evidence descriptor."
            )
        if receipt_reusable and not uncovered_outer:
            reasons.append("All attested canonical parts match; the existing receipt applies.")
        elif receipt_reusable and uncovered_outer:
            reasons.append(
                "The patch and every covered field match the existing receipt; "
                "only out-of-scope outer fields remain to be approved."
            )

        if patch_comparison is not None and not patch_comparison.canonical_equal:
            if patch_comparison.status is PatchState.ORDER_CHANGED:
                status = VerdictStatus.ORDER_CHANGED
            else:
                status = VerdictStatus.PATCH_CHANGED
        elif changed_outer or missing_outer:
            status = VerdictStatus.OUTER_CHANGED
        elif uncovered_outer:
            status = VerdictStatus.OUTER_SCOPE_EXTENSION
        else:
            status = VerdictStatus.MATCH

        return EvidenceVerdict(
            status=status,
            receipt_reusable=receipt_reusable,
            fields_requiring_approval=fields_requiring_approval,
            reasons=reasons,
            patch=patch_comparison,
            outer_fields=outer_verdicts,
            changed_outer_fields=changed_outer,
            uncovered_outer_fields=uncovered_outer,
            missing_outer_fields=missing_outer,
            descriptor_version=self.version,
        )


def build_evidence(
    patch: Any,
    outer: Mapping[str, Any] | None = None,
    *,
    voucher: Mapping[str, Any] | None = None,
    algorithm: str = DIGEST_ALGORITHM,
) -> EvidenceDescriptor:
    """Build a versioned :class:`EvidenceDescriptor` for ``patch``.

    ``outer`` is the mapping of envelope/outer fields that the new sign-off
    should explicitly cover. Pass ``None`` for a patch-only descriptor.
    """
    canonical = canonicalize_patch(patch, algorithm=algorithm)
    operations = [
        OperationEvidence(
            index=index,
            op=operation.get("op") if isinstance(operation.get("op"), str) else None,
            path=operation["path"],
            from_path=operation.get("from") if "from" in operation else None,
            digest=digest,
        )
        for index, (operation, digest) in enumerate(
            zip(canonical.operations, canonical.operation_digests)
        )
    ]
    outer_fields: dict[str, OuterFieldEvidence] = {}
    if outer is not None:
        if not isinstance(outer, Mapping):
            raise EvidenceError("Outer fields must be provided as a mapping")
        for name, value in outer.items():
            if not isinstance(name, str):
                raise EvidenceError("Outer field names must be strings")
            outer_fields[name] = OuterFieldEvidence(
                name=name,
                digest=digest_text(canonical_json(value), algorithm),
            )
    return EvidenceDescriptor(
        patch_digest=canonical.digest,
        operations=operations,
        digest_algorithm=algorithm,
        outer_fields=outer_fields,
        voucher=dict(voucher) if isinstance(voucher, Mapping) else None,
    )


#: Semantic alias for issuing a new signed-scope evidence descriptor.
issue_evidence = build_evidence

#: Common name for the versioned evidence descriptor / receipt description.
EvidenceReceipt = EvidenceDescriptor
Evidence = EvidenceDescriptor


def split_envelope(envelope: Mapping[str, Any]) -> tuple[Any, dict[str, Any]]:
    """Split a company record into ``(patch_document, outer_fields)``.

    The envelope must contain a ``patch`` member; every other member is treated
    as an outer field.
    """
    if not isinstance(envelope, Mapping):
        raise EvidenceError("Envelope must be a JSON object containing a 'patch' member")
    if PATCH_ENVELOPE_KEY not in envelope:
        raise EvidenceError(f"Envelope is missing the {PATCH_ENVELOPE_KEY!r} member")
    outer = {key: value for key, value in envelope.items() if key != PATCH_ENVELOPE_KEY}
    return envelope[PATCH_ENVELOPE_KEY], outer


def build_evidence_from_envelope(
    envelope: Mapping[str, Any],
    *,
    voucher: Mapping[str, Any] | None = None,
    algorithm: str = DIGEST_ALGORITHM,
) -> EvidenceDescriptor:
    """Build a descriptor covering both the envelope's ``patch`` and its outer fields."""
    patch, outer = split_envelope(envelope)
    return build_evidence(patch, outer=outer, voucher=voucher, algorithm=algorithm)


def legacy_digest_matches(receipt: Mapping[str, Any], raw_patch: str | bytes) -> bool | None:
    """Check a legacy receipt's raw-document digest against exact bytes/text.

    This verifies the old byte-level hash of the stored patch text. It is
    intentionally strict about formatting: reordering keys or reformatting the
    document changes the raw bytes and fails this check, which is why the
    canonical v1 evidence layer exists. Returns ``None`` when the receipt
    carries no recognizable digest.
    """
    recorded = (
        receipt.get("patch_digest")
        or receipt.get("patch_sha256")
        or receipt.get("digest")
        or receipt.get("sha256")
    )
    if not isinstance(recorded, str) or not recorded:
        return None
    algorithm = receipt.get("algorithm") or receipt.get("digest_algorithm") or DIGEST_ALGORITHM
    if not isinstance(algorithm, str):
        algorithm = DIGEST_ALGORITHM
    return digest_text(raw_patch, algorithm).lower() == recorded.lower()


def compare_evidence(
    receipt: EvidenceDescriptor | Mapping[str, Any] | str | bytes | bytearray,
    patch: Any = None,
    outer: Mapping[str, Any] | None = None,
) -> EvidenceVerdict:
    """Compare a candidate patch/outer record against a receipt or descriptor.

    ``receipt`` may be an :class:`EvidenceDescriptor`, its ``dict`` form, or
    its JSON text. Malformed or unsupported receipts produce an
    :class:`EvidenceVerdict` with ``invalid``/``version_unsupported`` status
    instead of raising, so offline workflows can branch on the status.
    """
    if isinstance(receipt, EvidenceDescriptor):
        descriptor = receipt
    elif isinstance(receipt, Mapping):
        try:
            descriptor = EvidenceDescriptor.from_dict(receipt)
        except UnsupportedEvidenceVersion as exc:
            return EvidenceVerdict(
                status=VerdictStatus.VERSION_UNSUPPORTED,
                receipt_reusable=False,
                fields_requiring_approval=["evidence_format"],
                reasons=[str(exc)],
                descriptor_version=exc.version if isinstance(exc.version, int) else None,
            )
        except EvidenceError as exc:
            return EvidenceVerdict(
                status=VerdictStatus.INVALID,
                receipt_reusable=False,
                fields_requiring_approval=[],
                reasons=[f"Unreadable evidence descriptor: {exc}"],
            )
    elif isinstance(receipt, (str, bytes, bytearray)):
        try:
            descriptor = EvidenceDescriptor.from_json(receipt)
        except EvidenceError as exc:
            return EvidenceVerdict(
                status=VerdictStatus.INVALID,
                receipt_reusable=False,
                fields_requiring_approval=[],
                reasons=[f"Unreadable evidence descriptor: {exc}"],
            )
    else:
        return EvidenceVerdict(
            status=VerdictStatus.INVALID,
            receipt_reusable=False,
            fields_requiring_approval=[],
            reasons=["Receipt must be an EvidenceDescriptor, a mapping, or JSON text"],
        )
    return descriptor.compare(patch, outer)


#: Short alias for :func:`compare_evidence`.
evaluate_receipt = compare_evidence

#: Verification-oriented alias for :func:`compare_evidence`.
verify_evidence = compare_evidence


__all__ = [
    "CANONICALIZATION_ID",
    "DIGEST_ALGORITHM",
    "EVIDENCE_VERSION",
    "PATCH_ENVELOPE_KEY",
    "SCHEMA_NAME",
    "CanonicalPatch",
    "EvidenceDescriptor",
    "EvidenceError",
    "EvidenceVerdict",
    "EvidenceReceipt",
    "Evidence",
    "OuterFieldEvidence",
    "OuterFieldState",
    "OperationEvidence",
    "PatchComparison",
    "PatchState",
    "UnsupportedEvidenceVersion",
    "VerdictStatus",
    "build_evidence",
    "build_evidence_from_envelope",
    "canonical_json",
    "canonicalize_patch",
    "compare_evidence",
    "compare_patches",
    "digest_text",
    "evaluate_receipt",
    "verify_evidence",
    "issue_evidence",
    "legacy_digest_matches",
    "normalize_operation",
    "normalize_pointer",
    "split_envelope",
    "load_patch_document",
]
