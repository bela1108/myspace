"""Static cross-check of PE version-resource declarations against a release registry.

A sealed installer package carries a version resource tree
(VS_VERSIONINFO -> StringFileInfo -> StringTable -> String) holding key/value
entries. A release registry independently records evidence digests (SHA-256)
for the fields that attest the package's provenance:

* 'product_identity'  -> 'ProductName'
* 'security_review'   -> 'FileDescription'
* 'original_resource' -> 'OriginalFilename'

This module harvests declarations from a parsed PE version tree and verifies
them against the registry. Each language (StringTable) is verified
independently, duplicate declarations that disagree are reported as
conflicts, and fields missing on either side are recorded as 'unknown'.
Every conflict keeps references to the two competing declarations so a
consumer can drill down from one conflicting registry record to the exact
pair of statements that compete with each other.
"""

import hashlib
from enum import Enum
from typing import Dict, List, NamedTuple, Optional, Tuple

__all__ = [
    "Conflict",
    "Declaration",
    "FIELD_KEYS",
    "Finding",
    "RegistryRecord",
    "Status",
    "UNKNOWN",
    "VerificationReport",
    "evidence_digest",
    "harvest_declarations",
    "verify_registry",
]

FIELD_KEYS = {
    "product_identity": "ProductName",
    "security_review": "FileDescription",
    "original_resource": "OriginalFilename",
}

KEY_TO_FIELD = {key: field for field, key in FIELD_KEYS.items()}

UNKNOWN = "unknown"


def evidence_digest(value):
    # type: (str) -> str
    """Return the registry-style SHA-256 evidence digest of a declared value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize(raw):
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    return text.replace("\x00", "").strip()


class Status(Enum):
    MATCH = "match"
    CONFLICT = "conflict"
    UNKNOWN = "unknown"


class Declaration(NamedTuple):
    """A single statement about an evidence field.

    Resource declarations carry the declared 'value'; registry declarations
    carry only the registered evidence 'digest' ('value' is None).
    """

    field: str
    language: Optional[str]
    value: Optional[str]
    digest: str
    origin: str

    @classmethod
    def from_value(cls, field, language, value, origin):
        return cls(field, language, value, evidence_digest(value), origin)

    @classmethod
    def from_digest(cls, field, digest, origin):
        return cls(field, None, None, digest, origin)

    def describe(self):
        shown = self.value if self.value is not None else UNKNOWN
        return "{}: {}={!r} (sha256:{})".format(
            self.origin, self.field, shown, self.digest
        )


class RegistryRecord(NamedTuple):
    """One release-registry entry: independent evidence digests per field."""

    record_id: str
    digests: Dict[str, str]

    def declaration_for(self, field):
        digest = self.digests.get(field)
        if digest is None:
            return None
        return Declaration.from_digest(
            field, digest, "registry:{}".format(self.record_id)
        )


class Conflict(NamedTuple):
    """A contradiction between exactly two competing declarations."""

    record_id: str
    field: str
    language: Optional[str]
    reason: str
    parties: Tuple[Declaration, Declaration]

    def describe(self):
        lines = [
            "conflict on {} (record {}, lang {}): {}".format(
                self.field, self.record_id, self.language or UNKNOWN, self.reason
            )
        ]
        lines.extend("  " + party.describe() for party in self.parties)
        return "\n".join(lines)


class Finding(NamedTuple):
    """Outcome of verifying one registry record against one field/language."""

    record_id: str
    field: str
    language: Optional[str]
    status: Status
    declarations: Tuple[Declaration, ...]
    conflict: Optional[Conflict]
    detail: str


def harvest_declarations(pe):
    """Collect evidence-field declarations from a parsed PE version tree.

    Works with the structures pefile produces: 'pe.FileInfo' is a list of
    lists of StringFileInfo/VarFileInfo structures, each StringFileInfo has a
    'StringTable' list, and each StringTable exposes 'LangID' plus an
    'entries' mapping of key/value pairs.
    """
    declarations = []
    for file_info_entry in getattr(pe, "FileInfo", None) or []:
        if isinstance(file_info_entry, (list, tuple)):
            structures = file_info_entry
        else:
            structures = [file_info_entry]
        for structure in structures:
            tables = getattr(structure, "StringTable", None) or []
            for table_index, table in enumerate(tables):
                language = _normalize(getattr(table, "LangID", b"")) or UNKNOWN
                origin = "resource:StringFileInfo/StringTable[{}](lang={})".format(
                    table_index, language
                )
                entries = getattr(table, "entries", None) or {}
                for raw_key, raw_value in entries.items():
                    field = KEY_TO_FIELD.get(_normalize(raw_key))
                    if field is None:
                        continue
                    declarations.append(
                        Declaration.from_value(
                            field, language, _normalize(raw_value), origin
                        )
                    )
    return declarations


def _verify_field(record, field, declarations):
    registry_decl = record.declaration_for(field)
    if registry_decl is None:
        return [
            Finding(
                record.record_id,
                field,
                None,
                Status.UNKNOWN,
                tuple(),
                None,
                "registry has no evidence digest for this field",
            )
        ]

    by_language = {}
    for decl in declarations:
        if decl.field == field:
            by_language.setdefault(decl.language or UNKNOWN, []).append(decl)

    if not by_language:
        return [
            Finding(
                record.record_id,
                field,
                None,
                Status.UNKNOWN,
                tuple(),
                None,
                "field absent from the version resource tree",
            )
        ]

    findings = []
    for language in sorted(by_language):
        decls = by_language[language]
        distinct = []
        for decl in decls:
            if decl.digest not in {seen.digest for seen in distinct}:
                distinct.append(decl)
        if len(distinct) > 1:
            conflict = Conflict(
                record.record_id,
                field,
                language,
                "duplicate declarations disagree",
                (distinct[0], distinct[1]),
            )
            findings.append(
                Finding(
                    record.record_id,
                    field,
                    language,
                    Status.CONFLICT,
                    tuple(decls),
                    conflict,
                    "",
                )
            )
        elif distinct[0].digest != registry_decl.digest:
            conflict = Conflict(
                record.record_id,
                field,
                language,
                "resource declaration does not match registry evidence",
                (registry_decl, distinct[0]),
            )
            findings.append(
                Finding(
                    record.record_id,
                    field,
                    language,
                    Status.CONFLICT,
                    tuple(decls),
                    conflict,
                    "",
                )
            )
        else:
            findings.append(
                Finding(
                    record.record_id,
                    field,
                    language,
                    Status.MATCH,
                    tuple(decls),
                    None,
                    "",
                )
            )
    return findings


class VerificationReport:
    """Findings for every checked registry record, field, and language."""

    def __init__(self, findings):
        self.findings = list(findings)

    def for_record(self, record_id):
        return [f for f in self.findings if f.record_id == record_id]

    def conflicts(self):
        return [f.conflict for f in self.findings if f.conflict is not None]

    def drill_down(self, record_id):
        """Return the competing declaration pairs behind a record's conflicts."""
        return [
            f.conflict.parties
            for f in self.for_record(record_id)
            if f.conflict is not None
        ]

    def render(self):
        lines = []
        for finding in self.findings:
            language = finding.language or UNKNOWN
            lines.append(
                "[{}] record={} field={} lang={}".format(
                    finding.status.value, finding.record_id, finding.field, language
                )
            )
            if finding.detail:
                lines.append("  detail: " + finding.detail)
            if finding.conflict is not None:
                lines.append("  reason: " + finding.conflict.reason)
                for party in finding.conflict.parties:
                    lines.append("  - " + party.describe())
        return "\n".join(lines)


def verify_registry(records, declarations):
    """Verify every registry record against the harvested declarations."""
    findings = []
    for record in records:
        for field in FIELD_KEYS:
            findings.extend(_verify_field(record, field, declarations))
    return VerificationReport(findings)
