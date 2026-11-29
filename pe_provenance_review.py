"""Read-only comparison of resource provenance for paired PE artifacts.

The reviewer receives two already-paired PE files, a set of locally
approved static metadata items, and (optionally) the component-source
claims from a public manifest.  The review keeps three kinds of evidence
separate:

* resource records: the resource directory path, data RVA, file offset,
  size, code page and SHA-256 of every leaf in the resource tree;
* version information: both ``VS_FIXEDFILEINFO`` values and every
  ``StringFileInfo`` item, each tied back to the resource record that
  supplied it; and
* file identity: the SHA-256 and static PE facts of the artifact.  A
  matching file name is deliberately not treated as identity.

An approval is evidence-bound.  Its checks are evaluated against the old
snapshot and the new snapshot independently.  It can move to the new
artifact only when exactly one item in the new snapshot satisfies every
check.  Checks that only mention a name or a path are not sufficient to
move an approval; a shared name with a different file identity cannot be
used as the old approval.

The comparator is offline and read-only.  It never rewrites either
artifact.  ``offline_compare`` returns a :class:`ComparisonReport`; the
report can be rendered as text or serialized as a JSON receipt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple

import pefile


# A display-only change must be one of these version string fields.  The
# product name is intentionally not here: the scenario states that both
# artifacts keep the same product name.
DISPLAY_ONLY_FIELDS = frozenset({"FileDescription"})

_RESOURCE_TYPE_NAMES = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}


@dataclass(frozen=True)
class FileIdentity:
    """Static identity facts for one artifact.

    ``sha256`` is the identity.  ``basename`` is kept for display and for
    detecting the unsafe case where two different files share a name.
    """

    path: str
    basename: str
    size: int
    sha256: str
    machine: int
    timestamp: int
    number_of_sections: int
    checksum: int
    size_of_image: int
    pe_type: str

    def as_dict(self):
        return {
            "path": self.path,
            "basename": self.basename,
            "size": self.size,
            "sha256": self.sha256,
            "machine": f"0x{self.machine:04X}",
            "timestamp": self.timestamp,
            "number_of_sections": self.number_of_sections,
            "checksum": f"0x{self.checksum:08X}",
            "size_of_image": f"0x{self.size_of_image:08X}",
            "pe_type": self.pe_type,
        }


@dataclass(frozen=True)
class ResourceRecord:
    """One leaf of the PE resource directory."""

    artifact_path: str
    type_id: Optional[int]
    type_name: str
    name_id: Optional[int]
    name: str
    language: int
    rva: int
    size: int
    file_offset: int
    code_page: int
    sha256: str
    directory_source: str

    @property
    def key(self):
        return "%s/%s/0x%04X" % (self.type_name, self.name, self.language)

    @property
    def source(self):
        """Human-readable origin of the record inside the artifact."""
        return "%s@0x%X (RVA 0x%X)" % (
            self.artifact_path,
            self.file_offset,
            self.rva,
        )

    def as_dict(self):
        return {
            "key": self.key,
            "type_id": self.type_id,
            "type": self.type_name,
            "name_id": self.name_id,
            "name": self.name,
            "language": "0x%04X" % self.language,
            "source": self.source,
            "directory_source": self.directory_source,
            "rva": "0x%X" % self.rva,
            "file_offset": "0x%X" % self.file_offset,
            "size": self.size,
            "code_page": self.code_page,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class VersionItem:
    """One static version value and the resource that supplied it."""

    key: str
    value: str
    table: str
    kind: str
    source_resource: str
    resource_sha256: str
    key_offset: Optional[int]
    value_offset: Optional[int]

    @property
    def full_key(self):
        if self.table:
            return "%s/%s" % (self.table, self.key)
        return self.key

    def as_dict(self):
        return {
            "key": self.key,
            "full_key": self.full_key,
            "value": self.value,
            "table": self.table,
            "value_kind": self.kind,
            "source_resource": self.source_resource,
            "resource_sha256": self.resource_sha256,
            "key_offset": self.key_offset,
            "value_offset": self.value_offset,
        }


@dataclass(frozen=True)
class ArtifactSnapshot:
    identity: FileIdentity
    resources: Tuple[ResourceRecord, ...]
    version_items: Tuple[VersionItem, ...]
    warnings: Tuple[str, ...] = ()

    def as_dict(self):
        return {
            "identity": self.identity.as_dict(),
            "resources": [item.as_dict() for item in self.resources],
            "version_information": [item.as_dict() for item in self.version_items],
            "parser_warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class ApprovalCheck:
    kind: str
    value: str
    path: str = ""

    def as_dict(self):
        result = {"kind": self.kind, "value": self.value}
        if self.path:
            result["path"] = self.path
        return result


@dataclass(frozen=True)
class Approval:
    approval_id: str
    item: str
    value: str
    checks: Tuple[ApprovalCheck, ...] = ()

    def as_dict(self):
        return {
            "id": self.approval_id,
            "item": self.item,
            "value": self.value,
            "checks": [check.as_dict() for check in self.checks],
        }


@dataclass(frozen=True)
class ApprovalResult:
    approval: Approval
    status: str
    reason: str
    evidence: Optional[Dict[str, Any]] = None

    def as_dict(self):
        result = {
            "id": self.approval.approval_id,
            "item": self.approval.item,
            "value": self.approval.value,
            "status": self.status,
            "reason": self.reason,
        }
        if self.evidence is not None:
            result["evidence"] = self.evidence
        return result


@dataclass(frozen=True)
class VersionChange:
    key: str
    full_key: str
    old_value: Optional[str]
    new_value: Optional[str]
    old_source: Optional[str]
    new_source: Optional[str]

    @property
    def changed(self):
        return self.old_value != self.new_value

    def as_dict(self):
        return {
            "key": self.key,
            "full_key": self.full_key,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "old_source": self.old_source,
            "new_source": self.new_source,
            "changed": self.changed,
            "display_field": self.key in DISPLAY_ONLY_FIELDS,
        }


@dataclass(frozen=True)
class ResourceChange:
    key: str
    change: str
    old: Optional[ResourceRecord]
    new: Optional[ResourceRecord]

    def as_dict(self):
        return {
            "key": self.key,
            "change": self.change,
            "old_sha256": self.old.sha256 if self.old else None,
            "new_sha256": self.new.sha256 if self.new else None,
            "old_source": self.old.source if self.old else None,
            "new_source": self.new.source if self.new else None,
        }


@dataclass(frozen=True)
class PublicClaim:
    """A public manifest statement about where a component came from.

    ``artifact`` names the artifact the claim is about.  ``source_artifact``
    and ``source_sha256`` name the component source that the manifest says
    was used.  ``resource``/``resource_sha256`` optionally pin the exact
    resource record that should carry the component.
    """

    component: str
    artifact: str = ""
    source_artifact: str = ""
    source_sha256: str = ""
    resource: str = ""
    resource_sha256: str = ""

    def as_dict(self):
        return {
            "component": self.component,
            "artifact": self.artifact,
            "source_artifact": self.source_artifact,
            "source_sha256": self.source_sha256,
            "resource": self.resource,
            "resource_sha256": self.resource_sha256,
        }


@dataclass(frozen=True)
class SourceConflict:
    code: str
    subject: str
    detail: str
    claimed: Dict[str, Any] = field(default_factory=dict)
    observed: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self):
        return {
            "code": self.code,
            "subject": self.subject,
            "detail": self.detail,
            "claimed": self.claimed,
            "observed": self.observed,
        }


@dataclass(frozen=True)
class ComparisonReport:
    old: ArtifactSnapshot
    new: ArtifactSnapshot
    approvals: Tuple[ApprovalResult, ...]
    resource_changes: Tuple[ResourceChange, ...]
    version_changes: Tuple[VersionChange, ...]
    source_conflicts: Tuple[SourceConflict, ...]
    claims: Tuple[PublicClaim, ...] = ()

    @property
    def changed_display_fields(self):
        return [
            item.key
            for item in self.version_changes
            if item.changed and item.key in DISPLAY_ONLY_FIELDS
        ]

    @property
    def changed_non_display_items(self):
        return [
            item.key
            for item in self.version_changes
            if item.changed and item.key not in DISPLAY_ONLY_FIELDS
        ]

    @property
    def non_version_resource_changes(self):
        return [
            item
            for item in self.resource_changes
            if item.change != "unchanged"
            and not item.key.startswith("RT_VERSION/")
        ]

    @property
    def display_name_only(self):
        old_version_resources = {
            item.key for item in self.old.resources if item.type_name == "RT_VERSION"
        }
        new_version_resources = {
            item.key for item in self.new.resources if item.type_name == "RT_VERSION"
        }
        changed = [item for item in self.version_changes if item.changed]
        return (
            not self.source_conflicts
            and bool(old_version_resources)
            and old_version_resources == new_version_resources
            and len(self.changed_display_fields) == 1
            and len(changed) == 1
            and changed[0].old_source == changed[0].new_source
            and not self.changed_non_display_items
            and not self.non_version_resource_changes
        )

    @property
    def kind(self):
        if self.source_conflicts:
            return "source-conflict"
        if self.display_name_only:
            return "display-name-only"
        return "review-required"

    @property
    def confirmed(self):
        return self.kind == "display-name-only"

    @property
    def same_identity(self):
        return self.old.identity.sha256 == self.new.identity.sha256

    @property
    def same_name(self):
        return self.old.identity.basename == self.new.identity.basename

    def transferred(self):
        return [item for item in self.approvals if item.status == "transferred"]

    def retained(self):
        return [item for item in self.approvals if item.status == "retained-old"]

    def rejected(self):
        return [
            item
            for item in self.approvals
            if item.status not in ("transferred", "retained-old")
        ]

    def as_dict(self):
        summary = _summary(self)
        return {
            "receipt": self.kind,
            "confirmed": self.confirmed,
            "summary": summary,
            "old": self.old.as_dict(),
            "new": self.new.as_dict(),
            "file_identity": {
                "same_identity": self.same_identity,
                "same_name": self.same_name,
                "note": _identity_note(self),
            },
            "resource_changes": [item.as_dict() for item in self.resource_changes],
            "version_changes": [item.as_dict() for item in self.version_changes],
            "display_name_only": {
                "confirmed": self.display_name_only,
                "changed_display_fields": self.changed_display_fields,
                "changed_non_display_items": self.changed_non_display_items,
                "changed_non_version_resources": [
                    item.key for item in self.non_version_resource_changes
                ],
            },
            "source_conflicts": [item.as_dict() for item in self.source_conflicts],
            "public_claims": [item.as_dict() for item in self.claims],
            "approvals": {
                "transferred": [item.as_dict() for item in self.transferred()],
                "retained_old": [item.as_dict() for item in self.retained()],
                "rejected": [item.as_dict() for item in self.rejected()],
            },
        }


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _decode(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "backslashreplace")
    return str(value)


def _resource_type_name(type_id, explicit_name):
    if explicit_name:
        return _decode(explicit_name)
    if type_id is None:
        return "RT_UNKNOWN"
    return pefile.RESOURCE_TYPE.get(type_id) or _RESOURCE_TYPE_NAMES.get(
        type_id, "RT_%d" % type_id
    )


def _entry_name(entry):
    if getattr(entry, "name", None) is not None:
        return _decode(entry.name)
    entry_id = getattr(entry, "id", None)
    return str(entry_id) if entry_id is not None else "?"


def _entry_id(entry):
    return getattr(entry, "id", None)


def _walk_resources(pe, entry, artifact_path, stack, result):
    if hasattr(entry, "directory"):
        for child in entry.directory.entries:
            _walk_resources(pe, child, artifact_path, stack + [child], result)
        return

    data = getattr(entry, "data", None)
    if data is None:
        return

    # The directory has three conventional levels: type, name, language.
    # Preserve what was actually present instead of assuming exactly three.
    type_entry = stack[0] if stack else entry
    name_entry = stack[1] if len(stack) > 1 else entry
    type_id = _entry_id(type_entry)
    type_name = _resource_type_name(type_id, getattr(type_entry, "name", None))
    name_id = _entry_id(name_entry)
    name = _entry_name(name_entry)
    language = (getattr(data, "lang", 0) or 0) | (
        (getattr(data, "sublang", 0) or 0) << 10
    )

    rva = int(data.struct.OffsetToData)
    size = int(data.struct.Size)
    try:
        file_offset = int(pe.get_offset_from_rva(rva))
    except Exception:  # PEFormatError or malformed range
        file_offset = -1
    try:
        raw = pe.get_data(rva, size)
    except Exception:
        raw = b""

    labels = []
    for index, part in enumerate(stack):
        label = _entry_name(part)
        if index == 0:
            label = _resource_type_name(_entry_id(part), getattr(part, "name", None))
        elif index == len(stack) - 1:
            lang = (getattr(data, "lang", 0) or 0) | (
                (getattr(data, "sublang", 0) or 0) << 10
            )
            label = "0x%04X" % lang
        labels.append(label)

    result.append(
        ResourceRecord(
            artifact_path=artifact_path,
            type_id=type_id,
            type_name=type_name,
            name_id=name_id,
            name=name,
            language=language,
            rva=rva,
            size=size,
            file_offset=file_offset,
            code_page=int(data.struct.CodePage),
            sha256=_sha256(raw),
            directory_source="/".join(labels),
        )
    )


def _extract_resources(pe, artifact_path):
    result = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return tuple()
    for entry in root.entries:
        _walk_resources(pe, entry, artifact_path, [entry], result)
    return tuple(result)


def _version_string(value):
    # pefile decodes version strings from UTF-16 in the file and exposes
    # them as UTF-8 bytes (or as text on some code paths).
    return _decode(value)


def _version_items(pe, resources):
    version_resources = [item for item in resources if item.type_name == "RT_VERSION"]
    if not version_resources:
        return tuple()

    vinfos = list(getattr(pe, "VS_VERSIONINFO", []) or [])
    fixed_infos = list(getattr(pe, "VS_FIXEDFILEINFO", []) or [])
    file_infos = list(getattr(pe, "FileInfo", []) or [])
    items = []

    for index, vinfo in enumerate(vinfos):
        try:
            info_offset = int(vinfo.get_file_offset())
        except Exception:
            info_offset = None
        resource = next(
            (item for item in version_resources if item.file_offset == info_offset),
            None,
        )
        if resource is None:
            resource = version_resources[min(index, len(version_resources) - 1)]

        fixed = fixed_infos[index] if index < len(fixed_infos) else None
        if fixed is not None:
            items.extend(_fixed_items(fixed, resource))

        for file_info in file_infos[index] if index < len(file_infos) else []:
            key = _decode(getattr(file_info, "Key", b""))
            if not key.startswith("StringFileInfo"):
                continue
            for table in getattr(file_info, "StringTable", []) or []:
                table_name = _decode(getattr(table, "LangID", b""))
                offsets = getattr(table, "entries_offsets", {}) or {}
                for key_bytes, value_bytes in (getattr(table, "entries", {}) or {}).items():
                    key_text = _decode(key_bytes)
                    value_text = _version_string(value_bytes)
                    key_offset, value_offset = offsets.get(key_bytes, (None, None))
                    items.append(
                        VersionItem(
                            key=key_text,
                            value=value_text,
                            table=table_name,
                            kind="string",
                            source_resource=resource.key,
                            resource_sha256=resource.sha256,
                            key_offset=key_offset,
                            value_offset=value_offset,
                        )
                    )

    # A malformed version resource may not have produced VS_VERSIONINFO.
    # Keep the record itself visible without inventing values.
    if not items:
        for resource in version_resources:
            items.append(
                VersionItem(
                    key="VS_VERSION_INFO",
                    value="<unparsed>",
                    table="",
                    kind="unparsed",
                    source_resource=resource.key,
                    resource_sha256=resource.sha256,
                    key_offset=None,
                    value_offset=None,
                )
            )
    return tuple(items)


def _fixed_items(fixed, resource):
    def version_pair(ms, ls):
        return "%d.%d.%d.%d" % (
            (ms >> 16) & 0xFFFF,
            ms & 0xFFFF,
            (ls >> 16) & 0xFFFF,
            ls & 0xFFFF,
        )

    try:
        offset = int(fixed.get_file_offset())
    except Exception:
        offset = None
    fields = (
        ("FileVersion", version_pair(fixed.FileVersionMS, fixed.FileVersionLS)),
        ("ProductVersion", version_pair(fixed.ProductVersionMS, fixed.ProductVersionLS)),
        ("FileFlags", "0x%08X" % fixed.FileFlags),
        ("FileFlagsMask", "0x%08X" % fixed.FileFlagsMask),
        ("FileOS", "0x%08X" % fixed.FileOS),
        ("FileType", "0x%08X" % fixed.FileType),
        ("FileSubtype", "0x%08X" % fixed.FileSubtype),
    )
    return [
        VersionItem(
            key="Fixed:%s" % key,
            value=value,
            table="VS_FIXEDFILEINFO",
            kind="fixed",
            source_resource=resource.key,
            resource_sha256=resource.sha256,
            key_offset=offset,
            value_offset=offset,
        )
        for key, value in fields
    ]


def snapshot(pe, source="<memory>"):
    """Build a read-only :class:`ArtifactSnapshot` from a PE instance."""
    data = pe.__data__
    identity = FileIdentity(
        path=str(source),
        basename=os.path.basename(str(source)),
        size=len(data),
        sha256=_sha256(data),
        machine=int(pe.FILE_HEADER.Machine),
        timestamp=int(pe.FILE_HEADER.TimeDateStamp),
        number_of_sections=int(pe.FILE_HEADER.NumberOfSections),
        checksum=int(pe.OPTIONAL_HEADER.CheckSum),
        size_of_image=int(pe.OPTIONAL_HEADER.SizeOfImage),
        pe_type="PE32+" if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else "PE32",
    )
    resources = _extract_resources(pe, identity.path)
    version_items = _version_items(pe, resources)
    warnings = tuple(str(item) for item in (getattr(pe, "get_warnings", lambda: [])() or []))
    return ArtifactSnapshot(
        identity=identity,
        resources=resources,
        version_items=version_items,
        warnings=warnings,
    )


def snapshot_file(path):
    """Read ``path`` once, without writing to it, and snapshot its PE data."""
    with open(path, "rb") as handle:
        data = handle.read()
    with pefile.PE(data=data) as pe:
        return snapshot(pe, source=str(path))


def _coerce_snapshot(value):
    if isinstance(value, ArtifactSnapshot):
        return value
    if isinstance(value, (str, bytes, os.PathLike)):
        return snapshot_file(value)
    return snapshot(value, source=getattr(value, "__name__", "<memory>"))


def _resource_map(snapshot_value):
    result = {}
    for item in snapshot_value.resources:
        result.setdefault(item.key, []).append(item)
    return result


def _version_map(snapshot_value):
    result = {}
    for item in snapshot_value.version_items:
        result.setdefault((item.table, item.key), []).append(item)
    return result


def _compare_resources(old, new):
    old_map = _resource_map(old)
    new_map = _resource_map(new)
    changes = []
    for key in sorted(set(old_map) | set(new_map)):
        old_items = old_map.get(key, [])
        new_items = new_map.get(key, [])
        if len(old_items) == 1 and len(new_items) == 1:
            old_item, new_item = old_items[0], new_items[0]
            change = "unchanged" if old_item.sha256 == new_item.sha256 else "content-changed"
            changes.append(ResourceChange(key, change, old_item, new_item))
        elif old_items and not new_items:
            for old_item in old_items:
                changes.append(ResourceChange(key, "removed", old_item, None))
        elif new_items and not old_items:
            for new_item in new_items:
                changes.append(ResourceChange(key, "added", None, new_item))
        else:
            # Duplicate resource keys are kept as separate observations; do
            # not collapse them just because their labels look alike.
            for old_item in old_items:
                match = next(
                    (item for item in new_items if item.sha256 == old_item.sha256),
                    None,
                )
                if match is None:
                    changes.append(ResourceChange(key, "content-changed", old_item, None))
                else:
                    changes.append(ResourceChange(key, "unchanged", old_item, match))
            for new_item in new_items:
                if not any(item.sha256 == new_item.sha256 for item in old_items):
                    changes.append(ResourceChange(key, "added", None, new_item))
    return tuple(changes)


def _compare_versions(old, new):
    old_map = _version_map(old)
    new_map = _version_map(new)
    changes = []
    for map_key in sorted(set(old_map) | set(new_map)):
        table, key = map_key
        old_items = old_map.get(map_key, [])
        new_items = new_map.get(map_key, [])
        old_item = old_items[0] if old_items else None
        new_item = new_items[0] if new_items else None
        changes.append(
            VersionChange(
                key=key,
                full_key=old_item.full_key if old_item else new_item.full_key,
                old_value=old_item.value if old_item else None,
                new_value=new_item.value if new_item else None,
                old_source=old_item.source_resource if old_item else None,
                new_source=new_item.source_resource if new_item else None,
            )
        )
    return tuple(changes)


def _primary_value(kind, candidate):
    if kind == "file":
        return candidate.sha256
    if kind == "resource":
        return candidate.sha256
    return candidate.value


def _candidate_kind(item):
    if item in ("file", "file-identity", "file_identity", "identity"):
        return "file", ""
    if item in ("version", "version_info", "version-field", "version_field"):
        return "version", ""
    if item in ("resource", "resource-record", "resource_record"):
        return "resource", ""
    for separator in (":", "."):
        kind, found, selector = item.partition(separator)
        if not found:
            continue
        if kind in ("version", "version_info", "version-field", "version_field"):
            return "version", selector
        if kind in ("resource", "resource-record", "resource_record"):
            return "resource", selector
        if kind in ("file", "file-identity", "file_identity", "identity"):
            return "file", selector
    # Be permissive for a bare version key such as ``ProductName``.
    return "version", item


def _candidates(snapshot_value, item):
    kind, selector = _candidate_kind(item)
    if kind == "file":
        return [("file", snapshot_value.identity)]
    if kind == "resource":
        return [
            ("resource", resource)
            for resource in snapshot_value.resources
            if not selector or resource.key == selector or resource.source == selector
        ]
    return [
        ("version", version)
        for version in snapshot_value.version_items
        if not selector
        or version.key == selector
        or version.full_key == selector
    ]


def _check_matches(check, kind, candidate, snapshot_value):
    if check.kind in ("file_sha256", "identity_sha256", "sha256"):
        return snapshot_value.identity.sha256 == check.value
    if check.kind in ("file_name", "filename", "name"):
        return snapshot_value.identity.basename == os.path.basename(check.value)
    if check.kind in ("file_size", "size"):
        return str(snapshot_value.identity.size) == str(check.value)
    if check.kind in ("resource_sha256", "resource_digest"):
        return kind == "resource" and candidate.sha256 == check.value
    if check.kind in ("resource_path", "resource_key", "resource_source"):
        return kind == "resource" and (
            candidate.key == check.value or candidate.source == check.value
        )
    if check.kind in ("resource_offset", "file_offset"):
        if kind != "resource":
            return False
        try:
            return candidate.file_offset == int(str(check.value), 0)
        except ValueError:
            return False
    if check.kind in ("version_value", "item_value", "value", "approved_value"):
        return kind == "version" and candidate.value == check.value
    if check.kind in ("version_path", "version_full_key"):
        return kind == "version" and (
            candidate.full_key == check.value or candidate.key == check.value
        )
    if check.kind in ("version_resource", "source_resource"):
        return kind == "version" and candidate.source_resource == check.value
    if check.kind == "version_table":
        return kind == "version" and candidate.table == check.value
    return False


_STRONG_CHECKS = frozenset(
    {"file_sha256", "identity_sha256", "sha256", "resource_sha256", "resource_digest", "version_value", "item_value", "value", "approved_value"}
)
_WEAK_CHECK_NAMES = frozenset(
    {
        "file_name",
        "filename",
        "name",
        "resource_path",
        "resource_key",
        "resource_source",
        "version_path",
        "version_full_key",
        "version_resource",
        "source_resource",
        "version_table",
        "file_size",
        "size",
        "resource_offset",
        "file_offset",
    }
)


def _checks_for(approval):
    if approval.checks:
        return approval.checks
    kind, _ = _candidate_kind(approval.item)
    if kind == "file":
        if _looks_like_sha256(approval.value):
            return (ApprovalCheck("file_sha256", approval.value),)
        return (ApprovalCheck("file_name", approval.value),)
    if kind == "resource":
        if _looks_like_sha256(approval.value):
            return (ApprovalCheck("resource_sha256", approval.value),)
        return (ApprovalCheck("resource_path", approval.value),)
    return (ApprovalCheck("version_value", approval.value),)


def _looks_like_sha256(value):
    if len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _match_candidates(snapshot_value, approval):
    checks = _checks_for(approval)
    if not any(check.kind in _STRONG_CHECKS for check in checks):
        return None, "checks use only a name or path, not identity-bearing evidence"
    if any(check.kind not in _STRONG_CHECKS and check.kind not in _WEAK_CHECK_NAMES for check in checks):
        return [], "unknown approval check kind"

    matches = []
    for kind, candidate in _candidates(snapshot_value, approval.item):
        if all(
            _check_matches(check, kind, candidate, snapshot_value)
            for check in checks
        ):
            if _primary_value(kind, candidate) == approval.value or not approval.value:
                matches.append((kind, candidate))
    return matches, ""


def _evidence(kind, candidate, snapshot_value):
    if kind == "file":
        result = {"kind": "file"}
        result.update(candidate.as_dict())
        return result
    if kind == "resource":
        result = {"kind": "resource"}
        result.update(candidate.as_dict())
        return result
    result = {"kind": "version", "value": candidate.value}
    result.update(candidate.as_dict())
    result["artifact"] = snapshot_value.identity.path
    result["file_sha256"] = snapshot_value.identity.sha256
    return result


def _apply_approval(old, new, approval):
    old_matches, old_reason = _match_candidates(old, approval)
    if old_matches is None:
        return ApprovalResult(approval, "rejected", old_reason)
    if len(old_matches) == 0:
        return ApprovalResult(
            approval,
            "unmatched",
            "approval does not describe any single item in the old artifact",
        )
    if len(old_matches) > 1:
        return ApprovalResult(
            approval,
            "rejected",
            "approval matches more than one item in the old artifact",
        )

    old_kind, old_candidate = old_matches[0]
    new_matches, new_reason = _match_candidates(new, approval)
    if new_matches is None:
        return ApprovalResult(approval, "rejected", new_reason)
    if len(new_matches) == 1:
        new_kind, new_candidate = new_matches[0]
        return ApprovalResult(
            approval,
            "transferred",
            "new evidence satisfies every check condition",
            _evidence(new_kind, new_candidate, new),
        )
    if len(new_matches) > 1:
        return ApprovalResult(
            approval,
            "rejected",
            "new evidence is ambiguous: several items satisfy the checks",
        )
    return ApprovalResult(
        approval,
        "retained-old",
        "new evidence does not satisfy the checks: %s" % (new_reason or "no matching item"),
        _evidence(old_kind, old_candidate, old),
    )


def _source_conflicts(old, new, claims):
    conflicts = []

    # A value that is identical but now comes from a different resource
    # record is not the same source, even when the displayed text matches.
    old_versions = {}
    for item in old.version_items:
        if item.kind == "string":
            old_versions.setdefault(item.key, []).append(item)
    for item in new.version_items:
        if item.kind != "string":
            continue
        for previous in old_versions.get(item.key, []):
            if previous.value == item.value:
                source_changed = (
                    previous.source_resource != item.source_resource
                    or previous.table != item.table
                )
            else:
                source_changed = False
            if source_changed:
                conflicts.append(
                    SourceConflict(
                        code="version-source-moved",
                        subject=item.full_key,
                        detail=(
                            "the value is unchanged but is supplied by a different "
                            "resource record in the new artifact"
                        ),
                        claimed={
                            "source_resource": previous.source_resource,
                            "table": previous.table,
                        },
                        observed={
                            "source_resource": item.source_resource,
                            "table": item.table,
                        },
                    )
                )
                break

    for claim in claims:
        applicable = (
            not claim.artifact
            or os.path.basename(claim.artifact) == new.identity.basename
            or claim.artifact == new.identity.path
        )
        if not applicable:
            continue

        if claim.source_sha256:
            claimed_source_name = os.path.basename(claim.source_artifact) if claim.source_artifact else ""
            if claimed_source_name == new.identity.basename and claim.source_sha256 != new.identity.sha256:
                conflicts.append(
                    SourceConflict(
                        code="same-name-different-file",
                        subject=claim.component,
                        detail=(
                            "the public manifest names the same file but pins a different "
                            "file identity; a shared name cannot carry the old approval"
                        ),
                        claimed={
                            "source_artifact": claim.source_artifact,
                            "source_sha256": claim.source_sha256,
                        },
                        observed={
                            "artifact": new.identity.basename,
                            "sha256": new.identity.sha256,
                        },
                    )
                )
            if claim.source_sha256 == old.identity.sha256 and old.identity.sha256 != new.identity.sha256:
                conflicts.append(
                    SourceConflict(
                        code="stale-source-identity",
                        subject=claim.component,
                        detail=(
                            "the public manifest still carries the previous artifact's "
                            "identity as the component source"
                        ),
                        claimed={"source_sha256": claim.source_sha256},
                        observed={"new_sha256": new.identity.sha256},
                    )
                )

        if claim.resource:
            old_resources = [item for item in old.resources if item.key == claim.resource]
            new_resources = [item for item in new.resources if item.key == claim.resource]
            if not new_resources:
                conflicts.append(
                    SourceConflict(
                        code="claimed-resource-missing",
                        subject=claim.resource,
                        detail="the public manifest names a resource record absent from the new artifact",
                        claimed=claim.as_dict(),
                        observed={"resource_keys": [item.key for item in new.resources]},
                    )
                )
            elif len(new_resources) > 1:
                conflicts.append(
                    SourceConflict(
                        code="claimed-resource-ambiguous",
                        subject=claim.resource,
                        detail="several new resource records share the claimed key",
                        claimed=claim.as_dict(),
                        observed={"count": len(new_resources)},
                    )
                )
            else:
                observed_resource = new_resources[0]
                if claim.resource_sha256 and claim.resource_sha256 != observed_resource.sha256:
                    conflicts.append(
                        SourceConflict(
                            code="resource-source-digest-mismatch",
                            subject=claim.resource,
                            detail=(
                                "the same resource record key exists in the new artifact "
                                "but its content digest is not the claimed source"
                            ),
                            claimed={"resource_sha256": claim.resource_sha256},
                            observed={
                                "source": observed_resource.source,
                                "sha256": observed_resource.sha256,
                            },
                        )
                    )
                if old_resources and old_resources[0].sha256 != observed_resource.sha256:
                    if claim.resource_sha256 and claim.resource_sha256 == old_resources[0].sha256:
                        conflicts.append(
                            SourceConflict(
                                code="resource-source-carried-over",
                                subject=claim.resource,
                                detail=(
                                    "the public manifest carries the previous resource "
                                    "source, but the new record has different bytes"
                                ),
                                claimed={"resource_sha256": claim.resource_sha256},
                                observed={
                                    "old_sha256": old_resources[0].sha256,
                                    "new_sha256": observed_resource.sha256,
                                },
                            )
                        )
    return tuple(conflicts)


def _identity_note(report):
    if report.same_identity:
        return "the two snapshots have the same SHA-256 file identity"
    if report.same_name:
        return (
            "same file name but different SHA-256; the name is not file identity "
            "and cannot carry an old approval"
        )
    return "different file names and different SHA-256 file identities"


def _summary(report):
    if report.kind == "display-name-only":
        fields = ", ".join(report.changed_display_fields)
        return (
            "confirmed exactly one display-name-only change (%s); product name "
            "and all non-display static metadata are unchanged" % fields
        )
    if report.kind == "source-conflict":
        return "source conflict: %s" % "; ".join(
            sorted({item.code for item in report.source_conflicts})
        )
    changed = report.changed_non_display_items
    if changed:
        return "review required: non-display version fields changed: %s" % ", ".join(changed)
    if report.non_version_resource_changes:
        return "review required: non-version resource records changed"
    return "review required: the pair does not meet the display-only conditions"


def offline_compare(old, new, approvals=(), claims=()):
    """Compare two paired artifacts and apply evidence-bound approvals.

    ``old`` and ``new`` may be paths, PE instances or ArtifactSnapshot
    objects.  ``approvals`` and ``claims`` may be dataclass instances or
    dictionaries in the same shape as the JSON loaders below.
    """
    old_snapshot = _coerce_snapshot(old)
    new_snapshot = _coerce_snapshot(new)
    approval_objects = tuple(
        item if isinstance(item, Approval) else _approval_from_dict(item)
        for item in approvals
    )
    claim_objects = tuple(
        item if isinstance(item, PublicClaim) else _claim_from_dict(item)
        for item in claims
    )
    results = tuple(
        _apply_approval(old_snapshot, new_snapshot, approval)
        for approval in approval_objects
    )
    resource_changes = _compare_resources(old_snapshot, new_snapshot)
    version_changes = _compare_versions(old_snapshot, new_snapshot)
    conflicts = _source_conflicts(old_snapshot, new_snapshot, claim_objects)
    return ComparisonReport(
        old=old_snapshot,
        new=new_snapshot,
        approvals=results,
        resource_changes=resource_changes,
        version_changes=version_changes,
        source_conflicts=conflicts,
        claims=claim_objects,
    )


def compare_artifacts(old, new, approvals=(), claims=()):
    """Compatibility alias for :func:`offline_compare`."""
    return offline_compare(old, new, approvals=approvals, claims=claims)


def review_pair(old, new, approvals=(), claims=()):
    """Compatibility alias for :func:`offline_compare`."""
    return offline_compare(old, new, approvals=approvals, claims=claims)


def _approval_from_dict(item):
    checks = []
    raw_checks = item.get("checks", item.get("check", item.get("conditions", [])))
    if isinstance(raw_checks, Mapping):
        checks.extend(
            ApprovalCheck(str(kind), str(value))
            for kind, value in raw_checks.items()
        )
        raw_checks = []
    if isinstance(raw_checks, str):
        raw_checks = [raw_checks]
    for check in raw_checks or []:
        if isinstance(check, str):
            checks.append(ApprovalCheck(check, ""))
            continue
        kind = check.get("kind", check.get("type", ""))
        value = check.get("value", check.get("expected", ""))
        path = check.get("path", "")
        checks.append(ApprovalCheck(str(kind), str(value), str(path)))

    # Allow the check fields to be written directly at the approval level.
    known = set(_STRONG_CHECKS) | set(_WEAK_CHECK_NAMES)
    for key, value in item.items():
        if key in ("value", "approved_value"):
            continue
        if key in known and not any(check.kind == key for check in checks):
            checks.append(ApprovalCheck(key, str(value)))

    return Approval(
        approval_id=str(item.get("id", item.get("approval_id", ""))),
        item=str(item.get("item", item.get("field", ""))),
        value=str(item.get("value", item.get("approved_value", ""))),
        checks=tuple(checks),
    )


def _claim_from_dict(item):
    return PublicClaim(
        component=str(item.get("component", item.get("name", ""))),
        artifact=str(item.get("artifact", "")),
        source_artifact=str(item.get("source_artifact", item.get("source", ""))),
        source_sha256=str(item.get("source_sha256", item.get("sha256", ""))),
        resource=str(item.get("resource", "")),
        resource_sha256=str(item.get("resource_sha256", item.get("resource_digest", ""))),
    )


def load_approvals(path):
    """Load approvals from a JSON list or an object with an ``approvals`` key."""
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if isinstance(raw, Mapping):
        if "approvals" in raw or "items" in raw:
            raw = raw.get("approvals", raw.get("items", []))
        else:
            raw = [raw]
    return [_approval_from_dict(item) for item in raw]


def load_public_claims(path):
    """Load public component-source claims from JSON."""
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if isinstance(raw, Mapping):
        if "components" in raw or "claims" in raw:
            raw = raw.get("components", raw.get("claims", []))
        else:
            raw = [raw]
    return [_claim_from_dict(item) for item in raw]


def render_receipt(report):
    """Render a human-readable receipt with the three evidence views separate."""
    lines = []
    lines.append("PE resource provenance review (offline, read-only)")
    lines.append("=" * 78)
    lines.append("receipt      : %s" % report.kind)
    lines.append("confirmed    : %s" % ("yes" if report.confirmed else "no"))
    lines.append("summary      : %s" % _summary(report))
    lines.append("")
    lines.append("File identity")
    lines.append("-" * 78)
    lines.append("old          : %s" % report.old.identity.path)
    lines.append("               sha256=%s size=%d" % (report.old.identity.sha256, report.old.identity.size))
    lines.append("new          : %s" % report.new.identity.path)
    lines.append("               sha256=%s size=%d" % (report.new.identity.sha256, report.new.identity.size))
    lines.append("same identity: %s; same name: %s" % (report.same_identity, report.same_name))
    lines.append("note         : %s" % _identity_note(report))
    lines.append("")
    lines.append("Resource records")
    lines.append("-" * 78)
    for label, snapshot_value in (("old", report.old), ("new", report.new)):
        for item in snapshot_value.resources:
            lines.append(
                "%s %-34s rva=0x%-8X off=0x%-8X size=%-6d sha256=%s"
                % (label, item.key, item.rva, item.file_offset, item.size, item.sha256)
            )
            lines.append("    source: %s" % item.source)
    lines.append("")
    lines.append("Resource changes")
    lines.append("-" * 78)
    changed_resources = [
        item for item in report.resource_changes if item.change != "unchanged"
    ]
    if not changed_resources:
        lines.append("all resource records are byte-identical")
    for item in changed_resources:
        lines.append(
            "%-34s %-16s old=%s new=%s"
            % (
                item.key,
                item.change,
                item.old.sha256 if item.old else "<absent>",
                item.new.sha256 if item.new else "<absent>",
            )
        )
    lines.append("")
    lines.append("Version information (bound to resource source)")
    lines.append("-" * 78)
    for item in report.version_changes:
        if item.old_value == item.new_value and item.old_source == item.new_source:
            continue
        lines.append(
            "%-42s old=%-20r new=%-20r"
            % (item.full_key, item.old_value, item.new_value)
        )
        lines.append(
            "    old source: %s    new source: %s"
            % (item.old_source or "<absent>", item.new_source or "<absent>")
        )
    if not any(
        item.old_value != item.new_value or item.old_source != item.new_source
        for item in report.version_changes
    ):
        lines.append("all parsed version values and their sources are unchanged")
    lines.append("")
    lines.append("Source conflicts")
    lines.append("-" * 78)
    if not report.source_conflicts:
        lines.append("none")
    for conflict in report.source_conflicts:
        lines.append("%s: %s" % (conflict.code, conflict.subject))
        lines.append("  %s" % conflict.detail)
        lines.append("  claimed : %s" % json.dumps(conflict.claimed, ensure_ascii=False, sort_keys=True))
        lines.append("  observed: %s" % json.dumps(conflict.observed, ensure_ascii=False, sort_keys=True))
    lines.append("")
    lines.append("Approvals")
    lines.append("-" * 78)
    for status, label in (
        ("transferred", "transferred to new evidence"),
        ("retained-old", "retained with old evidence"),
        ("rejected", "rejected"),
        ("unmatched", "unmatched"),
    ):
        items = [item for item in report.approvals if item.status == status]
        if not items:
            continue
        lines.append("%s (%d)" % (label, len(items)))
        for item in items:
            lines.append("  %s [%s]" % (item.approval.approval_id, item.approval.item))
            lines.append("    %s" % item.reason)
            if item.evidence:
                evidence = item.evidence
                if evidence.get("kind") == "version":
                    lines.append(
                        "    evidence: %s = %r from %s"
                        % (evidence.get("full_key"), evidence.get("value"), evidence.get("source_resource"))
                    )
                elif evidence.get("kind") == "resource":
                    lines.append(
                        "    evidence: %s at %s"
                        % (evidence.get("key"), evidence.get("source"))
                    )
                else:
                    lines.append(
                        "    evidence: %s sha256=%s"
                        % (evidence.get("path"), evidence.get("sha256"))
                    )
    if not report.approvals:
        lines.append("none supplied")
    lines.append("")
    lines.append("The source artifacts were read only; no bytes were written back.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Offline, read-only comparison of resource provenance, version "
            "information and file identity for a paired PE artifact set."
        )
    )
    parser.add_argument("old", help="old PE artifact (read only)")
    parser.add_argument("new", help="new PE artifact (read only)")
    parser.add_argument("--approvals", help="JSON approvals file")
    parser.add_argument("--manifest", dest="manifest", help="JSON public component-source claims")
    parser.add_argument("--json", dest="json_out", help="write the JSON receipt to this path")
    args = parser.parse_args(argv)

    approvals = load_approvals(args.approvals) if args.approvals else []
    claims = load_public_claims(args.manifest) if args.manifest else []
    report = offline_compare(args.old, args.new, approvals=approvals, claims=claims)
    print(render_receipt(report))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(report.as_dict(), handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
    if report.kind == "display-name-only":
        return 0
    if report.kind == "source-conflict":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
