"""Read-only evidence index for DWARF line-table file identities.

DWARF line programs name files with numbers that are local to a single
line table.  The same number in two compilation units can name two
different files, and a file entry can be appended by ``DW_LNE_define_file``
after the header was parsed.  A display name (usually the basename) is
therefore not an identity.

This module builds an immutable index that keeps four things separate:

* the evidence for one file entry (CU, line program, file number,
  definition generation);
* the original path reconstructed from DWARF only, without rewriting it;
* an externally supplied root mapping approval used to derive an
  archive-relative path;
* the archive identity, which is derived from the archive-relative path
  and therefore distinguishes ``src/util.c`` from ``vendor/util.c`` even
  when both display as ``util.c``.

Original paths and mapping approvals can be written as separate JSON
documents from the index itself.  The index only stores references to
them, so an approval can be replaced or audited without losing the
recorded input paths.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .lineprogram import LineProgram

if TYPE_CHECKING:
    from ..construct.lib.container import Container
    from .dwarfinfo import DWARFInfo


INDEX_SCHEMA = "pyelftools.dwarf.line-table-evidence-index"
ORIGINAL_PATHS_SCHEMA = "pyelftools.dwarf.original-paths"
APPROVALS_SCHEMA = "pyelftools.dwarf.mapping-approvals"
SCHEMA_VERSION = 1

INDEX_FILENAME = "line-table-index.json"
ORIGINAL_PATHS_FILENAME = "original-paths.json"
APPROVALS_FILENAME = "mapping-approvals.json"

_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class PathStatus(str, Enum):
    """How the original path was reconstructed from the line-table entry."""

    ABSOLUTE = "absolute"
    RESOLVED = "resolved"
    RELATIVE = "relative"
    UNKNOWN_DIRECTORY = "unknown_directory"
    MISSING_COMP_DIR = "missing_comp_dir"
    EMPTY_FILE_NAME = "empty_file_name"
    NO_FILE = "no_file"
    UNKNOWN_FILE_NUMBER = "unknown_file_number"


class ArchiveStatus(str, Enum):
    """How an archive identity was obtained for an evidence record."""

    MAPPED = "mapped"
    UNMAPPED = "unmapped"
    AMBIGUOUS_APPROVAL = "ambiguous_approval"
    UNKNOWN_ORIGINAL = "unknown_original"
    NO_FILE = "no_file"


class EntrySource(str, Enum):
    """Where a file-table entry came from."""

    HEADER = "header"
    DEFINE_FILE = "define_file"
    IMPLICIT = "implicit"


def _decode_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "surrogateescape")
    return str(value)


def _is_absolute_path(path: str) -> bool:
    path = path.replace("\\", "/")
    return path.startswith("/") or bool(_DRIVE_RE.match(path))


def _canonical(path: str) -> str:
    """Return a stable POSIX-style spelling without changing components.

    The original DWARF strings are still kept separately in
    :class:`OriginalPath`.  This canonical form is only used for matching
    roots and for the archive-relative path.
    """

    path = path.replace("\\", "/")
    drive = ""
    match = _DRIVE_RE.match(path)
    if match:
        drive = match.group(0).upper()
        path = path[len(match.group(0)):]
        if not path.startswith("/"):
            path = "/" + path

    absolute = drive != "" or path.startswith("/")
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append(part)
            continue
        parts.append(part)

    body = "/".join(parts)
    if drive:
        return drive + ("/" + body if body else "/")
    if absolute:
        return "/" + body
    return body or "."


def _join_path(*parts: str | None) -> str:
    pieces = [part for part in parts if part not in (None, "")]
    if not pieces:
        return ""

    # Follow os.path.join semantics: a later absolute component resets the
    # result.  PATH_MAX-style joining is not needed for an evidence index.
    start = 0
    for index, piece in enumerate(pieces):
        if _is_absolute_path(piece):
            start = index
    return _canonical("/".join(pieces[start:]))


def _path_key(path: str) -> tuple[bool, tuple[str, ...]]:
    canonical = _canonical(path)
    absolute = _is_absolute_path(canonical)
    return absolute, tuple(
        part for part in canonical.split("/") if part not in ("", "."))


def _root_matches(root: str, path: str) -> bool:
    root_abs, root_parts = _path_key(root)
    path_abs, path_parts = _path_key(path)
    if root_abs != path_abs:
        return False
    if not root_parts:
        return True
    return path_parts[:len(root_parts)] == root_parts


def _relative_suffix(root: str, path: str) -> str:
    _, root_parts = _path_key(root)
    _, path_parts = _path_key(path)
    return "/".join(path_parts[len(root_parts):])


def _stable_id(prefix: str, *parts: Any) -> str:
    digest = hashlib.sha256()
    for part in parts:
        if isinstance(part, Enum):
            part = part.value
        digest.update(str(part).encode("utf-8", "surrogateescape"))
        digest.update(b"\x00")
    return f"{prefix}:{digest.hexdigest()[:32]}"


def _archive_id(artifact_id: str | None, archive_path: str) -> str:
    return _stable_id("aid", artifact_id or "", archive_path)


def _normalise_archive_root(archive_root: str) -> str:
    raw = archive_root.replace("\\", "/").strip()
    if raw in ("", "."):
        return ""
    if _is_absolute_path(raw):
        raise ValueError("archive_root must be relative to the archive")
    canonical = _canonical(raw)
    if canonical == ".." or canonical.startswith("../"):
        raise ValueError("archive_root must not escape the archive")
    return "" if canonical == "." else canonical


@dataclass(frozen=True, slots=True)
class MappingApproval:
    """An externally approved mapping from a recorded root to an archive root.

    Approvals are deliberately not embedded in :class:`OriginalPath`; they
    are stored in an :class:`ApprovalStore` and referenced by ID.
    """

    approval_id: str
    recorded_root: str
    archive_root: str
    approved_by: str | None = None
    approved_at: str | None = None
    note: str | None = None

    def __post_init__(self) -> None:
        if not self.approval_id:
            raise ValueError("approval_id must not be empty")
        if not self.recorded_root:
            raise ValueError("recorded_root must not be empty")
        # Validate eagerly so a malformed approval cannot silently produce
        # an archive path outside the archive.
        _normalise_archive_root(self.archive_root)

    @property
    def normalized_archive_root(self) -> str:
        return _normalise_archive_root(self.archive_root)

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "recorded_root": self.recorded_root,
            "archive_root": self.archive_root,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> MappingApproval:
        return cls(
            approval_id=str(value["approval_id"]),
            recorded_root=str(value["recorded_root"]),
            archive_root=str(value.get("archive_root", "")),
            approved_by=value.get("approved_by"),
            approved_at=value.get("approved_at"),
            note=value.get("note"),
        )


@dataclass(frozen=True, slots=True)
class ApprovalStore:
    """Immutable, independently serialisable collection of approvals."""

    approvals: tuple[MappingApproval, ...] = ()
    _by_id: Mapping[str, MappingApproval] = field(
        init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        items = self.approvals
        if isinstance(items, MappingApproval):
            items = (items,)
        ordered = tuple(sorted(items, key=lambda item: item.approval_id))
        by_id: dict[str, MappingApproval] = {}
        for approval in ordered:
            if approval.approval_id in by_id:
                raise ValueError(
                    f"duplicate approval_id: {approval.approval_id!r}")
            by_id[approval.approval_id] = approval
        object.__setattr__(self, "approvals", ordered)
        object.__setattr__(self, "_by_id", MappingProxyType(by_id))

    def __iter__(self) -> Iterator[MappingApproval]:
        return iter(self.approvals)

    def __len__(self) -> int:
        return len(self.approvals)

    def __bool__(self) -> bool:
        return bool(self.approvals)

    @property
    def by_id(self) -> Mapping[str, MappingApproval]:
        return self._by_id

    def matching(self, path: str) -> tuple[MappingApproval, ...]:
        """Return all approvals whose recorded root contains ``path``."""

        return tuple(
            approval for approval in self.approvals
            if _root_matches(approval.recorded_root, path))

    def best_matching(self, path: str) -> tuple[MappingApproval, ...]:
        """Return the most specific approvals matching ``path``.

        A nested approval wins over a broader one.  If several equally
        specific approvals disagree about the archive root, the caller sees
        all of them and can record a candidate conflict.
        """

        matches = self.matching(path)
        if not matches:
            return ()
        best_length = max(len(_path_key(item.recorded_root)[1]) for item in matches)
        return tuple(
            item for item in matches
            if len(_path_key(item.recorded_root)[1]) == best_length)

    def archive_path_for(self, approval: MappingApproval, path: str) -> str:
        suffix = _relative_suffix(approval.recorded_root, path)
        archive_root = approval.normalized_archive_root
        if archive_root and suffix:
            return _canonical(archive_root + "/" + suffix)
        return archive_root or suffix or "."

    def to_document(self) -> dict[str, Any]:
        return {
            "schema": APPROVALS_SCHEMA,
            "version": SCHEMA_VERSION,
            "approvals": [approval.to_dict() for approval in self.approvals],
        }

    @classmethod
    def from_document(cls, value: Mapping[str, Any] | None) -> ApprovalStore:
        if value is None:
            return cls()
        _check_document(value, APPROVALS_SCHEMA)
        raw = value.get("approvals") or ()
        return cls(tuple(MappingApproval.from_dict(item) for item in raw))


@dataclass(frozen=True, slots=True)
class OriginalPath:
    """The path as reconstructed from DWARF, before any archive mapping."""

    original_path_id: str
    file_name: str
    directory: str | None
    directory_index: int | None
    comp_dir: str | None
    path: str | None
    relative_path: str | None
    status: PathStatus
    components: tuple[str, ...] = ()
    scope: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, PathStatus):
            object.__setattr__(self, "status", PathStatus(self.status))
        object.__setattr__(self, "components", tuple(self.components))

    @property
    def display_name(self) -> str:
        return self.file_name or (
            self.path.rsplit("/", 1)[-1] if self.path else "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_path_id": self.original_path_id,
            "file_name": self.file_name,
            "directory": self.directory,
            "directory_index": self.directory_index,
            "comp_dir": self.comp_dir,
            "path": self.path,
            "relative_path": self.relative_path,
            "status": self.status.value,
            "components": list(self.components),
            "scope": self.scope,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> OriginalPath:
        return cls(
            original_path_id=str(value["original_path_id"]),
            file_name=str(value.get("file_name", "")),
            directory=value.get("directory"),
            directory_index=value.get("directory_index"),
            comp_dir=value.get("comp_dir"),
            path=value.get("path"),
            relative_path=value.get("relative_path"),
            status=PathStatus(value["status"]),
            components=tuple(value.get("components", ())),
            scope=value.get("scope"),
        )


@dataclass(frozen=True, slots=True)
class ArchiveCandidate:
    """One possible archive identity when approvals are ambiguous."""

    archive_path: str
    archive_id: str
    approval_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "approval_ids", tuple(self.approval_ids))

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "archive_id": self.archive_id,
            "approval_ids": list(self.approval_ids),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ArchiveCandidate:
        return cls(
            archive_path=str(value["archive_path"]),
            archive_id=str(value["archive_id"]),
            approval_ids=tuple(value.get("approval_ids", ())),
        )


@dataclass(frozen=True, slots=True)
class LineFileEvidence:
    """Evidence for one file-table entry in one CU/line program."""

    evidence_id: str
    original_path_id: str
    archive_id: str | None
    archive_path: str | None
    archive_status: ArchiveStatus
    approval_ids: tuple[str, ...]
    archive_candidates: tuple[ArchiveCandidate, ...]
    cu_index: int
    cu_offset: int
    cu_name: str | None
    line_program_offset: int
    program_start_offset: int
    program_end_offset: int
    dwarf_version: int
    file_number: int
    table_index: int | None
    generation: int
    source: EntrySource
    display_name: str
    row_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.archive_status, ArchiveStatus):
            object.__setattr__(
                self, "archive_status", ArchiveStatus(self.archive_status))
        if not isinstance(self.source, EntrySource):
            object.__setattr__(self, "source", EntrySource(self.source))
        object.__setattr__(self, "approval_ids", tuple(self.approval_ids))
        object.__setattr__(
            self, "archive_candidates", tuple(self.archive_candidates))
        object.__setattr__(self, "row_ids", tuple(self.row_ids))

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "original_path_id": self.original_path_id,
            "archive_id": self.archive_id,
            "archive_path": self.archive_path,
            "archive_status": self.archive_status.value,
            "approval_ids": list(self.approval_ids),
            "archive_candidates": [
                candidate.to_dict() for candidate in self.archive_candidates],
            "cu_index": self.cu_index,
            "cu_offset": self.cu_offset,
            "cu_name": self.cu_name,
            "line_program_offset": self.line_program_offset,
            "program_start_offset": self.program_start_offset,
            "program_end_offset": self.program_end_offset,
            "dwarf_version": self.dwarf_version,
            "file_number": self.file_number,
            "table_index": self.table_index,
            "generation": self.generation,
            "source": self.source.value,
            "display_name": self.display_name,
            "row_ids": list(self.row_ids),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> LineFileEvidence:
        return cls(
            evidence_id=str(value["evidence_id"]),
            original_path_id=str(value["original_path_id"]),
            archive_id=value.get("archive_id"),
            archive_path=value.get("archive_path"),
            archive_status=ArchiveStatus(value["archive_status"]),
            approval_ids=tuple(value.get("approval_ids", ())),
            archive_candidates=tuple(
                ArchiveCandidate.from_dict(item)
                for item in value.get("archive_candidates", ())),
            cu_index=int(value.get("cu_index", 0)),
            cu_offset=int(value.get("cu_offset", 0)),
            cu_name=value.get("cu_name"),
            line_program_offset=int(value.get("line_program_offset", 0)),
            program_start_offset=int(value.get("program_start_offset", 0)),
            program_end_offset=int(value.get("program_end_offset", 0)),
            dwarf_version=int(value.get("dwarf_version", 0)),
            file_number=int(value["file_number"]),
            table_index=value.get("table_index"),
            generation=int(value.get("generation", 0)),
            source=EntrySource(value.get("source", "header")),
            display_name=str(value.get("display_name", "")),
            row_ids=tuple(value.get("row_ids", ())),
        )


@dataclass(frozen=True, slots=True)
class ArchiveIdentity:
    """An archive-relative file identity and the evidence supporting it."""

    archive_id: str
    archive_path: str
    artifact_id: str | None
    evidence_ids: tuple[str, ...] = ()
    original_path_ids: tuple[str, ...] = ()
    approval_ids: tuple[str, ...] = ()
    display_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_ids", tuple(self.evidence_ids))
        object.__setattr__(
            self, "original_path_ids", tuple(self.original_path_ids))
        object.__setattr__(self, "approval_ids", tuple(self.approval_ids))
        object.__setattr__(self, "display_names", tuple(self.display_names))

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_id": self.archive_id,
            "archive_path": self.archive_path,
            "artifact_id": self.artifact_id,
            "evidence_ids": list(self.evidence_ids),
            "original_path_ids": list(self.original_path_ids),
            "approval_ids": list(self.approval_ids),
            "display_names": list(self.display_names),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ArchiveIdentity:
        return cls(
            archive_id=str(value["archive_id"]),
            archive_path=str(value["archive_path"]),
            artifact_id=value.get("artifact_id"),
            evidence_ids=tuple(value.get("evidence_ids", ())),
            original_path_ids=tuple(value.get("original_path_ids", ())),
            approval_ids=tuple(value.get("approval_ids", ())),
            display_names=tuple(value.get("display_names", ())),
        )


@dataclass(frozen=True, slots=True)
class LineRowEvidence:
    """One address/line row linked to its file evidence."""

    row_id: str
    cu_index: int
    line_program_offset: int
    row_index: int
    address: int
    line: int
    column: int
    op_index: int
    file_number: int
    evidence_id: str | None
    is_stmt: int = 0
    basic_block: bool = False
    end_sequence: bool = False
    prologue_end: bool = False
    epilogue_begin: bool = False
    isa: int = 0
    discriminator: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "row_id": self.row_id,
            "cu_index": self.cu_index,
            "line_program_offset": self.line_program_offset,
            "row_index": self.row_index,
            "address": self.address,
            "line": self.line,
            "column": self.column,
            "op_index": self.op_index,
            "file_number": self.file_number,
            "evidence_id": self.evidence_id,
            "is_stmt": self.is_stmt,
            "basic_block": self.basic_block,
            "end_sequence": self.end_sequence,
            "prologue_end": self.prologue_end,
            "epilogue_begin": self.epilogue_begin,
            "isa": self.isa,
            "discriminator": self.discriminator,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> LineRowEvidence:
        return cls(
            row_id=str(value["row_id"]),
            cu_index=int(value.get("cu_index", 0)),
            line_program_offset=int(value.get("line_program_offset", 0)),
            row_index=int(value.get("row_index", 0)),
            address=int(value.get("address", 0)),
            line=int(value.get("line", 0)),
            column=int(value.get("column", 0)),
            op_index=int(value.get("op_index", 0)),
            file_number=int(value.get("file_number", 0)),
            evidence_id=value.get("evidence_id"),
            is_stmt=int(value.get("is_stmt", 0)),
            basic_block=bool(value.get("basic_block", False)),
            end_sequence=bool(value.get("end_sequence", False)),
            prologue_end=bool(value.get("prologue_end", False)),
            epilogue_begin=bool(value.get("epilogue_begin", False)),
            isa=int(value.get("isa", 0)),
            discriminator=int(value.get("discriminator", 0)),
        )


@dataclass(frozen=True, slots=True)
class IndexConflict:
    """A recorded ambiguity; nothing is silently merged away."""

    kind: str
    key: str
    evidence_ids: tuple[str, ...] = ()
    archive_ids: tuple[str, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_ids", tuple(self.evidence_ids))
        object.__setattr__(self, "archive_ids", tuple(self.archive_ids))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "key": self.key,
            "evidence_ids": list(self.evidence_ids),
            "archive_ids": list(self.archive_ids),
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> IndexConflict:
        return cls(
            kind=str(value["kind"]),
            key=str(value["key"]),
            evidence_ids=tuple(value.get("evidence_ids", ())),
            archive_ids=tuple(value.get("archive_ids", ())),
            detail=str(value.get("detail", "")),
        )


@dataclass(frozen=True, slots=True)
class LineTableSource:
    """A line program plus the CU metadata needed to resolve its paths."""

    line_program: LineProgram
    comp_dir: str | bytes | None = None
    cu_offset: int = 0
    stmt_list_offset: int | None = None
    cu_name: str | bytes | None = None
    index: int | None = None


@dataclass(frozen=True, slots=True)
class EvidenceResolution:
    """Complete reverse lookup for one evidence ID."""

    evidence: LineFileEvidence
    original: OriginalPath
    archive: ArchiveIdentity | None
    candidates: tuple[ArchiveCandidate, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidates", tuple(self.candidates))


def _check_document(document: Mapping[str, Any], schema: str) -> None:
    if document.get("schema") != schema:
        raise ValueError(
            f"unexpected schema {document.get('schema')!r}; expected {schema!r}")
    if int(document.get("version", -1)) != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported schema version {document.get('version')!r}")


def _coerce_approvals(value: Any) -> ApprovalStore:
    if value is None:
        return ApprovalStore()
    if isinstance(value, ApprovalStore):
        return value
    if isinstance(value, Mapping):
        if "schema" not in value and "approvals" in value:
            return ApprovalStore(tuple(
                MappingApproval.from_dict(item)
                for item in (value["approvals"] or ())))
        if "schema" not in value and "approval_id" in value:
            return ApprovalStore((MappingApproval.from_dict(value),))
        return ApprovalStore.from_document(value)
    approvals: list[MappingApproval] = []
    for item in value:
        if isinstance(item, MappingApproval):
            approvals.append(item)
        elif isinstance(item, Mapping):
            approvals.append(MappingApproval.from_dict(item))
        else:
            raise TypeError(f"unsupported approval item: {item!r}")
    return ApprovalStore(tuple(approvals))


def _directory_for_index(
    directories: tuple[str | None, ...],
    directory_index: int,
    version: int,
) -> tuple[str, str | None]:
    """Return (state, explicit directory).

    ``state`` is ``base`` when the CU compilation directory is the base,
    ``explicit`` when the directory table supplied a directory, and
    ``unknown`` when the index has no matching table entry.
    """

    if directory_index < 0:
        return "unknown", None

    if version >= 5:
        if directory_index < len(directories):
            directory = directories[directory_index]
            if directory is None:
                return "unknown", None
            if directory in ("", "."):
                return "base", None
            return "explicit", directory
        # DWARF5's directory index 0 is the compilation directory.  If the
        # producer emitted no directory table, this is still recoverable from
        # DW_AT_comp_dir rather than guessed.
        if directory_index == 0:
            return "base", None
        return "unknown", None

    if directory_index == 0:
        return "base", None
    if directory_index <= len(directories):
        directory = directories[directory_index - 1]
        if directory is None:
            return "unknown", None
        if directory in ("", "."):
            return "base", None
        return "explicit", directory
    return "unknown", None


def _resolve_original(
    *,
    file_name_value: Any,
    directory_index_value: Any,
    comp_dir: str | None,
    directories: tuple[str | None, ...],
    version: int,
    scope: str | None = None,
) -> OriginalPath:
    file_name = _decode_text(file_name_value) or ""
    try:
        directory_index = int(directory_index_value)
    except (TypeError, ValueError):
        directory_index = 0

    directory: str | None = None
    relative_path: str | None
    path: str | None

    if not file_name:
        status = PathStatus.EMPTY_FILE_NAME
        path = None
        relative_path = None
    elif _is_absolute_path(file_name):
        status = PathStatus.ABSOLUTE
        path = _canonical(file_name)
        relative_path = path
    else:
        directory_state, directory = _directory_for_index(
            directories, directory_index, version)
        if directory_state == "unknown":
            status = PathStatus.UNKNOWN_DIRECTORY
            path = None
            relative_path = _canonical(file_name)
        elif directory_state == "base":
            relative_path = _canonical(file_name)
            if comp_dir:
                path = _join_path(comp_dir, file_name)
                status = (PathStatus.RESOLVED
                          if _is_absolute_path(comp_dir)
                          else PathStatus.RELATIVE)
            else:
                path = relative_path
                status = PathStatus.MISSING_COMP_DIR
        else:
            assert directory is not None
            relative_path = _join_path(directory, file_name)
            if _is_absolute_path(directory):
                path = _join_path(directory, file_name)
                status = PathStatus.RESOLVED
            elif comp_dir:
                path = _join_path(comp_dir, directory, file_name)
                status = (PathStatus.RESOLVED
                          if _is_absolute_path(comp_dir)
                          else PathStatus.RELATIVE)
            else:
                path = relative_path
                status = PathStatus.MISSING_COMP_DIR

    original_path_id = _stable_id(
        "op", comp_dir or "", directory or "", file_name, status.value,
        scope or "")
    components = _path_key(path or relative_path or "")[1]
    return OriginalPath(
        original_path_id=original_path_id,
        file_name=file_name,
        directory=directory,
        directory_index=directory_index,
        comp_dir=comp_dir,
        path=path,
        relative_path=relative_path,
        status=status,
        components=components,
        scope=scope,
    )


def _directories(header: Container, version: int) -> tuple[str | None, ...]:
    if version >= 5 and header.get("directories", None) is not None:
        return tuple(
            _decode_text(entry.get("DW_LNCT_path"))
            for entry in header["directories"])
    return tuple(
        _decode_text(entry)
        for entry in header.get("include_directory", ()))


def _file_entries(header: Container, version: int) -> tuple[Any, ...]:
    entries = header.get("file_entry", None)
    if entries is None and version >= 5:
        entries = header.get("file_names", ())
    return tuple(entries or ())


def _entry_path_value(entry: Any) -> Any:
    try:
        if "DW_LNCT_path" in entry:
            return entry["DW_LNCT_path"]
    except TypeError:
        pass
    return entry.get("name")


def _entry_directory_index(entry: Any) -> Any:
    try:
        if "DW_LNCT_directory_index" in entry:
            return entry["DW_LNCT_directory_index"]
    except TypeError:
        pass
    return entry.get("dir_index")


def _decode_detached(
    line_program: LineProgram,
) -> tuple[Container, list[Any], int]:
    """Decode a copy so DW_LNE_define_file cannot mutate the caller's header."""

    header = copy.deepcopy(line_program.header)
    entries = header.get("file_entry", None)
    if entries is None:
        header["file_entry"] = []
    elif not hasattr(entries, "append"):
        # DWARF5 builds file_entry as a compatibility tuple.  The copy is
        # private, so making it mutable is safe and lets define_file append.
        header["file_entry"] = list(entries)

    initial_count = len(header["file_entry"])
    probe = LineProgram(
        header=header,
        stream=line_program.stream,
        structs=line_program.structs,
        program_start_offset=line_program.program_start_offset,
        program_end_offset=line_program.program_end_offset)
    return header, probe.get_entries(), initial_count


def _make_evidence(
    *,
    artifact_id: str | None,
    cu_index: int,
    cu_offset: int,
    cu_name: str | None,
    line_program_offset: int,
    program_start_offset: int,
    program_end_offset: int,
    dwarf_version: int,
    file_number: int,
    table_index: int | None,
    generation: int,
    source: EntrySource,
    original: OriginalPath,
    display_name: str,
) -> LineFileEvidence:
    evidence_id = _stable_id(
        "ev", artifact_id or "", cu_index, cu_offset, line_program_offset,
        file_number, generation, source.value, original.original_path_id)
    return LineFileEvidence(
        evidence_id=evidence_id,
        original_path_id=original.original_path_id,
        archive_id=None,
        archive_path=None,
        archive_status=ArchiveStatus.UNMAPPED,
        approval_ids=(),
        archive_candidates=(),
        cu_index=cu_index,
        cu_offset=cu_offset,
        cu_name=cu_name,
        line_program_offset=line_program_offset,
        program_start_offset=program_start_offset,
        program_end_offset=program_end_offset,
        dwarf_version=dwarf_version,
        file_number=file_number,
        table_index=table_index,
        generation=generation,
        source=source,
        display_name=display_name,
    )


class _LineTableBuilder:
    def __init__(
        self,
        artifact_id: str | None,
        approvals: ApprovalStore,
    ) -> None:
        self.artifact_id = artifact_id
        self.approvals = approvals
        self._originals: dict[str, OriginalPath] = {}
        self._entries: list[LineFileEvidence] = []
        self._rows: list[LineRowEvidence] = []
        self._row_ids: dict[str, list[str]] = {}

    def _store_original(self, original: OriginalPath) -> None:
        existing = self._originals.get(original.original_path_id)
        if existing is not None and existing != original:
            raise ValueError(
                f"original path ID collision: {original.original_path_id}")
        self._originals[original.original_path_id] = original

    def add_source(self, source: LineTableSource, cu_index: int) -> None:
        line_program = source.line_program
        header, program_entries, initial_file_count = _decode_detached(
            line_program)
        version = int(header.get("version", 0))
        comp_dir = _decode_text(source.comp_dir) or None
        cu_name = _decode_text(source.cu_name) or None
        line_program_offset = (source.stmt_list_offset
                               if source.stmt_list_offset is not None
                               else line_program.program_start_offset)
        directories = _directories(header, version)
        file_entries = _file_entries(header, version)
        base_file_number = 0 if version >= 5 else 1
        evidence_by_number: dict[int, LineFileEvidence] = {}

        for table_index, entry in enumerate(file_entries):
            generated = table_index >= initial_file_count
            generation = (table_index - initial_file_count + 1
                          if generated else 0)
            source_kind = EntrySource.DEFINE_FILE if generated else EntrySource.HEADER
            file_number = base_file_number + table_index
            original = _resolve_original(
                file_name_value=_entry_path_value(entry),
                directory_index_value=_entry_directory_index(entry),
                comp_dir=comp_dir,
                directories=directories,
                version=version)
            self._store_original(original)
            display_name = original.display_name
            evidence = _make_evidence(
                artifact_id=self.artifact_id,
                cu_index=cu_index,
                cu_offset=source.cu_offset,
                cu_name=cu_name,
                line_program_offset=line_program_offset,
                program_start_offset=line_program.program_start_offset,
                program_end_offset=line_program.program_end_offset,
                dwarf_version=version,
                file_number=file_number,
                table_index=table_index,
                generation=generation,
                source=source_kind,
                original=original,
                display_name=display_name)
            self._entries.append(evidence)
            evidence_by_number[file_number] = evidence

        row_number = 0
        for program_entry in program_entries:
            state = program_entry.state
            if state is None:
                continue
            file_number = int(state.file)
            evidence = evidence_by_number.get(file_number)
            if evidence is None:
                evidence = self._make_implicit_evidence(
                    source=source,
                    cu_index=cu_index,
                    comp_dir=comp_dir,
                    cu_name=cu_name,
                    line_program_offset=line_program_offset,
                    version=version,
                    file_number=file_number)
                evidence_by_number[file_number] = evidence

            row_id = _stable_id(
                "row", evidence.evidence_id, cu_index, row_number,
                state.address, state.line, state.column)
            row = LineRowEvidence(
                row_id=row_id,
                cu_index=cu_index,
                line_program_offset=line_program_offset,
                row_index=row_number,
                address=int(state.address),
                line=int(state.line),
                column=int(state.column),
                op_index=int(state.op_index),
                file_number=file_number,
                evidence_id=evidence.evidence_id,
                is_stmt=int(state.is_stmt),
                basic_block=bool(state.basic_block),
                end_sequence=bool(state.end_sequence),
                prologue_end=bool(state.prologue_end),
                epilogue_begin=bool(state.epilogue_begin),
                isa=int(state.isa),
                discriminator=int(state.discriminator))
            self._rows.append(row)
            self._row_ids.setdefault(evidence.evidence_id, []).append(row_id)
            row_number += 1

    def _make_implicit_evidence(
        self,
        *,
        source: LineTableSource,
        cu_index: int,
        comp_dir: str | None,
        cu_name: str | None,
        line_program_offset: int,
        version: int,
        file_number: int,
    ) -> LineFileEvidence:
        status = (PathStatus.NO_FILE
                  if version < 5 and file_number == 0
                  else PathStatus.UNKNOWN_FILE_NUMBER)
        scope = (f"cu:{source.cu_offset}:lp:{line_program_offset}:file:"
                 f"{file_number}")
        original = OriginalPath(
            original_path_id=_stable_id(
                "op", comp_dir or "", "", "", status.value, scope),
            file_name="",
            directory=None,
            directory_index=None,
            comp_dir=comp_dir,
            path=None,
            relative_path=None,
            status=status,
            components=(),
            scope=scope)
        self._store_original(original)
        evidence = _make_evidence(
            artifact_id=self.artifact_id,
            cu_index=cu_index,
            cu_offset=source.cu_offset,
            cu_name=cu_name,
            line_program_offset=line_program_offset,
            program_start_offset=source.line_program.program_start_offset,
            program_end_offset=source.line_program.program_end_offset,
            dwarf_version=version,
            file_number=file_number,
            table_index=None,
            generation=0,
            source=EntrySource.IMPLICIT,
            original=original,
            display_name="")
        self._entries.append(evidence)
        return evidence

    def finish(self) -> LineTableIndex:
        entries = tuple(
            replace(entry, row_ids=tuple(self._row_ids.get(entry.evidence_id, ())))
            for entry in self._entries)
        return _assemble_index(
            artifact_id=self.artifact_id,
            entries=entries,
            rows=tuple(self._rows),
            originals=tuple(self._originals.values()),
            approvals=self.approvals)


def _derive_archive(
    artifact_id: str | None,
    original: OriginalPath,
    approvals: ApprovalStore,
) -> tuple[
        str | None,
        str | None,
        ArchiveStatus,
        tuple[str, ...],
        tuple[ArchiveCandidate, ...],
]:
    if original.status in (
        PathStatus.NO_FILE,
        PathStatus.UNKNOWN_FILE_NUMBER,
        PathStatus.EMPTY_FILE_NAME,
    ) or original.path is None:
        status = (ArchiveStatus.NO_FILE
                  if original.status == PathStatus.NO_FILE
                  else ArchiveStatus.UNKNOWN_ORIGINAL)
        return None, None, status, (), ()

    matches = approvals.best_matching(original.path)
    if not matches:
        return None, None, ArchiveStatus.UNMAPPED, (), ()

    grouped: dict[str, list[MappingApproval]] = {}
    for approval in matches:
        archive_path = approvals.archive_path_for(approval, original.path)
        grouped.setdefault(archive_path, []).append(approval)

    if len(grouped) == 1:
        archive_path = next(iter(grouped))
        approval_ids = tuple(sorted(
            approval.approval_id
            for approval in next(iter(grouped.values()))))
        return (
            _archive_id(artifact_id, archive_path),
            archive_path,
            ArchiveStatus.MAPPED,
            approval_ids,
            ())

    candidates = tuple(
        ArchiveCandidate(
            archive_path=archive_path,
            archive_id=_archive_id(artifact_id, archive_path),
            approval_ids=tuple(sorted(
                approval.approval_id for approval in group)))
        for archive_path, group in sorted(grouped.items()))
    return (None, None, ArchiveStatus.AMBIGUOUS_APPROVAL, (), candidates)


def _assemble_index(
    *,
    artifact_id: str | None,
    entries: tuple[LineFileEvidence, ...],
    rows: tuple[LineRowEvidence, ...],
    originals: tuple[OriginalPath, ...],
    approvals: ApprovalStore,
) -> LineTableIndex:
    original_by_id = {original.original_path_id: original for original in originals}
    remapped: list[LineFileEvidence] = []
    for entry in entries:
        original = original_by_id[entry.original_path_id]
        archive_id, archive_path, status, approval_ids, candidates = _derive_archive(
            artifact_id, original, approvals)
        remapped.append(replace(
            entry,
            archive_id=archive_id,
            archive_path=archive_path,
            archive_status=status,
            approval_ids=approval_ids,
            archive_candidates=candidates))

    final_entries = tuple(remapped)
    identities = _build_identities(artifact_id, final_entries)
    conflicts = _build_conflicts(final_entries, original_by_id)
    return LineTableIndex(
        artifact_id=artifact_id,
        entries=final_entries,
        rows=rows,
        originals=originals,
        identities=identities,
        conflicts=conflicts,
        approvals=approvals)


def _build_identities(
    artifact_id: str | None,
    entries: tuple[LineFileEvidence, ...],
) -> tuple[ArchiveIdentity, ...]:
    grouped: dict[str, list[LineFileEvidence]] = {}
    for entry in entries:
        if entry.archive_id is not None:
            grouped.setdefault(entry.archive_id, []).append(entry)

    identities: list[ArchiveIdentity] = []
    for archive_id, group in grouped.items():
        archive_path = group[0].archive_path
        assert archive_path is not None
        identities.append(ArchiveIdentity(
            archive_id=archive_id,
            archive_path=archive_path,
            artifact_id=artifact_id,
            evidence_ids=tuple(sorted(entry.evidence_id for entry in group)),
            original_path_ids=tuple(sorted({
                entry.original_path_id for entry in group})),
            approval_ids=tuple(sorted({
                approval_id for entry in group
                for approval_id in entry.approval_ids})),
            display_names=tuple(sorted({
                entry.display_name for entry in group if entry.display_name}))))
    return tuple(sorted(identities, key=lambda item: (item.archive_path, item.archive_id)))


def _build_conflicts(
    entries: tuple[LineFileEvidence, ...],
    original_by_id: Mapping[str, OriginalPath],
) -> tuple[IndexConflict, ...]:
    conflicts: list[IndexConflict] = []

    by_display: dict[str, list[LineFileEvidence]] = {}
    for entry in entries:
        if entry.display_name:
            by_display.setdefault(entry.display_name, []).append(entry)
    for display_name, group in by_display.items():
        archive_ids = tuple(sorted({
            entry.archive_id for entry in group if entry.archive_id is not None}))
        original_path_ids = {entry.original_path_id for entry in group}
        unresolved = [entry for entry in group
                      if entry.archive_status != ArchiveStatus.MAPPED]
        if (len(archive_ids) > 1
                or (archive_ids and unresolved)
                or (len(original_path_ids) > 1 and len(group) > 1)):
            evidence_ids = tuple(sorted(entry.evidence_id for entry in group))
            conflicts.append(IndexConflict(
                kind="display_path",
                key=f"display:{display_name}",
                evidence_ids=evidence_ids,
                archive_ids=archive_ids,
                detail=(f"{len(evidence_ids)} evidence records for display name "
                        f"{display_name!r} resolve to {len(archive_ids)} archive "
                        f"identities")))

    by_path: dict[str, list[LineFileEvidence]] = {}
    for entry in entries:
        original = original_by_id[entry.original_path_id]
        if original.path:
            by_path.setdefault(original.path, []).append(entry)
    for group in by_path.values():
        archive_ids = tuple(sorted({
            entry.archive_id for entry in group if entry.archive_id is not None}))
        if len(archive_ids) > 1:
            original_path_ids = tuple(sorted({
                entry.original_path_id for entry in group}))
            conflicts.append(IndexConflict(
                kind="original_path",
                key=f"original:{original_path_ids[0]}",
                evidence_ids=tuple(sorted(entry.evidence_id for entry in group)),
                archive_ids=archive_ids,
                detail=(f"one reconstructed original path was mapped to "
                        f"{len(archive_ids)} archive identities")))

    by_archive: dict[str, list[LineFileEvidence]] = {}
    for entry in entries:
        if entry.archive_id is not None:
            by_archive.setdefault(entry.archive_id, []).append(entry)
    for archive_id, group in by_archive.items():
        original_texts = tuple(sorted({
            original_by_id[entry.original_path_id].path
            or original_by_id[entry.original_path_id].relative_path
            or entry.original_path_id
            for entry in group}))
        if len(original_texts) > 1:
            conflicts.append(IndexConflict(
                kind="archive_provenance",
                key=f"archive:{archive_id}",
                evidence_ids=tuple(sorted(entry.evidence_id for entry in group)),
                archive_ids=(archive_id,),
                detail=(f"archive identity {group[0].archive_path!r} is claimed "
                        f"by {len(original_texts)} original paths")))

    by_original: dict[str, list[LineFileEvidence]] = {}
    for entry in entries:
        if entry.archive_status == ArchiveStatus.AMBIGUOUS_APPROVAL:
            by_original.setdefault(entry.original_path_id, []).append(entry)
    for original_path_id, group in by_original.items():
        candidates = tuple(sorted({
            candidate.archive_id
            for entry in group for candidate in entry.archive_candidates}))
        conflicts.append(IndexConflict(
            kind="approval_candidate",
            key=f"approval:{original_path_id}",
            evidence_ids=tuple(sorted(entry.evidence_id for entry in group)),
            archive_ids=candidates,
            detail=(f"{len(candidates)} archive candidates have equally specific "
                    f"approval roots; no candidate was selected")))

    return tuple(sorted(conflicts, key=lambda item: (item.kind, item.key)))


@dataclass(frozen=True, slots=True)
class LineTableIndex:
    """Immutable, reversible evidence index for all line-table file entries."""

    artifact_id: str | None
    entries: tuple[LineFileEvidence, ...]
    rows: tuple[LineRowEvidence, ...]
    originals: tuple[OriginalPath, ...]
    identities: tuple[ArchiveIdentity, ...]
    conflicts: tuple[IndexConflict, ...]
    approvals: ApprovalStore = field(default_factory=ApprovalStore, compare=False)
    _by_evidence: Mapping[str, LineFileEvidence] = field(
        init=False, repr=False, compare=False)
    _by_original: Mapping[str, OriginalPath] = field(
        init=False, repr=False, compare=False)
    _by_identity: Mapping[str, ArchiveIdentity] = field(
        init=False, repr=False, compare=False)
    _evidence_by_original: Mapping[str, tuple[str, ...]] = field(
        init=False, repr=False, compare=False)
    _evidence_by_display: Mapping[str, tuple[str, ...]] = field(
        init=False, repr=False, compare=False)
    _evidence_by_archive: Mapping[str, tuple[str, ...]] = field(
        init=False, repr=False, compare=False)
    _evidence_by_path: Mapping[str, tuple[str, ...]] = field(
        init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "entries", tuple(self.entries))
        object.__setattr__(self, "rows", tuple(self.rows))
        object.__setattr__(self, "originals", tuple(self.originals))
        object.__setattr__(self, "identities", tuple(self.identities))
        object.__setattr__(self, "conflicts", tuple(self.conflicts))

        by_evidence: dict[str, LineFileEvidence] = {}
        by_original: dict[str, OriginalPath] = {}
        by_identity: dict[str, ArchiveIdentity] = {}
        evidence_by_original: dict[str, list[str]] = {}
        evidence_by_display: dict[str, list[str]] = {}
        evidence_by_archive: dict[str, list[str]] = {}
        evidence_by_path: dict[str, list[str]] = {}

        for original in self.originals:
            if original.original_path_id in by_original:
                raise ValueError(
                    f"duplicate original path ID: {original.original_path_id}")
            by_original[original.original_path_id] = original

        for identity in self.identities:
            if identity.archive_id in by_identity:
                raise ValueError(
                    f"duplicate archive ID: {identity.archive_id}")
            by_identity[identity.archive_id] = identity

        for entry in self.entries:
            if entry.evidence_id in by_evidence:
                raise ValueError(
                    f"duplicate evidence ID: {entry.evidence_id}")
            by_evidence[entry.evidence_id] = entry
            if entry.original_path_id not in by_original:
                raise ValueError(
                    f"missing original path {entry.original_path_id!r}")
            if entry.archive_id is not None and entry.archive_id not in by_identity:
                raise ValueError(f"missing archive identity {entry.archive_id!r}")
            evidence_by_original.setdefault(
                entry.original_path_id, []).append(entry.evidence_id)
            if entry.display_name:
                evidence_by_display.setdefault(
                    entry.display_name, []).append(entry.evidence_id)
            if entry.archive_id is not None:
                evidence_by_archive.setdefault(
                    entry.archive_id, []).append(entry.evidence_id)

        for evidence_id, evidence in by_evidence.items():
            original = by_original[evidence.original_path_id]
            if original.path:
                evidence_by_path.setdefault(original.path, []).append(evidence_id)

        row_ids: set[str] = set()
        for row in self.rows:
            if row.row_id in row_ids:
                raise ValueError(f"duplicate line row ID: {row.row_id}")
            row_ids.add(row.row_id)
        for entry in self.entries:
            for row_id in entry.row_ids:
                if row_id not in row_ids:
                    raise ValueError(
                        f"missing line row {row_id!r} referenced by {entry.evidence_id}")
        for row in self.rows:
            if row.evidence_id is not None and row.evidence_id not in by_evidence:
                raise ValueError(f"missing evidence for row {row.row_id!r}")

        object.__setattr__(self, "_by_evidence", MappingProxyType(by_evidence))
        object.__setattr__(self, "_by_original", MappingProxyType(by_original))
        object.__setattr__(self, "_by_identity", MappingProxyType(by_identity))
        object.__setattr__(self, "_evidence_by_original", MappingProxyType({
            key: tuple(sorted(value))
            for key, value in evidence_by_original.items()}))
        object.__setattr__(self, "_evidence_by_display", MappingProxyType({
            key: tuple(sorted(value))
            for key, value in evidence_by_display.items()}))
        object.__setattr__(self, "_evidence_by_archive", MappingProxyType({
            key: tuple(sorted(value))
            for key, value in evidence_by_archive.items()}))
        object.__setattr__(self, "_evidence_by_path", MappingProxyType({
            key: tuple(sorted(value))
            for key, value in evidence_by_path.items()}))

    def __iter__(self) -> Iterator[LineFileEvidence]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    @property
    def original_paths(self) -> Mapping[str, OriginalPath]:
        return self._by_original

    @property
    def archive_identities(self) -> Mapping[str, ArchiveIdentity]:
        return self._by_identity

    @property
    def reverse_mapping(self) -> Mapping[str, str]:
        """evidence_id -> original_path_id."""

        return MappingProxyType({
            evidence_id: evidence.original_path_id
            for evidence_id, evidence in self._by_evidence.items()})

    @property
    def original_to_evidence(self) -> Mapping[str, tuple[str, ...]]:
        return self._evidence_by_original

    @property
    def archive_to_evidence(self) -> Mapping[str, tuple[str, ...]]:
        return self._evidence_by_archive

    @property
    def display_to_evidence(self) -> Mapping[str, tuple[str, ...]]:
        return self._evidence_by_display

    @property
    def candidate_conflicts(self) -> tuple[IndexConflict, ...]:
        return tuple(
            conflict for conflict in self.conflicts
            if conflict.kind == "approval_candidate")

    def evidence_for_id(self, evidence_id: str) -> LineFileEvidence:
        return self._by_evidence[evidence_id]

    def original_for_evidence(self, evidence_id: str) -> OriginalPath:
        evidence = self._by_evidence[evidence_id]
        return self._by_original[evidence.original_path_id]

    def archive_for_evidence(self, evidence_id: str) -> ArchiveIdentity | None:
        evidence = self._by_evidence[evidence_id]
        if evidence.archive_id is None:
            return None
        return self._by_identity[evidence.archive_id]

    def evidence_for_original(self, original_path_id: str) -> tuple[LineFileEvidence, ...]:
        return tuple(
            self._by_evidence[evidence_id]
            for evidence_id in self._evidence_by_original.get(original_path_id, ()))

    def evidence_for_original_path(self, path: str) -> tuple[LineFileEvidence, ...]:
        canonical = _canonical(path)
        return tuple(
            self._by_evidence[evidence_id]
            for evidence_id in self._evidence_by_path.get(canonical, ()))

    def evidence_for_display(self, display_name: str) -> tuple[LineFileEvidence, ...]:
        return tuple(
            self._by_evidence[evidence_id]
            for evidence_id in self._evidence_by_display.get(display_name, ()))

    def evidence_for_archive(self, archive_id: str) -> tuple[LineFileEvidence, ...]:
        return tuple(
            self._by_evidence[evidence_id]
            for evidence_id in self._evidence_by_archive.get(archive_id, ()))

    def archive_identity(self, archive_id: str) -> ArchiveIdentity:
        return self._by_identity[archive_id]

    def resolve(self, evidence_id: str) -> EvidenceResolution:
        evidence = self._by_evidence[evidence_id]
        original = self._by_original[evidence.original_path_id]
        archive = (self._by_identity[evidence.archive_id]
                   if evidence.archive_id is not None else None)
        return EvidenceResolution(
            evidence=evidence,
            original=original,
            archive=archive,
            candidates=evidence.archive_candidates)

    def remap(self, approvals: Any) -> LineTableIndex:
        """Re-derive archive identities without re-reading any DWARF."""

        return _assemble_index(
            artifact_id=self.artifact_id,
            entries=self.entries,
            rows=self.rows,
            originals=self.originals,
            approvals=_coerce_approvals(approvals))

    def verify_integrity(self) -> None:
        """Check the deterministic IDs and cross-document references."""

        evidence_ids = set(self._by_evidence)
        original_ids = set(self._by_original)
        approval_ids = set(self.approvals.by_id)
        for original in self.originals:
            expected = _stable_id(
                "op", original.comp_dir or "", original.directory or "",
                original.file_name, original.status.value, original.scope or "")
            if expected != original.original_path_id:
                raise ValueError(
                    f"original path ID mismatch: {original.original_path_id}")
        for entry in self.entries:
            expected = _stable_id(
                "ev", self.artifact_id or "", entry.cu_index, entry.cu_offset,
                entry.line_program_offset, entry.file_number, entry.generation,
                entry.source.value, entry.original_path_id)
            if expected != entry.evidence_id:
                raise ValueError(f"evidence ID mismatch: {entry.evidence_id}")
            if entry.archive_id is not None and entry.archive_path is not None:
                expected_archive = _archive_id(
                    self.artifact_id, entry.archive_path)
                if expected_archive != entry.archive_id:
                    raise ValueError(
                        f"archive ID mismatch: {entry.archive_id}")
            for approval_id in entry.approval_ids:
                if approval_id not in approval_ids:
                    raise ValueError(
                        f"missing approval {approval_id!r} referenced by "
                        f"{entry.evidence_id}")
            for candidate in entry.archive_candidates:
                for approval_id in candidate.approval_ids:
                    if approval_id not in approval_ids:
                        raise ValueError(
                            f"missing approval {approval_id!r} referenced by "
                            f"candidate {candidate.archive_id}")
        for identity in self.identities:
            expected = _archive_id(self.artifact_id, identity.archive_path)
            if expected != identity.archive_id:
                raise ValueError(
                    f"archive identity ID mismatch: {identity.archive_id}")
            for approval_id in identity.approval_ids:
                if approval_id not in approval_ids:
                    raise ValueError(
                        f"missing approval {approval_id!r} referenced by "
                        f"{identity.archive_id}")
            for evidence_id in identity.evidence_ids:
                if evidence_id not in evidence_ids:
                    raise ValueError(
                        f"missing evidence {evidence_id!r} referenced by "
                        f"{identity.archive_id}")
            for original_path_id in identity.original_path_ids:
                if original_path_id not in original_ids:
                    raise ValueError(
                        f"missing original path {original_path_id!r} referenced "
                        f"by {identity.archive_id}")
        for conflict in self.conflicts:
            for evidence_id in conflict.evidence_ids:
                if evidence_id not in evidence_ids:
                    raise ValueError(
                        f"missing evidence {evidence_id!r} referenced by "
                        f"conflict {conflict.key}")

    def to_index_document(self) -> dict[str, Any]:
        approval_ids = sorted({
            approval_id
            for entry in self.entries
            for approval_id in entry.approval_ids} | {
            approval_id
            for entry in self.entries
            for candidate in entry.archive_candidates
            for approval_id in candidate.approval_ids} | {
            approval_id
            for identity in self.identities
            for approval_id in identity.approval_ids})
        return {
            "schema": INDEX_SCHEMA,
            "version": SCHEMA_VERSION,
            "artifact_id": self.artifact_id,
            "approval_ids": approval_ids,
            "entries": [entry.to_dict() for entry in self.entries],
            "rows": [row.to_dict() for row in self.rows],
            "identities": [identity.to_dict() for identity in self.identities],
            "conflicts": [conflict.to_dict() for conflict in self.conflicts],
        }

    def to_original_paths_document(self) -> dict[str, Any]:
        return {
            "schema": ORIGINAL_PATHS_SCHEMA,
            "version": SCHEMA_VERSION,
            "paths": [original.to_dict() for original in self.originals],
        }

    def to_approvals_document(self) -> dict[str, Any]:
        return self.approvals.to_document()

    def to_documents(self) -> dict[str, dict[str, Any]]:
        return {
            INDEX_FILENAME: self.to_index_document(),
            ORIGINAL_PATHS_FILENAME: self.to_original_paths_document(),
            APPROVALS_FILENAME: self.to_approvals_document(),
        }

    @classmethod
    def from_documents(
        cls,
        index_document: Mapping[str, Any],
        original_paths_document: Mapping[str, Any],
        approvals_document: Mapping[str, Any] | None = None,
    ) -> LineTableIndex:
        _check_document(index_document, INDEX_SCHEMA)
        _check_document(original_paths_document, ORIGINAL_PATHS_SCHEMA)
        approvals = ApprovalStore.from_document(approvals_document)
        return cls(
            artifact_id=index_document.get("artifact_id"),
            entries=tuple(
                LineFileEvidence.from_dict(item)
                for item in (index_document.get("entries") or ())),
            rows=tuple(
                LineRowEvidence.from_dict(item)
                for item in (index_document.get("rows") or ())),
            originals=tuple(
                OriginalPath.from_dict(item)
                for item in (original_paths_document.get("paths") or ())),
            identities=tuple(
                ArchiveIdentity.from_dict(item)
                for item in (index_document.get("identities") or ())),
            conflicts=tuple(
                IndexConflict.from_dict(item)
                for item in (index_document.get("conflicts") or ())),
            approvals=approvals)


@dataclass(frozen=True, slots=True)
class EvidenceIndexBundle:
    """The index plus its independently stored path and approval documents."""

    index: LineTableIndex

    def documents(self) -> dict[str, dict[str, Any]]:
        return self.index.to_documents()

    def write(
        self,
        directory: str | os.PathLike[str],
        *,
        indent: int = 2,
        sort_keys: bool = True,
    ) -> tuple[str, ...]:
        target = Path(directory)
        target.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for filename, document in self.documents().items():
            path = target / filename
            path.write_text(
                json.dumps(
                    document, indent=indent, sort_keys=sort_keys,
                    ensure_ascii=True) + "\n",
                encoding="utf-8")
            written.append(str(path))
        return tuple(written)

    @classmethod
    def read(cls, directory: str | os.PathLike[str]) -> EvidenceIndexBundle:
        target = Path(directory)
        with (target / INDEX_FILENAME).open("r", encoding="utf-8") as stream:
            index_document = json.load(stream)
        with (target / ORIGINAL_PATHS_FILENAME).open(
                "r", encoding="utf-8") as stream:
            originals_document = json.load(stream)
        with (target / APPROVALS_FILENAME).open(
                "r", encoding="utf-8") as stream:
            approvals_document = json.load(stream)
        index = LineTableIndex.from_documents(
            index_document, originals_document, approvals_document)
        index.verify_integrity()
        return cls(index)


def build_line_table_index(
    dwarf: DWARFInfo,
    approvals: Any = None,
    artifact_id: str | None = None,
) -> LineTableIndex:
    """Build an evidence index from a :class:`DWARFInfo` or ``ELFFile``."""

    get_dwarf_info = getattr(dwarf, "get_dwarf_info", None)
    if get_dwarf_info is not None and not hasattr(dwarf, "iter_CUs"):
        dwarf = get_dwarf_info()

    builder = _LineTableBuilder(artifact_id, _coerce_approvals(approvals))
    for cu_index, cu in enumerate(dwarf.iter_CUs()):
        top_die = cu.get_top_DIE()
        attributes = top_die.attributes
        comp_dir = (attributes["DW_AT_comp_dir"].value
                    if "DW_AT_comp_dir" in attributes else None)
        cu_name = (attributes["DW_AT_name"].value
                   if "DW_AT_name" in attributes else None)
        if "DW_AT_stmt_list" not in attributes:
            continue
        stmt_list_offset = int(attributes["DW_AT_stmt_list"].value)
        line_program = dwarf.line_program_for_CU(cu)
        if line_program is None:
            continue
        builder.add_source(LineTableSource(
            line_program=line_program,
            comp_dir=comp_dir,
            cu_offset=cu.cu_offset,
            stmt_list_offset=stmt_list_offset,
            cu_name=cu_name,
            index=cu_index), cu_index)
    return builder.finish()


def build_line_table_index_from_sources(
    sources: Iterable[LineTableSource],
    approvals: Any = None,
    artifact_id: str | None = None,
) -> LineTableIndex:
    """Build an index from explicit line-table sources.

    This is the small-fixture entry point: callers can supply synthetic
    :class:`LineProgram` objects without constructing a complete ELF file.
    """

    builder = _LineTableBuilder(artifact_id, _coerce_approvals(approvals))
    for position, source in enumerate(sources):
        cu_index = source.index if source.index is not None else position
        builder.add_source(source, cu_index)
    return builder.finish()


def _build_id_from_elf(elf: Any) -> str | None:
    from ..elf.notes import iter_notes

    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_NOTE":
            continue
        for note in iter_notes(
                elf, int(section["sh_offset"]), int(section["sh_size"])):
            if (note.get("n_name") == "GNU"
                    and note.get("n_type") == "NT_GNU_BUILD_ID"
                    and note.get("n_desc")):
                return f"build-id:{note['n_desc']}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m elftools.dwarf.lineindex",
        description=("Write a read-only DWARF line-table evidence index, "
                     "with original paths and mapping approvals in "
                     "separate documents."))
    parser.add_argument("elf", help="ELF file with DWARF line information")
    parser.add_argument("--out", default="line-evidence",
                        help="output directory (default: line-evidence)")
    parser.add_argument("--approvals",
                        help="JSON approvals document or list of approvals")
    parser.add_argument("--artifact-id",
                        help="artifact identity (default: GNU build ID if present)")
    args = parser.parse_args(argv)

    from ..elf.elffile import ELFFile

    approvals: ApprovalStore | None = None
    if args.approvals:
        with open(args.approvals, "r", encoding="utf-8") as stream:
            approvals = _coerce_approvals(json.load(stream))

    with open(args.elf, "rb") as stream:
        elf = ELFFile(stream)
        if not elf.has_dwarf_info():
            parser.error(f"{args.elf}: no DWARF information")
        artifact_id = args.artifact_id or _build_id_from_elf(elf)
        index = build_line_table_index(
            elf.get_dwarf_info(), approvals=approvals, artifact_id=artifact_id)
        written = EvidenceIndexBundle(index).write(args.out)

    print(f"wrote {len(index.entries)} file evidence records and "
          f"{len(index.rows)} line rows")
    if index.conflicts:
        print(f"recorded {len(index.conflicts)} conflicts", file=sys.stderr)
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
