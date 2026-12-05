# Copyright Amethyst Reese
# Licensed under the MIT license

"""Replayable, evidence-backed comparison for async SQLite reads.

This module is standard-library only and builds on the aiosqlite package.
It separates immutable read captures and transaction receipts, schema/view
dependencies, declared migrations, and streaming comparison with checkpoint
recovery and baseline drift detection.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import hashlib
import json
import os
import re
import sqlite3
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from . import core

__all__ = [
    "BaselineChangedError",
    "CaptureFormatError",
    "CheckpointError",
    "ComparisonReport",
    "Evidence",
    "EvidenceKind",
    "EvidenceStatus",
    "JsonlCaptureReader",
    "MigrationPlan",
    "PermissionPolicy",
    "PermissionRegistry",
    "RenameRegistry",
    "SchemaCatalog",
    "StreamingReplayComparator",
    "capture_source_read",
    "compare_replays",
    "main",
]

HEADER_TYPE = "read_header"
ROW_TYPE = "row"
FOOTER_TYPE = "read_footer"
ERROR_TYPE = "read_error"

_BACKTICK = chr(96)
_IDENTIFIER = (
    r'(?:"(?:""|[^"])+"|'
    + _BACKTICK
    + r"(?:"
    + _BACKTICK
    + _BACKTICK
    + r"|[^"
    + _BACKTICK
    + r"]+)"
    + _BACKTICK
    + r"|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)"
)
_TABLE_REFERENCE_RE = re.compile(
    rf"(?:FROM|JOIN|INTO|UPDATE)\s+({_IDENTIFIER})(?:\s+(?:AS\s+)?{_IDENTIFIER})?",
    re.IGNORECASE,
)
_COLUMN_REFERENCE_RE = re.compile(
    rf"({_IDENTIFIER})\s*\.\s*({_IDENTIFIER})", re.IGNORECASE
)
_RENAME_COLUMN_RE = re.compile(
    rf"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?({_IDENTIFIER})\s+"
    rf"RENAME\s+COLUMN\s+({_IDENTIFIER})\s+TO\s+({_IDENTIFIER})",
    re.IGNORECASE,
)


class ReplayError(Exception):
    """Base class for replay comparison failures."""


class ManifestError(ReplayError):
    """A schema or migration manifest is invalid or contradictory."""


class CaptureFormatError(ReplayError):
    """A read capture does not follow the replay JSONL format."""


class CaptureReadError(ReplayError):
    """A captured read terminated with a record-level error."""


class CheckpointError(ReplayError):
    """A checkpoint cannot be loaded or does not match the request."""


class BaselineChangedError(CheckpointError):
    """The baseline identity changed after a checkpoint was written."""

    def __init__(self, message: str, evidence: Optional["Evidence"] = None) -> None:
        super().__init__(message)
        self.evidence = evidence


class OrderingError(CaptureFormatError):
    """A streamed key sequence is not non-decreasing."""


class EvidenceKind(str, Enum):
    TRANSACTION_RECEIPT = "transaction_receipt"
    VIEW_DEPENDENCY = "view_dependency"
    MIGRATION_LINK = "migration_link"
    RENAME_MAPPED = "column_rename_mapped"
    RENAMED_VALUE_CHANGED = "renamed_column_value_changed"
    SAME_NAME_CHANGED = "same_name_column_changed"
    ROW_DELETED = "source_row_deleted"
    ROW_INSERTED = "source_row_inserted"
    PERMISSION_DENIED = "read_permission_denied"
    UNRESOLVED_READ = "unresolved_read"
    COLUMN_MAPPING_UNRESOLVED = "column_mapping_unresolved"
    BASELINE_DRIFT = "baseline_drift"
    CHECKPOINT_RESUMED = "checkpoint_resumed"


class EvidenceStatus(str, Enum):
    CONFIRMED = "confirmed"
    RESOLVED = "resolved"
    PENDING = "pending"
    BLOCKED = "blocked"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_default(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__aiosqlite_bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    return str(value)


def json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__aiosqlite_bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {key: json_safe(item) for key, item in dataclasses.asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    return value


def restore_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {"__aiosqlite_bytes__"}:
            try:
                return base64.b64decode(value["__aiosqlite_bytes__"])
            except Exception:
                return value
        return {key: restore_json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [restore_json_value(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    return json.dumps(
        json_safe(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
    )


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def hash_file(path: Union[str, Path]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unquote_identifier(value: str) -> str:
    value = value.strip()
    quote_chars = '"[' + _BACKTICK
    if len(value) >= 2 and value[0] == value[-1] and value[0] in quote_chars:
        if value[0] == "[":
            return value[1:-1]
        if value[0] == '"':
            return value[1:-1].replace('""', '"')
        return value[1:-1].replace(_BACKTICK + _BACKTICK, _BACKTICK)
    return value


def extract_table_references(sql: str) -> List[str]:
    tables: List[str] = []
    for match in _TABLE_REFERENCE_RE.finditer(sql or ""):
        table = unquote_identifier(match.group(1))
        if table and table not in tables:
            tables.append(table)
    return tables


def sql_references_column(sql: str, table: str, column: str) -> bool:
    for table_match, column_match in _COLUMN_REFERENCE_RE.findall(sql or ""):
        if (
            unquote_identifier(table_match).lower() == table.lower()
            and unquote_identifier(column_match).lower() == column.lower()
        ):
            return True
    pattern = rf"(?<![A-Za-z0-9_$]){re.escape(column)}(?![A-Za-z0-9_$])"
    return bool(re.search(pattern, sql or "", re.IGNORECASE))


def values_equal(left: Any, right: Any) -> bool:
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, bytes) or isinstance(right, bytes):
        return bytes(left) == bytes(right)
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    try:
        return bool(left == right)
    except Exception:
        return False


def key_sort_rank(value: Any) -> Tuple[int, Any]:
    if value is None:
        return (0, "")
    if isinstance(value, bool):
        return (1, int(value))
    if isinstance(value, (int, float)):
        return (1, float(value))
    if isinstance(value, bytes):
        return (2, base64.b64encode(value).decode("ascii"))
    return (3, str(value))


def compare_keys(left: Sequence[Any], right: Sequence[Any]) -> int:
    for left_value, right_value in zip(left, right):
        left_rank = key_sort_rank(left_value)
        right_rank = key_sort_rank(right_value)
        if left_rank < right_rank:
            return -1
        if left_rank > right_rank:
            return 1
    if len(left) < len(right):
        return -1
    if len(left) > len(right):
        return 1
    return 0


@dataclass
class Evidence:
    kind: EvidenceKind
    message: str
    evidence_id: str = field(default_factory=lambda: f"ev_{uuid.uuid4().hex[:12]}")
    status: EvidenceStatus = EvidenceStatus.CONFIRMED
    counted: bool = False
    table: Optional[str] = None
    row_key: Optional[Dict[str, Any]] = None
    column: Optional[str] = None
    side: Optional[str] = None
    transaction_id: Optional[str] = None
    migration_id: Optional[str] = None
    view: Optional[str] = None
    baseline_value: Any = None
    candidate_value: Any = None
    error: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind.value,
            "message": self.message,
            "status": self.status.value,
            "counted": self.counted,
            "table": self.table,
            "row_key": json_safe(self.row_key),
            "column": self.column,
            "side": self.side,
            "transaction_id": self.transaction_id,
            "migration_id": self.migration_id,
            "view": self.view,
            "baseline_value": json_safe(self.baseline_value),
            "candidate_value": json_safe(self.candidate_value),
            "error": self.error,
            "details": json_safe(self.details),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Evidence":
        return cls(
            kind=EvidenceKind(str(data["kind"])),
            message=str(data.get("message", "")),
            evidence_id=str(data.get("evidence_id") or f"ev_{uuid.uuid4().hex[:12]}"),
            status=EvidenceStatus(
                str(data.get("status", EvidenceStatus.CONFIRMED.value))
            ),
            counted=bool(data.get("counted", False)),
            table=data.get("table"),
            row_key=restore_json_value(data.get("row_key")),
            column=data.get("column"),
            side=data.get("side"),
            transaction_id=data.get("transaction_id"),
            migration_id=data.get("migration_id"),
            view=data.get("view"),
            baseline_value=restore_json_value(data.get("baseline_value")),
            candidate_value=restore_json_value(data.get("candidate_value")),
            error=data.get("error"),
            details=restore_json_value(data.get("details") or {}),
            created_at=str(data.get("created_at", utc_now())),
        )


@dataclass(frozen=True)
class ColumnSchema:
    name: str
    type: Optional[str] = None
    primary_key: bool = False
    nullable: bool = True


@dataclass(frozen=True)
class ViewSchema:
    name: str
    sql: str = ""
    depends_on_tables: Tuple[str, ...] = ()
    columns: Tuple[str, ...] = ()


class SchemaCatalog:
    """Schema inventory with table columns and view dependency edges."""

    def __init__(
        self,
        database_id: Optional[str] = None,
        columns: Optional[Dict[str, List[ColumnSchema]]] = None,
        primary_keys: Optional[Dict[str, List[str]]] = None,
        views: Optional[Dict[str, ViewSchema]] = None,
    ) -> None:
        self.database_id = database_id
        self.columns = columns or {}
        self.primary_keys = primary_keys or {}
        self.views = views or {}

    @classmethod
    def coerce(
        cls, value: Union["SchemaCatalog", str, Path, Mapping[str, Any], None]
    ) -> "SchemaCatalog":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if isinstance(value, (str, Path)):
            return cls.from_file(value)
        if isinstance(value, Mapping):
            return cls.from_dict(dict(value))
        raise ManifestError(f"unsupported schema manifest: {type(value).__name__}")

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "SchemaCatalog":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ManifestError("schema manifest must be a JSON object")
        return cls.from_dict(data)

    @staticmethod
    def _parse_columns(
        raw_columns: Sequence[Any], explicit_primary_key: Any = None
    ) -> Tuple[List[ColumnSchema], List[str]]:
        columns: List[ColumnSchema] = []
        primary_key: List[str] = []
        if isinstance(explicit_primary_key, str):
            explicit_pk = [explicit_primary_key]
        elif isinstance(explicit_primary_key, Sequence):
            explicit_pk = [str(item) for item in explicit_primary_key]
        else:
            explicit_pk = []

        for raw in raw_columns or []:
            if isinstance(raw, str):
                column = ColumnSchema(name=raw)
            elif isinstance(raw, Mapping):
                name = str(raw.get("name") or raw.get("column") or "")
                if not name:
                    continue
                is_pk = (
                    bool(raw.get("primary_key") or raw.get("pk")) or name in explicit_pk
                )
                column = ColumnSchema(
                    name=name,
                    type=raw.get("type"),
                    primary_key=is_pk,
                    nullable=bool(raw.get("nullable", True)),
                )
            else:
                continue
            columns.append(column)
            if column.primary_key:
                primary_key.append(column.name)
        for name in explicit_pk:
            if name not in primary_key:
                primary_key.append(name)
        return columns, primary_key

    @classmethod
    def _parse_view(cls, name: str, raw: Any) -> ViewSchema:
        if isinstance(raw, str):
            sql = raw
            columns: Tuple[str, ...] = ()
            dependencies: Sequence[Any] = []
        elif isinstance(raw, Mapping):
            sql = str(raw.get("sql") or raw.get("query") or "")
            raw_columns = raw.get("columns") or []
            columns = tuple(
                str(item.get("name") if isinstance(item, Mapping) else item)
                for item in raw_columns
            )
            dependencies = raw.get("depends_on") or raw.get("tables") or []
        else:
            raise ManifestError(f"invalid view declaration for {name}")

        tables: List[str] = []
        for dependency in dependencies:
            if isinstance(dependency, str):
                table = unquote_identifier(dependency)
            elif isinstance(dependency, Mapping):
                table = str(dependency.get("table") or dependency.get("name") or "")
            else:
                table = ""
            if table and table not in tables:
                tables.append(table)
        for table in extract_table_references(sql):
            if table not in tables:
                tables.append(table)
        return ViewSchema(
            name=name,
            sql=sql,
            depends_on_tables=tuple(tables),
            columns=columns,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SchemaCatalog":
        catalog = cls(database_id=data.get("database_id") or data.get("database"))

        object_lists: List[Any] = []
        if isinstance(data.get("objects"), list):
            object_lists.append(data["objects"])
        if isinstance(data.get("schema"), list):
            object_lists.append(data["schema"])
        for objects in object_lists:
            for obj in objects:
                if not isinstance(obj, Mapping):
                    continue
                name = str(obj.get("name") or "")
                if not name:
                    continue
                object_type = str(obj.get("type", "table")).lower()
                if object_type == "view":
                    catalog.views[name] = cls._parse_view(name, obj)
                else:
                    columns, primary_key = cls._parse_columns(
                        obj.get("columns") or obj.get("schema") or [],
                        obj.get("primary_key"),
                    )
                    catalog.columns[name] = columns
                    catalog.primary_keys[name] = primary_key

        tables = data.get("tables")
        if isinstance(tables, Mapping):
            for table_name, spec in tables.items():
                if isinstance(spec, Mapping) and spec.get("type") == "view":
                    catalog.views[table_name] = cls._parse_view(table_name, spec)
                    continue
                raw_columns = (
                    spec
                    if isinstance(spec, list)
                    else (spec.get("columns", []) if isinstance(spec, Mapping) else [])
                )
                explicit_pk = (
                    None
                    if isinstance(spec, list)
                    else (
                        spec.get("primary_key") if isinstance(spec, Mapping) else None
                    )
                )
                columns, primary_key = cls._parse_columns(raw_columns, explicit_pk)
                catalog.columns[table_name] = columns
                catalog.primary_keys[table_name] = primary_key

        views = data.get("views")
        if isinstance(views, Mapping):
            for view_name, spec in views.items():
                catalog.views[view_name] = cls._parse_view(view_name, spec)

        return catalog

    def column_names(self, table: str) -> List[str]:
        return [column.name for column in self.columns.get(table, [])]

    def find_views(self, table: str, column: Optional[str] = None) -> List[ViewSchema]:
        matches: List[ViewSchema] = []
        for view in self.views.values():
            referenced_tables = set(view.depends_on_tables)
            referenced_tables.update(extract_table_references(view.sql))
            if table not in referenced_tables:
                continue
            if column is not None and not sql_references_column(
                view.sql, table, column
            ):
                continue
            matches.append(view)
        return matches


@dataclass(frozen=True)
class MigrationStep:
    migration_id: str
    kind: str
    sequence: int = 0
    table: Optional[str] = None
    column: Optional[str] = None
    old_column: Optional[str] = None
    new_column: Optional[str] = None
    before: Optional[str] = None
    after: Optional[str] = None
    sql: Optional[str] = None
    view_dependencies: Tuple[str, ...] = ()
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return json_safe(dataclasses.asdict(self))


def parse_rename_sql(sql: str) -> List[Tuple[str, str, str]]:
    return [
        (
            unquote_identifier(match.group(1)),
            unquote_identifier(match.group(2)),
            unquote_identifier(match.group(3)),
        )
        for match in _RENAME_COLUMN_RE.finditer(sql or "")
    ]


class MigrationPlan:
    def __init__(self, steps: Optional[List[MigrationStep]] = None) -> None:
        self.steps = steps or []

    @classmethod
    def coerce(
        cls, value: Union["MigrationPlan", str, Path, Mapping[str, Any], None]
    ) -> "MigrationPlan":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if isinstance(value, (str, Path)):
            return cls.from_file(value)
        if isinstance(value, Mapping):
            return cls.from_dict(dict(value))
        raise ManifestError(f"unsupported migration manifest: {type(value).__name__}")

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "MigrationPlan":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, (dict, list)):
            raise ManifestError("migration manifest must be a JSON object or list")
        return cls.from_dict(data)

    @classmethod
    def from_dict(
        cls, data: Union[Mapping[str, Any], Sequence[Any]]
    ) -> "MigrationPlan":
        if isinstance(data, Sequence) and not isinstance(data, (str, bytes)):
            raw_steps = list(data)
        else:
            raw_steps = list(data.get("migrations") or data.get("steps") or [])

        steps: List[MigrationStep] = []
        for index, raw in enumerate(raw_steps):
            if isinstance(raw, str):
                raw = {"sql": raw}
            if not isinstance(raw, Mapping):
                raise ManifestError(f"invalid migration declaration at index {index}")

            migration_id = str(
                raw.get("id") or raw.get("migration_id") or f"migration-{index + 1}"
            )
            sequence = int(raw.get("sequence") or index + 1)
            kind = str(raw.get("kind") or "").strip().lower()
            sql = raw.get("sql")
            sql_text = str(sql) if sql is not None else None
            renames = parse_rename_sql(sql_text or "")
            view_dependencies = tuple(
                str(item)
                for item in (raw.get("view_dependencies") or raw.get("views") or [])
            )

            if renames and not kind:
                kind = "rename_column"
            if kind in {"rename", "column_rename", "rename-column"}:
                kind = "rename_column"
            if kind in {
                "revoke_permission",
                "revoke_column_access",
                "permission_change",
            }:
                kind = "revoke_column_read"

            if renames and not raw.get("table"):
                for rename_index, (table, old_column, new_column) in enumerate(renames):
                    steps.append(
                        MigrationStep(
                            migration_id=(
                                migration_id
                                if len(renames) == 1
                                else f"{migration_id}-{rename_index + 1}"
                            ),
                            kind="rename_column",
                            sequence=sequence,
                            table=table,
                            old_column=old_column,
                            new_column=new_column,
                            sql=sql_text,
                            view_dependencies=view_dependencies,
                            details={"declaration": dict(raw)},
                        )
                    )
                continue

            old_column = (
                raw.get("old_column")
                or raw.get("from_column")
                or raw.get("source_column")
                or raw.get("old_name")
            )
            new_column = (
                raw.get("new_column")
                or raw.get("to_column")
                or raw.get("target_column")
                or raw.get("new_name")
            )
            table = raw.get("table") or raw.get("table_name")
            column = raw.get("column") or raw.get("column_name")
            if column is None and old_column and new_column:
                column = old_column

            steps.append(
                MigrationStep(
                    migration_id=migration_id,
                    kind=kind or "declared_migration",
                    sequence=sequence,
                    table=str(table) if table is not None else None,
                    column=str(column) if column is not None else None,
                    old_column=str(old_column) if old_column is not None else None,
                    new_column=str(new_column) if new_column is not None else None,
                    before=raw.get("before") or raw.get("from"),
                    after=raw.get("after") or raw.get("to"),
                    sql=sql_text,
                    view_dependencies=view_dependencies,
                    details={"declaration": dict(raw)},
                )
            )
        return cls(steps)


@dataclass(frozen=True)
class RenameLink:
    table: str
    old_column: str
    new_column: str
    migration_id: str
    views: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return json_safe(dataclasses.asdict(self))


class RenameRegistry:
    def __init__(
        self, plan: MigrationPlan, catalog: Optional[SchemaCatalog] = None
    ) -> None:
        self.forward: Dict[Tuple[str, str], RenameLink] = {}
        self.reverse: Dict[Tuple[str, str], RenameLink] = {}
        self.links: List[RenameLink] = []

        for step in plan.steps:
            if step.kind != "rename_column" or not step.table:
                continue
            old_column = step.old_column or step.column
            new_column = step.new_column
            if not old_column or not new_column:
                raise ManifestError(
                    f"rename migration {step.migration_id} lacks column names"
                )

            views = list(step.view_dependencies)
            if catalog is not None:
                for view in catalog.find_views(step.table, old_column):
                    if view.name not in views:
                        views.append(view.name)
                for view in catalog.find_views(step.table, new_column):
                    if view.name not in views:
                        views.append(view.name)

            link = RenameLink(
                table=step.table,
                old_column=old_column,
                new_column=new_column,
                migration_id=step.migration_id,
                views=tuple(views),
            )
            forward_key = (step.table, old_column)
            reverse_key = (step.table, new_column)
            if forward_key in self.forward and self.forward[forward_key] != link:
                raise ManifestError(f"conflicting rename mapping for {forward_key}")
            if reverse_key in self.reverse and self.reverse[reverse_key] != link:
                raise ManifestError(
                    f"conflicting reverse rename mapping for {reverse_key}"
                )
            self.forward[forward_key] = link
            self.reverse[reverse_key] = link
            self.links.append(link)

    def pair(
        self, table: str, baseline_column: str, candidate_column: str
    ) -> Optional[RenameLink]:
        link = self.forward.get((table, baseline_column))
        if link is not None and link.new_column == candidate_column:
            return link
        link = self.reverse.get((table, candidate_column))
        if link is not None and link.old_column == baseline_column:
            return link
        return None


class PermissionRegistry:
    def __init__(self, plan: MigrationPlan) -> None:
        self.changes: Dict[Tuple[str, str], MigrationStep] = {}
        for step in plan.steps:
            if step.kind != "revoke_column_read" or not step.table or not step.column:
                continue
            self.changes[(step.table, step.column)] = step

    def find(self, table: str, column: str) -> Optional[MigrationStep]:
        return self.changes.get((table, column)) or self.changes.get((table, "*"))


async def read_jsonl_header(path: Union[str, Path]) -> Tuple[Dict[str, Any], str]:
    def read_first_line() -> bytes:
        with open(path, "rb") as handle:
            return handle.readline()

    raw = await asyncio.to_thread(read_first_line)
    if not raw:
        raise CaptureFormatError(f"capture file is empty: {path}")
    try:
        event = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureFormatError(f"invalid capture header in {path}: {exc}") from exc
    if not isinstance(event, dict) or event.get("type") != HEADER_TYPE:
        raise CaptureFormatError(f"first line of {path} is not a read_header event")
    return event, hashlib.sha256(raw).hexdigest()


class JsonlCaptureReader:
    def __init__(self, path: Union[str, Path], start_offset: int = 0) -> None:
        self.path = Path(path)
        self.start_offset = start_offset
        self.offset = start_offset
        self._handle = None

    async def open(self) -> None:
        self._handle = await asyncio.to_thread(open, self.path, "rb")
        if self.start_offset:
            await asyncio.to_thread(self._handle.seek, self.start_offset)

    def _read_line(self) -> Tuple[bytes, int]:
        assert self._handle is not None
        line = self._handle.readline()
        return line, self._handle.tell()

    async def read_event(self) -> Optional[Dict[str, Any]]:
        if self._handle is None:
            raise CaptureFormatError("capture reader is not open")
        line, offset = await asyncio.to_thread(self._read_line)
        self.offset = offset
        if not line:
            return None
        try:
            event = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CaptureFormatError(
                f"invalid JSONL event in {self.path}: {exc}"
            ) from exc
        if not isinstance(event, dict):
            raise CaptureFormatError(f"JSONL event must be an object in {self.path}")
        return event

    async def aclose(self) -> None:
        if self._handle is not None:
            await asyncio.to_thread(self._handle.close)
            self._handle = None


@dataclass
class RowObservation:
    key: Tuple[Any, ...]
    key_dict: Dict[str, Any]
    values: Dict[str, Any]
    access: Dict[str, Any]


def header_key_columns(header: Mapping[str, Any]) -> List[str]:
    query = header.get("query") if isinstance(header.get("query"), Mapping) else {}
    raw_key = query.get("row_key") or header.get("row_key") or []
    if isinstance(raw_key, str):
        return [raw_key]
    return [str(item) for item in raw_key]


def parse_row_event(
    event: Mapping[str, Any], key_columns: Sequence[str]
) -> RowObservation:
    raw_key = event.get("key", event.get("row_key"))
    if isinstance(raw_key, Mapping):
        key_dict = {
            str(key): restore_json_value(value) for key, value in raw_key.items()
        }
        if key_columns:
            key = tuple(key_dict.get(column) for column in key_columns)
        else:
            key = tuple(key_dict.values())
    elif isinstance(raw_key, list):
        key = tuple(restore_json_value(item) for item in raw_key)
        key_dict = {
            column: key[index] if index < len(key) else None
            for index, column in enumerate(key_columns)
        }
    elif raw_key is None:
        values = restore_json_value(event.get("values") or {})
        if not isinstance(values, dict):
            raise CaptureFormatError("row event values must be an object")
        key = tuple(values.get(column) for column in key_columns)
        key_dict = {column: values.get(column) for column in key_columns}
    else:
        key = (restore_json_value(raw_key),)
        key_dict = {key_columns[0] if key_columns else "key": key[0]}

    values = restore_json_value(event.get("values") or {})
    access = event.get("access") or {}
    if not isinstance(values, dict) or not isinstance(access, dict):
        raise CaptureFormatError("row event values and access must be objects")
    return RowObservation(key=key, key_dict=key_dict, values=values, access=access)


async def next_row_event(
    reader: JsonlCaptureReader, key_columns: Sequence[str]
) -> Optional[RowObservation]:
    while True:
        event = await reader.read_event()
        if event is None:
            return None
        event_type = str(event.get("type", ROW_TYPE))
        if event_type == ROW_TYPE:
            return parse_row_event(event, key_columns)
        if event_type == ERROR_TYPE:
            raise CaptureReadError(str(event.get("error") or event))
        if event_type in {FOOTER_TYPE, HEADER_TYPE}:
            continue
        raise CaptureFormatError(f"unknown capture event type: {event_type}")


class JsonlEvidenceSink:
    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        self.offset = 0
        self._handle = None

    def open(self, truncate_offset: Optional[int] = None) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if truncate_offset is not None and self.path.exists():
            self._handle = open(self.path, "r+b")
            self._handle.seek(truncate_offset)
            self._handle.truncate()
        else:
            self._handle = open(self.path, "wb")
        self.offset = self._handle.tell()

    def write(self, evidence: Evidence) -> None:
        assert self._handle is not None
        line = json.dumps(
            evidence.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            default=_json_default,
        )
        self._handle.write((line + "\n").encode("utf-8"))
        self._handle.flush()
        self.offset = self._handle.tell()

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


@dataclass
class SideCheckpoint:
    path: str
    read_id: str
    identity_hash: str
    header_sha256: str
    file_sha256: Optional[str]
    file_size: int
    offset: int = 0
    last_key: List[Any] = field(default_factory=list)
    rows_seen: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return json_safe(dataclasses.asdict(self))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SideCheckpoint":
        return cls(
            path=str(data["path"]),
            read_id=str(data.get("read_id", "")),
            identity_hash=str(data["identity_hash"]),
            header_sha256=str(data["header_sha256"]),
            file_sha256=data.get("file_sha256"),
            file_size=int(data.get("file_size", 0)),
            offset=int(data.get("offset", 0)),
            last_key=restore_json_value(data.get("last_key") or []),
            rows_seen=int(data.get("rows_seen", 0)),
        )


@dataclass
class Checkpoint:
    run_id: str
    baseline: SideCheckpoint
    candidate: SideCheckpoint
    version: int = 1
    status: str = "running"
    keys_processed: int = 0
    evidence_count: int = 0
    counted_difference_count: int = 0
    pending_count: int = 0
    evidence_offset: int = 0
    counts: Dict[str, int] = field(default_factory=dict)
    pending_items: List[Dict[str, Any]] = field(default_factory=list)
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return json_safe(dataclasses.asdict(self))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Checkpoint":
        return cls(
            run_id=str(data["run_id"]),
            baseline=SideCheckpoint.from_dict(data["baseline"]),
            candidate=SideCheckpoint.from_dict(data["candidate"]),
            version=int(data.get("version", 1)),
            status=str(data.get("status", "running")),
            keys_processed=int(data.get("keys_processed", 0)),
            evidence_count=int(data.get("evidence_count", 0)),
            counted_difference_count=int(data.get("counted_difference_count", 0)),
            pending_count=int(data.get("pending_count", 0)),
            evidence_offset=int(data.get("evidence_offset", 0)),
            counts=dict(data.get("counts") or {}),
            pending_items=restore_json_value(data.get("pending_items") or []),
            updated_at=str(data.get("updated_at", utc_now())),
        )


class CheckpointStore:
    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> Checkpoint:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return Checkpoint.from_dict(data)
        except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise CheckpointError(f"cannot load checkpoint {self.path}: {exc}") from exc

    def save(self, checkpoint: Checkpoint) -> None:
        checkpoint.updated_at = utc_now()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
        try:
            temporary.write_text(
                json.dumps(
                    checkpoint.to_dict(),
                    ensure_ascii=False,
                    indent=2,
                    default=_json_default,
                ),
                encoding="utf-8",
            )
            os.replace(temporary, self.path)
        finally:
            if temporary.exists():
                temporary.unlink()


@dataclass
class ComparisonReport:
    run_id: str
    status: str
    counts: Dict[str, int]
    difference_count: int
    pending_count: int
    correlations: Dict[str, Any]
    evidence: List[Evidence] = field(default_factory=list)
    checkpoint: Optional[Dict[str, Any]] = None
    excluded_items: List[Dict[str, Any]] = field(default_factory=list)
    evidence_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status,
            "counts": dict(self.counts),
            "difference_count": self.difference_count,
            "pending_count": self.pending_count,
            "excluded_from_difference": list(self.excluded_items),
            "correlations": json_safe(self.correlations),
            "evidence": [evidence.to_dict() for evidence in self.evidence],
            "checkpoint": json_safe(self.checkpoint),
            "evidence_path": self.evidence_path,
        }

    def write_json(self, path: Union[str, Path]) -> None:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(
                self.to_dict(), ensure_ascii=False, indent=2, default=_json_default
            )
            + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Union[str, Path]) -> "ComparisonReport":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            run_id=str(data["run_id"]),
            status=str(data["status"]),
            counts=dict(data.get("counts") or {}),
            difference_count=int(data.get("difference_count", 0)),
            pending_count=int(data.get("pending_count", 0)),
            correlations=dict(data.get("correlations") or {}),
            evidence=[Evidence.from_dict(item) for item in data.get("evidence") or []],
            checkpoint=data.get("checkpoint"),
            excluded_items=list(data.get("excluded_from_difference") or []),
            evidence_path=data.get("evidence_path"),
        )


def header_identity(header: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "read_id": header.get("read_id"),
        "label": header.get("label"),
        "database": header.get("database"),
        "transaction": header.get("transaction"),
        "query": header.get("query"),
    }


class StreamingReplayComparator:
    def __init__(
        self,
        baseline_path: Union[str, Path],
        candidate_path: Union[str, Path],
        *,
        schema: Union[SchemaCatalog, str, Path, Mapping[str, Any], None] = None,
        migrations: Union[MigrationPlan, str, Path, Mapping[str, Any], None] = None,
        checkpoint_path: Union[str, Path, None] = None,
        evidence_path: Union[str, Path, None] = None,
        report_path: Union[str, Path, None] = None,
        run_id: Optional[str] = None,
        subject: Optional[str] = None,
        max_keys: Optional[int] = None,
        checkpoint_every: int = 1,
        drift_policy: str = "fail",
        collect_evidence: bool = True,
    ) -> None:
        self.baseline_path = Path(baseline_path)
        self.candidate_path = Path(candidate_path)
        self.catalog = SchemaCatalog.coerce(schema)
        self.plan = MigrationPlan.coerce(migrations)
        self.renames = RenameRegistry(self.plan, self.catalog)
        self.permissions = PermissionRegistry(self.plan)
        self.checkpoint_store = (
            CheckpointStore(checkpoint_path) if checkpoint_path is not None else None
        )
        self.evidence_path = Path(evidence_path) if evidence_path is not None else None
        self.report_path = Path(report_path) if report_path is not None else None
        self.run_id = run_id
        self.subject_override = subject
        self.max_keys = max_keys
        self.checkpoint_every = max(1, checkpoint_every)
        self.drift_policy = drift_policy
        self.collect_evidence = collect_evidence

        self.baseline_header: Dict[str, Any] = {}
        self.candidate_header: Dict[str, Any] = {}
        self.subject = subject or "unknown"
        self.correlations: Dict[str, Any] = {}
        self.evidence: List[Evidence] = []
        self.counts: Counter[str] = Counter()
        self.difference_count = 0
        self.pending_count = 0
        self.pending_items: List[Dict[str, Any]] = []
        self.cp: Optional[Checkpoint] = None
        self.sink: Optional[JsonlEvidenceSink] = None

    async def run(self) -> ComparisonReport:
        self.baseline_header, baseline_header_hash = await read_jsonl_header(
            self.baseline_path
        )
        self.candidate_header, candidate_header_hash = await read_jsonl_header(
            self.candidate_path
        )
        self.subject = (
            self.subject_override
            or self._query_object(self.baseline_header)
            or self._query_object(self.candidate_header)
            or "unknown"
        )
        self.correlations = self._build_correlations()

        baseline_size = self.baseline_path.stat().st_size
        candidate_size = self.candidate_path.stat().st_size
        baseline_file_hash = await asyncio.to_thread(hash_file, self.baseline_path)
        candidate_file_hash = await asyncio.to_thread(hash_file, self.candidate_path)

        existing: Optional[Checkpoint] = None
        if self.checkpoint_store is not None and self.checkpoint_store.exists():
            existing = self.checkpoint_store.load()
            if self.run_id is None:
                self.run_id = existing.run_id
            if self.run_id != existing.run_id:
                raise CheckpointError(
                    "run id mismatch: "
                    f"request={self.run_id} checkpoint={existing.run_id}"
                )
            if (
                existing.status == "completed"
                and self.report_path is not None
                and self.report_path.exists()
            ):
                return ComparisonReport.load(self.report_path)

        if existing is None:
            if self.run_id is None:
                self.run_id = f"replay-{uuid.uuid4().hex[:12]}"
            self.cp = Checkpoint(
                run_id=self.run_id,
                baseline=self._side_checkpoint(
                    self.baseline_path,
                    self.baseline_header,
                    baseline_header_hash,
                    baseline_file_hash,
                    baseline_size,
                ),
                candidate=self._side_checkpoint(
                    self.candidate_path,
                    self.candidate_header,
                    candidate_header_hash,
                    candidate_file_hash,
                    candidate_size,
                ),
                status="running",
            )
            if self.checkpoint_store is not None:
                self.checkpoint_store.save(self.cp)
        else:
            self.cp = existing
            self.counts = Counter(self.cp.counts)
            self.difference_count = self.cp.counted_difference_count
            self.pending_count = self.cp.pending_count
            self.pending_items = list(self.cp.pending_items)
            drift_evidence = self._detect_drift(
                existing,
                baseline_header_hash,
                baseline_file_hash,
                baseline_size,
                candidate_header_hash,
                candidate_file_hash,
                candidate_size,
            )
            if drift_evidence:
                return await self._handle_drift(existing, drift_evidence)

        if self.evidence_path is not None:
            self.sink = JsonlEvidenceSink(self.evidence_path)
            truncate_offset = self.cp.evidence_offset if existing is not None else None
            self.sink.open(truncate_offset)
            if (
                existing is not None
                and self.collect_evidence
                and self.evidence_path.exists()
            ):
                self.evidence.extend(self._load_evidence_file())

        if existing is None:
            self._emit_correlation_evidence()
        elif self.cp.keys_processed > 0:
            self._emit(
                Evidence(
                    kind=EvidenceKind.CHECKPOINT_RESUMED,
                    message=(
                        f"resumed run {self.run_id} after {self.cp.keys_processed} "
                        "ordered keys"
                    ),
                    status=EvidenceStatus.RESOLVED,
                    details={
                        "keys_processed": self.cp.keys_processed,
                        "baseline_offset": self.cp.baseline.offset,
                        "candidate_offset": self.cp.candidate.offset,
                    },
                )
            )

        baseline_columns = header_key_columns(self.baseline_header)
        candidate_columns = header_key_columns(self.candidate_header)
        baseline_reader = JsonlCaptureReader(
            self.baseline_path, self.cp.baseline.offset
        )
        candidate_reader = JsonlCaptureReader(
            self.candidate_path, self.cp.candidate.offset
        )
        paused = False
        try:
            await baseline_reader.open()
            await candidate_reader.open()
            baseline_row = await next_row_event(baseline_reader, baseline_columns)
            candidate_row = await next_row_event(candidate_reader, candidate_columns)
            last_baseline_key = tuple(self.cp.baseline.last_key)
            last_candidate_key = tuple(self.cp.candidate.last_key)
            keys_in_this_run = 0

            while baseline_row is not None or candidate_row is not None:
                if self.max_keys is not None and keys_in_this_run >= self.max_keys:
                    self.cp.status = "paused"
                    self._save_checkpoint()
                    paused = True
                    break

                if baseline_row is not None:
                    self._check_order(baseline_row.key, last_baseline_key, "baseline")
                if candidate_row is not None:
                    self._check_order(
                        candidate_row.key, last_candidate_key, "candidate"
                    )

                if baseline_row is not None and (
                    candidate_row is None
                    or compare_keys(baseline_row.key, candidate_row.key) < 0
                ):
                    self._process_deleted(baseline_row)
                    branch = "baseline"
                    last_baseline_key = baseline_row.key
                elif candidate_row is not None and (
                    baseline_row is None
                    or compare_keys(baseline_row.key, candidate_row.key) > 0
                ):
                    self._process_inserted(candidate_row)
                    branch = "candidate"
                    last_candidate_key = candidate_row.key
                else:
                    assert baseline_row is not None and candidate_row is not None
                    self._process_matched(baseline_row, candidate_row)
                    branch = "both"
                    last_baseline_key = baseline_row.key
                    last_candidate_key = candidate_row.key

                self.cp.keys_processed += 1
                keys_in_this_run += 1
                self.cp.baseline.offset = baseline_reader.offset
                self.cp.candidate.offset = candidate_reader.offset
                if branch in {"baseline", "both"}:
                    self.cp.baseline.rows_seen += 1
                    self.cp.baseline.last_key = json_safe(list(baseline_row.key))
                if branch in {"candidate", "both"}:
                    self.cp.candidate.rows_seen += 1
                    self.cp.candidate.last_key = json_safe(list(candidate_row.key))

                if self.cp.keys_processed % self.checkpoint_every == 0:
                    self._save_checkpoint()

                if self.max_keys is not None and keys_in_this_run >= self.max_keys:
                    self.cp.status = "paused"
                    self._save_checkpoint()
                    paused = True
                    break

                if branch in {"baseline", "both"}:
                    baseline_row = await next_row_event(
                        baseline_reader, baseline_columns
                    )
                if branch in {"candidate", "both"}:
                    candidate_row = await next_row_event(
                        candidate_reader, candidate_columns
                    )

            if not paused:
                self.cp.status = "completed"
                self._save_checkpoint()

            return self._build_report(self.cp.status)
        finally:
            await baseline_reader.aclose()
            await candidate_reader.aclose()
            if self.sink is not None:
                self.sink.close()

    @staticmethod
    def _query_object(header: Mapping[str, Any]) -> Optional[str]:
        query = header.get("query") if isinstance(header.get("query"), Mapping) else {}
        value = query.get("object") or header.get("object")
        return str(value) if value else None

    @staticmethod
    def _side_checkpoint(
        path: Path,
        header: Mapping[str, Any],
        header_hash: str,
        file_hash: str,
        file_size: int,
    ) -> SideCheckpoint:
        return SideCheckpoint(
            path=str(path),
            read_id=str(header.get("read_id") or ""),
            identity_hash=sha256_json(header_identity(header)),
            header_sha256=header_hash,
            file_sha256=file_hash,
            file_size=file_size,
        )

    def _detect_drift(
        self,
        checkpoint: Checkpoint,
        baseline_header_hash: str,
        baseline_file_hash: str,
        baseline_size: int,
        candidate_header_hash: str,
        candidate_file_hash: str,
        candidate_size: int,
    ) -> List[Evidence]:
        drift: List[Evidence] = []
        sides = (
            (
                "baseline",
                checkpoint.baseline,
                self.baseline_header,
                baseline_header_hash,
                baseline_file_hash,
                baseline_size,
            ),
            (
                "candidate",
                checkpoint.candidate,
                self.candidate_header,
                candidate_header_hash,
                candidate_file_hash,
                candidate_size,
            ),
        )
        for side, stored, header, header_hash, file_hash, size in sides:
            current_identity = sha256_json(header_identity(header))
            problems = []
            if stored.identity_hash != current_identity:
                problems.append("read identity")
            if stored.header_sha256 != header_hash:
                problems.append("header bytes")
            if stored.file_sha256 != file_hash:
                problems.append("capture bytes")
            if stored.file_size != size:
                problems.append("file size")
            if problems:
                drift.append(
                    Evidence(
                        kind=EvidenceKind.BASELINE_DRIFT,
                        message=(
                            f"{side} read changed since checkpoint {checkpoint.run_id}: "
                            + ", ".join(problems)
                        ),
                        status=EvidenceStatus.BLOCKED,
                        side=side,
                        details={
                            "problems": problems,
                            "stored": {
                                "identity_hash": stored.identity_hash,
                                "header_sha256": stored.header_sha256,
                                "file_sha256": stored.file_sha256,
                                "file_size": stored.file_size,
                                "offset": stored.offset,
                            },
                            "current": {
                                "identity_hash": current_identity,
                                "header_sha256": header_hash,
                                "file_sha256": file_hash,
                                "file_size": size,
                            },
                        },
                    )
                )
        return drift

    async def _handle_drift(
        self, checkpoint: Checkpoint, drift_evidence: List[Evidence]
    ) -> ComparisonReport:
        for evidence in drift_evidence:
            self._emit(evidence)
        checkpoint.status = "baseline_drift"
        self._save_checkpoint("baseline_drift")
        report = ComparisonReport(
            run_id=self.run_id or checkpoint.run_id,
            status="baseline_drift",
            counts=dict(self.counts),
            difference_count=self.difference_count,
            pending_count=self.pending_count,
            correlations=self.correlations,
            evidence=list(self.evidence),
            checkpoint=checkpoint.to_dict(),
            excluded_items=list(self.pending_items),
            evidence_path=str(self.evidence_path) if self.evidence_path else None,
        )
        if self.report_path is not None:
            report.write_json(self.report_path)
        if self.drift_policy == "fail":
            raise BaselineChangedError(
                "baseline/candidate read changed after checkpoint: "
                + "; ".join(item.message for item in drift_evidence),
                evidence=drift_evidence[0],
            )
        return report

    def _save_checkpoint(self, status: Optional[str] = None) -> None:
        if self.cp is None:
            return
        if status is not None:
            self.cp.status = status
        if self.checkpoint_store is not None:
            self.checkpoint_store.save(self.cp)

    def _build_correlations(self) -> Dict[str, Any]:
        return {
            "baseline_read": self._read_receipt(self.baseline_header, "baseline"),
            "candidate_read": self._read_receipt(self.candidate_header, "candidate"),
            "schema": {
                "database_id": self.catalog.database_id,
                "tables": {
                    table: [column.name for column in columns]
                    for table, columns in self.catalog.columns.items()
                },
                "primary_keys": dict(self.catalog.primary_keys),
                "views": {
                    name: {
                        "sql": view.sql,
                        "depends_on_tables": list(view.depends_on_tables),
                        "columns": list(view.columns),
                    }
                    for name, view in self.catalog.views.items()
                },
            },
            "declared_migrations": [step.to_dict() for step in self.plan.steps],
            "rename_links": [link.to_dict() for link in self.renames.links],
            "permission_changes": [
                step.to_dict() for step in self.permissions.changes.values()
            ],
            "view_dependencies": [
                {
                    "view": view.name,
                    "sql": view.sql,
                    "depends_on_tables": list(view.depends_on_tables),
                    "columns": list(view.columns),
                }
                for view in self.catalog.views.values()
            ],
        }

    @staticmethod
    def _read_receipt(header: Mapping[str, Any], side: str) -> Dict[str, Any]:
        return {
            "side": side,
            "read_id": header.get("read_id"),
            "label": header.get("label"),
            "captured_at": header.get("captured_at"),
            "database": header.get("database"),
            "transaction": header.get("transaction"),
            "query": header.get("query"),
        }

    def _emit_correlation_evidence(self) -> None:
        for side, header in (
            ("baseline", self.baseline_header),
            ("candidate", self.candidate_header),
        ):
            transaction = (
                header.get("transaction")
                if isinstance(header.get("transaction"), Mapping)
                else {}
            )
            query = (
                header.get("query") if isinstance(header.get("query"), Mapping) else {}
            )
            self._emit(
                Evidence(
                    kind=EvidenceKind.TRANSACTION_RECEIPT,
                    message=(
                        f"{side} read is bound to source transaction "
                        f"{transaction.get('id')}"
                    ),
                    status=EvidenceStatus.RESOLVED,
                    side=side,
                    table=query.get("object"),
                    transaction_id=transaction.get("id"),
                    details={
                        "read_id": header.get("read_id"),
                        "database": header.get("database"),
                        "transaction": transaction,
                        "query": query,
                    },
                )
            )

        for view in self.catalog.views.values():
            dependency_tables = list(
                view.depends_on_tables or extract_table_references(view.sql)
            )
            self._emit(
                Evidence(
                    kind=EvidenceKind.VIEW_DEPENDENCY,
                    message=f"view {view.name} depends on {', '.join(dependency_tables)}",
                    status=EvidenceStatus.RESOLVED,
                    view=view.name,
                    table=dependency_tables[0] if dependency_tables else None,
                    details={
                        "depends_on_tables": dependency_tables,
                        "columns": list(view.columns),
                        "sql": view.sql,
                    },
                )
            )

        for link in self.renames.links:
            self._emit(
                Evidence(
                    kind=EvidenceKind.MIGRATION_LINK,
                    message=(
                        f"migration {link.migration_id} renames "
                        f"{link.table}.{link.old_column} to {link.new_column}"
                    ),
                    status=EvidenceStatus.RESOLVED,
                    table=link.table,
                    column=link.old_column,
                    migration_id=link.migration_id,
                    view=link.views[0] if link.views else None,
                    details={"rename": link.to_dict(), "views": list(link.views)},
                )
            )

        for step in self.permissions.changes.values():
            views = [
                view.name
                for view in self.catalog.find_views(step.table or "", step.column)
            ]
            self._emit(
                Evidence(
                    kind=EvidenceKind.MIGRATION_LINK,
                    message=(
                        f"migration {step.migration_id} changes read permission on "
                        f"{step.table}.{step.column}: {step.before} -> {step.after}"
                    ),
                    status=EvidenceStatus.RESOLVED,
                    table=step.table,
                    column=step.column,
                    migration_id=step.migration_id,
                    view=(
                        views[0]
                        if views
                        else (
                            step.view_dependencies[0]
                            if step.view_dependencies
                            else None
                        )
                    ),
                    details={"permission_change": step.to_dict(), "views": views},
                )
            )

    def _emit(self, evidence: Evidence) -> None:
        if self.collect_evidence:
            self.evidence.append(evidence)
        if self.sink is not None and self.cp is not None:
            self.sink.write(evidence)
            self.cp.evidence_offset = self.sink.offset
        self.counts[evidence.kind.value] += 1
        if evidence.counted:
            self.difference_count += 1
        if evidence.status == EvidenceStatus.PENDING:
            self.pending_count += 1
            self.pending_items.append(
                {
                    "evidence_id": evidence.evidence_id,
                    "kind": evidence.kind.value,
                    "table": evidence.table,
                    "column": evidence.column,
                    "side": evidence.side,
                    "transaction_id": evidence.transaction_id,
                    "migration_id": evidence.migration_id,
                    "view": evidence.view,
                    "message": evidence.message,
                }
            )
        if self.cp is not None:
            self.cp.evidence_count += 1
            self.cp.counts = dict(self.counts)
            self.cp.counted_difference_count = self.difference_count
            self.cp.pending_count = self.pending_count
            self.cp.pending_items = list(self.pending_items)

    def _build_report(self, status: str) -> ComparisonReport:
        evidence = self.evidence
        if not self.collect_evidence and self.evidence_path is not None:
            evidence = self._load_evidence_file()
        report = ComparisonReport(
            run_id=self.run_id or "unknown",
            status=status,
            counts=dict(self.counts),
            difference_count=self.difference_count,
            pending_count=self.pending_count,
            correlations=self.correlations,
            evidence=evidence,
            checkpoint=self.cp.to_dict() if self.cp is not None else None,
            excluded_items=list(self.pending_items),
            evidence_path=str(self.evidence_path) if self.evidence_path else None,
        )
        if self.report_path is not None:
            report.write_json(self.report_path)
        return report

    def _load_evidence_file(self) -> List[Evidence]:
        assert self.evidence_path is not None
        evidence: List[Evidence] = []
        with open(self.evidence_path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    evidence.append(Evidence.from_dict(json.loads(line)))
        return evidence

    @staticmethod
    def _check_order(key: Sequence[Any], last_key: Sequence[Any], side: str) -> None:
        if compare_keys(key, last_key) <= 0:
            raise OrderingError(f"{side} row keys must be strictly increasing")

    def _transaction_id(self, side: str) -> Optional[str]:
        header = self.baseline_header if side == "baseline" else self.candidate_header
        transaction = header.get("transaction")
        if isinstance(transaction, Mapping):
            value = transaction.get("id")
            return str(value) if value else None
        return None

    def _related_views(
        self, table: str, column: Optional[str], link: Optional[RenameLink] = None
    ) -> List[str]:
        views = list(link.views) if link is not None else []
        for view in self.catalog.find_views(table, column):
            if view.name not in views:
                views.append(view.name)
        return views

    def _process_deleted(self, row: RowObservation) -> None:
        self._emit(
            Evidence(
                kind=EvidenceKind.ROW_DELETED,
                message=(
                    f"source row {row_key_text(row.key_dict)} is present in baseline "
                    "but absent from migrated read"
                ),
                status=EvidenceStatus.CONFIRMED,
                counted=True,
                table=self.subject,
                row_key=json_safe(row.key_dict),
                side="baseline",
                transaction_id=self._transaction_id("baseline"),
                details={"baseline_values": json_safe(row.values)},
            )
        )

    def _process_inserted(self, row: RowObservation) -> None:
        self._emit(
            Evidence(
                kind=EvidenceKind.ROW_INSERTED,
                message=(
                    f"source row {row_key_text(row.key_dict)} is present in migrated "
                    "read but absent from baseline"
                ),
                status=EvidenceStatus.CONFIRMED,
                counted=True,
                table=self.subject,
                row_key=json_safe(row.key_dict),
                side="candidate",
                transaction_id=self._transaction_id("candidate"),
                details={"candidate_values": json_safe(row.values)},
            )
        )

    @staticmethod
    def _access_outcome(
        access: Mapping[str, Any], values: Mapping[str, Any], column: str
    ) -> Tuple[str, Any, Optional[str]]:
        raw_access = access.get(column)
        if isinstance(raw_access, Mapping):
            status = str(raw_access.get("status") or "ok").lower()
            error = raw_access.get("error") or raw_access.get("message")
            return status, values.get(column), str(error) if error else None
        if isinstance(raw_access, str):
            return raw_access.lower(), values.get(column), None
        return "ok", values.get(column), None

    def _emit_unreadable_field(
        self,
        *,
        side: str,
        column: str,
        row: RowObservation,
        outcome: Tuple[str, Any, Optional[str]],
        link: Optional[RenameLink],
    ) -> None:
        status, _value, error = outcome
        denied = status in {"denied", "permission_denied", "unauthorized", "forbidden"}
        permission_step = self.permissions.find(self.subject, column)
        if permission_step is None and link is not None:
            lookup_column = link.old_column if side == "candidate" else link.new_column
            permission_step = self.permissions.find(self.subject, lookup_column)
        views = self._related_views(self.subject, column, link)
        migration_id = (
            permission_step.migration_id
            if permission_step is not None
            else (link.migration_id if link is not None else None)
        )
        kind = (
            EvidenceKind.PERMISSION_DENIED if denied else EvidenceKind.UNRESOLVED_READ
        )
        label = "read permission lost" if denied else "reliable read value unavailable"
        self._emit(
            Evidence(
                kind=kind,
                message=(
                    f"{label} for {self.subject}.{column} on {side}; value is not "
                    "reliable and is excluded from difference count"
                ),
                status=EvidenceStatus.PENDING,
                counted=False,
                table=self.subject,
                row_key=json_safe(row.key_dict),
                column=column,
                side=side,
                transaction_id=self._transaction_id(side),
                migration_id=migration_id,
                view=views[0] if views else None,
                error=error or f"access status={status}",
                details={
                    "access_status": status,
                    "views": views,
                    "permission_change": (
                        permission_step.to_dict() if permission_step else None
                    ),
                    "rename": link.to_dict() if link is not None else None,
                },
            )
        )

    def _process_matched(
        self, baseline_row: RowObservation, candidate_row: RowObservation
    ) -> None:
        table = self.subject
        baseline_names = set(baseline_row.values) | set(baseline_row.access)
        candidate_names = set(candidate_row.values) | set(candidate_row.access)
        pairs: List[Tuple[Optional[str], Optional[str], Optional[RenameLink]]] = []
        used_baseline: Set[str] = set()
        used_candidate: Set[str] = set()

        for baseline_name in sorted(baseline_names):
            link = self.renames.forward.get((table, baseline_name))
            if link is not None and link.new_column in candidate_names:
                pairs.append((baseline_name, link.new_column, link))
                used_baseline.add(baseline_name)
                used_candidate.add(link.new_column)

        for name in sorted(baseline_names & candidate_names):
            if name not in used_baseline and name not in used_candidate:
                pairs.append((name, name, None))
                used_baseline.add(name)
                used_candidate.add(name)

        for baseline_name in sorted(baseline_names - used_baseline):
            pairs.append((baseline_name, None, None))
        for candidate_name in sorted(candidate_names - used_candidate):
            pairs.append((None, candidate_name, None))

        for baseline_name, candidate_name, link in pairs:
            if baseline_name is None or candidate_name is None:
                unmatched_column = baseline_name or candidate_name
                self._emit(
                    Evidence(
                        kind=EvidenceKind.COLUMN_MAPPING_UNRESOLVED,
                        message=(
                            f"column {unmatched_column} has no declared migration "
                            "identity across the two reads; kept pending"
                        ),
                        status=EvidenceStatus.PENDING,
                        counted=False,
                        table=table,
                        column=unmatched_column,
                        side="baseline" if baseline_name is not None else "candidate",
                        row_key=json_safe(
                            baseline_row.key_dict or candidate_row.key_dict
                        ),
                        transaction_id=self._transaction_id(
                            "baseline" if baseline_name is not None else "candidate"
                        ),
                    )
                )
                continue

            baseline_outcome = self._access_outcome(
                baseline_row.access, baseline_row.values, baseline_name
            )
            candidate_outcome = self._access_outcome(
                candidate_row.access, candidate_row.values, candidate_name
            )
            baseline_readable = baseline_outcome[0] == "ok"
            candidate_readable = candidate_outcome[0] == "ok"

            if not baseline_readable or not candidate_readable:
                if not baseline_readable:
                    self._emit_unreadable_field(
                        side="baseline",
                        column=baseline_name,
                        row=baseline_row,
                        outcome=baseline_outcome,
                        link=link,
                    )
                if not candidate_readable:
                    self._emit_unreadable_field(
                        side="candidate",
                        column=candidate_name,
                        row=candidate_row,
                        outcome=candidate_outcome,
                        link=link,
                    )
                continue

            baseline_value = baseline_outcome[1]
            candidate_value = candidate_outcome[1]
            equal = values_equal(baseline_value, candidate_value)
            views = self._related_views(table, baseline_name, link)
            migration_id = link.migration_id if link is not None else None
            key_text = row_key_text(baseline_row.key_dict)

            if link is not None and not equal:
                self._emit(
                    Evidence(
                        kind=EvidenceKind.RENAMED_VALUE_CHANGED,
                        message=(
                            f"renamed column {link.old_column} -> {link.new_column} "
                            f"has a confirmed value change for {key_text}"
                        ),
                        status=EvidenceStatus.CONFIRMED,
                        counted=True,
                        table=table,
                        row_key=json_safe(baseline_row.key_dict),
                        column=link.old_column,
                        migration_id=migration_id,
                        view=views[0] if views else None,
                        baseline_value=baseline_value,
                        candidate_value=candidate_value,
                        details={"renamed_to": link.new_column, "views": views},
                    )
                )
            elif link is not None:
                self._emit(
                    Evidence(
                        kind=EvidenceKind.RENAME_MAPPED,
                        message=(
                            f"migration rename {link.old_column} -> {link.new_column} "
                            f"merged for {key_text}"
                        ),
                        status=EvidenceStatus.RESOLVED,
                        counted=False,
                        table=table,
                        row_key=json_safe(baseline_row.key_dict),
                        column=link.old_column,
                        migration_id=migration_id,
                        view=views[0] if views else None,
                        baseline_value=baseline_value,
                        candidate_value=candidate_value,
                        details={"renamed_to": link.new_column, "views": views},
                    )
                )
            elif not equal:
                self._emit(
                    Evidence(
                        kind=EvidenceKind.SAME_NAME_CHANGED,
                        message=f"same-name column {baseline_name} changed for {key_text}",
                        status=EvidenceStatus.CONFIRMED,
                        counted=True,
                        table=table,
                        row_key=json_safe(baseline_row.key_dict),
                        column=baseline_name,
                        transaction_id=self._transaction_id("baseline"),
                        baseline_value=baseline_value,
                        candidate_value=candidate_value,
                        details={
                            "baseline_transaction_id": self._transaction_id("baseline"),
                            "candidate_transaction_id": self._transaction_id(
                                "candidate"
                            ),
                        },
                    )
                )


def row_key_text(key_dict: Mapping[str, Any]) -> str:
    return json.dumps(json_safe(key_dict), ensure_ascii=False, sort_keys=True)


async def compare_replays(
    baseline_path: Union[str, Path],
    candidate_path: Union[str, Path],
    *,
    schema: Union[SchemaCatalog, str, Path, Mapping[str, Any], None] = None,
    migrations: Union[MigrationPlan, str, Path, Mapping[str, Any], None] = None,
    checkpoint_path: Union[str, Path, None] = None,
    evidence_path: Union[str, Path, None] = None,
    report_path: Union[str, Path, None] = None,
    run_id: Optional[str] = None,
    subject: Optional[str] = None,
    max_keys: Optional[int] = None,
    checkpoint_every: int = 1,
    drift_policy: str = "fail",
    collect_evidence: bool = True,
) -> ComparisonReport:
    """Compare two replay capture files with optional checkpoint persistence."""
    if checkpoint_path is not None and evidence_path is None:
        checkpoint = Path(checkpoint_path)
        evidence_path = checkpoint.with_name(checkpoint.stem + ".evidence.jsonl")
    if checkpoint_path is not None and report_path is None:
        checkpoint = Path(checkpoint_path)
        report_path = checkpoint.with_name(checkpoint.stem + ".report.json")

    comparator = StreamingReplayComparator(
        baseline_path,
        candidate_path,
        schema=schema,
        migrations=migrations,
        checkpoint_path=checkpoint_path,
        evidence_path=evidence_path,
        report_path=report_path,
        run_id=run_id,
        subject=subject,
        max_keys=max_keys,
        checkpoint_every=checkpoint_every,
        drift_policy=drift_policy,
        collect_evidence=collect_evidence,
    )
    return await comparator.run()


class PermissionPolicy:
    """Authorizer policy that records denied SQLite column reads.

    In ignore mode SQLite substitutes NULL for an ignored read while the
    policy records the denied column; the capture marks that column pending.
    In deny mode SQLite raises the authorization error and the capture writes
    a record-level error.
    """

    def __init__(
        self,
        denied_columns: Optional[Sequence[str]] = None,
        *,
        mode: str = "ignore",
    ) -> None:
        self.denied: Set[Tuple[str, str]] = set()
        self.events: List[Dict[str, Any]] = []
        self.mode = mode
        for item in denied_columns or []:
            table, column = self._parse_target(item)
            if table and column:
                self.denied.add((table, column))

    @staticmethod
    def _parse_target(target: str) -> Tuple[Optional[str], Optional[str]]:
        if "." not in target:
            return None, None
        table, column = target.split(".", 1)
        return unquote_identifier(table.strip()), unquote_identifier(column.strip())

    def authorizer(
        self,
        action: int,
        arg1: Optional[str],
        arg2: Optional[str],
        _db_name: Optional[str],
        trigger_name: Optional[str],
    ) -> int:
        if action == sqlite3.SQLITE_READ and arg1 and arg2:
            target = (arg1, arg2)
            if target in self.denied:
                self.events.append(
                    {"table": arg1, "column": arg2, "trigger": trigger_name}
                )
                return (
                    sqlite3.SQLITE_DENY
                    if self.mode == "deny"
                    else sqlite3.SQLITE_IGNORE
                )
        return sqlite3.SQLITE_OK


class JsonlCaptureWriter:
    def __init__(self, path: Union[str, Path], header: Mapping[str, Any]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "w", encoding="utf-8")
        self._write(header)
        self.row_count = 0
        self.fingerprint = hashlib.sha256()

    def _write(self, event: Mapping[str, Any]) -> None:
        self._handle.write(
            json.dumps(event, ensure_ascii=False, default=_json_default) + "\n"
        )

    def write_row(
        self,
        key: Sequence[Any],
        values: Mapping[str, Any],
        access: Optional[Mapping[str, Any]] = None,
    ) -> None:
        event = {
            "type": ROW_TYPE,
            "key": list(key),
            "values": dict(values),
            "access": dict(access or {}),
        }
        line = json.dumps(event, ensure_ascii=False, default=_json_default)
        self._handle.write(line + "\n")
        self.row_count += 1
        self.fingerprint.update(line.encode("utf-8"))

    def write_error(self, error: BaseException) -> None:
        self._write(
            {
                "type": ERROR_TYPE,
                "error": f"{type(error).__name__}: {error}",
                "error_type": type(error).__name__,
                "at": utc_now(),
            }
        )

    def write_footer(self, extra: Optional[Mapping[str, Any]] = None) -> None:
        self._write(
            {
                "type": FOOTER_TYPE,
                "row_count": self.row_count,
                "result_fingerprint": self.fingerprint.hexdigest(),
                "at": utc_now(),
                **(dict(extra or {})),
            }
        )

    def close(self) -> None:
        self._handle.close()

    def __enter__(self) -> "JsonlCaptureWriter":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if not self._handle.closed:
            self.close()


async def capture_source_read(
    database: Union[str, Path],
    query: str,
    output_path: Union[str, Path],
    *,
    label: str = "read",
    read_id: Optional[str] = None,
    transaction_id: Optional[str] = None,
    row_key: Sequence[str] = ("id",),
    parameters: Optional[Sequence[Any]] = None,
    denied_columns: Optional[Sequence[str]] = None,
    permission_mode: str = "ignore",
    chunk_size: int = 64,
    object_name: Optional[str] = None,
    connect_kwargs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Capture one consistent async SQLite read as a replayable JSONL file."""
    database_path = Path(database).expanduser()
    database_uri = database_path.resolve().as_uri() + "?mode=ro"
    read_id = read_id or f"read-{uuid.uuid4().hex[:12]}"
    transaction_id = transaction_id or f"txn-{uuid.uuid4().hex[:12]}"
    policy = PermissionPolicy(denied_columns, mode=permission_mode)
    query_objects = extract_table_references(query)
    inferred_object = object_name or (query_objects[0] if query_objects else None)
    writer: Optional[JsonlCaptureWriter] = None
    conn: Optional[core.Connection] = None

    try:
        kwargs = dict(connect_kwargs or {})
        row_factory = kwargs.pop("row_factory", sqlite3.Row)
        kwargs.setdefault("uri", True)
        conn = await core.connect(database_uri, **kwargs)
        conn.row_factory = row_factory
        await conn.set_authorizer(policy.authorizer)
        await conn.execute("BEGIN")

        async def scalar(pragma: str) -> Any:
            async with conn.execute(pragma) as cursor:
                row = await cursor.fetchone()
                return row[0] if row is not None else None

        schema_version = await scalar("PRAGMA schema_version")
        user_version = await scalar("PRAGMA user_version")
        async with conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
        ) as cursor:
            master_rows = await cursor.fetchall()
        schema_fingerprint = sha256_json([tuple(row) for row in master_rows])

        header = {
            "type": HEADER_TYPE,
            "read_id": read_id,
            "label": label,
            "captured_at": utc_now(),
            "database": {
                "path": str(database_path),
                "uri": database_uri,
                "size": (
                    database_path.stat().st_size if database_path.exists() else None
                ),
            },
            "transaction": {
                "id": transaction_id,
                "mode": "READ ONLY",
                "started_at": utc_now(),
                "schema_version": schema_version,
                "user_version": user_version,
                "schema_fingerprint": schema_fingerprint,
            },
            "query": {
                "sql": query,
                "parameters": list(parameters or []),
                "row_key": list(row_key),
                "object": inferred_object,
            },
        }
        writer = JsonlCaptureWriter(output_path, header)

        denial_count_before = len(policy.events)
        cursor = await conn.execute(query, list(parameters or []))
        try:
            while True:
                rows = await cursor.fetchmany(chunk_size)
                if not rows:
                    break
                for row in rows:
                    values = dict(row)
                    key = [values.get(column) for column in row_key]
                    access: Dict[str, Any] = {}
                    for event in policy.events[denial_count_before:]:
                        access[event["column"]] = {
                            "status": "denied",
                            "error": (
                                "SQLITE_AUTHORIZATION: column read denied by "
                                "controlled policy"
                            ),
                            "table": event["table"],
                            "trigger": event["trigger"],
                        }
                    writer.write_row(key, values, access)
        finally:
            await cursor.close()

        writer.write_footer(
            {
                "transaction": header["transaction"],
                "denied_columns": sorted(
                    {f"{table}.{column}" for table, column in policy.denied}
                ),
                "authorizer_events": policy.events,
            }
        )
        await conn.rollback()
        return {
            "read_id": read_id,
            "path": str(output_path),
            "row_count": writer.row_count,
            "result_fingerprint": writer.fingerprint.hexdigest(),
            "transaction": header["transaction"],
            "authorizer_events": policy.events,
        }
    except BaseException as exc:
        if writer is not None:
            writer.write_error(exc)
        raise
    finally:
        if writer is not None:
            writer.close()
        if conn is not None:
            await conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m aiosqlite.replay",
        description="Replayable evidence comparison for SQLite async reads",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    capture = subparsers.add_parser("capture", help="capture one async SQLite read")
    capture.add_argument("database", help="SQLite database path")
    capture.add_argument("query", help="ordered SELECT query")
    capture.add_argument("--output", required=True, help="output JSONL capture path")
    capture.add_argument("--label", default="read", help="read label")
    capture.add_argument("--read-id", help="stable read identifier")
    capture.add_argument("--transaction-id", help="source transaction identifier")
    capture.add_argument(
        "--row-key", action="append", default=[], help="key column (repeatable)"
    )
    capture.add_argument(
        "--deny-column", action="append", default=[], help="table.column to deny"
    )
    capture.add_argument(
        "--permission-mode", choices=["ignore", "deny"], default="ignore"
    )
    capture.add_argument(
        "--object",
        help="table or view name represented by the read (inferred from SQL)",
    )

    compare = subparsers.add_parser("compare", help="compare two JSONL captures")
    compare.add_argument("--baseline", required=True)
    compare.add_argument("--candidate", required=True)
    compare.add_argument("--schema", help="schema inventory JSON")
    compare.add_argument("--migrations", help="declared migration JSON")
    compare.add_argument("--state", help="checkpoint JSON path")
    compare.add_argument("--evidence", help="evidence JSONL path")
    compare.add_argument("--report", help="report JSON path")
    compare.add_argument("--subject", help="table or view name")
    compare.add_argument(
        "--max-keys", type=int, help="process at most this many keys (chunk resume)"
    )
    compare.add_argument("--drift-policy", choices=["fail", "record"], default="fail")
    return parser


async def _run_cli(args: argparse.Namespace) -> int:
    if args.command == "capture":
        summary = await capture_source_read(
            args.database,
            args.query,
            args.output,
            label=args.label,
            read_id=args.read_id,
            transaction_id=args.transaction_id,
            row_key=args.row_key or ["id"],
            denied_columns=args.deny_column,
            permission_mode=args.permission_mode,
            object_name=args.object,
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2, default=_json_default))
        return 0

    report = await compare_replays(
        args.baseline,
        args.candidate,
        schema=args.schema,
        migrations=args.migrations,
        checkpoint_path=args.state,
        evidence_path=args.evidence,
        report_path=args.report,
        subject=args.subject,
        max_keys=args.max_keys,
        drift_policy=args.drift_policy,
        collect_evidence=False,
    )
    print(
        json.dumps(
            {
                "run_id": report.run_id,
                "status": report.status,
                "counts": report.counts,
                "difference_count": report.difference_count,
                "pending_count": report.pending_count,
                "evidence_path": report.evidence_path,
                "checkpoint": report.checkpoint,
            },
            ensure_ascii=False,
            indent=2,
            default=_json_default,
        )
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_cli(args))
    except ReplayError as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
