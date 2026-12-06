"""Pending-archive maintenance with Peewee-sensitive column guards."""

from __future__ import annotations

import contextvars
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

import peewee as pw


WITNESS_FINGERPRINT = "witness_fingerprint"
ARCHIVE_KEY = "archive_key"
DEFAULT_QUALIFICATION = "pending-archive-witness-migration"

LEGACY_FINGERPRINT_NAMES: Dict[str, str] = {
    "witness_hash": WITNESS_FINGERPRINT,
    "witness_fp": WITNESS_FINGERPRINT,
    "fingerprint": WITNESS_FINGERPRINT,
    "legacy_witness_fingerprint": WITNESS_FINGERPRINT,
}

LEGACY_CORRECTION_NAMES: Dict[str, str] = {
    "record_status": "review_status",
    "case_status": "review_status",
    "status": "review_status",
    "review_note": "correction_note",
    "correction_note_legacy": "correction_note",
    "note": "correction_note",
}

LEGACY_COLUMN_NAMES: Dict[str, str] = {
    **LEGACY_CORRECTION_NAMES,
    **LEGACY_FINGERPRINT_NAMES,
}

DEFAULT_CONFLICT_UPDATE_FIELDS: Tuple[str, ...] = (
    "review_status",
    "correction_note",
    WITNESS_FINGERPRINT,
)


class ArchiveMaintenanceError(Exception):
    """Base class for archive maintenance failures."""


class ProtectedFingerprintWriteError(ArchiveMaintenanceError):
    """A query changed a witness fingerprint without migration qualification."""

    def __init__(self, assessment, denied, context=None):
        self.assessment = assessment
        self.denied = list(denied)
        self.context = context
        self.report = {
            "code": "protected_fingerprint_requires_migration_qualification",
            "decision": "denied",
            "message": (
                "The query modifies protected witness fingerprint columns "
                "without a matching migration qualification."
            ),
            "qualification_id": context.qualification_id if context else None,
            "query_kind": assessment.kind,
            "query": assessment.sql,
            "branches": sorted({target.branch for target in self.denied}),
            "protected_columns": [target.column.to_dict() for target in self.denied],
        }
        super().__init__(json.dumps(self.report, ensure_ascii=False, sort_keys=True))


MigrationQualificationError = ProtectedFingerprintWriteError


@dataclass(frozen=True)
class ColumnIdentity:
    model: Optional[str]
    field: Optional[str]
    column: str
    alias: Optional[str] = None
    legacy_name: Optional[str] = None

    @property
    def identity(self) -> str:
        return "{}.{}".format(self.model or "unknown", self.field or self.column)

    def to_dict(self) -> Dict[str, Optional[str]]:
        return {
            "model": self.model,
            "field": self.field,
            "column": self.column,
            "alias": self.alias,
            "legacy_name": self.legacy_name,
            "identity": self.identity,
        }


@dataclass(frozen=True)
class WriteTarget:
    branch: str
    column: ColumnIdentity

    def to_dict(self) -> Dict[str, Any]:
        return {"branch": self.branch, "column": self.column.to_dict()}


@dataclass
class QueryAssessment:
    kind: str
    table: str
    sql: str
    params: List[Any]
    targets: List[WriteTarget] = field(default_factory=list)
    insert_columns: List[WriteTarget] = field(default_factory=list)
    conflict_targets: List[WriteTarget] = field(default_factory=list)
    references: List[ColumnIdentity] = field(default_factory=list)
    protected_targets: List[WriteTarget] = field(default_factory=list)
    protected_insert_columns: List[WriteTarget] = field(default_factory=list)

    def to_report(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "table": self.table,
            "sql": self.sql,
            "params": self.params,
            "targets": [target.to_dict() for target in self.targets],
            "insert_columns": [target.to_dict() for target in self.insert_columns],
            "conflict_targets": [target.to_dict() for target in self.conflict_targets],
            "references": [column.to_dict() for column in self.references],
            "protected_targets": [
                target.to_dict() for target in self.protected_targets
            ],
            "protected_insert_columns": [
                target.to_dict() for target in self.protected_insert_columns
            ],
        }


@dataclass(frozen=True)
class MigrationGrant:
    qualification_id: str
    model: Optional[str] = "PendingArchive"
    fields: Tuple[str, ...] = (
        WITNESS_FINGERPRINT,
        *LEGACY_FINGERPRINT_NAMES,
    )
    branches: Tuple[str, ...] = (
        "update",
        "conflict_update",
        "conflict_preserve",
        "conflict_replace",
    )
    reason: str = ""

    def covers(self, target: WriteTarget) -> bool:
        if target.branch not in self.branches:
            return False
        column = target.column
        if self.model is not None and column.model != self.model:
            return False
        candidate_names = {
            column.field,
            column.column,
            column.legacy_name,
            column.alias,
        }
        return any(name is not None and name in self.fields for name in candidate_names)


@dataclass(frozen=True)
class MigrationContext:
    qualification_id: Optional[str] = None
    grants: Tuple[MigrationGrant, ...] = ()
    label: str = "migration-context"

    def denied_targets(self, assessment: QueryAssessment) -> List[WriteTarget]:
        return [
            target
            for target in assessment.protected_targets
            if not any(grant.covers(target) for grant in self.grants)
        ]


_CURRENT_MIGRATION: contextvars.ContextVar[Optional[MigrationContext]] = (
    contextvars.ContextVar("archive_migration_context", default=None)
)


def current_migration_context() -> Optional[MigrationContext]:
    return _CURRENT_MIGRATION.get()


def _selector_names(selector: Any) -> Tuple[str, ...]:
    if isinstance(selector, pw.Field):
        return (selector.name, selector.column_name)
    return (str(selector),)


@contextmanager
def migration_context(
    qualification: Union[str, MigrationGrant, MigrationContext, None] = None,
    *,
    grants: Optional[Sequence[MigrationGrant]] = None,
    fields: Optional[Sequence[Any]] = None,
    model: Optional[str] = "PendingArchive",
    reason: str = "",
) -> Iterator[MigrationContext]:
    if isinstance(qualification, MigrationContext):
        context = qualification
    else:
        normalized_grants = list(grants or ())
        if isinstance(qualification, MigrationGrant):
            normalized_grants.insert(0, qualification)
        elif qualification is not None and not isinstance(qualification, str):
            raise TypeError("qualification must be a string, grant, or context")

        if isinstance(qualification, str):
            selectors = fields or (WITNESS_FINGERPRINT, *LEGACY_FINGERPRINT_NAMES)
            grant_fields = tuple(
                name
                for selector in selectors
                for name in _selector_names(selector)
            )
            normalized_grants.insert(
                0,
                MigrationGrant(
                    qualification_id=qualification,
                    model=model,
                    fields=grant_fields,
                    reason=reason,
                ),
            )
        elif fields is not None:
            grant_fields = tuple(
                name for selector in fields for name in _selector_names(selector)
            )
            normalized_grants.append(
                MigrationGrant(
                    qualification_id="ad-hoc-migration",
                    model=model,
                    fields=grant_fields,
                    reason=reason,
                )
            )

        context = MigrationContext(
            qualification_id=qualification if isinstance(qualification, str) else None,
            grants=tuple(normalized_grants),
        )

    token = _CURRENT_MIGRATION.set(context)
    try:
        yield context
    finally:
        _CURRENT_MIGRATION.reset(token)


migration_qualification = migration_context
qualified_migration = migration_context


archive_database = pw.SqliteDatabase(None)


class PendingArchive(pw.Model):
    archive_key = pw.CharField(max_length=64, unique=True)
    case_title = pw.CharField(max_length=255, default="")
    review_status = pw.CharField(max_length=32, default="pending")
    correction_note = pw.TextField(default="")
    witness_fingerprint = pw.CharField(max_length=128)
    migrated_at = pw.DateTimeField(null=True)

    class Meta:
        database = archive_database
        table_name = "pending_archive_records"

    legacy_column_aliases: Dict[str, str] = dict(LEGACY_COLUMN_NAMES)


ArchiveRecord = PendingArchive


for _legacy_name, _canonical_name in LEGACY_COLUMN_NAMES.items():
    _canonical_field = PendingArchive._meta.fields.get(_canonical_name)
    if _canonical_field is not None:
        PendingArchive._meta.combined[_legacy_name] = _canonical_field


def create_archive_database(
    database: Union[str, "os.PathLike[str]"] = ":memory:",
    *,
    create_tables: bool = True,
) -> pw.SqliteDatabase:
    database_path = os.fspath(database)
    db = pw.SqliteDatabase(database_path)
    PendingArchive.bind(db)
    if create_tables:
        PendingArchive.create_table(safe=True)
    return db


@dataclass(frozen=True)
class SensitiveColumnPolicy:
    protected_fields: Tuple[Any, ...] = (PendingArchive.witness_fingerprint,)
    legacy_fingerprint_names: Mapping[str, str] = field(
        default_factory=lambda: dict(LEGACY_FINGERPRINT_NAMES)
    )

    def is_protected(self, column: ColumnIdentity) -> bool:
        for selector in self.protected_fields:
            if isinstance(selector, pw.Field):
                if (
                    column.model == selector.model.__name__
                    and (
                        column.field == selector.name
                        or column.column == selector.column_name
                    )
                ):
                    return True
            elif isinstance(selector, str):
                if (
                    column.field == selector
                    or column.column == selector
                    or column.legacy_name == selector
                ):
                    return True

        if column.field == WITNESS_FINGERPRINT or column.column == WITNESS_FINGERPRINT:
            return True
        return column.legacy_name in self.legacy_fingerprint_names


DEFAULT_POLICY = SensitiveColumnPolicy()


def _model_from_source(source: Any) -> Optional[type]:
    if isinstance(source, type) and issubclass(source, pw.Model):
        return source
    if isinstance(source, pw.ModelAlias):
        return source.model
    if isinstance(source, pw.Table):
        return source._model
    if isinstance(source, pw.Field):
        return getattr(source, "model", None)
    return None


def _identity_for_named_column(
    name: str,
    model: Optional[type],
    alias: Optional[str] = None,
) -> ColumnIdentity:
    if model is not None:
        field_obj = model._meta.columns.get(name) or model._meta.combined.get(name)
        if isinstance(field_obj, pw.Field):
            legacy_name = name if name not in (field_obj.name, field_obj.column_name) else None
            return ColumnIdentity(
                model=model.__name__,
                field=field_obj.name,
                column=field_obj.column_name,
                alias=alias,
                legacy_name=legacy_name,
            )

        canonical_name = getattr(model, "legacy_column_aliases", {}).get(name)
        if canonical_name is not None:
            field_obj = model._meta.fields.get(canonical_name)
            if isinstance(field_obj, pw.Field):
                return ColumnIdentity(
                    model=model.__name__,
                    field=field_obj.name,
                    column=field_obj.column_name,
                    alias=alias,
                    legacy_name=name,
                )

    return ColumnIdentity(model=None, field=None, column=name, alias=alias)


def resolve_column(key: Any, query: Optional[pw.Node] = None) -> ColumnIdentity:
    query_model = getattr(query, "model", None)

    if isinstance(key, pw.FieldAlias):
        original = key.field
        model = (
            getattr(original, "model", None)
            or query_model
            or _model_from_source(getattr(key, "source", None))
        )
        source_alias = getattr(getattr(key, "source", None), "alias", None)
        return ColumnIdentity(
            model=model.__name__ if model is not None else None,
            field=original.name,
            column=original.column_name,
            alias=source_alias,
        )

    if isinstance(key, pw.Field):
        model = getattr(key, "model", None) or query_model
        return ColumnIdentity(
            model=model.__name__ if model is not None else None,
            field=key.name,
            column=key.column_name,
        )

    if isinstance(key, pw.Alias):
        inner = key.unwrap()
        if inner is not key:
            return resolve_column(inner, query)
        return ColumnIdentity(model=None, field=key.name, column=key.name, alias=key.name)

    if isinstance(key, pw.Column):
        model = _model_from_source(key.source) or query_model
        return _identity_for_named_column(
            key.name,
            model,
            alias=getattr(key.source, "_alias", None),
        )

    if isinstance(key, pw.Entity):
        name = key._path[-1] if key._path else ""
        model = query_model or _model_from_source(getattr(query, "table", None))
        return _identity_for_named_column(name, model)

    if isinstance(key, pw.NamespaceAttribute):
        return ColumnIdentity(
            model=None,
            field=key._attribute,
            column=key._attribute,
            alias=getattr(key._namespace, "_name", None),
        )

    if isinstance(key, str):
        model = query_model or _model_from_source(getattr(query, "table", None))
        return _identity_for_named_column(key, model)

    return ColumnIdentity(model=None, field=None, column=str(key))


def _walk_nodes(root: Any, seen: Optional[set] = None) -> Iterator[pw.Node]:
    if seen is None:
        seen = set()
    if isinstance(root, pw.Node):
        if id(root) in seen:
            return
        seen.add(id(root))
        yield root
        for value in vars(root).values():
            yield from _walk_nodes(value, seen)
    elif isinstance(root, Mapping):
        for value in root.values():
            yield from _walk_nodes(value, seen)
    elif isinstance(root, (list, tuple, set, frozenset)):
        for value in root:
            yield from _walk_nodes(value, seen)


def _references_from_value(value: Any, query: pw.Node) -> List[ColumnIdentity]:
    references: List[ColumnIdentity] = []
    seen: set = set()
    for node in _walk_nodes(value):
        if isinstance(node, (pw.Field, pw.Column, pw.Entity, pw.NamespaceAttribute)):
            identity = resolve_column(node, query)
            if identity.identity not in seen:
                seen.add(identity.identity)
                references.append(identity)
    return references


def _insert_column_keys(query: pw.Insert) -> List[Any]:
    if query._columns:
        return list(query._columns)

    insert = query._insert
    if isinstance(insert, Mapping):
        return list(insert.keys())
    if isinstance(insert, (list, tuple)) and insert and all(
        isinstance(row, Mapping) for row in insert
    ):
        keys: List[Any] = []
        seen_key_ids = set()
        for row in insert:
            for key in row.keys():
                key_id = id(key)
                if key_id not in seen_key_ids:
                    seen_key_ids.add(key_id)
                    keys.append(key)
        return keys
    return []


def assess_query(
    query: pw.Node,
    policy: Optional[SensitiveColumnPolicy] = None,
) -> QueryAssessment:
    policy = policy or DEFAULT_POLICY
    try:
        compiled = query.sql()
        sql, params = compiled if isinstance(compiled, tuple) else ("", [])
    except Exception:
        sql, params = "<uncompiled-query>", []

    table_source = getattr(query, "table", None)
    table_name = (
        getattr(table_source, "__name__", None)
        or getattr(getattr(query, "model", None), "__name__", None)
        or type(query).__name__
    )
    assessment = QueryAssessment(
        kind=type(query).__name__.lower(),
        table=str(table_name),
        sql=sql or "",
        params=list(params or []),
    )

    if isinstance(query, pw.Update):
        assessment.kind = "update"
        for key, value in (query._update or {}).items():
            column = resolve_column(key, query)
            assessment.targets.append(WriteTarget("update", column))
            assessment.references.extend(_references_from_value(value, query))

    elif isinstance(query, pw.Insert):
        assessment.kind = "insert"
        for key in _insert_column_keys(query):
            column = resolve_column(key, query)
            assessment.insert_columns.append(WriteTarget("insert", column))

        on_conflict = query._on_conflict
        if on_conflict is not None:
            action = (on_conflict._action or "").lower()

            for column_key in on_conflict._preserve or ():
                column = resolve_column(column_key, query)
                assessment.conflict_targets.append(
                    WriteTarget("conflict_preserve", column)
                )

            for key, value in (on_conflict._update or {}).items():
                column = resolve_column(key, query)
                assessment.conflict_targets.append(
                    WriteTarget("conflict_update", column)
                )
                assessment.references.extend(_references_from_value(value, query))

            if action == "replace":
                for target in assessment.insert_columns:
                    assessment.conflict_targets.append(
                        WriteTarget("conflict_replace", target.column)
                    )

    effective_targets = assessment.targets + assessment.conflict_targets
    assessment.protected_targets = [
        target for target in effective_targets if policy.is_protected(target.column)
    ]
    assessment.protected_insert_columns = [
        target for target in assessment.insert_columns if policy.is_protected(target.column)
    ]
    return assessment


def assert_query_allowed(
    query: pw.Node,
    policy: Optional[SensitiveColumnPolicy] = None,
    context: Optional[MigrationContext] = None,
) -> QueryAssessment:
    assessment = assess_query(query, policy)
    active_context = context if context is not None else current_migration_context()
    if isinstance(active_context, MigrationContext):
        denied = active_context.denied_targets(assessment)
    else:
        denied = list(assessment.protected_targets)

    if denied:
        raise ProtectedFingerprintWriteError(assessment, denied, active_context)
    return assessment


def execute_guarded(
    query: pw.BaseQuery,
    *,
    context: Optional[MigrationContext] = None,
    policy: Optional[SensitiveColumnPolicy] = None,
) -> Any:
    assert_query_allowed(query, policy=policy, context=context)
    return query.execute()


class ArchiveWriteGuard:
    """Wrap a Peewee database execute boundary for opt-in query checks."""

    def __init__(
        self,
        database: pw.Database,
        policy: Optional[SensitiveColumnPolicy] = None,
    ) -> None:
        self.database = database
        self.policy = policy or DEFAULT_POLICY
        self._original_execute: Optional[Any] = None
        self._installed = False
        self.assessments: List[QueryAssessment] = []

    def execute(self, query: pw.Node, **context_options: Any) -> Any:
        assessment = assert_query_allowed(query, policy=self.policy)
        self.assessments.append(assessment)
        return self._original_execute(query, **context_options)

    def install(self) -> "ArchiveWriteGuard":
        if self._installed:
            return self
        self._original_execute = self.database.execute
        self.database.execute = self.execute
        self._installed = True
        return self

    def uninstall(self) -> None:
        if not self._installed:
            return
        self.database.execute = self._original_execute
        self._installed = False

    def __enter__(self) -> "ArchiveWriteGuard":
        return self.install()

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.uninstall()


def guard_database(
    database: pw.Database,
    policy: Optional[SensitiveColumnPolicy] = None,
) -> ArchiveWriteGuard:
    return ArchiveWriteGuard(database, policy).install()


def normalize_archive_row(
    row: Mapping[str, Any],
    model: type = PendingArchive,
    extra_aliases: Optional[Mapping[str, str]] = None,
) -> Dict[Any, Any]:
    aliases = dict(getattr(model, "legacy_column_aliases", {}))
    if extra_aliases:
        aliases.update(extra_aliases)

    normalized: Dict[Any, Any] = {}
    for key, value in row.items():
        if isinstance(key, pw.Field) or not isinstance(key, str):
            normalized[key] = value
            continue

        field_obj = model._meta.combined.get(key)
        if field_obj is None:
            canonical_name = aliases.get(key)
            if canonical_name is not None:
                field_obj = model._meta.combined.get(canonical_name)
                if field_obj is None:
                    field_obj = model._meta.fields.get(canonical_name)

        if field_obj is not None:
            normalized[field_obj] = value
        else:
            normalized[key] = value
    return normalized


def normalize_archive_rows(
    rows: Sequence[Mapping[str, Any]],
    model: type = PendingArchive,
) -> List[Dict[Any, Any]]:
    return [normalize_archive_row(row, model=model) for row in rows]


def build_incremental_import_query(
    rows: Sequence[Mapping[str, Any]],
    model: type = PendingArchive,
) -> pw.ModelInsert:
    normalized_rows = normalize_archive_rows(rows, model=model)
    return model.insert_many(normalized_rows)


def build_conflict_import_query(
    rows: Sequence[Mapping[str, Any]],
    *,
    model: type = PendingArchive,
    update_fields: Sequence[str] = DEFAULT_CONFLICT_UPDATE_FIELDS,
    conflict_targets: Sequence[Any] = (ARCHIVE_KEY,),
) -> pw.ModelInsert:
    normalized_rows = normalize_archive_rows(rows, model=model)
    update: Dict[pw.Field, Any] = {}
    for field_name in update_fields:
        field_obj = model._meta.fields.get(field_name) or model._meta.combined.get(
            field_name
        )
        if not isinstance(field_obj, pw.Field):
            raise KeyError("unknown archive field: {}".format(field_name))
        update[field_obj] = pw.EXCLUDED[field_obj.column_name]

    targets = [
        model._meta.combined[target] if isinstance(target, str) else target
        for target in conflict_targets
    ]
    return model.insert_many(normalized_rows).on_conflict(
        conflict_target=targets,
        update=update,
    )


def _database_for_model(model: type) -> pw.Database:
    database = model._meta.get_database_instance()
    if database is None:
        raise RuntimeError("Archive model is not bound to a SQLite database")
    return database


def import_archives(
    rows: Sequence[Mapping[str, Any]],
    *,
    conflict: bool = False,
    context: Optional[MigrationContext] = None,
    database: Optional[pw.Database] = None,
    model: type = PendingArchive,
    update_fields: Sequence[str] = DEFAULT_CONFLICT_UPDATE_FIELDS,
) -> Dict[str, Any]:
    row_list = list(rows)
    if conflict:
        query = build_conflict_import_query(
            row_list,
            model=model,
            update_fields=update_fields,
        )
        mode = "conflict"
    else:
        query = build_incremental_import_query(row_list, model=model)
        mode = "incremental"

    db = database or _database_for_model(model)
    with db.atomic():
        assessment = assert_query_allowed(query, context=context)
        affected = query.execute()

    return {
        "mode": mode,
        "row_count": len(row_list),
        "affected": affected,
        "assessment": assessment.to_report(),
    }


def correct_batch_status(
    archive_keys: Sequence[str],
    *,
    status: str = "reviewed",
    note: Optional[str] = None,
    database: Optional[pw.Database] = None,
    model: type = PendingArchive,
) -> Dict[str, Any]:
    keys = list(archive_keys)
    data: Dict[pw.Field, Any] = {model.review_status: status}
    if note is not None:
        data[model.correction_note] = note

    query = model.update(data).where(model.archive_key.in_(keys))
    db = database or _database_for_model(model)
    with db.atomic():
        assessment = assert_query_allowed(query)
        affected = query.execute()

    return {
        "task": "batch_update",
        "affected": affected,
        "archive_keys": keys,
        "assessment": assessment.to_report(),
    }


def bulk_correct_records(
    updates: Sequence[Mapping[str, Any]],
    *,
    database: Optional[pw.Database] = None,
    model: type = PendingArchive,
    batch_size: Optional[int] = None,
) -> Dict[str, Any]:
    db = database or _database_for_model(model)
    instances: List[PendingArchive] = []

    with db.atomic():
        for update in updates:
            record = model.get(model.archive_key == update[ARCHIVE_KEY])
            if "review_status" in update:
                record.review_status = update["review_status"]
            if "correction_note" in update:
                record.correction_note = update["correction_note"]
            instances.append(record)

        guard = ArchiveWriteGuard(db).install()
        try:
            affected = model.bulk_update(
                instances,
                fields=["review_status", "correction_note"],
                batch_size=batch_size,
            )
        finally:
            guard.uninstall()

    return {
        "task": "bulk_case_update",
        "affected": affected,
        "record_count": len(instances),
        "assessments": [assessment.to_report() for assessment in guard.assessments],
    }


def apply_legacy_column_updates(
    rows: Sequence[Mapping[str, Any]],
    *,
    context: Optional[MigrationContext] = None,
    database: Optional[pw.Database] = None,
    model: type = PendingArchive,
    use_savepoints: bool = False,
) -> List[Dict[str, Any]]:
    db = database or _database_for_model(model)
    reports: List[Dict[str, Any]] = []

    with db.atomic():
        for row in list(rows):
            archive_key = row[ARCHIVE_KEY]
            payload = {key: value for key, value in row.items() if key != ARCHIVE_KEY}
            normalized = normalize_archive_row(payload, model=model)
            query = model.update(normalized).where(model.archive_key == archive_key)

            if use_savepoints:
                with db.atomic():
                    assessment = assert_query_allowed(query, context=context)
                    affected = query.execute()
            else:
                assessment = assert_query_allowed(query, context=context)
                affected = query.execute()

            reports.append(
                {
                    "task": "legacy_compatible_column_update",
                    "archive_key": archive_key,
                    "affected": affected,
                    "requested_aliases": sorted(
                        key for key in payload if isinstance(key, str)
                    ),
                    "assessment": assessment.to_report(),
                }
            )

    return reports


def run_maintenance_tasks(
    *,
    batch_keys: Sequence[str],
    bulk_updates: Sequence[Mapping[str, Any]],
    legacy_rows: Sequence[Mapping[str, Any]],
    context: Optional[MigrationContext] = None,
    database: Optional[pw.Database] = None,
) -> Dict[str, Any]:
    db = database or _database_for_model(PendingArchive)
    return {
        "batch_update": correct_batch_status(batch_keys, database=db),
        "bulk_case_update": bulk_correct_records(bulk_updates, database=db),
        "legacy_compatible_update": apply_legacy_column_updates(
            legacy_rows,
            context=context,
            database=db,
        ),
    }


def run_demo() -> Dict[str, Any]:
    demo_directory = tempfile.mkdtemp(
        prefix="archive-maintenance-",
        dir=os.environ.get("TMPDIR") or None,
    )
    database_path = os.path.join(demo_directory, "pending_archive.sqlite")
    db = create_archive_database(database_path)

    seed_rows = [
        {
            ARCHIVE_KEY: "A-001",
            "case_title": "Witness dossier one",
            "review_status": "pending",
            "correction_note": "initial review",
            WITNESS_FINGERPRINT: "fp-old-a001",
        },
        {
            ARCHIVE_KEY: "A-002",
            "case_title": "Witness dossier two",
            "review_status": "pending",
            "correction_note": "initial review",
            WITNESS_FINGERPRINT: "fp-old-a002",
        },
    ]
    PendingArchive.insert_many(normalize_archive_rows(seed_rows)).execute()

    task_batch = correct_batch_status(
        ["A-001", "A-002"],
        status="batch-reviewed",
        note="batch correction",
        database=db,
    )
    task_bulk = bulk_correct_records(
        [
            {
                ARCHIVE_KEY: "A-001",
                "review_status": "bulk-reviewed",
                "correction_note": "bulk case correction A-001",
            },
            {
                ARCHIVE_KEY: "A-002",
                "review_status": "bulk-reviewed",
                "correction_note": "bulk case correction A-002",
            },
        ],
        database=db,
    )
    task_legacy = apply_legacy_column_updates(
        [
            {
                ARCHIVE_KEY: "A-002",
                "status": "legacy-reviewed",
                "note": "legacy compatible correction",
            }
        ],
        database=db,
    )

    incremental = import_archives(
        [
            {
                ARCHIVE_KEY: "A-003",
                "case_title": "Incremental dossier",
                "review_status": "imported",
                "correction_note": "ordinary incremental import",
                WITNESS_FINGERPRINT: "fp-new-a003",
            }
        ],
        database=db,
    )

    unauthorized_report: Optional[Dict[str, Any]] = None
    try:
        import_archives(
            [
                {
                    ARCHIVE_KEY: "A-001",
                    "case_title": "Witness dossier one",
                    "review_status": "conflict-unqualified",
                    "correction_note": "must not commit",
                    WITNESS_FINGERPRINT: "fp-unauthorized-a001",
                }
            ],
            conflict=True,
            database=db,
        )
    except ProtectedFingerprintWriteError as exc:
        unauthorized_report = exc.report

    with migration_context(DEFAULT_QUALIFICATION):
        approved_conflict = import_archives(
            [
                {
                    ARCHIVE_KEY: "A-001",
                    "case_title": "Witness dossier one",
                    "review_status": "migration-approved",
                    "correction_note": "approved compatibility column",
                    "witness_hash": "fp-approved-legacy-a001",
                }
            ],
            conflict=True,
            database=db,
        )

    final_records = [
        {
            ARCHIVE_KEY: record.archive_key,
            "case_title": record.case_title,
            "review_status": record.review_status,
            "correction_note": record.correction_note,
            WITNESS_FINGERPRINT: record.witness_fingerprint,
        }
        for record in PendingArchive.select().order_by(PendingArchive.archive_key)
    ]
    db.close()

    return {
        "database_path": database_path,
        "tasks": {
            "batch_update": task_batch,
            "bulk_case_update": task_bulk,
            "legacy_compatible_update": task_legacy,
        },
        "incremental_import": incremental,
        "unqualified_conflict_denied": unauthorized_report,
        "qualified_compat_conflict_import": approved_conflict,
        "final_records": final_records,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] in ("-h", "--help"):
        print("Usage: python archive_maintenance.py [--demo]")
        return 0
    report = run_demo()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


ArchiveMaintenanceGuard = ArchiveWriteGuard
WitnessFingerprintPolicy = SensitiveColumnPolicy
QualifiedMigrationContext = MigrationContext
inspect_write_query = assess_query
authorize_write_query = assert_query_allowed
import_pending_archives = import_archives
maintain_pending_archives = run_maintenance_tasks
migrate_legacy_witness_fingerprints = apply_legacy_column_updates

__all__ = [
    "ArchiveMaintenanceError",
    "ProtectedFingerprintWriteError",
    "MigrationQualificationError",
    "ColumnIdentity",
    "WriteTarget",
    "QueryAssessment",
    "MigrationGrant",
    "MigrationContext",
    "current_migration_context",
    "migration_context",
    "migration_qualification",
    "qualified_migration",
    "PendingArchive",
    "ArchiveRecord",
    "archive_database",
    "create_archive_database",
    "SensitiveColumnPolicy",
    "DEFAULT_POLICY",
    "resolve_column",
    "assess_query",
    "assert_query_allowed",
    "execute_guarded",
    "ArchiveWriteGuard",
    "ArchiveMaintenanceGuard",
    "guard_database",
    "normalize_archive_row",
    "normalize_archive_rows",
    "build_incremental_import_query",
    "build_conflict_import_query",
    "import_archives",
    "import_pending_archives",
    "correct_batch_status",
    "bulk_correct_records",
    "apply_legacy_column_updates",
    "migrate_legacy_witness_fingerprints",
    "run_maintenance_tasks",
    "maintain_pending_archives",
    "run_demo",
    "main",
]
