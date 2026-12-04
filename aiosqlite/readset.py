# Copyright Amethyst Reese
# Licensed under the MIT license

"""Structured read-set receipts for individual aiosqlite queries."""

import sqlite3
from dataclasses import dataclass
from threading import current_thread, get_ident
from typing import Any, Optional

__all__ = [
    "AuthorizerEvent",
    "READ_SET_COMPLETE",
    "READ_SET_UNKNOWN",
    "ReadSetReceipt",
    "ReadSource",
    "UNKNOWN_ANALYSIS_FAILED",
    "UNKNOWN_AUTHORIZER_UNAVAILABLE",
    "UNKNOWN_PREPARE_FAILED",
    "UNKNOWN_STATEMENT_CACHE",
    "ViewContext",
    "WorkerThreadEvidence",
]

READ_SET_COMPLETE = "complete"
READ_SET_UNKNOWN = "unknown"

UNKNOWN_PREPARE_FAILED = "prepare_failed"
UNKNOWN_STATEMENT_CACHE = "statement_cache_without_authorization"
UNKNOWN_AUTHORIZER_UNAVAILABLE = "authorizer_unavailable"
UNKNOWN_ANALYSIS_FAILED = "analysis_failed"


_AUTHORIZER_ACTIONS = (
    "SQLITE_CREATE_INDEX",
    "SQLITE_CREATE_TABLE",
    "SQLITE_CREATE_TEMP_INDEX",
    "SQLITE_CREATE_TEMP_TABLE",
    "SQLITE_CREATE_TEMP_TRIGGER",
    "SQLITE_CREATE_TEMP_VIEW",
    "SQLITE_CREATE_TRIGGER",
    "SQLITE_CREATE_VIEW",
    "SQLITE_DELETE_TABLE",
    "SQLITE_DROP_INDEX",
    "SQLITE_DROP_TABLE",
    "SQLITE_DROP_TEMP_INDEX",
    "SQLITE_DROP_TEMP_TABLE",
    "SQLITE_DROP_TEMP_TRIGGER",
    "SQLITE_DROP_TEMP_VIEW",
    "SQLITE_DROP_TRIGGER",
    "SQLITE_DROP_VIEW",
    "SQLITE_INSERT",
    "SQLITE_PRAGMA",
    "SQLITE_READ",
    "SQLITE_SELECT",
    "SQLITE_TRANSACTION",
    "SQLITE_UPDATE",
    "SQLITE_ATTACH",
    "SQLITE_DETACH",
    "SQLITE_ALTER_TABLE",
    "SQLITE_REINDEX",
    "SQLITE_ANALYZE",
    "SQLITE_CREATE_VTABLE",
    "SQLITE_DROP_VTABLE",
    "SQLITE_FUNCTION",
    "SQLITE_SAVEPOINT",
    "SQLITE_RECURSIVE",
)


def _authorizer_action_names() -> dict[int, str]:
    return {
        getattr(sqlite3, name): name
        for name in _AUTHORIZER_ACTIONS
        if hasattr(sqlite3, name)
    }


_ACTION_NAMES = _authorizer_action_names()


@dataclass(frozen=True)
class AuthorizerEvent:
    """One raw observation made by the scoped authorizer callback."""

    action_code: int
    arg1: Optional[str]
    arg2: Optional[str]
    database: Optional[str]
    trigger_name: Optional[str]
    query_token: str
    thread_ident: int

    @property
    def action_name(self) -> str:
        return _ACTION_NAMES.get(self.action_code, f"SQLITE_ACTION_{self.action_code}")

    @property
    def is_read(self) -> bool:
        return self.action_code == sqlite3.SQLITE_READ

    @property
    def source_name(self) -> Optional[str]:
        return self.arg1

    @property
    def column(self) -> Optional[str]:
        return self.arg2

    @property
    def upstream_view(self) -> Optional[str]:
        return self.trigger_name

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action_name,
            "action_code": self.action_code,
            "arg1": self.arg1,
            "arg2": self.arg2,
            "database": self.database,
            "trigger_name": self.trigger_name,
            "query_token": self.query_token,
            "thread_ident": self.thread_ident,
        }


@dataclass(frozen=True)
class WorkerThreadEvidence:
    """Evidence identifying the connection worker that authorized the query."""

    ident: int
    name: str
    native_id: Optional[int]
    query_token: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ident": self.ident,
            "name": self.name,
            "native_id": self.native_id,
            "query_token": self.query_token,
        }


@dataclass(frozen=True)
class ViewContext:
    """A view named by the authorizer, retained separately from data sources."""

    database: str
    name: str
    temporary: bool
    upstream_views: tuple[str, ...] = ()

    @property
    def schema(self) -> str:
        return self.database

    @property
    def qualified_name(self) -> str:
        return f"{self.database}.{self.name}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "database": self.database,
            "name": self.name,
            "temporary": self.temporary,
            "upstream_views": list(self.upstream_views),
            "qualified_name": self.qualified_name,
        }


@dataclass(frozen=True)
class ReadSource:
    """A physical relation that supplied read data for the query."""

    database: str
    name: str
    kind: str
    temporary: bool
    columns: tuple[str, ...]
    upstream_views: tuple[str, ...] = ()
    direct: bool = False

    @property
    def schema(self) -> str:
        return self.database

    @property
    def qualified_name(self) -> str:
        return f"{self.database}.{self.name}"

    @property
    def is_temp(self) -> bool:
        return self.temporary

    @property
    def origin(self) -> str:
        """Where this source sits in the investigation: table/view/temp."""
        if self.temporary:
            return "temp"
        if self.kind == "view":
            return "view"
        if self.upstream_views:
            return "view"
        return "table"

    def as_dict(self) -> dict[str, Any]:
        return {
            "database": self.database,
            "name": self.name,
            "kind": self.kind,
            "temporary": self.temporary,
            "columns": list(self.columns),
            "upstream_views": list(self.upstream_views),
            "direct": self.direct,
            "origin": self.origin,
            "qualified_name": self.qualified_name,
        }


@dataclass(frozen=True)
class ReadSetReceipt:
    """Authorizer-backed evidence for one query and its returned cursor."""

    sql: str
    status: str
    unknown_reason: Optional[str]
    sources: tuple[ReadSource, ...]
    views: tuple[ViewContext, ...]
    authorizer_events: tuple[AuthorizerEvent, ...]
    worker_thread: WorkerThreadEvidence
    query_token: str
    cursor_token: str
    unknown_detail: Optional[str] = None
    exception_type: Optional[str] = None
    exception_message: Optional[str] = None

    @property
    def complete(self) -> bool:
        return self.status == READ_SET_COMPLETE

    @property
    def known(self) -> bool:
        return self.complete

    @property
    def unknown(self) -> bool:
        return self.status == READ_SET_UNKNOWN

    @property
    def reason(self) -> Optional[str]:
        return self.unknown_reason

    @property
    def view_names(self) -> tuple[str, ...]:
        return tuple(view.name for view in self.views)

    @property
    def temp_sources(self) -> tuple[ReadSource, ...]:
        return tuple(source for source in self.sources if source.temporary)

    @property
    def source_names(self) -> tuple[str, ...]:
        return tuple(source.qualified_name for source in self.sources)

    @property
    def actual_sources(self) -> tuple[ReadSource, ...]:
        return self.sources

    @property
    def data_sources(self) -> tuple[ReadSource, ...]:
        return self.sources

    def as_dict(self) -> dict[str, Any]:
        return {
            "sql": self.sql,
            "status": self.status,
            "unknown_reason": self.unknown_reason,
            "unknown_detail": self.unknown_detail,
            "sources": [source.as_dict() for source in self.sources],
            "views": [view.as_dict() for view in self.views],
            "authorizer_events": [event.as_dict() for event in self.authorizer_events],
            "query_token": self.query_token,
            "cursor_token": self.cursor_token,
            "worker_thread": self.worker_thread.as_dict(),
            "exception_type": self.exception_type,
            "exception_message": self.exception_message,
        }

    def report(self) -> dict[str, Any]:
        """Return a JSON-serializable report with sources and views separate."""
        return self.as_dict()

    def to_dict(self) -> dict[str, Any]:
        """Alias for :meth:`as_dict`."""
        return self.as_dict()


def _view_key(
    name: Optional[str],
    database: Optional[str],
    view_keys: set[tuple[str, str]],
) -> Optional[tuple[str, str]]:
    if name is None:
        return None
    exact = (database or "", name)
    if exact in view_keys:
        return exact
    folded = name.casefold()
    matches = [key for key in view_keys if key[1].casefold() == folded]
    if len(matches) == 1:
        return matches[0]
    return None


def _ancestors(
    key: tuple[str, str],
    parents: dict[tuple[str, str], set[tuple[str, str]]],
) -> tuple[str, ...]:
    names = []
    seen = set()
    pending = list(parents.get(key, ()))
    while pending:
        parent = pending.pop(0)
        if parent in seen:
            continue
        seen.add(parent)
        names.append(parent[1])
        pending.extend(parents.get(parent, ()))
    return tuple(names)


def _classify_events(
    events: tuple[AuthorizerEvent, ...], schema_types: dict[tuple[str, str], str]
) -> tuple[tuple[ReadSource, ...], tuple[ViewContext, ...]]:
    read_events = [event for event in events if event.is_read and event.arg1]

    name_databases: dict[str, set[str]] = {}
    for event in read_events:
        assert event.arg1 is not None
        if event.database:
            name_databases.setdefault(event.arg1.casefold(), set()).add(event.database)

    def event_database(event: AuthorizerEvent) -> str:
        if event.database:
            return event.database
        assert event.arg1 is not None
        databases = name_databases.get(event.arg1.casefold(), set())
        if len(databases) == 1:
            return next(iter(databases))
        return ""

    event_keys = {
        (event_database(event), event.arg1) for event in read_events if event.arg1
    }
    view_keys: set[tuple[str, str]] = {
        key for key in event_keys if schema_types.get(key) == "view"
    }
    trigger_names = {
        event.trigger_name.casefold()
        for event in read_events
        if event.trigger_name is not None
    }
    view_keys.update(
        key
        for key, kind in schema_types.items()
        if kind == "view" and key[1].casefold() in trigger_names
    )
    for event in read_events:
        if not event.trigger_name:
            continue
        databases = name_databases.get(event.trigger_name.casefold(), set())
        for database in databases:
            key = (database, event.trigger_name)
            if schema_types.get(key) == "view" or (
                key in event_keys and key not in schema_types
            ):
                view_keys.add(key)

    source_columns: dict[tuple[str, str], list[str]] = {}
    source_direct: dict[tuple[str, str], bool] = {}
    source_triggers: dict[tuple[str, str], set[str]] = {}
    view_parents: dict[tuple[str, str], set[tuple[str, str]]] = {}

    for event in read_events:
        assert event.arg1 is not None
        key = (event_database(event), event.arg1)
        if key in view_keys:
            parent = _view_key(event.trigger_name, event_database(event), view_keys)
            if parent is not None:
                view_parents.setdefault(key, set()).add(parent)
            continue

        columns = source_columns.setdefault(key, [])
        if event.arg2 and event.arg2 not in columns:
            columns.append(event.arg2)
        source_direct[key] = source_direct.get(key, False) or event.trigger_name is None
        if event.trigger_name is not None:
            source_triggers.setdefault(key, set()).add(event.trigger_name)

    sources = []
    for key, columns in source_columns.items():
        database, name = key
        upstream = []
        for trigger_name in source_triggers.get(key, ()):
            parent = _view_key(trigger_name, database, view_keys)
            if parent is None:
                continue
            chain = (parent[1],) + _ancestors(parent, view_parents)
            for view_name in chain:
                if view_name not in upstream:
                    upstream.append(view_name)
        sources.append(
            ReadSource(
                database=database,
                name=name,
                kind=schema_types.get(key, "table"),
                temporary=database == "temp",
                columns=tuple(columns),
                upstream_views=tuple(upstream),
                direct=source_direct.get(key, False),
            )
        )

    views = []
    for key in view_keys:
        database, name = key
        views.append(
            ViewContext(
                database=database,
                name=name,
                temporary=database == "temp",
                upstream_views=_ancestors(key, view_parents),
            )
        )

    sources.sort(key=lambda source: (source.database, source.name))
    views.sort(key=lambda view: (view.database, view.name))
    return tuple(sources), tuple(views)


def classify_reads(
    events: tuple[AuthorizerEvent, ...], schema_types: dict[tuple[str, str], str]
) -> tuple[tuple[ReadSource, ...], tuple[ViewContext, ...]]:
    """Split raw authorizer observations into physical sources and views."""
    return _classify_events(events, schema_types)


def load_schema_types(
    conn: sqlite3.Connection, events: tuple[AuthorizerEvent, ...]
) -> dict[tuple[str, str], str]:
    """Look up relation kinds without adding those lookups to the receipt."""
    databases = {
        event.database or "" for event in events if event.is_read and event.arg1
    }
    namespace: dict[tuple[str, str], str] = {}
    for database in databases:
        if not database:
            continue
        quoted = database.replace('"', '""')
        try:
            rows = conn.execute(f'SELECT name, type FROM "{quoted}".sqlite_master')
        except sqlite3.Error:
            continue
        for name, kind in rows:
            namespace[(database, name)] = kind
    return namespace


def now_thread(query_token: str) -> WorkerThreadEvidence:
    """Capture the thread currently running the queried statement."""
    thread = current_thread()
    return WorkerThreadEvidence(
        ident=get_ident(),
        name=thread.name,
        native_id=getattr(thread, "native_id", None),
        query_token=query_token,
    )
