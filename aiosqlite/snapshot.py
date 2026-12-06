"""Snapshot admission and visible-handle rotation for read-only replicas.

An analyst reads a read-only SQLite replica through a single
aiosqlite.Connection worker thread.  When an administrator rotates the
replica, the new candidate must pass an independent field check before it
becomes visible.  This module defines the switching boundary around that
rotation:

* Admission is independent.  probe_candidate opens the candidate with a
  separate read-only sqlite3 connection and reads only schema metadata
  (table names and columns).  Row contents are never read by the admission
  path, and table names are the only candidate information exposed to the
  administrator surface.

* Every admitted snapshot receives a unique physical alias
  (snap_e epoch token).  A version label is metadata only: two candidates
  may carry the same label and still get distinct epochs and aliases.

* The analyst-facing stable names are TEMP views over the current alias.
  The view definitions are swapped inside one serialized worker task using a
  transactional DDL block.  A cursor prepared before the swap keeps its
  prepared statement bound to the old alias; a cursor prepared afterwards
  binds to the new alias.  SQLite refuses to detach an alias while a cursor
  is active, so retired aliases are detached only after tracked cursors
  drain (reap_retired).

* A connection authorizer is the hard information boundary: in analyst
  mode it denies writes and denies reads of aliases that have not been
  published.  The facade therefore cannot reveal a staged candidate even if
  the analyst names its alias directly.

Rotation phases, all but the probe queued on the aiosqlite worker:

    probe (independent thread)
      -> attach task        (injectable pauses before/after ATTACH; cancelable)
      -> switch gate        (optional observation barrier)
      -> publish task       (transactional TEMP-view swap + policy publish)
      -> commit pointer     (synchronous event-loop state swap)

Cancellation is honored up to the publish barrier.  A cancelled or failed
candidate is detached and the previous published snapshot keeps serving.
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import aiosqlite

__all__ = [
    "AdmissionError",
    "AdmissionReport",
    "AnalystSession",
    "EventLog",
    "FaultInjection",
    "FieldContract",
    "ReadCursor",
    "RotationError",
    "RotationEvent",
    "RotationOutcome",
    "SnapshotAuthorizer",
    "SnapshotError",
    "SnapshotManager",
    "SnapshotVersion",
    "SwitchCancelled",
    "TableContract",
    "inspect_candidate",
    "probe_candidate",
    "quote_ident",
    "readonly_uri",
]


class SnapshotError(Exception):
    """Base class for snapshot admission and rotation failures."""


class AdmissionError(SnapshotError):
    """The candidate failed the independent field check or could not be read."""

    def __init__(self, report: Optional[AdmissionReport], message: str = "") -> None:
        self.report = report
        if not message and report is not None:
            message = "snapshot admission rejected: " + "; ".join(report.problems())
        super().__init__(message or "snapshot admission failed")


class RotationError(SnapshotError):
    """The attach or publish phase of a rotation failed."""


class SwitchCancelled(RotationError):
    """The rotation was cancelled before the publish barrier committed it."""


def quote_ident(name: str) -> str:
    """Quote a SQL identifier (table, view or alias) for safe interpolation."""
    return '"' + name.replace('"', '""') + '"'


def readonly_uri(path: Path) -> str:
    """Return a file: URI that opens path in read-only mode."""
    return Path(path).resolve().as_uri() + "?mode=ro"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class TableContract:
    """A table that the analyst contract expects in every official replica."""

    table: str
    columns: tuple[str, ...]


@dataclass(frozen=True)
class FieldContract:
    """Ordered field contract enforced during independent admission."""

    tables: tuple[TableContract, ...]

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Sequence[str]]) -> FieldContract:
        return cls(
            tuple(
                TableContract(table=table, columns=tuple(columns))
                for table, columns in mapping.items()
            )
        )

    def validate(
        self, fields: Mapping[str, Sequence[str]]
    ) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
        missing_tables: list[str] = []
        missing_columns: dict[str, tuple[str, ...]] = {}
        for requirement in self.tables:
            available = set(fields.get(requirement.table, ()))
            if requirement.table not in fields:
                missing_tables.append(requirement.table)
                continue
            absent = tuple(
                column for column in requirement.columns if column not in available
            )
            if absent:
                missing_columns[requirement.table] = absent
        return tuple(missing_tables), missing_columns


@dataclass(frozen=True)
class AdmissionReport:
    """Schema-only inspection result.  Never contains row data."""

    path: Path
    label: str
    content_id: str
    table_names: tuple[str, ...]
    fields: Mapping[str, tuple[str, ...]]
    missing_tables: tuple[str, ...]
    missing_columns: Mapping[str, tuple[str, ...]]

    @property
    def ok(self) -> bool:
        return not self.missing_tables and not self.missing_columns

    def problems(self) -> list[str]:
        problems = [f"missing table {name!r}" for name in self.missing_tables]
        problems.extend(
            f"table {table!r} missing columns {list(columns)}"
            for table, columns in self.missing_columns.items()
        )
        return problems

    def admin_view(self) -> dict[str, Any]:
        """Information safe to report to the administrator: names and fields."""
        return {
            "label": self.label,
            "path": str(self.path),
            "content_id": self.content_id,
            "tables": list(self.table_names),
            "fields": {table: list(columns) for table, columns in self.fields.items()},
            "ok": self.ok,
            "problems": self.problems(),
        }


def probe_candidate(
    path: Path,
    contract: FieldContract,
    label: Optional[str] = None,
) -> AdmissionReport:
    """Inspect a candidate via an independent read-only connection.

    This runs outside the serving aiosqlite worker.  It queries only
    sqlite_master and PRAGMA table_info; no user rows are read.
    """
    candidate = Path(path)
    version_label = label if label is not None else candidate.stem
    connection = sqlite3.connect(readonly_uri(candidate), uri=True)
    try:
        table_rows = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        table_names = tuple(row[0] for row in table_rows)

        fields: dict[str, tuple[str, ...]] = {}
        for table_name in table_names:
            column_rows = connection.execute(
                f"PRAGMA table_info({quote_ident(table_name)})"
            ).fetchall()
            fields[table_name] = tuple(row[1] for row in column_rows)

        missing_tables, missing_columns = contract.validate(fields)
        content_id = _sha256_file(candidate)
    finally:
        connection.close()

    return AdmissionReport(
        path=candidate.resolve(),
        label=version_label,
        content_id=content_id,
        table_names=table_names,
        fields=fields,
        missing_tables=missing_tables,
        missing_columns=missing_columns,
    )


async def inspect_candidate(
    path: Path,
    contract: FieldContract,
    label: Optional[str] = None,
) -> AdmissionReport:
    """Async wrapper around probe_candidate (runs in a worker thread)."""
    return await asyncio.to_thread(probe_candidate, Path(path), contract, label)


@dataclass(frozen=True)
class SnapshotVersion:
    """An admitted, uniquely addressable snapshot epoch."""

    epoch: int
    label: str
    path: Path
    content_id: str
    alias: str
    admitted_at: float


@dataclass(frozen=True)
class RotationOutcome:
    """Result of SnapshotManager.rotate."""

    version: SnapshotVersion
    report: AdmissionReport
    changed: bool


@dataclass(frozen=True)
class RotationEvent:
    """A timestamped observation record from a rotation or analyst query."""

    seq: int
    at: float
    kind: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)


class EventLog:
    """Thread-safe event recorder used by tests and the observation demo."""

    def __init__(
        self, on_event: Optional[Callable[[RotationEvent], None]] = None
    ) -> None:
        self._events: list[RotationEvent] = []
        self._lock = threading.Lock()
        self._counter = itertools.count(1)
        self._start: Optional[float] = None
        self.on_event = on_event

    def record(self, kind: str, detail: str = "", **data: Any) -> RotationEvent:
        now = time.perf_counter()
        with self._lock:
            if self._start is None:
                self._start = now
            event = RotationEvent(
                seq=next(self._counter),
                at=now - self._start,
                kind=kind,
                detail=detail,
                data=data,
            )
            self._events.append(event)
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:  # noqa BLE001 - observation hooks must not break rotation
                pass
        return event

    def events(self, kind: Optional[str] = None) -> list[RotationEvent]:
        with self._lock:
            if kind is None:
                return list(self._events)
            return [event for event in self._events if event.kind == kind]

    async def wait_for(
        self,
        kind: str,
        timeout: float = 10.0,
        predicate: Optional[Callable[[RotationEvent], bool]] = None,
    ) -> RotationEvent:
        deadline = time.monotonic() + timeout
        baseline = max((event.seq for event in self._events), default=0)
        while True:
            with self._lock:
                for event in self._events:
                    if (
                        event.seq > baseline
                        and event.kind == kind
                        and (predicate is None or predicate(event))
                    ):
                        return event
            if time.monotonic() >= deadline:
                raise asyncio.TimeoutError(f"timed out waiting for event {kind!r}")
            await asyncio.sleep(0.005)

    def timeline(self) -> str:
        lines = []
        for event in self.events():
            extra = " ".join(f"{key}={value}" for key, value in event.data.items())
            lines.append(
                f"{event.seq:03d} +{event.at:7.3f}s {event.kind:<28} "
                f"{event.detail} {extra}".rstrip()
            )
        return "\n".join(lines)


@dataclass
class FaultInjection:
    """Controllable pauses and forced failures for boundary observation.

    Delays are interruptible by the rotation cancellation event, so a cancel
    requested during an injected pause is honored immediately.
    """

    pre_attach_delay: float = 0.0
    post_attach_delay: float = 0.0
    pre_publish_delay: float = 0.0
    fail_attach: bool = False
    fail_publish_mid: bool = False


_WRITE_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE,
        sqlite3.SQLITE_DELETE,
        sqlite3.SQLITE_CREATE_TABLE,
        sqlite3.SQLITE_CREATE_TEMP_TABLE,
        sqlite3.SQLITE_CREATE_INDEX,
        sqlite3.SQLITE_CREATE_TEMP_INDEX,
        sqlite3.SQLITE_CREATE_VIEW,
        sqlite3.SQLITE_CREATE_TEMP_VIEW,
        sqlite3.SQLITE_CREATE_TRIGGER,
        sqlite3.SQLITE_CREATE_TEMP_TRIGGER,
        sqlite3.SQLITE_DROP_TABLE,
        sqlite3.SQLITE_DROP_TEMP_TABLE,
        sqlite3.SQLITE_DROP_INDEX,
        sqlite3.SQLITE_DROP_TEMP_INDEX,
        sqlite3.SQLITE_DROP_VIEW,
        sqlite3.SQLITE_DROP_TEMP_VIEW,
        sqlite3.SQLITE_DROP_TRIGGER,
        sqlite3.SQLITE_DROP_TEMP_TRIGGER,
        sqlite3.SQLITE_ALTER_TABLE,
        sqlite3.SQLITE_ATTACH,
        sqlite3.SQLITE_DETACH,
        sqlite3.SQLITE_REINDEX,
        sqlite3.SQLITE_CREATE_VTABLE,
        sqlite3.SQLITE_DROP_VTABLE,
    }
)


class SnapshotAuthorizer:
    """Connection authorizer enforcing the analyst visibility boundary."""

    def __init__(self, manager: SnapshotManager) -> None:
        self._manager = manager
        self.mode = "analyst"
        self.published_aliases: set[str] = set()
        self.staged_aliases: set[str] = set()
        self.capture: Optional[list[str]] = None
        self.blocks: list[dict[str, Any]] = []

    def authorize(
        self,
        action: int,
        arg1: Optional[str],
        arg2: Optional[str],
        db_name: Optional[str],
        trigger_name: Optional[str],
    ) -> int:
        if self.mode == "manager":
            return sqlite3.SQLITE_OK

        if action in _WRITE_ACTIONS:
            self._deny(action, arg1, arg2, db_name, "write-operation")
            return sqlite3.SQLITE_DENY

        if action == sqlite3.SQLITE_READ and db_name:
            if self.capture is not None:
                self.capture.append(db_name)
            if db_name in ("main", "temp"):
                return sqlite3.SQLITE_OK
            if db_name in self.published_aliases:
                return sqlite3.SQLITE_OK
            self._deny(action, arg1, arg2, db_name, "unpublished-alias")
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    def _deny(
        self,
        action: int,
        table: Optional[str],
        column: Optional[str],
        db_name: Optional[str],
        reason: str,
    ) -> None:
        record = {
            "action": action,
            "table": table,
            "column": column,
            "db": db_name,
            "reason": reason,
        }
        self.blocks.append(record)
        self._manager.log.record(
            "authorizer_denied",
            reason=reason,
            action=action,
            table=table,
            db=db_name,
        )


@dataclass
class _Rotation:
    version: SnapshotVersion
    report: AdmissionReport
    token: str
    cancel_event: threading.Event = field(default_factory=threading.Event)
    state: str = "admitted"


@dataclass
class _AnalystExec:
    cursor: sqlite3.Cursor
    aliases: tuple[str, ...]


class ReadCursor:
    """Analyst cursor wrapper recording the snapshot epoch it is pinned to."""

    def __init__(
        self,
        manager: SnapshotManager,
        cursor: aiosqlite.Cursor,
        pinned_epochs: Sequence[int],
        sql: str,
    ) -> None:
        self._manager = manager
        self._cursor = cursor
        self.pinned_epochs: tuple[int, ...] = tuple(pinned_epochs)
        self.sql = sql
        self.closed = False

    async def execute(
        self, sql: str, parameters: Optional[Sequence[Any]] = None
    ) -> ReadCursor:
        await self._cursor.execute(sql, parameters)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        row = await self._cursor.fetchone()
        self._manager.log.record(
            "cursor_fetch", epochs=list(self.pinned_epochs), rows=1 if row else 0
        )
        return row

    async def fetchmany(self, size: Optional[int] = None) -> Sequence[sqlite3.Row]:
        rows = await self._cursor.fetchmany(size)
        self._manager.log.record(
            "cursor_fetch", epochs=list(self.pinned_epochs), rows=len(rows)
        )
        return rows

    async def fetchall(self) -> Sequence[sqlite3.Row]:
        rows = await self._cursor.fetchall()
        self._manager.log.record(
            "cursor_fetch", epochs=list(self.pinned_epochs), rows=len(rows), final=True
        )
        return rows

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            await self._cursor.close()
        finally:
            self._manager._unregister_cursor(self)

    async def __aenter__(self) -> ReadCursor:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        return self._iter_chunks()

    async def _iter_chunks(self) -> AsyncIterator[sqlite3.Row]:
        chunk_size = getattr(self._cursor, "iter_chunk_size", 64)
        while True:
            rows = await self.fetchmany(chunk_size)
            if not rows:
                return
            for row in rows:
                yield row

    @property
    def description(self) -> Any:
        return self._cursor.description

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount


class AnalystSession:
    """Read-only analyst surface over the published snapshot facade."""

    def __init__(self, manager: SnapshotManager) -> None:
        self._manager = manager
        self._cursors: list[ReadCursor] = []
        self._closed = False

    async def execute(
        self, sql: str, parameters: Optional[Sequence[Any]] = None
    ) -> ReadCursor:
        if self._closed:
            raise SnapshotError("analyst session is closed")
        cursor = await self._manager._analyst_execute(sql, parameters)
        self._cursors.append(cursor)
        return cursor

    async def close(self) -> None:
        self._closed = True
        for cursor in reversed(self._cursors):
            await cursor.close()
        self._cursors.clear()

    async def __aenter__(self) -> AnalystSession:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


class SnapshotManager:
    """Admits replicas and switches the visible facade on one aiosqlite worker.

    The manager owns a single aiosqlite connection to an in-memory gate
    database.  Official replicas are attached to that connection as unique
    read-only aliases and exposed through TEMP views.
    """

    def __init__(
        self,
        contract: FieldContract,
        *,
        gate: str = ":memory:",
        fault: Optional[FaultInjection] = None,
        log: Optional[EventLog] = None,
        connect_kwargs: Optional[Mapping[str, Any]] = None,
        publish_gate: Optional[asyncio.Event] = None,
    ) -> None:
        self.contract = contract
        self.gate = gate
        self.fault = fault or FaultInjection()
        self.log = log or EventLog()
        self.publish_gate = publish_gate
        self.connect_kwargs: dict[str, Any] = {"uri": True}
        if connect_kwargs:
            self.connect_kwargs.update(connect_kwargs)

        self._db: Optional[aiosqlite.Connection] = None
        self._authorizer = SnapshotAuthorizer(self)
        self._rotation_lock = asyncio.Lock()
        self._next_epoch = 0
        self._current: Optional[SnapshotVersion] = None
        self._versions: dict[int, SnapshotVersion] = {}
        self._alias_epoch: dict[str, int] = {}
        self._active: Optional[_Rotation] = None
        self._cursors: dict[int, set[ReadCursor]] = {}
        self._closed = False

    async def start(self) -> SnapshotManager:
        if self._db is not None:
            return self
        self._db = await aiosqlite.connect(self.gate, **self.connect_kwargs)
        await self._db.set_authorizer(self._authorizer.authorize)
        self.log.record(
            "manager_started",
            gate=self.gate,
            tables=[requirement.table for requirement in self.contract.tables],
        )
        return self

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        database = self._db
        if database is not None:
            await database.close()
            self._db = None
        self.log.record("manager_closed")

    async def __aenter__(self) -> SnapshotManager:
        return await self.start()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    @property
    def current(self) -> Optional[SnapshotVersion]:
        return self._current

    @property
    def current_alias(self) -> Optional[str]:
        return self._current.alias if self._current is not None else None

    @property
    def bus(self) -> aiosqlite.Connection:
        if self._db is None:
            raise SnapshotError("snapshot manager is not started")
        return self._db

    @property
    def authorizer(self) -> SnapshotAuthorizer:
        return self._authorizer

    def session(self) -> AnalystSession:
        return AnalystSession(self)

    async def inspect_candidate(
        self, path: Path, label: Optional[str] = None
    ) -> AdmissionReport:
        return await asyncio.to_thread(
            probe_candidate, Path(path), self.contract, label
        )

    def cancel_active(self) -> bool:
        """Request cancellation of the in-flight rotation at the next boundary."""
        rotation = self._active
        if rotation is None or rotation.state not in {
            "admitted",
            "attaching",
            "attached",
            "publishing",
            "cancelling",
        }:
            return False
        rotation.cancel_event.set()
        rotation.state = "cancelling"
        self.log.record(
            "cancel_requested",
            epoch=rotation.version.epoch,
            alias=rotation.version.alias,
        )
        return True

    async def rotate(
        self,
        path: Path | str,
        label: Optional[str] = None,
        *,
        publish_gate: Optional[asyncio.Event] = None,
    ) -> RotationOutcome:
        """Admit path and switch the visible facade to it.

        Raises AdmissionError on field-contract failure, SwitchCancelled on
        cancellation before the publish barrier, and RotationError on
        worker-phase failure.

        publish_gate, when given, parks the rotation at the boundary after
        attach and before publish; the observation harness sets it once the
        pre-switch probes have run.  It defaults to the manager-level gate.
        """
        if self._closed or self._db is None:
            raise SnapshotError("snapshot manager is closed")
        async with self._rotation_lock:
            return await self._rotate_locked(Path(path), label, publish_gate)

    async def _rotate_locked(
        self,
        candidate: Path,
        label: Optional[str],
        publish_gate: Optional[asyncio.Event] = None,
    ) -> RotationOutcome:
        version_label = label if label is not None else candidate.stem
        self._next_epoch += 1
        epoch = self._next_epoch
        token = uuid.uuid4().hex[:10]
        alias = f"snap_e{epoch}_{token}"
        gate = publish_gate if publish_gate is not None else self.publish_gate

        try:
            report = await asyncio.to_thread(
                probe_candidate, candidate, self.contract, version_label
            )
        except sqlite3.Error as exc:
            self.log.record(
                "admission_probe_error", path=str(candidate), error=str(exc)
            )
            raise AdmissionError(
                None, f"cannot inspect candidate replica {candidate}: {exc}"
            ) from exc

        self.log.record(
            "admission_checked",
            epoch=epoch,
            label=version_label,
            ok=report.ok,
            tables=list(report.table_names),
            content_id=report.content_id,
        )
        if not report.ok:
            self.log.record(
                "admission_rejected",
                epoch=epoch,
                missing_tables=list(report.missing_tables),
                missing_columns={
                    table: list(columns)
                    for table, columns in report.missing_columns.items()
                },
            )
            raise AdmissionError(report)

        current = self._current
        if current is not None and report.content_id == current.content_id:
            self.log.record(
                "rotation_noop_same_content",
                epoch=current.epoch,
                label=version_label,
            )
            return RotationOutcome(version=current, report=report, changed=False)

        if current is not None and version_label == current.label:
            self.log.record(
                "duplicate_version_label",
                label=version_label,
                previous_epoch=current.epoch,
                next_epoch=epoch,
            )

        version = SnapshotVersion(
            epoch=epoch,
            label=version_label,
            path=candidate.resolve(),
            content_id=report.content_id,
            alias=alias,
            admitted_at=time.perf_counter(),
        )
        rotation = _Rotation(version=version, report=report, token=token)
        self._active = rotation

        try:
            attach_result = await self.bus._execute(self._worker_attach, rotation)
            if attach_result["status"] == "cancelled":
                rotation.state = "cancelled"
                raise SwitchCancelled(
                    f"rotation {token} ({version_label}) cancelled during attach"
                )

            if gate is not None:
                self.log.record("publish_gate_wait", epoch=epoch, alias=alias)
                await gate.wait()
                self.log.record("publish_gate_released", epoch=epoch, alias=alias)

            publish_result = await self.bus._execute(self._worker_publish, rotation)
            if publish_result["status"] == "cancelled":
                rotation.state = "cancelled"
                raise SwitchCancelled(
                    f"rotation {token} ({version_label}) cancelled before publish"
                )
            if publish_result["status"] != "published":
                raise RotationError(f"publish phase returned {publish_result!r}")

            # Commit boundary: the worker already swapped the TEMP views and
            # published the alias to the authorizer; this synchronous block
            # publishes the epoch pointer on the event-loop side.
            rotation.state = "committed"
            self._current = version
            self._versions[epoch] = version
            self._alias_epoch[alias] = epoch
            self._active = None
            self.log.record(
                "switch_committed",
                epoch=epoch,
                label=version_label,
                alias=alias,
                tables=[requirement.table for requirement in self.contract.tables],
            )
            return RotationOutcome(version=version, report=report, changed=True)

        except SwitchCancelled:
            self._active = None
            await self._best_effort_detach(alias)
            raise
        except Exception as exc:  # noqa BLE001 - normalize worker failures
            rotation.state = "failed"
            self._active = None
            self.log.record(
                "rotation_failed", epoch=epoch, error=f"{type(exc).__name__}: {exc}"
            )
            await self._best_effort_detach(alias)
            if isinstance(exc, RotationError):
                raise
            raise RotationError(
                f"rotation to {version_label!r} from {candidate} failed: {exc}"
            ) from exc

    async def database_list(self) -> list[tuple[Any, ...]]:
        cursor = await self.bus.execute("PRAGMA database_list")
        rows = await cursor.fetchall()
        return [tuple(row) for row in rows]

    async def reap_retired(self) -> list[str]:
        """Detach aliases of committed epochs with no tracked cursors."""
        detached: list[str] = []
        current_epoch = self._current.epoch if self._current is not None else None
        for epoch in sorted(self._versions):
            if epoch == current_epoch or self._cursors.get(epoch):
                continue
            version = self._versions[epoch]
            if await self.bus._execute(self._worker_detach, version.alias):
                detached.append(version.alias)
                self._versions.pop(epoch, None)
                self._alias_epoch.pop(version.alias, None)
        return detached

    def _register_cursor(self, cursor: ReadCursor) -> None:
        for epoch in cursor.pinned_epochs:
            self._cursors.setdefault(epoch, set()).add(cursor)

    def _unregister_cursor(self, cursor: ReadCursor) -> None:
        for epoch in cursor.pinned_epochs:
            group = self._cursors.get(epoch)
            if group is None:
                continue
            group.discard(cursor)
            if not group:
                self._cursors.pop(epoch, None)

    async def _analyst_execute(
        self, sql: str, parameters: Optional[Sequence[Any]]
    ) -> ReadCursor:
        if self._db is None:
            raise SnapshotError("snapshot manager is not started")
        params = list(parameters) if parameters is not None else []
        executed: _AnalystExec = await self.bus._execute(
            self._worker_analyst_execute, sql, params
        )
        aiosqlite_cursor = aiosqlite.Cursor(self._db, executed.cursor)
        epochs = tuple(
            epoch
            for alias in executed.aliases
            if (epoch := self._alias_epoch.get(alias)) is not None
        )
        read_cursor = ReadCursor(self, aiosqlite_cursor, epochs, sql)
        self._register_cursor(read_cursor)
        self.log.record(
            "analyst_query",
            sql=sql[:200],
            pinned_epochs=list(epochs),
            aliases=list(executed.aliases),
        )
        return read_cursor

    async def _best_effort_detach(self, alias: str) -> None:
        if self._db is None:
            return
        try:
            await self.bus._execute(self._worker_detach, alias)
        except Exception as exc:  # noqa BLE001 - cleanup must not mask the real error
            self.log.record("cleanup_detach_error", alias=alias, error=str(exc))

    def _pause(self, seconds: float, cancel_event: threading.Event, kind: str) -> None:
        if seconds <= 0:
            return
        self.log.record(f"{kind}_begin", delay=seconds)
        cancel_event.wait(seconds)
        self.log.record(f"{kind}_end", cancelled=cancel_event.is_set())

    def _worker_attach(self, rotation: _Rotation) -> dict[str, str]:
        authorizer = self._authorizer
        authorizer.mode = "manager"
        try:
            version = rotation.version
            self.log.record(
                "attach_begin",
                epoch=version.epoch,
                alias=version.alias,
                label=version.label,
            )
            rotation.state = "attaching"
            self._pause(
                self.fault.pre_attach_delay,
                rotation.cancel_event,
                "attach_pre_pause",
            )
            if rotation.cancel_event.is_set():
                self.log.record("attach_aborted_before_sql", alias=version.alias)
                return {"status": "cancelled", "alias": version.alias}

            if self.fault.fail_attach:
                raise RotationError("injected attach failure")

            raw = self.bus._conn
            uri = readonly_uri(version.path)
            self.log.record("attach_sql_begin", alias=version.alias)
            raw.execute("ATTACH DATABASE ? AS " + quote_ident(version.alias), (uri,))
            authorizer.staged_aliases.add(version.alias)
            self.log.record("attach_sql_done", alias=version.alias)

            rotation.state = "attached"
            self._pause(
                self.fault.post_attach_delay,
                rotation.cancel_event,
                "attach_post_pause",
            )
            if rotation.cancel_event.is_set():
                self._detach_raw(raw, version.alias)
                authorizer.staged_aliases.discard(version.alias)
                self.log.record("attach_cancelled_after_sql", alias=version.alias)
                return {"status": "cancelled", "alias": version.alias}

            self.log.record("attach_worker_done", alias=version.alias)
            return {"status": "attached", "alias": version.alias}
        finally:
            authorizer.mode = "analyst"

    def _worker_publish(self, rotation: _Rotation) -> dict[str, str]:
        authorizer = self._authorizer
        authorizer.mode = "manager"
        raw = self.bus._conn
        version = rotation.version
        try:
            self.log.record("publish_begin", alias=version.alias, epoch=version.epoch)
            rotation.state = "publishing"
            self._pause(
                self.fault.pre_publish_delay,
                rotation.cancel_event,
                "publish_pre_pause",
            )
            if rotation.cancel_event.is_set():
                self._detach_raw(raw, version.alias)
                authorizer.staged_aliases.discard(version.alias)
                self.log.record("publish_cancelled", alias=version.alias)
                return {"status": "cancelled", "alias": version.alias}

            raw.execute("BEGIN")
            try:
                for index, requirement in enumerate(self.contract.tables):
                    view_name = quote_ident(requirement.table)
                    raw.execute(f"DROP VIEW IF EXISTS TEMP.{view_name}")
                    if self.fault.fail_publish_mid and index == 0:
                        raise RotationError("injected mid-publish failure")
                    columns = ", ".join(
                        quote_ident(column) for column in requirement.columns
                    )
                    raw.execute(
                        f"CREATE TEMP VIEW {view_name} AS "
                        f"SELECT {columns} FROM {quote_ident(version.alias)} "
                        f".{view_name}"
                    )
                raw.execute("COMMIT")
            except BaseException:
                try:
                    raw.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

            # Swap views and authorizer visibility in one serialized step so
            # no analyst statement sees new views while the alias is staged.
            authorizer.staged_aliases.discard(version.alias)
            authorizer.published_aliases.add(version.alias)
            self.log.record(
                "facade_switched",
                alias=version.alias,
                tables=[requirement.table for requirement in self.contract.tables],
            )
            return {"status": "published", "alias": version.alias}
        finally:
            authorizer.mode = "analyst"

    def _worker_detach(self, alias: str) -> bool:
        authorizer = self._authorizer
        authorizer.mode = "manager"
        try:
            raw = self.bus._conn
            return self._detach_raw(raw, alias)
        finally:
            authorizer.mode = "analyst"

    def _worker_analyst_execute(self, sql: str, parameters: list[Any]) -> _AnalystExec:
        authorizer = self._authorizer
        authorizer.mode = "analyst"
        capture: list[str] = []
        authorizer.capture = capture
        try:
            raw = self.bus._conn
            cursor = raw.execute(sql, parameters)
            return _AnalystExec(cursor=cursor, aliases=tuple(capture))
        finally:
            authorizer.capture = None

    @staticmethod
    def _detach_raw(raw: sqlite3.Connection, alias: str) -> bool:
        try:
            raw.execute("DETACH DATABASE " + quote_ident(alias))
            return True
        except sqlite3.Error:
            # An active cursor still pins the alias; reap_retired retries
            # after the tracked cursor is closed.
            return False
