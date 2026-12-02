# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Opt-in controlled SQLite user-defined functions for :mod:`aiosqlite`.

The settlement system registers a small number of synchronous SQLite UDFs to
process desensitized data.  The security review requires every such function
to run only inside the connection and transaction scope it was declared for,
even when background schema/view queries resolve a same-named function through
a different code path.

This module coordinates the three execution planes involved in a UDF call:

* registration is installed on the aiosqlite worker thread through
  :meth:`aiosqlite.Connection.create_function`, and each registration receives
  a stable :class:`FunctionRegistration` identity (name, arity, connection,
  code reference and authorization source);
* cursor operations are dispatched back onto the same worker through guarded
  calls that install an :class:`ExecutionCredential` context for the duration
  of the raw cursor operation (including lazy ``fetch*`` / async iteration);
* the SQLite callback wraps the business callable, authorizes the live
  credential against the registration and its declared scope, and captures
  synchronous failures so the cursor boundary can translate them into
  distinguishable controlled errors.

A shared :class:`WorkRecord` (the work record) appends registration,
credential, allowed invocation, denial, function-error, withdrawal and
re-registration events.  Two same-named functions registered on two different
temporary connections keep distinct identities and authorization sources,
and :meth:`WorkRecord.assert_provenance` proves that the code which actually
ran matches the recorded registration.

The module is intentionally opt-in: ordinary ``aiosqlite`` connections and
``create_function`` usage are unchanged.  A controlled registration is
locked down: a UDF invocation without a matching credential context is
denied and recorded instead of running the business code.
"""

from __future__ import annotations

import inspect
import secrets
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
)

__all__ = [
    "ControlledUDFError",
    "ControlledFunctionError",
    "FunctionAuthorizationDenied",
    "RegistrationRevokedError",
    "RegistrationBindingError",
    "ControlledFunctionInvocationError",
    "WorkRecordConsistencyError",
    "WorkEntry",
    "WorkRecord",
    "WorkLedger",
    "AuditRecord",
    "WorkLog",
    "Ledger",
    "FunctionRegistration",
    "Registration",
    "ControlledUDF",
    "UDFRegistration",
    "ExecutionCredential",
    "Credential",
    "ExecutionGrant",
    "Grant",
    "ControlledScope",
    "ExecutionScope",
    "Scope",
    "GuardedCursor",
    "ControlledCursor",
    "GuardedAsyncCursor",
    "ControlledFunctionService",
    "ControlledUDFRegistry",
    "ControlledUDFManager",
    "ControlledUDFService",
    "UDFGuard",
    "SecureUDFRegistry",
    "ControlledConnection",
]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ControlledUDFError(Exception):
    """Base class for failures in the controlled UDF coordination layer."""

    def __init__(
        self,
        message: str = "",
        *,
        registration_id: Optional[str] = None,
        record_seq: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.registration_id = registration_id
        self.record_seq = record_seq
        self.details: Dict[str, Any] = dict(details or {})


class ControlledFunctionError(ControlledUDFError):
    """A controlled function could not be executed under its declared scope."""


class FunctionAuthorizationDenied(ControlledFunctionError):
    """A UDF invocation lacked a valid credential for its declared scope."""


class RegistrationRevokedError(FunctionAuthorizationDenied):
    """The registration identity was withdrawn before the invocation."""


class RegistrationBindingError(ControlledFunctionError):
    """A registration or credential was used with the wrong/closed connection."""


class ControlledFunctionInvocationError(ControlledFunctionError):
    """The synchronous business function raised while SQLite evaluated the UDF."""

    def __init__(
        self,
        message: str,
        *,
        original: BaseException,
        registration_id: Optional[str] = None,
        record_seq: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message,
            registration_id=registration_id,
            record_seq=record_seq,
            details=details,
        )
        self.original = original
        self.__cause__ = original


class WorkRecordConsistencyError(ControlledUDFError):
    """The work record contains an invocation without a matching registration."""


# ---------------------------------------------------------------------------
# Work record (the audit / provenance ledger)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WorkEntry:
    """One append-only event in the work record."""

    seq: int
    kind: str
    timestamp: float
    registration_id: Optional[str] = None
    logical_key: Optional[str] = None
    name: Optional[str] = None
    connection_id: Optional[str] = None
    scope_id: Optional[str] = None
    credential_id: Optional[str] = None
    source: Optional[str] = None
    code_ref: Optional[str] = None
    ok: Optional[bool] = None
    reason: Optional[str] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)


class WorkRecord:
    """Thread-safe append-only record of controlled-function work.

    The record is shared by every connection coordinated by a
    :class:`ControlledFunctionService`, so the two same-named registrations on
    different temporary connections appear in one consistent work history.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: List[WorkEntry] = []
        self._seq = 0

    def append(self, kind: str, **fields: Any) -> WorkEntry:
        with self._lock:
            self._seq += 1
            entry = WorkEntry(seq=self._seq, kind=kind, timestamp=time.time(), **fields)
            self._entries.append(entry)
            return entry

    @property
    def entries(self) -> Tuple[WorkEntry, ...]:
        with self._lock:
            return tuple(self._entries)

    def by_kind(self, kind: str) -> Tuple[WorkEntry, ...]:
        return tuple(entry for entry in self.entries if entry.kind == kind)

    def for_registration(self, registration_id: str) -> Tuple[WorkEntry, ...]:
        return tuple(
            entry for entry in self.entries if entry.registration_id == registration_id
        )

    def registrations(self) -> Tuple[WorkEntry, ...]:
        return self.by_kind("registered")

    def invocations(self, *, allowed_only: bool = False) -> Tuple[WorkEntry, ...]:
        entries = self.by_kind("invocation_allowed")
        if allowed_only:
            return entries
        return entries + self.by_kind("invocation_denied")

    def denials(self) -> Tuple[WorkEntry, ...]:
        return self.by_kind("invocation_denied")

    def function_errors(self) -> Tuple[WorkEntry, ...]:
        return self.by_kind("function_error")

    def withdrawals(self) -> Tuple[WorkEntry, ...]:
        return self.by_kind("withdrawn")

    def as_dicts(self) -> List[Dict[str, Any]]:
        return [
            {
                "seq": entry.seq,
                "kind": entry.kind,
                "timestamp": entry.timestamp,
                "registration_id": entry.registration_id,
                "logical_key": entry.logical_key,
                "name": entry.name,
                "connection_id": entry.connection_id,
                "scope_id": entry.scope_id,
                "credential_id": entry.credential_id,
                "source": entry.source,
                "code_ref": entry.code_ref,
                "ok": entry.ok,
                "reason": entry.reason,
                "error_type": entry.error_type,
                "error_message": entry.error_message,
                "detail": dict(entry.detail),
            }
            for entry in self.entries
        ]

    def assert_provenance(self) -> None:
        """Verify every allowed invocation matches its registration record.

        The check ties the code reference and authorization source observed at
        invocation time back to the original ``registered`` work entry, and
        ensures no invocation references an unknown registration identity.
        """
        with self._lock:
            registered = {
                entry.registration_id: entry
                for entry in self._entries
                if entry.kind == "registered" and entry.registration_id
            }
            problems: List[str] = []
            for entry in self._entries:
                if entry.kind != "invocation_allowed":
                    continue
                registration = registered.get(entry.registration_id or "")
                if registration is None:
                    problems.append(
                        f"invocation seq={entry.seq} references unknown "
                        f"registration {entry.registration_id!r}"
                    )
                    continue
                for field_name in ("name", "connection_id", "source", "code_ref"):
                    if getattr(entry, field_name) != getattr(registration, field_name):
                        problems.append(
                            f"invocation seq={entry.seq} {field_name} "
                            f"{getattr(entry, field_name)!r} does not match "
                            f"registration seq={registration.seq} "
                            f"{getattr(registration, field_name)!r}"
                        )
            if problems:
                raise WorkRecordConsistencyError(
                    "work record provenance mismatch: " + "; ".join(problems)
                )


WorkLedger = WorkRecord
AuditRecord = WorkRecord


# ---------------------------------------------------------------------------
# Registration identity and execution credential
# ---------------------------------------------------------------------------


def infer_arity(func: Callable[..., Any]) -> int:
    """Infer the SQLite argument count from a Python callable signature.

    ``-1`` is returned for variadic callables (``*args``), matching SQLite's
    own convention for a function accepting any number of arguments.
    """
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return -1

    positional = 0
    variadic = False
    for parameter in signature.parameters.values():
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
        elif parameter.kind == inspect.Parameter.VAR_POSITIONAL:
            variadic = True
    return -1 if variadic else positional


@dataclass
class FunctionRegistration:
    """The stable identity of one controlled UDF on one connection."""

    id: str
    logical_key: str
    name: str
    num_params: int
    func: Callable[..., Any]
    code_ref: str
    source: str
    connection: Any
    connection_id: str
    deterministic: bool = False
    generation: int = 1
    previous_id: Optional[str] = None
    state: str = "active"
    created_seq: int = 0
    created_at: float = field(default_factory=time.time)
    withdrawn_at: Optional[float] = None
    call_count: int = 0
    error_count: int = 0
    denial_count: int = 0
    last_error: Optional[BaseException] = None


Registration = FunctionRegistration


@dataclass
class ExecutionCredential:
    """A capability authorizing one registration inside one scope."""

    id: str
    token: str
    registration_id: str
    logical_key: str
    connection_id: str
    scope_id: str
    generation: int
    issued_at: float = field(default_factory=time.time)
    valid: bool = True

    def revoke(self) -> None:
        self.valid = False


Credential = ExecutionCredential


class ControlledScope:
    """The declared connection/transaction boundary for controlled calls.

    A scope mints one :class:`ExecutionCredential` per enrolled registration.
    Guarded cursors created from the scope install the scope context on the
    aiosqlite worker for every raw cursor operation, so lazy ``execute`` /
    ``fetch`` / async-iteration steps are all covered.
    """

    def __init__(
        self,
        service: "ControlledFunctionService",
        conn: Any,
        connection_id: str,
        registrations: Sequence[FunctionRegistration],
        *,
        label: str,
        require_transaction: bool,
    ) -> None:
        self.service = service
        self.id = f"scope-{uuid.uuid4().hex[:12]}"
        self.label = label
        self.conn = conn
        self.connection_id = connection_id
        self.require_transaction = require_transaction
        self.registrations: List[FunctionRegistration] = list(registrations)
        self.credentials: Dict[str, ExecutionCredential] = {}
        self.closed = False
        for registration in self.registrations:
            credential = ExecutionCredential(
                id=f"cred-{uuid.uuid4().hex[:12]}",
                token=secrets.token_hex(16),
                registration_id=registration.id,
                logical_key=registration.logical_key,
                connection_id=registration.connection_id,
                scope_id=self.id,
                generation=registration.generation,
            )
            self.credentials[registration.id] = credential
            service.record.append(
                "credential_issued",
                scope_id=self.id,
                credential_id=credential.id,
                registration_id=registration.id,
                logical_key=registration.logical_key,
                name=registration.name,
                connection_id=registration.connection_id,
                source=registration.source,
                code_ref=registration.code_ref,
                ok=True,
                detail={"label": label, "require_transaction": require_transaction},
            )

    def credential_for(self, registration_id: str) -> Optional[ExecutionCredential]:
        return self.credentials.get(registration_id)

    async def cursor(
        self,
        registrations: Optional[Sequence[FunctionRegistration]] = None,
    ) -> "GuardedCursor":
        regs = list(registrations) if registrations is not None else self.registrations
        return await self.service.guarded_cursor(self.conn, regs, scope=self)

    async def execute(
        self,
        sql: str,
        parameters: Optional[Any] = None,
        *,
        registration: Optional[FunctionRegistration] = None,
    ) -> "GuardedCursor":
        regs = [registration] if registration is not None else self.registrations
        cursor = await self.cursor(regs)
        await cursor.execute(sql, parameters)
        return cursor

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for credential in self.credentials.values():
            credential.revoke()


ExecutionScope = ControlledScope
Scope = ControlledScope


class _CallContext:
    """Per-operation context installed on the worker thread."""

    __slots__ = ("scope",)

    def __init__(self, scope: ControlledScope) -> None:
        self.scope = scope


# ---------------------------------------------------------------------------
# Guarded cursor
# ---------------------------------------------------------------------------


class GuardedCursor:
    """Async cursor proxy that carries the scope credential onto the worker.

    Every operation (``execute``, ``executemany`` and each ``fetch*`` call)
    is queued to the aiosqlite connection worker with the scope context
    installed around the raw sqlite3 cursor call.  This matters for lazy
    cursors whose UDF evaluation may happen during a later fetch step rather
    than during ``execute``.
    """

    def __init__(
        self,
        service: "ControlledFunctionService",
        conn: Any,
        raw_cursor: sqlite3.Cursor,
        scope: ControlledScope,
        *,
        owns_scope: bool = False,
    ) -> None:
        self._service = service
        self._conn = conn
        self._raw = raw_cursor
        self._scope = scope
        self._context = _CallContext(scope)
        self._owns_scope = owns_scope
        self._closed = False
        self.iter_chunk_size = int(getattr(conn, "_iter_chunk_size", 64) or 64)

    @property
    def scope(self) -> ControlledScope:
        return self._scope

    @property
    def raw_cursor(self) -> sqlite3.Cursor:
        return self._raw

    async def _run(self, method_name: str, *args: Any) -> Any:
        if self._closed:
            raise ControlledFunctionError(
                "guarded cursor is closed",
                registration_id=None,
                details={"scope_id": self._scope.id},
            )
        method = getattr(self._raw, method_name)
        return await self._conn._execute(
            self._service._worker_invoke,
            method,
            self._context,
            *args,
        )

    async def execute(
        self, sql: str, parameters: Optional[Any] = None
    ) -> "GuardedCursor":
        if parameters is None:
            parameters = []
        await self._run("execute", sql, parameters)
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "GuardedCursor":
        await self._run("executemany", sql, parameters)
        return self

    async def executescript(self, sql_script: str) -> "GuardedCursor":
        await self._run("executescript", sql_script)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        return await self._run("fetchone")

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        if size is None:
            return await self._run("fetchmany")
        return await self._run("fetchmany", size)

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        return await self._run("fetchall")

    async def close(self) -> None:
        if self._closed:
            return
        try:
            await self._run("close")
        finally:
            self._closed = True
            if self._owns_scope:
                self._scope.close()

    @property
    def rowcount(self) -> int:
        return self._raw.rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        return self._raw.lastrowid

    @property
    def arraysize(self) -> int:
        return self._raw.arraysize

    @arraysize.setter
    def arraysize(self, value: int) -> None:
        self._raw.arraysize = value

    @property
    def description(self) -> Any:
        return self._raw.description

    @property
    def connection(self) -> sqlite3.Connection:
        return self._raw.connection

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        return self._chunked()

    async def _chunked(self) -> AsyncIterator[sqlite3.Row]:
        while True:
            rows = await self.fetchmany(self.iter_chunk_size)
            if not rows:
                return
            for row in rows:
                yield row

    async def __aenter__(self) -> "GuardedCursor":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


ControlledCursor = GuardedCursor

# ---------------------------------------------------------------------------
# Service coordinator
# ---------------------------------------------------------------------------


class ControlledFunctionService:
    """Coordinate registration identity, scopes, credentials and cursors.

    One service may coordinate any number of :class:`aiosqlite.Connection`
    objects; the shared :class:`WorkRecord` correlates same-named functions
    registered on different temporary connections.
    """

    def __init__(self, record: Optional[WorkRecord] = None) -> None:
        self.record = record or WorkRecord()
        self._local = threading.local()
        self._connection_seq = 0
        self._registration_seq = 0
        self._active: Dict[Tuple[str, str, int], str] = {}
        self._registrations_by_id: Dict[str, FunctionRegistration] = {}

    # -- connection identity ------------------------------------------------

    def connection_id(self, conn: Any) -> str:
        """Return the stable identity stamped on an aiosqlite connection proxy."""
        existing = getattr(conn, "_controlled_udf_connection_id", None)
        if existing:
            return str(existing)
        self._connection_seq += 1
        connection_id = f"conn-{self._connection_seq:03d}-{uuid.uuid4().hex[:8]}"
        try:
            conn._controlled_udf_connection_id = connection_id
        except Exception:
            pass
        return connection_id

    def _connection_open(self, conn: Any) -> bool:
        return (
            bool(getattr(conn, "_running", True))
            and getattr(conn, "_connection", None) is not None
        )

    # -- registration --------------------------------------------------------

    async def register(
        self,
        conn: Any,
        name: str,
        func: Callable[..., Any],
        *,
        num_params: Optional[int] = None,
        source: Optional[str] = None,
        code_id: Optional[str] = None,
        key: Optional[str] = None,
        deterministic: bool = False,
        generation: int = 1,
        previous_id: Optional[str] = None,
        note: Optional[str] = None,
    ) -> FunctionRegistration:
        """Register a controlled UDF on one aiosqlite connection.

        The SQLite callback installed on the worker is a guarding wrapper;
        the business callable is only invoked after a valid credential context
        authorizes the registration.
        """
        if not callable(func):
            raise ControlledFunctionError("registered UDF must be callable")
        if not name or not isinstance(name, str):
            raise ControlledFunctionError(
                "registered UDF name must be a non-empty string"
            )
        if not self._connection_open(conn):
            raise RegistrationBindingError("cannot register on a closed connection")

        arity = num_params if num_params is not None else infer_arity(func)
        code_ref = code_id or (
            f"{getattr(func, '__module__', '?')}."
            f"{getattr(func, '__qualname__', getattr(func, '__name__', 'callable'))}"
        )
        authority = source or f"local:{code_ref}"
        logical_key = key or f"{name}@{authority}"
        connection_id = self.connection_id(conn)

        self._registration_seq += 1
        registration_id = f"reg-{self._registration_seq:03d}-{uuid.uuid4().hex[:8]}"

        registration = FunctionRegistration(
            id=registration_id,
            logical_key=logical_key,
            name=name,
            num_params=arity,
            func=func,
            code_ref=code_ref,
            source=authority,
            connection=conn,
            connection_id=connection_id,
            deterministic=deterministic,
            generation=generation,
            previous_id=previous_id,
        )

        self._registrations_by_id[registration_id] = registration

        wrapper = self._make_wrapper(registration)
        await conn.create_function(
            name,
            arity,
            wrapper,
            deterministic=deterministic,
        )

        slot = (connection_id, name, arity)
        previous_active = self._active.get(slot)
        if previous_active and previous_active != registration_id:
            previous = self._find_registration(previous_active)
            if previous is not None and previous.state == "active":
                previous.state = "superseded"
                self.record.append(
                    "registration_superseded",
                    registration_id=previous.id,
                    logical_key=previous.logical_key,
                    name=name,
                    connection_id=connection_id,
                    source=previous.source,
                    code_ref=previous.code_ref,
                    detail={"superseded_by": registration_id},
                )
        self._active[slot] = registration_id

        entry = self.record.append(
            "registered",
            registration_id=registration.id,
            logical_key=logical_key,
            name=name,
            connection_id=connection_id,
            source=authority,
            code_ref=code_ref,
            ok=True,
            detail={
                "num_params": arity,
                "deterministic": deterministic,
                "generation": generation,
                "previous_registration_id": previous_id,
                "note": note,
            },
        )
        registration.created_seq = entry.seq
        return registration

    def _find_registration(
        self, registration_id: str
    ) -> Optional[FunctionRegistration]:
        return self._registrations_by_id.get(registration_id)

    def _make_wrapper(self, registration: FunctionRegistration) -> Callable[..., Any]:
        service = self

        def controlled_udf(*args: Any) -> Any:
            return service._dispatch(registration, args)

        controlled_udf.__name__ = f"controlled_{registration.name}"
        controlled_udf.__qualname__ = (
            f"ControlledFunctionService._make_wrapper.<locals>.{registration.name}"
        )
        return controlled_udf

    # -- scope / credential boundaries --------------------------------------

    def _coerce_registrations(
        self,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
    ) -> List[FunctionRegistration]:
        if isinstance(registrations, FunctionRegistration):
            return [registrations]
        return list(registrations)

    def _check_connection(self, conn: Any, regs: Sequence[FunctionRegistration]) -> str:
        connection_id = self.connection_id(conn)
        if not self._connection_open(conn):
            raise RegistrationBindingError(
                "controlled scope requires an open aiosqlite connection",
                details={"connection_id": connection_id},
            )
        for registration in regs:
            if registration.connection is not conn:
                raise RegistrationBindingError(
                    f"registration {registration.id} ({registration.name!r}) is bound "
                    f"to another connection ({registration.connection_id}); cannot "
                    f"use it on {connection_id}",
                    registration_id=registration.id,
                    details={
                        "registered_connection_id": registration.connection_id,
                        "requested_connection_id": connection_id,
                    },
                )
            if registration.state not in ("active",):
                raise RegistrationRevokedError(
                    f"registration {registration.id} ({registration.name!r}) is "
                    f"not active (state={registration.state})",
                    registration_id=registration.id,
                )
        return connection_id

    def create_scope(
        self,
        conn: Any,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        *,
        label: str = "scope",
        require_transaction: bool = False,
    ) -> ControlledScope:
        """Create a scope boundary without an async context manager.

        The caller is responsible for closing the scope (or using the
        :meth:`scope` / :meth:`transaction` context managers).
        """
        regs = self._coerce_registrations(registrations)
        connection_id = self._check_connection(conn, regs)
        scope = ControlledScope(
            self,
            conn,
            connection_id,
            regs,
            label=label,
            require_transaction=require_transaction,
        )
        self.record.append(
            "scope_opened",
            scope_id=scope.id,
            connection_id=connection_id,
            ok=True,
            detail={
                "label": label,
                "require_transaction": require_transaction,
                "registrations": [reg.id for reg in regs],
            },
        )
        return scope

    @asynccontextmanager
    async def scope(
        self,
        conn: Any,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        *,
        label: str = "scope",
        require_transaction: bool = False,
    ) -> AsyncIterator[ControlledScope]:
        scope = self.create_scope(
            conn,
            registrations,
            label=label,
            require_transaction=require_transaction,
        )
        try:
            yield scope
        finally:
            scope.close()
            self.record.append(
                "scope_closed",
                scope_id=scope.id,
                connection_id=scope.connection_id,
                ok=True,
                detail={"label": scope.label},
            )

    @asynccontextmanager
    async def transaction(
        self,
        conn: Any,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        *,
        label: str = "transaction",
    ) -> AsyncIterator[ControlledScope]:
        """Scope tied to a SQLite transaction.

        Opens ``BEGIN`` when the connection is not already in a transaction,
        commits on clean exit and rolls back when the body raises.  UDF
        invocations inside the scope additionally prove the raw connection is
        in a transaction when ``require_transaction`` is enforced.
        """
        async with self.scope(
            conn,
            registrations,
            label=label,
            require_transaction=True,
        ) as scope:
            await conn._execute(self._begin_transaction, conn)
            try:
                yield scope
            except BaseException:
                try:
                    await conn.rollback()
                except Exception:
                    pass
                raise
            else:
                await conn.commit()

    def _begin_transaction(self, conn: Any) -> None:
        raw = getattr(conn, "_connection", None)
        if raw is not None and not raw.in_transaction:
            raw.execute("BEGIN")

    async def guarded_cursor(
        self,
        conn: Any,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        *,
        scope: Optional[ControlledScope] = None,
    ) -> GuardedCursor:
        regs = self._coerce_registrations(registrations)
        if scope is None:
            scope = self.create_scope(conn, regs, label="ad-hoc-cursor")
            owns_scope = True
        else:
            self._check_connection(conn, regs)
            owns_scope = False
        if not self._connection_open(conn):
            raise RegistrationBindingError(
                "cannot create cursor on a closed connection"
            )
        raw_cursor = await conn._execute(conn._conn.cursor)
        return GuardedCursor(self, conn, raw_cursor, scope, owns_scope=owns_scope)

    async def execute(
        self,
        conn: Any,
        registration: FunctionRegistration,
        sql: str,
        parameters: Optional[Any] = None,
        *,
        scope: Optional[ControlledScope] = None,
    ) -> GuardedCursor:
        """Create a guarded cursor, execute ``sql`` and return it for fetching."""
        cursor = await self.guarded_cursor(conn, [registration], scope=scope)
        await cursor.execute(sql, parameters)
        return cursor

    async def withdraw(
        self, registration: FunctionRegistration, *, reason: str = "security_review"
    ) -> WorkEntry:
        """Withdraw a registration identity and its execution credentials.

        The guarding SQLite callback remains installed as a tombstone: later
        invocations are rejected with :class:`RegistrationRevokedError` and
        recorded, and the underlying business callable never runs again.
        """
        registration.state = "withdrawn"
        registration.withdrawn_at = time.time()
        entry = self.record.append(
            "withdrawn",
            registration_id=registration.id,
            logical_key=registration.logical_key,
            name=registration.name,
            connection_id=registration.connection_id,
            source=registration.source,
            code_ref=registration.code_ref,
            ok=True,
            reason=reason,
            detail={"generation": registration.generation},
        )
        slot = (registration.connection_id, registration.name, registration.num_params)
        if self._active.get(slot) == registration.id:
            self._active.pop(slot, None)
        # Order a worker barrier so withdrawals are ordered after any queued
        # cursor work on the registration's connection.
        conn = registration.connection
        if self._connection_open(conn):
            try:
                await conn._execute(lambda: None)
            except Exception:
                pass
        return entry

    # -- worker-side dispatch and error translation -------------------------

    def _worker_invoke(
        self, raw_method: Callable[..., Any], context: _CallContext, *args: Any
    ) -> Any:
        """Run one raw cursor operation on the worker with the credential context."""
        self._local.context = context
        pending: List[BaseException] = []
        self._local.pending = pending
        operational_error: Optional[sqlite3.OperationalError] = None
        try:
            return raw_method(*args)
        except sqlite3.OperationalError as exc:
            operational_error = exc
        finally:
            self._local.context = None
            self._local.pending = []

        if operational_error is not None:
            if pending and isinstance(pending[-1], ControlledUDFError):
                # Re-raise the captured controlled error outside the except
                # block so its own cause chain (e.g. the original business
                # exception) is preserved.
                raise pending[-1]
            raise operational_error

    def _deny(
        self,
        registration: FunctionRegistration,
        error: ControlledUDFError,
        *,
        reason: str,
        scope: Optional[ControlledScope] = None,
        credential: Optional[ExecutionCredential] = None,
    ) -> None:
        registration.denial_count += 1
        entry = self.record.append(
            "invocation_denied",
            registration_id=registration.id,
            logical_key=registration.logical_key,
            name=registration.name,
            connection_id=registration.connection_id,
            scope_id=getattr(scope, "id", None),
            credential_id=getattr(credential, "id", None),
            source=registration.source,
            code_ref=registration.code_ref,
            ok=False,
            reason=reason,
            error_type=type(error).__name__,
            error_message=str(error),
        )
        error.record_seq = entry.seq
        pending = getattr(self._local, "pending", None)
        if pending is not None:
            pending.append(error)

    def _dispatch(
        self, registration: FunctionRegistration, args: Tuple[Any, ...]
    ) -> Any:
        """Invoke a controlled UDF on the aiosqlite worker thread."""
        if registration.state == "withdrawn":
            error = RegistrationRevokedError(
                f"controlled function {registration.name!r} "
                f"({registration.id}) has been withdrawn",
                registration_id=registration.id,
            )
            self._deny(registration, error, reason="registration_withdrawn")
            raise error
        if registration.state != "active":
            error = RegistrationBindingError(
                f"controlled function {registration.name!r} ({registration.id}) "
                f"is no longer active (state={registration.state})",
                registration_id=registration.id,
            )
            self._deny(registration, error, reason=f"registration_{registration.state}")
            raise error

        context = getattr(self._local, "context", None)
        if context is None:
            error = FunctionAuthorizationDenied(
                f"controlled function {registration.name!r} ({registration.id}) "
                "was invoked without an execution credential; use a guarded "
                "scope/cursor",
                registration_id=registration.id,
            )
            self._deny(registration, error, reason="no_execution_credential")
            raise error

        scope = context.scope
        credential = (
            scope.credentials.get(registration.id) if scope is not None else None
        )

        if scope is None or scope.closed:
            reason = "scope_closed" if scope is not None else "missing_scope"
            error = FunctionAuthorizationDenied(
                f"controlled function {registration.name!r} ({registration.id}) "
                "is outside its declared scope boundary",
                registration_id=registration.id,
                details={"scope_id": getattr(scope, "id", None)},
            )
            self._deny(
                registration,
                error,
                reason=reason,
                scope=scope,
                credential=credential,
            )
            raise error

        if credential is None or not credential.valid:
            reason = (
                "credential_revoked"
                if credential is not None
                else "credential_mismatch"
            )
            error = FunctionAuthorizationDenied(
                f"no valid execution credential for registration "
                f"{registration.id} in scope {scope.id}",
                registration_id=registration.id,
                details={"scope_id": scope.id},
            )
            self._deny(
                registration,
                error,
                reason=reason,
                scope=scope,
                credential=credential,
            )
            raise error

        if (
            credential.connection_id != registration.connection_id
            or scope.connection_id != registration.connection_id
        ):
            error = RegistrationBindingError(
                f"credential/scope connection does not match registration "
                f"{registration.id}",
                registration_id=registration.id,
                details={
                    "registration_connection_id": registration.connection_id,
                    "scope_connection_id": scope.connection_id,
                },
            )
            self._deny(
                registration,
                error,
                reason="connection_mismatch",
                scope=scope,
                credential=credential,
            )
            raise error

        if scope.require_transaction:
            raw_connection = getattr(registration.connection, "_connection", None)
            if raw_connection is None or not raw_connection.in_transaction:
                error = FunctionAuthorizationDenied(
                    f"controlled function {registration.name!r} must run inside "
                    "its declared transaction scope",
                    registration_id=registration.id,
                    details={"scope_id": scope.id},
                )
                self._deny(
                    registration,
                    error,
                    reason="transaction_inactive",
                    scope=scope,
                    credential=credential,
                )
                raise error

        registration.call_count += 1
        try:
            result = registration.func(*args)
        except Exception as exc:  # captured; translated at the cursor boundary
            registration.error_count += 1
            controlled = ControlledFunctionInvocationError(
                f"synchronous UDF {registration.name!r} ({registration.id}) "
                f"raised {type(exc).__name__}: {exc}",
                original=exc,
                registration_id=registration.id,
                details={"code_ref": registration.code_ref},
            )
            entry = self.record.append(
                "function_error",
                registration_id=registration.id,
                logical_key=registration.logical_key,
                name=registration.name,
                connection_id=registration.connection_id,
                scope_id=scope.id,
                credential_id=credential.id,
                source=registration.source,
                code_ref=registration.code_ref,
                ok=False,
                error_type=type(exc).__name__,
                error_message=str(exc),
                reason="business_exception",
            )
            controlled.record_seq = entry.seq
            registration.last_error = exc
            pending = getattr(self._local, "pending", None)
            if pending is not None:
                pending.append(controlled)
            raise controlled from exc

        self.record.append(
            "invocation_allowed",
            registration_id=registration.id,
            logical_key=registration.logical_key,
            name=registration.name,
            connection_id=registration.connection_id,
            scope_id=scope.id,
            credential_id=credential.id,
            source=registration.source,
            code_ref=registration.code_ref,
            ok=True,
            detail={"arg_count": len(args)},
        )
        return result


ControlledUDFRegistry = ControlledFunctionService


# ---------------------------------------------------------------------------
# Optional connection facade with reopen / re-registration
# ---------------------------------------------------------------------------


class ControlledConnection:
    """Convenience facade binding one aiosqlite connection to a service.

    It keeps the logical registrations declared on the connection and can
    reopen the same database (or ``:memory:``/path) and re-register every
    still-active controlled function with a fresh registration identity and
    a ``previous_id`` link to the prior generation.
    """

    def __init__(
        self,
        service: ControlledFunctionService,
        database: Any,
        *,
        iter_chunk_size: int = 64,
        **connect_kwargs: Any,
    ) -> None:
        self.service = service
        self.database = database
        self.iter_chunk_size = iter_chunk_size
        self.connect_kwargs = connect_kwargs
        self.conn: Any = None
        self._logical: Dict[str, FunctionRegistration] = {}

    async def connect(self) -> "ControlledConnection":
        from .core import connect as aiosqlite_connect

        self.conn = aiosqlite_connect(
            self.database,
            iter_chunk_size=self.iter_chunk_size,
            **self.connect_kwargs,
        )
        await self.conn
        return self

    async def __aenter__(self) -> "ControlledConnection":
        return await self.connect()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def close(self) -> None:
        connection_id = (
            self.service.connection_id(self.conn) if self.conn is not None else None
        )
        if self.conn is not None:
            await self.conn.close()
            self.conn = None
        for registration in self._logical.values():
            if registration.state == "active":
                registration.state = "closed"
        self.service.record.append(
            "connection_closed",
            connection_id=connection_id,
            ok=True,
            detail={"database": str(self.database)},
        )

    async def register(
        self,
        name: str,
        func: Callable[..., Any],
        **kwargs: Any,
    ) -> FunctionRegistration:
        if self.conn is None:
            raise RegistrationBindingError("ControlledConnection is not connected")
        registration = await self.service.register(
            self.conn,
            name,
            func,
            **kwargs,
        )
        self._logical[registration.logical_key] = registration
        return registration

    def scope(
        self,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        **kwargs: Any,
    ) -> Any:
        if self.conn is None:
            raise RegistrationBindingError("ControlledConnection is not connected")
        return self.service.scope(self.conn, registrations, **kwargs)

    def transaction(
        self,
        registrations: Union[FunctionRegistration, Sequence[FunctionRegistration]],
        **kwargs: Any,
    ) -> Any:
        if self.conn is None:
            raise RegistrationBindingError("ControlledConnection is not connected")
        return self.service.transaction(self.conn, registrations, **kwargs)

    async def execute(
        self,
        registration: FunctionRegistration,
        sql: str,
        parameters: Optional[Any] = None,
    ) -> GuardedCursor:
        if self.conn is None:
            raise RegistrationBindingError("ControlledConnection is not connected")
        return await self.service.execute(self.conn, registration, sql, parameters)

    async def reopen(self) -> List[FunctionRegistration]:
        """Close and reconnect, then re-register active logical functions."""
        previous = list(self._logical.values())
        await self.close()
        await self.connect()
        reregistered: List[FunctionRegistration] = []
        for old in previous:
            if old.state == "withdrawn":
                continue
            new_registration = await self.service.register(
                self.conn,
                old.name,
                old.func,
                source=old.source,
                code_id=old.code_ref,
                key=old.logical_key,
                deterministic=old.deterministic,
                generation=old.generation + 1,
                previous_id=old.id,
            )
            self._logical[new_registration.logical_key] = new_registration
            reregistered.append(new_registration)
        self.service.record.append(
            "connection_reopened",
            connection_id=self.service.connection_id(self.conn),
            ok=True,
            detail={
                "database": str(self.database),
                "reregistered": [reg.id for reg in reregistered],
            },
        )
        return reregistered


# Conventional aliases for the same controlled-UDF surface.
WorkLog = WorkRecord
Ledger = WorkRecord
ControlledUDF = FunctionRegistration
UDFRegistration = FunctionRegistration
ExecutionGrant = ExecutionCredential
Grant = ExecutionCredential
GuardedAsyncCursor = GuardedCursor
ControlledUDFManager = ControlledFunctionService
ControlledUDFService = ControlledFunctionService
UDFGuard = ControlledFunctionService
SecureUDFRegistry = ControlledFunctionService
