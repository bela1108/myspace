# Copyright Amethyst Reese
# Licensed under the MIT license

"""Optional check scopes for transaction, cursor and task ownership.

A forensics-style service typically shares one
:class:`aiosqlite.Connection` -- and therefore its single worker thread --
between many short-lived investigation tasks.  When an investigation task
is cancelled while a cursor still has unconsumed rows, the shared
``sqlite3`` connection can be left with an open statement and an
unfinished transaction.  A later cleanup or investigation then runs inside
the cancelled task's transaction and snapshot.

:class:`Scope` is an opt-in ownership boundary for one investigation (or
cleanup) unit.  Cursors created through the connection while the scope is
active are registered automatically, and the scope finalizes every cursor
and any transaction it still owns when it exits -- including when the
owning task is cancelled.

Finalization is enqueued as a single callable on the connection's worker
thread (close the tracked cursors, then roll back an open transaction)
and awaited as a barrier.  The worker queue is FIFO and the finalizer is
one atomic queue item, so operations queued by a later investigation can
only run after the cancelled scope's transaction and snapshot have been
released.
"""

import asyncio
import contextvars
import logging
import sqlite3
from typing import TYPE_CHECKING, Any, Optional

from .cursor import Cursor

if TYPE_CHECKING:
    from .core import Connection

__all__ = ["Scope", "CheckScope", "check_scope", "current_scope", "register_cursor"]

LOG = logging.getLogger("aiosqlite")

_active_scope: contextvars.ContextVar[Optional["Scope"]] = contextvars.ContextVar(
    "aiosqlite_active_scope", default=None
)


def current_scope() -> Optional["Scope"]:
    """Return the scope active in the current task context, if any."""
    return _active_scope.get()


def register_cursor(cursor: Cursor) -> Cursor:
    """Register a freshly created cursor with the active scope.

    This is the hook used by :class:`aiosqlite.Connection` so that the
    existing direct ``await db.execute(...)`` usage is tracked without any
    change to how queries are issued.
    """
    scope = _active_scope.get()
    if scope is not None:
        scope.register(cursor)
    return cursor


class Scope:
    """Ownership boundary for one investigation or cleanup task.

    Use as an async context manager::

        async with db.check_scope(name="case-42") as scope:
            cursor = await db.execute("SELECT ...")
            ...

    Cursors created through the connection inside the block are tracked
    automatically.  On exit -- normal return or cancellation -- the scope
    closes all tracked cursors and rolls back any transaction that is still
    open, waiting for the worker thread to finish before the context exits.
    """

    def __init__(
        self,
        connection: "Connection",
        *,
        name: Optional[str] = None,
        rollback_on_exit: bool = True,
    ) -> None:
        self._conn = connection
        self._name = name or f"scope-{id(self):016x}"
        self._owner: Optional[asyncio.Task[Any]] = asyncio.current_task()
        self._rollback_on_exit = rollback_on_exit

        self._cursors: list[Cursor] = []
        self._cursor_keys: set[int] = set()
        self._token: Optional[contextvars.Token[Optional["Scope"]]] = None

        self._closed = False
        self._txn_owned = False
        self._report: Optional[dict[str, Any]] = None

        connection._add_scope(self)

    @property
    def name(self) -> str:
        """Human-readable name of the scope, e.g. the investigation id."""
        return self._name

    @property
    def owner(self) -> Optional[asyncio.Task[Any]]:
        """The asyncio task that created and owns this scope."""
        return self._owner

    @property
    def closed(self) -> bool:
        """Whether the scope's finalization barrier has completed."""
        return self._closed

    @property
    def cursors(self) -> tuple[Cursor, ...]:
        """Cursors currently registered with this scope."""
        return tuple(self._cursors)

    @property
    def in_transaction(self) -> bool:
        """Whether the shared connection currently has an open transaction."""
        try:
            return bool(self._conn.in_transaction)
        except ValueError:
            return False

    @property
    def report(self) -> Optional[dict[str, Any]]:
        """Result of the last finalization, or ``None`` before closing."""
        return self._report

    def register(self, cursor: Cursor) -> Cursor:
        """Adopt a cursor as a responsibility of this scope."""
        key = id(cursor)
        if key not in self._cursor_keys:
            self._cursor_keys.add(key)
            self._cursors.append(cursor)
        return cursor

    # Vocabulary aliases used by cleanup-oriented callers.
    track = register
    add_cursor = register

    async def __aenter__(self) -> "Scope":
        self._token = _active_scope.set(self)
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            await self.close()
        finally:
            if self._token is not None:
                _active_scope.reset(self._token)
                self._token = None
            self._conn._discard_scope(self)

    async def begin(self, *, immediate: bool = False) -> None:
        """Start a transaction owned by this scope.

        Prefer this (or explicit ``BEGIN`` via ``execute``) over relying on
        the sqlite3 module's implicit transaction handling, so the scope can
        account for the transaction unambiguously.
        """
        sql = "BEGIN IMMEDIATE" if immediate else "BEGIN"
        await self._conn._execute(self._conn._conn.execute, sql)
        self._txn_owned = True

    async def commit(self) -> None:
        """Commit the connection's transaction and clear scope ownership."""
        await self._conn.commit()
        self._txn_owned = False

    async def rollback(self) -> None:
        """Roll back the connection's transaction and clear scope ownership."""
        await self._conn.rollback()
        self._txn_owned = False

    async def cursor(self) -> Cursor:
        """Create and register a cursor owned by this scope."""
        return self.register(await self._conn.cursor())

    async def execute(self, sql: str, parameters: Optional[Any] = None) -> Cursor:
        """Execute ``sql`` on a cursor registered with this scope."""
        return self.register(await self._conn.execute(sql, parameters))

    async def executemany(self, sql: str, parameters: Any) -> Cursor:
        """Execute ``sql`` against all ``parameters`` on a scoped cursor."""
        return self.register(await self._conn.executemany(sql, parameters))

    async def executescript(self, sql_script: str) -> Cursor:
        """Execute a script on a cursor registered with this scope."""
        return self.register(await self._conn.executescript(sql_script))

    async def close(self) -> dict[str, Any]:
        """Finalize all resources owned by the scope and wait for the barrier.

        Closes every registered cursor on the worker thread and rolls back
        any transaction still open on the shared connection when
        ``rollback_on_exit`` is set (the default).  The operation is a single
        worker queue item, so no other task's call can interleave with the
        cleanup.  Returns a small report describing what was finalized.
        """
        if self._closed:
            return self._report or {}
        self._closed = True

        cursors = list(self._cursors)
        rollback_on_exit = self._rollback_on_exit
        connection = self._conn
        name = self._name

        def finalize_on_worker() -> dict[str, Any]:
            cursors_closed = 0
            errors: list[str] = []

            for proxy in cursors:
                raw_cursor = getattr(proxy, "_cursor", None)
                if raw_cursor is None:
                    continue
                try:
                    raw_cursor.close()
                    cursors_closed += 1
                except sqlite3.Error as exc:
                    errors.append(f"cursor close failed: {exc!r}")

            transaction_open = False
            rolled_back = False
            try:
                raw_connection = connection._connection
                if raw_connection is not None:
                    transaction_open = bool(raw_connection.in_transaction)
                    if rollback_on_exit and transaction_open:
                        raw_connection.rollback()
                        rolled_back = True
            except sqlite3.Error as exc:
                errors.append(f"rollback failed: {exc!r}")

            return {
                "scope": name,
                "cursors_tracked": len(cursors),
                "cursors_closed": cursors_closed,
                "transaction_open": transaction_open,
                "rolled_back": rolled_back,
                "errors": errors,
            }

        try:
            report = await connection._execute(finalize_on_worker)
        except Exception as exc:  # cleanup must not mask the owning task
            report = {
                "scope": self._name,
                "cursors_tracked": len(cursors),
                "cursors_closed": 0,
                "transaction_open": self.in_transaction,
                "rolled_back": False,
                "errors": [f"finalization could not be queued: {exc!r}"],
            }
            LOG.warning("scope %r finalization failed: %r", self._name, exc)

        self._report = report
        self._txn_owned = False

        if report.get("errors"):
            LOG.warning(
                "scope %r finalized with errors: %s", self._name, report["errors"]
            )
        else:
            LOG.debug("scope %r finalized: %s", self._name, report)

        return report

    # Explicit cleanup-program aliases.
    aclose = close
    finalize = close

    def status(self) -> dict[str, Any]:
        """Return a point-in-time description for inspection by the cleanup."""
        owner = self._owner
        owner_name: Optional[str] = None
        if owner is not None:
            get_name = getattr(owner, "get_name", None)
            if callable(get_name):
                owner_name = get_name()
        return {
            "name": self._name,
            "owner": owner_name,
            "closed": self._closed,
            "cursors": len(self._cursors),
            "in_transaction": self.in_transaction,
            "report": self._report,
        }

    def __repr__(self) -> str:
        return (
            f"<Scope name={self._name!r} closed={self._closed} "
            f"cursors={len(self._cursors)} in_transaction={self.in_transaction}>"
        )


# Descriptive alias matching the "check scope" vocabulary of the feature.
CheckScope = Scope


def check_scope(
    connection: "Connection",
    *,
    name: Optional[str] = None,
    rollback_on_exit: bool = True,
) -> Scope:
    """Create an optional :class:`Scope` for ``connection``.

    This is the module-level counterpart of
    :meth:`aiosqlite.Connection.check_scope` and can be used as::

        async with aiosqlite.check_scope(db, name="case-42") as scope:
            ...
    """
    return Scope(connection, name=name, rollback_on_exit=rollback_on_exit)
