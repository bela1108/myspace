# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Restricted-database leases for aiosqlite connections.

A single connection normally talks to the public database (for example an
index of public records).  When a restricted workflow such as complaint
review needs sensitive data, a :class:`RestrictedLease` briefly attaches
the restricted database with ``ATTACH DATABASE`` under a private mount name.

The worker thread drains the transaction queue in FIFO order, so reads that
were already queued when the holding coroutine was cancelled still run to
completion on the worker.  A lease therefore performs its teardown as a
single worker job queued after every earlier operation: close all lease
cursors, ``DETACH`` the mount, and verify the schema is gone.  Lease cursors
are invalidated on the event loop as soon as release starts, and a connection
whose teardown reports failure is quarantined by :class:`LeasePool` instead of
being returned to the available set.
"""

from __future__ import annotations

import asyncio
import logging
import re
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional, Union

from .context import contextmanager as result_contextmanager
from .cursor import Cursor

if TYPE_CHECKING:
    from .core import Connection

LOG = logging.getLogger("aiosqlite.lease")

__all__ = [
    "LeaseError",
    "LeaseClosedError",
    "LeaseCleanupError",
    "LeasePoolError",
    "RestrictedLease",
    "Lease",
    "DatabaseLease",
    "RestrictedDatabaseLease",
    "LeasePool",
    "ConnectionPool",
    "LeaseManager",
    "Pool",
    "RestrictedLeasePool",
    "WorkerGate",
    "restricted_lease",
    "lease",
]

_MOUNT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

ConnectionFactory = Callable[[], Any]


class LeaseError(Exception):
    """Base class for restricted-lease failures."""


class LeaseClosedError(LeaseError):
    """Raised when a lease cursor or result is used after the lease ended."""


class LeaseCleanupError(LeaseError):
    """Raised when lease teardown could not fully detach or invalidate."""

    def __init__(
        self,
        message: str,
        *,
        mount: Optional[str] = None,
        errors: Optional[list[str]] = None,
    ) -> None:
        super().__init__(message)
        self.mount = mount
        self.errors: list[str] = list(errors or [])


class LeasePoolError(LeaseError):
    """Raised for invalid :class:`LeasePool` usage."""


def quote_mount(mount: str) -> str:
    """Validate a SQLite schema/mount name and quote it as an identifier."""
    if not isinstance(mount, str) or not _MOUNT_RE.match(mount):
        raise LeaseError(f"invalid SQLite attach mount name: {mount!r}")
    return '"' + mount.replace('"', '""') + '"'


def _quote_sql_string(value: Union[str, Path]) -> str:
    text = str(value)
    return "'" + text.replace("'", "''") + "'"


class WorkerGate:
    """A synchronization point executed inside the aiosqlite worker thread.

    Queue :meth:`job` on a connection's transaction queue (for example with
    ``conn._tx.put_nowait((None, gate.job))``) and the worker will park on the
    gate after reaching it.  The test coroutine can wait for
    :attr:`entered`, cancel the lease holder, and then call :meth:`open` to
    let the queued late reads and lease teardown drain in order.
    """

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self.entered = threading.Event()
        self.proceed = threading.Event()
        self.finished = threading.Event()

    def job(self) -> None:
        """Worker-thread job that parks until :meth:`open` is called."""
        self.entered.set()
        try:
            self.proceed.wait(self.timeout)
        finally:
            self.finished.set()

    def open(self) -> None:
        """Release the worker gate."""
        self.proceed.set()

    async def wait_entered(self, timeout: Optional[float] = None) -> bool:
        """Wait until the worker has reached the gate; return False on timeout."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + (timeout if timeout is not None else self.timeout)
        while not self.entered.is_set():
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.01)
        return True

    async def wait_finished(self, timeout: Optional[float] = None) -> bool:
        """Wait until the gated worker job has returned."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + (timeout if timeout is not None else self.timeout)
        while not self.finished.is_set():
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.01)
        return True


class RestrictedLease:
    """A short-lived ``ATTACH`` lease for one restricted SQLite database.

    Instances are normally created through :meth:`LeasePool.lease` or
    :meth:`aiosqlite.Connection.lease` and used as async context managers::

        async with pool.lease("/data/review.db", mount="review") as lease:
            cursor = await lease.execute(
                "SELECT id, note FROM review.complaints"
            )
            rows = await cursor.fetchall()

    The lease tracks every cursor it creates.  On release all tracked cursor
    proxies are immediately invalidated, a single ordered worker job closes
    their raw cursors, detaches the mount and verifies removal, and the
    connection reports ``healthy=False`` if any step fails.
    """

    def __init__(
        self,
        connection: "Connection",
        restricted_database: Union[str, Path],
        *,
        mount: Optional[str] = None,
        name: Optional[str] = None,
        alias: Optional[str] = None,
        schema: Optional[str] = None,
        mount_name: Optional[str] = None,
    ) -> None:
        self._connection = connection
        self._restricted_path = Path(restricted_database)
        self._mount = mount or name or alias or schema or mount_name or "review"
        self._mount_ident = quote_mount(self._mount)

        self._cursors: list[Cursor] = []
        self._lock: Optional[asyncio.Lock] = None

        self._active = False
        self._attached = False
        self._released = False
        self.healthy = True
        self.cleanup_error: Optional[LeaseCleanupError] = None
        self.teardown_report: Optional[dict[str, Any]] = None

    @property
    def connection(self) -> "Connection":
        """The underlying aiosqlite connection."""
        return self._connection

    @property
    def mount(self) -> str:
        """The SQLite schema/mount name used for the restricted database."""
        return self._mount

    @property
    def mount_name(self) -> str:
        """Alias for :attr:`mount`."""
        return self._mount

    @property
    def database(self) -> Path:
        """Path of the restricted database attached by this lease."""
        return self._restricted_path

    @property
    def active(self) -> bool:
        """Whether the lease is currently held."""
        return self._active and not self._released

    @property
    def attached(self) -> bool:
        """Whether the mount is currently attached (best-effort cached state)."""
        return self._attached

    @property
    def cursors(self) -> tuple[Cursor, ...]:
        """Cursor proxies created through this lease."""
        return tuple(self._cursors)

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _track(self, cursor: Cursor) -> Cursor:
        self._cursors.append(cursor)
        return cursor

    def _attach_job(self) -> None:
        raw_connection = self._connection._connection
        assert raw_connection is not None  # noqa: S101
        location = _quote_sql_string(self._restricted_path)
        raw_connection.execute(f"ATTACH DATABASE {location} AS {self._mount_ident}")

    def _teardown_job(self) -> dict[str, Any]:
        """Run on the worker after every earlier queued operation.

        Closes lease cursors, detaches the mount, and verifies the schema is
        gone.  Returns a structured report instead of raising so the async
        side can decide whether the connection is safe to recycle.
        """
        report: dict[str, Any] = {
            "cursor_errors": [],
            "detach_error": None,
            "mount_present": False,
        }

        for cursor in list(self._cursors):
            raw_cursor = getattr(cursor, "_cursor", None)
            if raw_cursor is None:
                continue
            try:
                raw_cursor.close()
            except BaseException as exc:  # noqa: B036
                report["cursor_errors"].append(
                    f"close cursor {type(exc).__name__}: {exc}"
                )

        raw_connection = self._connection._connection
        if raw_connection is not None:
            try:
                raw_connection.execute(f"DETACH DATABASE {self._mount_ident}")
            except BaseException as exc:  # noqa: B036
                report["detach_error"] = f"{type(exc).__name__}: {exc}"

            try:
                rows = raw_connection.execute("PRAGMA database_list").fetchall()
                report["mount_present"] = any(row[1] == self._mount for row in rows)
            except BaseException as exc:  # noqa: B036
                report["cursor_errors"].append(
                    f"pragma database_list {type(exc).__name__}: {exc}"
                )

        return report

    async def attach(self) -> "RestrictedLease":
        """Attach the restricted database.  Called automatically on entry."""
        if self._released:
            raise LeaseClosedError(f"lease for mount {self._mount!r} has already ended")
        if not self._attached:
            await self._connection._execute(self._attach_job)
            self._attached = True
            self._active = True
        return self

    @result_contextmanager
    async def cursor(self) -> Cursor:
        """Create a tracked cursor bound to this lease."""
        if not self.active:
            raise LeaseClosedError(f"lease for mount {self._mount!r} is not active")
        raw_cursor = await self._connection._execute(self._connection._conn.cursor)
        return self._track(Cursor(self._connection, raw_cursor))

    @result_contextmanager
    async def execute(
        self,
        sql: str,
        parameters: Optional[Any] = None,
    ) -> Cursor:
        """Execute ``sql`` on a new lease-tracked cursor and return it."""
        if not self.active:
            raise LeaseClosedError(f"lease for mount {self._mount!r} is not active")
        if parameters is None:
            parameters = []
        raw_cursor = await self._connection._execute(
            self._connection._conn.execute, sql, parameters
        )
        return self._track(Cursor(self._connection, raw_cursor))

    @result_contextmanager
    async def executemany(self, sql: str, parameters: Any) -> Cursor:
        """Execute ``sql`` against every parameter sequence."""
        if not self.active:
            raise LeaseClosedError(f"lease for mount {self._mount!r} is not active")
        raw_cursor = await self._connection._execute(
            self._connection._conn.executemany, sql, parameters
        )
        return self._track(Cursor(self._connection, raw_cursor))

    async def fetchall(self, sql: str, parameters: Optional[Any] = None) -> list[Any]:
        """Convenience helper: execute and fetch all rows in one round trip."""
        cursor = await self.execute(sql, parameters)
        return list(await cursor.fetchall())

    async def database_list(self) -> list[tuple[Any, ...]]:
        """Return ``PRAGMA database_list`` rows from the worker connection."""

        def _list() -> list[tuple[Any, ...]]:
            raw = self._connection._connection
            assert raw is not None  # noqa: S101
            return list(raw.execute("PRAGMA database_list").fetchall())

        return await self._connection._execute(_list)

    async def release(self) -> None:
        """End the lease: invalidate cursors, detach, and verify cleanup.

        Idempotent and safe to call from an ``__aexit__`` chain while the
        holding task is being cancelled.  Any teardown problem is recorded in
        :attr:`cleanup_error` and raised as :class:`LeaseCleanupError`.
        """
        async with self._get_lock():
            if self._released:
                if self.cleanup_error is not None:
                    raise self.cleanup_error
                return

            self._active = False
            invalidation = LeaseClosedError(
                f"restricted lease for mount {self._mount!r} has ended; "
                "its cursors and results are invalid"
            )
            for cursor in list(self._cursors):
                cursor._mark_invalid(invalidation)

            self._released = True
            report = await self._connection._execute(self._teardown_job)
            self.teardown_report = report
            self._attached = False

            problems: list[str] = list(report.get("cursor_errors", []))
            if report.get("detach_error"):
                problems.append(str(report["detach_error"]))
            if report.get("mount_present"):
                problems.append(f"mount {self._mount!r} is still attached after DETACH")

            if problems:
                self.healthy = False
                self.cleanup_error = LeaseCleanupError(
                    f"restricted lease {self._mount!r} cleanup failed",
                    mount=self._mount,
                    errors=problems,
                )
                LOG.warning("lease %r cleanup problems: %s", self._mount, problems)
                raise self.cleanup_error

            self.healthy = True
            self.cleanup_error = None

    async def close(self) -> None:
        """Alias for :meth:`release`."""
        await self.release()

    async def aclose(self) -> None:
        """Alias for :meth:`release`."""
        await self.release()

    async def __aenter__(self) -> "RestrictedLease":
        await self.attach()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        try:
            await self.release()
        except LeaseCleanupError:
            if exc_type is None:
                raise
            # Preserve the original exception/cancellation that unwound the
            # lease; the pool reads cleanup_error to quarantine the conn.
            LOG.exception(
                "lease %r cleanup failed while unwinding %r",
                self._mount,
                exc_type,
            )
        return False


Lease = RestrictedLease
DatabaseLease = RestrictedLease
RestrictedDatabaseLease = RestrictedLease


class LeasePool:
    """Small reusable set of aiosqlite connections for public/lease work.

    Connections idle for ordinary public queries live in :attr:`available`.
    :meth:`lease` acquires one connection, attaches the restricted database
    for the duration of the context, and returns the connection to the
    available set only when lease cleanup reported success.  A connection
    with failed cleanup is closed and dropped, so it can never serve another
    caller with a stale restricted mount.
    """

    def __init__(
        self,
        database: Optional[Union[str, Path]] = None,
        *,
        factory: Optional[ConnectionFactory] = None,
        connect_kwargs: Optional[dict[str, Any]] = None,
        max_size: int = 1,
        mount: str = "review",
        lease_cls: Optional[type[RestrictedLease]] = None,
    ) -> None:
        if factory is None:
            if database is None:
                raise LeasePoolError(
                    "LeasePool requires a database path or a connection factory"
                )

            def factory() -> Any:
                from .core import connect

                return connect(database, **(connect_kwargs or {}))

        self._factory = factory
        self.max_size = max_size
        self.default_mount = mount
        self._lease_cls: type[RestrictedLease] = lease_cls or RestrictedLease

        self._available: set[Connection] = set()
        self._all: set[Connection] = set()
        self._lock: Optional[asyncio.Lock] = None
        self._closed = False

    @property
    def available(self) -> frozenset["Connection"]:
        """Connections currently idle and safe to reuse."""
        return frozenset(self._available)

    @property
    def available_count(self) -> int:
        return len(self._available)

    @property
    def size(self) -> int:
        """Number of connections ever created and still tracked."""
        return len(self._all)

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def acquire(self) -> "Connection":
        """Acquire a healthy connection, reusing an idle one when possible."""
        async with self._get_lock():
            while self._available:
                connection = self._available.pop()
                if connection._running and connection._connection is not None:
                    return connection
                self._all.discard(connection)

            if self._closed:
                raise LeasePoolError("lease pool is closed")

            connection = self._factory()
            if asyncio.iscoroutine(connection):
                connection = await connection
            await connection
            self._all.add(connection)
            return connection

    async def _close_connection(self, connection: "Connection") -> None:
        try:
            await connection.close()
        except Exception:  # noqa: B030
            LOG.exception("failed to close pooled connection")
            try:
                connection.stop()
            except Exception:  # noqa: B007
                pass

    async def release(self, connection: "Connection", *, healthy: bool = True) -> None:
        """Return a connection to the available set or quarantine it."""
        should_close = False
        async with self._get_lock():
            self._available.discard(connection)
            if (
                healthy
                and not self._closed
                and connection._running
                and connection._connection is not None
            ):
                self._available.add(connection)
            else:
                self._all.discard(connection)
                should_close = True

        if should_close:
            await self._close_connection(connection)

    @asynccontextmanager
    async def connection(self) -> Any:
        """Borrow a connection for ordinary public-database work."""
        connection = await self.acquire()
        try:
            yield connection
        finally:
            await self.release(connection, healthy=True)

    @asynccontextmanager
    async def lease(
        self,
        restricted_database: Union[str, Path],
        *,
        mount: Optional[str] = None,
        **lease_kwargs: Any,
    ) -> Any:
        """Borrow a connection and hold a restricted lease on it."""
        connection = await self.acquire()
        lease = self._lease_cls(
            connection,
            restricted_database,
            mount=mount or self.default_mount,
            **lease_kwargs,
        )
        body_error: Optional[BaseException] = None
        try:
            await lease.__aenter__()
            yield lease
        except BaseException as exc:  # noqa: B036
            body_error = exc
            raise
        finally:
            release_ok = True
            try:
                await lease.release()
            except BaseException:  # noqa: B036
                # lease.cleanup_error carries the failure; recycling decides
                # whether the connection may return to the available set.
                release_ok = False
                LOG.debug("lease release raised", exc_info=True)

            healthy = release_ok and lease.healthy and lease.cleanup_error is None
            await self.release(connection, healthy=healthy)

        if body_error is None and lease.cleanup_error is not None:
            raise lease.cleanup_error

    async def get(self) -> "Connection":
        """Alias for :meth:`acquire`."""
        return await self.acquire()

    async def put(self, connection: "Connection", *, healthy: bool = True) -> None:
        """Alias for :meth:`release`."""
        await self.release(connection, healthy=healthy)

    restricted = lease
    review_lease = lease
    attach_lease = lease

    async def close(self) -> None:
        """Close every tracked connection and empty the available set."""
        async with self._get_lock():
            connections = list(self._all)
            self._available.clear()
            self._all.clear()
            self._closed = True

        for connection in connections:
            await self._close_connection(connection)

    async def __aenter__(self) -> "LeasePool":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


ConnectionPool = LeasePool
LeaseManager = LeasePool
Pool = LeasePool
RestrictedLeasePool = LeasePool


@asynccontextmanager
async def restricted_lease(
    source: Any,
    restricted_database: Union[str, Path],
    *,
    mount: str = "review",
    **lease_kwargs: Any,
) -> Any:
    """Context manager accepting either a :class:`LeasePool` or a Connection.

    With a pool the connection is recycled/quarantined by the pool; with a
    bare aiosqlite connection the lease owns only attach/detach semantics.
    """
    if isinstance(source, LeasePool):
        async with source.lease(
            restricted_database, mount=mount, **lease_kwargs
        ) as lease:
            yield lease
        return

    lease = RestrictedLease(source, restricted_database, mount=mount, **lease_kwargs)
    async with lease:
        yield lease


lease = restricted_lease
