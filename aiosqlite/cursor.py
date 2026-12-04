# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
from collections.abc import AsyncIterator, Iterable
from collections import deque
from threading import Lock
from typing import Any, Callable, Optional, Protocol, TYPE_CHECKING


class OperationToken(Protocol):
    """State checked by the connection worker before running a queued fetch."""

    @property
    def cancelled(self) -> bool: ...

    @property
    def error_message(self) -> str: ...


if TYPE_CHECKING:
    from .core import Connection


class CursorOperation:
    """Ownership state for one fetch operation published to the worker thread."""

    def __init__(self, cursor: "Cursor") -> None:
        self._cursor = cursor
        self._lock = Lock()
        self._cancelled = False
        self._closed = False

    @property
    def cancelled(self) -> bool:
        with self._cursor._lock, self._lock:
            cancelled = (
                self._cancelled
                or self._closed
                or self._cursor._cancelled
                or self._cursor._closed
            )
            if cancelled:
                try:
                    self._cursor._pending_operations.remove(self)
                except ValueError:
                    pass
            return cancelled

    @property
    def error_message(self) -> str:
        with self._cursor._lock, self._lock:
            if self._closed or self._cursor._closed:
                return "Cursor closed"
            return "Cursor cancelled"

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def check_state(self) -> None:
        with self._lock:
            if self._cancelled:
                raise sqlite3.ProgrammingError("Cursor cancelled")
            if self._closed:
                raise sqlite3.ProgrammingError("Cursor closed")


class Cursor:
    def __init__(self, conn: "Connection", cursor: sqlite3.Cursor) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        self._lock = Lock()
        self._owned = False
        self._cancelled = False
        self._closed = False
        self._active_operation: Optional[CursorOperation] = None
        self._pending_operations: deque[CursorOperation] = deque()
        self._close_queued = False
        self._active_fetch: Optional[asyncio.Future] = None

    def take_ownership(self) -> "Cursor":
        """Enable explicit cancellation for fetches made through this cursor."""
        with self._lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cursor closed")
            if self._cancelled:
                raise sqlite3.ProgrammingError("Cursor cancelled")
            self._owned = True
        return self

    def cancel(self) -> None:
        """Reject pending and future fetches without closing the connection."""
        with self._lock:
            if not self._owned:
                raise sqlite3.ProgrammingError("Cursor is not owned")
            if self._closed:
                raise sqlite3.ProgrammingError("Cursor closed")
            self._cancelled = True
            if self._active_operation is not None:
                self._active_operation.cancel()
            for operation in self._pending_operations:
                operation.cancel()

    def _check_usable(self) -> None:
        with self._lock:
            if self._cancelled:
                raise sqlite3.ProgrammingError("Cursor cancelled")
            if self._closed:
                raise sqlite3.ProgrammingError("Cursor closed")

    def _queue_close(self) -> None:
        if self._close_queued:
            return
        self._close_queued = True

        def close_cursor() -> None:
            try:
                self._cursor.close()
            except sqlite3.ProgrammingError:
                pass

        self._conn._tx.put_nowait((None, close_cursor, None))

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        """The cursor proxy is also an async iterator."""
        return self._fetch_chunked()

    async def _fetch_chunked(self):
        while True:
            rows = await self.fetchmany(self.iter_chunk_size)
            if not rows:
                return
            for row in rows:
                yield row

    async def _execute(self, fn, *args, **kwargs):
        """Execute the given function on the shared connection's thread."""
        return await self._conn._execute(fn, *args, **kwargs)

    async def _fetch(self, fn: Callable[..., Any], *args: Any) -> Any:
        with self._lock:
            if not self._owned:
                unowned = True
                operation = None
            else:
                unowned = False
                if self._cancelled:
                    raise sqlite3.ProgrammingError("Cursor cancelled")
                if self._closed:
                    raise sqlite3.ProgrammingError("Cursor closed")
                operation = CursorOperation(self)
                if self._active_operation is None:
                    self._active_operation = operation
                else:
                    self._pending_operations.append(operation)

        if unowned:
            return await self._execute(fn, *args)

        def fetch() -> Any:
            with self._lock:
                if (
                    self._active_operation is None
                    and self._pending_operations
                    and self._pending_operations[0] is operation
                ):
                    self._pending_operations.popleft()
                    self._active_operation = operation
                    self._active_fetch = future
            operation.check_state()
            try:
                return fn(*args)
            finally:
                with self._lock:
                    if self._active_operation is operation:
                        self._active_operation = None
                operation.check_state()

        future = asyncio.get_event_loop().create_future()
        with self._lock:
            if self._active_operation is operation:
                self._active_fetch = future
        self._conn._tx.put_nowait((future, fetch, operation))

        def discard_if_cancelled(_: asyncio.Future) -> None:
            if future.cancelled():
                operation.cancel()
                with self._lock:
                    if self._active_fetch is future:
                        self._cancelled = True

        future.add_done_callback(discard_if_cancelled)

        try:
            return await future
        except asyncio.CancelledError:
            operation.cancel()
            with self._lock:
                if self._active_fetch is future:
                    self._cancelled = True
            raise
        finally:
            with self._lock:
                if self._active_fetch is future:
                    self._active_fetch = None

    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "Cursor":
        """Execute the given query."""
        self._check_usable()
        if parameters is None:
            parameters = []
        await self._execute(self._cursor.execute, sql, parameters)
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "Cursor":
        """Execute the given multiquery."""
        self._check_usable()
        await self._execute(self._cursor.executemany, sql, parameters)
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""
        self._check_usable()
        await self._execute(self._cursor.executescript, sql_script)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch a single row."""
        return await self._fetch(self._cursor.fetchone)

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        """Fetch up to `cursor.arraysize` number of rows."""
        args: tuple[int, ...] = ()
        if size is not None:
            args = (size,)
        return await self._fetch(self._cursor.fetchmany, *args)

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        """Fetch all remaining rows."""
        return await self._fetch(self._cursor.fetchall)

    async def close(self) -> None:
        """Close the cursor.

        Owned cursors publish physical cleanup to the worker and return immediately.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._active_operation is not None:
                self._active_operation.close()
            for operation in self._pending_operations:
                operation.close()

            if self._owned:
                self._queue_close()
                return

        if not self._owned:
            await self._execute(self._cursor.close)
            return

        self._queue_close()
        return

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        return self._cursor.lastrowid

    @property
    def arraysize(self) -> int:
        return self._cursor.arraysize

    @arraysize.setter
    def arraysize(self, value: int) -> None:
        self._cursor.arraysize = value

    @property
    def description(self) -> tuple[tuple[str, None, None, None, None, None, None], ...]:
        return self._cursor.description

    @property
    def row_factory(self) -> Optional[Callable[[sqlite3.Cursor, sqlite3.Row], object]]:
        return self._cursor.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._cursor.row_factory = factory

    @property
    def connection(self) -> sqlite3.Connection:
        return self._cursor.connection

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
