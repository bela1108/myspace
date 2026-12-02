# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Core implementation of aiosqlite proxies
"""

import asyncio
import logging
import sqlite3
import sys
from collections.abc import AsyncIterator, Generator, Iterable
from contextvars import ContextVar
from functools import partial
from pathlib import Path
from queue import Empty, Queue, SimpleQueue
from threading import RLock, Thread
from typing import Any, Callable, Literal, Optional, Union
from warnings import warn

from .authorizer import (
    AuthorizerCallback,
    AuthorizerConflictError,
    AuthorizerIdentity,
    AuthorizerScope,
    _CURRENT_AUTHORIZER,
    authorize,
)
from .context import contextmanager
from .cursor import Cursor

__all__ = [
    "connect",
    "Connection",
    "Cursor",
    "AuthorizerCallback",
    "AuthorizerConflictError",
    "AuthorizerIdentity",
    "AuthorizerScope",
]

LOG = logging.getLogger("aiosqlite")


IsolationLevel = Optional[Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]]


def set_result(fut: asyncio.Future, result: Any) -> None:
    """Set the result of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_result(result)


def set_exception(fut: asyncio.Future, e: BaseException) -> None:
    """Set the exception of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_exception(e)


_STOP_RUNNING_SENTINEL = object()
_TxQueue = SimpleQueue[tuple[Optional[asyncio.Future], Callable[[], Any]]]


def _connection_worker_thread(tx: _TxQueue):
    """
    Execute function calls on a separate thread.

    :meta private:
    """
    while True:
        # Continues running until all queue items are processed,
        # even after connection is closed (so we can finalize all
        # futures)

        future, function = tx.get()

        try:
            LOG.debug("executing %s", function)
            result = function()

            if future:
                future.get_loop().call_soon_threadsafe(set_result, future, result)
            LOG.debug("operation %s completed", function)

            if result is _STOP_RUNNING_SENTINEL:
                break

        except BaseException as e:  # noqa B036
            LOG.debug("returning exception %s", e)
            if future:
                future.get_loop().call_soon_threadsafe(set_exception, future, e)


class Connection:
    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> None:
        self._running = True
        self._connection: Optional[sqlite3.Connection] = None
        self._connector = connector
        self._tx: _TxQueue = SimpleQueue()
        self._iter_chunk_size = iter_chunk_size
        self._thread = Thread(target=_connection_worker_thread, args=(self._tx,))
        self._authorizer_callback: Optional[AuthorizerCallback] = None
        self._authorizer_identity: Optional[AuthorizerIdentity] = None
        self._worker_closed = False
        self._authorizer_scopes: dict[
            tuple[str, int, Optional[int]], AuthorizerScope
        ] = {}
        self._authorizer_scope_counts: dict[
            tuple[str, int, Optional[int]], int
        ] = {}
        self._authorizer_scope_lock = RLock()
        self._authorizer_scope_var: ContextVar[Optional[AuthorizerScope]] = ContextVar(
            f"aiosqlite_authorizer_scope_{id(self)}", default=None
        )

        if loop is not None:
            warn(
                "aiosqlite.Connection no longer uses the `loop` parameter",
                DeprecationWarning,
            )

    def __del__(self):
        if self._connection is None:
            return

        warn(
            (
                f"{self!r} was deleted before being closed. "
                "Please use 'async with' or '.close()' to close the connection properly."
            ),
            ResourceWarning,
            stacklevel=1,
        )

        # Don't try to be creative here, the event loop may have already been closed.
        # Simply stop the worker thread, and let the underlying sqlite3 connection
        # be finalized by its own __del__.
        self.stop()

    def stop(self) -> Optional[asyncio.Future]:
        """Stop the background thread. Prefer `async with` or `await close()`"""
        self._running = False

        def close_and_stop():
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            return _STOP_RUNNING_SENTINEL

        try:
            future = asyncio.get_event_loop().create_future()
        except Exception:
            future = None

        self._tx.put_nowait((future, close_and_stop))
        return future

    @property
    def _conn(self) -> sqlite3.Connection:
        if self._connection is None:
            raise ValueError("no active connection")

        return self._connection

    def _execute_insert(self, sql: str, parameters: Any) -> Optional[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        cursor.execute("SELECT last_insert_rowid()")
        return cursor.fetchone()

    def _execute_fetchall(self, sql: str, parameters: Any) -> Iterable[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        return cursor.fetchall()

    @staticmethod
    def _allow_all(*_args: Any) -> int:
        return sqlite3.SQLITE_OK

    def _apply_authorizer(self, callback: Optional[AuthorizerCallback]) -> None:
        if self._worker_closed:
            return
        if callback is None:
            if sys.version_info >= (3, 11):
                self._conn.set_authorizer(None)
            else:
                # Python < 3.11 cannot remove an authorizer with None.
                self._conn.set_authorizer(self._allow_all)
        else:
            self._conn.set_authorizer(callback)

    def _restore_authorizer(self, callback: Optional[AuthorizerCallback]) -> None:
        if self._worker_closed:
            return
        self._apply_authorizer(callback)

    def _run_normal(self, fn, args, kwargs, report_identity):
        # Resolve the base identity in the worker, after all earlier queued
        # set_authorizer operations have completed.
        identity = self._authorizer_identity
        token = _CURRENT_AUTHORIZER.set(identity)
        try:
            result = fn(*args, **kwargs)
            if report_identity:
                return result, identity
            return result
        finally:
            _CURRENT_AUTHORIZER.reset(token)

    def _run_in_authorizer_scope(
        self, identity: AuthorizerIdentity, fn, args, kwargs, report_identity
    ):
        previous = self._authorizer_callback
        token = _CURRENT_AUTHORIZER.set(identity)
        try:
            self._apply_authorizer(identity.callback)
            result = fn(*args, **kwargs)
            if report_identity:
                return result, identity
            return result
        finally:
            try:
                self._restore_authorizer(previous)
            finally:
                _CURRENT_AUTHORIZER.reset(token)

    def _current_authorizer_scope(self) -> Optional[AuthorizerScope]:
        scope = self._authorizer_scope_var.get()
        if scope is None:
            return None
        if scope._owner_task is not asyncio.current_task():
            # Context variables are inherited by child tasks. Authorizer scopes
            # are deliberately task-local so a normal writer cannot inherit a
            # reviewer's permissions merely by being created inside the scope.
            return None
        return scope

    def _identity_for_current_task(self) -> Optional[AuthorizerIdentity]:
        scope = self._current_authorizer_scope()
        if scope is not None:
            return scope.identity
        return self._authorizer_identity

    def _enter_authorizer_scope(self, scope: AuthorizerScope) -> None:
        key = scope.identity._key()
        with self._authorizer_scope_lock:
            active_key = next(iter(self._authorizer_scopes), None)
            if active_key is not None and active_key != key:
                raise AuthorizerConflictError(
                    self._authorizer_scopes[active_key].identity, scope.identity
                )
            self._authorizer_scopes.setdefault(key, scope)
            self._authorizer_scope_counts[key] = (
                self._authorizer_scope_counts.get(key, 0) + 1
            )

    def _exit_authorizer_scope(self, key: tuple[str, int, Optional[int]]) -> None:
        with self._authorizer_scope_lock:
            count = self._authorizer_scope_counts.get(key, 0) - 1
            if count <= 0:
                self._authorizer_scope_counts.pop(key, None)
                self._authorizer_scopes.pop(key, None)
            else:
                self._authorizer_scope_counts[key] = count

    def _set_base_authorizer(
        self,
        callback: Optional[AuthorizerCallback],
        name: Optional[str],
    ) -> None:
        self._apply_authorizer(callback)
        self._authorizer_callback = callback
        self._authorizer_identity = (
            None if callback is None else AuthorizerIdentity(callback, name)
        )

    def _close_connection(self) -> None:
        self._worker_closed = True
        self._authorizer_callback = None
        self._authorizer_identity = None
        self._conn.close()

    async def _queue_operation(self, fn, args, kwargs, report_identity):
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        scope = self._current_authorizer_scope()
        if scope is None:
            function = partial(self._run_normal, fn, args, kwargs, report_identity)
        else:
            function = partial(
                self._run_in_authorizer_scope,
                scope.identity,
                fn,
                args,
                kwargs,
                report_identity,
            )
        future = asyncio.get_event_loop().create_future()

        self._tx.put_nowait((future, function))

        return await future

    async def _execute(self, fn, *args, **kwargs):
        """Queue a function with the given arguments for execution."""
        return await self._queue_operation(fn, args, kwargs, False)

    async def _execute_with_identity(self, fn, *args, **kwargs):
        """Queue an operation and return its result with its execution identity."""
        return await self._queue_operation(fn, args, kwargs, True)

    async def _execute_unscoped(self, fn, *args, **kwargs):
        """Queue a connection-management function without an authorizer scope."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        function = partial(fn, *args, **kwargs)
        future = asyncio.get_event_loop().create_future()

        self._tx.put_nowait((future, function))

        return await future

    async def _connect(self) -> "Connection":
        """Connect to the actual sqlite database."""
        if self._connection is None:
            try:
                future = asyncio.get_event_loop().create_future()
                self._tx.put_nowait((future, self._connector))
                self._connection = await future
            except BaseException:
                self.stop()
                self._connection = None
                raise

        return self

    def __await__(self) -> Generator[Any, None, "Connection"]:
        self._thread.start()
        return self._connect().__await__()

    async def __aenter__(self) -> "Connection":
        return await self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    @contextmanager
    async def cursor(self) -> Cursor:
        """Create an aiosqlite cursor wrapping a sqlite3 cursor object."""
        cursor, identity = await self._execute_with_identity(self._conn.cursor)
        return Cursor(self, cursor, identity)

    async def commit(self) -> None:
        """Commit the current transaction."""
        await self._execute(self._conn.commit)

    async def rollback(self) -> None:
        """Roll back the current transaction."""
        await self._execute(self._conn.rollback)

    async def close(self) -> None:
        """Complete queued queries/cursors and close the connection."""

        if self._connection is None:
            return

        try:
            await self._execute_unscoped(self._close_connection)
        except Exception:
            LOG.info("exception occurred while closing connection")
            raise
        finally:
            self._connection = None
            with self._authorizer_scope_lock:
                self._authorizer_scopes.clear()
                self._authorizer_scope_counts.clear()
            future = self.stop()
            if future:
                await future

    @contextmanager
    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Cursor:
        """Helper to create a cursor and execute the given query."""
        if parameters is None:
            parameters = []
        cursor, identity = await self._execute_with_identity(
            self._conn.execute, sql, parameters
        )
        return Cursor(self, cursor, identity)

    @contextmanager
    async def execute_insert(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Optional[sqlite3.Row]:
        """Helper to insert and get the last_insert_rowid."""
        if parameters is None:
            parameters = []
        return await self._execute(self._execute_insert, sql, parameters)

    @contextmanager
    async def execute_fetchall(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Iterable[sqlite3.Row]:
        """Helper to execute a query and return all the data."""
        if parameters is None:
            parameters = []
        return await self._execute(self._execute_fetchall, sql, parameters)

    @contextmanager
    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> Cursor:
        """Helper to create a cursor and execute the given multiquery."""
        cursor, identity = await self._execute_with_identity(
            self._conn.executemany, sql, parameters
        )
        return Cursor(self, cursor, identity)

    @contextmanager
    async def executescript(self, sql_script: str) -> Cursor:
        """Helper to create a cursor and execute a user script."""
        cursor, identity = await self._execute_with_identity(
            self._conn.executescript, sql_script
        )
        return Cursor(self, cursor, identity)

    async def interrupt(self) -> None:
        """Interrupt pending queries."""
        return self._conn.interrupt()

    async def create_function(
        self, name: str, num_params: int, func: Callable, deterministic: bool = False
    ) -> None:
        """
        Create user-defined function that can be later used
        within SQL statements. Must be run within the same thread
        that query executions take place so instead of executing directly
        against the connection, we defer this to `run` function.

        If ``deterministic`` is true, the created function is marked as deterministic,
        which allows SQLite to perform additional optimizations. This flag is supported
        by SQLite 3.8.3 or higher, ``NotSupportedError`` will be raised if used with
        older versions.
        """
        await self._execute(
            self._conn.create_function,
            name,
            num_params,
            func,
            deterministic=deterministic,
        )

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    @property
    def isolation_level(self) -> Optional[str]:
        return self._conn.isolation_level

    @isolation_level.setter
    def isolation_level(self, value: IsolationLevel) -> None:
        self._conn.isolation_level = value

    @property
    def row_factory(self) -> Optional[type]:
        return self._conn.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._conn.row_factory = factory

    @property
    def text_factory(self) -> Callable[[bytes], Any]:
        return self._conn.text_factory

    @text_factory.setter
    def text_factory(self, factory: Callable[[bytes], Any]) -> None:
        self._conn.text_factory = factory

    @property
    def total_changes(self) -> int:
        return self._conn.total_changes

    async def enable_load_extension(self, value: bool) -> None:
        await self._execute(self._conn.enable_load_extension, value)  # type: ignore

    async def load_extension(self, path: str):
        await self._execute(self._conn.load_extension, path)  # type: ignore

    async def set_progress_handler(
        self, handler: Callable[[], Optional[int]], n: int
    ) -> None:
        await self._execute(self._conn.set_progress_handler, handler, n)

    async def set_trace_callback(self, handler: Callable) -> None:
        await self._execute(self._conn.set_trace_callback, handler)

    async def set_authorizer(
        self,
        authorizer_callback: Optional[AuthorizerCallback],
        name: Optional[str] = None,
    ) -> None:
        """
        Set an authorizer callback to control database access.

        The authorizer callback is invoked for each SQL statement that is prepared,
        and controls whether specific operations are permitted.

        Example::

            import sqlite3

            def restrict_drops(action_code, arg1, arg2, db_name, trigger_name):
                # Deny all DROP operations
                if action_code == sqlite3.SQLITE_DROP_TABLE:
                    return sqlite3.SQLITE_DENY
                # Allow everything else
                return sqlite3.SQLITE_OK

            await conn.set_authorizer(restrict_drops)

        See ``sqlite3`` documentation for details:
        https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.set_authorizer

        :param authorizer_callback: An optional callable that receives five arguments:

            - ``action_code`` (int): The action to be authorized (e.g., ``SQLITE_READ``)
            - ``arg1`` (str): First argument, meaning depends on ``action_code``
            - ``arg2`` (str): Second argument, meaning depends on ``action_code``
            - ``db_name`` (str): Database name (e.g., ``"main"``, ``"temp"``)
            - ``trigger_name`` (str): Name of trigger or view that is doing the access,
              or ``None``

            The callback should return:

            - ``SQLITE_OK`` (0): Allow the operation
            - ``SQLITE_DENY`` (1): Deny the operation, raise ``sqlite3.DatabaseError``
            - ``SQLITE_IGNORE`` (2): Treat operation as no-op

            Pass ``None`` to remove the authorizer.

        :param name: Optional label included in the authorizer identity.
        """
        await self._execute_unscoped(
            self._set_base_authorizer, authorizer_callback, name
        )

    def authorize(
        self,
        authorizer: Union[AuthorizerCallback, AuthorizerIdentity, None],
        *,
        name: Optional[str] = None,
    ) -> AuthorizerScope:
        """Return a task-local, per-operation SQLite authorizer scope."""
        return authorize(self, authorizer, name=name)

    authorizer = authorize
    scoped_authorizer = authorize
    authorizer_scope = authorize
    authorized = authorize

    @property
    def authorizer_identity(self) -> Optional[AuthorizerIdentity]:
        """Identity for the current task, including an active scope."""
        return self._identity_for_current_task()

    @property
    def authorizer_name(self) -> Optional[str]:
        identity = self.authorizer_identity
        return None if identity is None else identity.label

    async def iterdump(self) -> AsyncIterator[str]:
        """
        Return an async iterator to dump the database in SQL text format.

        Example::

            async for line in db.iterdump():
                ...

        """
        dump_queue: Queue = Queue()

        def dumper():
            try:
                for line in self._conn.iterdump():
                    dump_queue.put_nowait(line)
                dump_queue.put_nowait(None)

            except Exception:
                LOG.exception("exception while dumping db")
                dump_queue.put_nowait(None)
                raise

        fut = self._execute(dumper)
        task = asyncio.ensure_future(fut)

        while True:
            try:
                line: Optional[str] = dump_queue.get_nowait()
                if line is None:
                    break
                yield line

            except Empty:
                if task.done():
                    LOG.warning("iterdump completed unexpectedly")
                    break

                await asyncio.sleep(0.01)

        await task

    async def backup(
        self,
        target: Union["Connection", sqlite3.Connection],
        *,
        pages: int = 0,
        progress: Optional[Callable[[int, int, int], None]] = None,
        name: str = "main",
        sleep: float = 0.250,
    ) -> None:
        """
        Make a backup of the current database to the target database.

        Takes either a standard sqlite3 or aiosqlite Connection object as the target.
        """
        if isinstance(target, Connection):
            target = target._conn

        await self._execute(
            self._conn.backup,
            target,
            pages=pages,
            progress=progress,
            name=name,
            sleep=sleep,
        )


def connect(
    database: Union[str, Path],
    *,
    iter_chunk_size=64,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    **kwargs: Any,
) -> Connection:
    """Create and return a connection proxy to the sqlite database."""

    if loop is not None:
        warn(
            "aiosqlite.connect() no longer uses the `loop` parameter",
            DeprecationWarning,
        )

    def connector() -> sqlite3.Connection:
        if isinstance(database, str):
            loc = database
        elif isinstance(database, bytes):
            loc = database.decode("utf-8")
        else:
            loc = str(database)

        return sqlite3.connect(loc, **kwargs)

    return Connection(connector, iter_chunk_size)
