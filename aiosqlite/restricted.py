# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
import weakref
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Optional

from .cursor import Cursor

if TYPE_CHECKING:
    from .core import Connection

AuthorizerCallback = Callable[
    [int, Optional[str], Optional[str], Optional[str], Optional[str]], int
]


@dataclass
class _PreparedStatement:
    sql: str
    cursor: sqlite3.Cursor
    permission_generation: int
    function_versions: dict[str, int]
    functions: set[str] = field(default_factory=set)
    in_use: bool = False
    prepared: bool = False


class RestrictedCursor(Cursor):
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        runtime: "_RestrictedRuntime",
        statement: _PreparedStatement,
    ) -> None:
        super().__init__(conn, cursor)
        self._runtime = runtime
        self._statement: Optional[_PreparedStatement] = statement

    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "RestrictedCursor":
        if parameters is None:
            parameters = []
        replacement = await self._conn.restricted_execute(sql, parameters)
        await self.close()
        self._cursor = replacement._cursor
        self._statement = replacement._statement
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "RestrictedCursor":
        replacement = await self._conn.restricted_executemany(sql, parameters)
        await self.close()
        self._cursor = replacement._cursor
        self._statement = replacement._statement
        return self

    async def executescript(self, sql_script: str) -> "RestrictedCursor":
        await self.close()
        await self._conn.restricted_executescript(sql_script)
        return self

    async def close(self) -> None:
        if self._statement is None:
            return
        statement = self._statement
        self._statement = None
        future = self._conn._enqueue_priority_nowait(
            self._runtime.release_statement, statement
        )
        await future


class _RestrictedRuntime:
    def __init__(self, conn: "Connection") -> None:
        self._conn_ref = weakref.ref(conn)
        self._statements: list[_PreparedStatement] = []
        self._function_versions: dict[str, int] = {}
        self._permission_level = 0
        self._permission_generation = 0
        self._active_operations = 0
        self._active_statement: Optional[_PreparedStatement] = None
        self._authorizer: Optional[AuthorizerCallback] = None
        self._pending_permission: Optional[
            tuple[int, AuthorizerCallback, int]
        ] = None
        self._pending_events: list[
            tuple[asyncio.Event, asyncio.AbstractEventLoop]
        ] = []

    def initialize(self) -> None:
        self._conn._conn.set_authorizer(self._authorize)

    def set_authorizer(self, authorizer: Optional[AuthorizerCallback]) -> None:
        self._authorizer = authorizer

    def close(self) -> None:
        for statement in list(self._statements):
            self._remove_statement(statement)
        self._statements.clear()
        events = self._pending_events
        self._pending_permission = None
        self._pending_events = []
        for event, loop in events:
            self._signal_event(event, loop)

    @property
    def _conn(self) -> "Connection":
        conn = self._conn_ref()
        if conn is None:
            raise ValueError("Connection closed")
        return conn

    def settle_permissions(self) -> None:
        self._apply_pending_permission_if_idle()

    def create_function(
        self,
        name: str,
        num_params: int,
        func: Optional[Callable],
        deterministic: bool,
    ) -> None:
        self._conn._conn.create_function(
            name, num_params, func, deterministic=deterministic
        )
        function_name = self._function_name(name)
        self._function_versions[function_name] = (
            self._function_versions.get(function_name, 0) + 1
        )
        self._discard_idle_statements({function_name})

    def update_permission(
        self,
        permission_level: int,
        authorizer: AuthorizerCallback,
        event: asyncio.Event,
        loop: asyncio.AbstractEventLoop,
    ) -> Optional[asyncio.Event]:
        if self._pending_permission is not None:
            pending_generation = self._pending_permission[2]
            self._pending_permission = (
                permission_level,
                authorizer,
                pending_generation,
            )
            self._pending_events.append((event, loop))
            return event

        generation = self._permission_generation + 1
        self._discard_idle_statements()
        if permission_level > self._permission_level and self._active_operations:
            self._pending_permission = (
                permission_level,
                authorizer,
                generation,
            )
            self._pending_events.append((event, loop))
            return event

        self._apply_permission(permission_level, authorizer, generation)
        self._signal_event(event, loop)
        return None

    def execute(
        self, sql: str, parameters: Iterable[Any]
    ) -> _PreparedStatement:
        statement = self._get_statement(sql)
        try:
            if statement.prepared:
                statement.cursor.execute(sql, parameters)
            else:
                self._prepare(statement, sql, parameters)
        except BaseException:
            self.release_statement(statement, discard=True)
            raise
        return statement

    def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> _PreparedStatement:
        statement = self._get_statement(sql)
        try:
            if statement.prepared:
                statement.cursor.executemany(sql, parameters)
            else:
                self._prepare_many(statement, sql, parameters)
        except BaseException:
            self.release_statement(statement, discard=True)
            raise
        return statement

    def executescript(self, sql_script: str) -> None:
        self.settle_permissions()
        self._active_operations += 1
        try:
            cursor = self._conn._conn.executescript(sql_script)
            cursor.close()
        finally:
            self._active_operations -= 1
            self._apply_pending_permission_if_idle()

    def release_statement(
        self, statement: _PreparedStatement, discard: bool = False
    ) -> None:
        statement.in_use = False
        if not discard and self._statement_is_valid(statement):
            return

        self._remove_statement(statement)
        self._apply_pending_permission_if_idle()

    def oldest_pending_event(self) -> Optional[asyncio.Event]:
        if not self._pending_events:
            return None
        return self._pending_events[0][0]

    def _get_statement(self, sql: str) -> _PreparedStatement:
        self.settle_permissions()
        for statement in self._statements:
            if (
                statement.sql == sql
                and not statement.in_use
                and self._statement_is_valid(statement)
            ):
                if statement.prepared:
                    self._discard_unfetched_rows(statement)
                statement.in_use = True
                return statement

        cursor = self._conn._conn.cursor()
        statement = _PreparedStatement(
            sql=sql,
            cursor=cursor,
            permission_generation=self._permission_generation,
            function_versions=dict(self._function_versions),
        )
        statement.in_use = True
        self._active_statement = statement
        self._active_operations += 1
        self._statements.append(statement)
        return statement

    def _prepare(
        self,
        statement: _PreparedStatement,
        sql: str,
        parameters: Iterable[Any],
    ) -> None:
        self._prepare_statement(statement)
        try:
            statement.cursor.execute(sql, parameters)
            statement.prepared = True
        finally:
            self._active_statement = None

    def _prepare_many(
        self,
        statement: _PreparedStatement,
        sql: str,
        parameters: Iterable[Iterable[Any]],
    ) -> None:
        self._prepare_statement(statement)
        try:
            statement.cursor.executemany(sql, parameters)
            statement.prepared = True
        finally:
            self._active_statement = None

    def _prepare_statement(self, statement: _PreparedStatement) -> None:
        self._active_statement = statement

    def _authorize(
        self,
        action_code: int,
        arg1: Optional[str],
        arg2: Optional[str],
        db_name: Optional[str],
        trigger_name: Optional[str],
    ) -> int:
        if action_code == sqlite3.SQLITE_FUNCTION and arg2 is not None:
            function_name = self._function_name(arg2)
            if self._active_statement is not None:
                self._active_statement.functions.add(function_name)
        if self._authorizer is None:
            return sqlite3.SQLITE_OK
        return self._authorizer(action_code, arg1, arg2, db_name, trigger_name)

    def _apply_permission(
        self,
        permission_level: int,
        authorizer: AuthorizerCallback,
        generation: int,
    ) -> None:
        self._permission_level = permission_level
        self._permission_generation = generation
        self._authorizer = authorizer
        self._conn._conn.set_authorizer(self._authorize)
        self._discard_idle_statements()

    def _apply_pending_permission_if_idle(self) -> None:
        if self._active_operations or self._pending_permission is None:
            return
        permission_level, authorizer, generation = self._pending_permission
        self._pending_permission = None
        events = self._pending_events
        self._pending_events = []
        self._apply_permission(permission_level, authorizer, generation)
        for event, loop in events:
            self._signal_event(event, loop)

    def _discard_idle_statements(
        self, changed_functions: Optional[set[str]] = None
    ) -> None:
        for statement in [item for item in self._statements if not item.in_use]:
            if changed_functions is not None and not (
                changed_functions & statement.functions
            ):
                continue
            self._remove_statement(statement)
    
    def _remove_statement(self, statement: _PreparedStatement) -> None:
        self._close_statement(statement)
        self._statements.remove(statement)
        self._active_operations -= 1

    def _statement_is_valid(self, statement: _PreparedStatement) -> bool:
        if statement.permission_generation != self._permission_generation:
            return False
        for function_name in statement.functions:
            current_version = self._function_versions.get(function_name, 0)
            if (
                statement.function_versions.get(function_name, 0)
                != current_version
            ):
                return False
        return True

    @staticmethod
    def _signal_event(
        event: asyncio.Event, loop: asyncio.AbstractEventLoop
    ) -> None:
        loop.call_soon_threadsafe(event.set)

    @staticmethod
    def _close_statement(statement: _PreparedStatement) -> None:
        try:
            statement.cursor.close()
        except sqlite3.ProgrammingError:
            pass

    @staticmethod
    def _discard_unfetched_rows(statement: _PreparedStatement) -> None:
        try:
            statement.cursor.fetchall()
        except sqlite3.ProgrammingError:
            pass

    @staticmethod
    def _function_name(name: str) -> str:
        return name.upper()
