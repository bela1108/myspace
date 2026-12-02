# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Callable, Optional, TYPE_CHECKING

from .disclosure import ColumnContract, ColumnPolicy, build_column_contract

if TYPE_CHECKING:
    from .core import Connection


class Cursor:
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        sql: Optional[str] = None,
    ) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        self._last_sql = sql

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

    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "Cursor":
        """Execute the given query."""
        if parameters is None:
            parameters = []
        await self._execute(self._cursor.execute, sql, parameters)
        self._last_sql = sql
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "Cursor":
        """Execute the given multiquery."""
        await self._execute(self._cursor.executemany, sql, parameters)
        self._last_sql = sql
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""
        await self._execute(self._cursor.executescript, sql_script)
        self._last_sql = sql_script
        return self

    @property
    def sql(self) -> Optional[str]:
        """The SQL most recently executed through this cursor."""

        return self._last_sql

    @property
    def last_sql(self) -> Optional[str]:
        """The SQL most recently executed through this cursor."""

        return self._last_sql

    def column_contract(
        self,
        sql: Optional[str] = None,
        *,
        policy: Optional[ColumnPolicy] = None,
        on_unresolved: Optional[Callable[[Any], Any]] = None,
        row_getter: Optional[Callable[[Any, Any], Any]] = None,
    ) -> ColumnContract:
        """Return a column disclosure contract for this result.

        ``cursor.description`` determines the result columns.  The query text
        (or the explicit ``sql`` argument) is used only to prove column
        provenance.  The connection policy is used unless one is supplied.
        Unknown provenance stays unresolved until the caller confirms or
        rejects it.
        """

        effective_policy = policy
        if effective_policy is None:
            effective_policy = self._conn.column_policy
        return build_column_contract(
            self.description,
            self._last_sql if sql is None else sql,
            effective_policy,
            on_unresolved=on_unresolved,
            row_getter=row_getter,
        )

    def disclosure_contract(
        self, sql: Optional[str] = None, **kwargs: Any
    ) -> ColumnContract:
        """Alias for :meth:`column_contract`."""

        return self.column_contract(sql, **kwargs)

    def contract(self, sql: Optional[str] = None, **kwargs: Any) -> ColumnContract:
        """Alias for :meth:`column_contract`."""

        return self.column_contract(sql, **kwargs)

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch a single row."""
        return await self._execute(self._cursor.fetchone)

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        """Fetch up to `cursor.arraysize` number of rows."""
        args: tuple[int, ...] = ()
        if size is not None:
            args = (size,)
        return await self._execute(self._cursor.fetchmany, *args)

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        """Fetch all remaining rows."""
        return await self._execute(self._cursor.fetchall)

    async def close(self) -> None:
        """Close the cursor."""
        await self._execute(self._cursor.close)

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
