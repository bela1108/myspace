# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Callable, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .authorizer import AuthorizerIdentity
    from .core import Connection

_UNSET = object()


class Cursor:
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        authorizer_identity: Any = _UNSET,
    ) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        if authorizer_identity is _UNSET:
            self._authorizer_identity = conn._identity_for_current_task()
        else:
            self._authorizer_identity = authorizer_identity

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
        _, self._authorizer_identity = await self._conn._execute_with_identity(
            self._cursor.execute, sql, parameters
        )
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "Cursor":
        """Execute the given multiquery."""
        _, self._authorizer_identity = await self._conn._execute_with_identity(
            self._cursor.executemany, sql, parameters
        )
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""
        _, self._authorizer_identity = await self._conn._execute_with_identity(
            self._cursor.executescript, sql_script
        )
        return self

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

    @property
    def authorizer(self) -> Optional["AuthorizerIdentity"]:
        """Identity of the authorizer that last executed this cursor."""
        return self._authorizer_identity

    @property
    def authorizer_identity(self) -> Optional["AuthorizerIdentity"]:
        return self._authorizer_identity

    @property
    def authorizer_name(self) -> Optional[str]:
        identity = self._authorizer_identity
        return None if identity is None else identity.label

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
