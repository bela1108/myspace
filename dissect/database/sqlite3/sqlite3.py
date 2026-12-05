from __future__ import annotations

import hashlib
import itertools
import re
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3
from dissect.database.sqlite3.exception import (
    IncompleteRelationError,
    InvalidDatabase,
    InvalidPageNumber,
    InvalidPageType,
    JoinError,
    NoCellData,
    SourceMismatchError,
)
from dissect.database.sqlite3.provenance import (
    JoinedRow,
    JoinProof,
    JoinResult,
    MismatchDiagnostic,
    SnapshotIdentity,
    TableProvenance,
)
from dissect.database.sqlite3.util import parse_table_columns_constraints
from dissect.database.sqlite3.wal import WAL

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence
    from types import TracebackType

    from typing_extensions import Self

    from dissect.database.sqlite3.wal import Checkpoint

ENCODING = {
    1: "utf-8",
    2: "utf-16-le",
    3: "utf-16-be",
}

PAGE_TYPES = {
    c_sqlite3.PAGE_TYPE_INTERIOR_INDEX: "PAGE_TYPE_INTERIOR_INDEX",
    c_sqlite3.PAGE_TYPE_INTERIOR_TABLE: "PAGE_TYPE_INTERIOR_TABLE",
    c_sqlite3.PAGE_TYPE_LEAF_INDEX: "PAGE_TYPE_LEAF_INDEX",
    c_sqlite3.PAGE_TYPE_LEAF_TABLE: "PAGE_TYPE_LEAF_TABLE",
}

# See https://www.sqlite.org/fileformat.html -- Record format
SERIAL_TYPES = {
    0: lambda fh: None,
    1: c_sqlite3.int8,
    2: c_sqlite3.int16,
    3: c_sqlite3.int24,
    4: c_sqlite3.int32,
    5: c_sqlite3.int48,
    6: c_sqlite3.int64,
    7: c_sqlite3.double,
    8: lambda fh: 0,
    9: lambda fh: 1,
}

# See https://sqlite.org/fileformat2.html#magic_header_string
SQLITE3_HEADER_MAGIC = b"SQLite format 3\x00"


class SQLite3:
    """SQLite3 database class.

    Loads a SQLite3 database from the given file-like object or path. If a path is provided (or can be deduced
    from the file-like object), a WAL file will be automatically looked for with a few common suffixes.
    Optionally a WAL file-like object or path can be directly provided to read changes from the WAL (this takes
    priority over the aforementioned WAL lookup). Additionally, a specific checkpoint from the WAL can be applied.

    Args:
        fh: The path or file-like object to open a SQLite3 database on.
        wal: The path or file-like object to open a SQLite3 WAL file on.
        checkpoint: The checkpoint to apply from the WAL file. Can be a :class:`Checkpoint` object or an integer index.

    Raises:
        ~dissect.database.sqlite3.exception.InvalidDatabase: If the file-like object does not look like a SQLite3
            database based on the header magic.

    References:
        - https://sqlite.org/fileformat2.html
    """

    def __init__(
        self,
        fh: Path | BinaryIO,
        wal: WAL | Path | BinaryIO | None = None,
        checkpoint: Checkpoint | int | None = None,
    ):
        if isinstance(fh, Path):
            path = fh
            fh = path.open("rb")
        else:
            path = None

        self.fh = fh
        self.path = path
        self.wal = None
        self.checkpoint = None

        self.header = c_sqlite3.header(self.fh)
        if self.header.magic != SQLITE3_HEADER_MAGIC:
            raise InvalidDatabase("Invalid header magic")

        self.encoding = ENCODING.get(self.header.text_encoding, "utf-8")
        self.page_size = self.header.page_size
        if self.page_size == 1:
            self.page_size = 65536

        self.usable_page_size = self.page_size - self.header.reserved_size
        if self.usable_page_size < 480:
            raise InvalidDatabase("Usable page size is too small")

        if wal:
            self.wal = wal if isinstance(wal, WAL) else WAL(wal)
        else:
            # Check for WAL sidecar next to the DB.
            # If we have a path, we can deduce the WAL path.
            # If we don't have a path, we can try to get it from the file handle.
            if path is None:
                # By deducing the path at this point and not earlier, we can keep the original passed
                # path to indicate if we should close the file handle later on.
                name = getattr(fh, "name", None)
                path = Path(name) if name else None

            if path is not None:
                wal_path = path.with_name(f"{path.name}-wal")
                if wal_path.exists() and wal_path.stat().st_size > 0:
                    self.wal = WAL(wal_path)

        # If a checkpoint index was provided, resolve it to a Checkpoint object.
        self.checkpoint_index = None
        if self.wal and isinstance(checkpoint, int):
            if checkpoint < 0 or checkpoint >= len(self.wal.checkpoints):
                raise IndexError("WAL checkpoint index out of range")
            self.checkpoint_index = checkpoint
            self.checkpoint = self.wal.checkpoints[checkpoint]
        else:
            self.checkpoint = checkpoint
            if self.wal and self.checkpoint is not None:
                for idx, candidate in enumerate(self.wal.checkpoints):
                    if candidate is self.checkpoint:
                        self.checkpoint_index = idx
                        break

        # Determine the highest page count we have encountered while parsing the SQLite3 header and optionally WAL.
        self.page_count = max(self.header.page_count, self.wal.highest_page_num) if self.wal else self.header.page_count

        # The snapshot identity is part of every table and row provenance tuple. It captures both the
        # physical copy and the logical generation the data was read from.
        self.snapshot = self._build_snapshot_identity()

        self.page = lru_cache(256)(self.page)

    def __repr__(self) -> str:
        return f"<SQLite3 path={self.path} fh={self.fh} wal={self.wal} checkpoint={bool(self.checkpoint)} pages={self.page_count}>"  # noqa: E501

    def __enter__(self) -> Self:
        """Return ``self`` upon entering the runtime context."""
        return self

    def __exit__(self, _: type[BaseException] | None, __: BaseException | None, ___: TracebackType | None) -> bool:
        self.close()
        return False

    def close(self) -> None:
        """Close the database and WAL."""
        # Only close DB handle if we opened it using a path
        if self.path is not None:
            self.fh.close()

        if self.wal is not None:
            self.wal.close()

    def checkpoints(self) -> Iterator[SQLite3]:
        """Yield instances of the database at all available checkpoints in the WAL file, if applicable."""
        if not self.wal:
            return

        for checkpoint in self.wal.checkpoints:
            yield SQLite3(self.fh, self.wal, checkpoint)

    def _source_token(self) -> str:
        """Return a stable identifier for the physical database copy backing this snapshot."""
        path = self.path
        if path is None:
            name = getattr(self.fh, "name", None)
            path = Path(name) if name else None

        if path is not None:
            try:
                return str(path.resolve())
            except OSError:
                return str(path)

        return f"{type(self.fh).__module__}.{type(self.fh).__qualname__}@{id(self.fh)}"

    def _build_snapshot_identity(self) -> SnapshotIdentity:
        path = self.path
        if path is None:
            name = getattr(self.fh, "name", None)
            path = Path(name) if name else None

        salt1 = None
        wal_sequence = None
        if self.wal is not None:
            wal_sequence = self.wal.header.checkpoint_sequence_number
            if self.checkpoint is not None and self.checkpoint.frames:
                salt1 = self.checkpoint.frames[0].header.salt1
            elif self.wal.commits:
                salt1 = self.wal.commits[-1].frames[0].header.salt1
            else:
                salt1 = self.wal.header.salt1

        return SnapshotIdentity(
            source=self._source_token(),
            path=_snapshot_path(path),
            change_counter=self.header.change_counter,
            schema_cookie=self.header.schema_cookie,
            page_count=self.page_count,
            checkpoint=self.checkpoint_index,
            salt1=salt1,
            wal_sequence=wal_sequence,
            digest=_stream_digest(self.fh) if path is None or not path.exists() else None,
        )

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.token

    @property
    def snapshot_identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        return self.snapshot.generation

    @property
    def schema_page(self) -> int:
        """The ``sqlite_master`` root page that stores the schema."""
        return 1

    def table(self, name: str) -> Table | None:
        name = name.lower()
        for table in self.tables():
            if table.name.lower() == name:
                return table
        for view in self.views():
            if view.name.lower() == name:
                return view
        return None

    def tables(self) -> Iterator[Table]:
        # Page 1 contains sqlite_master table
        for cell in walk_tree(self, self.page(1)):
            if cell.values[0] != "table":
                continue

            yield Table(self, *cell.values)

    def index(self, name: str) -> Index | None:
        name = name.lower()
        for index in self.indices():
            if index.name.lower() == name:
                return index
        return None

    def indices(self) -> Iterator[Index]:
        # Page 1 contains sqlite_master table
        for cell in walk_tree(self, self.page(1)):
            if cell.values[0] != "index":
                continue

            yield Index(self, *cell.values)

    def view(self, name: str) -> Table | None:
        """Return a view definition by name, if present."""
        name = name.lower()
        for view in self.views():
            if view.name.lower() == name:
                return view
        return None

    def views(self) -> Iterator[Table]:
        """Yield the SQLite views stored in ``sqlite_master``."""
        for cell in walk_tree(self, self.page(1)):
            if cell.values[0] != "view":
                continue

            yield Table(self, *cell.values)

    def join(
        self,
        left: str | Table,
        right: str | Table,
        on: str | Sequence[str] | None = None,
        *,
        left_on: str | Sequence[str] | None = None,
        right_on: str | Sequence[str] | None = None,
        how: str = "inner",
        strict: bool = False,
    ) -> JoinResult:
        """Join two tables in this snapshot and prove that the sources are compatible.

        ``left`` and ``right`` may be table names in this database or :class:`Table` objects, including
        tables originating from another offline copy. Supplying an external table is not rejected merely
        because it is a different copy, but it is rejected if the snapshot generation does not match.
        """
        left_table = self._resolve_join_table(left, "left")
        right_table = self._resolve_join_table(right, "right")
        if left_table is None or right_table is None:
            missing = left if left_table is None else right
            raise JoinError(f"Unknown table for join: {missing!r}")

        return left_table.join(
            right_table,
            on=on,
            left_on=left_on,
            right_on=right_on,
            how=how,
            strict=strict,
        )

    def _resolve_join_table(self, table: str | Table, side: str) -> Table | None:
        if isinstance(table, Table):
            return table
        if isinstance(table, str):
            resolved = self.table(table)
            if resolved is None:
                raise JoinError(f"Unknown {side} table: {table!r}")
            return resolved
        raise TypeError(f"Unsupported {side} table type: {type(table).__name__}")

    check_tables = join
    cross_table = join

    def join_rows(
        self,
        left_rows: Iterable[Row],
        right_rows: Iterable[Row],
        on: str | Sequence[str] | None = None,
        *,
        left_on: str | Sequence[str] | None = None,
        right_on: str | Sequence[str] | None = None,
        how: str = "inner",
        strict: bool = False,
    ) -> JoinResult:
        """Join pre-read rows, validating every pair's snapshot and table provenance."""
        return join_rows(
            left_rows,
            right_rows,
            on=on,
            left_on=left_on,
            right_on=right_on,
            how=how,
            strict=strict,
        )

    def raw_page(self, num: int) -> bytes:
        """Retrieve the raw frame data for the given page number.

        Reads the page from a checkpoint, if this class was initialized with a WAL checkpoint.

        If a WAL is available, will first check if the WAL contains a more recent version of the page,
        otherwise it will read the page from the database file.

        References:
            - https://sqlite.org/fileformat2.html#reader_algorithm
        """
        # Only throw an out of bounds exception if the header contains a page_count.
        # Some old versions of SQLite3 do not set/update the page_count correctly.
        if (num < 1 or num > self.page_count) and self.page_count > 0:
            raise InvalidPageNumber("Page number exceeds boundaries")

        data = None
        if self.checkpoint is not None and (frame := self.checkpoint.get(num)):
            # If a specific WAL checkpoint was provided, use it instead of the on-disk page.
            data = frame.data

        elif self.wal:
            # Check if the latest valid instance of the page is committed (either the frame itself
            # is the commit frame or it is included in a commit's frames). If so, return that frame's data.
            for commit in reversed(self.wal.commits):
                if (frame := commit.get(num)) and frame.valid:
                    data = frame.data
                    break

        if data is not None:
            if num == 1:
                # Page 1 has a database header that needs to be stripped
                return data[len(c_sqlite3.header) :]
            return data

        # Else we read the page from the database file.
        if num == 1:  # Page 1 is root, skip header
            self.fh.seek(len(c_sqlite3.header))
        else:
            self.fh.seek((num - 1) * self.page_size)
        return self.fh.read(self.header.page_size)

    def page(self, num: int) -> Page:
        return Page(self, num)

    def pages(self) -> Iterator[Page]:
        for i in range(self.page_count):
            yield self.page(i + 1)

    def cells(self) -> Iterator[Cell]:
        for page in self.pages():
            yield from page.cells()


class Column:
    """Describes a column of a sqlite table."""

    SPACE = r"\s"
    EXPRESSION = r"\(.+?\)"
    STRING = r"['\"].+?['\"]"
    TOKENIZER_EXPRESSION = re.compile(f"({SPACE}|{EXPRESSION}|{STRING})")

    def __init__(self, name: str, description: str):
        self.name = name
        self.default_value = self._parse_default_value_from_description(description)

    def _parse_default_value_from_description(self, description: str) -> bool | str | int | float | None:
        """Find the default from the description string."""
        if "DEFAULT" not in description.upper():
            return None

        tokens = self._tokenize(description)
        value = self._get_default_value(tokens)

        return self._parse_default_value(value)

    def _tokenize(self, description: str) -> list[str]:
        """Tokenize the description string."""
        tokens = self.TOKENIZER_EXPRESSION.split(description)
        # Remove spaces and empty tokens from the list
        return [x for x in tokens if x and x != " "]

    def _get_default_value(self, tokens: list[str]) -> str:
        """Retrieve the default from the tokens."""
        # The +1 is to account for the space after the default
        value_index = [x.upper() for x in tokens].index("DEFAULT") + 1
        return tokens[value_index]

    def _parse_default_value(self, value: str) -> bool | str | int | float | None:
        """Parses the default value.

        The value can hold an expression surrounded by ().
        This can be a literal, so these values get stripped.
        """
        try:
            return self._parse_literal(value.strip("()"))
        except ValueError:
            return None

    def _parse_literal(self, value: str) -> bool | str | int | float:
        """Tries to convert a literal from a string to any type.

        CURRENT_(TIME|DATE|TIMESTAMP) isn't being taken into account.
        """
        try:
            return int(value)
        except ValueError:
            pass

        try:
            return float(value)
        except ValueError:
            pass

        if value.upper() in ["TRUE", "FALSE"]:
            return value.upper() == "TRUE"

        # Convert the string literal
        if set(value) & {"'", '"'}:
            return value.strip("'\"")

        raise ValueError("Unknown literal")

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Column):
            return other.name == self.name and other.default_value == self.default_value
        return False

    def __repr__(self) -> str:
        return f"<Column name={self.name} default_value={self.default_value}>"


class Table:
    def __init__(self, sqlite: SQLite3, type_: str, name: str, table_name: str, page: int, sql: str):
        self.sqlite = sqlite
        self.type = type_
        self.name = name
        self.table_name = table_name
        self.page = page
        self.sql = sql
        self.columns = []
        self.primary_key = None

        self.is_view = type_ == "view"
        self.is_table = type_ in (None, "table")

        if self.is_table:
            self.primary_key, columns, _ = parse_table_columns_constraints(sql)
            self.columns = [Column(name, description) for name, description in columns]

    def __repr__(self) -> str:
        return f"<Table name={self.name} page={self.page}>"

    @property
    def snapshot(self) -> SnapshotIdentity:
        return self.sqlite.snapshot

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.token

    @property
    def schema_page(self) -> int:
        """The table structure page recorded in ``sqlite_master``."""
        return self.page

    @property
    def table_structure_page(self) -> int:
        return self.page

    @property
    def root_page(self) -> int:
        return self.page

    @property
    def schema_master_page(self) -> int:
        return 1

    @property
    def snapshot_identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def provenance(self) -> TableProvenance:
        return TableProvenance(self.snapshot, self.name, self.page, self.sql)

    @property
    def proof(self) -> TableProvenance:
        return self.provenance

    @property
    def join_proof(self) -> TableProvenance:
        return self.provenance

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        return self.snapshot.generation

    def columns_by_name(self) -> dict[str, Column]:
        """Return the table columns keyed by lowercase column name."""
        return {column.name.lower(): column for column in self.columns}

    def __iter__(self) -> Iterator[Row]:
        return self.rows()

    def row(self, idx: int) -> Row:
        return list(self.rows())[idx]

    def rows(self) -> Iterator[Row]:
        if self.is_view:
            raise JoinError(f"Cannot read rows directly from view {self.name!r}")
        for cell in walk_tree(self.sqlite, self.sqlite.page(self.page)):
            yield Row(self, cell)

    def join(
        self,
        other: Table | str,
        on: str | Sequence[str] | None = None,
        *,
        left_on: str | Sequence[str] | None = None,
        right_on: str | Sequence[str] | None = None,
        how: str = "inner",
        strict: bool = False,
    ) -> JoinResult:
        """Join this table with ``other`` and verify row/table/snapshot provenance.

        Args:
            other: Another :class:`Table`, or the name of a table in this database.
            on: Column name(s) to join on. Defaults to the primary key if it exists on both sides,
                otherwise all common column names.
            left_on: Column name(s) from this table.
            right_on: Column name(s) from ``other``.
            how: One of ``inner``, ``left``, ``right`` or ``full``.
            strict: Raise a :class:`~dissect.database.sqlite3.exception.JoinError` when provenance
                cannot be proven. When ``False`` (the default), an incomplete :class:`JoinResult` is
                returned with diagnostics and only the pairs that did prove out.

        Returns:
            A :class:`JoinResult` containing matched rows, both original rows and the provenance
            evidence for each side.
        """
        if isinstance(other, str):
            resolved = self.sqlite.table(other)
            if resolved is None:
                raise JoinError(f"Unknown right table: {other!r}")
            other = resolved
        if not isinstance(other, Table):
            raise TypeError("Can only join a Table with another Table or a table name")

        how = how.lower()
        if how not in ("inner", "left", "right", "full", "outer"):
            raise ValueError(f"Unsupported join type: {how!r}")
        if how == "outer":
            how = "full"

        left_keys, right_keys = _resolve_join_keys(self, other, on=on, left_on=left_on, right_on=right_on)

        diagnostics: list[MismatchDiagnostic] = []
        diagnostics.extend(_table_proof_diagnostics(self, other))
        if diagnostics:
            result = JoinResult(self, other, diagnostics=diagnostics, on=left_keys, how=how)
            if strict:
                raise _join_error(diagnostics, result)
            return result

        right_rows = list(other.rows())
        right_index: dict[tuple[Any, ...], list[Row]] = {}
        for right_row in right_rows:
            key = tuple(_row_value(right_row, column) for column in right_keys)
            right_index.setdefault(key, []).append(right_row)

        matches: list[JoinedRow] = []
        matched_right: set[int] = set()

        for left_row in self.rows():
            key = tuple(_row_value(left_row, column) for column in left_keys)
            candidates = right_index.get(key, [])
            row_matched = False
            for right_row in candidates:
                row_diagnostics = _row_proof_diagnostics(left_row, right_row)
                if row_diagnostics:
                    diagnostics.extend(row_diagnostics)
                    continue

                matches.append(JoinedRow(left_row, right_row, key))
                matched_right.add(id(right_row))
                row_matched = True

            if not row_matched and how in ("left", "full"):
                matches.append(JoinedRow(left_row, None, key))

        if how in ("right", "full"):
            for right_row in right_rows:
                if id(right_row) not in matched_right:
                    key = tuple(_row_value(right_row, column) for column in right_keys)
                    matches.append(JoinedRow(None, right_row, key))

        result = JoinResult(self, other, matches=matches, diagnostics=diagnostics, on=left_keys, how=how)
        if strict and diagnostics:
            raise _join_error(diagnostics, result)
        return result

    match = join
    relate = join
    join_with = join
    check = join


class Index:
    def __init__(self, sqlite: SQLite3, type_: str, name: str, table_name: str, page: int, sql: str):
        self.sqlite = sqlite
        self.type = type_
        self.name = name
        self.table_name = table_name
        self.page = page
        self.sql = sql

    def __repr__(self) -> str:
        return f"<Index name={self.name} page={self.page}>"


class Row:
    def __init__(self, table: Table, cell: Cell):
        self._table = table
        self._cell = cell
        self._values, self._unknowns = self._match_columns_to_values(table.columns, cell.values)

        # If there is no primary key or the primary key is a compound key,
        # primary_key will be None, but then all (primary key) columns will
        # already have a value assigned.
        primary_key = table.primary_key
        if primary_key and self._values.get(primary_key, None) is None and self._cell.key is not None:
            self._values[primary_key] = self._cell.key

    def _match_columns_to_values(self, columns: list[Column], values: list[Any]) -> tuple[dict[str, Any], list[Any]]:
        """Match all table columns to the cell values in this row.

        If there are any cell values with unknown column names
        they get added to the unknown list.
        """
        row_values = {}
        unknowns = []

        for column, value in itertools.zip_longest(columns, values, fillvalue=Empty):
            column_value = column.default_value if value is Empty else value
            if column is Empty:
                unknowns.append(column_value)
            else:
                row_values.update({column.name: column_value})

        return row_values, unknowns

    def __iter__(self) -> Iterator[tuple[str, Any]]:
        for col in self._table.columns:
            yield col.name, self[col.name]

    @property
    def table(self) -> Table:
        return self._table

    @property
    def sqlite(self) -> SQLite3:
        return self._table.sqlite

    @property
    def cell(self) -> Cell:
        return self._cell

    @property
    def snapshot(self) -> SnapshotIdentity:
        return self._table.snapshot

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.token

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        return self.snapshot.generation

    @property
    def table_page(self) -> int:
        return self._table.page

    @property
    def page_number(self) -> int:
        return self._cell.page.num

    @property
    def page_offset(self) -> int:
        return self._cell.offset

    @property
    def cell_index(self) -> int | None:
        return self._cell.index

    @property
    def cell_offset(self) -> int:
        return self._cell._offset

    @property
    def location(self) -> tuple[int, int]:
        return (self.page_number, self.page_offset)

    @property
    def position(self) -> tuple[int, int]:
        return self.location

    @property
    def row_position(self) -> tuple[int, int]:
        return self.location

    @property
    def table_structure_page(self) -> int:
        return self.table_page

    @property
    def snapshot_identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def provenance(self) -> JoinProof:
        return JoinProof(
            snapshot=self.snapshot,
            table=self._table.name,
            table_page=self._table.page,
            row_page=self.page_number,
            row_offset=self.page_offset,
            cell_index=self.cell_index,
            cell_offset=self.cell_offset,
            key=self._cell.key,
        )

    @property
    def proof(self) -> JoinProof:
        return self.provenance

    @property
    def source(self) -> JoinProof:
        return self.provenance

    @property
    def raw(self) -> bytes:
        """Raw cell payload backing this row."""
        return self._cell.data

    @property
    def data(self) -> bytes:
        return self.raw

    def __getitem__(self, key: str) -> Any:
        return self.get(key)

    def __getattr__(self, key: str) -> Any:
        try:
            return self[key]
        except KeyError:
            return object.__getattribute__(self, key)

    def __repr__(self) -> str:
        values = " ".join([f"{key}={value!r}" for key, value in self._values.items()])
        return f"<Row table={self._table.name} {values}>"

    def get(self, key: str, default: Any = None) -> Any:
        return self._values.get(key, default)


class Empty:
    pass


class Page:
    def __init__(self, sqlite: SQLite3, num: int):
        self.sqlite = sqlite
        self.num = num

        self.data = sqlite.raw_page(num)
        self.offset = (num - 1) * sqlite.page_size
        buf = memoryview(self.data)

        header_len = len(c_sqlite3.page_header)
        self.header = c_sqlite3.page_header(buf[:header_len])
        self.right_page = None

        if self.header.flags not in PAGE_TYPES:
            raise InvalidPageType("Unknown page type")

        fp = header_len
        if self.header.flags in (
            c_sqlite3.PAGE_TYPE_INTERIOR_INDEX,
            c_sqlite3.PAGE_TYPE_INTERIOR_TABLE,
        ):
            self.right_page = c_sqlite3.uint32(buf[fp : fp + 4])
            fp += 4

        self.cell_pointers = c_sqlite3.uint16[self.header.cell_count](buf[fp : fp + (self.header.cell_count * 2)])

        self.cell = lru_cache(256)(self.cell)

    def __repr__(self) -> str:
        page_type = PAGE_TYPES[self.header.flags]
        return f"<Page num={self.num} type={page_type} offset=0x{self.offset:x}>"

    def open(self) -> BytesIO:
        return BytesIO(self.data)

    def cell(self, num: int) -> Cell:
        if num >= self.header.cell_count or num < 0:
            raise IndexError("Invalid cell number")

        offset = self.cell_pointers[num]
        cell = Cell(self, offset)
        cell.index = num
        return cell

    def cells(self) -> Iterator[Cell]:
        for cell_num in range(self.header.cell_count):
            yield self.cell(cell_num)


class Cell:
    def __init__(self, page: Page, offset: int):
        self.page = page
        self.offset = offset
        self.index = None
        self._offset = offset - len(c_sqlite3.header) if page.num == 1 else offset

        self.size = None
        self.key = None
        self.left_page = None

        self._data = None
        self._types = None
        self._values = None

        sqlite = page.sqlite
        cell_buf = BytesIO(page.data[self._offset :])

        self.max_payload_size = (sqlite.usable_page_size - 12) * 64 // 255 - 23
        self.min_payload_size = (sqlite.usable_page_size - 12) * 32 // 255 - 23

        if page.header.flags == c_sqlite3.PAGE_TYPE_LEAF_TABLE:
            self.size = varint(cell_buf)
            self.key = varint(cell_buf)
            self.max_payload_size = sqlite.usable_page_size - 35
        elif page.header.flags == c_sqlite3.PAGE_TYPE_INTERIOR_TABLE:
            self.left_page = c_sqlite3.uint32(cell_buf)
            self.key = varint(cell_buf)
        elif page.header.flags == c_sqlite3.PAGE_TYPE_LEAF_INDEX:
            self.size = varint(cell_buf)
        elif page.header.flags == c_sqlite3.PAGE_TYPE_INTERIOR_INDEX:
            self.left_page = c_sqlite3.uint32(cell_buf)
            self.size = varint(cell_buf)
        else:
            raise InvalidPageType("Unknown page type")

        self._record_offset = cell_buf.tell()

    def __repr__(self) -> str:
        return f"<Cell page={self.page.num} offset=0x{self.offset:x}>"

    @property
    def location(self) -> tuple[int, int]:
        return (self.page.num, self.offset)

    @property
    def page_number(self) -> int:
        return self.page.num

    @property
    def cell_offset(self) -> int:
        return self._offset

    @property
    def data(self) -> bytes:
        if self.size is None:
            raise NoCellData("Cell has no data")

        if not self._data:
            offset = self._offset + self._record_offset
            page_data = self.page.data

            if self.size <= self.max_payload_size:
                size = max(self.size, 4)

                buf = page_data[offset : offset + size]
            else:
                # If the data does not fit in a single page, there is an
                # overflow. The last 4 bytes of the first page will contain the
                # next (overflow) page number. Each subsequent overflow page
                # will have the next overflow page in the first 4 bytes (which
                # are 0 if there is no next overflow page), followed by the
                # page data.
                result = []

                min_local = self.min_payload_size
                max_local = self.max_payload_size
                surplus = min_local + (self.size - min_local) % (self.page.sqlite.usable_page_size - 4)

                local_size = surplus if surplus <= max_local else min_local

                local_buf = page_data[offset : offset + local_size + 4]
                result.append(local_buf[:-4])

                overflow_page = c_sqlite3.uint32(local_buf[-4:])
                overflow_size = self.size - local_size

                while overflow_page:
                    # page_size is the total page size, including the 4 bytes
                    # for the next overflow page in front of the page data.
                    # overflow_size is the size of the page data without the
                    # extra 4 bytes for the next overflow page, so it needs to
                    # be added.
                    data_size = min(overflow_size + 4, self.page.sqlite.usable_page_size)
                    page_buf = self.page.sqlite.raw_page(overflow_page)[:data_size]

                    overflow_page = c_sqlite3.uint32(page_buf[:4])
                    result.append(page_buf[4:])

                buf = b"".join(result)

            self._data = buf

        return self._data

    def _read_record(self) -> None:
        self._types, self._values = read_record(BytesIO(self.data), self.page.sqlite.encoding)

    @property
    def types(self) -> list[int]:
        if not self._types:
            self._read_record()

        return self._types

    @property
    def values(self) -> list[int | float | str | bytes | None]:
        if not self._values:
            self._read_record()

        return self._values


def walk_tree(sqlite: SQLite3, page: Page) -> Iterator[Cell]:
    if page.header.flags in (
        c_sqlite3.PAGE_TYPE_LEAF_TABLE,
        c_sqlite3.PAGE_TYPE_LEAF_INDEX,
    ):
        for cell in page.cells():
            yield cell
    else:
        for cell in page.cells():
            left_page = sqlite.page(cell.left_page)
            for cell in walk_tree(sqlite, left_page):
                yield cell

        right_page = sqlite.page(page.right_page)
        for cell in walk_tree(sqlite, right_page):
            yield cell


def read_record(fh: BinaryIO, encoding: str) -> tuple[list[int], list[int | float | str | bytes | None]]:
    start = fh.tell()
    size = varint(fh)
    end = start + size

    types = []
    while fh.tell() < end:
        types.append(varint(fh))

    values = []
    for type_ in types:
        if type_ in SERIAL_TYPES:
            val = SERIAL_TYPES[type_](fh)
        else:
            if type_ % 2 == 0:
                val = fh.read((type_ - 12) // 2)
            else:
                try:
                    val = fh.read((type_ - 13) // 2).decode(encoding)
                except UnicodeDecodeError as e:
                    val = e.object

        values.append(val)

    return types, values


def varint(fh: BinaryIO) -> int:
    byte_num = 0
    value = 0

    while True:
        val = ord(fh.read(1))

        if byte_num == 8:
            value |= val
            return value

        value |= val & 0x7F
        if val & 0x80:
            value = value << 7
            byte_num += 1
        else:
            return value


def _normalize_keys(value: str | Sequence[str] | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _snapshot_path(path: Path | None) -> str | None:
    if path is None:
        return None
    if path.exists():
        return str(path.resolve())
    return str(path)


def _stream_digest(fh: BinaryIO) -> str | None:
    """Hash a file-like object's content without changing its current position."""
    try:
        position = fh.tell()
        fh.seek(0)
    except (AttributeError, OSError):
        return None

    digest = hashlib.sha256()
    try:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    except (AttributeError, OSError):
        return None
    finally:
        try:
            fh.seek(position)
        except (AttributeError, OSError):
            pass

    return digest.hexdigest()


def _has_column(table: Table, name: str) -> bool:
    lowered = name.lower()
    return any(column.name.lower() == lowered for column in table.columns)


def _row_value(row: Row, name: str) -> Any:
    if name in row._values:
        return row._values[name]

    lowered = name.lower()
    for column in row._table.columns:
        if column.name.lower() == lowered:
            return row._values.get(column.name)

    raise KeyError(name)


def _table_key(table: Table) -> str | None:
    if table.primary_key:
        return table.primary_key
    if _has_column(table, "id"):
        return next(column.name for column in table.columns if column.name.lower() == "id")
    return None


def _foreign_key_hint(table: Table, target: Table) -> str | None:
    """Find a ``<target>_id`` style column that references the target table's primary key."""
    target_name = target.name.lower()
    base_name = target_name.removesuffix("s")
    candidates = {f"{target_name}_id", f"{base_name}_id", f"{target_name}id", f"{base_name}id"}
    for column in table.columns:
        if column.name.lower() in candidates:
            return column.name
    return None


def _resolve_join_keys(
    left: Table,
    right: Table,
    *,
    on: str | Sequence[str] | None,
    left_on: str | Sequence[str] | None,
    right_on: str | Sequence[str] | None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if left_on is not None or right_on is not None:
        if left_on is None or right_on is None:
            raise JoinError("Both left_on and right_on are required when specifying either side")
        left_keys = _normalize_keys(left_on)
        right_keys = _normalize_keys(right_on)
    elif on is not None:
        left_keys = right_keys = _normalize_keys(on)
    else:
        right_key = _table_key(right)
        left_key = _table_key(left)
        left_hint = _foreign_key_hint(left, right)
        right_hint = _foreign_key_hint(right, left)

        if left_hint and right_key:
            left_keys, right_keys = (left_hint,), (right_key,)
        elif right_hint and left_key:
            left_keys, right_keys = (left_key,), (right_hint,)
        elif left.primary_key and _has_column(right, left.primary_key):
            left_keys = right_keys = (left.primary_key,)
        else:
            common = [column.name for column in left.columns if _has_column(right, column.name)]
            if not common:
                raise JoinError(f"No common columns found between {left.name!r} and {right.name!r}")
            left_keys = right_keys = tuple(common)

    missing_left = [name for name in left_keys if not _has_column(left, name)]
    missing_right = [name for name in right_keys if not _has_column(right, name)]
    if missing_left or missing_right:
        raise JoinError(
            f"Missing join columns: left={missing_left or None}, right={missing_right or None}",
        )

    return left_keys, right_keys


def _table_proof_diagnostics(left: Table, right: Table) -> list[MismatchDiagnostic]:
    diagnostics = []
    left_snapshot = left.snapshot
    right_snapshot = right.snapshot

    if not left_snapshot.same_generation(right_snapshot):
        comparisons = (
            ("snapshot.change_counter", left_snapshot.change_counter, right_snapshot.change_counter),
            ("snapshot.schema_cookie", left_snapshot.schema_cookie, right_snapshot.schema_cookie),
            ("snapshot.page_count", left_snapshot.page_count, right_snapshot.page_count),
            ("snapshot.checkpoint", left_snapshot.checkpoint, right_snapshot.checkpoint),
            ("snapshot.salt1", left_snapshot.salt1, right_snapshot.salt1),
            ("snapshot.wal_sequence", left_snapshot.wal_sequence, right_snapshot.wal_sequence),
        )
        differences = [
            MismatchDiagnostic(
                field, "snapshot generation mismatch", left_value, right_value, left.provenance, right.provenance
            )
            for field, left_value, right_value in comparisons
            if left_value != right_value
        ]
        if differences:
            diagnostics.extend(differences)
        else:
            left_digest = left_snapshot.content_digest()
            right_digest = right_snapshot.content_digest()
            if left_digest is not None and right_digest is not None and left_digest != right_digest:
                diagnostics.append(
                    MismatchDiagnostic(
                        "snapshot.content_digest",
                        "snapshot content fingerprint mismatch",
                        left_digest,
                        right_digest,
                        left.provenance,
                        right.provenance,
                    )
                )
            diagnostics.append(
                MismatchDiagnostic(
                    "snapshot.generation",
                    "snapshots do not share a generation",
                    left_snapshot.token,
                    right_snapshot.token,
                    left.provenance,
                    right.provenance,
                )
            )

    # When both sides are the same logical table, their schema page and definition must also agree.
    if left.name.lower() == right.name.lower():
        if left.page != right.page:
            diagnostics.append(
                MismatchDiagnostic(
                    "table.page",
                    "table structure page mismatch",
                    left.page,
                    right.page,
                    left.provenance,
                    right.provenance,
                )
            )
        left_columns = [column.name for column in left.columns]
        right_columns = [column.name for column in right.columns]
        if left_columns != right_columns:
            diagnostics.append(
                MismatchDiagnostic(
                    "table.columns",
                    "column definitions mismatch",
                    left_columns,
                    right_columns,
                    left.provenance,
                    right.provenance,
                )
            )
        if left.sql != right.sql:
            diagnostics.append(
                MismatchDiagnostic(
                    "table.sql",
                    "table definition mismatch",
                    left.sql,
                    right.sql,
                    left.provenance,
                    right.provenance,
                )
            )

    return diagnostics


def _row_proof_diagnostics(left: Row, right: Row) -> list[MismatchDiagnostic]:
    diagnostics = []
    if not left.snapshot.same_generation(right.snapshot):
        diagnostics.append(
            MismatchDiagnostic(
                "row.snapshot",
                "row sources belong to different snapshot generations",
                left.snapshot.token,
                right.snapshot.token,
                left.provenance,
                right.provenance,
            )
        )

    if left.table.name.lower() == right.table.name.lower() and left.table.page != right.table.page:
        diagnostics.append(
            MismatchDiagnostic(
                "row.table_page",
                "rows reference different table structure pages",
                left.table.page,
                right.table.page,
                left.provenance,
                right.provenance,
            )
        )

    return diagnostics


def _join_error(diagnostics: list[MismatchDiagnostic], result: JoinResult) -> JoinError:
    error_type = IncompleteRelationError
    prefix = "Incomplete relation"
    if any(diagnostic.field.startswith(("snapshot", "row.snapshot")) for diagnostic in diagnostics):
        error_type = SourceMismatchError
        prefix = "Join source mismatch"

    message = f"{prefix}: " + "; ".join(str(diagnostic) for diagnostic in diagnostics)

    return error_type(message, diagnostics, left=result.left, right=result.right, result=result)


def join_rows(
    left_rows: Iterable[Row],
    right_rows: Iterable[Row],
    on: str | Sequence[str] | None = None,
    *,
    left_on: str | Sequence[str] | None = None,
    right_on: str | Sequence[str] | None = None,
    how: str = "inner",
    strict: bool = False,
) -> JoinResult:
    """Join two sequences of already-read rows while proving that their sources are compatible.

    This is useful for externally assembled query views, where rows from different copies can end up
    interleaved before the join is performed. Rows that cannot be proven to share a snapshot generation
    are reported as mismatch diagnostics and are never emitted as a matched pair.
    """
    how = how.lower()
    if how == "outer":
        how = "full"
    if how not in ("inner", "left", "right", "full"):
        raise ValueError(f"Unsupported join type: {how!r}")

    left = list(left_rows)
    right = list(right_rows)
    left_table = left[0].table if left else None
    right_table = right[0].table if right else None
    diagnostics: list[MismatchDiagnostic] = []

    if left_table is not None and right_table is not None:
        left_keys, right_keys = _resolve_join_keys(left_table, right_table, on=on, left_on=left_on, right_on=right_on)
        left_generations = {row.snapshot.generation for row in left}
        right_generations = {row.snapshot.generation for row in right}
        if len(left_generations) == 1 and len(right_generations) == 1 and left_generations != right_generations:
            diagnostics.extend(_table_proof_diagnostics(left_table, right_table))
    else:
        explicit = on if on is not None else left_on
        left_keys = _normalize_keys(explicit) or _normalize_keys(right_on)
        right_keys = _normalize_keys(right_on if right_on is not None else on)
        if not left_keys and not right_keys:
            left_keys = right_keys = ()

    if diagnostics:
        result = JoinResult(left_table, right_table, diagnostics=diagnostics, on=left_keys, how=how)
        if strict:
            raise _join_error(diagnostics, result)
        return result

    if not left_keys and (left or right):
        raise JoinError("Cannot determine join columns for row sequences")

    right_index: dict[tuple[Any, ...], list[Row]] = {}
    for right_row in right:
        key = tuple(_row_value(right_row, column) for column in right_keys)
        right_index.setdefault(key, []).append(right_row)

    matches: list[JoinedRow] = []
    matched_right: set[int] = set()
    for left_row in left:
        key = tuple(_row_value(left_row, column) for column in left_keys)
        row_matched = False
        for right_row in right_index.get(key, []):
            row_diagnostics = _row_proof_diagnostics(left_row, right_row)
            if row_diagnostics:
                diagnostics.extend(row_diagnostics)
                continue
            matches.append(JoinedRow(left_row, right_row, key))
            matched_right.add(id(right_row))
            row_matched = True

        if not row_matched and how in ("left", "full"):
            matches.append(JoinedRow(left_row, None, key))

    if how in ("right", "full"):
        for right_row in right:
            if id(right_row) not in matched_right:
                key = tuple(_row_value(right_row, column) for column in right_keys)
                matches.append(JoinedRow(None, right_row, key))

    result = JoinResult(left_table, right_table, matches=matches, diagnostics=diagnostics, on=left_keys, how=how)
    if strict and diagnostics:
        raise _join_error(diagnostics, result)
    return result


def join(
    left: Table,
    right: Table | str,
    on: str | Sequence[str] | None = None,
    *,
    left_on: str | Sequence[str] | None = None,
    right_on: str | Sequence[str] | None = None,
    how: str = "inner",
    strict: bool = False,
) -> JoinResult:
    """Join two tables while proving their snapshot, schema page and row locations."""
    return left.join(
        right,
        on=on,
        left_on=left_on,
        right_on=right_on,
        how=how,
        strict=strict,
    )


join_tables = join
