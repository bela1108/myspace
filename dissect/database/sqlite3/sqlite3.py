from __future__ import annotations

import itertools
import re
import struct
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3
from dissect.database.sqlite3.exception import (
    InvalidDatabase,
    InvalidPageNumber,
    InvalidPageType,
    NoCellData,
)
from dissect.database.sqlite3.util import parse_table_columns_constraints
from dissect.database.sqlite3.wal import WAL

if TYPE_CHECKING:
    from collections.abc import Iterator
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

        self.text_encoding = self.header.text_encoding
        self.declared_encoding = ENCODING.get(self.text_encoding)
        self.encoding = self.declared_encoding or "utf-8"
        self.encoding_conversion = self.encoding
        self.encoding_uncertain = self.declared_encoding is None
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
        if self.wal and isinstance(checkpoint, int):
            if checkpoint < 0 or checkpoint >= len(self.wal.checkpoints):
                raise IndexError("WAL checkpoint index out of range")
            self.checkpoint = self.wal.checkpoints[checkpoint]
        else:
            self.checkpoint = checkpoint

        # Determine the highest page count we have encountered while parsing the SQLite3 header and optionally WAL.
        self.page_count = max(self.header.page_count, self.wal.highest_page_num) if self.wal else self.header.page_count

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

    def table(self, name: str) -> Table | None:
        name = name.lower()
        for table in self.tables():
            if table.name.lower() == name:
                return table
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

    def read_range(self, offset: int, length: int | None = None) -> bytes:
        """Read an absolute byte range from the database file without modifying it."""
        position = self.fh.tell()
        self.fh.seek(offset)
        data = self.fh.read() if length is None else self.fh.read(length)
        self.fh.seek(position)
        return data

    @property
    def encoding_details(self) -> dict[str, int | str | bool | None]:
        """Return the declared encoding and the conversion used to interpret it."""
        return {
            "text_encoding": self.text_encoding,
            "declared": self.declared_encoding,
            "conversion": self.encoding_conversion,
            "uncertain": self.encoding_uncertain,
        }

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

        self.primary_key, columns, _ = parse_table_columns_constraints(sql)
        self.columns = [Column(name, description) for name, description in columns]

    def __repr__(self) -> str:
        return f"<Table name={self.name} page={self.page}>"

    def __iter__(self) -> Iterator[Row]:
        return self.rows()

    def row(self, idx: int) -> Row:
        return list(self.rows())[idx]

    def rows(self) -> Iterator[Row]:
        for cell in walk_tree(self.sqlite, self.sqlite.page(self.page)):
            yield Row(self, cell)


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

    @property
    def cell(self) -> Cell:
        return self._cell

    @property
    def rowid(self) -> int | None:
        return self._cell.key

    @property
    def key(self) -> int | None:
        return self.rowid

    @property
    def raw(self) -> bytes:
        return self._cell.data

    @property
    def data(self) -> bytes:
        return self.raw

    @property
    def raw_start(self) -> int:
        return self._cell.record_start

    @property
    def raw_end(self) -> int:
        return self._cell.record_end

    @property
    def interval(self) -> tuple[int, int]:
        return (self.raw_start, self.raw_end)

    @property
    def details(self) -> dict[str, RecordValue]:
        return self._match_columns_to_details(self._table.columns, self._cell.details)

    @property
    def column_details(self) -> dict[str, RecordValue]:
        return self.details

    def detail(self, key: str) -> RecordValue | None:
        return self.details.get(key)

    def column_detail(self, key: str) -> RecordValue | None:
        return self.detail(key)

    def _match_columns_to_details(self, columns: list[Column], details: list[RecordValue]) -> dict[str, RecordValue]:
        result = {}
        for column, detail in zip(columns, details, strict=False):
            result[column.name] = detail
        return result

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
        self.data_offset = self.offset + len(c_sqlite3.header) if num == 1 else self.offset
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
        return Cell(self, offset)

    def cells(self) -> Iterator[Cell]:
        for cell_num in range(self.header.cell_count):
            yield self.cell(cell_num)


class Cell:
    def __init__(self, page: Page, offset: int):
        self.page = page
        self.offset = offset
        self._offset = offset - len(c_sqlite3.header) if page.num == 1 else offset

        self.size = None
        self.key = None
        self.left_page = None

        self._data = None
        self._types = None
        self._values = None
        self._record = None
        self._details = None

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
    def rowid(self) -> int | None:
        return self.key

    @property
    def absolute_offset(self) -> int:
        """Absolute offset of the cell within the database file."""
        return self.page.data_offset + self._offset

    @property
    def record_start(self) -> int:
        """Absolute offset of the record payload, including its size varint."""
        return self.absolute_offset + self._record_offset

    @property
    def data_offset(self) -> int:
        return self.record_start

    @property
    def raw_start(self) -> int:
        return self.record_start

    @property
    def record_end(self) -> int:
        return self.record_start + len(self.data)

    @property
    def raw_end(self) -> int:
        return self.record_end

    @property
    def data(self) -> bytes:
        if self.size is None:
            raise NoCellData("Cell has no data")

        if self._data is None:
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

    @property
    def raw(self) -> bytes:
        return self.data

    def read_range(self, start: int = 0, end: int | None = None) -> bytes:
        """Read a range from the logical record payload so it can be re-examined."""
        return self.data[start:end]

    def _read_record(self) -> None:
        sqlite = self.page.sqlite
        self._record = read_record_details(
            BytesIO(self.data),
            sqlite.encoding,
            base_offset=self.record_start,
            rowid=self.key,
            cell=self,
            declared_encoding=sqlite.declared_encoding,
        )
        self._types = self._record.types
        self._values = self._record.values
        self._details = self._record.details

    @property
    def record(self) -> Record:
        if self._record is None:
            self._read_record()

        return self._record

    @property
    def types(self) -> list[int]:
        if self._record is None:
            self._read_record()

        return self._types

    @property
    def values(self) -> list[int | float | str | bytes | None]:
        if self._record is None:
            self._read_record()

        return self._values

    @property
    def details(self) -> list[RecordValue]:
        if self._record is None:
            self._read_record()

        return self._details

    @property
    def column_details(self) -> list[RecordValue]:
        return self.details

    @property
    def value_offsets(self) -> list[tuple[int, int]]:
        return [(detail.start, detail.end) for detail in self.details]

    @property
    def value_ranges(self) -> list[tuple[int, int]]:
        return self.value_offsets

    @property
    def offsets(self) -> list[tuple[int, int]]:
        return self.value_offsets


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


class RecordValue:
    """A single value in a SQLite record, with its source byte range."""

    def __init__(
        self,
        serial_type: int,
        value: float | str | bytes | None,
        raw: bytes,
        offset: int,
        base_offset: int,
        encoding: str | None = None,
        declared_encoding: str | None = None,
        rowid: int | None = None,
        cell: Cell | None = None,
        decode_error: Exception | None = None,
    ):
        self.serial_type = serial_type
        self.value = value
        self.raw = raw
        self.offset = offset
        self.start = base_offset + offset
        self.end = self.start + len(raw)
        self.encoding = encoding
        self.declared_encoding = declared_encoding
        self.rowid = rowid
        self.cell = cell
        self.decode_error = decode_error

    @property
    def type(self) -> int:
        return self.serial_type

    @property
    def value_type(self) -> type:
        return type(self.value)

    @property
    def conversion(self) -> str | None:
        return self.encoding

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def length(self) -> int:
        return self.size

    @property
    def raw_start(self) -> int:
        return self.start

    @property
    def absolute_start(self) -> int:
        return self.start

    @property
    def raw_end(self) -> int:
        return self.end

    @property
    def absolute_end(self) -> int:
        return self.end

    @property
    def raw_data(self) -> bytes:
        return self.raw

    @property
    def data(self) -> bytes:
        return self.raw

    @property
    def record_offset(self) -> int:
        return self.offset

    @property
    def file_offset(self) -> int:
        return self.start

    @property
    def bounds(self) -> tuple[int, int]:
        return (self.start, self.end)

    @property
    def range(self) -> range:
        return range(self.start, self.end)

    @property
    def interval(self) -> tuple[int, int]:
        return (self.start, self.end)

    @property
    def decoded(self) -> bool:
        return self.encoding is not None and self.decode_error is None

    @property
    def is_text(self) -> bool:
        return self.serial_type >= 13 and self.serial_type % 2 == 1

    @property
    def is_blob(self) -> bool:
        return self.serial_type >= 12 and self.serial_type % 2 == 0

    @property
    def uncertain(self) -> bool:
        return self.decode_error is not None or (self.is_text and self.encoding is None)

    def __repr__(self) -> str:
        return f"<RecordValue type={self.serial_type} offset=0x{self.offset:x} size={self.size} value={self.value!r}>"


class Record:
    """A parsed SQLite record and the details of every value it contains."""

    def __init__(self, types: list[int], values: list[Any], details: list[RecordValue], size: int, start: int):
        self.types = types
        self.values = values
        self.details = details
        self.size = size
        self.start = start
        self.end = start + size

    @property
    def offsets(self) -> list[tuple[int, int]]:
        return [(detail.start, detail.end) for detail in self.details]

    def __iter__(self) -> Iterator[RecordValue]:
        return iter(self.details)


def _serial_type_size(serial_type: int) -> int:
    if serial_type in (0, 8, 9):
        return 0
    if serial_type in (1, 2, 3, 4, 5, 6):
        return (1, 2, 3, 4, 6, 8)[serial_type - 1]
    if serial_type == 7:
        return 8
    if serial_type % 2 == 0:
        return max((serial_type - 12) // 2, 0)
    return max((serial_type - 13) // 2, 0)


def read_record_details(
    fh: BinaryIO,
    encoding: str,
    base_offset: int = 0,
    rowid: int | None = None,
    cell: Cell | None = None,
    declared_encoding: str | None = None,
) -> Record:
    """Parse a SQLite record while retaining the original byte span of every value."""
    start = fh.tell()
    header_size = varint(fh)
    header_end = start + header_size

    types = []
    while fh.tell() < header_end:
        types.append(varint(fh))

    values = []
    details = []
    for serial_type in types:
        value_size = _serial_type_size(serial_type)
        offset = fh.tell() - start
        raw = fh.read(value_size)
        encoding_used = None
        decode_error = None

        if serial_type == 0:
            value = None
        elif serial_type in (8, 9):
            value = serial_type - 8
        elif 1 <= serial_type <= 6:
            value = int.from_bytes(raw, "big", signed=True)
        elif serial_type == 7:
            if len(raw) == 8:
                value = struct.unpack(">d", raw)[0]
            else:
                value = raw
                decode_error = ValueError(f"Invalid 64-bit float value, got {len(raw)} bytes")
        elif serial_type % 2 == 0:
            value = raw
        else:
            encoding_used = encoding
            try:
                value = raw.decode(encoding)
            except UnicodeDecodeError as e:
                value = e.object
                decode_error = e
            except LookupError as e:
                value = raw
                decode_error = e

        values.append(value)
        details.append(
            RecordValue(
                serial_type,
                value,
                raw,
                offset,
                base_offset + start,
                encoding=encoding_used,
                declared_encoding=declared_encoding,
                rowid=rowid,
                cell=cell,
                decode_error=decode_error,
            )
        )

    end = fh.tell()
    return Record(types, values, details, end - start, base_offset + start)


def read_record(fh: BinaryIO, encoding: str) -> tuple[list[int], list[int | float | str | bytes | None]]:
    record = read_record_details(fh, encoding)
    return record.types, record.values


def varint(fh: BinaryIO) -> int:
    byte_num = 0
    value = 0

    while True:
        byte = fh.read(1)
        if not byte:
            raise ValueError("Unexpected end of data while reading varint")
        val = ord(byte)

        if byte_num == 8:
            value |= val
            return value

        value |= val & 0x7F
        if val & 0x80:
            value = value << 7
            byte_num += 1
        else:
            return value
