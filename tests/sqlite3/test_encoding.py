from __future__ import annotations

import sqlite3
import struct
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3.sqlite3 import SQLite3, Table, read_record_details

if TYPE_CHECKING:
    from pathlib import Path


ENCODINGS = {
    "UTF-8": (1, "utf-8"),
    "UTF-16le": (2, "utf-16-le"),
    "UTF-16be": (3, "utf-16-be"),
}


def create_database(path: Path, encoding: str) -> Path:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size=1024")
    connection.execute(f'PRAGMA encoding="{encoding}"')
    connection.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, name TEXT, number INTEGER)")
    connection.execute("INSERT INTO records (name, number) VALUES (?, ?)", ("hello world", 42))
    connection.commit()
    connection.close()
    return path


@pytest.mark.parametrize(
    ("encoding", "text_encoding", "python_encoding"), [(key, *value) for key, value in ENCODINGS.items()]
)
def test_record_value_details(tmp_path: Path, encoding: str, text_encoding: int, python_encoding: str) -> None:
    path = create_database(tmp_path / "records.db", encoding)

    with SQLite3(path) as db:
        assert db.text_encoding == text_encoding
        assert db.declared_encoding == python_encoding
        assert db.encoding == python_encoding
        assert db.encoding_conversion == python_encoding
        assert not db.encoding_uncertain

        table = db.table("records")
        row = table.row(0)
        assert row.rowid == 1
        assert row.name == "hello world"
        assert row.number == 42

        name = row.detail("name")
        number = row.detail("number")
        assert name.value == "hello world"
        assert isinstance(name.value, str)
        assert name.raw == "hello world".encode(python_encoding)
        assert name.encoding == python_encoding
        assert name.declared_encoding == python_encoding
        assert name.rowid == 1
        assert number.value == 42
        assert isinstance(number.value, int)

        relative_start = name.start - row.cell.record_start
        relative_end = name.end - row.cell.record_start
        assert name.raw == row.cell.read_range(relative_start, relative_end)
        assert name.raw == db.read_range(name.start, name.size)


def test_record_value_details_keep_unknown_text_source() -> None:
    data = b"\x02\x65\x80\x81\x82\x83"

    record = read_record_details(BytesIO(data), "utf-8", base_offset=100, rowid=7)
    value = record.details[0]

    assert value.value == b"\x80\x81\x82\x83"
    assert value.raw == b"\x80\x81\x82\x83"
    assert value.rowid == 7
    assert value.start == 102
    assert value.end == 106
    assert value.uncertain
    assert value.raw == data[value.offset : value.offset + value.size]


def test_encoding_changes_text_byte_interval(tmp_path: Path) -> None:
    intervals = {}

    for encoding in ENCODINGS:
        path = create_database(tmp_path / f"records-{encoding}.db", encoding)
        with SQLite3(path) as db:
            detail = db.table("records").row(0).detail("name")
            intervals[encoding] = detail.interval

    assert intervals["UTF-8"] != intervals["UTF-16le"]
    assert intervals["UTF-16le"] == intervals["UTF-16be"]


def test_unknown_declared_encoding_uses_utf8_but_marks_uncertain(tmp_path: Path) -> None:
    path = create_database(tmp_path / "records.db", "UTF-8")
    with path.open("r+b") as fh:
        fh.seek(56)
        fh.write(struct.pack(">I", 0))

    with SQLite3(path) as db:
        assert db.text_encoding == 0
        assert db.declared_encoding is None
        assert db.encoding == "utf-8"
        assert db.encoding_conversion == "utf-8"
        assert db.encoding_uncertain

        row = db.table("records").row(0)
        detail = row.detail("name")
        assert row.rowid == 1
        assert detail.value == "hello world"
        assert isinstance(detail.value, str)
        assert detail.encoding == "utf-8"
        assert detail.declared_encoding is None
        assert detail.raw == b"hello world"


def test_encoding_mismatch_preserves_rowid_and_raw_range(tmp_path: Path) -> None:
    path = tmp_path / "records.db"
    schema = "CREATE TABLE records (id INTEGER PRIMARY KEY, name TEXT, status TEXT, number INTEGER)"
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size=1024")
    connection.execute('PRAGMA encoding="UTF-8"')
    connection.execute(schema)
    connection.execute("INSERT INTO records (name, status, number) VALUES (?, ?, ?)", ("hello world", "normal", 42))
    connection.commit()
    connection.close()

    with path.open("r+b") as fh:
        fh.seek(56)
        fh.write(struct.pack(">I", 2))

    with SQLite3(path) as db:
        assert db.declared_encoding == "utf-16-le"

        table = Table(db, "table", "records", "records", 2, schema)
        row = table.row(0)
        detail = row.column_detail("name")

        assert row.rowid == 1
        assert detail.value == b"hello world"
        assert detail.uncertain
        assert detail.rowid == row.rowid
        assert detail.raw == b"hello world"
        assert detail.raw == row.cell.read_range(detail.offset, detail.offset + detail.size)
        assert row.column_detail("number").value == 42
        assert isinstance(row.column_detail("status").value, str)
