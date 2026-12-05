from __future__ import annotations

import shutil
import sqlite3
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3 import SourceMismatchError, SQLite3, join_rows

if TYPE_CHECKING:
    from pathlib import Path


SCHEMA = """
CREATE TABLE cases (
    id INTEGER PRIMARY KEY,
    person_id INTEGER,
    title TEXT
);
CREATE TABLE persons (
    id INTEGER PRIMARY KEY,
    name TEXT,
    case_id INTEGER
);
INSERT INTO cases VALUES (1, 10, 'alpha');
INSERT INTO cases VALUES (2, 11, 'beta');
INSERT INTO persons VALUES (10, 'Alice', 1);
INSERT INTO persons VALUES (11, 'Bob', 2);
"""


def create_database(path: Path) -> Path:
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA)
    connection.commit()
    connection.close()
    return path


def add_person(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute("INSERT INTO persons VALUES (12, 'Carol', 3)")
    connection.commit()
    connection.close()


def test_join_same_snapshot(tmp_path: Path) -> None:
    path = create_database(tmp_path / "cases.sqlite")

    with SQLite3(path) as database:
        cases = database.table("cases")
        persons = database.table("persons")
        assert cases is not None
        assert persons is not None

        assert cases.provenance.schema_page == cases.page
        assert persons.provenance.schema_page == persons.page

        result = cases.join(persons, left_on="person_id", right_on="id")

        assert result.complete
        assert len(result) == 2

        for match in result:
            assert match.left.title in ("alpha", "beta")
            assert match.right.name in ("Alice", "Bob")
            assert match.evidence[0] is not None
            assert match.evidence[1] is not None

            left_proof, right_proof = match.evidence
            assert left_proof.table == "cases"
            assert left_proof.table_page == cases.page
            assert left_proof.row_page >= 1
            assert left_proof.row_offset >= 0
            assert right_proof.table == "persons"
            assert right_proof.snapshot.same_generation(left_proof.snapshot)


def test_join_same_generation_copies(tmp_path: Path) -> None:
    first = create_database(tmp_path / "first.sqlite")
    second = tmp_path / "second.sqlite"
    shutil.copy(first, second)

    with SQLite3(first) as left_db, SQLite3(second) as right_db:
        left = left_db.table("cases")
        right = right_db.table("persons")
        assert left is not None
        assert right is not None

        result = left.join(right, left_on="person_id", right_on="id")

        assert result.complete
        assert len(result) == 2
        assert result.matches[0].left.snapshot.source != result.matches[0].right.snapshot.source
        assert result.matches[0].left.snapshot.same_generation(result.matches[0].right.snapshot)


def test_independent_database_with_equal_headers_is_not_same_generation(tmp_path: Path) -> None:
    first = create_database(tmp_path / "first.sqlite")
    second = tmp_path / "second.sqlite"

    connection = sqlite3.connect(second)
    connection.executescript(SCHEMA.replace("'Bob'", "'Bobby'"))
    connection.commit()
    connection.close()

    with SQLite3(first) as left_db, SQLite3(second) as right_db:
        left = left_db.table("cases")
        right = right_db.table("persons")
        assert left is not None
        assert right is not None

        result = left.join(right, left_on="person_id", right_on="id")

        assert not result.complete
        assert result.matches == []
        assert any(diagnostic.field.startswith("snapshot") for diagnostic in result.diagnostics)


def test_join_different_generations_is_refused(tmp_path: Path) -> None:
    first = create_database(tmp_path / "first.sqlite")
    second = tmp_path / "second.sqlite"
    shutil.copy(first, second)
    add_person(second)

    with SQLite3(first) as left_db, SQLite3(second) as right_db:
        left = left_db.table("cases")
        right = right_db.table("persons")
        assert left is not None
        assert right is not None

        with pytest.raises(SourceMismatchError) as exc_info:
            left.join(right, left_on="person_id", right_on="id", strict=True)

        diagnostics = exc_info.value.diagnostics
        assert diagnostics
        assert any(diagnostic.field == "snapshot.change_counter" for diagnostic in diagnostics)

        incomplete = exc_info.value.result
        assert not incomplete.complete
        assert incomplete.matches == []


def test_join_non_strict_returns_diagnostics(tmp_path: Path) -> None:
    first = create_database(tmp_path / "first.sqlite")
    second = tmp_path / "second.sqlite"
    shutil.copy(first, second)
    add_person(second)

    with SQLite3(first) as left_db, SQLite3(second) as right_db:
        left = left_db.table("cases")
        right = right_db.table("persons")
        assert left is not None
        assert right is not None

        result = left.join(right, left_on="person_id", right_on="id", strict=False)

        assert not result.complete
        assert result.matches == []
        assert result.relation is None
        assert result.diagnostics


def test_interleaved_row_sources_are_diagnosed(tmp_path: Path) -> None:
    first = create_database(tmp_path / "first.sqlite")
    second = tmp_path / "second.sqlite"
    shutil.copy(first, second)
    add_person(second)

    with SQLite3(first) as first_db, SQLite3(second) as second_db:
        left_cases = list(first_db.table("cases"))
        right_persons = list(second_db.table("persons"))

        result = join_rows(left_cases, right_persons, left_on="person_id", right_on="id", strict=False)

        assert not result.complete
        assert result.matches == []
        assert result.diagnostics


def test_database_join_by_name(tmp_path: Path) -> None:
    path = create_database(tmp_path / "cases.sqlite")

    with SQLite3(path) as database:
        result = database.join("cases", "persons", left_on="person_id", right_on="id")

        assert result.complete
        assert len(result) == 2
