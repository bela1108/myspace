from __future__ import annotations

import json
import shutil
import sqlite3
from typing import TYPE_CHECKING

from dissect.database.sqlite3 import Capture, SQLite3, compare, review
from dissect.database.sqlite3.review import main

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _roster(path: Path) -> SQLite3:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE roster (name TEXT, team TEXT)")
    connection.executemany(
        "INSERT INTO roster VALUES (?, ?)",
        [
            ("alice", "a"),
            ("alice", "a"),
            ("bob", "b"),
            ("alice", "a"),
            ("carol", "c"),
        ],
    )
    connection.commit()
    connection.close()

    return SQLite3(path)


def test_native_row_location(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    table = db.table("roster")

    rows = list(table.rows())
    assert [row.rowid for row in rows] == [1, 2, 3, 4, 5]
    assert len({(row.page, row.offset) for row in rows}) == 5
    assert all(row.location.table == "roster" for row in rows)
    assert table.row_by_rowid(3).name == "bob"
    assert [row.rowid for row in table.rows_between(2, 4)] == [2, 3, 4]

    db.close()


def test_review_preserves_duplicate_values(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    table = db.table("roster")
    rows = list(table.rows())

    first = Capture(table="roster", generation="copy-1", interval=(1, 3), rows=reversed(rows[:3]))
    second = Capture(table="roster", generation="copy-1", interval=(2, 5), rows=reversed(rows[1:]))

    result = review(db, "roster", [first, second])

    assert result.total_observations == 7
    assert result.count == (5, 5)
    assert result.effective_interval == (1, 5)
    assert result.duplicate_captures == 2
    assert result.ambiguous_groups == 0

    assert result.same_content_rows == 3
    assert result.value_collapsed_rows == 2
    assert result.value_dedup_count == 3

    reversed_result = review(db, "roster", [second, first])
    assert reversed_result == result
    assert reversed_result.as_dict() == result.as_dict()
    assert reversed_result.same_content_groups == result.same_content_groups

    db.close()


def test_review_same_content_different_native_rows(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    table = db.table("roster")
    rows = [table.row_by_rowid(1), table.row_by_rowid(2)]

    result = review([Capture(table="roster", generation="copy-1", interval=(1, 2), rows=rows)])

    assert result.count == (2, 2)
    assert result.value_dedup_count == 1
    assert result.value_collapsed_rows == 1
    assert result.same_content_groups[0][2] == (1, 2)

    db.close()


def test_review_generation_bounds_and_ordering(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    table = db.table("roster")

    old = Capture(table="roster", generation="old", interval=(1, 2), rows=[table.row_by_rowid(1)])
    new_same_position = Capture(table="roster", generation="new", interval=(1, 2), rows=[table.row_by_rowid(1)])
    new_other_position = Capture(table="roster", generation="new", interval=(1, 2), rows=[table.row_by_rowid(2)])

    result = review(db, "roster", [old, new_same_position, new_other_position])

    assert result.count == (2, 3)
    assert result.duplicate_captures == 0
    assert result.ambiguous_groups == 1

    shuffled = review(db, "roster", [new_other_position, new_same_position, old])
    assert shuffled.count == result.count
    assert shuffled.duplicate_captures == result.duplicate_captures
    assert shuffled.ambiguous_groups == result.ambiguous_groups

    db.close()


def test_review_interval_filters_rows(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    table = db.table("roster")

    result = review(
        [
            Capture(
                table="roster",
                generation="copy-1",
                interval=(2, 3),
                rows=list(table.rows()),
            )
        ]
    )

    assert [row.rowid for row in result.rows] == [2, 3]
    assert result.count == (2, 2)

    db.close()


def test_review_unproven_generation_gives_bounds() -> None:
    row = ("alice", "a")
    result = review(
        [
            Capture(table="roster", generation="maybe", proven=False, interval=(1, 1), rows=[(1, row)]),
            Capture(table="roster", generation="maybe", proven=False, interval=(1, 1), rows=[(1, row)]),
        ]
    )

    assert result.count == (1, 2)
    assert result.duplicate_captures == 0
    assert result.ambiguous_groups == 1


def test_review_cli_manifest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    db.close()

    manifest = tmp_path / "captures.json"
    manifest.write_text(
        json.dumps(
            {
                "table": "roster",
                "captures": [
                    {"database": str(tmp_path / "roster.sqlite"), "generation": "copy-1", "interval": [1, 3]},
                    {"database": str(tmp_path / "roster.sqlite"), "generation": "copy-1", "interval": [2, 5]},
                ],
            }
        )
    )

    assert main(["--manifest", str(manifest), "--details"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["minimum"] == output["maximum"] == 5
    assert output["duplicate_captures"] == 2
    assert output["same_content_rows"] == 3


def test_compare_two_copies(tmp_path: Path) -> None:
    db = _roster(tmp_path / "roster.sqlite")
    db.close()

    left = tmp_path / "left.sqlite"
    right = tmp_path / "right.sqlite"
    shutil.copy(tmp_path / "roster.sqlite", left)
    shutil.copy(tmp_path / "roster.sqlite", right)

    result = compare(
        left,
        right,
        "roster",
        left_generation="copy-1",
        right_generation="copy-1",
        left_interval=(1, 5),
        right_interval=(1, 5),
    )
    reversed_result = compare(
        right,
        left,
        "roster",
        left_generation="copy-1",
        right_generation="copy-1",
        left_interval=(1, 5),
        right_interval=(1, 5),
    )

    assert result.count == (5, 5)
    assert result.duplicate_captures == 5
    assert reversed_result == result
