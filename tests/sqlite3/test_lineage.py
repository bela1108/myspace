from __future__ import annotations

import sqlite3 as sqlite3lib
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from dissect.database.sqlite3 import Snapshot, analyze_lineage, analyze_table_lineage, table_lineage
from dissect.database.sqlite3.lineage import (
    CONFIRMED,
    CONTINUATION,
    NO_ROW_IDENTITY,
    RECREATION,
    SNAPSHOT_GAP,
    TABLE_RECREATED,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


def _snapshot(connection: sqlite3lib.Connection, label: str, statements: Sequence[str]) -> Snapshot:
    for statement in statements:
        connection.execute(statement)
    connection.commit()

    if hasattr(connection, "serialize"):
        return Snapshot.from_bytes(label, connection.serialize())

    # Python 3.10 does not expose Connection.serialize(). Keep the test usable there without changing the
    # snapshots: back up the in-memory database to a temporary file and immediately read it back.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "snapshot.sqlite"
        destination = sqlite3lib.connect(path)
        try:
            connection.backup(destination)
        finally:
            destination.close()
        return Snapshot.from_bytes(label, path.read_bytes())


def _three_snapshot_exhibit() -> list[Snapshot]:
    """Build the fixed witness in memory.

    v0 and v1 have the same catalog declaration and the same two rows.  v1 is nevertheless the result of a
    DROP + CREATE, so the schema cookie changes, the root page is recycled and the rowids are reissued.  v2 is
    another DROP + CREATE with a narrower layout.  The old row at id=1 therefore has a confirmed identity in
    v1 but no confirmable identity in v2, even though page 2 and rowid 1 are used again.
    """
    connection = sqlite3lib.connect(":memory:")
    try:
        v0 = _snapshot(
            connection,
            "v0",
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, note TEXT)",
                "INSERT INTO t VALUES (1, 'old', 'alpha')",
                "INSERT INTO t VALUES (7, 'keep', 'stable')",
            ],
        )
        v1 = _snapshot(
            connection,
            "v1",
            [
                "DROP TABLE t",
                "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, note TEXT)",
                "INSERT INTO t VALUES (1, 'old', 'alpha')",
                "INSERT INTO t VALUES (7, 'keep', 'stable')",
                "INSERT INTO t VALUES (8, 'new', 'middle')",
            ],
        )
        v2 = _snapshot(
            connection,
            "v2",
            [
                "DROP TABLE t",
                "CREATE TABLE t (id INTEGER PRIMARY KEY, email TEXT)",
                "INSERT INTO t VALUES (1, 'final@example.com')",
                "INSERT INTO t VALUES (8, 'new@example.com')",
            ],
        )
    finally:
        connection.close()

    return [v0, v1, v2]


def test_three_snapshot_fixed_witness_old_row_cannot_reach_final() -> None:
    snapshots = _three_snapshot_exhibit()
    report = analyze_lineage(snapshots)
    lineage = report.table("t")

    assert lineage is not None
    assert [version.root_page for version in lineage.versions] == [2, 2, 2]
    assert [version.row_by_rowid(1).values for version in lineage.versions] == [
        (1, "old", "alpha"),
        (1, "old", "alpha"),
        (1, "final@example.com"),
    ]
    assert [version.schema_cookie for version in lineage.versions] == [1, 3, 5]

    copied, recreated = lineage.transitions

    # The copied rows make continuation the preferred explanation, but the changed schema cookie and the
    # recycled root page keep a recreation candidate available.  This is the evidence gap.
    assert copied.preferred.kind == CONTINUATION
    assert {candidate.kind for candidate in copied.candidates} == {CONTINUATION, RECREATION}
    assert "page.root_reused" in copied.preferred.codes
    assert "header.schema_cookie_changed" in copied.candidates[1].codes

    # The final transition is a recreated table: same name and same root page, different field layout and
    # different row content.  Page reuse alone must not force continuation.
    assert recreated.preferred.kind == RECREATION
    assert "page.root_reused" in recreated.preferred.codes
    assert "catalog.layout_changed" in recreated.preferred.codes
    assert {match.confirmed for match in recreated.row_matches} == {False}

    witness = report.trace_row("t", snapshot=0, rowid=1)

    assert witness is not None
    assert [step.status for step in witness.steps] == [CONFIRMED, TABLE_RECREATED]
    assert witness.reaches_final is False
    assert witness.confirmed_path is False
    assert witness.end is not None
    assert witness.end.snapshot == "v1"
    assert "row.key_reused_content_changed" in witness.codes
    assert "row.rowid_reused_content_changed" in witness.codes
    assert "page.root_reused" in witness.codes
    assert "table.recreated" in witness.codes
    assert "catalog.layout_changed" in witness.codes


def test_rowid_and_primary_key_reuse_are_not_identity() -> None:
    snapshots = _three_snapshot_exhibit()
    lineage = table_lineage(snapshots, "t")

    assert lineage is not None
    last = lineage.transitions[-1]
    match = next(item for item in last.row_matches if item.earlier.rowid == 1)

    assert match.earlier.rowid == match.later.rowid == 1
    assert match.key_equal is True
    assert match.content_equal is False
    assert match.confirmed is False
    assert match.probable is False
    assert "row.key_reused_content_changed" in match.codes


def test_continuation_traces_only_content_stable_rows() -> None:
    connection = sqlite3lib.connect(":memory:")
    try:
        v0 = _snapshot(
            connection,
            "v0",
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT)",
                "INSERT INTO t VALUES (1, 'stable')",
                "INSERT INTO t VALUES (2, 'before')",
                "INSERT INTO t VALUES (3, 'also stable')",
            ],
        )
        v1 = _snapshot(connection, "v1", ["UPDATE t SET value = 'after' WHERE id = 2"])
        v2 = _snapshot(connection, "v2", ["DELETE FROM t WHERE id = 2"])
    finally:
        connection.close()

    report = analyze_lineage([v0, v1, v2])
    lineage = report.table("t")

    assert lineage is not None
    assert all(transition.preferred.kind == CONTINUATION for transition in lineage.transitions)

    stable = report.trace_row("t", snapshot=0, rowid=1)
    assert stable is not None
    assert stable.reaches_final is True
    assert stable.confirmed_path is True
    assert stable.end is not None
    assert stable.end.snapshot == "v2"

    changed = report.trace_row("t", snapshot=0, rowid=2)
    assert changed is not None
    assert changed.reaches_final is False
    assert changed.end is not None
    assert changed.end.snapshot == "v0"
    assert [step.status for step in changed.steps] == [NO_ROW_IDENTITY]
    assert "row.key_reused_content_changed" in changed.codes


def test_recreated_layout_leaves_two_reasonable_candidates() -> None:
    connection = sqlite3lib.connect(":memory:")
    try:
        v0 = _snapshot(
            connection,
            "v0",
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, note TEXT)",
                "INSERT INTO t VALUES (1, 'alice', 'first')",
                "INSERT INTO t VALUES (2, 'bob', 'second')",
            ],
        )
        v1 = _snapshot(
            connection,
            "v1",
            [
                "DROP TABLE t",
                "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, extra TEXT)",
                "INSERT INTO t VALUES (1, 'alice', 'third')",
                "INSERT INTO t VALUES (2, 'bob', 'fourth')",
            ],
        )
    finally:
        connection.close()

    lineage = analyze_lineage([v0, v1]).table("t")

    assert lineage is not None
    transition = lineage.transitions[0]
    assert transition.ambiguous is True
    assert {candidate.kind for candidate in transition.candidates} == {CONTINUATION, RECREATION}
    assert all(match.probable for match in transition.row_matches if match.key_equal)


def test_missing_snapshot_is_reported_as_gap() -> None:
    connection = sqlite3lib.connect(":memory:")
    try:
        v0 = _snapshot(
            connection,
            "v0",
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT)",
                "INSERT INTO t VALUES (1, 'old')",
            ],
        )
        v1 = _snapshot(connection, "v1", ["DROP TABLE t", "CREATE TABLE u (value TEXT)", "INSERT INTO u VALUES ('x')"])
        v2 = _snapshot(
            connection,
            "v2",
            [
                "DROP TABLE u",
                "CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT)",
                "INSERT INTO t VALUES (1, 'new')",
            ],
        )
    finally:
        connection.close()

    report = analyze_lineage([v0, v1, v2])
    lineage = report.table("t")

    assert lineage is not None
    assert [version.snapshot.label for version in lineage.versions] == ["v0", "v2"]
    assert lineage.transitions[0].skipped == ("v1",)
    assert lineage.transitions[0].preferred.kind == RECREATION

    witness = report.trace_row("t", snapshot=0, rowid=1)
    assert witness is not None
    assert [step.status for step in witness.steps] == [SNAPSHOT_GAP]
    assert witness.reaches_final is False
    assert "snapshot.table_absent" in witness.codes


def test_raw_bytes_and_primary_key_lookup() -> None:
    snapshots = _three_snapshot_exhibit()
    raw = [snapshot.database.fh.getvalue() for snapshot in snapshots]

    report = analyze_table_lineage(raw)
    lineage = report.table("T")

    assert lineage is not None
    row = lineage.row(0, primary_key={"id": 1})
    assert row is not None
    assert row.values == (1, "old", "alpha")
    assert all(raw)
