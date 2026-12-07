from __future__ import annotations

import json
import sqlite3
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3 import SQLite3, walk_tree
from dissect.database.sqlite3.c_sqlite3 import c_sqlite3
from dissect.database.sqlite3.exception import (
    CrossGenerationSnapshotError,
    SnapshotManifestError,
)
from dissect.database.sqlite3.snapshot import (
    CollectionManifest,
    PageTrust,
    SnapshotInspector,
    TraversalStatus,
)
from tests._util import absolute_path
from tests.sqlite3.snapshot_builder import build_split_fixture

if TYPE_CHECKING:
    from pathlib import Path

SNAPSHOT_DATA_DIR = absolute_path("_data/sqlite3/snapshot")
COMMITTED_DATABASE = SNAPSHOT_DATA_DIR / "split_generation.sqlite"
COMMITTED_MANIFEST = SNAPSHOT_DATA_DIR / "split_generation.manifest.json"


def _assert_split_behavior(db: SQLite3, manifest: CollectionManifest, cut_page: int) -> None:
    inspector = SnapshotInspector(db, manifest)

    image = inspector.analyze_image()
    assert image.status == TraversalStatus.CROSS_GENERATION
    assert image.anchor_generation == "pre-commit"
    trust_values = {evidence.trust for evidence in image.pages.values()}
    assert PageTrust.CONFIRMED in trust_values
    assert PageTrust.CROSS_GENERATION_UNRESOLVED in trust_values
    assert PageTrust.INDEPENDENT in trust_values

    table = db.table("demo")
    table_report = inspector.traverse_table(table)
    assert table_report.status == TraversalStatus.CROSS_GENERATION
    assert table_report.confirmed is False
    assert table_report.anchor_generation == "pre-commit"

    root_evidence = table_report.pages[table.page]
    assert root_evidence.page_type == "PAGE_TYPE_INTERIOR_TABLE"
    assert root_evidence.trust == PageTrust.CROSS_GENERATION_UNRESOLVED
    assert root_evidence.cross_generation_edge is True

    confirmed_leaves = [
        evidence
        for evidence in table_report.pages.values()
        if evidence.page_type == "PAGE_TYPE_LEAF_TABLE" and evidence.trust == PageTrust.CONFIRMED
    ]
    independent_leaves = [
        evidence
        for evidence in table_report.pages.values()
        if evidence.page_type == "PAGE_TYPE_LEAF_TABLE" and evidence.trust == PageTrust.INDEPENDENT
    ]
    assert confirmed_leaves, "expected confirmed pre-generation table leaves"
    assert independent_leaves, "expected independently trusted post-generation table leaves"
    assert all(evidence.page <= cut_page for evidence in confirmed_leaves)
    assert all(evidence.page > cut_page for evidence in independent_leaves)

    with pytest.raises(CrossGenerationSnapshotError) as exc_info:
        table_report.require_confirmed()
    assert exc_info.value.report is table_report
    with pytest.raises(CrossGenerationSnapshotError):
        inspector.read_table(table)

    labels_by_rowid: dict[int, set[str]] = {}
    for row in table_report.items:
        labels_by_rowid.setdefault(row.id, set()).add(row.label)
    conflicts = {rowid: labels for rowid, labels in labels_by_rowid.items() if len(labels) > 1}
    assert conflicts, "the stitched main traversal must contain a cross-generation rowid conflict"

    index = db.index("idx_demo_label")
    index_report = inspector.traverse_index(index)
    assert index_report.status == TraversalStatus.CROSS_GENERATION
    assert index_report.confirmed is False

    interior_index_pages = [
        page_num
        for page_num, evidence in index_report.pages.items()
        if evidence.page_type == "PAGE_TYPE_INTERIOR_INDEX"
    ]
    assert interior_index_pages == [index.page]
    index_root_evidence = index_report.pages[index.page]
    assert index_root_evidence.trust == PageTrust.CROSS_GENERATION_UNRESOLVED
    assert index_root_evidence.cross_generation_edge is True

    assert len(index_report.items) > 0
    assert all(entry.rowid is not None for entry in index_report.items)
    assert any("g1-new-label" in entry.values[0] for entry in index_report.items)

    with pytest.raises(CrossGenerationSnapshotError):
        index_report.require_confirmed()
    with pytest.raises(CrossGenerationSnapshotError):
        inspector.read_index(index)

    notes = db.table("notes")
    notes_report = inspector.traverse_table(notes)
    assert notes_report.status == TraversalStatus.CONFIRMED
    assert notes_report.confirmed is True
    assert len(notes_report.items) == 6
    assert all(evidence.trust == PageTrust.CONFIRMED for evidence in notes_report.pages.values())
    notes_report.require_confirmed()
    assert [row.id for row in notes_report.items] == list(range(1, 7))


def test_committed_hand_assembled_fixture() -> None:
    if not COMMITTED_DATABASE.exists() or not COMMITTED_MANIFEST.exists():
        pytest.skip("committed snapshot fixture is not present")

    manifest = CollectionManifest.from_json(COMMITTED_MANIFEST)
    cut_page = manifest.records[0].end_page
    assert cut_page == 5
    assert manifest.generation_of(5) == "pre-commit"
    assert manifest.generation_of(6) == "post-commit"
    assert manifest.change_counter_for("pre-commit") == 4
    assert manifest.change_counter_for("post-commit") == 5

    with SQLite3(COMMITTED_DATABASE) as db:
        _assert_split_behavior(db, manifest, cut_page)

        inspector = SnapshotInspector(db, manifest)
        report = inspector.traverse_table(db.table("demo"))
        labels_by_rowid: dict[int, set[str]] = {}
        for row in report.items:
            labels_by_rowid.setdefault(row.id, set()).add(row.label)

        assert labels_by_rowid[8] == {"g0-label-008", "g1-updated-008"}


def test_builder_reproduces_split_image(tmp_path: Path) -> None:
    fixture = build_split_fixture(tmp_path)

    assert fixture.database_path.is_file()
    assert fixture.manifest_path.is_file()
    assert fixture.cut_page >= 4
    assert fixture.cut_page < fixture.total_pages
    assert fixture.conflicts, "the cut selection must find a cross-generation rowid conflict"
    assert fixture.table_report_status == TraversalStatus.CROSS_GENERATION.value
    assert fixture.index_report_status == TraversalStatus.CROSS_GENERATION.value

    manifest = CollectionManifest.from_json(fixture.manifest_path)
    with SQLite3(fixture.database_path) as db:
        _assert_split_behavior(db, manifest, fixture.cut_page)


def test_plain_traversal_unchanged_without_confirmation(tmp_path: Path) -> None:
    fixture = build_split_fixture(tmp_path)

    with SQLite3(fixture.database_path) as db:
        table = db.table("demo")
        rows = list(table.rows())
        assert len(rows) == 37
        assert len(list(db.table("notes").rows())) == 6

        index = db.index("idx_demo_label")
        assert len(list(index.cells())) == 47

        visited_pages: list[int] = []
        cells = list(
            walk_tree(
                db,
                db.page(index.page),
                on_page=lambda page: visited_pages.append(page.num),
            )
        )
        assert len(cells) == 47
        assert index.page in visited_pages
        assert any(db.page(page_num).header.flags == c_sqlite3.PAGE_TYPE_INTERIOR_INDEX for page_num in visited_pages)


def test_manifest_coercion_and_validation(tmp_path: Path) -> None:
    payload = {
        "kind": "dissect.sqlite3.collection-manifest",
        "version": 1,
        "records": [
            {"generation": "generation-zero", "start_page": 1, "end_page": 5},
            {"generation": "generation-one", "start_page": 6, "end_page": 11},
        ],
        "commits": [{"generation": "generation-zero", "change_counter": 4}],
    }

    manifest = CollectionManifest.from_dict(payload)
    assert manifest.generation_of(1) == "generation-zero"
    assert manifest.generation_of(5) == "generation-zero"
    assert manifest.generation_of(6) == "generation-one"
    assert manifest.generation_of(11) == "generation-one"
    assert manifest.change_counter_for("generation-zero") == 4

    assert CollectionManifest.coerce(manifest) is manifest
    assert CollectionManifest.coerce(payload).generation_of(6) == "generation-one"

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    assert CollectionManifest.coerce(manifest_path).generation_of(2) == "generation-zero"

    with manifest_path.open("r", encoding="utf-8") as manifest_fh:
        assert CollectionManifest.coerce(manifest_fh).generation_of(3) == "generation-zero"

    with pytest.raises(SnapshotManifestError):
        CollectionManifest.from_dict({"records": [{"generation": "missing-pages"}]})

    with pytest.raises(SnapshotManifestError):
        CollectionManifest.from_dict({"records": [{"generation": "bad-range", "start_page": 9, "end_page": 2}]})

    with pytest.raises(SnapshotManifestError):
        CollectionManifest.coerce(12345)


def test_healthy_single_generation_database_is_confirmed(tmp_path: Path) -> None:
    database_path = tmp_path / "healthy.sqlite"
    connection = sqlite3.connect(database_path)
    try:
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("CREATE INDEX idx_items_name ON items(name)")
        connection.executemany(
            "INSERT INTO items (name) VALUES (?)",
            [(f"name-{index}",) for index in range(20)],
        )
        connection.commit()
    finally:
        connection.close()

    manifest = CollectionManifest.from_dict({"records": [{"generation": "steady", "start_page": 1, "end_page": 64}]})

    with SQLite3(database_path) as db:
        inspector = SnapshotInspector(db, manifest)

        table_report = inspector.traverse_table(db.table("items"))
        assert table_report.status == TraversalStatus.CONFIRMED
        assert table_report.confirmed is True
        assert len(table_report.items) == 20
        table_report.require_confirmed()
        assert len(inspector.read_table(db.table("items"))) == 20

        index_report = inspector.traverse_index(db.index("idx_items_name"))
        assert index_report.status == TraversalStatus.CONFIRMED
        assert len(index_report.items) == 20
        index_report.require_confirmed()
        assert len(inspector.read_index(db.index("idx_items_name"))) == 20


def test_sqlite_snapshot_inspector_factory(tmp_path: Path) -> None:
    fixture = build_split_fixture(tmp_path)

    with SQLite3(fixture.database_path) as db:
        inspector = db.snapshot_inspector(fixture.manifest_path)
        assert isinstance(inspector, SnapshotInspector)
        assert inspector.manifest is not None

        notes_report = inspector.traverse_table(db.table("notes"))
        assert notes_report.confirmed is True
        notes_report.require_confirmed()
