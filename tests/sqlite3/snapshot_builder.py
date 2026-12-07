from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dissect.database.sqlite3 import sqlite3 as dsql
from dissect.database.sqlite3.snapshot import (
    CollectionManifest,
    SnapshotInspector,
    TraversalStatus,
)

PAGE_SIZE = 512
PRE_COMMIT_GENERATION = "pre-commit"
POST_COMMIT_GENERATION = "post-commit"

TABLE_NAME = "demo"
INDEX_NAME = "idx_demo_label"
STABLE_TABLE_NAME = "notes"

INITIAL_ROW_COUNT = 40
NEW_ROW_COUNT = 30
UPDATED_IDS = range(1, 11)
DELETED_ID = 3
NOTES_ROW_COUNT = 6

SCHEMA_SQL = """
CREATE TABLE demo (
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX idx_demo_label ON demo(label);
CREATE TABLE notes (
    id INTEGER PRIMARY KEY,
    tag TEXT NOT NULL,
    body TEXT NOT NULL
);
"""

MANIFEST_FILENAME = "split_generation.manifest.json"
DATABASE_FILENAME = "split_generation.sqlite"


@dataclass(frozen=True)
class RowConflict:
    rowid: int
    labels: dict[int, str]


@dataclass
class SplitFixture:
    database_path: Path
    manifest_path: Path
    manifest: CollectionManifest
    page_size: int
    cut_page: int
    total_pages: int
    pre_change_counter: int
    post_change_counter: int
    conflicts: list[RowConflict] = field(default_factory=list)
    table_report_status: str = TraversalStatus.CROSS_GENERATION.value
    index_report_status: str = TraversalStatus.CROSS_GENERATION.value


def _initial_rows() -> list[tuple[int, str, str]]:
    return [
        (
            row_id,
            f"g0-label-{row_id:03d}",
            f"pre-commit detail payload row {row_id:03d} abcdefgh",
        )
        for row_id in range(1, INITIAL_ROW_COUNT + 1)
    ]


def _notes_rows() -> list[tuple[int, str, str]]:
    return [(row_id, f"tag{row_id}", f"stable note body number {row_id}") for row_id in range(1, NOTES_ROW_COUNT + 1)]


def build_generation_zero(path: Path) -> int:
    """Create the committed pre-commit generation (G0) and return its change counter."""
    if path.exists():
        path.unlink()

    connection = sqlite3.connect(path)
    try:
        connection.execute(f"PRAGMA page_size={PAGE_SIZE}")
        connection.executescript(SCHEMA_SQL)
        connection.executemany(
            "INSERT INTO demo (id, label, detail) VALUES (?, ?, ?)",
            _initial_rows(),
        )
        connection.executemany(
            "INSERT INTO notes (id, tag, body) VALUES (?, ?, ?)",
            _notes_rows(),
        )
        connection.commit()
    finally:
        connection.close()

    db = dsql.SQLite3(path)
    try:
        return int(db.header.change_counter)
    finally:
        db.close()


def apply_post_commit_generation(generation_zero: Path, generation_one: Path) -> int:
    """Copy G0 and apply one committing mutation to produce the post-commit generation."""
    shutil.copyfile(generation_zero, generation_one)

    connection = sqlite3.connect(generation_one)
    try:
        connection.execute(f"PRAGMA page_size={PAGE_SIZE}")
        for row_id in UPDATED_IDS:
            connection.execute(
                "UPDATE demo SET label = ?, detail = ? WHERE id = ?",
                (
                    f"g1-updated-{row_id:03d}",
                    f"post-commit updated payload row {row_id:03d} zzzzzzzz",
                    row_id,
                ),
            )
        connection.execute("DELETE FROM demo WHERE id = ?", (DELETED_ID,))
        new_rows = [
            (
                row_id,
                f"g1-new-label-{row_id:03d}",
                f"post-commit new detail row {row_id:03d} qqqqqqqq",
            )
            for row_id in range(INITIAL_ROW_COUNT + 1, INITIAL_ROW_COUNT + NEW_ROW_COUNT + 1)
        ]
        connection.executemany(
            "INSERT INTO demo (id, label, detail) VALUES (?, ?, ?)",
            new_rows,
        )
        connection.commit()
    finally:
        connection.close()

    db = dsql.SQLite3(generation_one)
    try:
        return int(db.header.change_counter)
    finally:
        db.close()


def tree_edges(db: dsql.SQLite3, root_page: int) -> dict[int, list[int]]:
    """Return the parent-to-child pointer edges of the B-tree rooted at root_page."""
    edges: dict[int, list[int]] = {}
    seen: set[int] = set()

    def visit(page_num: int) -> None:
        if page_num in seen:
            return
        seen.add(page_num)
        page = db.page(page_num)
        children: list[int] = []
        if page.header.flags in (
            dsql.c_sqlite3.PAGE_TYPE_INTERIOR_TABLE,
            dsql.c_sqlite3.PAGE_TYPE_INTERIOR_INDEX,
        ):
            children.extend(cell.left_page for cell in page.cells())
            children.append(page.right_page)
        edges[page_num] = children
        for child in children:
            visit(child)

    visit(root_page)
    return edges


def build_manifest(
    cut_page: int,
    total_pages: int,
    pre_change_counter: int,
    post_change_counter: int,
) -> CollectionManifest:
    return CollectionManifest.from_dict(
        _manifest_dict_from_values(
            cut_page,
            total_pages,
            pre_change_counter,
            post_change_counter,
            database_name=DATABASE_FILENAME,
        )
    )


def _manifest_dict_from_values(
    cut_page: int,
    total_pages: int,
    pre_change_counter: int,
    post_change_counter: int,
    *,
    database_name: str,
) -> dict[str, Any]:
    return {
        "kind": "dissect.sqlite3.collection-manifest",
        "version": 1,
        "database": database_name,
        "page_size": PAGE_SIZE,
        "cut_page": cut_page,
        "records": [
            {
                "record_id": "collection-pass-before-commit",
                "generation": PRE_COMMIT_GENERATION,
                "start_page": 1,
                "end_page": cut_page,
                "source": "generation_zero.sqlite",
                "change_counter": pre_change_counter,
                "note": "First partition copy: pages read before the update/insert commit.",
            },
            {
                "record_id": "collection-pass-after-commit",
                "generation": POST_COMMIT_GENERATION,
                "start_page": cut_page + 1,
                "end_page": total_pages,
                "source": "generation_one.sqlite",
                "change_counter": post_change_counter,
                "note": "Later partition copy: the same page numbers read after the commit.",
            },
        ],
        "commits": [
            {"generation": PRE_COMMIT_GENERATION, "change_counter": pre_change_counter},
            {"generation": POST_COMMIT_GENERATION, "change_counter": post_change_counter},
        ],
    }


def _manifest_dict(manifest: CollectionManifest, database_name: str, cut_page: int) -> dict[str, Any]:
    return {
        "kind": manifest.kind,
        "version": manifest.version,
        "database": database_name,
        "page_size": manifest.page_size,
        "cut_page": cut_page,
        "records": [
            {
                "record_id": record.record_id,
                "generation": record.generation,
                "start_page": record.start_page,
                "end_page": record.end_page,
                "source": record.source,
                "note": record.note,
                "change_counter": record.change_counter,
            }
            for record in manifest.records
        ],
        "commits": [
            {"generation": generation, "change_counter": counter}
            for generation, counter in sorted(manifest.commits.items())
        ],
    }


def stitch_image(
    generation_zero: Path,
    generation_one: Path,
    cut_page: int,
    total_pages: int,
    output_path: Path,
) -> None:
    """Assemble the split image: pages 1..cut from G0 and cut+1..total from G1."""
    page_bytes = PAGE_SIZE
    zero_data = generation_zero.read_bytes()
    one_data = generation_one.read_bytes()

    image = bytearray(zero_data[: total_pages * page_bytes])
    for page_num in range(cut_page + 1, total_pages + 1):
        start = (page_num - 1) * page_bytes
        end = page_num * page_bytes
        image[start:end] = one_data[start:end]

    output_path.write_bytes(image)


def _evaluate_cut(
    split_path: Path,
    cut_page: int,
    total_pages: int,
    pre_change_counter: int,
    post_change_counter: int,
) -> tuple[int, list[RowConflict], str, str]:
    manifest = build_manifest(cut_page, total_pages, pre_change_counter, post_change_counter)
    db = dsql.SQLite3(split_path)
    try:
        inspector = SnapshotInspector(db, manifest)
        table_report = inspector.traverse_table(db.table(TABLE_NAME))
        index_report = inspector.traverse_index(db.index(INDEX_NAME))

        labels_by_rowid: dict[int, dict[int, str]] = {}
        for row in table_report.items:
            labels_by_rowid.setdefault(row.id, {})[row._cell.page.num] = str(row.label)

        conflicts = [
            RowConflict(rowid=rowid, labels=labels_by_page)
            for rowid, labels_by_page in sorted(labels_by_rowid.items())
            if len(set(labels_by_page.values())) > 1
        ]

        updated_visible = sum(
            1 for row in table_report.items if str(row.label).startswith(("g1-updated-", "g1-new-label-"))
        )
        score = (
            len(conflicts) * 100
            + updated_visible
            + int(table_report.status == TraversalStatus.CROSS_GENERATION)
            + int(index_report.status == TraversalStatus.CROSS_GENERATION)
            + len(table_report.unresolved_pages)
            + len(index_report.unresolved_pages)
        )
        return score, conflicts, table_report.status.value, index_report.status.value
    finally:
        db.close()


def build_split_fixture(output_dir: Path | str | None = None) -> SplitFixture:
    """Build the hand-stitched cross-generation small database and collection manifest.

    Two coherent generations are generated with the standard library sqlite3 module, then whole
    pages are spliced at a selected boundary. The cut is chosen by scoring candidate boundaries
    with the snapshot inspector so the image provably mixes generations in both the main table
    traversal and the index access path.

    Args:
        output_dir: Directory for split_generation.sqlite and its manifest. A temporary directory
            is used when omitted.
    """
    target_dir = Path(output_dir) if output_dir is not None else Path(tempfile.mkdtemp(prefix="snapshot_split_"))
    target_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="snapshot_generations_") as work_dir:
        work_path = Path(work_dir)
        generation_zero = work_path / "generation_zero.sqlite"
        generation_one = work_path / "generation_one.sqlite"

        pre_change_counter = build_generation_zero(generation_zero)
        post_change_counter = apply_post_commit_generation(generation_zero, generation_one)

        zero_db = dsql.SQLite3(generation_zero)
        try:
            total_pages = int(zero_db.header.page_count)
            table_root = zero_db.table(TABLE_NAME).page
            index_root = zero_db.index(INDEX_NAME).page
            notes_root = zero_db.table(STABLE_TABLE_NAME).page
            table_edges = tree_edges(zero_db, table_root)
            index_edges = tree_edges(zero_db, index_root)
        finally:
            zero_db.close()

        def crosses_cut(edges: dict[int, list[int]], cut: int) -> bool:
            return any(parent <= cut and child > cut for parent, children in edges.items() for child in children)

        candidates = [
            cut
            for cut in range(notes_root, total_pages)
            if crosses_cut(table_edges, cut) and crosses_cut(index_edges, cut)
        ]
        if not candidates:
            raise RuntimeError("Could not find a page cut that crosses both table and index trees")

        best_cut = candidates[0]
        best_score = -1
        best_conflicts: list[RowConflict] = []
        best_table_status = TraversalStatus.CROSS_GENERATION.value
        best_index_status = TraversalStatus.CROSS_GENERATION.value
        candidate_path = work_path / "candidate_split.sqlite"

        for cut in candidates:
            stitch_image(generation_zero, generation_one, cut, total_pages, candidate_path)
            score, conflicts, table_status, index_status = _evaluate_cut(
                candidate_path,
                cut,
                total_pages,
                pre_change_counter,
                post_change_counter,
            )
            if score > best_score:
                best_score = score
                best_cut = cut
                best_conflicts = conflicts
                best_table_status = table_status
                best_index_status = index_status

        database_path = target_dir / DATABASE_FILENAME
        manifest_path = target_dir / MANIFEST_FILENAME
        stitch_image(generation_zero, generation_one, best_cut, total_pages, database_path)
        manifest = build_manifest(best_cut, total_pages, pre_change_counter, post_change_counter)
        manifest_path.write_text(
            json.dumps(_manifest_dict(manifest, database_path.name, best_cut), indent=2),
            encoding="utf-8",
        )

    return SplitFixture(
        database_path=database_path,
        manifest_path=manifest_path,
        manifest=manifest,
        page_size=PAGE_SIZE,
        cut_page=best_cut,
        total_pages=total_pages,
        pre_change_counter=pre_change_counter,
        post_change_counter=post_change_counter,
        conflicts=best_conflicts,
        table_report_status=best_table_status,
        index_report_status=best_index_status,
    )
