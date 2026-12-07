"""Compare main-table traversal and index access on a hand-stitched split image.

The script builds the small cross-generation database (or reuses the committed fixture under
tests/_data/sqlite3/snapshot), runs the optional snapshot consistency determination through
both entry points, and shows that:

- the main table traversal and the index traversal both refuse to issue a confirmed verdict
  because their page sets span the pre-commit and post-commit generations;
- the interior (intermediate) index page used by the index tree is retained, visited and
  classified as cross-generation unresolved;
- the unrelated notes table in the same image stays within one generation and reads normally
  with a confirmed verdict.

Run with:

    .venv/bin/python tests/_tools/sqlite3/snapshot_consistency_demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from dissect.database.sqlite3 import SQLite3  # noqa: E402
from dissect.database.sqlite3.exception import CrossGenerationSnapshotError  # noqa: E402
from dissect.database.sqlite3.snapshot import (  # noqa: E402
    PageTrust,
    SnapshotInspector,
    TraversalStatus,
)
from tests.sqlite3.snapshot_builder import (  # noqa: E402
    DATABASE_FILENAME,
    MANIFEST_FILENAME,
    build_split_fixture,
)

COMMITTED_DIR = REPO_ROOT / "tests" / "_data" / "sqlite3" / "snapshot"


def print_header(title: str) -> None:
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def print_page_table(inspector: SnapshotInspector) -> None:
    analysis = inspector.analyze_image()
    print(
        f"image verdict: {analysis.status.value} ({analysis.status.chinese}) "
        f"anchor={analysis.anchor_generation!r} header_change_counter={analysis.header_change_counter} "
        f"header_generation={analysis.header_generation!r}"
    )
    print(f"{'page':>4}  {'page type':<28} {'trust':<34} {'generation':<12} edge")
    for page_num, evidence in sorted(analysis.pages.items()):
        print(
            f"{page_num:>4}  {evidence.page_type!s:<28} "
            f"{evidence.trust.value} ({evidence.trust.chinese}){'':<{max(0, 22 - len(evidence.trust.value))}}"
            f" {evidence.provenance_generation!s:<12} "
            f"{'YES' if evidence.cross_generation_edge else ''}"
        )
    for reason in analysis.reasons:
        print(f"  evidence: {reason}")


def demonstrate_table(db: SQLite3, inspector: SnapshotInspector) -> bool:
    print_header("Entry 1: main table traversal (Table.rows / walk_tree on demo root page)")
    table = db.table("demo")
    report = inspector.traverse_table(table)
    print(f"table={table.name} root_page={table.page} verdict={report.status.value} ({report.status.chinese})")
    print("page verdicts:", {num: evidence.trust.value for num, evidence in sorted(report.pages.items())})

    labels_by_rowid: dict[int, dict[int, str]] = {}
    for row in report.items:
        labels_by_rowid.setdefault(row.id, {})[row._cell.page.num] = str(row.label)
        print(f"  page={row._cell.page.num:2d} rowid={row.id:3d} label={row.label!r}")

    conflicts = {rowid: pages for rowid, pages in labels_by_rowid.items() if len(set(pages.values())) > 1}
    if conflicts:
        print("Impossible stitched records (same rowid, different generations):")
        for rowid, pages in sorted(conflicts.items()):
            print(f"  rowid={rowid}: {pages}")

    try:
        report.require_confirmed()
    except CrossGenerationSnapshotError as exc:
        print(f"RESULT: refused to confirm -> {type(exc).__name__}")
        return report.status == TraversalStatus.CROSS_GENERATION and bool(conflicts)
    else:
        print("RESULT: confirmed verdict issued (UNEXPECTED for a cross-generation image)")
        return False


def demonstrate_index(db: SQLite3, inspector: SnapshotInspector) -> bool:
    print_header("Entry 2: index access (idx_demo_label, interior + leaf pages)")
    index = db.index("idx_demo_label")
    report = inspector.traverse_index(index)
    print(f"index={index.name} root_page={index.page} verdict={report.status.value} ({report.status.chinese})")
    print("page verdicts:", {num: evidence.trust.value for num, evidence in sorted(report.pages.items())})

    interior_pages = [num for num, evidence in report.pages.items() if evidence.page_type == "PAGE_TYPE_INTERIOR_INDEX"]
    print(f"intermediate index pages retained and traversed: {interior_pages}")
    for entry in report.items:
        print(f"  leaf_page={entry.page:2d} key={entry.key_values!r} rowid={entry.rowid}")

    try:
        inspector.read_index(index)
    except CrossGenerationSnapshotError as exc:
        print(f"RESULT: refused to confirm -> {type(exc).__name__}")
        return (
            report.status == TraversalStatus.CROSS_GENERATION
            and bool(interior_pages)
            and report.pages[interior_pages[0]].trust == PageTrust.CROSS_GENERATION_UNRESOLVED
        )
    else:
        print("RESULT: confirmed verdict issued (UNEXPECTED for a cross-generation image)")
        return False


def demonstrate_stable_table(db: SQLite3, inspector: SnapshotInspector) -> bool:
    print_header("Control: the other small table in the same snapshot (notes)")
    notes = db.table("notes")
    report = inspector.traverse_table(notes)
    print(f"table={notes.name} root_page={notes.page} verdict={report.status.value} ({report.status.chinese})")
    print("page verdicts:", {num: evidence.trust.value for num, evidence in sorted(report.pages.items())})
    for row in report.items:
        print(f"  id={row.id} tag={row.tag!r} body={row.body!r}")

    report.require_confirmed()
    print("RESULT: confirmed verdict issued for the single-generation notes table")
    return report.confirmed and len(report.items) == 6


def main() -> int:
    print_header("Hand-stitched cross-generation SQLite snapshot consistency demo")
    db_path = COMMITTED_DIR / DATABASE_FILENAME
    manifest_path = COMMITTED_DIR / MANIFEST_FILENAME

    if db_path.exists() and manifest_path.exists():
        print(f"Using committed hand-assembled fixture: {db_path}")
    else:
        fixture = build_split_fixture()
        db_path = fixture.database_path
        manifest_path = fixture.manifest_path
        print(f"Built a fresh hand-assembled fixture: {db_path}")

    db = SQLite3(db_path)
    try:
        inspector = SnapshotInspector(db, manifest_path)
        if inspector.manifest is not None:
            for record in inspector.manifest.records:
                print(
                    f"collection record {record.record_id}: generation={record.generation!r} "
                    f"pages={record.start_page}-{record.end_page} change_counter={record.change_counter}"
                )

        print_page_table(inspector)
        table_ok = demonstrate_table(db, inspector)
        index_ok = demonstrate_index(db, inspector)
        notes_ok = demonstrate_stable_table(db, inspector)
    finally:
        db.close()

    print_header("Summary")
    print(f"main table entry refuses cross-generation confirmation: {table_ok}")
    print(f"index entry refuses cross-generation confirmation:  {index_ok}")
    print(f"stable notes table reads with confirmation:        {notes_ok}")

    if table_ok and index_ok and notes_ok:
        print("DEMO OK: both entries deny the stitched result; the clean table is confirmed.")
        return 0
    print("DEMO FAILED: expected consistency behavior was not observed.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
