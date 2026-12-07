"""Regenerate the hand-stitched cross-generation SQLite fixture.

Usage::

    .venv/bin/python tests/_tools/sqlite3/build_split_snapshot.py [output_dir]

The default output directory is tests/_data/sqlite3/snapshot. The builder creates two
coherent generations with the standard library sqlite3 module and splices whole pages at
the selected collection boundary, then writes the database image and its collection
manifest.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from tests.sqlite3.snapshot_builder import build_split_fixture  # noqa: E402

DEFAULT_OUTPUT_DIR = REPO_ROOT / "tests" / "_data" / "sqlite3" / "snapshot"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    output_dir = Path(args[0]) if args else DEFAULT_OUTPUT_DIR

    fixture = build_split_fixture(output_dir)
    print(f"wrote database image: {fixture.database_path}")
    print(f"wrote collection manifest: {fixture.manifest_path}")
    print(f"stitched at cut page {fixture.cut_page} of {fixture.total_pages} (page_size={fixture.page_size})")
    print(f"change counters: pre-commit={fixture.pre_change_counter} post-commit={fixture.post_change_counter}")
    for conflict in fixture.conflicts:
        print(f"cross-generation conflict: rowid={conflict.rowid} pages/labels={conflict.labels}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
