"""
Local release-check entry point for synthetic hook order comparison.

Runs ordinary synthetic hooks before and after inserting a new plugin, then
archives the call sequences, final results/verdicts and the explicitly marked
commutable implementations.  All labels are synthetic; no user data is read or
printed.  Exit code is non-zero when at least one scenario shows approval drift.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import sys


REPO_ROOT = Path(__file__).resolve().parents[1]
TESTING_DIR = REPO_ROOT / "testing"
sys.path.insert(0, str(TESTING_DIR))

from hook_order_audit import compare_scenario  # noqa: E402
from hook_order_audit import default_scenarios  # noqa: E402
from hook_order_audit import render_report  # noqa: E402
from hook_order_audit import write_archive  # noqa: E402


ARCHIVE_DIR = REPO_ROOT / ".hook-order-audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare synthetic hook call order before/after plugin insertion.",
    )
    parser.add_argument(
        "--archive-dir",
        type=Path,
        default=REPO_ROOT / ".hook-order-audit",
        help="directory for the sequence/result/commutable JSON archive",
    )
    parser.add_argument(
        "--json",
        dest="print_json",
        action="store_true",
        help="print the machine-readable report instead of the text report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    options = build_parser().parse_args(argv)
    reports = [compare_scenario(s) for s in default_scenarios()]
    archive_paths = write_archive(reports, options.archive_dir)
    if options.print_json:
        print(json.dumps([report.as_dict() for report in reports], indent=2))
    else:
        for report in reports:
            print(render_report(report))
            print()
    for name, path in sorted(archive_paths.items()):
        print(f"{name} archive: {path}")
    return 1 if any(report.approval_drift for report in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())
