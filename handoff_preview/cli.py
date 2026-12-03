"""Command line entry point for the local handoff preview.

Usage from the repository root:

    python3 -m handoff_preview build
    python3 -m handoff_preview accept
    python3 -m handoff_preview build --fixtures DIR --out DIR --as-of 2026-12-04
"""

from __future__ import annotations

import argparse
import sys

from .acceptance import verify_demo
from .pipeline import (
    DEFAULT_AS_OF,
    DEFAULT_FIXTURES_DIR,
    DEFAULT_OUT_DIR,
    build_preview,
)
from .report import write_outputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m handoff_preview",
        description="Merge two half-overlapping detect-secrets baseline packets "
        "and produce the successor / original-team handoff checklists.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_cmd = subparsers.add_parser("build", help="Build preview and checklist artifacts")
    build_cmd.add_argument("--fixtures", default=str(DEFAULT_FIXTURES_DIR),
                           help="directory containing baseline packet JSON files")
    build_cmd.add_argument("--out", default=str(DEFAULT_OUT_DIR),
                           help="output directory for reports and checklists")
    build_cmd.add_argument("--as-of", default=DEFAULT_AS_OF,
                           help="preview reference date YYYY-MM-DD")

    accept_cmd = subparsers.add_parser("accept", help="Build demo and run acceptance assertions")
    accept_cmd.add_argument("--fixtures", default=str(DEFAULT_FIXTURES_DIR),
                            help="directory containing baseline packet JSON files")
    accept_cmd.add_argument("--as-of", default=DEFAULT_AS_OF,
                            help="preview reference date YYYY-MM-DD")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "build":
        result = build_preview(args.fixtures, args.as_of)
        written = write_outputs(result, args.out)
        print(f"handoff preview built as-of {result.as_of}")
        print(f"  unique findings : {result.stats['unique_findings']}")
        print(f"  transfer list   : {result.stats['transfer_count']} "
              f"-> {result.stats['transfer_ids']}")
        print(f"  wait original   : {result.stats['wait_original_count']} "
              f"-> {result.stats['wait_original_ids']}")
        for label, path in written.items():
            print(f"  wrote {label}: {path}")
        return 0

    if args.command == "accept":
        result = build_preview(args.fixtures, args.as_of)
        written = write_outputs(result, DEFAULT_OUT_DIR)
        summary = verify_demo(result)
        print("ACCEPTANCE PASSED")
        for key, value in summary.items():
            print(f"  {key}: {value}")
        print("  artifacts:")
        for label, path in written.items():
            print(f"    {label}: {path}")
        return 0

    print(f"unknown command: {args.command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
