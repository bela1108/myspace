"""Command line entry point for the offline announcement audit."""

from __future__ import annotations

import argparse
import json
import os

from announcement_audit.audit import audit_records, load_records
from announcement_audit.report import render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Re-run archived announcement cleaning with Bleach and produce a "
            "deterministic offline comparison report."
        )
    )
    parser.add_argument("--input", required=True, help="Path to records JSON.")
    parser.add_argument(
        "--json-output", required=True, help="Where to write the machine-readable audit."
    )
    parser.add_argument(
        "--markdown-output",
        required=True,
        help="Where to write the human-readable Markdown report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    records = load_records(args.input)
    audit = audit_records(records)

    os.makedirs(os.path.dirname(os.path.abspath(args.json_output)), exist_ok=True)
    with open(args.json_output, "w", encoding="utf-8") as handle:
        json.dump(audit, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")

    markdown = render_markdown(audit, args.input)
    with open(args.markdown_output, "w", encoding="utf-8") as handle:
        handle.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
