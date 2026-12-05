"""Command line entry point for the conservative backup-field audit."""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
from typing import Any

from .core import (
    NL,
    analyze_directory,
    fmt_time,
    render_markdown,
    result_to_dict,
)
from .evidence_builder import build_evidence

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_EVIDENCE_DIR = PACKAGE_DIR / "evidence"
DEFAULT_REPORT_PATH = PACKAGE_DIR / "AUDIT_REPORT.md"
DEFAULT_JSON_PATH = PACKAGE_DIR / "analysis_result.json"


def _json_default(value: Any) -> str:
    if isinstance(value, dt.datetime):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def command_build_evidence(args: argparse.Namespace) -> int:
    paths = build_evidence(args.dir)
    for role, path in paths.items():
        print(f"{role}: {path}")
    return 0


def command_analyze(args: argparse.Namespace) -> int:
    result = analyze_directory(
        args.evidence_dir,
        earlier_path=args.earlier,
        later_path=args.later,
        approvals_path=args.approvals,
    )
    report = render_markdown(result)
    report_path = Path(args.out)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8")

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(
                result_to_dict(result),
                ensure_ascii=False,
                indent=2,
                default=_json_default,
            )
            + NL,
            encoding="utf-8",
        )
        print(f"json result written: {json_path}")

    print(f"report written: {report_path} ({len(report)} chars)")
    print(
        "witness window A={a} B={b}".format(
            a=fmt_time(result.earlier.rewrite_time),
            b=fmt_time(result.later.rewrite_time),
        )
    )
    for row in result.protected_unattributed_rows():
        print(
            "UNATTRIBUTED protected field: doc_id={doc} field={field} "
            "window=[{start}, {end}]".format(
                doc=row.doc_id,
                field=row.field,
                start=fmt_time(row.window_start),
                end=fmt_time(row.window_end),
            )
        )
    for approval_row in result.approval_rows:
        status = "matched" if approval_row.matched_changes else "no-observed-change"
        print(
            "approval {no}: {status} ({count} change labels)".format(
                no=approval_row.approval.approval_no,
                status=status,
                count=len(approval_row.matched_changes),
            )
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backup_field_audit",
        description=(
            "Conservative audit of two TinyDB full-JSON backup byte strings: "
            "record-level mapping, approval-scope matching and witness windows."
        ),
    )
    subparsers = parser.add_subparsers(dest="command")

    build_parser_cmd = subparsers.add_parser(
        "build-evidence",
        help="Generate the synthetic TinyDB backup byte strings and approvals register.",
    )
    build_parser_cmd.add_argument(
        "--dir",
        default=str(DEFAULT_EVIDENCE_DIR),
        help="Directory for the generated evidence files.",
    )
    build_parser_cmd.set_defaults(func=command_build_evidence)

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze an evidence directory and render the Chinese Markdown report.",
    )
    analyze_parser.add_argument(
        "--evidence-dir",
        default=str(DEFAULT_EVIDENCE_DIR),
        help="Directory containing the two backup JSON files and approvals.json.",
    )
    analyze_parser.add_argument("--earlier", default=None, help="Override earlier backup path.")
    analyze_parser.add_argument("--later", default=None, help="Override later backup path.")
    analyze_parser.add_argument("--approvals", default=None, help="Override approvals register path.")
    analyze_parser.add_argument("--out", default=str(DEFAULT_REPORT_PATH), help="Report output path.")
    analyze_parser.add_argument(
        "--json-out",
        default=str(DEFAULT_JSON_PATH),
        help="Machine-readable result path; pass an empty string to skip writing it.",
    )
    analyze_parser.set_defaults(func=command_analyze)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    if not hasattr(arguments, "func"):
        arguments = parser.parse_args(["analyze"])
    return arguments.func(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
