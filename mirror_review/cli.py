"""Command line interface for the bbolt mirror review tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mirror_review.inventory import build_inventory
from mirror_review.reconcile import reconcile
from mirror_review.scenario import CURRENT_FILENAME, PREVIOUS_FILENAME, generate_fixtures
from mirror_review.text_report import render_text_report

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURE_DIR = REPO_ROOT / "tests" / "_data" / "bbolt" / "mirror"
DEFAULT_REPORT_JSON = REPO_ROOT / "mirror_review" / "output" / "mirror_report.json"
DEFAULT_REPORT_TXT = REPO_ROOT / "mirror_review" / "output" / "mirror_report.txt"


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _cmd_compare(args: argparse.Namespace) -> int:
    previous_path = Path(args.prev)
    current_path = Path(args.curr)
    if not previous_path.is_file() or not current_path.is_file():
        print(f"error: export not found: {previous_path} / {current_path}", file=sys.stderr)
        print("Run 'python -m mirror_review generate-fixtures' to create the scenario exports.", file=sys.stderr)
        return 2

    previous = build_inventory(previous_path, role="previous")
    current = build_inventory(current_path, role="current")
    report = reconcile(previous, current)

    json_path = Path(args.out)
    _write_json(json_path, report)
    print(f"JSON report written: {json_path}")

    if not args.no_txt:
        txt_path = Path(args.txt) if args.txt else json_path.with_suffix(".txt")
        txt_path.parent.mkdir(parents=True, exist_ok=True)
        txt_path.write_text(render_text_report(report), encoding="utf-8")
        print(f"Text report written: {txt_path}")

    print()
    print(report["verdict"]["headline"])
    print(
        f"summary: moves={report['summary']['confirmed_bucket_moves']} "
        f"anchors={report['summary']['confirmed_bucket_unchanged']} "
        f"unresolved={report['summary']['unresolved_relations']} "
        f"evidence_ok={report['summary']['evidence_verification_ok']}"
    )
    if args.print_report:
        print()
        print(render_text_report(report))
    return 0


def _cmd_inventory(args: argparse.Namespace) -> int:
    inventory = build_inventory(Path(args.db), role=args.role)
    payload = inventory.to_dict()
    if args.out:
        _write_json(Path(args.out), payload)
        print(f"Inventory written: {args.out}")
    else:
        json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
        print()
    return 0


def _cmd_generate_fixtures(args: argparse.Namespace) -> int:
    output_dir = Path(args.out) if args.out else DEFAULT_FIXTURE_DIR
    manifest = generate_fixtures(output_dir)
    print(f"Fixtures generated in: {output_dir}")
    print(
        f"  {PREVIOUS_FILENAME} (txid={manifest['exports']['previous']['txid']}, "
        f"{manifest['exports']['previous']['total_pages']} pages)"
    )
    print(
        f"  {CURRENT_FILENAME} (txid={manifest['exports']['current']['txid']}, "
        f"{manifest['exports']['current']['total_pages']} pages)"
    )
    print("  scenario_manifest.json")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mirror_review",
        description="Offline bbolt export mirror review: bucket-path and record-identity correspondence.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    compare = subparsers.add_parser("compare", help="Compare two bbolt exports and write a report.")
    compare.add_argument("--prev", default=str(DEFAULT_FIXTURE_DIR / PREVIOUS_FILENAME),
                         help="Previous export (default: generated scenario prev).")
    compare.add_argument("--curr", default=str(DEFAULT_FIXTURE_DIR / CURRENT_FILENAME),
                         help="Rebuilt/current export (default: generated scenario current).")
    compare.add_argument("--out", default=str(DEFAULT_REPORT_JSON), help="Output JSON report path.")
    compare.add_argument("--txt", default=None, help="Output text report path (default: alongside --out).")
    compare.add_argument("--no-txt", action="store_true", help="Do not write the text report.")
    compare.add_argument("--print-report", action="store_true", help="Print the full text report to stdout.")
    compare.set_defaults(func=_cmd_compare)

    inventory = subparsers.add_parser("inventory", help="Dump one bbolt export inventory as JSON.")
    inventory.add_argument("--db", required=True, help="Path to a bbolt file.")
    inventory.add_argument("--role", default="standalone", help="Role label for this inventory.")
    inventory.add_argument("--out", default=None, help="Write JSON to this path instead of stdout.")
    inventory.set_defaults(func=_cmd_inventory)

    generate = subparsers.add_parser("generate-fixtures", help="Generate the two-export evaluation scenario.")
    generate.add_argument("--out", default=str(DEFAULT_FIXTURE_DIR), help="Directory for the generated DBs.")
    generate.set_defaults(func=_cmd_generate_fixtures)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
