"""Command line interface for local Huey timeline review.

Examples:

    python -m huey.forensics build -i evidence/batch-1 -o review.json \
        --md review.md --state review-state.json
    python -m huey.forensics update --state review-state.json \
        --add evidence/batch-2 -o review.json --md review.md \
        --delta delta-batch-2.json
    python -m huey.forensics demo --out /tmp/huey-timeline-demo
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from huey.forensics.demo import run_demo
from huey.forensics.render import render_delta, render_markdown
from huey.forensics.review import ReviewSession


def _write_text(path: str, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _cmd_build(args: argparse.Namespace) -> int:
    session = ReviewSession.start(
        args.input,
        batch_id=args.batch,
        label=args.label or "",
        received_at=args.received_at,
        case_id=args.case_id,
    )
    report = session.report
    assert report is not None
    payload = report.to_json()
    if args.out:
        _write_text(args.out, payload)
    else:
        sys.stdout.write(payload + "\n")
    if args.md:
        _write_text(args.md, render_markdown(report))
    if args.state:
        session.save_state(args.state)
    print(
        "build: %d fragments, %d findings; citations_valid=%s"
        % (
            report.bundle_summary.get("fragment_count", 0),
            len(report.findings),
            report.citation_check["valid"],
        ),
        file=sys.stderr,
    )
    if not report.citation_check["valid"]:
        print(
            "warning: unknown citation refs: %s"
            % report.citation_check["unknown_refs"],
            file=sys.stderr,
        )
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    session = ReviewSession.load_state(args.state)
    batch_id = args.batch or ("batch-%d" % (len(session.bundle.batch_order) + 1))
    delta = session.ingest_paths(
        args.add,
        batch_id=batch_id,
        label=args.label or "",
        received_at=args.received_at,
    )
    report = session.report
    assert report is not None
    if args.out:
        _write_text(args.out, report.to_json())
    else:
        sys.stdout.write(report.to_json() + "\n")
    if args.md:
        _write_text(args.md, render_markdown(report))
    if args.delta:
        _write_text(
            args.delta, json.dumps(delta.to_dict(), ensure_ascii=False, indent=2)
        )
    if args.delta_md:
        _write_text(args.delta_md, render_delta(delta))
    state_out = args.state_out or args.state
    session.save_state(state_out)
    print(delta.summary, file=sys.stderr)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    summary = run_demo(args.out, print_transcript=not args.json)
    if args.json:
        sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return 0 if summary["demo_ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m huey.forensics",
        description="Local, evidence-backed timeline review for Huey incidents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="build a review from an evidence bundle")
    build.add_argument(
        "-i",
        "--input",
        nargs="+",
        required=True,
        help="evidence files or directories (batch 1)",
    )
    build.add_argument("-o", "--out", default=None, help="JSON report output path")
    build.add_argument("--md", default=None, help="Markdown report output path")
    build.add_argument("--state", default=None, help="session state JSON path")
    build.add_argument("--batch", default="batch-1", help="batch id")
    build.add_argument("--label", default="", help="batch label")
    build.add_argument("--received-at", default=None, help="batch received timestamp")
    build.add_argument(
        "--case-id", default="huey-timeline-review", help="case identifier"
    )
    build.set_defaults(func=_cmd_build)

    update = sub.add_parser("update", help="apply a supplemental evidence batch")
    update.add_argument("--state", required=True, help="existing session state JSON")
    update.add_argument(
        "--add",
        nargs="+",
        required=True,
        help="supplemental evidence files or directories",
    )
    update.add_argument("-o", "--out", default=None, help="updated JSON report path")
    update.add_argument("--md", default=None, help="updated Markdown report path")
    update.add_argument("--delta", default=None, help="delta JSON output path")
    update.add_argument("--delta-md", default=None, help="delta Markdown output path")
    update.add_argument(
        "--state-out", default=None, help="state output path (defaults to --state)"
    )
    update.add_argument("--batch", default=None, help="new batch id (auto if omitted)")
    update.add_argument("--label", default="", help="batch label")
    update.add_argument("--received-at", default=None, help="batch received timestamp")
    update.set_defaults(func=_cmd_update)

    demo = sub.add_parser("demo", help="run the canonical incident demo")
    demo.add_argument("--out", default=None, help="demo output directory")
    demo.add_argument("--json", action="store_true", help="print JSON summary")
    demo.set_defaults(func=_cmd_demo)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
