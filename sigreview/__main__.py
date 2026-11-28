"""Command-line entry point for the historical re-evaluation tool.

Examples:
    python -m sigreview evaluate --as-of 2026-02-01T00:00:00Z \
        --now 2026-03-15T00:00:00Z --snapshot full
    python -m sigreview scenario
"""

from __future__ import annotations

import argparse
import json
import sys

from . import fixtures
from .evaluator import evaluate
from .models import parse_instant

DEFAULT_AS_OF = "2026-02-01T00:00:00Z"
DEFAULT_NOW = "2026-03-15T00:00:00Z"


def _print_report(report) -> None:
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    print("report_digest: " + report.digest())


def _cmd_evaluate(args: argparse.Namespace) -> int:
    records = fixtures.RECORD_SNAPSHOTS[args.snapshot]()
    report = evaluate(
        fixtures.ARCHIVED_SIGNATURE,
        list(fixtures.KEYS),
        records,
        historical_as_of=parse_instant(args.as_of),
        current_as_of=parse_instant(args.now),
    )
    _print_report(report)
    return 0


def _cmd_scenario(args: argparse.Namespace) -> int:
    """Run the archived signature through both record snapshots.

    Produces two self-consistent conclusions: one against the public
    record set as it stood before the late retroactive announcement,
    and one against the record set with the announcement included.
    """
    as_of = parse_instant(args.as_of)
    now = parse_instant(args.now)
    for name in ("baseline", "full"):
        records = fixtures.RECORD_SNAPSHOTS[name]()
        report = evaluate(
            fixtures.ARCHIVED_SIGNATURE,
            list(fixtures.KEYS),
            records,
            historical_as_of=as_of,
            current_as_of=now,
        )
        print("=== snapshot: %s ===" % name)
        _print_report(report)
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sigreview",
        description="Historical re-evaluation of archived signatures "
        "against public revocation records.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    evaluate_parser = sub.add_parser(
        "evaluate", help="evaluate one snapshot with explicit cut-offs"
    )
    evaluate_parser.add_argument(
        "--as-of",
        default=DEFAULT_AS_OF,
        help="cut-off for the historical view (ISO-8601, default %(default)s)",
    )
    evaluate_parser.add_argument(
        "--now",
        default=DEFAULT_NOW,
        help="cut-off for the current view (ISO-8601, default %(default)s)",
    )
    evaluate_parser.add_argument(
        "--snapshot",
        choices=sorted(fixtures.RECORD_SNAPSHOTS),
        default="full",
        help="which public record snapshot to evaluate against",
    )
    evaluate_parser.set_defaults(func=_cmd_evaluate)

    scenario_parser = sub.add_parser(
        "scenario",
        help="run the before/after-late-announcement scenario",
    )
    scenario_parser.add_argument("--as-of", default=DEFAULT_AS_OF)
    scenario_parser.add_argument("--now", default=DEFAULT_NOW)
    scenario_parser.set_defaults(func=_cmd_scenario)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
