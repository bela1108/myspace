"""
Command-line entrypoint for suite-matrix adjudication.

Example:

    python -m pip_audit._suite_cli \
        --matrix examples/suite-matrix/suite-matrix.toml \
        --advisories examples/suite-matrix/advisories.json \
        --waiver examples/suite-matrix/waiver-accel.toml \
        --format markdown \
        --approval-output signoff.json

The command adjudicates every declared combination of mutually exclusive
extras separately, applies the waiver only to the combinations it names,
reports unrecognized build environments, and exits non-zero when any
combination remains blocked.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pip_audit import __version__
from pip_audit._suite import (
    OfflineAdvisoryService,
    SuiteMatrixAdjudicator,
    SuiteMatrixError,
    load_matrix,
    load_waiver,
    render_json,
    render_markdown,
    render_signoff_json,
    validate_waiver_against_matrix,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the suite-matrix command."""
    parser = argparse.ArgumentParser(
        prog="pip-audit-suite",
        description=(
            "Adjudicate mutually exclusive Python extra combinations with "
            "waiver-scoped release decisions and preserved suite boundaries."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--matrix",
        type=Path,
        required=True,
        help="path to the suite-matrix manifest (TOML or JSON)",
    )
    parser.add_argument(
        "--advisories",
        type=Path,
        required=True,
        help="path to the offline advisory JSON document",
    )
    parser.add_argument(
        "--waiver",
        type=Path,
        default=None,
        help="path to the signed waiver/approval document (TOML or JSON)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="report format to emit",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        metavar="FILE",
        help="write the report to the given file instead of stdout",
    )
    parser.add_argument(
        "--approval-output",
        type=Path,
        default=None,
        metavar="FILE",
        help="write the compact per-combination sign-off record as JSON",
    )
    parser.add_argument(
        "--allow-unrecognized-environment",
        action="store_true",
        help=(
            "treat unrecognized build environments as reported warnings rather "
            "than blocking the suite; they are still presented in the report"
        ),
    )
    return parser


def _write_output(text: str, output: Path | None) -> None:
    """Write rendered text to stdout or the given output file."""
    if output is None or str(output) in {"stdout", "-"}:
        print(text)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the suite-matrix CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        matrix = load_matrix(args.matrix)
        service = OfflineAdvisoryService.from_file(args.advisories)
        waiver = load_waiver(args.waiver) if args.waiver is not None else None
        if waiver is not None:
            validate_waiver_against_matrix(waiver, matrix)

        report = SuiteMatrixAdjudicator(
            service,
            allow_unrecognized_environment=args.allow_unrecognized_environment,
        ).adjudicate(matrix, waiver)
    except SuiteMatrixError as exc:
        print(f"pip-audit-suite: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"pip-audit-suite: error: {exc}", file=sys.stderr)
        return 2

    rendered = render_markdown(report) if args.format == "markdown" else render_json(report)
    _write_output(rendered, args.output)

    if args.approval_output is not None:
        _write_output(render_signoff_json(report), args.approval_output)

    gate = report.gate
    if gate.status.value == "pass":
        print(
            f"Suite matrix gate: PASS ({len(gate.approved_suite_ids)} combination(s) approved)",
            file=sys.stderr,
        )
        return 0

    print(
        "Suite matrix gate: FAIL; approved="
        f"{list(gate.approved_suite_ids)} blocked={list(gate.blocked_suite_ids)}",
        file=sys.stderr,
    )
    for reason in gate.reasons:
        print(f"  - {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
