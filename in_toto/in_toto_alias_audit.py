# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI for reviewing path aliases across archived in-toto links."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from in_toto.common_args import (
    VERBOSE_ARGS,
    VERBOSE_KWARGS,
    sort_action_groups,
    title_case_action_groups,
)
from in_toto.evidence_aliases import (
    audit_material_alias_files,
    render_report,
)
from in_toto.models._signer import load_public_key_from_file

LOG = logging.getLogger("in_toto")


def create_parser() -> argparse.ArgumentParser:
    """Create the ``in-toto-alias-audit`` argument parser."""

    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Compare reviewer-supplied material path aliases with the "
            "materials recorded in two or more archived in-toto links. "
            "The command is read-only and reports path equivalence, "
            "content equivalence, missing witnesses, and hash conflicts."
        ),
        epilog="""EXAMPLE USAGE

  in-toto-alias-audit --link build-a.12345678.link
  --link build-b.87654321.link --alias-file material-aliases.json
  --public-key build-a.pub --public-key build-b.pub --format json
""",
    )
    required = parser.add_argument_group("required named arguments")
    required.add_argument(
        "-l",
        "--link",
        action="append",
        required=True,
        metavar="<link>",
        help=(
            "path to a signed in-toto link evidence file. Repeat this option "
            "for each archived build machine or link set."
        ),
    )
    required.add_argument(
        "-a",
        "--alias-file",
        required=True,
        metavar="<alias-file>",
        help="reviewable JSON file declaring canonical materials and path aliases.",
    )
    parser.add_argument(
        "--public-key",
        action="append",
        dest="public_keys",
        metavar="<public-key.pem>",
        help=(
            "public PEM key used to verify a supplied link signature. Repeat "
            "for keys from multiple build machines. When omitted, link "
            "signatures are parsed but not verified."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="report output format (default: json).",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="<report-file>",
        help="write the rendered report to this file in addition to stdout.",
    )
    parser.add_argument(*VERBOSE_ARGS, **VERBOSE_KWARGS)

    title_case_action_groups(parser)
    sort_action_groups(parser)
    return parser


def run_cli(argv: list[str] | None = None, stdout=None) -> int:
    """Parse arguments, run the read-only audit, and return a process exit code."""

    parser = create_parser()
    args = parser.parse_args(argv)

    LOG.setLevelVerboseOrQuiet(args.verbose, False)

    public_keys = [
        load_public_key_from_file(key_path)
        for key_path in (args.public_keys or [])
    ]

    report = audit_material_alias_files(
        args.link,
        args.alias_file,
        public_keys=public_keys or None,
    )
    rendered = render_report(report, args.format)

    output_stream = stdout if stdout is not None else sys.stdout
    output_stream.write(rendered + "\n")

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    return 0 if report["ok"] else 1


def main() -> None:
    """Console entry point with CLI-style error handling."""

    try:
        raise SystemExit(run_cli())
    except Exception as exc:
        LOG.error("(in-toto-alias-audit) %s: %s", type(exc).__name__, exc)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
