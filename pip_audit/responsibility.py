"""
Command-line entry point for the local responsibility-aware lock audit.

Run with: python -m pip_audit.responsibility --map <responsibility.toml>
or, after installation, as pip-audit-responsibility.  The command is fully
offline: it reads the local responsibility map, the mapped lock/manifest
files and an optional local advisory catalog or legacy pip-audit JSON report.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pip_audit._responsibility import (
    CATEGORY_COORDINATED,
    CATEGORY_DIRECT_FIX,
    CATEGORY_MISSING_REGISTRATION,
    ResponsibilityError,
    audit_responsibilities,
    load_advisory_catalog,
    load_legacy_audit_report,
    load_responsibility_map,
    render_markdown,
    report_to_json,
)

FAIL_ON_CHOICES = (
    "none",
    "any",
    CATEGORY_COORDINATED,
    CATEGORY_DIRECT_FIX,
    CATEGORY_MISSING_REGISTRATION,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the responsibility audit CLI."""
    parser = argparse.ArgumentParser(
        prog="pip-audit-responsibility",
        description=(
            "Audit a set of local lock manifests against a local team "
            "responsibility map and classify conclusions as directly fixable, "
            "cross-team coordinated, or missing build registration."
        ),
    )
    parser.add_argument(
        "--map",
        required=True,
        type=Path,
        help="Path to the local responsibility map (TOML or JSON).",
    )
    parser.add_argument(
        "--audit-report",
        type=Path,
        default=None,
        help="Optional legacy 'pip-audit -f json' report used as vulnerability evidence.",
    )
    parser.add_argument(
        "--advisories",
        type=Path,
        default=None,
        help=(
            "Local advisory catalog JSON. Defaults to the catalog declared in "
            "the map; pass 'none' to disable the catalog."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Write the report to this file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="any",
        help="Exit with status 1 when the selected finding class is present (default: any).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the responsibility audit and return the process exit code."""
    args = build_parser().parse_args(list(argv) if argv is not None else None)

    try:
        responsibility_map = load_responsibility_map(args.map)

        catalog_rules = []
        catalog_path = args.advisories
        if catalog_path is None:
            catalog_path = responsibility_map.advisory_catalog
        if catalog_path is not None and str(catalog_path) != "none":
            catalog_rules = load_advisory_catalog(catalog_path)

        legacy_hits = []
        if args.audit_report is not None:
            legacy_hits = load_legacy_audit_report(args.audit_report)

        report = audit_responsibilities(
            responsibility_map,
            catalog_rules=catalog_rules,
            legacy_hits=legacy_hits,
        )
    except (ResponsibilityError, OSError, ValueError) as exc:
        print(f"pip-audit-responsibility: error: {exc}", file=sys.stderr)
        return 2

    rendered = report_to_json(report) if args.format == "json" else render_markdown(report)
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if args.fail_on == "none":
        return 0
    present_categories = {finding["category"] for finding in report.findings}
    if args.fail_on == "any":
        triggered = bool(present_categories)
    else:
        triggered = args.fail_on in present_categories
    return 1 if triggered else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
