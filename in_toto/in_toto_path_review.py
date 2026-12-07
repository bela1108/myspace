# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI for optional in-toto path coverage review."""

import argparse
import json
import sys

from in_toto.models.metadata import Metadata
from in_toto.path_coverage import (
    STATUS_ALLOWED,
    STATUS_BLOCKED,
    STATUS_PENDING,
    load_available_path_links,
    review_path_coverage,
)

EXIT_ALLOWED = 0
EXIT_BLOCKED = 1
EXIT_PENDING = 3
EXIT_ERROR = 1


def create_parser() -> argparse.ArgumentParser:
    """Create the path coverage review argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Review available in-toto link evidence against the optional"
            " path_coverage policy in a layout. The command reports"
            " allowed, blocked or pending route coverage."
        )
    )
    parser.add_argument(
        "-l",
        "--layout",
        required=True,
        metavar="<path>",
        help="path to the signed layout containing a path_coverage policy",
    )
    parser.add_argument(
        "--link-dir",
        default=".",
        metavar="<path>",
        help="directory containing conventional link metadata files",
    )
    parser.add_argument(
        "--report",
        metavar="<path>",
        help="write the JSON review report to this path",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the full JSON report to stdout",
    )
    return parser


def format_human_report(report) -> str:
    """Format a concise human-readable route coverage report."""
    lines = [f"Path coverage review: {report.status.upper()}"]
    for target in report.targets:
        lines.append(
            f"- artifact {target['artifact']}: {target['status'].upper()}"
        )
        for route in target["routes"]:
            branch = f" [{route['branch']}]" if route.get("branch") else ""
            optional = " (optional)" if route.get("optional") else ""
            selected = "selected" if route["selected"] else "not selected"
            lines.append(
                f"  - route {route['name']}{branch}{optional}:"
                f" {route['status'].upper()} ({selected})"
            )
            lines.append("    path: " + " -> ".join(route["path"]))
            lines.extend(
                f"    reason: {reason}" for reason in route.get("reasons", [])
            )
    return "\n".join(lines)


def main(argv=None) -> int:
    """Run the path coverage review CLI and return a process exit code."""
    parser = create_parser()
    args = parser.parse_args(argv)

    try:
        layout_metadata = Metadata.load(args.layout)
        layout = layout_metadata.get_payload()

        if not getattr(layout, "path_coverage", None):
            print("Layout does not define an optional path_coverage policy.")
            return EXIT_ALLOWED

        links = load_available_path_links(layout, args.link_dir)
        report = review_path_coverage(layout, links)
        report_dict = report.to_dict()

        if args.report:
            with open(args.report, "w", encoding="utf-8") as report_file:
                json.dump(report_dict, report_file, indent=2, sort_keys=True)
                report_file.write("\n")

        if args.json:
            print(json.dumps(report_dict, indent=2, sort_keys=True))
        else:
            print(format_human_report(report))

        if report.status == STATUS_ALLOWED:
            return EXIT_ALLOWED
        if report.status == STATUS_BLOCKED:
            return EXIT_BLOCKED
        if report.status == STATUS_PENDING:
            return EXIT_PENDING
        return EXIT_ERROR

    except Exception as exc:  # noqa: BLE001
        print(
            f"path coverage review failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
