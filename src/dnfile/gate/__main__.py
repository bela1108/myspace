# -*- coding: utf-8 -*-
"""
Command-line entry point for the offline release gate.

Usage:

    python -m dnfile.gate PACKAGE_DIR [--policy dev|release]
                                      [--policy-file policy.json]
                                      [--format text|json]

Exit status is 0 when the gate passes (no confirmed violations) and 1
otherwise, so it can be wired directly into a release pipeline.
"""

import argparse
import sys

from .evidence import extract_package
from .evaluate import evaluate
from .policy import Policy
from .report import render_text, to_json


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="dnfile.gate",
        description="Explainable offline release-gate acceptance for .NET packages.",
    )
    parser.add_argument("package", help="directory containing the packaged assemblies")
    parser.add_argument(
        "--policy",
        choices=("dev", "release"),
        default="release",
        help="built-in policy profile (default: release)",
    )
    parser.add_argument(
        "--policy-file",
        help="JSON policy file; overrides --policy when given",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format (default: text)",
    )
    args = parser.parse_args(argv)

    if args.policy_file:
        policy = Policy.load(args.policy_file)
    else:
        policy = Policy.for_profile(args.policy)

    package = extract_package(args.package)
    report = evaluate(package, policy)

    if args.format == "json":
        print(to_json(report))
    else:
        print(render_text(report))

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
