"""Command line entry point for offline CVSS v4.0 reconciliation."""

import argparse
import json
import sys

from .reconcile import load_case, reconcile


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Reconcile multi-source CVSS v4.0 declarations into a score interval."
    )
    parser.add_argument("case_file", help="JSON fixture describing the sources and claims")
    parser.add_argument("--environment", help="override the case environment")
    parser.add_argument("--as-of", help="ISO date used for the validity window check")
    parser.add_argument("--threshold", type=float, help="override the approval threshold")
    args = parser.parse_args(argv)

    case = load_case(args.case_file)
    result = reconcile(
        case,
        environment=args.environment,
        as_of=args.as_of,
        approval_threshold=args.threshold,
    )
    json.dump(result.to_dict(), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
