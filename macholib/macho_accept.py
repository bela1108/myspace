#!/usr/bin/env python
"""
Statically accept Mach-O binaries against an approved linkage
matrix and feature availability rules.
"""

from __future__ import print_function

import argparse
import sys

from macholib.acceptance import ApprovalStore, Policy, accept


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Statically accept Mach-O binaries against a policy"
    )
    parser.add_argument(
        "--policy",
        required=True,
        help="JSON file with the approved linkage matrix and features",
    )
    parser.add_argument(
        "--approvals",
        help="JSON file with independently keyed sign-off records",
    )
    parser.add_argument("files", nargs="+", help="Mach-O binaries to accept")
    args = parser.parse_args(argv)

    policy = Policy.load(args.policy)
    approvals = None
    if args.approvals is not None:
        approvals = ApprovalStore.load(args.approvals)

    status = 0
    for path in args.files:
        report = accept(path, policy, approvals)
        report.describe()
        if not report.ok:
            status = 1
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
