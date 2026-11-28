"""Command line interface for the migration sign-off record.

Usage:
    python -m signoff run      [--config PATH] [--record PATH]
    python -m signoff verify   [--config PATH] [--record PATH]
    python -m signoff status   [--config PATH] [--record PATH]
"""

import argparse
import sys

from signoff.core import DEFAULT_CONFIG, DEFAULT_RECORD, run, status, verify


def _add_paths(parser):
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="config file")
    parser.add_argument("--record", default=DEFAULT_RECORD, help="record file")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="signoff")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("run", "verify", "status"):
        _add_paths(sub.add_parser(command))
    args = parser.parse_args(argv)

    if args.command == "run":
        _, summary = run(args.config, args.record)
        for name in summary["reset"]:
            print("re-observed: %s" % name)
        for name in summary["kept"]:
            print("kept:        %s" % name)
        problems = verify(args.config, args.record)
        if problems:
            print("sign-off incomplete:")
            for problem in problems:
                print("  - %s" % problem)
            return 1
        print("all conditions signed")
        return 0

    if args.command == "verify":
        problems = verify(args.config, args.record)
        if problems:
            for problem in problems:
                print("FAIL: %s" % problem)
            return 1
        print("OK: record replays offline, all conditions signed")
        return 0

    if args.command == "status":
        for row in status(args.config, args.record):
            print(
                "%-24s %-24s %-8s %s"
                % (row["name"], row["backend"], row["format"], row["state"]),
            )
        return 0

    return 2  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
