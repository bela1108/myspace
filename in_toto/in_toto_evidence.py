# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI for building an offline three-state evidence ledger from links."""

import argparse
import json
import logging
import sys

from in_toto import __version__
from in_toto.common_args import (
    QUIET_ARGS,
    QUIET_KWARGS,
    VERBOSE_ARGS,
    VERBOSE_KWARGS,
    sort_action_groups,
    title_case_action_groups,
)
from in_toto.evidence import (
    CONFIRMED,
    REFUTED,
    build_evidence_ledger,
    load_verifiers,
)
from in_toto.models.metadata import Metadata

LOG = logging.getLogger("in_toto")


def create_parser():
    """Create and return the configured argument parser."""
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Compare two or more copies of the same in-toto link offline and"
            " produce a three-state evidence ledger. Exit declarations,"
            " signable content, and confirmed evidence are kept separate."
            " Unknown records include the JSON path of the missing evidence."
        ),
    )
    required = parser.add_argument_group("required named arguments")
    required.add_argument(
        "-l",
        "--link",
        nargs="+",
        required=True,
        metavar="<path>",
        help=(
            "paths to link metadata copies. Two or more paths are expected;"
            " copies may be stale and miss fields such as byproducts."
        ),
    )
    parser.add_argument(
        "--layout",
        metavar="<path>",
        help=(
            "optional layout metadata used as the verifier and authorization"
            " source for the link step."
        ),
    )
    parser.add_argument(
        "-k",
        "--verifiers",
        nargs="+",
        metavar="<path>",
        help=(
            "public verifier keys in PEM or JSON format. JSON may contain one"
            " key, a key map, or a layout metadata file."
        ),
    )
    parser.add_argument(
        "-o",
        "--export",
        metavar="<path>",
        help="write the ledger (or selected export fields) to this path.",
    )
    parser.add_argument(
        "-f",
        "--export-fields",
        nargs="+",
        metavar="<dotted-path>",
        help=(
            "only export these dotted ledger paths, e.g."
            " exit_declaration.state signable_content.digests gaps."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero unless every ledger record is confirmed.",
    )
    parser.add_argument(*VERBOSE_ARGS, **VERBOSE_KWARGS)
    parser.add_argument(*QUIET_ARGS, **QUIET_KWARGS)
    parser.add_argument(
        "--version",
        action="version",
        version=f"{parser.prog} {__version__}",
    )

    title_case_action_groups(parser)
    sort_action_groups(parser)
    return parser


def _load_layout(path):
    metadata = Metadata.load(path)
    return metadata


def main():
    """Run the CLI."""
    parser = create_parser()
    args = parser.parse_args()
    LOG.setLevelVerboseOrQuiet(args.verbose, args.quiet)

    try:
        layout = _load_layout(args.layout) if args.layout else None
        verifiers = (
            load_verifiers(args.verifiers) if args.verifiers else None
        )
        ledger = build_evidence_ledger(
            args.link,
            verifiers,
            layout=layout,
        )

        if args.export_fields:
            output = ledger.export(args.export_fields)
        else:
            output = ledger.to_dict()

        if args.export:
            with open(args.export, "w", encoding="utf8") as file_object:
                json.dump(output, file_object, indent=2, sort_keys=True)
                file_object.write("\n")
            if not args.quiet:
                print(args.export)
        elif not args.quiet:
            print(json.dumps(output, indent=2, sort_keys=True))

        if args.strict and any(
            record.state != CONFIRMED for record in ledger.records
        ):
            sys.exit(1)

        if any(record.state == REFUTED for record in ledger.records):
            sys.exit(1)

        sys.exit(0)

    except Exception as exc:  # noqa: BLE001
        LOG.error("(in-toto-evidence) %s: %s", type(exc).__name__, exc)
        sys.exit(2)


if __name__ == "__main__":
    main()
