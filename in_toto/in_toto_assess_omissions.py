# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Assess whether redundant in-toto inspection steps can be omitted."""

import argparse
import json
import sys

import securesystemslib.exceptions

import in_toto.omission
from in_toto.models._signer import load_public_key_from_file


def _parse_args(argv):
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        prog="in-toto-assess-omissions",
        description=(
            "Read-only assessment of omittable in-toto step receipts under "
            "release-required, material-bound review coverage."
        ),
    )
    parser.add_argument(
        "--layout",
        required=True,
        help="path to the signed layout metadata",
    )
    parser.add_argument(
        "--layout-key",
        required=True,
        help="path to the trusted public key for the layout",
    )
    parser.add_argument(
        "--link-dir",
        default=".",
        help="directory containing link metadata (default: .)",
    )
    parser.add_argument(
        "--policy",
        required=True,
        help="JSON policy with omittable costs and required coverage",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON instead of text",
    )
    return parser.parse_args(argv)


def main(argv=None):
    """Run the omission assessment command line tool."""
    args = _parse_args(argv)
    try:
        policy = in_toto.omission.OmissionPolicy.from_json_file(args.policy)
        layout_key = load_public_key_from_file(args.layout_key)
        result = in_toto.omission.assess(
            args.layout,
            args.link_dir,
            {layout_key["keyid"]: layout_key},
            policy,
        )
    except (
        ValueError,
        OSError,
        KeyError,
        securesystemslib.exceptions.Error,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(in_toto.omission.render_text(result))

    sys.exit(0 if result.ok else 1)


if __name__ == "__main__":
    main()
