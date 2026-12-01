"""Command line interface for stable logical bbolt sampling.

Single database evidence run::

    dissect-bbolt-sample production.db --seed 20261202 --sample-size 24 \
        --start evt/0020 --end evt/0099 --out evidence/run-a

Two-database layout stability cross-check::

    dissect-bbolt-sample layout-a.db --compare layout-b.db \
        --seed 20261202 --sample-size 24 --start evt/0020 --end evt/0099 \
        --out evidence/cross-check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from dissect.database.bbolt.sampling import StableSamplingError, cross_check_layouts, sample_database

if TYPE_CHECKING:
    from collections.abc import Sequence


def build_parser() -> argparse.ArgumentParser:
    """Build the command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="dissect-bbolt-sample",
        description="Deterministic logical sampling for bbolt databases with page-level evidence.",
    )
    parser.add_argument("database", type=Path, help="Path to the bbolt database file.")
    parser.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Second database with identical logical key/values but a different physical layout; "
        "runs the two-database stability cross-check.",
    )
    parser.add_argument("--seed", type=int, default=0, help="Fixed sampling seed (default: 0).")
    parser.add_argument(
        "--sample-size",
        "--size",
        "--count",
        "--total",
        dest="sample_size",
        type=int,
        required=True,
        help="Total number of keys to sample (the sampling quota).",
    )
    parser.add_argument("--start", default=None, help="Inclusive lower bound of the logical key range (UTF-8).")
    parser.add_argument("--end", default=None, help="Inclusive upper bound of the logical key range (UTF-8).")
    parser.add_argument(
        "--method",
        choices=("seeded_sample", "hash_priority"),
        default="seeded_sample",
        help="Sampling strategy (default: seeded_sample).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("bbolt-sampling-evidence"),
        help="Directory for samples.json, page_coverage.json and manifest.json (default: bbolt-sampling-evidence).",
    )
    parser.add_argument(
        "--no-values",
        action="store_true",
        help="Do not embed sampled value bytes as base64 (value hashes and sizes are still recorded).",
    )
    parser.add_argument("--no-db-hash", action="store_true", help="Skip the whole-file SHA-256 fingerprint.")
    parser.add_argument("--quiet", action="store_true", help="Only print the written evidence path(s).")
    return parser


def _key_range(args: argparse.Namespace) -> tuple[str | None, str | None] | None:
    if args.start is None and args.end is None:
        return None
    return args.start, args.end


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the dissect-bbolt-sample command."""
    args = build_parser().parse_args(argv)
    common_kwargs = {
        "seed": args.seed,
        "sample_size": args.sample_size,
        "key_range": _key_range(args),
        "method": args.method,
        "include_values": not args.no_values,
        "hash_db": not args.no_db_hash,
    }

    try:
        if args.compare is not None:
            result = cross_check_layouts(args.database, args.compare, **common_kwargs)
            cross_check_path = result.write_bundle(args.out)
            if args.quiet:
                print(cross_check_path)
            else:
                summary = result.to_dict()
                print(
                    json.dumps(
                        {
                            "same_key_set": summary["same_key_set"],
                            "same_ordered_keys": summary["same_ordered_keys"],
                            "provenance_distinct": summary["provenance_distinct"],
                            "keys_a_b64": summary["keys_a_b64"],
                            "keys_b_b64": summary["keys_b_b64"],
                            "coverage_summary_a": summary["coverage_summary_a"],
                            "coverage_summary_b": summary["coverage_summary_b"],
                            "cross_check": str(cross_check_path),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            return 0 if result.same_ordered_keys else 2

        report = sample_database(args.database, label=args.database.name, **common_kwargs)
        paths = report.write_bundle(args.out, include_values=not args.no_values)
        if args.quiet:
            print(args.out)
        else:
            print(
                json.dumps(
                    {
                        "database": report.database_dict(),
                        "parameters": report.parameters.to_dict(),
                        "population": {
                            "total_logical_entries": report.total_entries,
                            "in_range_entries": report.in_range_entries,
                            "selected": len(report.samples),
                        },
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            for sample in report.samples:
                key_display = sample.full_key.decode("utf-8", errors="replace")
                print(
                    f"{sample.ordinal:>3} {key_display} "
                    f"pgid={sample.location.pgid} offset=0x{sample.location.offset:x} "
                    f"page_sha256={sample.location.page_sha256[:16]}"
                )
            print(f"evidence bundle: {args.out}")
            print(f"  samples:        {paths.samples}")
            print(f"  page coverage:  {paths.coverage}")
            print(f"  manifest:       {paths.manifest}")
    except (StableSamplingError, OSError) as error:
        print(f"dissect-bbolt-sample: error: {error}", file=sys.stderr)
        return 1
    else:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
