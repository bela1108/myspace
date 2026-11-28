from __future__ import annotations

import argparse
import json
from typing import TYPE_CHECKING, Any

from dissect.database.bbolt.diff import diff_snapshots

if TYPE_CHECKING:
    from dissect.database.bbolt.diff import SnapshotDiff


def _format_refs(refs: tuple[Any, ...]) -> str:
    if not refs:
        return "none"
    return ", ".join(f"{'inline' if ref.inline else 'pgid'}={ref.pgid}@0x{ref.offset:x}" for ref in refs)


def _print_diff(result: SnapshotDiff, *, include_values: bool = False) -> None:
    print("bbolt snapshot diff")
    print(f"  left  : {result.left.path or '<stream>'} txid={result.left.txid} root={result.left.root_pgid}")
    print(f"  right : {result.right.path or '<stream>'} txid={result.right.txid} root={result.right.root_pgid}")
    print(f"  summary: {result.summary}")
    print()

    for item in result:
        print(f"[{item.status.value}] {item.path}")
        print(
            "  basis : "
            f"{item.basis.kind} content left={item.basis.left_hash or '-'} right={item.basis.right_hash or '-'} "
            f"structure left={item.basis.left_structure_hash or '-'} right={item.basis.right_structure_hash or '-'}"
        )
        print(f"  pages : left=[{_format_refs(item.left_pages)}] right=[{_format_refs(item.right_pages)}]")
        if item.note:
            print(f"  note  : {item.note}")
        if include_values and item.left is not None:
            for key in item.left.keys:
                value = item.left.get_value(key)
                if value is not None:
                    print(f"  value : {key}={value!r}")
        for candidate in item.candidates:
            print(
                f"  candidate: {candidate.path} score={candidate.score} pgid={candidate.pgid} "
                f"hash={candidate.bucket.content_hash}"
            )
            print(f"             pages=[{_format_refs(candidate.bucket.refs)}]")
        if item.graph is not None:
            print(f"  graph : verified={item.graph.verified}")
            for line in item.graph.as_text().splitlines():
                print(f"    {line}")
        print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bucket-level diff of two bbolt snapshots")
    parser.add_argument("left", help="older bbolt snapshot")
    parser.add_argument("right", help="newer bbolt snapshot")
    parser.add_argument("--sep", default=" ", help="bucket path separator")
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    parser.add_argument("--values", action="store_true", help="include approved values in text output")
    parser.add_argument("--no-pages", action="store_true", help="omit page details from JSON output")
    parser.add_argument("--strict", action="store_true", help="exit 2 when pending or unverified buckets remain")
    args = parser.parse_args(argv)

    result = diff_snapshots(args.left, args.right, sep=args.sep)
    try:
        if args.json:
            print(
                json.dumps(
                    result.as_dict(include_values=args.values, include_pages=not args.no_pages),
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            _print_diff(result, include_values=args.values)
        if args.strict and (len(result.pending) or len(result.unverified)):
            return 2
        return 0
    finally:
        result.close()


if __name__ == "__main__":
    raise SystemExit(main())
