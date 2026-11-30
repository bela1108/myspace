from __future__ import annotations

import argparse
import json
from pathlib import Path

from dissect.fat.exfat import ExFAT
from dissect.fat.fat import FATFS
from dissect.fat.names import NameKind, acceptance_demo


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m dissect.fat", description="FAT/exFAT name equivalence queries")
    parser.add_argument("image", nargs="?", help="FAT or exFAT image to query")
    parser.add_argument("name", nargs="?", help="Human-readable name from the inventory")
    parser.add_argument(
        "--encoding",
        default="ibm437",
        help="OEM code page for FAT short names (default: ibm437; an empty value means unknown)",
    )
    parser.add_argument("--raw-hex", help="Query with the exact stored name bytes instead of text")
    parser.add_argument("--kind", choices=[kind.value for kind in NameKind], help="Name kind for a raw query")
    parser.add_argument(
        "--no-widen-display",
        action="store_true",
        help="Disable NFKC display-skeleton candidate discovery",
    )
    parser.add_argument("--demo", action="store_true", help="Print the bundled two-visually-identical-names evidence")
    return parser


def main(argv: list[str] | None = None) -> None:
    """Run a name query against an image, or print the acceptance evidence."""
    args = _parser().parse_args(argv)
    if args.demo or args.image is None:
        print(json.dumps(acceptance_demo(), indent=2, ensure_ascii=False))
        return
    if args.name is None and args.raw_hex is None:
        raise SystemExit("A name or --raw-hex value is required when querying an image")

    path = Path(args.image)
    with path.open("rb") as fh:
        header = fh.read(512)
        fh.seek(0)
        fs = ExFAT(fh) if header[3:11] == b"EXFAT   " else FATFS(fh, encoding=args.encoding or None)
        query = bytes.fromhex(args.raw_hex) if args.raw_hex is not None else args.name
        kind = NameKind(args.kind) if args.kind else None
        result = fs.name_index().lookup(query, kind=kind, widen_display=not args.no_widen_display)
        print(result.to_json())


if __name__ == "__main__":
    main()
