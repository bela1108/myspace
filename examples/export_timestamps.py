"""Export precision-aware microsecond timestamps from an ETL file."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dissect.etl import ETL


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("etl", type=Path, help="path to an .etl file")
    parser.add_argument("--format", choices=["markdown", "csv", "json"], default="markdown")
    parser.add_argument("--source", help="source description stored in the export")
    args = parser.parse_args(argv)

    with args.etl.open("rb") as fh:
        etl = ETL(fh)
        records = [(f"event[{index}]", event.header.time_delta) for index, event in enumerate(etl)]
        export = etl.export_timestamps(iter(records), source=args.source or str(args.etl))

    export.verify_containment()
    if args.format == "json":
        json.dump(export.as_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.format == "csv":
        sys.stdout.write(export.to_csv())
    else:
        sys.stdout.write(export.to_markdown())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
