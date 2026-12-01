#!/usr/bin/env python
import argparse
import json
import sys

import Evtx.Evtx as evtx
from Evtx.Forensics import build_evidence_manifest, verify_manifest, write_evidence_bundle


def _record_numbers(values):
    record_numbers = set()
    for value in values or []:
        for item in value.split(","):
            item = item.strip()
            if item:
                record_numbers.add(int(item))
    return record_numbers


def _selected_records(log, record_numbers):
    if not record_numbers:
        yield from log.records()
        return

    remaining = set(record_numbers)
    for record in log.records():
        if record.record_num() in remaining:
            remaining.remove(record.record_num())
            yield record
    if remaining:
        raise KeyError("record(s) not found: {}".format(", ".join(str(number) for number in sorted(remaining))))


def main():
    parser = argparse.ArgumentParser(description="Build or verify an EVTX template evidence manifest.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_parser = subparsers.add_parser("build", help="Build a manifest for selected EVTX records.")
    build_parser.add_argument("evtx", type=str, help="Path to the Windows EVTX file")
    build_parser.add_argument(
        "-r", "--record", action="append", help="Record number; may be repeated or comma-separated"
    )
    build_parser.add_argument("-o", "--output-dir", help="Write manifest and required fragment bytes to this directory")
    build_parser.add_argument("--no-metadata", action="store_true", help="Omit optional descriptive metadata")

    verify_parser = subparsers.add_parser("verify", help="Verify fragment hashes against a source or bundle.")
    verify_parser.add_argument("manifest", type=str, help="Path to evidence_manifest.json")
    verify_parser.add_argument("--evtx", help="Source EVTX file; defaults to the manifest source path")
    verify_parser.add_argument("--bundle-dir", help="Directory containing manifest and extracted fragments")

    args = parser.parse_args()

    if args.command == "build":
        with evtx.Evtx(args.evtx) as log:
            manifest = build_evidence_manifest(
                _selected_records(log, _record_numbers(args.record)),
                source_path=args.evtx,
                include_metadata=not args.no_metadata,
            )
        if args.output_dir:
            manifest_path = write_evidence_bundle(manifest, args.output_dir)
            print(manifest_path)
        else:
            json.dump(manifest, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
        return 0

    with open(args.manifest, "r", encoding="utf-8") as manifest_file:
        manifest = json.load(manifest_file)
    result = verify_manifest(manifest, source_path=args.evtx, bundle_dir=args.bundle_dir)
    if not result["ok"]:
        for error in result["errors"]:
            print("error: {}".format(error), file=sys.stderr)
        return 1
    print("verified {} fragment(s)".format(len(manifest["fragments"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
