#!/usr/bin/env python3
"""Correlate task lifecycle evidence from multiple preserved EVTX files.

The manifest supplies the investigator's role map, instance identifier, and
capture metadata.  See ``Evtx.Correlation.load_correlation_manifest`` for the
manifest shape.
"""

import argparse
import json
import sys

from Evtx.Correlation import correlate, load_correlation_manifest


def main():
    parser = argparse.ArgumentParser(
        description="Correlate multiple preserved EVTX captures into instance chains."
    )
    parser.add_argument("manifest", type=str, help="Path to a JSON correlation manifest")
    parser.add_argument("--json", action="store_true", help="Emit the machine-readable report as JSON")
    parser.add_argument("-o", "--output", type=str, help="Write the report to this file instead of stdout")
    args = parser.parse_args()

    sources, plan = load_correlation_manifest(args.manifest)
    report = correlate(sources, plan)
    if args.json:
        content = json.dumps(report.as_dict(), indent=2, ensure_ascii=False)
    else:
        content = report.render()

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.write("\n")
    else:
        sys.stdout.write(content)
        sys.stdout.write("\n")


if __name__ == "__main__":
    main()
