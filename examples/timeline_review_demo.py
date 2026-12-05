#!/usr/bin/env python
"""Run the Huey local timeline-review demo on the canonical incident case.

The script materializes a small but complete evidence bundle (Huey signal
records, scheduling list, revocation registry, two partial result-store
dumps, an unrelated worker's same-name log and the recovered short-lived
worker log fragment), runs the three-batch review and writes JSON + Markdown
reports plus incremental deltas under the output directory.

Usage:

    python examples/timeline_review_demo.py --out /tmp/huey-timeline-demo
    python examples/timeline_review_demo.py --json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from huey.forensics.demo import run_demo  # noqa: E402


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", default=None, help="directory for evidence/ and review/ artefacts"
    )
    parser.add_argument(
        "--json", action="store_true", help="print the machine-readable summary as JSON"
    )
    args = parser.parse_args()

    summary = run_demo(args.out, print_transcript=not args.json)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["demo_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
