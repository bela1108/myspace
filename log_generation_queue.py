#!/usr/bin/env python3
"""Standalone entry point for the EVT/EVTX log-numbering generation queue.

The reconstruction engine lives in
:mod:`dissect.eventlog.generation`; this module re-exports its public API and
provides a small JSON command line interface so the queue can be driven from
a collection manifest without writing Python.

Manifest format::

    {
        "options": {"gap_tolerance": 0},
        "fragments": [
            {
                "id": "old-archive",
                "source": "Application",
                "path": "evidence/old/AppEvent.evt",
                "collected_at": "2026-11-01T10:00:00+08:00",
                "boot": {"boot_time": "2026-01-01T00:00:00Z", "computer": "OLD-PC"},
            },
            {
                "id": "reinstalled",
                "source": "Application",
                "path": "evidence/new/Application.evtx",
                "boot": {"boot_time": "2026-06-01T00:00:00Z", "computer": "NEW-PC"},
            },
        ],
        "chains": [["rotated-part-1", "rotated-part-2"]],
    }

Paths in the manifest are resolved relative to the manifest file.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

from dissect.eventlog.generation import (
    BootDetector,
    BootEvidence,
    EdgeKind,
    Fragment,
    FragmentKind,
    FragmentState,
    Generation,
    GenerationQueue,
    GenerationStatus,
    HeaderBounds,
    Issue,
    IssueCode,
    Link,
    LogicalEvent,
    NumberCollision,
    NumberHit,
    ReconstructionReport,
    RecordObservation,
    boot_identity_key,
    build_demo_queue,
    fragment_from_evt,
    fragment_from_evtx,
    fragment_from_manifest_entry,
    parse_datetime,
)

__all__ = [
    "BootDetector",
    "BootEvidence",
    "EdgeKind",
    "Fragment",
    "FragmentKind",
    "FragmentState",
    "Generation",
    "GenerationQueue",
    "GenerationStatus",
    "HeaderBounds",
    "Issue",
    "IssueCode",
    "Link",
    "LogicalEvent",
    "NumberCollision",
    "NumberHit",
    "ReconstructionReport",
    "RecordObservation",
    "boot_identity_key",
    "build_demo_queue",
    "fragment_from_evt",
    "fragment_from_evtx",
    "fragment_from_manifest_entry",
    "main",
    "parse_datetime",
]


def load_queue(manifest_path: str | Path) -> GenerationQueue:
    """Build a :class:`GenerationQueue` from a JSON manifest file."""
    manifest_path = Path(manifest_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    options = data.get("options") or {}
    queue = GenerationQueue(
        gap_tolerance=int(options.get("gap_tolerance", 0)),
        normalize_source_names=bool(options.get("normalize_source_names", True)),
    )
    queue.add_manifest(manifest_path)
    return queue


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reconstruct valid record-numbering generations from EVT/EVTX fragments."
    )
    parser.add_argument("--manifest", type=Path, help="JSON collection manifest describing fragments")
    parser.add_argument("--out", type=Path, help="Write the JSON reconstruction report to this file")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the built-in scenario (reinstall collision, rotation chain, tail capture)",
    )
    parser.add_argument("--summary", action="store_true", help="Print the human-readable summary instead of JSON")
    args = parser.parse_args(argv)

    if not args.manifest and not args.demo:
        parser.error("one of --manifest or --demo is required")

    if args.demo:
        queue = build_demo_queue()
    else:
        assert args.manifest is not None
        queue = load_queue(args.manifest)

    report = queue.rebuild()
    payload: dict[str, Any] = report.to_dict()

    if args.out:
        args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")

    if args.summary:
        print(report.summary())
    else:
        json.dump(payload, sys.stdout, indent=2, ensure_ascii=False, default=str)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
