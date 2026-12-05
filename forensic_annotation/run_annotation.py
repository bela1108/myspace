#!/usr/bin/env python3
"""Run the field-provenance annotation and write the table artifacts.

Usage:
    python forensic_annotation/run_annotation.py [OUT_DIR]

Defaults to forensic_annotation/out/.  Uses the repository's pypcapfile
checkout (no installation required).
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from forensic_annotation.provenance import (  # noqa: E402
    CLASS_LABELS_ZH,
    build_annotation,
    write_outputs,
)


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        Path(__file__).resolve().parent / "out")
    result = build_annotation(REPO_ROOT)
    paths = write_outputs(result, out_dir)
    summary = result["summary"]

    print("[annotation] evidence units: %d files, %d table rows, %d ledger entries"
          % (len(summary["evidence"]), summary["frame_rows"],
             summary["ledger_entries"]))
    for cls, count in summary["class_counts"].items():
        print("[annotation] %-16s %s : %d" % (cls, CLASS_LABELS_ZH[cls], count))
    cross = summary["pypcapfile_crosscheck"]
    print("[annotation] pypcapfile cross-check: match=%d mismatch=%d "
          "raises_struct_error=%d other=%d"
          % (cross["match"], cross["mismatch"],
             cross["pypcapfile_raises_struct_error"], cross["other"]))
    for finding in summary["truncation_findings"]:
        print("[annotation] truncation: %s frame=%s %s"
              % (finding["evidence_id"], finding["frame_no"],
                 "; ".join(finding["findings"])))
    if summary["crosscheck_mismatches"]:
        print("[annotation] WARNING: %d cross-check mismatch(es)"
              % len(summary["crosscheck_mismatches"]))
        for mismatch in summary["crosscheck_mismatches"]:
            print("  -", mismatch)
        return 1
    for name, path in paths.items():
        print("[annotation] wrote %s -> %s" % (name, path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
