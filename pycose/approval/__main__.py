"""Command line entry: ``python -m pycose.approval``.

Builds the synthetic two-team COSE countersign case (duplicate role plus
old-document receipt), runs the offline responsibility audits and writes the
evidence bundle and Markdown/JSON reports to the output directory.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .scenario import build_synthetic_scenario, check_scenario


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pycose.approval",
        description="Offline COSE approval responsibility verification demo",
    )
    parser.add_argument("--out", default="audit_demo",
                        help="Directory for synthetic materials and reports")
    parser.add_argument("--check", action="store_true",
                        help="Assert the expected verdict invariants and exit non-zero on mismatch")
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    bundle = build_synthetic_scenario(out_dir=out_dir)
    problems = check_scenario(bundle)

    print(f"[pycose-approval] evidence bundle written to: {out_dir.resolve()}")
    print(f"[pycose-approval] incident audit approved: "
          f"{bundle.incident_report.decision.approved}")
    print(f"[pycose-approval] final audit approved: "
          f"{bundle.final_report.decision.approved}")
    print(f"[pycose-approval] ledger events: {len(bundle.ledger)}; "
          f"chain ok: {bundle.ledger.verify_chain()[0]}")
    print(f"[pycose-approval] reports: {out_dir/'audit_report_incident.md'}")
    print(f"[pycose-approval] reports: {out_dir/'audit_report_final.md'}")

    if problems:
        print("[pycose-approval] INVARIANT CHECK FAILED:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    print("[pycose-approval] invariant check passed: duplicate-role and "
          "old-receipt cases classified as designed; corrected flow approves.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
