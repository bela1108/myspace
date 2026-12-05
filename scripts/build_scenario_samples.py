#!/usr/bin/env python3
"""Generate the offline two-segment forensic sample scenario."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_slice.scenario import build_scenario  # noqa: E402


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else None
    root = build_scenario(out)
    print(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
