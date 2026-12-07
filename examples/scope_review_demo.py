"""Run the bundled three-case collection-scope reconciliation demo."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dissect.eventlog.scope_review import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(
        main(
            [
                str(ROOT / "examples" / "collection_scope" / "materials"),
                "--parser-fixture",
                "--output",
                str(ROOT / "examples" / "collection_scope" / "results" / "reconciliation.json"),
            ]
        )
    )
