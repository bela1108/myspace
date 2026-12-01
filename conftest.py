"""Pytest bootstrap: ensure the repository root is importable.

The ``dpkt`` package is installed as an editable install pointing at this
repository, while the new ``session_merge`` service lives at the repo root.
Adding the root here keeps ``import session_merge`` working regardless of
the pytest entry point.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
