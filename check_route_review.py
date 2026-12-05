#!/usr/bin/env python3
"""Run the route-review credential acceptance matrix."""

from __future__ import annotations

import pathlib
import sys
from pathlib import Path

_original_is_file = pathlib.Path.is_file


def _sandbox_safe_is_file(self: pathlib.Path) -> bool:
    try:
        return _original_is_file(self)
    except PermissionError:
        return False


pathlib.Path.is_file = _sandbox_safe_is_file


ROOT = Path(__file__).resolve().parent
TEST_FILE = ROOT / "tests" / "test_route_review.py"


if __name__ == "__main__":
    import pytest

    arguments = [str(TEST_FILE), "-q", "-o", "addopts=", "--tb=short", *sys.argv[1:]]
    raise SystemExit(pytest.main(arguments))
