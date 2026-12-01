"""Shared pytest fixtures."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from session_merge.synthetic import build_fixture  # noqa: E402


@pytest.fixture(scope="session")
def fixture_dir(tmp_path_factory):
    """Generate the deterministic dual-point fixture once per session."""
    out = tmp_path_factory.mktemp("dual_point_fixture")
    manifest = build_fixture(out)
    return manifest
