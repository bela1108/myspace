"""Shared pytest fixtures for the forensic slice test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from forensic_slice.corpus import build_corpus  # noqa: E402
from forensic_slice.manifest import CollectionManifest  # noqa: E402
from forensic_slice.scenario import build_scenario  # noqa: E402


@pytest.fixture(scope="session")
def scenario_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("forensic_scenario") / "scenario"
    return build_scenario(root)


@pytest.fixture
def manifest(scenario_root: Path) -> CollectionManifest:
    return CollectionManifest.load(scenario_root / "collection_manifest.json")


@pytest.fixture
def corpus(manifest: CollectionManifest):
    return build_corpus(manifest=manifest)
