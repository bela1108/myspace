from __future__ import annotations

import hashlib
import json
import random
from typing import TYPE_CHECKING

import pytest

from dissect.database.bbolt import Bbolt, cross_check_layouts, sample_database
from dissect.database.bbolt.bbolt import Page
from dissect.database.bbolt.c_bbolt import PageFlag
from dissect.database.bbolt.sampling import SCHEMA_VERSION, StableSamplingError
from dissect.database.bbolt.tools.sample import main as cli_main
from tests.bbolt._bbolt_factory import build_layout_pair

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from tests.bbolt._bbolt_factory import BuildResult

SEED = 20261202
SAMPLE_SIZE = 24
RANGE_START = b"evt/0020"
RANGE_END = b"evt/0099"

# Golden selection for Random(SEED).sample(range(80), SAMPLE_SIZE) mapped to
# evt/0020..evt/0099. Pins the fixed-seed logical sample in the worker venv.
EXPECTED_SAMPLE_KEYS = [
    "evt/0041",
    "evt/0098",
    "evt/0059",
    "evt/0021",
    "evt/0036",
    "evt/0084",
    "evt/0050",
    "evt/0089",
    "evt/0093",
    "evt/0096",
    "evt/0058",
    "evt/0080",
    "evt/0024",
    "evt/0062",
    "evt/0039",
    "evt/0085",
    "evt/0029",
    "evt/0055",
    "evt/0087",
    "evt/0063",
    "evt/0099",
    "evt/0094",
    "evt/0086",
    "evt/0088",
]


@pytest.fixture
def layout_pair(tmp_path: Path) -> tuple[BuildResult, BuildResult]:
    """Build the same logical dataset in fragmented and dense layouts."""
    return build_layout_pair(tmp_path / "bbolt")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _legacy_page_number_sample(path: Path, pgids: Sequence[int]) -> list[str]:
    """Emulate the old quarterly job: pick the first key of fixed page numbers."""
    db = Bbolt(path)
    picked: list[str] = []
    for pgid in pgids:
        page = Page(db, pgid)
        if page.flags == PageFlag.Leaf and page.count:
            picked.append(page.inode(0).key)
    return picked


def test_golden_selection_matches_independent_prng() -> None:
    """The embedded golden group is exactly the fixed-seed quota selection."""
    indices = random.Random(SEED).sample(range(80), SAMPLE_SIZE)
    assert [f"evt/{20 + index:04d}" for index in indices] == EXPECTED_SAMPLE_KEYS


def test_two_layouts_have_identical_logical_data(
    layout_pair: tuple[BuildResult, BuildResult],
) -> None:
    historical, compacted = layout_pair

    from dissect.database.bbolt.sampling import collect_logical_view

    entries_a = [(entry.full_key, entry.value) for entry in collect_logical_view(historical.path).entries]
    entries_b = [(entry.full_key, entry.value) for entry in collect_logical_view(compacted.path).entries]
    assert entries_a == entries_b
    assert len(entries_a) == 188

    # The stock parser agrees on nested buckets and the overflow value.
    for result in (historical, compacted):
        db = Bbolt(result.path)
        assert db.get("metrics cpu/07", decode=False) == b"49.7"
        assert db.get("audit q4 a/011", decode=False) == b"audit-q4-11"
        assert db.get("logs line/023", decode=False) == b"log-line-23"
        big = db.get("evt/0077", decode=False)
        assert big is not None
        assert len(big) == 6013
        assert big.endswith(b"evt-0077-tail")


def test_fixed_seed_key_range_and_quota(layout_pair: tuple[BuildResult, BuildResult]) -> None:
    historical, _compacted = layout_pair

    report = sample_database(
        historical.path,
        seed=SEED,
        sample_size=SAMPLE_SIZE,
        key_range=(RANGE_START, RANGE_END),
        generated_at="fixed-timestamp",
    )

    assert report.parameters.seed == SEED
    assert report.parameters.sample_size == SAMPLE_SIZE
    assert report.total_entries == 188
    assert report.in_range_entries == 80
    assert [sample.full_key.decode() for sample in report.samples] == EXPECTED_SAMPLE_KEYS

    # Re-running with the same plan is byte-for-byte deterministic selection.
    again = sample_database(
        historical.path,
        seed=SEED,
        sample_size=SAMPLE_SIZE,
        key_range=(RANGE_START, RANGE_END),
    )
    assert [sample.full_key for sample in again.samples] == [sample.full_key for sample in report.samples]
    assert [sample.location.to_dict() for sample in again.samples] == [
        sample.location.to_dict() for sample in report.samples
    ]


def test_cross_check_same_keys_keep_physical_provenance(
    layout_pair: tuple[BuildResult, BuildResult],
    tmp_path: Path,
) -> None:
    historical, compacted = layout_pair
    evidence_dir = tmp_path / "cross-check"

    result = cross_check_layouts(
        historical.path,
        compacted.path,
        seed=SEED,
        sample_size=SAMPLE_SIZE,
        key_range=(RANGE_START, RANGE_END),
        out_dir=evidence_dir,
    )

    assert result.same_key_set is True
    assert result.same_ordered_keys is True
    assert [key.decode() for key in result.keys_a] == EXPECTED_SAMPLE_KEYS
    assert result.provenance_distinct is True

    cross_check = json.loads((evidence_dir / "cross_check.json").read_text(encoding="utf-8"))
    assert cross_check["schema"] == SCHEMA_VERSION
    assert cross_check["same_ordered_keys"] is True
    assert cross_check["provenance_distinct"] is True
    assert len(cross_check["comparison"]) == SAMPLE_SIZE

    for item in cross_check["comparison"]:
        assert item["matched_in_b"] is True
        assert item["same_page_sha256"] is False
        assert item["location_a"]["page_sha256"] != item["location_b"]["page_sha256"]

    # Every recorded offset really points at the claimed key/value bytes.
    for report, path in ((result.report_a, historical.path), (result.report_b, compacted.path)):
        raw = path.read_bytes()
        coverage_by_pgid = {page.pgid: page for page in report.coverage.pages}
        for sample in report.samples:
            location = sample.location
            assert raw[location.key_offset : location.key_offset + location.key_size] == sample.key
            assert raw[location.value_offset : location.value_offset + location.value_size] == sample.value
            page_record = coverage_by_pgid[location.pgid]
            assert page_record.sha256 == location.page_sha256
            assert page_record.reachable is True


def test_page_coverage_is_independent_evidence_bundle(
    layout_pair: tuple[BuildResult, BuildResult],
    tmp_path: Path,
) -> None:
    historical, _compacted = layout_pair
    out_dir = tmp_path / "evidence-a"

    report = sample_database(
        historical.path,
        seed=SEED,
        sample_size=SAMPLE_SIZE,
        key_range=(RANGE_START, RANGE_END),
    )
    paths = report.write_bundle(out_dir)

    assert paths.samples == out_dir / "samples.json"
    assert paths.coverage == out_dir / "page_coverage.json"
    assert paths.manifest == out_dir / "manifest.json"

    samples_payload = json.loads(paths.samples.read_text(encoding="utf-8"))
    coverage_payload = json.loads(paths.coverage.read_text(encoding="utf-8"))
    manifest_payload = json.loads(paths.manifest.read_text(encoding="utf-8"))

    assert samples_payload["artifact"] == "samples"
    assert coverage_payload["artifact"] == "page_coverage"
    assert manifest_payload["artifact"] == "bundle_manifest"
    assert samples_payload["parameters"]["seed"] == SEED
    assert len(samples_payload["samples"]) == SAMPLE_SIZE

    roles = coverage_payload["pages_by_role"]
    assert {"meta", "leaf", "branch", "freelist"} <= set(roles)
    assert coverage_payload["unreachable_pages"] >= 4

    coverage_by_pgid = {page["pgid"]: page for page in coverage_payload["pages"]}
    for stale_pgid in historical.stale_page_pgids:
        assert coverage_by_pgid[stale_pgid]["reachable"] is False
    assert coverage_by_pgid[historical.freelist_pgid]["role"] == "freelist"
    assert coverage_by_pgid[historical.freelist_pgid]["reachable"] is False

    # The manifest pins the independent evidence files by SHA-256.
    assert manifest_payload["artifacts"]["samples.json"]["sha256"] == _sha256_file(paths.samples)
    assert manifest_payload["artifacts"]["page_coverage.json"]["sha256"] == _sha256_file(paths.coverage)
    assert len(manifest_payload["sample_keys_b64"]) == SAMPLE_SIZE


def test_hash_priority_method_is_layout_stable(
    layout_pair: tuple[BuildResult, BuildResult],
) -> None:
    historical, compacted = layout_pair

    result = cross_check_layouts(
        historical.path,
        compacted.path,
        seed="quarterly-2026q4",
        sample_size=12,
        key_range=(b"evt/0000", b"evt/0119"),
        method="hash_priority",
    )

    assert result.same_ordered_keys is True
    assert result.provenance_distinct is True
    assert all(sample.score is not None for sample in result.report_a.samples)


def test_legacy_page_number_sampling_is_layout_sensitive(
    layout_pair: tuple[BuildResult, BuildResult],
) -> None:
    historical, compacted = layout_pair

    # The old quarterly job sampled fixed bucket/page numbers (pgids 2..7).
    legacy_a = _legacy_page_number_sample(historical.path, range(2, 8))
    legacy_b = _legacy_page_number_sample(compacted.path, range(2, 8))

    assert legacy_a != legacy_b
    assert "a/005" in legacy_a  # fragmented audit leaf boundary at pgid 3
    assert "cpu/00" in legacy_b  # dense metrics root leaf at pgid 4

    # The logical sampler is unaffected by the same physical remapping.
    stable_a = sample_database(historical.path, seed=SEED, sample_size=8, key_range=(RANGE_START, RANGE_END)).samples
    stable_b = sample_database(compacted.path, seed=SEED, sample_size=8, key_range=(RANGE_START, RANGE_END)).samples
    assert [sample.full_key for sample in stable_a] == [sample.full_key for sample in stable_b]


def test_quota_exceeding_population_raises(layout_pair: tuple[BuildResult, BuildResult]) -> None:
    historical, _compacted = layout_pair
    with pytest.raises(StableSamplingError, match="exceeds"):
        sample_database(
            historical.path,
            seed=SEED,
            sample_size=20,
            key_range=(b"evt/0090", b"evt/0099"),
        )


def test_invalid_sampling_plan_rejected() -> None:
    from dissect.database.bbolt.sampling import SamplingParameters

    with pytest.raises(StableSamplingError):
        SamplingParameters(seed=1, sample_size=1, method="not-a-method")
    with pytest.raises(StableSamplingError):
        SamplingParameters(seed=1, sample_size=1, key_start=b"z", key_end=b"a")


def test_cli_cross_check_and_single_run(
    layout_pair: tuple[BuildResult, BuildResult],
    tmp_path: Path,
) -> None:
    historical, compacted = layout_pair
    cross_out = tmp_path / "cli-cross"

    code = cli_main(
        [
            str(historical.path),
            "--compare",
            str(compacted.path),
            "--seed",
            str(SEED),
            "--sample-size",
            str(SAMPLE_SIZE),
            "--start",
            "evt/0020",
            "--end",
            "evt/0099",
            "--out",
            str(cross_out),
            "--quiet",
        ]
    )
    assert code == 0
    assert (cross_out / "cross_check.json").is_file()
    assert (cross_out / "a" / "samples.json").is_file()
    assert (cross_out / "b" / "page_coverage.json").is_file()

    single_out = tmp_path / "cli-single"
    code = cli_main(
        [
            str(historical.path),
            "--seed",
            "7",
            "--sample-size",
            "5",
            "--out",
            str(single_out),
            "--no-values",
        ]
    )
    assert code == 0
    samples = json.loads((single_out / "samples.json").read_text(encoding="utf-8"))
    assert len(samples["samples"]) == 5
    assert all("value_b64" not in sample for sample in samples["samples"])
    assert all(sample["value_sha256"] for sample in samples["samples"])


def test_public_api_is_exported_from_package() -> None:
    import dissect.database.bbolt as bbolt_package

    for name in (
        "Bbolt",
        "BoltDB",
        "sample_database",
        "sample_bbolt",
        "stable_sample",
        "cross_check_layouts",
        "collect_logical_view",
        "SamplingReport",
        "SamplingParameters",
        "PageCoverage",
        "PhysicalLocation",
        "StableSamplingError",
    ):
        assert hasattr(bbolt_package, name)
