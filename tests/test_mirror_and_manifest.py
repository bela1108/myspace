"""Mirror association requires reliable manifest + offline hash verification;
missing collection points are never inferred."""

from __future__ import annotations

import shutil
from pathlib import Path

from forensic_slice.corpus import build_corpus
from forensic_slice.manifest import CollectionManifest
from forensic_slice.model import QuerySpec
from forensic_slice.query import ForensicQueryEngine


def test_tampered_mirror_fails_association_and_keeps_evidence(scenario_root: Path) -> None:
    root = scenario_root / "tampered-copy"
    shutil.copytree(scenario_root, root)
    mirror = root / "pcaps" / "mirror_alpha_copy.pcap"
    data = bytearray(mirror.read_bytes())
    data[200] ^= 0xFF
    mirror.write_bytes(bytes(data))

    manifest = CollectionManifest.load(root / "collection_manifest.json")
    corpus = build_corpus(manifest=manifest)
    association = [
        item for item in corpus.associations if item.mirror_source_id == "src-mirror-alpha"
    ][0]
    assert association.verified is False
    assert association.content_match is False
    assert association.hash_verified is False
    assert any("src-mirror-alpha" in warning for warning in corpus.warnings)

    report = ForensicQueryEngine(corpus).query(
        QuerySpec(session_id="SES-FIC-0001", collection_points=["CP-ALPHA"])
    )
    slice_item = report.slices[0]
    mirror_records = [
        r for r in slice_item.records if r.provenance.source_id == "src-mirror-alpha"
    ]
    assert mirror_records
    assert all(r.provenance.mirror_verified is False for r in mirror_records)


def test_explicit_cli_mapping_attributes_unlisted_capture(tmp_path: Path, scenario_root: Path) -> None:
    unattested = scenario_root / "pcaps" / "segment_unattested.pcap"
    copied = tmp_path / "export-from-unknown-sensor.pcap"
    shutil.copyfile(unattested, copied)
    resolved = str(copied.resolve())
    corpus = build_corpus(
        paths=[str(copied)], explicit_mappings={resolved: "CP-EXT-01"}
    )
    report = ForensicQueryEngine(corpus).query(QuerySpec(session_id="SES-FIC-0001"))
    assert [s.identity.collection_point for s in report.slices] == ["CP-EXT-01"]
    slice_item = report.slices[0]
    assert slice_item.identity.attested is True
    assert all(r.provenance.attestation == "cli-mapping" for r in slice_item.records)


def test_manifest_null_point_is_reported_not_guessed(corpus) -> None:
    unattested_source = [
        source for source in corpus.sources if source.decl is not None
        and source.decl.source_id == "src-unattested-01"
    ][0]
    assert unattested_source.decl.collection_point is None

    report = ForensicQueryEngine(corpus).query(QuerySpec(session_id="SES-FIC-0001"))
    unattested_slice = report.slice_by_key(None, "SES-FIC-0001")
    assert unattested_slice is not None
    assert unattested_slice.identity.attested is False
    assert all(r.provenance.collection_point is None for r in unattested_slice.records)
    assert any(
        item.kind == "unattested-source" and item.session_id == "SES-FIC-0001"
        for item in report.ambiguities
    )


def test_manifest_validation_rejects_unknown_schema_shape(tmp_path: Path) -> None:
    bad = tmp_path / "bad_manifest.json"
    bad.write_text('{"sources": [{"source_id": "x"}]}', encoding="utf-8")
    try:
        CollectionManifest.load(bad)
    except ValueError:
        pass
    else:
        raise AssertionError("manifest without path must be rejected")
