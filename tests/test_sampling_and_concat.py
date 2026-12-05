"""Sampling preserves original locations; stitched blobs map segments back."""

from __future__ import annotations

import struct
from pathlib import Path

from forensic_slice.corpus import build_corpus
from forensic_slice.model import QuerySpec, SampleSpec
from forensic_slice.query import ForensicQueryEngine


def _verify_record_at_canonical_location(record) -> None:
    data = Path(record.location.source_path).read_bytes()
    offset = record.location.record_offset
    _ts_sec, _frac, capture_len, _packet_len = struct.unpack(
        "<IIII", data[offset : offset + 16]
    )
    assert capture_len == len(record.frame)
    assert data[offset + 16 : offset + 16 + capture_len] == record.frame


def test_systematic_sample_keeps_original_indices(corpus) -> None:
    spec = QuerySpec(
        session_id="SES-FIC-0002", sample=SampleSpec(mode="systematic", n=3)
    )
    report = ForensicQueryEngine(corpus).query(spec)
    slice_item = report.slice_by_key("CP-ALPHA", "SES-FIC-0002")
    assert slice_item is not None
    identity = slice_item.identity
    assert identity.boundary.candidate_record_count == 21
    assert identity.boundary.selected_record_count == 3
    assert len(slice_item.records) == 3
    assert [r.selection_rank for r in slice_item.records] == [1, 2, 3]
    for record in slice_item.records:
        # Original ordinal/offset are never replaced by sample ranks.
        assert record.location.record_index >= 1
        assert record.location.record_offset >= 24
        _verify_record_at_canonical_location(record)


def test_random_sample_is_seed_deterministic(corpus) -> None:
    spec = QuerySpec(
        session_id="SES-FIC-0001",
        collection_points=["CP-BRAVO"],
        sample=SampleSpec(mode="random", n=4, seed=42),
    )
    first = ForensicQueryEngine(corpus).query(spec)
    second = ForensicQueryEngine(corpus).query(spec)
    assert [r.record_id for r in first.slices[0].records] == [
        r.record_id for r in second.slices[0].records
    ]
    assert first.slices[0].identity.slice_id == second.slices[0].identity.slice_id


def test_sampling_does_not_rewrite_locations_after_filter(corpus) -> None:
    spec = QuerySpec(
        session_id="SES-FIC-0001",
        collection_points=["CP-ALPHA"],
        sample=SampleSpec(mode="random", n=6, seed=7),
    )
    report = ForensicQueryEngine(corpus).query(spec)
    slice_item = report.slices[0]
    assert slice_item.identity.boundary.selected_record_count == 6
    for record in slice_item.records:
        assert record.selection_rank is not None
        assert "rec" in record.location.location_key()
        _verify_record_at_canonical_location(record)


def test_stitched_only_corpus_attributes_segments_by_hash(scenario_root: Path, manifest) -> None:
    stitched = scenario_root / "stitched/alpha_bravo_naive_concat.pcap"
    corpus = build_corpus(
        manifest=manifest, paths=[str(stitched)], load_manifest_sources=False
    )
    report = ForensicQueryEngine(corpus).query(QuerySpec(session_id="SES-FIC-0001"))
    assert {s.identity.collection_point for s in report.slices} == {
        "CP-ALPHA",
        "CP-BRAVO",
    }
    stitched_bytes = stitched.read_bytes()
    for slice_item in report.slices:
        assert len(slice_item.records) == 5
        for record in slice_item.records:
            assert record.location.physical_source_path == str(stitched.resolve())
            assert record.location.canonical_source_id in {
                "src-alpha-cpa",
                "src-bravo-cpb",
            }
            physical_offset = record.location.physical_offset
            _ts_sec, _frac, capture_len, _packet_len = struct.unpack(
                "<IIII", stitched_bytes[physical_offset : physical_offset + 16]
            )
            assert capture_len == len(record.frame)
            assert (
                stitched_bytes[
                    physical_offset + 16 : physical_offset + 16 + capture_len
                ]
                == record.frame
            )
            # Canonical coordinates identify the original recording segment.
            _verify_record_at_canonical_location(record)


def test_unknown_concatenation_stays_unattested(tmp_path: Path) -> None:
    alpha = Path(__file__).resolve().parents[1] / "samples" / "forensic_scenario" / "pcaps" / "segment_alpha_cpA.pcap"
    if not alpha.exists():
        import pytest

        pytest.skip("shipped sample scenario not generated")
    blob = alpha.read_bytes() + alpha.read_bytes()
    weird = tmp_path / "weird_concat.pcap"
    weird.write_bytes(blob)
    corpus = build_corpus(paths=[str(weird)])
    report = ForensicQueryEngine(corpus).query(QuerySpec(session_id="SES-FIC-0001"))
    assert len(report.slices) == 1
    assert report.slices[0].identity.collection_point is None
    assert report.slices[0].identity.attested is False
