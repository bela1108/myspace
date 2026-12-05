"""Core forensic invariants: point-scoped sessions, ambiguity, no cross
segment merging of identical payloads, mirror association and boundaries."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from forensic_slice.model import QuerySpec, SampleSpec
from forensic_slice.query import UNATTESTED_POINT_TOKEN, ForensicQueryEngine
from forensic_slice.scenario import BASE_TS, SHARED_PAYLOAD


def query(corpus, **kwargs):
    return ForensicQueryEngine(corpus).query(QuerySpec(**kwargs))


def test_shared_session_id_produces_one_slice_per_source(corpus) -> None:
    report = query(corpus, session_id="SES-FIC-0001")
    keys = {
        (slice_item.identity.collection_point, slice_item.identity.session_id)
        for slice_item in report.slices
    }
    assert keys == {
        ("CP-ALPHA", "SES-FIC-0001"),
        ("CP-BRAVO", "SES-FIC-0001"),
        (None, "SES-FIC-0001"),
    }
    by_point = {s.identity.collection_point: s for s in report.slices}
    assert by_point["CP-ALPHA"].identity.boundary.candidate_record_count == 15
    assert by_point["CP-BRAVO"].identity.boundary.candidate_record_count == 10
    assert by_point[None].identity.boundary.candidate_record_count == 5

    for slice_item in report.slices:
        points = {record.provenance.collection_point for record in slice_item.records}
        assert points == {slice_item.identity.collection_point}
        assert slice_item.identity.slice_id.startswith("SL-")
        assert slice_item.identity.boundary.query_window is not None

    ambiguity = [
        item
        for item in report.ambiguities
        if item.session_id == "SES-FIC-0001"
        and item.kind == "cross-point-session"
    ]
    assert len(ambiguity) == 1
    assert ambiguity[0].unique_source_inferred is False
    candidate_points = {c["collection_point"] for c in ambiguity[0].candidates}
    assert {"CP-ALPHA", "CP-BRAVO", None} <= candidate_points


def test_byte_identical_payloads_are_not_merged_across_segments(corpus) -> None:
    report = query(corpus, session_id="SES-FIC-0001")
    shared_hash = hashlib.sha256(SHARED_PAYLOAD).hexdigest()
    alpha = report.slice_by_key("CP-ALPHA", "SES-FIC-0001")
    bravo = report.slice_by_key("CP-BRAVO", "SES-FIC-0001")
    assert alpha is not None and bravo is not None

    alpha_markers = [r for r in alpha.records if r.payload_sha256 == shared_hash]
    bravo_markers = [r for r in bravo.records if r.payload_sha256 == shared_hash]
    # alpha copies: original + confirmed mirror + stitched alpha segment
    assert len(alpha_markers) == 3
    # bravo copies: original + stitched bravo segment
    assert len(bravo_markers) == 2

    assert alpha.identity.slice_id != bravo.identity.slice_id
    assert all(r.provenance.collection_point == "CP-ALPHA" for r in alpha_markers)
    assert all(r.provenance.collection_point == "CP-BRAVO" for r in bravo_markers)
    # The engine never builds a slice mixing the two isolated points.
    for slice_item in report.slices:
        assert not (
            any(r.provenance.collection_point == "CP-ALPHA" for r in slice_item.records)
            and any(
                r.provenance.collection_point == "CP-BRAVO" for r in slice_item.records
            )
        )


def test_explicit_point_query_keeps_confirmed_mirror_in_one_slice(corpus) -> None:
    report = query(
        corpus, session_id="SES-FIC-0001", collection_points=["CP-ALPHA"]
    )
    assert len(report.slices) == 1
    slice_item = report.slices[0]
    assert slice_item.identity.collection_point == "CP-ALPHA"
    assert slice_item.identity.attested is True
    assert slice_item.identity.capture_group == "CAP-CP-ALPHA-20261205"

    roles: dict[str, int] = {}
    for record in slice_item.records:
        roles[record.provenance.copy_role] = roles.get(record.provenance.copy_role, 0) + 1
    assert roles.get("mirror") == 5
    assert any(r.location.source_id == "src-mirror-alpha" for r in slice_item.records)
    assert all(r.provenance.mirror_verified for r in slice_item.records if r.provenance.copy_role == "mirror")

    association = [
        item for item in report.mirror_associations if item.mirror_source_id == "src-mirror-alpha"
    ][0]
    assert association.verified is True
    assert association.manifest_attested is True
    assert association.hash_verified is True
    assert association.content_match is True
    assert association.origin_source_id == "src-alpha-cpa"


def test_point_filter_tokens_and_unattested_policy(corpus) -> None:
    bravo_report = query(
        corpus, session_id="SES-FIC-0001", collection_points=["CP-BRAVO"]
    )
    assert [s.identity.collection_point for s in bravo_report.slices] == ["CP-BRAVO"]

    unattested_report = query(
        corpus,
        session_id="SES-FIC-0001",
        collection_points=[UNATTESTED_POINT_TOKEN],
    )
    assert len(unattested_report.slices) == 1
    assert unattested_report.slices[0].identity.collection_point is None
    assert unattested_report.slices[0].identity.attested is False

    no_unattested = query(
        corpus, session_id="SES-FIC-0001", include_unattested=False
    )
    assert {s.identity.collection_point for s in no_unattested.slices} == {
        "CP-ALPHA",
        "CP-BRAVO",
    }


def test_single_segment_sessions_have_one_point(corpus) -> None:
    alpha_only = query(corpus, session_id="SES-FIC-0002")
    assert [s.identity.collection_point for s in alpha_only.slices] == ["CP-ALPHA"]
    assert alpha_only.slices[0].identity.boundary.candidate_record_count == 21

    bravo_only = query(corpus, session_id="SES-FIC-0003")
    assert [s.identity.collection_point for s in bravo_only.slices] == ["CP-BRAVO"]
    assert bravo_only.slices[0].identity.boundary.candidate_record_count == 10


def test_time_window_boundary_excludes_overlapping_segment(corpus) -> None:
    report = query(
        corpus,
        session_id="SES-FIC-0001",
        time_start=float(BASE_TS),
        time_end=float(BASE_TS + 50),
    )
    assert {s.identity.collection_point for s in report.slices} == {"CP-ALPHA"}
    for record in report.slices[0].records:
        assert BASE_TS <= record.timestamp < BASE_TS + 50


def test_payload_filter_only_keeps_matching_records(corpus) -> None:
    report = query(corpus, payload_contains="DUP-BLOB-7F3A9C21")
    by_point = {s.identity.collection_point: s for s in report.slices}
    assert set(by_point) == {"CP-ALPHA", "CP-BRAVO"}
    assert len(by_point["CP-ALPHA"].records) == 3
    assert len(by_point["CP-BRAVO"].records) == 2
    for slice_item in report.slices:
        for record in slice_item.records:
            app = record.frame
            assert b"DUP-BLOB-7F3A9C21" in app


def test_slice_identity_is_stable_and_contains_location_keys(corpus) -> None:
    spec = QuerySpec(
        session_id="SES-FIC-0001",
        collection_points=["CP-ALPHA"],
        sample=SampleSpec(mode="systematic", n=4),
    )
    first = ForensicQueryEngine(corpus).query(spec)
    second = ForensicQueryEngine(corpus).query(spec)
    assert first.slices[0].identity.slice_id == second.slices[0].identity.slice_id
    assert (
        first.slices[0].identity.location_keys
        == second.slices[0].identity.location_keys
    )
    identity = first.slices[0].identity
    assert len(identity.location_keys) == 4
    assert all("rec" in key and "off" in key for key in identity.location_keys)
    assert identity.query_fingerprint == second.query_fingerprint


def test_direct_record_location_bytes_verify(corpus) -> None:
    report = query(
        corpus, session_id="SES-FIC-0002", collection_points=["CP-ALPHA"]
    )
    slice_item = report.slices[0]
    direct = [
        r
        for r in slice_item.records
        if r.location.source_id == "src-alpha-cpa"
        and r.location.physical_source_path is None
    ]
    assert len(direct) == 7
    for record in direct:
        data = Path(record.location.source_path).read_bytes()
        offset = record.location.record_offset
        ts_sec, _frac, capture_len, _packet_len = struct.unpack(
            "<IIII", data[offset : offset + 16]
        )
        assert int(record.timestamp) == ts_sec
        assert data[offset + 16 : offset + 16 + capture_len] == record.frame
        assert 1 <= record.location.record_index <= 12
