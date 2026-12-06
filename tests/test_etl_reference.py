from __future__ import annotations

import io
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

import dissect.etl as dissect_etl
from dissect.etl.etl import ETL, Buffer
from dissect.etl.reference import (
    BufferCoordinate,
    CollectionSession,
    EventIndex,
    EventReference,
    OffsetMethod,
    PreservationReport,
    ReferenceLocator,
    ReportStatus,
    UnlocatedReason,
    aligned_record_size,
    build_index_from_session,
    build_preservation_report,
    build_reference,
    canonical_record_starts,
    pagination_map,
    reconcile_coordinate,
    sha256_hex,
)

from .testutils import FIRST_BUFFER

if TYPE_CHECKING:
    from pathlib import Path


DATA_OFFSET = 0x48
CANONICAL_STARTS = [0, 456, 528]
RAW_PAGINATION_MAP = [(0, 0), (456, 456), (524, 528)]


@pytest.fixture(autouse=True)
def _restore_real_etl_cstruct(monkeypatch: pytest.MonkeyPatch) -> None:
    # tests/test_etl_buffer.py temporarily replaces dissect.etl.etl.c_etl with a
    # MagicMock and leaves the module global patched; restore the real parser so
    # the real Buffer/ETL constructions in this module stay order independent.
    import dissect.etl.etl as etl_module
    from dissect.etl.c_etl import c_etl as real_c_etl

    monkeypatch.setattr(etl_module, "c_etl", real_c_etl)


def buffer_from_bytes(data: bytes) -> Buffer:
    """Build a real Buffer parser over an in-memory package byte stream."""
    return Buffer(SimpleNamespace(fh=io.BytesIO(data)), 0)


def mutate_record_payload(data: bytes, record_index: int = 2, payload_offset: int = 40) -> bytes:
    """Return a copy of the buffer with one payload byte flipped in a record."""
    buffer = buffer_from_bytes(data)
    starts = canonical_record_starts(buffer)
    start = starts[record_index]
    record = buffer.read_record(start)
    offset_in_record = min(payload_offset, int(record.header.size) - 1)
    file_offset = buffer.data_offset + start + offset_in_record
    mutated = bytearray(data)
    mutated[file_offset] ^= 0xFF
    return bytes(mutated)


@pytest.fixture
def original_buffer() -> Buffer:
    return buffer_from_bytes(FIRST_BUFFER)


@pytest.fixture
def session_a(original_buffer: Buffer) -> CollectionSession:
    return CollectionSession.from_buffer("session-A", original_buffer)


@pytest.fixture
def substituted_bytes() -> bytes:
    return mutate_record_payload(FIRST_BUFFER)


def test_reference_api_is_exported_from_package() -> None:
    assert dissect_etl.EventReference is EventReference
    assert dissect_etl.PreservationReport is PreservationReport
    assert dissect_etl.ReferenceLocator is ReferenceLocator
    assert dissect_etl.build_preservation_report is build_preservation_report
    assert dissect_etl.EventIndex is EventIndex
    assert dissect_etl.OffsetMethod is OffsetMethod


def test_native_and_raw_pagination_coordinates(original_buffer: Buffer) -> None:
    assert canonical_record_starts(original_buffer) == CANONICAL_STARTS
    assert pagination_map(original_buffer, OffsetMethod.ETL_ALIGNED_WALK) == [
        (0, 0),
        (456, 456),
        (528, 528),
    ]
    assert pagination_map(original_buffer, OffsetMethod.RAW_SIZE_WALK) == RAW_PAGINATION_MAP

    assert aligned_record_size(68) == 72
    assert aligned_record_size(80) == 80
    assert aligned_record_size(456) == 456

    assert reconcile_coordinate(original_buffer, 524, OffsetMethod.RAW_SIZE_WALK) == 528
    assert reconcile_coordinate(original_buffer, 456, OffsetMethod.RAW_SIZE_WALK) == 456
    assert reconcile_coordinate(original_buffer, 528, OffsetMethod.EXPLICIT_OFFSET) == 528
    assert reconcile_coordinate(original_buffer, 524, OffsetMethod.EXPLICIT_OFFSET) is None
    assert reconcile_coordinate(original_buffer, 9999, OffsetMethod.RAW_SIZE_WALK) is None


def test_buffer_coordinate_captures_session_buffer_and_digest(session_a: CollectionSession) -> None:
    coordinate = session_a.coordinates[0]
    assert isinstance(coordinate, BufferCoordinate)
    assert coordinate.session_id == "session-A"
    assert coordinate.buffer_index == 0
    assert coordinate.offset == 0
    assert coordinate.data_offset == DATA_OFFSET
    assert coordinate.buffer_size == 0x100000
    assert coordinate.filled_bytes == 0x2A8
    assert coordinate.digest == sha256_hex(session_a.buffers[0].data)
    assert len(coordinate.digest or "") == 64
    assert session_a.fingerprint != ""


def test_reference_persists_session_buffer_start_and_calculation(session_a: CollectionSession) -> None:
    reference = build_reference(
        session=session_a,
        buffer_index=0,
        record_start=528,
        offset_method=OffsetMethod.ETL_ALIGNED_WALK,
        reference_id="evt-third",
    )

    assert reference.session_id == "session-A"
    assert reference.buffer is session_a.coordinates[0]
    assert reference.record_start == 528
    assert reference.absolute_record_offset == DATA_OFFSET + 528
    assert reference.offset_method is OffsetMethod.ETL_ALIGNED_WALK
    assert reference.record_size == 80
    expected_digest = sha256_hex(session_a.buffers[0].data[528 : 528 + 80])
    assert reference.record_digest == expected_digest
    assert reference.calculation["base"] == "buffer_data"
    assert reference.calculation["alignment"] == 8

    round_trip = EventReference.from_dict(reference.to_dict())
    assert round_trip.to_dict() == reference.to_dict()
    assert round_trip.source_event_key() == reference.source_event_key()


def test_two_derived_indexes_return_same_original(session_a: CollectionSession) -> None:
    aligned_index = build_index_from_session(
        session_a,
        "index-aligned",
        method=OffsetMethod.ETL_ALIGNED_WALK,
    )
    repaginated_index = build_index_from_session(
        session_a,
        "index-repaginated",
        method=OffsetMethod.RAW_SIZE_WALK,
    )

    assert len(aligned_index) == 3
    assert len(repaginated_index) == 3

    raw_third = next(ref for ref in repaginated_index.references if ref.record_start == 528)
    assert raw_third.offset_method is OffsetMethod.RAW_SIZE_WALK
    assert raw_third.calculation["source_coordinate"] == 524
    assert raw_third.calculation["alignment"] == 8

    aligned_keys = set(aligned_index.group_by_source_event())
    raw_keys = set(repaginated_index.group_by_source_event())
    common = aligned_keys & raw_keys
    assert ("session-A", 0, 528, raw_third.record_digest) in common

    report = build_preservation_report([aligned_index, repaginated_index], [session_a])
    assert report.summary == {"total": 6, "located": 6, "unlocated": 0}

    third_resolutions = [
        resolution
        for resolution in report.resolutions
        if resolution.reference.record_start == 528
        and resolution.reference.source_index
        in {
            "index-aligned",
            "index-repaginated",
        }
    ]
    assert len(third_resolutions) == 2
    assert all(resolution.status is ReportStatus.LOCATED for resolution in third_resolutions)
    assert third_resolutions[0].event_key() == third_resolutions[1].event_key()
    assert third_resolutions[0].record_digest == third_resolutions[1].record_digest
    assert third_resolutions[0].record is not None
    assert third_resolutions[0].record.header.size == 80

    original_bytes = session_a.buffers[0].data[528 : 528 + 80]
    assert third_resolutions[0].record_digest == sha256_hex(original_bytes)

    report_dict = report.to_dict()
    assert report_dict["summary"]["located"] == 6
    assert all(entry["status"] == "located" and entry["status_label"] == "已定位" for entry in report_dict["entries"])


def test_index_json_round_trip_and_file(session_a: CollectionSession, tmp_path: Path) -> None:
    index = build_index_from_session(session_a, "json-index")
    text = index.to_json()
    parsed = json.loads(text)
    assert parsed["index_id"] == "json-index"
    assert len(parsed["references"]) == 3

    loaded = EventIndex.from_json(text)
    assert loaded.index_id == index.index_id
    assert [ref.source_event_key() for ref in loaded] == [ref.source_event_key() for ref in index]

    index_path = tmp_path / "etl-index.json"
    index.write_json(index_path)
    assert EventIndex.load_json(index_path).to_dict() == index.to_dict()

    restored = EventIndex.load_json(index_path)
    report = ReferenceLocator([session_a]).build_report([restored])
    assert report.summary == {"total": 3, "located": 3, "unlocated": 0}
    assert all(resolution.record is not None for resolution in report.located)


def test_unknown_session_never_claims_same_offset_other_session(
    session_a: CollectionSession,
    substituted_bytes: bytes,
) -> None:
    other_session = CollectionSession.from_buffer("session-B", buffer_from_bytes(substituted_bytes))
    assert canonical_record_starts(other_session.buffers[0]) == CANONICAL_STARTS

    reference_to_a = build_reference(session=session_a, buffer_index=0, record_start=456, reference_id="evt-2")
    locator = ReferenceLocator([other_session])

    resolution = locator.resolve(reference_to_a)
    assert resolution.status is ReportStatus.UNLOCATED
    assert resolution.reason is UnlocatedReason.SESSION_NOT_REGISTERED
    assert resolution.record is None
    assert resolution.session is None

    index = EventIndex("cross-session-index")
    index.add(reference_to_a)
    report = locator.build_report([index])
    assert report.summary == {"total": 1, "located": 0, "unlocated": 1}

    entry = report.to_dict()["entries"][0]
    assert entry["status"] == "unlocated"
    assert entry["status_label"] == "未定位"
    assert entry["reason"] == "session_not_registered"
    assert "未登记对应采集会话" in (entry["reason_label"] or "")

    text_report = report.render_text()
    assert text_report.splitlines()[0] == "ETL 离线事件引用保全报告"
    assert "未定位 1 条" in text_report
    assert "session_not_registered" in text_report


def test_substituted_same_offset_buffer_is_reported_unlocated(
    session_a: CollectionSession,
    substituted_bytes: bytes,
) -> None:
    index = build_index_from_session(session_a, "original-index")

    substituted_session = CollectionSession("session-A", [buffer_from_bytes(substituted_bytes)])
    assert substituted_session.coordinates[0].offset == session_a.coordinates[0].offset
    assert substituted_session.coordinates[0].data_offset == session_a.coordinates[0].data_offset
    assert substituted_session.coordinates[0].digest != session_a.coordinates[0].digest

    report = build_preservation_report([index], [substituted_session])
    assert report.summary == {"total": 3, "located": 0, "unlocated": 3}

    for entry in report.to_dict()["entries"]:
        assert entry["status"] == "unlocated"
        assert entry["status_label"] == "未定位"
        assert entry["reason"] == "buffer_identity_mismatch"

    rendered = report.render_text()
    assert "未定位 3 条" in rendered
    assert "缓冲区身份不一致" in rendered
    assert "同偏移缓冲" in rendered

    report_json = json.loads(report.to_json())
    assert report_json["summary"]["unlocated"] == 3
    assert all(entry["status_label"] == "未定位" for entry in report_json["entries"])


@pytest.mark.parametrize(
    ("start", "expected_reason"),
    [
        (524, UnlocatedReason.RECORD_NOT_ON_CANONICAL_BOUNDARY),
        (457, UnlocatedReason.RECORD_NOT_ON_CANONICAL_BOUNDARY),
        (99999, UnlocatedReason.RECORD_START_OUT_OF_RANGE),
    ],
)
def test_adjacent_or_invalid_offsets_are_not_auto_claimed(
    session_a: CollectionSession,
    start: int,
    expected_reason: UnlocatedReason,
) -> None:
    trap = EventReference(
        session_id="session-A",
        buffer=session_a.coordinates[0],
        record_start=start,
        offset_method=OffsetMethod.EXPLICIT_OFFSET,
        reference_id=f"trap-{start}",
    )
    resolution = ReferenceLocator([session_a]).resolve(trap)
    assert resolution.status is ReportStatus.UNLOCATED
    assert resolution.reason is expected_reason
    assert resolution.record is None

    # The genuine neighboring record remains independently locatable.
    genuine = build_reference(session=session_a, buffer_index=0, record_start=528)
    genuine_resolution = ReferenceLocator([session_a]).resolve(genuine)
    assert genuine_resolution.status is ReportStatus.LOCATED


def test_record_digest_mismatch_is_unlocated(session_a: CollectionSession) -> None:
    tampered = EventReference(
        session_id="session-A",
        buffer=session_a.coordinates[0],
        record_start=456,
        offset_method=OffsetMethod.ETL_ALIGNED_WALK,
        record_size=68,
        record_digest="0" * 64,
        reference_id="digest-tampered",
    )
    resolution = ReferenceLocator([session_a]).resolve(tampered)
    assert resolution.status is ReportStatus.UNLOCATED
    assert resolution.reason is UnlocatedReason.RECORD_DIGEST_MISMATCH


def test_buffer_coordinate_field_mismatch_is_unlocated(session_a: CollectionSession) -> None:
    wrong_coordinate = BufferCoordinate(
        session_id="session-A",
        buffer_index=0,
        offset=16,
        data_offset=DATA_OFFSET,
        buffer_size=0x100000,
        filled_bytes=0x2A8,
        digest=session_a.coordinates[0].digest,
    )
    reference = EventReference(
        session_id="session-A",
        buffer=wrong_coordinate,
        record_start=0,
        offset_method=OffsetMethod.EXPLICIT_OFFSET,
    )
    resolution = ReferenceLocator([session_a]).resolve(reference)
    assert resolution.status is ReportStatus.UNLOCATED
    assert resolution.reason is UnlocatedReason.BUFFER_IDENTITY_MISMATCH


def test_report_keeps_unlocated_entries_beside_located(session_a: CollectionSession, tmp_path: Path) -> None:
    good_index = build_index_from_session(session_a, "good-index")

    foreign_coordinate = BufferCoordinate(
        session_id="session-other",
        buffer_index=0,
        offset=0,
        data_offset=DATA_OFFSET,
        buffer_size=0x100000,
        filled_bytes=0x2A8,
    )
    bad_index = EventIndex("bad-index")
    bad_index.add(
        EventReference(
            session_id="session-other",
            buffer=foreign_coordinate,
            record_start=0,
            offset_method=OffsetMethod.EXPLICIT_OFFSET,
            reference_id="foreign-session-event",
        )
    )
    bad_index.add(
        EventReference(
            session_id="session-A",
            buffer=session_a.coordinates[0],
            record_start=524,
            offset_method=OffsetMethod.EXPLICIT_OFFSET,
            reference_id="adjacent-trap-event",
        )
    )

    report = build_preservation_report([good_index, bad_index], [session_a], title="测试保全报告")
    assert report.title == "测试保全报告"
    assert report.summary == {"total": 5, "located": 3, "unlocated": 2}
    assert len(report.entries()) == 5

    unlocated_ids = {entry["reference_id"] for entry in report.to_dict()["entries"] if entry["status"] == "unlocated"}
    assert unlocated_ids == {"foreign-session-event", "adjacent-trap-event"}

    rendered = report.render_text()
    assert "测试保全报告" in rendered
    assert "已定位 3 条" in rendered
    assert "未定位 2 条" in rendered
    assert "foreign-session-event" in rendered
    assert "adjacent-trap-event" in rendered
    assert "未登记对应采集会话" in rendered
    assert "拒绝按相邻偏移认领" in rendered

    report_path = tmp_path / "preservation-report.json"
    report.write_json(report_path)
    stored = json.loads(report_path.read_text(encoding="utf-8"))
    assert stored["summary"] == {"total": 5, "located": 3, "unlocated": 2}
    assert sum(1 for entry in stored["entries"] if entry["status_label"] == "未定位") == 2


def test_real_etl_object_integration() -> None:
    etl = ETL(io.BytesIO(FIRST_BUFFER))
    session = CollectionSession.from_etl(etl)

    assert session.etl is etl
    assert len(session.buffers) == 1
    assert session.session_id.startswith("etl:")
    assert canonical_record_starts(session.buffers[0]) == CANONICAL_STARTS

    index = build_index_from_session(session, "real-etl-index")
    assert len(index) == 3

    report = build_preservation_report([index], [session])
    assert report.summary["located"] == 3
    assert report.summary["unlocated"] == 0

    first_resolution = report.located[0]
    assert first_resolution.record is not None
    assert first_resolution.record.header.hook_id == 0


def test_locator_rejects_duplicate_registration_semantics() -> None:
    session_one = CollectionSession.from_buffer("same-id", buffer_from_bytes(FIRST_BUFFER))
    session_two = CollectionSession.from_buffer(
        "same-id",
        buffer_from_bytes(mutate_record_payload(FIRST_BUFFER, record_index=0, payload_offset=100)),
    )
    locator = ReferenceLocator([session_one])
    assert locator.session_ids() == ["same-id"]

    locator.register(session_two)
    assert locator.session_ids() == ["same-id"]
    reference = build_reference(session=session_one, buffer_index=0, record_start=0)
    resolution = locator.resolve(reference)
    assert resolution.status is ReportStatus.UNLOCATED
    assert resolution.reason is UnlocatedReason.BUFFER_IDENTITY_MISMATCH
