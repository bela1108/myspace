from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO

import pytest

from dissect.fat.assembly import AssemblyPlanner, EvidenceFragment, RangeKind
from dissect.fat.exceptions import AssemblyConflictError, MissingEvidenceError
from dissect.fat.fat import DirectoryEntry


SECTOR_SIZE = 16
SOURCE_HEADER_SIZE = 16
VOLUME_ID = "LV-01"
CANDIDATE_VOLUME_ID = "LV-CANDIDATE"
SNAPSHOT_A = datetime(2026, 1, 1, tzinfo=timezone.utc)
SNAPSHOT_B = datetime(2026, 1, 2, tzinfo=timezone.utc)
SNAPSHOT_C = datetime(2026, 1, 3, tzinfo=timezone.utc)


def directory_entry(name: bytes, attributes: int, size: int) -> bytes:
    entry = bytearray(32)
    entry[0:11] = name.ljust(11, b" ")
    entry[11] = attributes
    entry[28:32] = size.to_bytes(4, "little")
    return bytes(entry)


def evidence(
    evidence_id: str,
    payload: bytes,
    logical_sector: int,
    snapshot_time: datetime,
    volume_id: str = VOLUME_ID,
) -> EvidenceFragment:
    source = b"H" * SOURCE_HEADER_SIZE + payload
    return EvidenceFragment(
        evidence_id=evidence_id,
        volume_id=volume_id,
        fh=BytesIO(source),
        sector_size=SECTOR_SIZE,
        logical_sector=logical_sector,
        sector_count=len(payload) // SECTOR_SIZE,
        snapshot_time=snapshot_time,
        source_offset=SOURCE_HEADER_SIZE,
    )


def build_planner() -> AssemblyPlanner:
    cross_segment_entry = directory_entry(b"README  TXT", 0x20, 4)
    fragment_a_payload = b"." * 32 + cross_segment_entry[:16]
    fragment_b_payload = cross_segment_entry[16:] + b"#" * 32 + b"B" * 16
    fragment_c_payload = b"#" * 16 + b"C" * 16

    return AssemblyPlanner(
        [
            evidence("A", fragment_a_payload, 0, SNAPSHOT_A),
            evidence("B", fragment_b_payload, 3, SNAPSHOT_B),
            evidence("C", fragment_c_payload, 5, SNAPSHOT_C),
        ],
        volume_sizes={VOLUME_ID: 128},
    )


def test_plan_classifies_complementary_duplicate_and_conflict_ranges() -> None:
    plan = build_planner().plan(VOLUME_ID)

    assert not plan.is_point_in_time
    assert plan.snapshot_time is None
    assert [(range_.logical_byte_offset, range_.byte_length) for range_ in plan.complementary_ranges] == [
        (0, 48),
        (48, 32),
    ]
    assert [(range_.logical_byte_offset, range_.byte_length) for range_ in plan.duplicate_ranges] == [
        (80, 16),
    ]
    assert [(range_.logical_byte_offset, range_.byte_length) for range_ in plan.conflicting_ranges] == [
        (96, 16),
    ]
    assert [(range_.logical_byte_offset, range_.byte_length) for range_ in plan.missing_ranges] == [
        (112, 16),
    ]


def test_view_preserves_evidence_source_and_reads_cross_segment_directory_entry() -> None:
    planner = build_planner()
    view = planner.view(VOLUME_ID)

    runs = view.source_runs(32, 32)
    assert [(run.fragment_id, run.logical_offset, run.source_offset, run.length) for run in runs] == [
        ("A", 32, SOURCE_HEADER_SIZE + 32, 16),
        ("B", 48, SOURCE_HEADER_SIZE, 16),
    ]

    class FakeFAT:
        encoding = "ibm437"

    view.seek(32)
    entry = DirectoryEntry(FakeFAT(), view, None)
    assert entry.name == "README.TXT"
    assert entry.size == 4
    assert view.provenance(32).fragment_id == "A"
    assert view.provenance(48).fragment_id == "B"


def test_view_refuses_conflicting_and_missing_bytes() -> None:
    view = build_planner().view(VOLUME_ID)

    with pytest.raises(AssemblyConflictError, match="logical bytes 96..111"):
        view.readoffset(96, 16)

    with pytest.raises(MissingEvidenceError, match="logical bytes 112..127"):
        view.readoffset(112, 16)


def test_candidate_volume_reports_bytes_it_cannot_provide() -> None:
    entry = directory_entry(b"OTHER   TXT", 0x20, 8)
    candidate_payload = b"~" * 64 + entry[:16]
    planner = AssemblyPlanner(
        [evidence("D", candidate_payload, 0, SNAPSHOT_A, CANDIDATE_VOLUME_ID)],
        volume_sizes={CANDIDATE_VOLUME_ID: 128},
    )
    plan = planner.plan(CANDIDATE_VOLUME_ID)
    view = planner.view(CANDIDATE_VOLUME_ID)

    assert [(range_.logical_byte_offset, range_.byte_length) for range_ in plan.missing_ranges] == [
        (80, 48),
    ]
    with pytest.raises(MissingEvidenceError) as exc_info:
        view.readoffset(80, 16)
    assert exc_info.value.offset == 80
    assert exc_info.value.length == 16
