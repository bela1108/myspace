from __future__ import annotations

from io import BytesIO

import pytest

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.exceptions import Error
from dissect.ntfs.forensics import (
    RecordGeneration,
    StreamAvailability,
    UsnForensics,
    data_reason_names,
    is_data_event,
    is_named_data_event,
)
from dissect.ntfs.mft import Mft, MftRecord
from dissect.ntfs.ntfs import NTFS
from dissect.ntfs.usnjrnl import UsnRecord

RECORD_SIZE = 1024
CLUSTER_SIZE = 4096
SEGMENT = 42


def build_nonresident_data_attr(
    name: str,
    run_encoding: str,
    file_size: int,
    highest_vcn: int,
) -> bytes:
    """Build a non-resident, named $DATA attribute record."""
    name_bytes = name.encode("utf-16-le")
    mapping = bytes.fromhex(run_encoding)
    header = c_ntfs._ATTRIBUTE_RECORD_HEADER()
    header.TypeCode = ATTRIBUTE_TYPE_CODE.DATA
    header.FormCode = 1
    header.NameLength = len(name)
    header.Form.Nonresident.LowestVcn = 0
    header.Form.Nonresident.HighestVcn = highest_vcn
    header.Form.Nonresident.CompressionUnit = 0
    header.Form.Nonresident.AllocatedLength = (highest_vcn + 1) * CLUSTER_SIZE
    header.Form.Nonresident.FileSize = file_size
    header.Form.Nonresident.ValidDataLength = file_size
    header.Form.Nonresident.TotalAllocated = (highest_vcn + 1) * CLUSTER_SIZE

    mapping_offset = len(header.dumps())
    header.Form.Nonresident.MappingPairsOffset = mapping_offset
    # The datarun parser reads one byte ahead while scanning for the terminator, so reserve zero padding
    # between the mapping pairs and the following UTF-16 attribute name, keeping the name even-aligned.
    name_offset = mapping_offset + len(mapping)
    if name_offset % 2:
        name_offset += 1
    name_offset += 2
    padding = name_offset - mapping_offset - len(mapping)
    header.NameOffset = name_offset

    body = header.dumps() + mapping + b"\x00" * padding + name_bytes
    record_length = (len(body) + 7) & ~7
    body = body.ljust(record_length, b"\x00")
    header.RecordLength = record_length
    return header.dumps() + body[len(header.dumps()) :]


def build_resident_data_attr(name: str, content: bytes) -> bytes:
    """Build a resident, named $DATA attribute record."""
    name_bytes = name.encode("utf-16-le")
    header = c_ntfs._ATTRIBUTE_RECORD_HEADER()
    header.TypeCode = ATTRIBUTE_TYPE_CODE.DATA
    header.FormCode = 0
    header.NameLength = len(name)

    header_size = len(header.dumps())
    name_offset = header_size
    value_offset = name_offset + len(name_bytes)
    if value_offset % 8:
        value_offset += 8 - (value_offset % 8)

    header.NameOffset = name_offset
    header.Form.Resident.ValueLength = len(content)
    header.Form.Resident.ValueOffset = value_offset

    body = header.dumps() + name_bytes
    body = body.ljust(value_offset, b"\x00") + content
    record_length = (len(body) + 7) & ~7
    header.RecordLength = record_length
    return header.dumps() + body[header_size:].ljust(record_length - header_size, b"\x00")


def build_mft_record(sequence: int, attributes: bytes) -> bytes:
    """Build a fixed-size MFT record containing the given attribute bytes."""
    header = c_ntfs._FILE_RECORD_SEGMENT_HEADER()
    header.MultiSectorHeader.Signature = b"FILE"
    header.MultiSectorHeader.UpdateSequenceArrayOffset = 48
    header.MultiSectorHeader.UpdateSequenceArraySize = 3
    header.SequenceNumber = sequence
    header.FirstAttributeOffset = 64
    header.BytesInUse = RECORD_SIZE
    header.BytesAllocated = RECORD_SIZE

    record = bytearray(RECORD_SIZE)
    record[: len(header.dumps())] = header.dumps()
    attribute_offset = 64
    record[attribute_offset : attribute_offset + len(attributes)] = attributes
    end_marker = c_ntfs._ATTRIBUTE_RECORD_HEADER()
    end_marker.TypeCode = ATTRIBUTE_TYPE_CODE.END
    end_marker.RecordLength = 0
    end_offset = attribute_offset + len(attributes)
    record[end_offset : end_offset + 4] = end_marker.dumps()

    # Apply the multi-sector update sequence array: the common header (48 bytes) is followed by the
    # update sequence number and one saved end-of-sector word per 512-byte sector.
    update_sequence_offset = 48
    update_sequence = b"\xaa\x55"
    record[update_sequence_offset : update_sequence_offset + 2] = update_sequence
    for sector in range(RECORD_SIZE // 512):
        sector_end = sector * 512 + 510
        record[update_sequence_offset + 2 + sector * 2 : update_sequence_offset + 4 + sector * 2] = record[
            sector_end : sector_end + 2
        ]
        record[sector_end : sector_end + 2] = update_sequence
    return bytes(record)


def build_usn_v2(segment: int, sequence: int, reasons: int, filename: str) -> UsnRecord:
    name_bytes = filename.encode("utf-16-le")
    header = c_ntfs.USN_RECORD_V2()
    header.MajorVersion = 2
    header.MinorVersion = 0
    header.FileReferenceNumber.SegmentNumberLowPart = segment
    header.FileReferenceNumber.SequenceNumber = sequence
    header.ParentFileReferenceNumber.SegmentNumberLowPart = 5
    header.ParentFileReferenceNumber.SequenceNumber = 5
    header.Usn = 123456
    header.TimeStamp = 132_000_000_000_000_000
    header.Reason = reasons
    header.FileNameLength = len(name_bytes)
    header.FileNameOffset = 60

    body = header.dumps() + name_bytes
    header.RecordLength = len(body)
    return UsnRecord(None, BytesIO(header.dumps() + name_bytes), 0)


def build_ntfs(mft_image: BytesIO, volume: BytesIO | None = None) -> NTFS:
    """Build an NTFS object with only an MFT (and optional volume image) attached."""
    mft_image.seek(0)
    ntfs = NTFS(fh=volume)
    ntfs.mft = Mft(mft_image, ntfs=ntfs)
    return ntfs


@pytest.fixture
def mft_with_two_named_streams() -> bytes:
    # "log": 3 clusters starting at LCN 100 (volume offset 0x64000).
    log_attr = build_nonresident_data_attr("log", "21036400", file_size=10_000, highest_vcn=2)
    # "cache": 5 clusters starting at LCN 1000 (volume offset 0x3e8000); the LCN needs three bytes.
    cache_attr = build_nonresident_data_attr("cache", "3105e8030000", file_size=20_000, highest_vcn=4)
    return build_mft_record(7, log_attr + cache_attr)


@pytest.fixture
def ntfs_mft_only(mft_with_two_named_streams: bytes) -> NTFS:
    mft = BytesIO()
    for segment in range(SEGMENT + 1):
        if segment == SEGMENT:
            mft.write(mft_with_two_named_streams)
        else:
            mft.write(b"\x00" * RECORD_SIZE)
    return build_ntfs(mft)


def test_reason_helpers_distinguish_named_and_default_events() -> None:
    record = build_usn_v2(
        SEGMENT,
        7,
        c_ntfs.USN_REASON.NAMED_DATA_EXTEND | c_ntfs.USN_REASON.CLOSE,
        "evidence.dat",
    )

    assert data_reason_names(record) == ["NAMED_DATA_EXTEND"]
    assert is_named_data_event(record) is True
    assert is_data_event(record) is True

    metadata_only = build_usn_v2(SEGMENT, 7, c_ntfs.USN_REASON.FILE_CREATE | c_ntfs.USN_REASON.CLOSE, "x")
    assert data_reason_names(metadata_only) == []
    assert is_data_event(metadata_only) is False


def test_verify_rejects_v3_128bit_file_identifiers(ntfs_mft_only: NTFS) -> None:
    header = c_ntfs.USN_RECORD_V3()
    header.MajorVersion = 3
    header.MinorVersion = 0
    header.RecordLength = len(header.dumps())
    record = UsnRecord(None, BytesIO(header.dumps()), 0)

    with pytest.raises(Error, match="128-bit file identifiers"):
        UsnForensics(ntfs_mft_only).verify(record)


def test_verify_reports_current_generation_stream_names_and_addresses(ntfs_mft_only: NTFS) -> None:
    record = build_usn_v2(SEGMENT, 7, c_ntfs.USN_REASON.NAMED_DATA_EXTEND, "evidence.dat")
    # Only the first 8 clusters (0x8000 bytes) of the volume were acquired.
    forensics = UsnForensics(ntfs_mft_only, is_acquired=lambda address, length: address + length <= 8 * CLUSTER_SIZE)

    verification = forensics.verify(record)

    assert verification.generation is RecordGeneration.CURRENT
    assert verification.expected_sequence == 7
    assert verification.actual_sequence == 7
    assert verification.named_data_event is True
    assert {stream.name for stream in verification.streams} == {"log", "cache"}

    log = next(stream for stream in verification.streams if stream.name == "log")
    assert log.runs == [(100, 3)]
    assert log.acquired_addresses == []
    assert log.missing_addresses == [(100 * CLUSTER_SIZE, 3 * CLUSTER_SIZE)]
    assert log.availability is StreamAvailability.MISSING
    assert log.readable is False

    cache = next(stream for stream in verification.streams if stream.name == "cache")
    assert cache.runs == [(1000, 5)]
    assert cache.availability is StreamAvailability.MISSING
    assert cache.missing_clusters == 5

    # Only the modification event is provable; neither named stream's content can be extracted.
    assert verification.readable_streams == []
    assert {stream.name for stream in verification.missing_streams} == {"log", "cache"}


def test_verify_distinguishes_partial_and_complete_acquisition(ntfs_mft_only: NTFS) -> None:
    # Acquire LCN 100..102 fully, and only the first cluster of the LCN 1000 run.
    acquired_clusters = {100, 101, 102, 1000}
    forensics = UsnForensics(
        ntfs_mft_only,
        is_acquired=lambda address, length: all(
            address // CLUSTER_SIZE + offset in acquired_clusters for offset in range(length // CLUSTER_SIZE)
        ),
    )

    record = build_usn_v2(SEGMENT, 7, c_ntfs.USN_REASON.NAMED_DATA_OVERWRITE, "evidence.dat")
    verification = forensics.verify(record)

    log = next(stream for stream in verification.streams if stream.name == "log")
    assert log.availability is StreamAvailability.COMPLETE
    assert log.acquired_clusters == 3
    assert log.missing_clusters == 0
    assert log.readable is True

    cache = next(stream for stream in verification.streams if stream.name == "cache")
    assert cache.availability is StreamAvailability.PARTIAL
    assert cache.acquired_clusters == 1
    assert cache.missing_clusters == 4
    assert cache.readable is False

    assert [stream.name for stream in verification.readable_streams] == ["log"]
    assert [stream.name for stream in verification.missing_streams] == ["cache"]


def test_verify_auto_detects_truncated_volume_image(mft_with_two_named_streams: bytes) -> None:
    mft = BytesIO(b"\x00" * SEGMENT * RECORD_SIZE + mft_with_two_named_streams)
    # The volume image only holds the first 512 KiB, which covers LCN 100 but not LCN 1000.
    volume = BytesIO(b"\x00" * (512 * 1024))
    ntfs = build_ntfs(mft)
    ntfs.fh = volume

    record = build_usn_v2(SEGMENT, 7, c_ntfs.USN_REASON.NAMED_DATA_EXTEND, "evidence.dat")
    verification = UsnForensics(ntfs).verify(record)

    log = next(stream for stream in verification.streams if stream.name == "log")
    cache = next(stream for stream in verification.streams if stream.name == "cache")
    assert log.availability is StreamAvailability.COMPLETE
    assert cache.availability is StreamAvailability.MISSING
    assert cache.missing_addresses == [(1000 * CLUSTER_SIZE, 5 * CLUSTER_SIZE)]


def test_superseded_generation_still_reports_missing_current_stream() -> None:
    # The old generation (#6) of the same segment holds a complete, resident named stream.
    old_attr = build_resident_data_attr("log", b"complete old generation")
    old_record = build_mft_record(6, old_attr)

    # The current generation (#7) holds a non-resident named stream whose clusters were not acquired.
    new_attr = build_nonresident_data_attr("log", "21036400", file_size=10_000, highest_vcn=2)
    new_record = build_mft_record(7, new_attr)

    mft = BytesIO(b"\x00" * SEGMENT * RECORD_SIZE + new_record)
    ntfs = build_ntfs(mft)

    # The USN record still references the old, complete generation #6.
    usn = build_usn_v2(SEGMENT, 6, c_ntfs.USN_REASON.NAMED_DATA_EXTEND, "evidence.dat")
    forensics = UsnForensics(ntfs, is_acquired=lambda address, length: False)
    verification = forensics.verify(usn)

    assert verification.generation is RecordGeneration.SUPERSEDED
    assert verification.expected_sequence == 6
    assert verification.actual_sequence == 7
    assert "generation #6" in verification.note

    # Evidence is derived from the current generation, so the missing stream is reported regardless
    # of the complete stream that existed on the old generation.
    stream = verification.streams[0]
    assert stream.name == "log"
    assert stream.availability is StreamAvailability.MISSING
    assert stream.readable is False
    assert verification.missing_streams

    # The old generation's resident content is independently readable from its own record bytes.
    old_mft_record = MftRecord.from_bytes(old_record, ntfs=ntfs)
    assert old_mft_record.header.SequenceNumber == 6
    assert old_mft_record.open("log").read() == b"complete old generation"


def test_unavailable_generation_reports_event_without_content_claim(mft_with_two_named_streams: bytes) -> None:
    # The MFT image ends before the referenced segment.
    mft = BytesIO(b"\x00" * (SEGMENT - 1) * RECORD_SIZE)
    ntfs = build_ntfs(mft)

    usn = build_usn_v2(SEGMENT, 7, c_ntfs.USN_REASON.NAMED_DATA_EXTEND, "evidence.dat")
    verification = UsnForensics(ntfs).verify(usn)

    assert verification.generation is RecordGeneration.UNAVAILABLE
    assert verification.data_event is True
    assert verification.named_data_event is True
    assert verification.streams == []
    assert verification.note is not None


def test_non_resident_stream_without_volume_cannot_be_assessed() -> None:
    attr = build_nonresident_data_attr("log", "21036400", file_size=10_000, highest_vcn=2)
    record = build_mft_record(7, attr)
    mft = BytesIO(b"\x00" * SEGMENT * RECORD_SIZE + record)
    ntfs = build_ntfs(mft)

    mft_record = ntfs.mft.get(SEGMENT)
    evidence = UsnForensics(ntfs).stream_evidence(mft_record.attributes[ATTRIBUTE_TYPE_CODE.DATA][0])

    assert evidence.availability is StreamAvailability.UNKNOWN
    assert evidence.readable is False
    assert evidence.acquired_addresses == []
    assert evidence.missing_addresses == []


def test_sparse_runs_are_readable_without_physical_addresses() -> None:
    # One sparse run (2 clusters) followed by an allocated run at LCN 50 (1 cluster).
    sparse_then_allocated = build_nonresident_data_attr("sparse", "010211013200", file_size=12_288, highest_vcn=2)
    record = build_mft_record(7, sparse_then_allocated)
    mft = BytesIO(b"\x00" * SEGMENT * RECORD_SIZE + record)
    ntfs = build_ntfs(mft)

    mft_record = ntfs.mft.get(SEGMENT)
    evidence = UsnForensics(
        ntfs,
        is_acquired=lambda address, length: address == 50 * CLUSTER_SIZE,
    ).stream_evidence(mft_record.attributes[ATTRIBUTE_TYPE_CODE.DATA][0])

    assert evidence.runs == [(None, 2), (50, 1)]
    assert evidence.availability is StreamAvailability.COMPLETE
    assert evidence.acquired_clusters == 1
    assert evidence.missing_clusters == 0
    assert evidence.acquired_addresses == [(50 * CLUSTER_SIZE, CLUSTER_SIZE)]
    assert evidence.readable is True
