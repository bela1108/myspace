from __future__ import annotations

import io
import struct

import pytest

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
from dissect.ntfs.exceptions import FileNotFoundError
from dissect.ntfs.mft import Mft
from dissect.ntfs.ntfs import NTFS

CLUSTER_SIZE = 4096
RECORD_SIZE = 1024


def _align8(value: int) -> int:
    return (value + 7) // 8 * 8


def _varint(value: int) -> bytes:
    length = 1
    while not (-(1 << (8 * length - 1)) <= value < (1 << (8 * length - 1))):
        length += 1
    return int(value & ((1 << (8 * length)) - 1)).to_bytes(length, "little")


def _mapping_pairs(runs: list[tuple[int | None, int]]) -> bytes:
    result = b""
    previous = 0
    for lcn, count in runs:
        count_bytes = _varint(count)
        if lcn is None:
            offset_bytes = b""
        else:
            offset_bytes = _varint(lcn - previous)
            previous = lcn
        result += bytes([len(count_bytes) | (len(offset_bytes) << 4)]) + count_bytes + offset_bytes
    return result + b"\x00"


def _resident_attribute(attr_type: ATTRIBUTE_TYPE_CODE, value: bytes) -> bytes:
    value_offset = 24
    total = _align8(value_offset + len(value))
    header = struct.pack("<IIBBHHHIHBB", attr_type.value, total, 0, 0, 0, 0, 1, len(value), value_offset, 0, 0)
    return header + value + b"\x00" * (total - value_offset - len(value))


def _nonresident_attribute(
    attr_type: ATTRIBUTE_TYPE_CODE,
    runs: list[tuple[int | None, int]],
    size: int,
    name: str = "",
    lowest_vcn: int = 0,
    instance: int = 1,
) -> bytes:
    name_bytes = name.encode("utf-16-le")
    mapping_pairs = _mapping_pairs(runs)
    name_offset = 64 if name_bytes else 0
    mapping_offset = _align8(64 + len(name_bytes)) if name_bytes else 64
    cluster_count = sum(count for _, count in runs)
    allocated_size = cluster_count * CLUSTER_SIZE
    total = _align8(mapping_offset + len(mapping_pairs))
    header = struct.pack(
        "<IIBBHHHQQHB5xqqq",
        attr_type.value,
        total,
        1,
        len(name_bytes) // 2,
        name_offset,
        0,
        instance,
        lowest_vcn,
        lowest_vcn + cluster_count - 1,
        mapping_offset,
        0,
        allocated_size,
        size,
        min(size, allocated_size),
    )
    name_padding = b"\x00" * (mapping_offset - 64 - len(name_bytes))
    return header + name_bytes + name_padding + mapping_pairs + b"\x00" * (total - mapping_offset - len(mapping_pairs))


def _attribute_list_entry(
    attr_type: ATTRIBUTE_TYPE_CODE, lowest_vcn: int, segment: int, sequence: int, name: str = ""
) -> bytes:
    name_bytes = name.encode("utf-16-le")
    total = _align8(26 + len(name_bytes))
    header = struct.pack(
        "<IHBBQIHHH",
        attr_type.value,
        total,
        len(name_bytes) // 2,
        26,
        lowest_vcn,
        segment & 0xFFFFFFFF,
        segment >> 32,
        sequence,
        0,
    )
    return header + name_bytes + b"\x00" * (total - 26 - len(name_bytes))


def _record(sequence: int, attributes: bytes, base_segment: int = 0, base_sequence: int = 0) -> bytes:
    data = bytearray(RECORD_SIZE)
    data[:4] = b"FILE"
    struct.pack_into("<H", data, 4, 0x30)
    struct.pack_into("<H", data, 16, sequence)
    struct.pack_into("<H", data, 20, 0x38)
    struct.pack_into("<H", data, 22, 1)
    struct.pack_into("<I", data, 24, 0x38 + len(attributes) + 4)
    struct.pack_into("<I", data, 28, RECORD_SIZE)
    struct.pack_into("<I", data, 32, base_segment & 0xFFFFFFFF)
    struct.pack_into("<H", data, 36, base_segment >> 32)
    struct.pack_into("<H", data, 38, base_sequence)
    data[0x38 : 0x38 + len(attributes)] = attributes
    struct.pack_into("<I", data, 0x38 + len(attributes), 0xFFFFFFFF)

    fixup = b"\xaa\xbb"
    data[0x30:0x32] = fixup
    data[0x32:0x34] = b"\x01\x02"
    data[0x34:0x36] = b"\x03\x04"
    data[510:512] = fixup
    data[RECORD_SIZE - 2 :] = fixup
    return bytes(data)


def _filesystem(records: dict[int, bytes], volume: bytes) -> NTFS:
    mft = bytearray((max(records) + 1) * RECORD_SIZE)
    for segment, record in records.items():
        mft[segment * RECORD_SIZE : (segment + 1) * RECORD_SIZE] = record

    fs = NTFS()
    fs.mft = Mft(io.BytesIO(bytes(mft)), ntfs=fs)
    fs.fh = io.BytesIO(volume)
    return fs


def _volume(*clusters: tuple[int, bytes]) -> bytes:
    end = max(lcn for lcn, _ in clusters) + 1
    data = bytearray(end * CLUSTER_SIZE)
    for lcn, content in clusters:
        data[lcn * CLUSTER_SIZE : (lcn + 1) * CLUSTER_SIZE] = content
    return bytes(data)


def test_attribute_list_stale_extent_is_not_a_fallback() -> None:
    entries = _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 5, 7)
    entries += _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 1, 9, 3)
    base = _record(
        1,
        _resident_attribute(ATTRIBUTE_TYPE_CODE.DATA, b"OLD!")
        + _resident_attribute(ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST, entries),
    )
    extension = _record(
        7,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(4, 1)], 8192),
        base_segment=0,
        base_sequence=1,
    )
    stale = _record(
        2,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(5, 1)], 8192, lowest_vcn=1),
        base_segment=0,
        base_sequence=1,
    )
    fs = _filesystem(
        {0: base, 5: extension, 9: stale},
        _volume((4, b"N" * CLUSTER_SIZE), (5, b"S" * CLUSTER_SIZE)),
    )

    record = fs.mft(0)

    assert [(attr.resident, attr.superseded) for attr in record.attributes.DATA] == [
        (True, True),
        (False, False),
    ]
    assert not record.resident
    assert record.dataruns() == [(4, 1)]
    assert [(issue.segment, issue.sequence, issue.reason) for issue in record.attribute_list_issues] == [
        (9, 3, "stale")
    ]

    data = record.open().read()
    assert data[:4] == b"NNNN"
    assert data[4096:] == b"\x00" * 4096

    missing = [extent for extent in record.stream_map() if extent.state == "missing"]
    assert len(missing) == 1
    assert missing[0].logical_start == 4096
    assert missing[0].logical_end == 8192
    assert missing[0].source_segment == 9
    assert missing[0].source_sequence == 3
    assert missing[0].reason == "stale"
    assert missing[0].uncertain


def test_missing_extension_record_is_an_uncertain_range() -> None:
    entries = _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 9, 3)
    base = _record(
        1,
        _resident_attribute(ATTRIBUTE_TYPE_CODE.DATA, b"OLD!")
        + _resident_attribute(ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST, entries),
    )
    fs = _filesystem({0: base}, b"")

    record = fs.mft(0)
    assert record.attributes.DATA[0].superseded
    assert [(issue.segment, issue.sequence, issue.reason) for issue in record.attribute_list_issues] == [
        (9, 3, "missing")
    ]

    with pytest.raises(FileNotFoundError):
        record.open()

    extents = record.stream_map()
    missing = [extent for extent in extents if extent.state == "missing"]
    assert len(missing) == 1
    assert missing[0].logical_start == 0
    assert missing[0].logical_end is None
    assert missing[0].source_segment == 9
    assert missing[0].source_sequence == 3
    assert missing[0].reason == "missing"
    assert missing[0].uncertain


def test_vcn_gap_keeps_logical_offsets_and_reports_boundaries() -> None:
    entries = _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 5, 7)
    entries += _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 2, 5, 7)
    base = _record(1, _resident_attribute(ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST, entries))
    extension = _record(
        7,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(4, 1)], 12288, instance=1)
        + _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(6, 1)], 12288, lowest_vcn=2, instance=2),
        base_segment=0,
        base_sequence=1,
    )
    fs = _filesystem(
        {0: base, 5: extension},
        _volume((4, b"N" * CLUSTER_SIZE), (6, b"M" * CLUSTER_SIZE)),
    )

    record = fs.mft(0)
    assert record.dataruns() == [(4, 1), (None, 1), (6, 1)]
    assert record.stream_boundaries() == [0, 4096, 8192, 12288]

    data = record.open().read()
    assert data[:4] == b"NNNN"
    assert data[4096:8192] == b"\x00" * 4096
    assert data[8192:8196] == b"MMMM"


def test_equal_content_streams_keep_separate_physical_sources() -> None:
    content = b"SAME" * 1024
    entries = _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 5, 7, name="s1")
    entries += _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 6, 8, name="s2")
    base = _record(1, _resident_attribute(ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST, entries))
    first = _record(
        7,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(4, 1)], 4096, name="s1"),
        base_segment=0,
        base_sequence=1,
    )
    second = _record(
        8,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(5, 1)], 4096, name="s2"),
        base_segment=0,
        base_sequence=1,
    )
    fs = _filesystem({0: base, 5: first, 6: second}, _volume((4, content), (5, content)))
    record = fs.mft(0)

    assert record.open("s1").read() == content
    assert record.open("s2").read() == content

    first_map = record.stream_map("s1")
    second_map = record.stream_map("s2")
    assert first_map[0].physical_offset == 4 * CLUSTER_SIZE
    assert second_map[0].physical_offset == 5 * CLUSTER_SIZE
    assert record.stream_boundaries("s1") == [0, 4096]
    assert record.stream_boundaries("s2") == [0, 4096]
    assert set(record.provenance_report()) == {"s1", "s2"}


def test_short_image_marks_the_cut_as_a_change_boundary() -> None:
    entries = _attribute_list_entry(ATTRIBUTE_TYPE_CODE.DATA, 0, 5, 7)
    base = _record(1, _resident_attribute(ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST, entries))
    extension = _record(
        7,
        _nonresident_attribute(ATTRIBUTE_TYPE_CODE.DATA, [(5, 1)], 4096),
        base_segment=0,
        base_sequence=1,
    )
    volume = _volume((5, b"S" * CLUSTER_SIZE))
    fs = _filesystem({0: base, 5: extension}, volume[:-2048])

    record = fs.mft(0)
    extents = record.stream_map()
    assert [extent.state for extent in extents] == ["allocated", "out-of-image"]
    assert extents[0].logical_start == 0
    assert extents[0].logical_end == 2048
    assert extents[1].logical_start == 2048
    assert extents[1].logical_end == 4096
    assert extents[1].uncertain
    assert extents[1].reason == "image-truncated"
    assert record.stream_boundaries() == [0, 2048, 4096]
