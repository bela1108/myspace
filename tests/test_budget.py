from __future__ import annotations

import io
import struct
from types import SimpleNamespace

import pytest

from dissect.ntfs.budget import BudgetExceeded, QueryBudget, QueryResult, QueryStatus
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NUMBER_ROOT, c_ntfs
from dissect.ntfs.mft import Mft

RECORD_SIZE = 1024


def _align(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) // alignment * alignment


def _index_entry(name: str, segment: int) -> bytes:
    file_name = c_ntfs._FILE_NAME()
    file_name.ParentDirectory = c_ntfs._MFT_SEGMENT_REFERENCE(
        SegmentNumberLowPart=FILE_NUMBER_ROOT, SegmentNumberHighPart=0, SequenceNumber=1
    )
    file_name.FileNameLength = len(name)
    file_name.FileName = name
    file_name.FileAttributes = 0x10000000
    key = file_name.dumps()

    entry = c_ntfs._INDEX_ENTRY()
    entry.FileReference = c_ntfs._MFT_SEGMENT_REFERENCE(
        SegmentNumberLowPart=segment, SegmentNumberHighPart=0, SequenceNumber=1
    )
    entry.Length = len(c_ntfs._INDEX_ENTRY) + len(key)
    entry.KeyLength = len(key)
    return entry.dumps() + key


def _index_root(entries: bytes) -> bytes:
    root = c_ntfs._INDEX_ROOT()
    root.AttributeType = ATTRIBUTE_TYPE_CODE.FILE_NAME
    root.CollationRule = c_ntfs.COLLATION.FILE_NAME
    root.BytesPerIndexBuffer = 4096
    root.ClustersPerIndexBuffer = 1
    root.IndexHeader.FirstEntryOffset = 0x10
    root.IndexHeader.TotalSizeOfEntries = len(entries)
    root.IndexHeader.AllocatedSize = len(entries)
    return root.dumps() + entries


def _directory_index(children: list[tuple[str, int]]) -> bytes:
    entries = b"".join(_index_entry(name, segment) for name, segment in children)
    end = c_ntfs._INDEX_ENTRY(Length=len(c_ntfs._INDEX_ENTRY), KeyLength=0, Flags=2).dumps()
    return _index_root(entries + end)


def _resident_attribute(attr_type: ATTRIBUTE_TYPE_CODE, data: bytes, name: str = "") -> bytes:
    name_buf = name.encode("utf-16-le")
    name_offset = 0x18
    value_offset = _align(name_offset + len(name_buf))
    record_length = _align(value_offset + len(data))

    header = struct.pack(
        "<IIBBHHHIHBB",
        int(attr_type),
        record_length,
        0,
        len(name),
        name_offset,
        0,
        0,
        len(data),
        value_offset,
        0,
        0,
    )
    buf = header + name_buf
    buf += b"\x00" * (value_offset - len(buf)) + data
    return buf + b"\x00" * (record_length - len(buf))


def _record(segment: int, flags: int, attributes: list[bytes]) -> bytes:
    data = bytearray(RECORD_SIZE)
    struct.pack_into("<4sHH", data, 0, b"FILE", 0x30, 3)
    struct.pack_into("<QHHHHII", data, 8, 0, 1, 1, 0x38, flags, 0, RECORD_SIZE)

    offset = 0x38
    for attribute in attributes:
        data[offset : offset + len(attribute)] = attribute
        offset += len(attribute)

    struct.pack_into("<I", data, offset, int(ATTRIBUTE_TYPE_CODE.END))
    offset += 8
    struct.pack_into("<I", data, 24, offset)

    sample = b"\xaa\xbb"
    data[0x30:0x32] = sample
    data[0x32:0x34] = b"\x11\x22"
    data[0x34:0x36] = b"\x33\x44"
    data[510:512] = sample
    data[1022:1024] = sample
    return bytes(data)


def _build_mft(records: dict[int, bytes]) -> Mft:
    image = bytearray(RECORD_SIZE * (max(records) + 1))
    for segment, record in records.items():
        image[segment * RECORD_SIZE : (segment + 1) * RECORD_SIZE] = record

    ntfs = SimpleNamespace(
        mft=None,
        _record_size=RECORD_SIZE,
        cluster_size=4096,
        cluster_size_shift=12,
        fh=io.BytesIO(image),
    )
    mft = Mft(io.BytesIO(image), ntfs=ntfs)
    ntfs.mft = mft
    return mft


@pytest.fixture
def shallow_deep_mft() -> Mft:
    """A small normal tree with alternating shallow and deep paths.

    Root
    |- Flat.txt
    |- One
       |- Two
          |- Deep.txt
    """
    root_index = _directory_index([("Flat.txt", 6), ("One", 7)])
    one_index = _directory_index([("Two", 8)])
    two_index = _directory_index([("Deep.txt", 9)])

    return _build_mft(
        {
            FILE_NUMBER_ROOT: _record(
                FILE_NUMBER_ROOT, 2, [_resident_attribute(ATTRIBUTE_TYPE_CODE.INDEX_ROOT, root_index, "$I30")]
            ),
            6: _record(6, 0, []),
            7: _record(7, 2, [_resident_attribute(ATTRIBUTE_TYPE_CODE.INDEX_ROOT, one_index, "$I30")]),
            8: _record(8, 2, [_resident_attribute(ATTRIBUTE_TYPE_CODE.INDEX_ROOT, two_index, "$I30")]),
            9: _record(9, 0, []),
        }
    )


def test_budget_complete_partial_and_failure(shallow_deep_mft: Mft) -> None:
    full = QueryBudget()
    result = shallow_deep_mft.get("One/Two/Deep.txt", budget=full)

    assert isinstance(result, QueryResult)
    assert result.status is QueryStatus.COMPLETE
    assert result.complete
    assert result.record.segment == 9
    assert result.used == full.used
    assert {"index", "attribute", "readdress"} <= set(result.budget.breakdown)

    repeat = QueryBudget()
    assert shallow_deep_mft.get("One/Two/Deep.txt", budget=repeat).status is QueryStatus.COMPLETE
    assert repeat.used == full.used

    partial_budget = QueryBudget(full.used - 1)
    partial = shallow_deep_mft.get("One/Two/Deep.txt", budget=partial_budget)

    assert partial.status is QueryStatus.PARTIAL
    assert partial.partial
    assert partial.record is not None
    assert partial.record.segment in (7, 8)
    assert partial.resolved_path in ("One", "One\\Two")

    failure = shallow_deep_mft.get("One/Two/Deep.txt", budget=QueryBudget(0))
    assert failure.status is QueryStatus.BUDGET_EXCEEDED
    assert failure.failed
    assert failure.record is None
    assert not failure


def test_small_budget_keeps_proven_prefix_usable(shallow_deep_mft: Mft) -> None:
    result = shallow_deep_mft.get("One/Two/Deep.txt", budget=QueryBudget(6))

    assert result.status is QueryStatus.PARTIAL
    assert result.record.segment == 7
    assert result.resolved_path == "One"
    assert result.record.is_dir()
    assert result.record.get("Two").segment == 8


def test_independent_next_query_starts_fresh(shallow_deep_mft: Mft) -> None:
    exhausted = QueryBudget(2)
    first = shallow_deep_mft.get("One/Two/Deep.txt", budget=exhausted)
    assert first.status is QueryStatus.PARTIAL
    assert exhausted.remaining == 0

    second = shallow_deep_mft.query("One/Two/Deep.txt", budget=QueryBudget(64))
    assert second.status is QueryStatus.COMPLETE
    assert second.record.segment == 9

    # An unbudgeted lookup is a separate query too, and must not inherit the previous exhaustion.
    third = shallow_deep_mft.lookup("One/Two/Deep.txt")
    assert third.status is QueryStatus.COMPLETE


def test_budget_accepts_integer_shorthand(shallow_deep_mft: Mft) -> None:
    result = shallow_deep_mft.get("Flat.txt", budget=8)
    assert isinstance(result, QueryResult)
    assert result.status is QueryStatus.COMPLETE
    assert result.budget.limit == 8
    assert result.record.segment == 6


def test_budget_low_level_exhaustion_carries_budget(shallow_deep_mft: Mft) -> None:
    index = shallow_deep_mft.get("One").index("$I30")

    with pytest.raises(BudgetExceeded) as exc_info:
        index.search("Two", budget=QueryBudget(0))

    assert exc_info.value.budget is not None
    assert exc_info.value.budget.exhausted
