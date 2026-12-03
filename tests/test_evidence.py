# -*- coding: utf-8 -*-
"""Tests for the offline evidence path (salvaging a truncated JSON array).

Scenario: a remote device was appending case objects to a JSON array and lost
power halfway through the second record.  The first record must stay
independently verifiable with its order, numbering and checksum intact, while
the second record is isolated at its exact byte boundary together with an
explicit truncation reason.  UTF-8 multibyte sequences split across read
chunks must not perturb offsets or slices.
"""

import asyncio
import io
import json

import pytest

import ijson
from ijson import common
from ijson.backends import python as python_backend
from ijson.evidence import (
    EvidenceRecord,
    TailMarker,
    TailReason,
    evidence_frames,
    evidence_records,
    evidence_stream,
    evidence_stream_async,
    salvage,
)


CASE_RECORDS = [
    {
        "id": 1,
        "case_no": "CASE-2026-0001",
        "region": "上海市",
        "summary": "火灾现场笔录，门窗完好，无人员伤亡",
        "checksum": "sha256:1111222233334444",
    },
    {
        "id": 2,
        "case_no": "CASE-2026-0002",
        "region": "北京市",
        "summary": "断电前正在写入的第二条案件，包含中文与标点",
        "checksum": "sha256:5555666677778888",
    },
]

CHUNK_SIZES = [1, 2, 3, 4, 5, 7, 13, 64, 4096]


def _encode(records=CASE_RECORDS):
    return json.dumps(records, ensure_ascii=False).encode("utf-8")


def _positions(data):
    first_start = data.index(b'{"id": 1')
    second_start = data.index(b'{"id": 2')
    first_raw = json.dumps(CASE_RECORDS[0], ensure_ascii=False).encode("utf-8")
    second_raw = json.dumps(CASE_RECORDS[1], ensure_ascii=False).encode("utf-8")
    return first_start, second_start, first_raw, second_raw


def _chunk_iter(data, size):
    for start in range(0, len(data), size):
        yield data[start:start + size]


def _cut_after_first_byte_of_multibyte(second_start, second_raw):
    high = next(index for index, byte in enumerate(second_raw) if byte >= 0x80)
    return second_start + high + 1


def _cut_inside_ascii_checksum(second_start, second_raw):
    marker = b'"checksum": "sha256:5555'
    at = second_raw.index(marker) + len(marker) + 6
    return second_start + at


def _headline_stream(truncated, chunk_size, source_kind):
    if source_kind == "bytes":
        return evidence_stream(truncated, buf_size=chunk_size)
    if source_kind == "iterable":
        return evidence_stream(_chunk_iter(truncated, chunk_size))
    return evidence_stream(ijson.from_iter(_chunk_iter(truncated, chunk_size)),
                           buf_size=chunk_size)


@pytest.mark.parametrize("chunk_size", CHUNK_SIZES)
def test_first_record_verified_second_isolated_on_utf8_cut(chunk_size):
    data = _encode()
    first_start, second_start, first_raw, second_raw = _positions(data)
    cut = _cut_after_first_byte_of_multibyte(second_start, second_raw)
    truncated = data[:cut]

    items = list(evidence_stream(io.BytesIO(truncated), buf_size=chunk_size))
    assert len(items) == 2
    record, tail = items
    assert isinstance(record, EvidenceRecord)
    assert isinstance(tail, TailMarker)

    # Record one: original order, number and checksum preserved verbatim.
    assert record.index == 0
    assert record.order == 1
    assert record.value == CASE_RECORDS[0]
    assert record["id"] == 1
    assert record.get("checksum") == CASE_RECORDS[0]["checksum"]
    assert record.sequence == 1
    assert record.checksum == CASE_RECORDS[0]["checksum"]
    assert record.raw == first_raw
    assert record.start == first_start
    assert record.end == first_start + len(first_raw)
    assert record.span == (first_start, first_start + len(first_raw))

    # Record one is independently verifiable from its own byte boundary.
    assert json.loads(record.raw) == CASE_RECORDS[0]
    assert record.reparse() == CASE_RECORDS[0]
    events = list(python_backend.basic_parse(io.BytesIO(record.raw)))
    builder = common.ObjectBuilder()
    for event, value in events:
        builder.event(event, value)
    assert builder.value == CASE_RECORDS[0]

    # Record two is isolated at its own byte boundary with an explicit reason.
    assert tail.index == 1
    assert tail.element_index == 1
    assert tail.record_number == 2
    assert tail.start == second_start
    assert tail.end == cut == len(truncated)
    assert tail.data == truncated[second_start:] == data[second_start:cut]
    assert tail.data == second_raw[:cut - second_start]
    assert tail.reason == TailReason.INCOMPLETE_UTF8_SEQUENCE
    assert tail.reason_code == tail.code == TailReason.INCOMPLETE_UTF8_SEQUENCE
    assert tail.complete is False
    assert tail.truncated is True
    assert tail.message

    # The full suffix after record one (separator plus partial record) is kept.
    assert tail.suffix_start == record.end
    assert tail.suffix == data[record.end:cut]
    assert tail.separator == data[record.end:second_start] == b", "
    assert tail.separator_start == record.end

    # The input is genuinely incomplete and was never auto-completed.
    # json.loads may surface the truncated UTF-8 as UnicodeDecodeError,
    # which (like json.JSONDecodeError) is a ValueError.
    with pytest.raises(ValueError):
        json.loads(truncated)
    assert not tail.data.rstrip().endswith(b"}")


@pytest.mark.parametrize("chunk_size", CHUNK_SIZES)
@pytest.mark.parametrize("source_kind", ["bytes", "iterable", "from_iter"])
def test_ascii_string_cut_across_source_kinds(chunk_size, source_kind):
    data = _encode()
    first_start, second_start, first_raw, second_raw = _positions(data)
    cut = _cut_inside_ascii_checksum(second_start, second_raw)
    truncated = data[:cut]

    items = list(_headline_stream(truncated, chunk_size, source_kind))
    assert len(items) == 2
    record, tail = items

    assert record.value == CASE_RECORDS[0]
    assert record.raw == first_raw
    assert record.start == first_start
    assert tail.start == second_start
    assert tail.end == cut
    assert tail.data == truncated[second_start:]
    assert tail.reason == TailReason.UNTERMINATED_STRING

    if source_kind == "bytes":
        report = salvage(truncated, buf_size=chunk_size)
    elif source_kind == "iterable":
        report = salvage(_chunk_iter(truncated, chunk_size))
    else:
        report = salvage(ijson.from_iter(_chunk_iter(truncated, chunk_size)),
                         buf_size=chunk_size)
    assert report.complete is False
    assert report.total_bytes == cut
    assert len(report.records) == 1
    assert report.records[0].value == CASE_RECORDS[0]
    assert report.tail is not None
    assert report.tail.reason == TailReason.UNTERMINATED_STRING
    assert report[0].value == CASE_RECORDS[0]
    assert len(report) == 1
    assert list(report) == report.records


def test_halfway_cut_keeps_boundaries_for_every_chunk_size():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = second_start + len(second_raw) // 2
    truncated = data[:cut]
    expected_reasons = {
        TailReason.UNTERMINATED_STRING,
        TailReason.INCOMPLETE_UTF8_SEQUENCE,
        TailReason.TRUNCATED_RECORD,
    }

    for chunk_size in CHUNK_SIZES:
        items = list(evidence_stream(io.BytesIO(truncated), buf_size=chunk_size))
        record, tail = items
        assert record.value == CASE_RECORDS[0]
        assert tail.start == second_start
        assert tail.end == cut
        assert tail.data == truncated[second_start:]
        assert tail.reason in expected_reasons


def test_framer_offsets_invariant_under_chunk_boundaries():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = _cut_after_first_byte_of_multibyte(second_start, second_raw)
    truncated = data[:cut]

    one_shot = python_backend.EvidenceFramer().feed(truncated).finish()
    one_shot_frames = [(f.index, f.start, f.end, bytes(f.raw))
                       for f in python_backend.EvidenceFramer().feed(truncated).frames]

    for chunk_size in CHUNK_SIZES:
        framer = python_backend.EvidenceFramer()
        for chunk in _chunk_iter(truncated, chunk_size):
            framer.feed(chunk)
        tail = framer.finish()
        frames = [(f.index, f.start, f.end, bytes(f.raw)) for f in framer.frames]
        assert frames == one_shot_frames
        assert (tail.reason, tail.start, tail.end, bytes(tail.data)) == (
            one_shot.reason, one_shot.start, one_shot.end, bytes(one_shot.data))


def test_record_one_survives_one_byte_reads_with_split_utf8():
    data = _encode()
    first_start, _, first_raw, _ = _positions(data)
    stop = data.index(b'{"id": 2') + 30
    items = list(evidence_stream(io.BytesIO(data[:stop]), buf_size=1))
    record = items[0]
    assert isinstance(record, EvidenceRecord)
    assert record.value["region"] == "上海市"
    assert record.value["summary"].startswith("火灾现场笔录")
    assert record.raw == first_raw
    assert data[record.start:record.end] == first_raw
    assert record.start == first_start


def test_clean_complete_array_yields_all_records_without_tail():
    data = _encode()
    report = salvage(io.BytesIO(data), buf_size=1)
    assert report.complete is True
    assert report.tail is None
    assert report.total_bytes == len(data)
    assert report.count == 2
    assert len(report.records) == 2
    assert [record.value for record in report.records] == CASE_RECORDS
    assert [record.index for record in report.records] == [0, 1]
    assert [record.order for record in report.records] == [1, 2]

    stream_items = list(evidence_stream(io.BytesIO(data), buf_size=3))
    assert len(stream_items) == 2
    assert all(isinstance(item, EvidenceRecord) for item in stream_items)

    only_records = list(evidence_records(io.BytesIO(data), buf_size=3))
    assert [record.value for record in only_records] == CASE_RECORDS


def test_truncated_right_after_record_separator():
    data = _encode()
    _, second_start, _, _ = _positions(data)
    truncated = data[:second_start]

    report = salvage(io.BytesIO(truncated), buf_size=2)
    assert report.complete is False
    assert len(report.records) == 1
    tail = report.tail
    assert tail.reason == TailReason.TRUNCATED_AFTER_COMMA
    assert tail.start == report.records[0].end
    assert tail.data == b", "
    assert tail.suffix == b", "


@pytest.mark.parametrize("payload,expected_reason", [
    (b'[{"id": 1}, {"id": 2, "x": "abc', TailReason.UNTERMINATED_STRING),
    (b'[{"id": 1}, {"id": 2, "x": "' + bytes([0xE4, 0xB8]),
     TailReason.INCOMPLETE_UTF8_SEQUENCE),
    (b'[{"id": 1}, {"id": 2, "tags": [1, 2', TailReason.TRUNCATED_RECORD),
    (b'[{"id": 1}, {"id": 2', TailReason.TRUNCATED_RECORD),
    (b'[{"id": 1}, {"id": 2, "checksum": "abc"', TailReason.TRUNCATED_RECORD),
    (b'[{"id": 1},', TailReason.TRUNCATED_AFTER_COMMA),
    (b'[{"id": 1}, {"id": 2}', TailReason.UNCLOSED_ARRAY),
])
def test_tail_reason_classification(payload, expected_reason):
    report = salvage(io.BytesIO(payload), buf_size=1)
    assert report.tail is not None
    assert report.tail.reason == expected_reason, (
        payload, report.tail.reason, report.tail.message)
    assert report.tail.message


def test_empty_array_is_clean():
    report = salvage(b"[]")
    assert report.complete is True
    assert report.tail is None
    assert report.records == []
    assert list(evidence_stream(b"[]")) == []


def test_text_source_and_list_of_chunks():
    text = json.dumps(CASE_RECORDS, ensure_ascii=False)
    report = salvage(io.StringIO(text))
    assert len(report.records) == 2
    assert report.records[0].value == CASE_RECORDS[0]

    chunks = list(_chunk_iter(_encode(), 17))
    report2 = salvage(chunks)
    assert [r.value for r in report2.records] == CASE_RECORDS


def test_chinese_domain_fields_preserved_and_indexed():
    records = [{"编号": "AJ-001", "校验数据": "crc32:deadbeef", "内容": "案卷"}]
    data = json.dumps(records, ensure_ascii=False).encode("utf-8")
    report = salvage(data)
    record = report.records[0]
    assert record.value == records[0]
    assert record.sequence == "AJ-001"
    assert record.checksum == "crc32:deadbeef"
    assert record["编号"] == "AJ-001"
    assert record.get("missing", "d") == "d"
    assert "校验数据" in record
    assert list(record.keys()) == list(records[0].keys())


def test_standard_parser_still_fails_while_evidence_path_rescues():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = _cut_inside_ascii_checksum(second_start, second_raw)
    truncated = data[:cut]

    with pytest.raises(common.IncompleteJSONError):
        list(ijson.basic_parse(io.BytesIO(truncated)))

    report = salvage(truncated)
    assert len(report.records) == 1
    assert report.records[0].value["id"] == 1
    assert report.tail is not None and report.tail.reason


def test_evidence_does_not_mutate_input():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = _cut_after_first_byte_of_multibyte(second_start, second_raw)
    truncated = data[:cut]
    snapshot = bytes(truncated)
    list(evidence_stream(truncated, buf_size=1))
    salvage(io.BytesIO(truncated), buf_size=7)
    assert truncated == snapshot


def test_low_level_frames_match_high_level_records():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = _cut_inside_ascii_checksum(second_start, second_raw)
    truncated = data[:cut]

    frames = list(evidence_frames(truncated, buf_size=4))
    frame_items = [item for item in frames
                   if isinstance(item, python_backend.EvidenceFrame)]
    terminal = frames[-1]
    assert len(frame_items) == 1
    assert frame_items[0].index == 0
    assert frame_items[0].raw == _positions(data)[2]
    assert isinstance(terminal, python_backend.EvidenceTail)
    assert terminal.reason == TailReason.UNTERMINATED_STRING


def test_async_evidence_stream_sources():
    data = _encode()
    _, second_start, _, second_raw = _positions(data)
    cut = _cut_after_first_byte_of_multibyte(second_start, second_raw)
    truncated = data[:cut]

    async def byte_aiter():
        for chunk in _chunk_iter(truncated, 3):
            yield chunk

    async def collect_aiter():
        return [item async for item in evidence_stream_async(byte_aiter())]

    items = asyncio.run(collect_aiter())
    assert len(items) == 2
    record, tail = items
    assert isinstance(record, EvidenceRecord)
    assert isinstance(tail, TailMarker)
    assert record.value == CASE_RECORDS[0]
    assert tail.reason == TailReason.INCOMPLETE_UTF8_SEQUENCE
    assert tail.data == truncated[second_start:]

    async def collect_reader():
        reader = ijson.from_iter(byte_aiter())
        return [item async for item in evidence_stream_async(reader, buf_size=1)]

    items2 = asyncio.run(collect_reader())
    assert items2[0].value == CASE_RECORDS[0]
    assert isinstance(items2[1], TailMarker)


def test_public_aliases_are_wired():
    assert ijson.evidence_stream is evidence_stream
    assert ijson.salvage is salvage
    assert ijson.TailMarker is TailMarker
    assert ijson.EvidenceRecord is EvidenceRecord
    assert ijson.TailReason is TailReason
    assert ijson.evidence_frames is evidence_frames

    import ijson.recovery as recovery_module
    assert recovery_module.salvage is salvage
    assert recovery_module.evidence_stream is evidence_stream

    for alias in ("salvage_array", "salvage_records", "evidence_report",
                  "read_evidence", "recover", "recover_array", "rescue",
                  "rescue_array", "offline_evidence", "collect_evidence",
                  "evidence_parse"):
        assert callable(getattr(ijson, alias)), alias


def test_reprs_are_informative():
    report = salvage(_encode())
    assert "EvidenceReport" in repr(report)
    assert "EvidenceRecord" in repr(report.records[0])
    data = _encode()
    _, second_start, _, _ = _positions(data)
    tail = list(evidence_stream(data[:second_start + 10]))[-1]
    assert "TailMarker" in repr(tail)
    codes = {value for name, value in vars(TailReason).items()
             if name.isupper() and isinstance(value, str)}
    assert tail.reason in codes
