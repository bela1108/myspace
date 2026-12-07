from __future__ import annotations

import io

from dissect.cstruct import InterpretationStatus, interpret_union
from dissect.cstruct.cstruct import cstruct
from tests.util import parsed_state, verify_compiled


CDEF = """
struct HeaderA {
    uint16 owner;
};

struct HeaderB {
    uint32 session;
};

union Record {
    HeaderA a;
    HeaderB b;
};
"""


class TrackingStream(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.reads: list[int] = []

    def read(self, size: int = -1) -> bytes:
        self.reads.append(size)
        return super().read(size)


def test_union_interpretation_with_decisive_marker(cs: cstruct, compiled: bool) -> None:
    cs.load(CDEF, compiled=compiled)
    record = b"\x07\x00\x00\x00"
    marked_disk = b"\x01" + record
    stream = TrackingStream(marked_disk)

    marker = stream.read(1)[0]
    stream.seek(1)
    result = cs.Record.interpret(
        stream,
        marker=marker,
        marker_map={1: "a", 2: "b"},
        marker_source="marker page",
        marker_offset=0,
    )

    assert verify_compiled(cs.Record, compiled)
    assert result.status is InterpretationStatus.RESOLVED
    assert result.selected == "a"
    assert result.evidence is not None
    assert result.evidence.source == "marker page"
    assert result.evidence.offset == 0
    assert result.evidence.value == 1
    assert isinstance(result.value, cs.Record)
    assert parsed_state(result.value) == parsed_state(cs.Record(record))
    assert result.value.a.owner == 7
    assert result.selected_candidate.byte_range.as_tuple() == (0, 2)
    assert stream.reads == [1, 4]


def test_union_interpretation_pending_without_marker(cs: cstruct, compiled: bool) -> None:
    cs.load(CDEF, compiled=compiled)
    record = b"\x07\x00\x00\x00"
    stream = TrackingStream(record)

    result = cs.Record.interpret(stream)

    assert verify_compiled(cs.Record, compiled)
    assert result.status is InterpretationStatus.PENDING
    assert result.is_pending
    assert result.value is None
    assert result.selected is None
    assert result.selected_candidate is None
    assert result.evidence is None
    assert result.read_range.as_tuple() == (0, 4)
    assert [(candidate.name, candidate.byte_range.as_tuple()) for candidate in result.candidates] == [
        ("a", (0, 2)),
        ("b", (0, 4)),
    ]
    assert stream.reads == [4]


def test_union_interpretation_unknown_marker_keeps_evidence(cs: cstruct) -> None:
    cs.load(CDEF, compiled=False)
    result = interpret_union(
        cs.Record,
        b"\x07\x00\x00\x00",
        marker=9,
        marker_map={1: "a", 2: "b"},
        marker_source="marker page",
        marker_offset=0,
    )

    assert result.status is InterpretationStatus.PENDING
    assert result.value is None
    assert result.evidence is not None
    assert result.evidence.value == 9
    assert result.read_range.as_tuple() == (0, 4)


def test_union_interpretation_reports_field_offsets(cs: cstruct) -> None:
    cs.load(
        """
        union Record {
            uint16 a;
            uint8 b;
        };
        """
    )
    cs.Record.add_field("c", cs.uint8, offset=3)

    result = cs.Record.interpret(b"\x01\x02\x03\x04")

    assert [(candidate.name, candidate.byte_range.as_tuple()) for candidate in result.candidates] == [
        ("a", (0, 2)),
        ("b", (0, 1)),
        ("c", (3, 4)),
    ]
    assert result.read_range.as_tuple() == (0, 4)


def test_normal_union_read_remains_unchanged(cs: cstruct, compiled: bool) -> None:
    cs.load(CDEF, compiled=compiled)
    record = b"\x07\x00\x00\x00"

    obj = cs.Record(record)

    assert isinstance(obj, cs.Record)
    assert obj.a.owner == 7
    assert obj.b.session == 7
    assert obj.dumps() == record
