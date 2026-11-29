from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.excerpt import (
    Grant,
    RecordEnvelope,
    authorized_excerpt,
    expand_envelope,
    iter_envelopes,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

STRING = 0x01
UINT16 = 0x06
BINXML = 0x21


class BinXmlBuilder:
    """Minimal BinXML writer for synthetic records (EVTX flavour, inline names)."""

    def __init__(self, base: int = 0) -> None:
        self.base = base
        self.buf = bytearray()

    def u8(self, value: int) -> None:
        self.buf.append(value)

    def u16(self, value: int) -> None:
        self.buf += value.to_bytes(2, "little")

    def u32(self, value: int) -> None:
        self.buf += value.to_bytes(4, "little")

    def name(self, text: str) -> None:
        self.u32(self.base + len(self.buf) + 4)
        self.u32(0)
        self.u16(0)
        self.u16(len(text))
        self.buf += text.encode("utf-16-le")
        self.buf += b"\x00\x00"

    def start_element(self, name: str, attributes: list[tuple] | None = None) -> None:
        self.u8(0x01 | (0x40 if attributes else 0x00))
        self.u16(0xFFFF)
        self.u32(0)
        self.name(name)
        if attributes:
            size_at = len(self.buf)
            self.u32(0)
            start = len(self.buf)
            for attribute in attributes:
                if attribute[0] == "text":
                    _, attribute_name, value = attribute
                    self.u8(0x06)
                    self.name(attribute_name)
                    self.u8(0x05)
                    self.u8(STRING)
                    self.u16(len(value))
                    self.buf += value.encode("utf-16-le")
                else:
                    _, attribute_name, sub_id, value_type = attribute
                    self.u8(0x06)
                    self.name(attribute_name)
                    self.u8(0x0E)
                    self.u16(sub_id)
                    self.u8(value_type)
            self.buf[size_at : size_at + 4] = (len(self.buf) - start).to_bytes(4, "little")

    def close_start(self) -> None:
        self.u8(0x02)

    def close_empty(self) -> None:
        self.u8(0x03)

    def end_element(self) -> None:
        self.u8(0x04)

    def sub(self, sub_id: int, value_type: int) -> None:
        self.u8(0x0E)
        self.u16(sub_id)
        self.u8(value_type)

    def template_instance(self, template_id: int) -> None:
        self.u8(0x0C)
        self.u8(0x01)
        self.u32(template_id)
        self.u32(self.base + len(self.buf) + 4)

    def template_definition(self, write_body: Callable[[], None]) -> None:
        self.u32(0)
        self.buf += b"\x00" * 16
        size_at = len(self.buf)
        self.u32(0)
        start = len(self.buf)
        self.buf += b"\x0f\x01\x01\x00"
        write_body()
        self.u8(0x00)
        self.buf[size_at : size_at + 4] = (len(self.buf) - start).to_bytes(4, "little")

    def fragment_header(self) -> None:
        self.buf += b"\x0f\x01\x01\x00"

    def descriptors(self, descriptors: list[tuple[int, int]]) -> None:
        self.u32(len(descriptors))
        for size, type_id in descriptors:
            self.u16(size)
            self.u8(type_id)
            self.u8(0)


def string_value(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def build_userdata_fragment(base: int, state: str, note: str) -> bytes:
    writer = BinXmlBuilder(base)
    writer.fragment_header()
    writer.template_instance(template_id=2)

    def body() -> None:
        writer.start_element("StatusInfo")
        writer.close_start()
        writer.start_element("State")
        writer.close_start()
        writer.sub(0, STRING)
        writer.end_element()
        writer.start_element("Note")
        writer.close_start()
        writer.sub(1, STRING)
        writer.end_element()
        writer.end_element()

    writer.template_definition(body)

    state_bytes = string_value(state)
    note_bytes = string_value(note)
    writer.descriptors([(len(state_bytes), STRING), (len(note_bytes), STRING)])
    writer.buf += state_bytes
    writer.buf += note_bytes
    return bytes(writer.buf)


def build_event(
    base: int,
    source: str,
    computer: str,
    eventdata_state: str,
    eventdata_detail: str,
    userdata_state: str,
    userdata_note: str,
) -> bytes:
    nested_length = len(build_userdata_fragment(0, userdata_state, userdata_note))

    writer = BinXmlBuilder(base)
    writer.template_instance(template_id=1)

    def body() -> None:
        writer.start_element("Event")
        writer.close_start()
        writer.start_element("System")
        writer.close_start()
        writer.start_element("Provider", [("sub", "Name", 0, STRING)])
        writer.close_empty()
        writer.start_element("EventID")
        writer.close_start()
        writer.sub(1, UINT16)
        writer.end_element()
        writer.start_element("Computer")
        writer.close_start()
        writer.sub(2, STRING)
        writer.end_element()
        writer.end_element()
        writer.start_element("EventData")
        writer.close_start()
        writer.start_element("Data", [("text", "Name", "State")])
        writer.close_start()
        writer.sub(3, STRING)
        writer.end_element()
        writer.start_element("Data", [("text", "Name", "Detail")])
        writer.close_start()
        writer.sub(4, STRING)
        writer.end_element()
        writer.end_element()
        writer.start_element("UserData")
        writer.close_start()
        writer.sub(5, BINXML)
        writer.end_element()
        writer.end_element()

    writer.template_definition(body)

    provider_bytes = string_value(source)
    event_id_bytes = (100).to_bytes(2, "little")
    computer_bytes = string_value(computer)
    state_bytes = string_value(eventdata_state)
    detail_bytes = string_value(eventdata_detail)
    writer.descriptors(
        [
            (len(provider_bytes), STRING),
            (len(event_id_bytes), UINT16),
            (len(computer_bytes), STRING),
            (len(state_bytes), STRING),
            (len(detail_bytes), STRING),
            (nested_length, BINXML),
        ]
    )
    writer.buf += provider_bytes
    writer.buf += event_id_bytes
    writer.buf += computer_bytes
    writer.buf += state_bytes
    writer.buf += detail_bytes
    writer.buf += build_userdata_fragment(base + len(writer.buf), userdata_state, userdata_note)
    return bytes(writer.buf)


EVENT_A_DATA = build_event(
    base=0,
    source="Contoso.App",
    computer="HOST-A",
    eventdata_state="Running",
    eventdata_detail="detail-a-internal",
    userdata_state="0x3",
    userdata_note="note-a-internal",
)
EVENT_B_OFFSET = len(EVENT_A_DATA)
EVENT_B_DATA = build_event(
    base=EVENT_B_OFFSET,
    source="Fabrikam.Service",
    computer="HOST-B",
    eventdata_state="Stopped",
    eventdata_detail="detail-b-internal",
    userdata_state="0x7",
    userdata_note="note-b-internal",
)
FILE_DATA = EVENT_A_DATA + EVENT_B_DATA

GRANT_A = Grant(source="Contoso.App", path="/Event/EventData/Data[@Name='State']", position=(3,))
GRANT_B = Grant(source="Fabrikam.Service", path="/Event/UserData/StatusInfo/State", position=(5, 0))


@pytest.fixture
def envelopes() -> list[RecordEnvelope]:
    templates: dict = {}
    return [
        RecordEnvelope(record_offset=0, data=EVENT_A_DATA, templates=templates),
        RecordEnvelope(record_offset=EVENT_B_OFFSET, data=EVENT_B_DATA, templates=templates),
    ]


def test_expand_envelope_distinguishes_same_named_fields() -> None:
    fields = expand_envelope(RecordEnvelope(record_offset=0, data=EVENT_A_DATA))

    assert all(field.source == "Contoso.App" for field in fields)

    states = [field for field in fields if field.name == "State"]
    assert {(field.path, field.position) for field in states} == {
        ("/Event/EventData/Data[@Name='State']", (3,)),
        ("/Event/UserData/StatusInfo/State", (5, 0)),
    }

    values = {field.path: field.value for field in states}
    assert values["/Event/EventData/Data[@Name='State']"] == "Running"
    assert values["/Event/UserData/StatusInfo/State"] == "0x3"


def test_expand_envelope_value_offsets_point_into_record() -> None:
    fields = expand_envelope(RecordEnvelope(record_offset=0, data=EVENT_A_DATA))

    positioned = [field for field in fields if field.position is not None and isinstance(field.value, str)]
    assert positioned
    assert all(field.value_offset is not None for field in positioned)

    for field in positioned:
        raw = FILE_DATA[field.value_offset : field.value_offset + field.value_size]
        assert raw.decode("utf-16-le").rstrip("\x00") == field.value


def test_authorized_excerpt_keeps_one_item_per_event(envelopes: list[RecordEnvelope]) -> None:
    result = authorized_excerpt(envelopes, [GRANT_A, GRANT_B])

    assert result.public["errors"] == []

    items = result.public["items"]
    assert len(items) == 2

    assert items[0]["source"] == "Contoso.App"
    assert items[0]["name"] == "State"
    assert items[0]["path"] == "/Event/EventData/Data[@Name='State']"
    assert items[0]["position"] == "3"
    assert items[0]["value"] == "Running"

    assert items[1]["source"] == "Fabrikam.Service"
    assert items[1]["name"] == "State"
    assert items[1]["path"] == "/Event/UserData/StatusInfo/State"
    assert items[1]["position"] == "5.0"
    assert items[1]["value"] == "0x7"

    public_text = json.dumps(result.public)
    for unauthorized in (
        "Stopped",
        "0x3",
        "detail-a-internal",
        "detail-b-internal",
        "note-a-internal",
        "note-b-internal",
    ):
        assert unauthorized not in public_text


def test_grant_is_scoped_to_event_source(envelopes: list[RecordEnvelope]) -> None:
    result = authorized_excerpt(envelopes, [GRANT_A])

    assert result.public["errors"] == []
    assert len(result.public["items"]) == 1
    assert result.public["items"][0]["source"] == "Contoso.App"


def test_public_error_does_not_leak_same_named_fields(envelopes: list[RecordEnvelope]) -> None:
    missing = Grant(source="Contoso.App", path="/Event/EventData/Data[@Name='State']", position=(9,))
    result = authorized_excerpt(envelopes, [missing])

    assert result.public["items"] == []
    assert len(result.public["errors"]) == 1
    assert result.public["errors"][0]["error"] == "authorized field not present in record"

    public_text = json.dumps(result.public)
    for unauthorized in ("Running", "0x3", "detail-a-internal", "note-a-internal"):
        assert unauthorized not in public_text


def test_internal_index_maps_items_back_to_record_bytes(envelopes: list[RecordEnvelope]) -> None:
    result = authorized_excerpt(envelopes, [GRANT_A, GRANT_B])

    assert len(result.index) == 2
    assert result.index[0]["record_offset"] == 0
    assert result.index[1]["record_offset"] == EVENT_B_OFFSET

    for entry, item in zip(result.index, result.public["items"], strict=True):
        assert entry["record_offset"] == envelopes[entry["record_index"]].record_offset
        raw = FILE_DATA[entry["value_offset"] : entry["value_offset"] + entry["value_size"]]
        assert raw.decode("utf-16-le").rstrip("\x00") == item["value"]


def test_iter_envelopes_reads_real_evtx(get_absolute_path: Callable[[str], Path]) -> None:
    log_file_path = get_absolute_path("_data/TestLogX.evtx")

    with log_file_path.open("rb") as fh:
        real_envelopes = list(iter_envelopes(fh))

    assert len(real_envelopes) == 5

    sources = set()
    for envelope in real_envelopes:
        fields = expand_envelope(envelope)
        sources.update(field.source for field in fields)
    assert sources == {"TestAppX"}
