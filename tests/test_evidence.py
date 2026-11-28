from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING
from unittest.mock import Mock
from uuid import UUID

from dissect.etl.c_etl import c_etl
from dissect.etl.etl import ETL, parse_payload
from dissect.etl.evidence import EvidenceQuery, Verdict
from dissect.etl.headers.event import EventHeader
from dissect.etl.headers.headers import Marker

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.etl.etl import Event

WINDOWS_KERNEL = UUID("2cb15d1d-5fc1-11d2-abe1-00a0c911f518")
OTHER_PROVIDER = UUID("00000000-0000-0000-0000-000000000001")
EPOCH = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _wstring(value: str) -> bytes:
    return value.encode("utf-16-le") + b"\x00\x00"


def _image_load_payload(version: int, process_id: int, filename: str = "demo.exe") -> bytes:
    """Create payloads for the four Image/Load schemas in the Windows Kernel manifest."""
    if version == 0:
        return struct.pack("<QI", 0x1000, 0x2000) + _wstring(filename)
    if version == 1:
        return struct.pack("<QQI", 0x1000, 0x2000, process_id) + _wstring(filename)
    if version == 2:
        return struct.pack("<QQIIIIQIIII", 0x1000, 0x2000, process_id, 0, 0, 0, 0x400000, 0, 0, 0, 0) + _wstring(
            filename
        )
    if version == 3:
        return struct.pack(
            "<QQIIIBBHQIIII", 0x1000, 0x2000, process_id, 0, 0, 0, 0, 0, 0x400000, 0, 0, 0, 0
        ) + _wstring(filename)
    raise ValueError(version)


def make_image_load_event(
    version: int,
    process_id: int,
    header_process_id: int | None = None,
    *,
    time_delta: int = 0,
    provider_id: UUID = WINDOWS_KERNEL,
) -> Event:
    """Build an actual manifest-backed Image/Load event (event ID 10)."""
    payload = _image_load_payload(version, process_id)
    size = 0x50 + len(payload)
    raw = (
        c_etl.EventHeader(
            Size=size,
            Marker=0xC013,
            Flags=0,
            EventProperty=0,
            ThreadId=1,
            ProcessId=process_id if header_process_id is None else header_process_id,
            TimeDelta=time_delta,
            ProviderId=provider_id.bytes,
            Id=10,
            Version=version,
            Channel=0,
            Level=4,
            OpCode=0,
            Task=0,
            Keywords=0,
            ProcessorTime=0,
            ActivityId=b"\x00" * 16,
        ).dumps()
        + payload
    )

    etl = Mock()
    etl.calculate_timestamp.side_effect = lambda delta: EPOCH + timedelta(seconds=delta)
    header = EventHeader(Marker(0xC0130000 | size), memoryview(raw), etl)
    return parse_payload(header)


def test_same_id_versions_three_way_evidence() -> None:
    target = 4660
    events = [
        make_image_load_event(0, target, target, time_delta=0),
        make_image_load_event(1, target, target, time_delta=1),
        make_image_load_event(2, 999, 999, time_delta=2),
        make_image_load_event(3, target, target, time_delta=3),
    ]

    report = EvidenceQuery(provider="Windows Kernel", process=target).query(events)

    assert report.summary() == {"hit": 2, "mismatch": 1, "not_provided": 1, "skipped": 0, "round": 1}
    assert [evidence.version for evidence in report.hits] == [1, 3]
    assert [evidence.version for evidence in report.mismatches] == [2]
    assert [evidence.version for evidence in report.not_provided] == [0]

    hit = report.hits[0]
    assert hit.verdict is Verdict.HIT
    assert hit.event_id == 10
    assert hit.symbol == "Image/Load"
    assert hit.fields == {"ProcessId": target}
    assert hit.raw_fields == {"payload.ProcessId": target}
    assert hit.sources == {"ProcessId": "payload"}

    mismatch = report.mismatches[0]
    assert mismatch.verdict is Verdict.MISMATCH
    assert mismatch.fields == {"ProcessId": 999}
    assert mismatch.raw_fields == {"payload.ProcessId": 999}

    missing = report.not_provided[0]
    assert missing.verdict is Verdict.NOT_PROVIDED
    assert missing.fields == {}
    assert missing.missing_fields == ("ProcessId",)
    assert "payload.ProcessId" in missing.checked_fields


def test_second_review_recovers_event_without_payload_field() -> None:
    target = 4660
    events = [
        make_image_load_event(0, target, target, time_delta=0),
        make_image_load_event(1, target, target, time_delta=1),
    ]
    report = EvidenceQuery(provider=WINDOWS_KERNEL, process=target).query(events)

    assert [evidence.version for evidence in report.not_provided] == [0]

    reviewed = report.review()

    assert reviewed.round == 2
    assert reviewed.previous is report
    assert reviewed.not_provided == []
    assert [evidence.version for evidence in reviewed.hits] == [1, 0]

    recovered = reviewed.hits[-1]
    assert recovered.phase == 2
    assert recovered.verdict is Verdict.HIT
    assert recovered.fields == {"ProcessId": target}
    assert recovered.raw_fields == {"header.ProcessId": target}
    assert recovered.sources == {"ProcessId": "header"}

    # The first pass must remain available for auditing.
    assert report.summary()["not_provided"] == 1


def test_second_review_can_prove_mismatch() -> None:
    event = make_image_load_event(0, 123, 999)
    report = EvidenceQuery(provider="Windows Kernel", process=4660).query([event])

    assert report.not_provided[0].fields == {}

    reviewed = report.review()

    assert reviewed.hits == []
    assert [evidence.version for evidence in reviewed.mismatches] == [0]
    assert reviewed.mismatches[0].phase == 2
    assert reviewed.mismatches[0].raw_fields == {"header.ProcessId": 999}
    assert reviewed.not_provided == []


def test_event_values_supports_manifest_versions() -> None:
    event = make_image_load_event(1, 4660)
    values = event.event_values()

    assert values["ProcessId"] == 4660
    assert values["FileName"] == "demo.exe"


class _FakeETL:
    def __init__(self, events: list[Event]):
        self.events = events

    def __iter__(self) -> Iterator[Event]:
        return iter(self.events)


def test_etl_query_filters_by_provider() -> None:
    target = 4660
    events = [
        make_image_load_event(1, target),
        make_image_load_event(1, target, provider_id=OTHER_PROVIDER),
    ]

    report = ETL.query_evidence(_FakeETL(events), provider="Windows Kernel", process=target)

    assert len(report.hits) == 1
    assert report.hits[0].provider == "Windows Kernel"
    assert len(report.skipped) == 1
    assert report.skipped[0].provider_id() == OTHER_PROVIDER


def test_process_name_selector_uses_basename() -> None:
    report = EvidenceQuery(process="demo.exe").query([{"ProcessName": r"C:\Tools\Demo.EXE"}])

    assert len(report.hits) == 1
    assert report.hits[0].raw_fields == {"payload.ProcessName": r"C:\Tools\Demo.EXE"}
