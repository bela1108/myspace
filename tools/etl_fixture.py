from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from dissect.cstruct import cstruct

from dissect.etl.c_etl import BufferFlag, BufferType, c_etl
from dissect.etl.headers.logfile import logfile_def

if TYPE_CHECKING:
    from collections.abc import Sequence
    from uuid import UUID


_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_LOGFILE_CSTRUCT = cstruct().load("typedef uint64 PWSTR;" + logfile_def)
_BUFFER_HEADER_SIZE = 0x48
_SYSTEM_HEADER_SIZE = 0x20
_EVENT_HEADER_SIZE = 0x50
_PADDING = b"\xff" * 8


@dataclass(frozen=True)
class EventSpec:
    """One synthetic ETL event with stable fields for testimony tests."""

    timestamp: datetime
    provider_id: UUID
    event_id: int
    opcode: int
    activity_id: UUID


@dataclass(frozen=True)
class BufferSpec:
    """One ETW buffer and whether it declares loss."""

    events: tuple[EventSpec, ...]
    lost: bool = False


def build_etl(
    buffers: Sequence[BufferSpec],
    *,
    start: datetime,
    end: datetime,
    buffer_size: int = 0x1000,
    logger_name: str = "OpsGuard Logger",
    log_filename: str = r"C:\trace\opsguard.etl",
) -> bytes:
    """Build a minimal, parseable ETL file containing the supplied event sequences."""
    if not buffers:
        raise ValueError("at least one buffer is required")
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("start and end must be timezone-aware")
    if start >= end:
        raise ValueError("start must be before end")

    start_filetime = _filetime(start)
    end_filetime = _filetime(end)
    names = f"{logger_name}\x00{log_filename}\x00".encode("utf-16le")
    logfile_payload = _logfile_payload(
        buffers_written=len(buffers),
        start_filetime=start_filetime,
        end_filetime=end_filetime,
        buffer_size=buffer_size,
        names=names,
    )
    first_record = _logfile_record(logfile_payload)

    chunks: list[bytes] = []
    for index, buffer in enumerate(buffers):
        records = [first_record] if index == 0 else []
        records.extend(_event_record(event, start_filetime) for event in buffer.events)
        chunks.append(_buffer_chunk(records, buffer_size=buffer_size, lost=buffer.lost))

    return b"".join(chunk.ljust(buffer_size, b"\x00") for chunk in chunks)


def _logfile_payload(
    *,
    buffers_written: int,
    start_filetime: int,
    end_filetime: int,
    buffer_size: int,
    names: bytes,
) -> bytes:
    header = _LOGFILE_CSTRUCT.TraceLogfileHeader()
    header.BufferSize = buffer_size
    header.Version = 2
    header.NumberOfProcessors = 1
    header.EndTime = end_filetime
    header.BuffersWritten = buffers_written
    header.StartTime = start_filetime
    header.ReservedFlags = 2  # FILETIME clock mode -> timestamp_scale == 1.0
    header.PerfFreq = 10_000_000

    raw = bytearray(header.dumps())
    # PointerSize / EventsLost / CpuSpeedInMHz live in an anonymous union.
    # cstruct exposes them as read-only union members, so write the four uint32s directly.
    struct.pack_into("<I", raw, 0x2C, 8)
    struct.pack_into("<I", raw, 0x30, 0)
    struct.pack_into("<I", raw, 0x34, 3000)
    return bytes(raw) + names


def _logfile_record(payload: bytes) -> bytes:
    header = c_etl.SystemHeader()
    header.Version = 2
    header.Marker = 0xC002
    header.Size = _SYSTEM_HEADER_SIZE + len(payload)
    header.OpCode = 0
    header.Group = 0
    header.ThreadId = 1
    header.ProcessId = 4
    header.TimeDelta = 0
    header.ProcessorTime = 0
    return header.dumps() + payload


def _event_record(event: EventSpec, start_filetime: int) -> bytes:
    delta = _filetime(event.timestamp) - start_filetime
    if delta < 0:
        raise ValueError(f"event {event.event_id} is before the ETL start")

    header = c_etl.EventHeader()
    header.Size = _EVENT_HEADER_SIZE
    header.Marker = 0xC013
    header.Flags = 0
    header.EventProperty = 0
    header.ThreadId = 1
    header.ProcessId = 4
    header.TimeDelta = delta
    header.ProviderId = event.provider_id.bytes
    header.Id = event.event_id
    header.Version = 0
    header.Channel = 0
    header.Level = 4
    header.OpCode = event.opcode
    header.Task = 0
    header.Keywords = 0
    header.ProcessorTime = 0
    header.ActivityId = event.activity_id.bytes_le
    return header.dumps()


def _buffer_chunk(records: Sequence[bytes], *, buffer_size: int, lost: bool) -> bytes:
    data = b"".join(_align(record) for record in records) + _PADDING
    filled = _BUFFER_HEADER_SIZE + len(data)
    if filled > buffer_size:
        raise ValueError(f"buffer overflow: {filled} > {buffer_size}")

    header = c_etl.BufferHeader()
    header.BufferSize = buffer_size
    header.SavedOffset = 0
    header.CurrentOffset = len(data)
    header.FilledBytes = filled
    header.BufferFlag = BufferFlag.EVENTS_LOST if lost else BufferFlag(0)
    header.BufferType = BufferType.GENERIC
    return header.dumps() + data


def _align(record: bytes) -> bytes:
    remainder = len(record) % 8
    return record + (b"\x00" * (8 - remainder) if remainder else b"")


def _filetime(value: datetime) -> int:
    delta = value.astimezone(timezone.utc) - _FILETIME_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 10_000_000 + delta.microseconds * 10
