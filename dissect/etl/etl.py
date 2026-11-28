# Resources:
#   https://www.geoffchappell.com/studies/windows/km/ntoskrnl/api/etw/callouts/hookid.htm
#   https://www.geoffchappell.com/studies/windows/km/ntoskrnl/api/etw // For most of the header definitions
#   https://docs.microsoft.com/en-us/windows/win32/etw/wnode-header // for timestamp calculation
#   https://docs.rs/winapi-ui-automation/0.3.9/winapi_ui_automation/um/evntcons/index.html
#   Windows Development Kit
#
# TMF parser:
#   https://searchcode.com/file/116783567/Tools/ETW/traceEvent/WPPTraceEventParser.cs
#
# Maybe interesting files to look at:
#   AppData\\Local\\Microsoft\\Windows\\Explorer\\ExplorerStartupLog.etl
#   Windows\\Performance\\WinSAT\\DataStore
#   Windows\\System32\\NDF\\*.etl
#   Windows\\System32\\LogFiles\\WMI
#   Windows\\System32\\SleepStudy
#   Windows\\Panther\\*.etl
#   Windows\\System32\\WDI\\LogFiles
from __future__ import annotations

import io
from typing import TYPE_CHECKING, Any, BinaryIO
from uuid import UUID

from dissect.cstruct import Structure
from dissect.util.compression.lzxpress import decompress as xpress_decompress
from dissect.util.sid import read_sid
from dissect.util.ts import wintimestamp

from dissect.etl import manifest
from dissect.etl.c_etl import BufferFlag, c_etl
from dissect.etl.exceptions import (
    InvalidBufferError,
    InvalidHeaderError,
    ManifestNotFoundError,
    NoMoreEventsError,
)
from dissect.etl.headers.logfile import LogfileHeader
from dissect.etl.headers.utils import select_event_header
from dissect.etl.references import EventLocation, FieldDictionary

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime
    from types import ModuleType

    from dissect.etl.headers.headers import Header
    from dissect.etl.references import FieldReference


class ETL:
    """The main interface when controlling an ETL file."""

    def __init__(self, fh: BinaryIO):
        self.fh = fh

        # Load the first buffer inside the file,
        # The first event of the buffer contains a logfile header
        first_buffer = Buffer(self, 0, index=0)
        self.buffer_header = first_buffer.header
        trace_header = first_buffer.read_record(0).header
        self.logfile_header = LogfileHeader(trace_header)

        # Lookup PointerSize
        self.pointer_size = self.logfile_header.pointer_size

        if self.pointer_size not in (4, 8):
            raise InvalidHeaderError(f"invalid pointer size: {self.pointer_size}")

        self.is_64bit = self.logfile_header.is_64bit

        self.start_time = self.logfile_header.start_time
        self.buffer_size = self.buffer_header.BufferSize
        self.start = wintimestamp(self.logfile_header.start_time)
        self.end = wintimestamp(self.logfile_header.end_time)

        self._buffer_cache = {0: first_buffer}

    def buffer(self, index: int) -> Buffer:
        """Reads a specific buffer into memory."""
        if index < 0 or index >= self.logfile_header.buffers_written:
            raise IndexError("buffer index out of range")

        try:
            buf = self._buffer_cache[index]
        except KeyError:
            prev_buf = self.buffer(index - 1)
            buf = Buffer(self, prev_buf.next_buffer, index=index)
            self._buffer_cache[index] = buf

        return buf

    def buffers(self) -> Iterator[Buffer]:
        for i in range(self.logfile_header.buffers_written):
            yield self.buffer(i)

    def __iter__(self) -> Iterator[Event]:
        for buffer in self.buffers():
            yield from buffer

    def export_events(self, dictionary: FieldDictionary | None = None) -> Iterator[dict[str, Any]]:
        """Export every readable event with versioned field references."""
        dictionary = dictionary or FieldDictionary()
        for buffer in self.buffers():
            for record in buffer:
                yield record.event.export(dictionary)

    def calculate_timestamp(self, time_delta: int) -> datetime:
        return wintimestamp(self.get_filetime_for_event(time_delta))

    def get_filetime_for_event(self, time_delta: int) -> int:
        return self.logfile_header.timestamp_base + int(self._calculate_timescale_for_event(time_delta))

    def _calculate_timescale_for_event(self, time_delta: int) -> float:
        return self.logfile_header.timestamp_scale * time_delta


class Buffer:
    def __init__(self, etl: ETL, offset: int, index: int | None = None):
        self.fh = etl.fh
        self.etl = etl
        self.offset = offset
        self.index = index

        self._header = None
        self._data = None

    @property
    def header(self) -> c_etl.BufferHeader:
        if not self._header:
            self.fh.seek(self.offset)
            self._header = c_etl.BufferHeader(self.fh)

        return self._header

    @property
    def size(self) -> int:
        return self.header.BufferSize

    @property
    def data(self) -> memoryview:
        if not self._data:
            data_len = min(self.size, self.filled_bytes) - len(c_etl.BufferHeader)
            if data_len < 0:
                raise InvalidBufferError("Invalid data length")
            self.fh.seek(self.data_offset)

            tmp_data = self.fh.read(data_len)

            if self.header.BufferFlag & BufferFlag.COMPRESSED:
                tmp_data = xpress_decompress(tmp_data)

            self._data = memoryview(tmp_data)
        return self._data

    @property
    def data_offset(self) -> int:
        return self.offset + len(c_etl.BufferHeader)

    @property
    def filled_bytes(self) -> int:
        return self.header.FilledBytes

    @property
    def next_buffer(self) -> int:
        return self.offset + self.size

    def __iter__(self) -> Iterator[EventRecord]:
        offset = 0
        try:
            while offset < self.filled_bytes:
                event = self.read_record(offset)
                offset += event.aligned_size
                yield event
        except (EOFError, NoMoreEventsError):
            pass

    def read_record(self, offset: int) -> EventRecord:
        """Parse a record from a given offset inside a buffer."""
        event_record = EventRecord(buffer_index=self.index, offset=offset, file_offset=self.data_offset + offset)
        data = self.data[offset:]
        header = select_event_header(
            data=data,
            etl=self.etl,
        )

        event_record._header = header

        return event_record

    def open(self) -> BinaryIO:
        return io.BytesIO(self.data)


class EventRecord:
    __slots__ = (
        "_buffer_index",
        "_event",
        "_file_offset",
        "_header",
        "_offset",
    )

    def __init__(
        self,
        buffer_index: int | None = None,
        offset: int | None = None,
        file_offset: int | None = None,
    ):
        self._buffer_index = buffer_index
        self._event = None
        self._file_offset = file_offset
        self._header = None
        self._offset = offset

    @property
    def header(self) -> Header:
        """A header of the type Header."""
        return self._header

    @property
    def size(self) -> int:
        """Size of the whole record."""
        return self.header.size

    @property
    def event(self) -> Event:
        """Parse payload inside the event header."""
        if not self._event:
            self._event = parse_payload(self._header, record=self)

        return self._event

    def export(self, dictionary: FieldDictionary | None = None) -> dict[str, Any]:
        """Export this record with versioned manifest field references."""
        return self.event.export(dictionary)

    @property
    def location(self) -> EventLocation:
        """The raw location and event descriptor of this record."""
        header = self._header
        raw_header = getattr(header, "header", None)
        event_id = getattr(header, "id", None)
        if event_id is None and raw_header is not None:
            event_id = getattr(raw_header, "Id", None)
        event_version = getattr(header, "version", None)
        opcode = getattr(header, "opcode", None)
        return EventLocation(
            provider_id=header.provider_id,
            event_id=event_id,
            event_version=event_version,
            opcode=opcode,
            buffer_index=self._buffer_index,
            offset=self._offset,
            file_offset=self._file_offset,
            size=self.size,
        )

    @property
    def aligned_size(self) -> int:
        return (self.size + 7) & 0xFFFFFFF8

    def __repr__(self) -> str:
        return "<EventRecord>"


class Event:
    __slots__ = [
        "_event",
        "_header",
        "_manifest",
        "_record",
        "_struct",
    ]

    def __init__(self, header: Header, event_manifest: ModuleType, record: EventRecord | None = None):
        self._header = header
        self._manifest = event_manifest
        self._record = record
        self._event = None

        # Not every header has an opcode and version, so check it like this.
        opcode = getattr(header, "opcode", None)
        version = getattr(header, "version", None)
        key = (opcode, version)

        if event_manifest:
            try:
                self._event = event_manifest.EVENTS[key]
                self._struct = self._event.template(header.payload)
            except KeyError:
                self._struct = None
        else:
            self._struct = None

    def __getattr__(self, attribute: str) -> Any:
        try:
            return getattr(self._struct, attribute)
        except AttributeError:
            return object.__getattribute__(self, attribute)

    def provider_name(self) -> str | None:
        """Returns the manifest provider name."""
        return self._manifest.PROVIDER_NAME if self._manifest else None

    def ts(self) -> datetime:
        """Returns the event timestamp."""
        return self._header.timestamp

    def provider_id(self) -> UUID:
        """Returns the GUID of the provider from the header."""
        return self._header.provider_id

    def symbol(self) -> str | None:
        return self._event.symbol if self._event else None

    @property
    def location(self) -> EventLocation:
        """The original event location, including the ETL buffer offset when available."""
        if self._record is not None:
            return self._record.location
        raw_header = getattr(self._header, "header", None)
        event_id = getattr(self._header, "id", None)
        if event_id is None and raw_header is not None:
            event_id = getattr(raw_header, "Id", None)
        return EventLocation(
            provider_id=self._header.provider_id,
            event_id=event_id,
            event_version=getattr(self._header, "version", None),
            opcode=getattr(self._header, "opcode", None),
            size=self._header.size,
        )

    def field_references(self, dictionary: FieldDictionary | None = None) -> list[FieldReference]:
        """Return a reference for every field in this event.

        Each reference contains the provider manifest version, event descriptor
        and field ordinal, so it can be reopened by a later report even when a
        newer manifest version has been registered.
        """
        if not self._event or not self._manifest:
            return []

        dictionary = dictionary or FieldDictionary()
        manifest = dictionary.register(self._manifest)
        location = self.location
        references = []
        for index, _ in enumerate(self._event.template.__fields__):
            references.append(
                dictionary.reference(
                    manifest,
                    self._event.value,
                    index,
                    event_version=self._event.version,
                    event=location,
                )
            )
        return references

    def export(self, dictionary: FieldDictionary | None = None) -> dict[str, Any]:
        """Export event values with versioned manifest field references."""
        if not self._event or not self._manifest:
            return {
                "provider_id": str(self._header.provider_id),
                "symbol": None,
                "event": self.location.to_dict(),
                "manifest": None,
                "fields": [],
            }

        dictionary = dictionary or FieldDictionary()
        manifest = dictionary.register(self._manifest)
        values = (
            {field.name: getattr(self._struct, field.name) for field in self._event.template.__fields__}
            if self._struct
            else {}
        )
        fields = []
        for reference in self.field_references(dictionary):
            resolved = dictionary.resolve(reference)
            fields.append(
                {
                    "index": reference.field_index,
                    "name": resolved.field.name,
                    "value": _json_value(values.get(resolved.field.name)),
                    "reference": reference.to_dict(),
                    "annotation": resolved.annotation.to_dict() if resolved.annotation else None,
                    "original_annotation": (
                        resolved.original_annotation.to_dict() if resolved.original_annotation else None
                    ),
                }
            )

        return {
            "provider_id": str(manifest.provider_id),
            "provider_name": manifest.provider_name,
            "symbol": self._event.symbol,
            "event_id": self._event.value,
            "event_version": self._event.version,
            "event": self.location.to_dict(),
            "manifest": {
                "provider_id": str(manifest.provider_id),
                "provider_name": manifest.provider_name,
                "version": manifest.version,
                "digest": manifest.digest,
            },
            "fields": fields,
        }

    def event_values(self) -> dict[str, Any]:
        """Create an items view that holds event and header data.

        The header data is additional information provided from a specific header.
        The event data is from a specific manifest file if it exists.
        """
        event_values = self._header.additional_header_fields()
        struct_events = self._struct._values if self._struct else {}

        # Pretty print Instance values.
        update_event = {}
        instance_values = ((key, value) for key, value in struct_events.items() if isinstance(value, Structure))
        for key, value in instance_values:
            if hasattr(value, "sid"):
                update_event[key] = read_sid(value.sid.dumps())

        event_values.update(struct_events)
        event_values.update(update_event)
        return event_values

    def __repr__(self) -> str:
        symbol = self._event.symbol if self._event else None
        return f"{self._header} <{symbol} {self._struct!r}>"


def _json_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Structure):
        return {name: _json_value(getattr(value, name)) for name in value.fields}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


def parse_payload(header: Header, record: EventRecord | None = None) -> Event:
    """Parse the event payload using the appropriate manifest, if available."""
    try:
        mf = manifest.lookup(header.provider_id)
        if header.is_64bit:
            mf.c_parser.EtwPointer.as_64bit()
            mf.c_parser.UserSID_blob.as_64bit()
        else:
            mf.c_parser.EtwPointer.as_32bit()
            mf.c_parser.UserSID_blob.as_32bit()
    except (ManifestNotFoundError, AttributeError):
        mf = None

    return Event(header, mf, record=record)
