"""Offline event references that relocate derived ETL indexes to original captures.

The replay platform only keeps two kinds of evidence after a backup:

* derived ETL indexes produced by an export tool, which may paginate records
  with different alignment/stride rules than the native ETL walker, and
* the raw buffers of the original collection sessions (the source packages).

An EventReference is the persisted, relocatable form of an offline event.  It
stores the four coordinates the story requires: the collection session
(CollectionSession), the raw buffer (BufferCoordinate), the actual record
start inside the buffer data and the OffsetMethod (calculation rule) used to
obtain that start.  References are verified against the original bytes while
resolving, so the same source event may appear in several derived indexes and
still return to one original record.

Resolution is strictly identity based.  An offset coincidence with a buffer
from another session -- or an adjacent offset inside the same buffer -- is
never auto-claimed.  Failed references are retained as unlocated (未定位)
entries in the PreservationReport, together with the machine readable reason.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

from dissect.etl.exceptions import InvalidBufferError, InvalidHeaderError, NoMoreEventsError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence
    from typing import Any

    from dissect.etl.etl import ETL, Buffer, EventRecord


DEFAULT_REPORT_TITLE = "ETL 离线事件引用保全报告"


class OffsetMethod(str, Enum):
    """Calculation rule that produced a reference record start."""

    ETL_ALIGNED_WALK = "etl_aligned_walk"
    """Native ETL pagination: cumulative (header.size + 7) and aligned strides."""

    RAW_SIZE_WALK = "raw_size_walk"
    """Export pagination using cumulative raw header.size without alignment."""

    EXPLICIT_OFFSET = "explicit_offset"
    """The export coordinate was reconciled directly to a verified boundary."""

    @property
    def label_zh(self) -> str:
        """Chinese description of the calculation method."""
        return {
            OffsetMethod.ETL_ALIGNED_WALK: "原生对齐遍历",
            OffsetMethod.RAW_SIZE_WALK: "未对齐累计分页",
            OffsetMethod.EXPLICIT_OFFSET: "显式偏移核对",
        }[self]


class ReportStatus(str, Enum):
    """Resolution status of a single offline event reference."""

    LOCATED = "located"
    UNLOCATED = "unlocated"

    @property
    def label_zh(self) -> str:
        """Chinese preservation-report label."""
        return {"located": "已定位", "unlocated": "未定位"}[self.value]


class UnlocatedReason(str, Enum):
    """Why a reference could not be relocated to an original record."""

    SESSION_NOT_REGISTERED = "session_not_registered"
    BUFFER_NOT_FOUND = "buffer_not_found"
    BUFFER_IDENTITY_MISMATCH = "buffer_identity_mismatch"
    RECORD_START_OUT_OF_RANGE = "record_start_out_of_range"
    RECORD_NOT_ON_CANONICAL_BOUNDARY = "record_not_on_canonical_boundary"
    RECORD_HEADER_INVALID = "record_header_invalid"
    RECORD_DIGEST_MISMATCH = "record_digest_mismatch"
    OFFSET_METHOD_MISMATCH = "offset_method_mismatch"


UNLOCATED_REASON_LABELS_ZH: dict[UnlocatedReason, str] = {
    UnlocatedReason.SESSION_NOT_REGISTERED: "未登记对应采集会话",
    UnlocatedReason.BUFFER_NOT_FOUND: "会话中找不到对应缓冲区",
    UnlocatedReason.BUFFER_IDENTITY_MISMATCH: "缓冲区身份不一致（疑似代入其他会话缓冲）",
    UnlocatedReason.RECORD_START_OUT_OF_RANGE: "记录起点超出缓冲区数据范围",
    UnlocatedReason.RECORD_NOT_ON_CANONICAL_BOUNDARY: "起点不是原生 ETL 记录边界，拒绝按相邻偏移认领",
    UnlocatedReason.RECORD_HEADER_INVALID: "起点处记录头无法解析",
    UnlocatedReason.RECORD_DIGEST_MISMATCH: "记录内容摘要与引用不一致",
    UnlocatedReason.OFFSET_METHOD_MISMATCH: "分页计算方式无法复算到该起点",
}


def sha256_hex(data: bytes | memoryview) -> str:
    """Return the SHA-256 hex digest of a buffer or record byte range."""
    return hashlib.sha256(data).hexdigest()


def aligned_record_size(header_size: int, alignment: int = 8) -> int:
    """Return the aligned stride of an ETL record for a given alignment."""
    return (int(header_size) + alignment - 1) & ~(alignment - 1)


@dataclass(frozen=True, slots=True)
class BufferCoordinate:
    """Stable identity of one raw buffer inside a collection session.

    Offsets are file offsets of the buffer header in the original package;
    data_offset is where the record area starts (right after the BufferHeader).
    digest covers the decompressed record area so a same-offset buffer from
    another session is detectable.
    """

    session_id: str
    buffer_index: int
    offset: int
    data_offset: int
    buffer_size: int
    filled_bytes: int
    digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the coordinate to a JSON compatible dictionary."""
        return {
            "session_id": self.session_id,
            "buffer_index": self.buffer_index,
            "offset": self.offset,
            "data_offset": self.data_offset,
            "buffer_size": self.buffer_size,
            "filled_bytes": self.filled_bytes,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BufferCoordinate:
        """Parse a coordinate from a JSON compatible dictionary."""
        return cls(
            session_id=str(data["session_id"]),
            buffer_index=int(data["buffer_index"]),
            offset=int(data["offset"]),
            data_offset=int(data["data_offset"]),
            buffer_size=int(data["buffer_size"]),
            filled_bytes=int(data["filled_bytes"]),
            digest=data.get("digest"),
        )


@dataclass(slots=True)
class EventReference:
    """An offline event reference stored by a derived ETL index.

    The four relocation coordinates are session_id, buffer, record_start (an
    offset relative to the buffer record area) and offset_method.  calculation
    carries optional method parameters such as the export tool original
    source_coordinate before reconciliation.
    """

    session_id: str
    buffer: BufferCoordinate
    record_start: int
    offset_method: OffsetMethod = OffsetMethod.EXPLICIT_OFFSET
    reference_id: str | None = None
    record_size: int | None = None
    record_digest: str | None = None
    calculation: dict[str, Any] = field(default_factory=dict)
    source_index: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.buffer, BufferCoordinate):
            self.buffer = BufferCoordinate.from_dict(dict(self.buffer))
        if not isinstance(self.offset_method, OffsetMethod):
            self.offset_method = OffsetMethod(str(self.offset_method))
        if self.record_start < 0:
            raise ValueError("record_start must be non-negative")

    @property
    def absolute_record_offset(self) -> int:
        """Absolute file offset of the record start in the original package."""
        return self.buffer.data_offset + self.record_start

    def source_event_key(self) -> tuple[str, int, int, str | None]:
        """Canonical identity of the referenced source event.

        The same source event referenced from two indexes yields equal keys
        when it returns to the same session, buffer boundary and record bytes.
        """
        return (
            self.session_id,
            self.buffer.buffer_index,
            self.record_start,
            self.record_digest,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the reference to a JSON compatible dictionary."""
        return {
            "reference_id": self.reference_id,
            "source_index": self.source_index,
            "session_id": self.session_id,
            "buffer": self.buffer.to_dict(),
            "record_start": self.record_start,
            "absolute_record_offset": self.absolute_record_offset,
            "offset_method": self.offset_method.value,
            "record_size": self.record_size,
            "record_digest": self.record_digest,
            "calculation": self.calculation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EventReference:
        """Parse a reference from a JSON compatible dictionary."""
        return cls(
            reference_id=data.get("reference_id"),
            source_index=data.get("source_index"),
            session_id=str(data["session_id"]),
            buffer=BufferCoordinate.from_dict(data["buffer"]),
            record_start=int(data["record_start"]),
            offset_method=OffsetMethod(str(data.get("offset_method", OffsetMethod.EXPLICIT_OFFSET.value))),
            record_size=data.get("record_size"),
            record_digest=data.get("record_digest"),
            calculation=dict(data.get("calculation") or {}),
        )


#: Alias emphasizing the offline-event vocabulary used by the backup story.
OfflineEventReference = EventReference


@dataclass(slots=True)
class EventIndex:
    """A derived ETL index containing offline event references.

    Multiple indexes may reference the same source event; an index itself does
    not enforce uniqueness because the same event can be re-exported by
    different pagination tools.
    """

    index_id: str
    references: list[EventReference] = field(default_factory=list)
    pagination: dict[str, Any] = field(default_factory=dict)

    def add(self, reference: EventReference) -> EventReference:
        """Attach a reference to this index and tag its provenance."""
        reference.source_index = self.index_id
        self.references.append(reference)
        return reference

    def extend(self, references: Iterable[EventReference]) -> None:
        """Attach several references to this index."""
        for reference in references:
            self.add(reference)

    def group_by_source_event(self) -> dict[tuple[str, int, int, str | None], list[EventReference]]:
        """Group references by their canonical source-event identity."""
        groups: dict[tuple[str, int, int, str | None], list[EventReference]] = {}
        for reference in self.references:
            groups.setdefault(reference.source_event_key(), []).append(reference)
        return groups

    def __iter__(self) -> Iterator[EventReference]:
        return iter(self.references)

    def __len__(self) -> int:
        return len(self.references)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the index to a JSON compatible dictionary."""
        return {
            "index_id": self.index_id,
            "pagination": self.pagination,
            "references": [reference.to_dict() for reference in self.references],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EventIndex:
        """Parse an index from a JSON compatible dictionary."""
        return cls(
            index_id=str(data["index_id"]),
            pagination=dict(data.get("pagination") or {}),
            references=[EventReference.from_dict(item) for item in data.get("references", [])],
        )

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        """Serialize the index as JSON text."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    def write_json(self, path: str | Path) -> None:
        """Write the index as a UTF-8 JSON file."""
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_json(cls, text: str) -> EventIndex:
        """Parse an index from JSON text."""
        return cls.from_dict(json.loads(text))

    @classmethod
    def load_json(cls, path: str | Path) -> EventIndex:
        """Load an index from a UTF-8 JSON file."""
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


def describe_buffer(session_id: str, buffer_index: int, buffer: Buffer) -> BufferCoordinate:
    """Build the stable BufferCoordinate for a parsed ETL buffer."""
    header = buffer.header
    return BufferCoordinate(
        session_id=session_id,
        buffer_index=buffer_index,
        offset=buffer.offset,
        data_offset=buffer.data_offset,
        buffer_size=int(header.BufferSize),
        filled_bytes=int(header.FilledBytes),
        digest=sha256_hex(buffer.data),
    )


def compute_session_fingerprint(coordinates: Sequence[BufferCoordinate]) -> str:
    """Fingerprint a session from its ordered buffer coordinates."""
    payload = json.dumps([coordinate.to_dict() for coordinate in coordinates], sort_keys=True, ensure_ascii=False)
    return sha256_hex(payload.encode("utf-8"))


class CollectionSession:
    """An original collection package: one session and its raw ETL buffers."""

    def __init__(
        self,
        session_id: str,
        buffers: Sequence[Buffer],
        *,
        etl: ETL | None = None,
        fingerprint: str | None = None,
    ) -> None:
        self.session_id = session_id
        self.etl = etl
        self.buffers: list[Buffer] = list(buffers)
        self.coordinates: list[BufferCoordinate] = [
            describe_buffer(session_id, index, buffer) for index, buffer in enumerate(self.buffers)
        ]
        self.fingerprint = fingerprint or compute_session_fingerprint(self.coordinates)

    @classmethod
    def from_etl(cls, etl: ETL, session_id: str | None = None, *, max_buffers: int | None = None) -> CollectionSession:
        """Open the readable buffers of a parsed ETL instance.

        Truncated evaluation fixtures may only contain the first buffer; buffer
        enumeration stops at the first unreadable buffer instead of guessing.
        """
        buffer_count = etl.logfile_header.buffers_written
        if max_buffers is not None:
            buffer_count = min(buffer_count, max_buffers)

        buffers: list[Buffer] = []
        for index in range(buffer_count):
            try:
                buffer = etl.buffer(index)
                _ = buffer.header.BufferSize
                _ = len(buffer.data)
            except (EOFError, OSError, InvalidBufferError, InvalidHeaderError, NoMoreEventsError):
                break
            buffers.append(buffer)

        if not buffers:
            raise InvalidBufferError(f"no readable buffers in ETL session {session_id or '<unknown>'}")

        resolved_id = session_id or (
            f"etl:{etl.logfile_header.start_time:x}:ptr{etl.pointer_size}:n{etl.logfile_header.buffers_written}"
        )
        return cls(resolved_id, buffers, etl=etl)

    @classmethod
    def from_buffer(cls, session_id: str, buffer: Buffer, *, etl: ETL | None = None) -> CollectionSession:
        """Create a session from a single raw buffer."""
        return cls(session_id, [buffer], etl=etl)

    def buffer_for(self, buffer_index: int) -> Buffer | None:
        """Return the live buffer for an index, or None if absent."""
        if 0 <= buffer_index < len(self.buffers):
            return self.buffers[buffer_index]
        return None

    def coordinate_for(self, buffer_index: int) -> BufferCoordinate | None:
        """Return the stored coordinate for a buffer index, or None."""
        if 0 <= buffer_index < len(self.coordinates):
            return self.coordinates[buffer_index]
        return None


def iter_buffer_records(buffer: Buffer) -> Iterator[tuple[int, EventRecord]]:
    """Yield (start_offset, record) pairs using native aligned pagination."""
    start = 0
    data_length = len(buffer.data)
    while start < data_length:
        try:
            record = buffer.read_record(start)
        except (NoMoreEventsError, EOFError, OSError, InvalidHeaderError):
            break
        yield start, record
        start += record.aligned_size


def canonical_record_starts(buffer: Buffer) -> list[int]:
    """Return all actual record boundaries in a buffer under native pagination."""
    return [start for start, _record in iter_buffer_records(buffer)]


def pagination_map(buffer: Buffer, method: OffsetMethod) -> list[tuple[int, int]]:
    """Map each canonical record to its coordinate under a pagination method.

    Returns (source_coordinate, actual_start) pairs.  For RAW_SIZE_WALK the
    source coordinate is the cumulative raw record size, which can land in the
    alignment padding before the next record; the actual start is the native
    aligned boundary.
    """
    mapping: list[tuple[int, int]] = []
    raw_offset = 0
    for actual_start, record in iter_buffer_records(buffer):
        source_coordinate = raw_offset if method == OffsetMethod.RAW_SIZE_WALK else actual_start
        mapping.append((source_coordinate, actual_start))
        raw_offset += int(record.header.size)
    return mapping


def reconcile_coordinate(buffer: Buffer, coordinate: int, method: OffsetMethod | str) -> int | None:
    """Reconcile an export/index coordinate to the verified actual start.

    Returns None when the coordinate cannot be mapped to a real record
    boundary.  This never scans neighboring offsets; the mapping is derived
    from the buffer own record chain.
    """
    offset_method = OffsetMethod(method)
    canonical_starts = canonical_record_starts(buffer)
    if offset_method == OffsetMethod.EXPLICIT_OFFSET:
        return coordinate if coordinate in canonical_starts else None

    for source_coordinate, actual_start in pagination_map(buffer, offset_method):
        if source_coordinate == coordinate:
            return actual_start
    if coordinate in canonical_starts:
        return coordinate
    return None


def build_reference(
    *,
    session: CollectionSession,
    buffer_index: int,
    record_start: int,
    offset_method: OffsetMethod = OffsetMethod.ETL_ALIGNED_WALK,
    reference_id: str | None = None,
    calculation: dict[str, Any] | None = None,
) -> EventReference:
    """Build a verified EventReference for one record in a session."""
    coordinate = session.coordinate_for(buffer_index)
    buffer = session.buffer_for(buffer_index)
    if coordinate is None or buffer is None:
        raise ValueError(f"buffer index {buffer_index} is not part of session {session.session_id!r}")

    record = buffer.read_record(record_start)
    header_size = int(record.header.size)
    if record_start + header_size > len(buffer.data):
        raise ValueError("record size exceeds buffer data")

    record_digest = sha256_hex(buffer.data[record_start : record_start + header_size])
    calculation_data: dict[str, Any] = {"base": "buffer_data", "alignment": 8}
    if calculation:
        calculation_data.update(calculation)

    if offset_method == OffsetMethod.RAW_SIZE_WALK and "source_coordinate" not in calculation_data:
        for source_coordinate, actual_start in pagination_map(buffer, OffsetMethod.RAW_SIZE_WALK):
            if actual_start == record_start:
                calculation_data["source_coordinate"] = source_coordinate
                break

    return EventReference(
        session_id=session.session_id,
        buffer=coordinate,
        record_start=record_start,
        offset_method=offset_method,
        reference_id=reference_id,
        record_size=header_size,
        record_digest=record_digest,
        calculation=calculation_data,
    )


def build_index_from_session(
    session: CollectionSession,
    index_id: str,
    *,
    method: OffsetMethod = OffsetMethod.ETL_ALIGNED_WALK,
    buffer_indexes: Iterable[int] | None = None,
    pagination: dict[str, Any] | None = None,
) -> EventIndex:
    """Derive an EventIndex from every record of a collection session.

    Use method=RAW_SIZE_WALK to emulate an export tool that redid pagination
    with unaligned cumulative sizes; the persisted references still store the
    reconciled actual record start together with the calculation provenance.
    """
    index = EventIndex(index_id=index_id, pagination=pagination or {"method": method.value})
    selected = list(range(len(session.buffers))) if buffer_indexes is None else list(buffer_indexes)
    sequence = 0
    for buffer_index in selected:
        buffer = session.buffer_for(buffer_index)
        if buffer is None:
            continue
        for record_start, _record in iter_buffer_records(buffer):
            sequence += 1
            reference = build_reference(
                session=session,
                buffer_index=buffer_index,
                record_start=record_start,
                offset_method=method,
                reference_id=f"{index_id}:b{buffer_index}:r{sequence}",
            )
            index.add(reference)
    return index


@dataclass(slots=True)
class Resolution:
    """The result of resolving one EventReference."""

    reference: EventReference
    status: ReportStatus
    reason: UnlocatedReason | None = None
    detail: str | None = None
    session_id: str | None = None
    buffer_index: int | None = None
    verified_start: int | None = None
    record_digest: str | None = None
    record_size: int | None = None
    record: EventRecord | None = field(default=None, repr=False, compare=False)
    session: CollectionSession | None = field(default=None, repr=False, compare=False)

    @property
    def located(self) -> bool:
        """Whether the reference returned to an original record."""
        return self.status == ReportStatus.LOCATED

    def event_key(self) -> tuple[str | None, int | None, int | None, str | None]:
        """Canonical identity of the resolved original event."""
        return (self.session_id, self.buffer_index, self.verified_start, self.record_digest)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the resolution without live parser objects for a report."""
        start = self.verified_start if self.verified_start is not None else self.reference.record_start
        return {
            "reference_id": self.reference.reference_id,
            "source_index": self.reference.source_index,
            "status": self.status.value,
            "status_label": self.status.label_zh,
            "session_id": self.session_id if self.session_id is not None else self.reference.session_id,
            "buffer_index": self.buffer_index if self.buffer_index is not None else self.reference.buffer.buffer_index,
            "record_start": start,
            "absolute_record_offset": self.reference.buffer.data_offset + start,
            "offset_method": self.reference.offset_method.value,
            "offset_method_label": self.reference.offset_method.label_zh,
            "record_size": self.record_size if self.record_size is not None else self.reference.record_size,
            "record_digest": self.record_digest or self.reference.record_digest,
            "calculation": self.reference.calculation,
            "reason": self.reason.value if self.reason is not None else None,
            "reason_label": UNLOCATED_REASON_LABELS_ZH[self.reason] if self.reason is not None else None,
            "detail": self.detail,
        }


class ReferenceLocator:
    """Resolve offline references against registered original sessions.

    The locator performs strict identity and content verification.  It has no
    fallback that scans adjacent offsets or other sessions, so a substituted
    same-offset buffer can never be claimed as the referenced event.
    """

    def __init__(self, sessions: Iterable[CollectionSession] = ()) -> None:
        self._sessions: dict[str, CollectionSession] = {}
        for session in sessions:
            self.register(session)

    def register(self, session: CollectionSession) -> None:
        """Register an original collection session by its session id."""
        self._sessions[session.session_id] = session

    def session_ids(self) -> list[str]:
        """Return the ids of all registered sessions."""
        return sorted(self._sessions)

    def resolve(self, reference: EventReference) -> Resolution:
        """Resolve a single reference, always returning a Resolution."""
        session = self._sessions.get(reference.session_id)
        if session is None:
            return self._unlocated(
                reference,
                UnlocatedReason.SESSION_NOT_REGISTERED,
                f"no original collection session registered for {reference.session_id!r}; "
                "an offset match in another session must not be claimed",
            )

        coordinate = reference.buffer
        live_coordinate = session.coordinate_for(coordinate.buffer_index)
        buffer = session.buffer_for(coordinate.buffer_index)
        if live_coordinate is None or buffer is None:
            return self._unlocated(
                reference,
                UnlocatedReason.BUFFER_NOT_FOUND,
                f"buffer index {coordinate.buffer_index} is not present in session {session.session_id!r}",
            )

        for field_name in ("offset", "data_offset", "buffer_size", "filled_bytes"):
            expected = getattr(coordinate, field_name)
            actual = getattr(live_coordinate, field_name)
            if expected != actual:
                return self._unlocated(
                    reference,
                    UnlocatedReason.BUFFER_IDENTITY_MISMATCH,
                    f"buffer {field_name} mismatch: reference={expected} actual={actual}",
                )

        if coordinate.digest and live_coordinate.digest and coordinate.digest != live_coordinate.digest:
            return self._unlocated(
                reference,
                UnlocatedReason.BUFFER_IDENTITY_MISMATCH,
                "buffer coordinates match but the raw buffer digest differs; "
                "refusing to accept a same-offset buffer from another session",
            )

        data = buffer.data
        start = reference.record_start
        if start < 0 or start >= len(data):
            return self._unlocated(
                reference,
                UnlocatedReason.RECORD_START_OUT_OF_RANGE,
                f"record start {start} outside buffer data of length {len(data)}",
            )

        canonical_starts = canonical_record_starts(buffer)
        if start not in canonical_starts:
            return self._unlocated(
                reference,
                UnlocatedReason.RECORD_NOT_ON_CANONICAL_BOUNDARY,
                f"offset {start} is not a native ETL record boundary; canonical starts={canonical_starts}",
            )

        try:
            record = buffer.read_record(start)
        except (NoMoreEventsError, EOFError, OSError, InvalidHeaderError) as exc:
            return self._unlocated(
                reference,
                UnlocatedReason.RECORD_HEADER_INVALID,
                f"{type(exc).__name__}: {exc}",
            )

        header_size = int(record.header.size)
        if header_size <= 0 or start + header_size > len(data):
            return self._unlocated(
                reference,
                UnlocatedReason.RECORD_HEADER_INVALID,
                f"record header size {header_size} is invalid at start {start}",
            )

        record_digest = sha256_hex(data[start : start + header_size])
        if reference.record_digest and reference.record_digest != record_digest:
            return self._unlocated(
                reference,
                UnlocatedReason.RECORD_DIGEST_MISMATCH,
                f"record digest mismatch: reference={reference.record_digest[:16]} actual={record_digest[:16]}",
            )

        source_coordinate = reference.calculation.get("source_coordinate")
        if source_coordinate is not None and reference.offset_method in (
            OffsetMethod.RAW_SIZE_WALK,
            OffsetMethod.ETL_ALIGNED_WALK,
        ):
            reconciled = reconcile_coordinate(buffer, int(source_coordinate), reference.offset_method)
            if reconciled != start:
                return self._unlocated(
                    reference,
                    UnlocatedReason.OFFSET_METHOD_MISMATCH,
                    f"{reference.offset_method.value} maps source coordinate {source_coordinate} "
                    f"to {reconciled}, but the reference start is {start}",
                )

        return Resolution(
            reference=reference,
            status=ReportStatus.LOCATED,
            session_id=session.session_id,
            buffer_index=coordinate.buffer_index,
            verified_start=start,
            record_digest=record_digest,
            record_size=header_size,
            record=record,
            session=session,
        )

    def resolve_index(self, index: EventIndex) -> list[Resolution]:
        """Resolve every reference in one index."""
        return [self.resolve(reference) for reference in index]

    def build_report(self, indexes: Iterable[EventIndex], *, title: str = DEFAULT_REPORT_TITLE) -> PreservationReport:
        """Resolve several indexes and build the preservation report."""
        index_list = list(indexes)
        resolutions: list[Resolution] = []
        for index in index_list:
            resolutions.extend(self.resolve_index(index))
        return PreservationReport.build(resolutions, index_ids=[index.index_id for index in index_list], title=title)

    @staticmethod
    def _unlocated(
        reference: EventReference,
        reason: UnlocatedReason,
        detail: str,
    ) -> Resolution:
        return Resolution(
            reference=reference,
            status=ReportStatus.UNLOCATED,
            reason=reason,
            detail=detail,
            session_id=reference.session_id,
            buffer_index=reference.buffer.buffer_index,
            verified_start=None,
        )


@dataclass(slots=True)
class PreservationReport:
    """The preservation report over resolved offline references.

    Every reference produces an entry, including unlocated ones; the report
    never silently drops a reference that could not be relocated.
    """

    resolutions: list[Resolution]
    index_ids: list[str] = field(default_factory=list)
    title: str = DEFAULT_REPORT_TITLE
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    @classmethod
    def build(
        cls,
        resolutions: Iterable[Resolution],
        *,
        index_ids: Iterable[str] | None = None,
        title: str = DEFAULT_REPORT_TITLE,
    ) -> PreservationReport:
        """Build a report from resolution results."""
        return cls(
            resolutions=list(resolutions),
            index_ids=list(index_ids or []),
            title=title,
        )

    @property
    def located(self) -> list[Resolution]:
        """All successfully located resolutions."""
        return [resolution for resolution in self.resolutions if resolution.located]

    @property
    def unlocated(self) -> list[Resolution]:
        """All resolutions that remain 未定位."""
        return [resolution for resolution in self.resolutions if not resolution.located]

    @property
    def summary(self) -> dict[str, int]:
        """Count entries by status."""
        return {
            "total": len(self.resolutions),
            "located": len(self.located),
            "unlocated": len(self.unlocated),
        }

    def entries(self) -> list[dict[str, Any]]:
        """Return all report entries as serializable dictionaries."""
        return [resolution.to_dict() for resolution in self.resolutions]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full report to a JSON compatible dictionary."""
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "indexes": self.index_ids,
            "summary": self.summary,
            "entries": self.entries(),
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        """Serialize the report as JSON text."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    def write_json(self, path: str | Path) -> None:
        """Write the report as a UTF-8 JSON file."""
        Path(path).write_text(self.to_json(), encoding="utf-8")

    def render_text(self) -> str:
        """Render a human readable Chinese preservation report."""
        summary = self.summary
        lines = [
            self.title,
            f"生成时间: {self.generated_at}",
            f"派生索引: {', '.join(self.index_ids) if self.index_ids else '(无)'}",
            f"汇总: 共 {summary['total']} 条；已定位 {summary['located']}；未定位 {summary['unlocated']}",
            "",
            f"已定位 {summary['located']} 条:",
        ]
        for resolution in self.located:
            entry = resolution.to_dict()
            lines.append(
                f"  [已定位] {entry['reference_id'] or '(无编号)'} "
                f"索引={entry['source_index'] or '(无)'} 会话={entry['session_id']} "
                f"缓冲区=#{entry['buffer_index']} 记录起点={entry['record_start']} "
                f"(文件偏移 {entry['absolute_record_offset']}) "
                f"计算方式={entry['offset_method_label']}({entry['offset_method']}) "
                f"摘要={str(entry['record_digest'])[:16]}"
            )

        lines.extend(
            [
                "",
                f"未定位 {summary['unlocated']} 条（保留未定位，不按相邻偏移或同偏移缓冲自动认领）:",
            ]
        )
        for resolution in self.unlocated:
            entry = resolution.to_dict()
            lines.append(
                f"  [未定位] {entry['reference_id'] or '(无编号)'} "
                f"索引={entry['source_index'] or '(无)'} 会话={entry['session_id']} "
                f"缓冲区=#{entry['buffer_index']} 引用起点={entry['record_start']} "
                f"原因={entry['reason_label']}({entry['reason']})"
            )
            if entry["detail"]:
                lines.append(f"      说明: {entry['detail']}")

        return "\n".join(lines)


def build_preservation_report(
    indexes: Iterable[EventIndex],
    sessions: Iterable[CollectionSession],
    *,
    title: str = DEFAULT_REPORT_TITLE,
) -> PreservationReport:
    """Register sessions, resolve indexes and return the preservation report."""
    return ReferenceLocator(sessions).build_report(indexes, title=title)


__all__ = [
    "DEFAULT_REPORT_TITLE",
    "BufferCoordinate",
    "CollectionSession",
    "EventIndex",
    "EventReference",
    "OfflineEventReference",
    "OffsetMethod",
    "PreservationReport",
    "ReferenceLocator",
    "ReportStatus",
    "Resolution",
    "UnlocatedReason",
    "aligned_record_size",
    "build_index_from_session",
    "build_preservation_report",
    "build_reference",
    "canonical_record_starts",
    "compute_session_fingerprint",
    "describe_buffer",
    "iter_buffer_records",
    "pagination_map",
    "reconcile_coordinate",
    "sha256_hex",
]
