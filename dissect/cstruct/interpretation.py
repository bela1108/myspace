from __future__ import annotations

import io
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.cstruct.types.base import _is_buffer_type, normalize_endianness
from dissect.cstruct.types.structure import Field, Union

if TYPE_CHECKING:
    from dissect.cstruct.cstruct import AllowedEndianness, Endianness


class InterpretationStatus(str, Enum):
    """Result of interpreting a union with external marker evidence."""

    RESOLVED = "resolved"
    PENDING = "pending"


@dataclass(frozen=True, slots=True)
class ByteRange:
    """A half-open byte range relative to the start of the interpreted union."""

    start: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.start

    def as_tuple(self) -> tuple[int, int]:
        return self.start, self.end


@dataclass(frozen=True, slots=True)
class MarkerEvidence:
    """Evidence read from outside the union, such as a separate marker page."""

    source: str
    offset: int
    value: Any
    read_range: ByteRange | None = None


@dataclass(frozen=True, slots=True)
class UnionCandidate:
    """A possible interpretation of a union and the bytes that interpretation covers."""

    name: str
    type: type
    byte_range: ByteRange


@dataclass(frozen=True, slots=True)
class UnionInterpretation:
    """A resolved union value or a pending set of candidate interpretations."""

    status: InterpretationStatus
    union_type: type[Union]
    candidates: tuple[UnionCandidate, ...]
    read_range: ByteRange
    evidence: MarkerEvidence | None = None
    selected: str | None = None
    value: Union | None = None

    @property
    def is_pending(self) -> bool:
        return self.status is InterpretationStatus.PENDING

    @property
    def selected_candidate(self) -> UnionCandidate | None:
        if self.selected is None:
            return None
        return next(candidate for candidate in self.candidates if candidate.name == self.selected)


def interpret_union(
    union_type: type[Union],
    source: BinaryIO | bytes | bytearray | memoryview,
    *,
    marker: Any | None = None,
    marker_map: dict[Any, str] | None = None,
    marker_source: str = "external marker",
    marker_offset: int = 0,
    endian: AllowedEndianness | None = None,
) -> UnionInterpretation:
    """Interpret a static union using evidence stored outside its bytes.

    A known marker returns the regular cstruct union object. An unknown or missing marker returns a pending result
    containing every candidate and the byte range each candidate covers.
    """
    if not isinstance(union_type, type) or not issubclass(union_type, Union):
        raise TypeError(f"Expected a union type, got {type(union_type).__name__}")
    if union_type.__dynamic__:
        raise TypeError("Interpreting dynamic unions is not supported")

    read_endian: Endianness = normalize_endianness(endian) if endian is not None else union_type.__cs__.endian
    candidates = tuple(_candidate(field) for field in union_type.__fields__)
    minimum_range = ByteRange(
        min(candidate.byte_range.start for candidate in candidates),
        max(candidate.byte_range.end for candidate in candidates),
    )

    evidence = _evidence(marker, marker_source, marker_offset)
    selected = _select_candidate(union_type, marker, marker_map)
    stream, relative_start = _stream(source)

    if selected is None:
        payload = _read_range(stream, relative_start, minimum_range)
        return UnionInterpretation(
            status=InterpretationStatus.PENDING,
            union_type=union_type,
            candidates=candidates,
            read_range=ByteRange(0, len(payload)),
            evidence=evidence,
        )

    payload = _read_range(stream, relative_start, ByteRange(0, len(union_type)))
    value = union_type._read(io.BytesIO(payload), endian=read_endian)
    return UnionInterpretation(
        status=InterpretationStatus.RESOLVED,
        union_type=union_type,
        candidates=candidates,
        read_range=ByteRange(0, len(union_type)),
        evidence=evidence,
        selected=selected,
        value=value,
    )


def _candidate(field: Field) -> UnionCandidate:
    start = field.offset or 0
    return UnionCandidate(
        name=field._name,
        type=field.type,
        byte_range=ByteRange(start, start + len(field.type)),
    )


def _evidence(marker: Any | None, source: str, offset: int) -> MarkerEvidence | None:
    if isinstance(marker, MarkerEvidence):
        return marker
    if marker is None:
        return None
    return MarkerEvidence(source=source, offset=offset, value=marker)


def _select_candidate(
    union_type: type[Union], marker: Any | None, marker_map: dict[Any, str] | None
) -> str | None:
    if isinstance(marker, MarkerEvidence):
        marker = marker.value
    if marker is None:
        return None

    if marker_map is None:
        field_name = marker if isinstance(marker, str) else None
    else:
        field_name = marker_map.get(marker)
        if field_name is None and hasattr(marker, "value"):
            field_name = marker_map.get(marker.value)

    if field_name is None or field_name not in union_type.__lookup__:
        return None
    return union_type.__lookup__[field_name]._name


def _stream(source: BinaryIO | bytes | bytearray | memoryview) -> tuple[BinaryIO, int]:
    if _is_buffer_type(source):
        return io.BytesIO(bytes(source)), 0
    if not hasattr(source, "read"):
        raise TypeError("Invalid object type")

    try:
        start = source.tell()
    except (AttributeError, OSError):
        start = 0
    return source, start


def _read_range(stream: BinaryIO, start: int, byte_range: ByteRange) -> bytes:
    if getattr(stream, "seekable", lambda: False)():
        stream.seek(start + byte_range.start)
    elif byte_range.start != 0:
        raise TypeError("Cannot seek to a union candidate in a non-seekable stream")

    payload = stream.read(byte_range.size)
    if len(payload) != byte_range.size:
        raise EOFError(f"Read {len(payload)} bytes, but expected {byte_range.size}")
    return payload
