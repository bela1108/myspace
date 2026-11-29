from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Any

from dissect.cstruct.bitbuffer import BitBuffer
from dissect.cstruct.compiler import compile_structure
from dissect.cstruct.expression import Expression
from dissect.cstruct.lexer import TokenType
from dissect.cstruct.types.structure import Field, Structure, StructureMetaType, UnionMetaType


@dataclass(frozen=True)
class ReadRecord:
    """A single read request made while parsing a structure."""

    index: int
    offset: int
    requested: int
    received: int

    @property
    def missing(self) -> int:
        return max(0, self.requested - self.received)


@dataclass(frozen=True)
class DynamicDependency:
    """The location and current value of a dynamic-size dependency."""

    field_name: str
    offset: int | None
    value: Any
    expression: str


@dataclass(frozen=True)
class FieldEvidence:
    """Byte and value evidence for one top-level field."""

    name: str
    offset: int | None
    requested_size: int | None
    available_size: int
    value: Any
    complete: bool
    dynamic_dependencies: tuple[DynamicDependency, ...] = ()

    @property
    def missing(self) -> int | None:
        if self.requested_size is None:
            return None
        return max(0, self.requested_size - self.available_size)


@dataclass(frozen=True)
class PathEvidence:
    """Observed behavior of the interpreted or compiled read path."""

    name: str
    compiled: bool
    supported: bool
    read_records: tuple[ReadRecord, ...]
    fields: tuple[FieldEvidence, ...]
    parsed_value: Any
    error: Exception | None

    @property
    def complete(self) -> bool:
        return self.error is None and all(field_.complete for field_ in self.fields)


@dataclass(frozen=True)
class ByteEvidence:
    """Comparison of the actual byte requirements of both structure read paths."""

    structure: type[Structure]
    available_bytes: int
    interpreted: PathEvidence
    compiled: PathEvidence

    @property
    def support_differences(self) -> tuple[str, ...]:
        if self.interpreted.supported == self.compiled.supported:
            return ()
        return (
            f"{self.structure.__name__}: interpreted={self.interpreted.supported}, "
            f"compiled={self.compiled.supported}",
        )

    @property
    def read_differences(self) -> tuple[tuple[str, tuple[ReadRecord, ...]], ...]:
        interpreted = tuple(self.interpreted.read_records)
        compiled = tuple(self.compiled.read_records)
        if interpreted == compiled:
            return ()
        return (("interpreted", interpreted), ("compiled", compiled))


class _RecordingStream:
    def __init__(self, data: bytes):
        self._stream = io.BytesIO(data)
        self.records: list[ReadRecord] = []

    def read(self, size: int = -1) -> bytes:
        offset = self._stream.tell()
        data = self._stream.read(size)
        self.records.append(ReadRecord(len(self.records), offset, size, len(data)))
        return data

    def tell(self) -> int:
        return self._stream.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._stream.seek(offset, whence)

    def seekable(self) -> bool:
        return True


def _dependency_evidence(
    structure: type[Structure], field: Field, values: dict[str, Any]
) -> tuple[DynamicDependency, ...]:
    num_entries = getattr(field.type, "__num_entries__", None)
    if not isinstance(num_entries, Expression):
        return ()

    result = []
    for token in num_entries._tokens:
        if token.type is TokenType.IDENTIFIER and token.value in structure.__members__:
            dependency = structure.__members__[token.value]
            result.append(
                DynamicDependency(
                    field_name=token.value,
                    offset=dependency.offset,
                    value=values.get(token.value),
                    expression=num_entries.expression,
                )
            )
    return tuple(result)


def _expected_size(field: Field, values: dict[str, Any]) -> int | None:
    if field.bits:
        return None

    num_entries = getattr(field.type, "__num_entries__", None)
    if isinstance(num_entries, Expression):
        element_size = field.type.__type__.__size__
        if element_size is None:
            return None
        try:
            count = num_entries.evaluate(field.type.__cs__, values)
        except Exception:
            return None
        return max(0, int(count)) * element_size

    if not field.type.__dynamic__:
        return len(field.type)

    return None


def _interpreted_read(
    structure: type[Structure], stream: _RecordingStream, endian: str
) -> tuple[dict[str, Any], list[FieldEvidence], Exception | None]:
    values: dict[str, Any] = {}
    evidence: list[FieldEvidence] = []
    start = stream.tell()
    bit_buffer = None

    try:
        for field in structure.__fields__:
            field_start = stream.tell()
            if field.offset is not None and field_start != start + field.offset:
                stream.seek(start + field.offset)
                field_start = stream.tell()

            if structure.__align__ and field.offset is None:
                stream.seek(stream.tell() + (-stream.tell() & (field.alignment - 1)))
                field_start = stream.tell()

            if field.bits:
                if bit_buffer is None:
                    bit_buffer = BitBuffer(stream, endian=endian)
                bit_type = getattr(field.type, "__type__", field.type)
                value = bit_buffer.read(bit_type, field.bits)
                if bit_type is not field.type:
                    value = field.type(value)
                field_end = stream.tell()
            else:
                if bit_buffer is not None:
                    bit_buffer.reset()
                    bit_buffer = None
                value = field.type._read(stream, context=values, endian=endian)
                field_end = stream.tell()

            values[field._name] = value
            actual_size = field_end - field_start
            evidence.append(
                FieldEvidence(
                    name=field._name,
                    offset=field_start - start,
                    requested_size=_expected_size(field, values) or actual_size,
                    available_size=actual_size,
                    value=value,
                    complete=True,
                    dynamic_dependencies=_dependency_evidence(structure, field, values),
                )
            )

        if bit_buffer is not None:
            bit_buffer.reset()
        if structure.__align__:
            stream.seek(-stream.tell() & (structure.__alignment__ - 1), io.SEEK_CUR)
        return values, evidence, None
    except Exception as e:
        current = structure.__fields__[len(evidence)]
        field_start = start + (current.offset or 0)
        field_end = stream.tell()
        requested_size = _expected_size(current, values)
        evidence.append(
            FieldEvidence(
                name=current._name,
                offset=current.offset,
                requested_size=requested_size,
                available_size=max(0, field_end - field_start),
                value=None,
                complete=False,
                dynamic_dependencies=_dependency_evidence(structure, current, values),
            )
        )
        return values, evidence, e


def _covered_size(records: tuple[ReadRecord, ...], start: int, end: int | None) -> int:
    intervals = []
    for record in records:
        covered_end = record.offset + record.received
        interval_start = max(start, record.offset)
        interval_end = covered_end if end is None else min(end, covered_end)
        if interval_end > interval_start:
            intervals.append((interval_start, interval_end))

    if not intervals:
        return 0

    intervals.sort()
    merged_start, merged_end = intervals[0]
    covered = 0
    for interval_start, interval_end in intervals[1:]:
        if interval_start > merged_end:
            covered += merged_end - merged_start
            merged_start, merged_end = interval_start, interval_end
        else:
            merged_end = max(merged_end, interval_end)
    covered += merged_end - merged_start
    return covered


def _compiled_fields(
    structure: type[Structure],
    interpreted_fields: tuple[FieldEvidence, ...],
    records: tuple[ReadRecord, ...],
) -> tuple[FieldEvidence, ...]:
    result = []
    for interpreted in interpreted_fields:
        field = structure.__members__[interpreted.name]
        start = interpreted.offset or 0
        end = None if interpreted.requested_size is None else start + interpreted.requested_size
        available_size = _covered_size(records, start, end)
        complete = interpreted.requested_size is not None and available_size == interpreted.requested_size
        result.append(
            FieldEvidence(
                name=interpreted.name,
                offset=interpreted.offset,
                requested_size=interpreted.requested_size,
                available_size=available_size,
                value=interpreted.value if complete else None,
                complete=complete,
                dynamic_dependencies=interpreted.dynamic_dependencies,
            )
        )
    return tuple(result)


def _copy_structure(structure: type[Structure]) -> type[Structure]:
    copied = structure.__cs__.copy()
    candidates = [type_ for name, type_ in copied.types.items() if name == structure.__name__]
    if len(candidates) != 1:
        for type_ in copied.types.values():
            if isinstance(type_, StructureMetaType):
                target = _find_matching_structure(type_, structure)
                if target is not None:
                    return target
        raise TypeError(f"Cannot create isolated evidence reader for {structure.__name__}")
    return candidates[0]


def _find_matching_structure(candidate: type[Structure], original: type[Structure]) -> type[Structure] | None:
    if candidate.__name__ == original.__name__ and len(candidate.__fields__) == len(original.__fields__):
        return candidate

    for field in candidate.__fields__:
        if isinstance(field.type, StructureMetaType):
            matched = _find_matching_structure(field.type, original)
            if matched is not None:
                return matched
    return None


def _run_path(
    name: str,
    structure: type[Structure],
    data: bytes,
    endian: str,
    compiled: bool,
) -> PathEvidence:
    target = _copy_structure(structure)
    supported = True

    if compiled:
        compile_structure(target)
        target._read
        supported = target.__compiled__

    stream = _RecordingStream(data)
    if compiled and supported:
        try:
            parsed = target._read(stream, endian=endian)
            error = None
        except Exception as e:
            parsed = None
            error = e

        helper_stream = _RecordingStream(data)
        _, interpreted_fields, _ = _interpreted_read(target, helper_stream, endian)
        fields = _compiled_fields(target, tuple(interpreted_fields), tuple(stream.records))
    else:
        values, fields, error = _interpreted_read(target, stream, endian)
        parsed = None if error else target(**values)

    return PathEvidence(
        name=name,
        compiled=compiled and supported,
        supported=supported,
        read_records=tuple(stream.records),
        fields=tuple(fields),
        parsed_value=parsed,
        error=error,
    )


def byte_requirements(structure: type[Structure], data: bytes) -> ByteEvidence:
    """Compare interpreted and compiled byte requirements without modifying the input bytes."""
    if not isinstance(structure, StructureMetaType):
        raise TypeError("byte_requirements() expects a cstruct Structure type")
    if isinstance(structure, UnionMetaType):
        raise TypeError("byte_requirements() currently supports structures, not unions")
    if not isinstance(data, bytes):
        raise TypeError("byte_requirements() expects bytes evidence")

    interpreted = _run_path("interpreted", structure, data, structure.__cs__.endian, compiled=False)
    compiled = _run_path("compiled", structure, data, structure.__cs__.endian, compiled=True)
    return ByteEvidence(
        structure=structure,
        available_bytes=len(data),
        interpreted=interpreted,
        compiled=compiled,
    )
