from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum as _StdEnum
from typing import TYPE_CHECKING, Any

from dissect.cstruct.cstruct import cstruct
from dissect.cstruct.types import BaseArray, Enum, Flag, Pointer, Structure, Union
from dissect.cstruct.types.enum import EnumMetaType
from dissect.cstruct.types.structure import UnionProxy

if TYPE_CHECKING:
    from collections.abc import Collection

    from dissect.cstruct.cstruct import AllowedEndianness
    from dissect.cstruct.types import BaseType


class FieldStatus(str, _StdEnum):
    """The outcome of comparing one field between two definitions."""

    UNCHANGED = "unchanged"
    MOVED = "moved"
    VALUE_CHANGED = "value_changed"
    INTERPRETATION_SUPPLEMENT = "interpretation_supplement"
    INTERPRETATION_CHANGED = "interpretation_changed"
    ADDED = "added"
    REMOVED = "removed"

    def __str__(self) -> str:
        return self.value


@dataclass
class Interpretation:
    """How one definition version interpreted a field at a byte position."""

    source: str
    definition_sha256: str
    offset: int | None
    size: int | None
    type: str
    value: Any
    raw: str | None
    kind: str
    display: str
    interpretation: str | None
    known: bool
    reason: str | None = None
    previous_unknown_reason: str | None = None

    @property
    def unknown(self) -> bool:
        return not self.known

    @property
    def byte_offset(self) -> int | None:
        return self.offset

    @property
    def byte_size(self) -> int | None:
        return self.size

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "definition_sha256": self.definition_sha256,
            "offset": self.offset,
            "size": self.size,
            "byte_offset": self.offset,
            "byte_size": self.size,
            "type": self.type,
            "value": _jsonable(self.value),
            "raw": self.raw,
            "kind": self.kind,
            "display": self.display,
            "interpretation": self.interpretation,
            "known": self.known,
            "reason": self.reason,
            "previous_unknown_reason": self.previous_unknown_reason,
        }


@dataclass
class FieldComparison:
    """A field, with the old and new interpretation of the same bytes."""

    key: str
    status: FieldStatus
    old: Interpretation | None
    new: Interpretation | None
    old_approval: Any = None
    approval: Any = None
    approval_carried: bool = False
    original_unknown_reason: str | None = None

    @property
    def name(self) -> str:
        return self.key

    @property
    def byte_offset(self) -> int | None:
        return self.offset

    @property
    def byte_size(self) -> int | None:
        return self.size

    @property
    def offset(self) -> int | None:
        return self.new.offset if self.new is not None else self.old.offset if self.old is not None else None

    @property
    def size(self) -> int | None:
        return self.new.size if self.new is not None else self.old.size if self.old is not None else None

    @property
    def value(self) -> Any:
        interpretation = self.new or self.old
        return None if interpretation is None else interpretation.value

    @property
    def raw(self) -> str | None:
        interpretation = self.new or self.old
        return None if interpretation is None else interpretation.raw

    @property
    def old_offset(self) -> int | None:
        return None if self.old is None else self.old.offset

    @property
    def new_offset(self) -> int | None:
        return None if self.new is None else self.new.offset

    @property
    def old_size(self) -> int | None:
        return None if self.old is None else self.old.size

    @property
    def new_size(self) -> int | None:
        return None if self.new is None else self.new.size

    @property
    def old_value(self) -> Any:
        return None if self.old is None else self.old.value

    @property
    def new_value(self) -> Any:
        return None if self.new is None else self.new.value

    @property
    def old_interpretation(self) -> str | None:
        return None if self.old is None else self.old.interpretation

    @property
    def new_interpretation(self) -> str | None:
        return None if self.new is None else self.new.interpretation

    @property
    def old_known(self) -> bool | None:
        return None if self.old is None else self.old.known

    @property
    def new_known(self) -> bool | None:
        return None if self.new is None else self.new.known

    @property
    def provenance(self) -> list[Interpretation]:
        """Interpretations in chronological order, oldest first."""
        return [entry for entry in (self.old, self.new) if entry is not None]

    @property
    def trace(self) -> list[Interpretation]:
        """Interpretations in review order, newest first."""
        return list(reversed(self.provenance))

    @property
    def is_supplement(self) -> bool:
        return self.status == FieldStatus.INTERPRETATION_SUPPLEMENT

    @property
    def requires_review(self) -> bool:
        return self.status != FieldStatus.UNCHANGED or (self.old_approval is not None and not self.approval_carried)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.key,
            "status": self.status.value,
            "offset": self.offset,
            "size": self.size,
            "byte_offset": self.offset,
            "byte_size": self.size,
            "raw": self.raw,
            "value": _jsonable(self.value),
            "old_offset": None if self.old is None else self.old.offset,
            "new_offset": None if self.new is None else self.new.offset,
            "old_size": None if self.old is None else self.old.size,
            "new_size": None if self.new is None else self.new.size,
            "old_type": None if self.old is None else self.old.type,
            "new_type": None if self.new is None else self.new.type,
            "old_value": None if self.old is None else _jsonable(self.old.value),
            "new_value": None if self.new is None else _jsonable(self.new.value),
            "old_interpretation": None if self.old is None else self.old.interpretation,
            "new_interpretation": None if self.new is None else self.new.interpretation,
            "old_known": None if self.old is None else self.old.known,
            "new_known": None if self.new is None else self.new.known,
            "old_approval": _jsonable(self.old_approval),
            "approval": _jsonable(self.approval),
            "approval_carried": self.approval_carried,
            "requires_review": self.requires_review,
            "is_supplement": self.is_supplement,
            "original_unknown_reason": self.original_unknown_reason,
            "provenance": [entry.to_dict() for entry in self.provenance],
            "trace": [entry.to_dict() for entry in self.trace],
        }

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]


@dataclass
class ArchiveComparison:
    """A byte-preserving comparison of two definitions against the same raw record."""

    struct: str
    data: bytes
    old_source: str
    new_source: str
    old_definition: str
    new_definition: str
    old_definition_sha256: str
    new_definition_sha256: str
    fields: list[FieldComparison]

    @property
    def by_name(self) -> dict[str, FieldComparison]:
        return {field.key: field for field in self.fields}

    @property
    def summary(self) -> dict[str, int]:
        return dict(Counter(field.status.value for field in self.fields))

    @property
    def unknown_origins(self) -> list[dict[str, Any]]:
        """Latest interpretations that can be traced back to an earlier unknown value."""
        origins = []
        for field in self.fields:
            latest = field.new or field.old
            if latest is None or field.new is None or not latest.known or not field.original_unknown_reason:
                continue

            origins.append(
                {
                    "field": field.key,
                    "latest_source": latest.source,
                    "latest_interpretation": latest.interpretation,
                    "latest_value": _jsonable(latest.value),
                    "original_unknown_reason": field.original_unknown_reason,
                }
            )
        return origins

    def __getitem__(self, name: str) -> FieldComparison:
        for field in self.fields:
            if field.key == name:
                return field
        raise KeyError(name)

    def get(self, name: str, default: Any = None) -> FieldComparison | Any:
        try:
            return self[name]
        except KeyError:
            return default

    def trace(self, name: str | FieldComparison) -> list[Interpretation]:
        """Return the interpretation chain for a field, newest first."""
        return (self[name] if isinstance(name, str) else name).trace

    def explain(self, name: str | FieldComparison) -> dict[str, Any]:
        """Explain the latest interpretation and why an earlier version could not interpret it."""
        field = self[name] if isinstance(name, str) else name
        latest = field.new or field.old
        return {
            "field": field.key,
            "status": field.status.value,
            "latest": None if latest is None else latest.to_dict(),
            "original_unknown_reason": field.original_unknown_reason,
            "chain": [entry.to_dict() for entry in field.trace],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "struct": self.struct,
            "data": self.data.hex(),
            "data_size": len(self.data),
            "old": {
                "source": self.old_source,
                "definition": self.old_definition,
                "definition_sha256": self.old_definition_sha256,
            },
            "new": {
                "source": self.new_source,
                "definition": self.new_definition,
                "definition_sha256": self.new_definition_sha256,
            },
            "fields": [field.to_dict() for field in self.fields],
            "summary": self.summary,
            "unknown_origins": self.unknown_origins,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def render(self) -> str:
        """Render a compact text review report."""
        lines = [
            f"Archive comparison for {self.struct} ({len(self.data)} bytes)",
            f"old: {self.old_source} sha256={self.old_definition_sha256}",
            f"new: {self.new_source} sha256={self.new_definition_sha256}",
            f"{'status':<30} {'field':<28} {'offset':>10} {'raw':<18} {'old':<18} {'new':<18} approval",
        ]

        for field in self.fields:
            if field.old is not None and field.new is not None and field.old.offset != field.new.offset:
                offset = f"{field.old.offset}->{field.new.offset}"
            else:
                offset = "" if field.offset is None else str(field.offset)

            if field.approval_carried:
                approval = "carried"
            elif field.old_approval is not None:
                approval = "not carried"
            else:
                approval = "-"

            lines.append(
                f"{field.status.value:<30} {field.key:<28} {offset:>10} {field.raw or '-':<18} "
                f"{_render_interpretation(field.old):<18} {_render_interpretation(field.new):<18} {approval}"
            )

        if self.summary:
            lines.append("summary: " + ", ".join(f"{key}={value}" for key, value in sorted(self.summary.items())))

        return "\n".join(lines)


@dataclass
class _RawField:
    key: str
    offset: int | None
    size: int | None
    type_name: str
    value: Any
    raw: bytes | None
    kind: str
    display: str
    interpretation: str | None
    known: bool
    reason: str | None


def compare_archives(
    old_definition: str,
    new_definition: str,
    data: bytes | bytearray | memoryview | str,
    struct: str | tuple[str, str] | type[Structure] | None = None,
    *,
    struct_name: str | tuple[str, str] | type[Structure] | None = None,
    endian: AllowedEndianness = "<",
    compiled: bool = True,
    old_source: str = "old",
    new_source: str = "new",
    old_approvals: Mapping[str, Any] | Collection[str] | None = None,
    approvals: Mapping[str, Any] | Collection[str] | None = None,
) -> ArchiveComparison:
    """Compare two structure definitions against the same raw record without losing byte provenance.

    Both definitions are parsed independently. The returned report keeps the offset, size and raw bytes of every
    field, the numeric value, and the interpretation each definition version gave it. An enum value that was unknown
    in the old definition but has a member in the new definition only becomes an ``interpretation_supplement``; it is
    not promoted to a confirmed change. An approval supplied for an old field is only carried over when the field
    stayed at the exact same byte span and its comparison is unchanged.

    Args:
        old_definition: The older C-style structure definition.
        new_definition: The newer C-style structure definition.
        data: The raw record to parse with both definitions, as bytes or as a hexadecimal string.
        struct: Structure name to compare. Use a ``(old_name, new_name)`` tuple when the names differ. When omitted,
            a unique structure in each definition is used, or a unique name shared by both definitions.
        struct_name: Alias for ``struct``.
        endian: Endianness used to parse both definitions and the record.
        compiled: Compile the parsed structure types, like the ``compiled`` argument to :meth:`cstruct.load`.
        old_source: Label for the old definition in the report.
        new_source: Label for the new definition in the report.
        old_approvals: Approvals for fields in the old definition, keyed by field name or nested path. A collection
            of approved field names is also accepted.
        approvals: Alias for ``old_approvals``.

    Returns:
        An :class:`ArchiveComparison` with one :class:`FieldComparison` per matched, added or removed field.

    Raises:
        TypeError: If ``data`` is not bytes-like, or ``struct`` has an unsupported type.
        ValueError: If a structure can't be selected unambiguously, or a named structure doesn't exist.
    """
    if isinstance(data, str):
        data = bytes.fromhex(data)
    elif isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data)
    else:
        raise TypeError("data must be bytes, bytearray, memoryview or a hexadecimal string")

    if struct is not None and struct_name is not None:
        raise ValueError("pass either struct or struct_name, not both")
    if struct is None:
        struct = struct_name

    if isinstance(struct, type) and issubclass(struct, Structure):
        old_name: str | None = struct.__name__
        new_name: str | None = struct.__name__
    elif isinstance(struct, tuple):
        if len(struct) != 2:
            raise ValueError("struct tuple must contain (old_name, new_name)")
        old_name, new_name = struct
    elif isinstance(struct, str) or struct is None:
        old_name = new_name = struct
    else:
        raise TypeError("struct must be a name, an (old_name, new_name) tuple, a Structure type or None")

    old_candidates = _load_definition(old_definition, endian, compiled)
    new_candidates = _load_definition(new_definition, endian, compiled)

    old_type, new_type = _select_structures(old_candidates, new_candidates, old_name, new_name)

    old_obj = old_type(data)
    new_obj = new_type(data)

    old_fields = _collect_fields(old_obj, data)
    new_fields = _collect_fields(new_obj, data)

    old_digest = _digest(old_definition)
    new_digest = _digest(new_definition)
    old_approvals = old_approvals if old_approvals is not None else approvals

    fields = _compare_fields(
        old_fields,
        new_fields,
        old_source=old_source,
        new_source=new_source,
        old_digest=old_digest,
        new_digest=new_digest,
        approvals=old_approvals,
    )

    struct_name = new_type.__name__ or old_type.__name__
    return ArchiveComparison(
        struct=struct_name,
        data=data,
        old_source=old_source,
        new_source=new_source,
        old_definition=old_definition,
        new_definition=new_definition,
        old_definition_sha256=old_digest,
        new_definition_sha256=new_digest,
        fields=fields,
    )


archive_compare = compare_archives
compare_definitions = compare_archives


def _digest(definition: str) -> str:
    return hashlib.sha256(definition.encode()).hexdigest()


def _load_definition(definition: str, endian: AllowedEndianness, compiled: bool) -> dict[str, type[Structure]]:
    cs = cstruct(endian=endian)
    before = set(cs.types)
    cs.load(definition, compiled=compiled)

    candidates: dict[str, type[Structure]] = {}
    for name, type_ in cs.types.items():
        if name in before:
            continue
        if isinstance(type_, type) and issubclass(type_, Structure):
            candidates[name] = type_

    if not candidates:
        raise ValueError("definition does not contain a structure or union")

    return candidates


def _select_structures(
    old_candidates: dict[str, type[Structure]],
    new_candidates: dict[str, type[Structure]],
    old_name: str | None,
    new_name: str | None,
) -> tuple[type[Structure], type[Structure]]:
    if old_name is not None and new_name is not None:
        return _select_named(old_candidates, old_name, "old"), _select_named(new_candidates, new_name, "new")

    old_unique = _unique_types(old_candidates)
    new_unique = _unique_types(new_candidates)
    if len(old_unique) == 1 and len(new_unique) == 1:
        return old_unique[0], new_unique[0]

    old_roots = _root_types(old_candidates)
    new_roots = _root_types(new_candidates)
    if len(old_roots) == 1 and len(new_roots) == 1:
        return old_roots[0], new_roots[0]

    if old_name is None and new_name is None:
        common = sorted(set(old_candidates) & set(new_candidates))
        if len(common) == 1:
            name = common[0]
            return old_candidates[name], new_candidates[name]

    raise ValueError(
        "multiple structures found; pass struct=(old_name, new_name) or a shared struct name "
        f"(old: {sorted(old_candidates)}, new: {sorted(new_candidates)})"
    )


def _select_named(candidates: dict[str, type[Structure]], name: str, side: str) -> type[Structure]:
    try:
        return candidates[name]
    except KeyError:
        raise ValueError(f"{side} definition has no structure {name!r}") from None


def _unique_types(candidates: dict[str, type[Structure]]) -> list[type[Structure]]:
    return list(dict.fromkeys(candidates.values()))


def _root_types(candidates: dict[str, type[Structure]]) -> list[type[Structure]]:
    """Return structure types that no other candidate uses as a field type."""
    unique = _unique_types(candidates)
    referenced: set[type[Structure]] = set()
    for type_ in unique:
        for field in type_.__fields__:
            base = field.type
            while issubclass(base, (BaseArray, Pointer)):
                base = base.__type__
            if isinstance(base, type) and issubclass(base, Structure):
                referenced.add(base)

    return [type_ for type_ in unique if type_ not in referenced]


def _collect_fields(structure: Structure, data: bytes) -> list[_RawField]:
    fields: list[_RawField] = []
    _walk_structure(structure, data, 0, "", fields)
    return fields


def _walk_structure(structure: Structure, data: bytes, start: int | None, prefix: str, fields: list[_RawField]) -> None:
    cls = structure.__class__
    is_union = isinstance(structure, Union)
    sizes = structure.__sizes__

    offset = start
    bits_type = None
    bits_offset = None
    bits_remaining = 0

    for field in cls.__fields__:
        if field.offset is not None and start is not None:
            offset = start + field.offset
        elif is_union:
            offset = start
        elif cls.__align__ and offset is not None:
            offset += -offset & (field.alignment - 1)

        keep = cls.__lookup__[field._name] is field
        if keep:
            value = getattr(structure, field._name)
            size = sizes.get(field._name)
        else:
            value = None
            size = field.type.__size__

        if field.bits:
            field_type = field.type.__type__ if isinstance(field.type, EnumMetaType) else field.type
            if bits_remaining == 0 or field_type != bits_type:
                bits_type = field_type
                bits_offset = offset
                bits_remaining = field_type.__size__ * 8
                if offset is not None:
                    offset += field_type.__size__

            bits_remaining -= field.bits
            if keep:
                _emit_field(
                    fields,
                    f"{prefix}{field._name}",
                    field.type,
                    value,
                    bits_offset,
                    field_type.__size__,
                    data,
                )
            continue

        bits_type = None
        if keep:
            _walk_value(fields, prefix, field.name, field.type, value, offset, size, data)

        if offset is not None:
            offset = None if size is None else offset + size


def _walk_value(
    fields: list[_RawField],
    prefix: str,
    name: str | None,
    type_: type[BaseType],
    value: Any,
    offset: int | None,
    size: int | None,
    data: bytes,
) -> None:
    if issubclass(type_, BaseArray) and isinstance(value, list):
        element_type = type_.__type__
        element_size = element_type.__size__
        element_prefix = f"{prefix}{name}" if name is not None else prefix.rstrip(".")
        current = offset
        for i, element in enumerate(value):
            _walk_value(fields, element_prefix, f"[{i}]", element_type, element, current, element_size, data)
            if current is not None and element_size is not None:
                current += element_size
        return

    key = f"{prefix}{name}" if name is not None else prefix.rstrip(".")

    if isinstance(value, UnionProxy):
        value = value.__target__

    if isinstance(value, Structure):
        _walk_structure(value, data, offset, f"{key}." if key else "", fields)
        return

    _emit_field(fields, key, type_, value, offset, size, data)


def _emit_field(
    fields: list[_RawField],
    key: str,
    type_: type[BaseType],
    value: Any,
    offset: int | None,
    size: int | None,
    data: bytes,
) -> None:
    raw = None
    if offset is not None and size is not None:
        raw = data[offset : offset + size]

    kind, normalized, interpretation, known, reason = _describe_value(value, type_)
    fields.append(
        _RawField(
            key=key,
            offset=offset,
            size=size,
            type_name=type_.__name__,
            value=normalized,
            raw=raw,
            kind=kind,
            display=_display(kind, normalized, interpretation),
            interpretation=interpretation,
            known=known,
            reason=reason,
        )
    )


def _describe_value(value: Any, type_: type[BaseType]) -> tuple[str, Any, str | None, bool, str | None]:
    if isinstance(value, (Enum, Flag)):
        kind = "flag" if isinstance(value, Flag) else "enum"
        numeric = int(value)
        member = value.name
        if member is not None:
            return kind, numeric, member, True, None

        return (
            kind,
            numeric,
            None,
            False,
            f"unknown {kind} value {numeric}: no member in {type_.__name__}",
        )

    if isinstance(value, int):
        return "int", int(value), None, True, None

    if isinstance(value, float):
        return "float", float(value), None, True, None

    if isinstance(value, (bytes, bytearray, memoryview)):
        return "bytes", bytes(value).hex(), None, True, None

    if isinstance(value, str):
        return "str", value, None, True, None

    return type(value).__name__, value, None, True, None


def _display(kind: str, value: Any, interpretation: str | None) -> str:
    if kind in ("enum", "flag"):
        return interpretation or ""
    if isinstance(value, str):
        return value
    return str(value)


def _compare_fields(
    old_fields: list[_RawField],
    new_fields: list[_RawField],
    *,
    old_source: str,
    new_source: str,
    old_digest: str,
    new_digest: str,
    approvals: Mapping[str, Any] | Collection[str] | None,
) -> list[FieldComparison]:
    old_by_key = {field.key: field for field in old_fields}

    matched_old: set[str] = set()
    matched_new: set[str] = set()
    comparisons: list[FieldComparison] = []

    for new_field in new_fields:
        old_field = old_by_key.get(new_field.key)
        if old_field is None:
            continue

        matched_old.add(old_field.key)
        matched_new.add(new_field.key)
        comparisons.append(
            _compare_field(
                old_field,
                new_field,
                identity_matched=True,
                old_source=old_source,
                new_source=new_source,
                old_digest=old_digest,
                new_digest=new_digest,
                approvals=approvals,
            )
        )

    for new_field in new_fields:
        if new_field.key in matched_new:
            continue

        old_field = _find_same_span(old_fields, new_field, matched_old)
        if old_field is None:
            continue

        matched_old.add(old_field.key)
        matched_new.add(new_field.key)
        comparisons.append(
            _compare_field(
                old_field,
                new_field,
                identity_matched=False,
                old_source=old_source,
                new_source=new_source,
                old_digest=old_digest,
                new_digest=new_digest,
                approvals=approvals,
            )
        )

    for old_field in old_fields:
        if old_field.key in matched_old:
            continue
        comparisons.append(
            FieldComparison(
                key=old_field.key,
                status=FieldStatus.REMOVED,
                old=_interpretation(old_field, old_source, old_digest),
                new=None,
                old_approval=_lookup_approval(approvals, old_field),
            )
        )

    for new_field in new_fields:
        if new_field.key in matched_new:
            continue
        comparisons.append(
            FieldComparison(
                key=new_field.key,
                status=FieldStatus.ADDED,
                old=None,
                new=_interpretation(new_field, new_source, new_digest),
            )
        )

    comparisons.sort(key=lambda field: (field.offset is None, field.offset or 0, field.key))
    return comparisons


def _find_same_span(old_fields: list[_RawField], new_field: _RawField, matched_old: set[str]) -> _RawField | None:
    if new_field.offset is None or new_field.size is None:
        return None

    candidates = [
        field
        for field in old_fields
        if field.key not in matched_old and field.offset == new_field.offset and field.size == new_field.size
    ]
    return candidates[0] if len(candidates) == 1 else None


def _compare_field(
    old_field: _RawField,
    new_field: _RawField,
    *,
    identity_matched: bool,
    old_source: str,
    new_source: str,
    old_digest: str,
    new_digest: str,
    approvals: Mapping[str, Any] | Collection[str] | None,
) -> FieldComparison:
    old = _interpretation(old_field, old_source, old_digest)
    new = _interpretation(new_field, new_source, new_digest)

    same_span = old.offset == new.offset and old.size == new.size
    old_meaning = old.known and old.interpretation is not None
    new_meaning = new.known and new.interpretation is not None

    if not same_span:
        status = FieldStatus.MOVED
    elif old.value != new.value:
        status = FieldStatus.VALUE_CHANGED
    elif new_meaning and not old_meaning:
        status = FieldStatus.INTERPRETATION_SUPPLEMENT
    elif old.interpretation != new.interpretation or old.known != new.known:
        status = FieldStatus.INTERPRETATION_CHANGED
    else:
        status = FieldStatus.UNCHANGED

    original_unknown_reason = None
    if new_meaning and not old_meaning:
        original_unknown_reason = old.reason or (
            f"value {old.value} was unknown in {old_source}: no enum interpretation"
        )
        new.previous_unknown_reason = original_unknown_reason
    elif not new_meaning and new.reason:
        original_unknown_reason = new.reason

    old_approval = _lookup_approval(approvals, old_field)
    approval_carried = bool(
        old_approval is not None and identity_matched and same_span and status == FieldStatus.UNCHANGED
    )

    return FieldComparison(
        key=new_field.key,
        status=status,
        old=old,
        new=new,
        old_approval=old_approval,
        approval=old_approval if approval_carried else None,
        approval_carried=approval_carried,
        original_unknown_reason=original_unknown_reason,
    )


def _interpretation(field: _RawField, source: str, digest: str) -> Interpretation:
    return Interpretation(
        source=source,
        definition_sha256=digest,
        offset=field.offset,
        size=field.size,
        type=field.type_name,
        value=field.value,
        raw=None if field.raw is None else field.raw.hex(),
        kind=field.kind,
        display=field.display,
        interpretation=field.interpretation,
        known=field.known,
        reason=field.reason,
    )


def _lookup_approval(approvals: Mapping[str, Any] | Collection[str] | None, field: _RawField) -> Any:
    if approvals is None:
        return None

    keys = [field.key]
    if "." in field.key:
        keys.append(field.key.rsplit(".", 1)[-1])
    if "[" in field.key:
        keys.append(field.key.split("[", 1)[0])

    for key in keys:
        if isinstance(approvals, Mapping):
            if key in approvals:
                return approvals[key]
        elif key in approvals:
            return True

    return None


def _render_interpretation(interpretation: Interpretation | None) -> str:
    if interpretation is None:
        return "-"
    if interpretation.interpretation is not None:
        return interpretation.interpretation
    if interpretation.kind in ("enum", "flag"):
        return f"<unknown:{interpretation.value}>"
    if interpretation.display:
        return interpretation.display
    return str(interpretation.value)


def _jsonable(value: Any) -> Any:
    if isinstance(value, _StdEnum):
        return value.value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value
