from __future__ import annotations

import io
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dissect.etl.etl import Event

# Sentinel for "no value was captured", distinct from a captured None.
NO_VALUE = object()


class ProjectionStatus(Enum):
    """Outcome of locating a single field inside an event payload."""

    LOCATED = "located"
    MISSING = "missing"
    UNKNOWN = "unknown"


class FieldProjection:
    """Location of a single template field inside an event payload.

    Only structural metadata (offset, size, type) is kept alongside an
    optional captured value. The value is never exposed through the string
    representation so debug output stays free of sensitive data.
    """

    __slots__ = (
        "_value",
        "name",
        "offset",
        "reason",
        "size",
        "status",
        "type_name",
    )

    def __init__(
        self,
        name: str,
        status: ProjectionStatus,
        offset: int | None = None,
        size: int | None = None,
        type_name: str | None = None,
        reason: str | None = None,
        value: Any = NO_VALUE,
    ):
        self.name = name
        self.status = status
        self.offset = offset
        self.size = size
        self.type_name = type_name
        self.reason = reason
        self._value = value

    @property
    def located(self) -> bool:
        """Whether the field was located at a concrete offset."""
        return self.status is ProjectionStatus.LOCATED

    def export(self, include_values: bool = False) -> dict[str, Any]:
        """Export the projection entry, values only when explicitly allowed."""
        exported = {
            "name": self.name,
            "status": self.status.value,
            "offset": self.offset,
            "size": self.size,
            "type": self.type_name,
        }
        if self.reason:
            exported["reason"] = self.reason
        if include_values and self._value is not NO_VALUE:
            exported["value"] = self._value
        return exported

    def __repr__(self) -> str:
        if self.located:
            return (
                f"<{self.__class__.__name__} {self.name} offset={self.offset:#x}"
                f" size={self.size} type={self.type_name}>"
            )
        return f"<{self.__class__.__name__} {self.name} status={self.status.value} reason={self.reason!r}>"


class EventProjection:
    """Projection of an event payload onto manifest template field offsets.

    Carries enough provenance (provider, event id, version, template) to
    independently verify which manifest version a field belongs to, while
    the default export and string representation only show non-sensitive
    structural metadata.
    """

    __slots__ = (
        "event_id",
        "fields",
        "note",
        "opcode",
        "provider_id",
        "provider_name",
        "symbol",
        "template",
        "version",
    )

    def __init__(
        self,
        provider_name: str | None,
        provider_id: Any,
        event_id: int | None,
        version: int | None,
        opcode: Any,
        symbol: str | None,
        template: str | None,
        fields: list[FieldProjection],
        note: str | None = None,
    ):
        self.provider_name = provider_name
        self.provider_id = provider_id
        self.event_id = event_id
        self.version = version
        self.opcode = opcode
        self.symbol = symbol
        self.template = template
        self.fields = fields
        self.note = note

    @property
    def located(self) -> dict[str, int]:
        """Mapping of field name to payload offset for all located fields."""
        return {field.name: field.offset for field in self.fields if field.located}

    def field(self, name: str) -> FieldProjection | None:
        """Return the projection entry for a single field, if present."""
        for field in self.fields:
            if field.name == name:
                return field
        return None

    def export(self, include_values: bool = False) -> dict[str, Any]:
        """Export the projection, by default only the non-sensitive parts."""
        exported = {
            "provider": self.provider_name,
            "provider_id": str(self.provider_id) if self.provider_id is not None else None,
            "event_id": self.event_id,
            "version": self.version,
            "opcode": self.opcode,
            "symbol": self.symbol,
            "template": self.template,
            "fields": [field.export(include_values=include_values) for field in self.fields],
        }
        if self.note:
            exported["note"] = self.note
        return exported

    def __repr__(self) -> str:
        located = sum(1 for field in self.fields if field.located)
        output = (
            f"<{self.__class__.__name__} provider={self.provider_name!r} event_id={self.event_id}"
            f" version={self.version} symbol={self.symbol!r} located={located}/{len(self.fields)}"
        )
        if self.note:
            output += f" note={self.note!r}"
        return f"{output}>"


def project_event(event: Event, fields: Iterable[str] | None = None, include_values: bool = False) -> EventProjection:
    """Project an event onto the offsets of its manifest template fields.

    Uses the manifest and the parsed event data to locate each template
    field at its byte offset inside the event payload. Fields that are
    missing or whose type size cannot be determined yield an explanatory
    summary instead of raising. Values are only captured when
    ``include_values`` is set, and are never part of any string
    representation.
    """
    wanted = list(fields) if fields is not None else None

    header = event._header
    manifest_event = event._event
    struct = event._struct

    provider_name = event.provider_name()
    provider_id = getattr(header, "provider_id", None)
    event_id = manifest_event.value if manifest_event else getattr(header, "id", None)
    version = manifest_event.version if manifest_event else getattr(header, "version", None)
    opcode = getattr(header, "opcode", None)
    symbol = manifest_event.symbol if manifest_event else None
    template_name = manifest_event.template.__name__ if manifest_event else None

    note = None
    located_fields: dict[str, FieldProjection] = {}

    if event._manifest is None:
        note = f"no manifest available for provider {provider_id}"
    elif manifest_event is None:
        note = f"event id {event_id} version {version} not found in manifest of provider {provider_name!r}"
    elif struct is None:
        note = f"no parsed payload available for event id {event_id} version {version}"
    else:
        located_fields = _locate_template_fields(manifest_event.template, struct, include_values)

    if wanted is None:
        projected = list(located_fields.values())
    else:
        projected = []
        for name in wanted:
            if name in located_fields:
                projected.append(located_fields[name])
            elif note is not None:
                projected.append(FieldProjection(name, ProjectionStatus.UNKNOWN, reason=note))
            else:
                reason = (
                    f"field {name!r} is not defined in template {template_name!r}"
                    f" of event id {event_id} version {version}"
                )
                projected.append(FieldProjection(name, ProjectionStatus.MISSING, reason=reason))

    return EventProjection(
        provider_name=provider_name,
        provider_id=provider_id,
        event_id=event_id,
        version=version,
        opcode=opcode,
        symbol=symbol,
        template=template_name,
        fields=projected,
        note=note,
    )


def _locate_template_fields(template: Any, struct: Any, include_values: bool) -> dict[str, FieldProjection]:
    """Locate every template field inside the parsed payload, in declaration order."""
    values = _struct_values(struct)
    sizes = getattr(struct, "__sizes__", {})

    located = {}
    offset = 0
    blocked_reason = None

    for field in template.__fields__:
        type_name = getattr(field.type, "__name__", str(field.type))

        if blocked_reason is not None:
            located[field.name] = FieldProjection(
                field.name, ProjectionStatus.UNKNOWN, type_name=type_name, reason=blocked_reason
            )
            continue

        if field.name not in values:
            reason = f"field {field.name!r} is declared in the template but absent from the parsed event data"
            located[field.name] = FieldProjection(
                field.name, ProjectionStatus.MISSING, type_name=type_name, reason=reason
            )
            blocked_reason = f"offset unknown: preceding field {field.name!r} has no parsed value"
            continue

        size = _field_size(field, values[field.name], sizes)
        if size is None:
            reason = f"cannot determine byte size of type {type_name!r} for field {field.name!r}"
            located[field.name] = FieldProjection(
                field.name, ProjectionStatus.UNKNOWN, type_name=type_name, reason=reason
            )
            blocked_reason = f"offset unknown: preceding field {field.name!r} has an indeterminate size"
            continue

        value = values[field.name] if include_values else NO_VALUE
        located[field.name] = FieldProjection(
            field.name,
            ProjectionStatus.LOCATED,
            offset=offset,
            size=size,
            type_name=type_name,
            value=value,
        )
        offset += size

    return located


def _struct_values(struct: Any) -> dict[str, Any]:
    """Return the parsed field values of a cstruct structure."""
    values = getattr(struct, "_values", None)
    if values is None:
        values = getattr(struct, "__values__", {})
    return values


def _field_size(field: Any, value: Any, sizes: Any) -> int | None:
    """Determine the byte size of a parsed field, or None if it cannot be determined."""
    try:
        size = sizes.get(field.name)
    except AttributeError:
        size = None
    if size is not None:
        return size

    size = getattr(field.type, "size", None)
    if size is not None:
        return size

    try:
        stream = io.BytesIO()
        field.type._write(stream, value)
    except Exception:
        return None
    return len(stream.getvalue())
