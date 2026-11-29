"""Provenance-aware comparison of event records.

The parsers in this package expose the same logical event through different
entry points.  Values can come from a binary XML template, from the event
record itself, or from an external exporter such as ``wevtutil``.  A plain
text comparison loses that distinction, which makes a source difference look
like a harmless line ending change.

The comparison objects in this module keep the three views separate.  Records
are aligned on a verifiable event identity, never on their rendered text.  A
difference is only classified as a display change when all three origins are
available and agree after display newline normalisation.  The raw source
values are always retained, so a reviewer can still find differences that are
visually identical.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.eventlog.bxml import BxmlSub
from dissect.eventlog.utils import ValueOrigin

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from datetime import datetime

__all__ = (
    "ComparisonReport",
    "ComparisonResult",
    "EventComparison",
    "EventIdentity",
    "EventSetComparison",
    "EventView",
    "FieldComparison",
    "Provenance",
    "ReportComparison",
    "SourceValue",
    "ValueOrigin",
    "align_events",
    "compare_event_sets",
    "compare_events",
    "compare_reports",
    "event_identity",
    "event_view",
    "normalize_display",
)

_NEWLINE_RE = re.compile(r"\r\n?")

_IDENTITY_KEYS = frozenset(
    {
        "Computer",
        "Computername",
        "EventID",
        "EventId",
        "EventRecordID",
        "Provider",
        "Provider_Name",
        "RecordID",
        "RecordNumber",
        "Source",
        "SourceName",
        "TimeCreated",
        "TimeCreated_SystemTime",
        "TimeGenerated",
        "TimeWritten",
        "Channel",
    }
)


def normalize_display(value: Any) -> Any:
    """Normalise line endings for display comparison without changing the source value."""
    value = _unwrap(value)
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return value

    if isinstance(value, str):
        return _NEWLINE_RE.sub("\n", value).rstrip("\n")

    if isinstance(value, (list, tuple)):
        return tuple(normalize_display(item) for item in value)

    if isinstance(value, Mapping):
        return tuple(sorted((str(key), normalize_display(item)) for key, item in value.items()))

    return value


def _canonical(value: Any) -> Any:
    """Make values comparable and hashable without losing their raw content."""
    value = _unwrap(value)
    if isinstance(value, list):
        return tuple(_canonical(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_canonical(item) for item in value)
    if isinstance(value, Mapping):
        return tuple(sorted((str(key), _canonical(item)) for key, item in value.items()))
    return value


def _unwrap(value: Any) -> Any:
    """Unwrap lazy BXML substitutions so identities and values compare as data."""
    while isinstance(value, BxmlSub):
        value = value.get()
    return value


@dataclass(frozen=True)
class SourceValue:
    """A field value as observed through each of the three provenance channels."""

    template: Any = None
    event_field: Any = None
    exporter: Any = None

    @property
    def field(self) -> Any:
        """Alias for the event-record value."""
        return self.event_field

    @property
    def raw(self) -> Any:
        """The preferred raw value, preferring the event field over other views."""
        return self.display

    @property
    def display(self) -> Any:
        """The value suitable for display comparison."""
        if self.event_field is not None:
            return self.event_field
        if self.template is not None:
            return self.template
        return self.exporter

    @property
    def origins(self) -> frozenset[ValueOrigin]:
        """Origins that carry a value."""
        return frozenset(origin for origin, _ in self.items())

    def get(self, origin: ValueOrigin) -> Any:
        """Return the value for one origin, or ``None`` when it is absent."""
        if origin == ValueOrigin.TEMPLATE:
            return self.template
        if origin == ValueOrigin.EVENT_FIELD:
            return self.event_field
        return self.exporter

    def items(self) -> Iterator[tuple[ValueOrigin, Any]]:
        """Yield every origin that carries a value."""
        if self.template is not None:
            yield ValueOrigin.TEMPLATE, self.template
        if self.event_field is not None:
            yield ValueOrigin.EVENT_FIELD, self.event_field
        if self.exporter is not None:
            yield ValueOrigin.EXPORTER, self.exporter

    def values(self) -> Iterator[Any]:
        """Yield every value, regardless of origin."""
        if self.template is not None:
            yield self.template
        if self.event_field is not None:
            yield self.event_field
        if self.exporter is not None:
            yield self.exporter

    @classmethod
    def from_value(
        cls,
        value: Any,
        origin: ValueOrigin | str = ValueOrigin.EVENT_FIELD,
        *,
        include_template: bool = False,
    ) -> SourceValue:
        """Build a source value from one observed value."""
        value = _unwrap(value)
        origin = ValueOrigin(origin)
        if origin == ValueOrigin.TEMPLATE:
            return cls(template=value)
        if origin == ValueOrigin.EXPORTER:
            return cls(exporter=value)
        if include_template:
            return cls(template=value, event_field=value)
        return cls(event_field=value)


Provenance = SourceValue


def _text(value: Any) -> str | None:
    value = _unwrap(value)
    if value is None:
        return None
    return str(value).casefold()


def _identifier(value: Any) -> str | None:
    value = _unwrap(value)
    if value is None:
        return None
    try:
        return str(int(value))
    except (TypeError, ValueError):
        return str(value).casefold()


def _same_optional(left: Any, right: Any) -> bool:
    if left is None or right is None:
        return True
    return _canonical(left) == _canonical(right)


@dataclass(frozen=True)
class EventIdentity:
    """The verifiable parts that identify one event across reports."""

    provider: str | None = None
    channel: str | None = None
    event_id: int | str | None = None
    record_id: int | str | None = None
    time_created: datetime | str | None = None
    computer: str | None = None

    @property
    def is_verifiable(self) -> bool:
        """Whether the identity has enough information to align two records."""
        return (self.provider is not None or self.channel is not None) and (
            self.event_id is not None and self.record_id is not None
        )

    @property
    def key(self) -> tuple[str | None, str | None, str | None]:
        """The required identity tuple used for alignment."""
        return (_text(self.provider) or _text(self.channel), _identifier(self.event_id), _identifier(self.record_id))

    def matches(self, other: EventIdentity) -> bool:
        """Check whether two identities describe the same event."""
        if not (self.is_verifiable and other.is_verifiable):
            return False
        if self.key != other.key:
            return False
        return (
            _same_optional(_text(self.channel), _text(other.channel))
            and _same_optional(_text(self.computer), _text(other.computer))
            and _same_optional(self.time_created, other.time_created)
        )

    @classmethod
    def from_evtx(cls, record: Mapping[str, Any] | Any) -> EventIdentity:
        """Create an identity from an EVTX record."""
        return cls(
            provider=_record_get(record, "Provider_Name"),
            channel=_record_get(record, "Channel"),
            event_id=_record_get(record, "EventID"),
            record_id=_record_get(record, "EventRecordID"),
            time_created=_record_get(record, "TimeCreated_SystemTime"),
            computer=_record_get(record, "Computer"),
        )

    @classmethod
    def from_evt(cls, record: Any) -> EventIdentity:
        """Create an identity from an EVT record."""
        return cls(
            provider=_record_get(record, "SourceName"),
            event_id=_record_get(record, "EventID"),
            record_id=_record_get(record, "RecordNumber"),
            time_created=_record_get(record, "TimeGenerated"),
            computer=_record_get(record, "Computername"),
        )

    @classmethod
    def from_mapping(cls, record: Mapping[str, Any] | Any) -> EventIdentity:
        """Create an identity from a mapping or object with commonly used key names."""
        return cls(
            provider=_pick(record, "Provider_Name", "Provider", "SourceName", "Source"),
            channel=_pick(record, "Channel"),
            event_id=_pick(record, "EventID", "EventId"),
            record_id=_pick(record, "EventRecordID", "RecordNumber", "RecordID"),
            time_created=_pick(record, "TimeCreated_SystemTime", "TimeCreated", "TimeGenerated", "TimeWritten"),
            computer=_pick(record, "Computer", "Computername"),
        )

    @classmethod
    def from_record(cls, record: Mapping[str, Any] | Any) -> EventIdentity:
        """Create an identity from any supported record type."""
        if isinstance(record, EventIdentity):
            return record
        if isinstance(record, EventView):
            return record.identity
        if hasattr(record, "_fields") and "Strings" in record._fields:
            return cls.from_evt(record)
        return cls.from_mapping(record)


def _record_get(record: Mapping[str, Any] | Any, key: str, default: Any = None) -> Any:
    if isinstance(record, Mapping):
        return _unwrap(record.get(key, default))
    return _unwrap(getattr(record, key, default))


def _pick(record: Mapping[str, Any] | Any, *keys: str) -> Any:
    for key in keys:
        value = _record_get(record, key)
        if value is not None:
            return value
    return None


def _make_source(value: Any, origin: ValueOrigin | str, *, include_template: bool) -> SourceValue:
    return SourceValue.from_value(value, origin, include_template=include_template)


def _evt_values(record: Any, *, origin: ValueOrigin, include_template: bool) -> dict[str, SourceValue]:
    values: dict[str, SourceValue] = {}

    for index, value in enumerate(getattr(record, "Strings", ()) or ()):
        values[f"Data[{index}]"] = _make_source(value, origin, include_template=include_template)

    data = getattr(record, "Data", None)
    if data:
        values["Binary"] = _make_source(data, origin, include_template=include_template)

    for key in ("EventType", "EventCategory"):
        value = getattr(record, key, None)
        if value is not None:
            values[key] = _make_source(value, origin, include_template=include_template)

    return values


def _mapping_values(
    record: Mapping[str, Any] | Any,
    *,
    origin: ValueOrigin | str | None,
    include_template: bool,
) -> dict[str, SourceValue]:
    values: dict[str, SourceValue] = {}
    record_origin = origin if origin is not None else getattr(record, "origin", None)
    origins = getattr(record, "origins", {}) or {}

    for key, value in record.items():
        value = _unwrap(value)
        if key in _IDENTITY_KEYS or value is None:
            continue

        value_origin = origins.get(key, record_origin)
        if value_origin is None:
            value_origin = ValueOrigin.EVENT_FIELD

        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                values[f"{key}[{index}]"] = _make_source(item, value_origin, include_template=include_template)
            continue

        if key == "Data":
            values["Data[0]"] = _make_source(value, value_origin, include_template=include_template)
            continue

        values[key] = _make_source(value, value_origin, include_template=include_template)

    return values


@dataclass
class EventView:
    """A record plus its identity and per-field provenance."""

    identity: EventIdentity
    values: dict[str, SourceValue]
    record: Any = None
    source: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.values = {key: _coerce_source(value) for key, value in self.values.items()}

    @classmethod
    def from_record(
        cls,
        record: EventView | Mapping[str, Any] | Any,
        *,
        origin: ValueOrigin | str | None = None,
        include_template: bool = False,
    ) -> EventView:
        """Build an event view from an EVT, EVTX or mapping record."""
        if isinstance(record, cls):
            return record

        if hasattr(record, "_fields") and "Strings" in record._fields:
            event_origin = ValueOrigin(origin or ValueOrigin.EVENT_FIELD)
            return cls(
                EventIdentity.from_evt(record),
                _evt_values(record, origin=event_origin, include_template=include_template),
                record,
                "evt",
                {},
            )

        if isinstance(record, Mapping):
            source = getattr(record, "origin", None) or getattr(record, "source", None)
            if isinstance(source, ValueOrigin):
                source = source.value
            return cls(
                EventIdentity.from_mapping(record),
                _mapping_values(record, origin=origin, include_template=include_template),
                record,
                str(source) if source is not None else None,
                dict(getattr(record, "metadata", None) or {}),
            )

        raise TypeError(f"Unsupported event record type: {type(record)!r}")


def _coerce_source(value: Any) -> SourceValue:
    if isinstance(value, SourceValue):
        return value
    if isinstance(value, Mapping) and set(value).issubset({"template", "event_field", "exporter"}):
        return SourceValue(**value)
    return SourceValue.from_value(value)


def event_view(
    record: EventView | Mapping[str, Any] | Any,
    *,
    origin: ValueOrigin | str | None = None,
    include_template: bool = False,
) -> EventView:
    """Convenience wrapper around :meth:`EventView.from_record`."""
    return EventView.from_record(record, origin=origin, include_template=include_template)


def event_identity(record: EventView | Mapping[str, Any] | Any) -> EventIdentity:
    """Extract a verifiable identity from a record."""
    return EventIdentity.from_record(record)


@dataclass(frozen=True)
class FieldComparison:
    """Comparison of one field, keeping all provenance views."""

    name: str
    left: SourceValue
    right: SourceValue
    display_same: bool
    source_same: bool
    display_only: bool
    origins: frozenset[ValueOrigin]
    kind: str

    @property
    def template(self) -> tuple[Any, Any]:
        """The template-generated values from both sides."""
        return (self.left.template, self.right.template)

    @property
    def field(self) -> tuple[Any, Any]:
        """The event-field values from both sides."""
        return (self.left.event_field, self.right.event_field)

    @property
    def exporter(self) -> tuple[Any, Any]:
        """The exporter-declared values from both sides."""
        return (self.left.exporter, self.right.exporter)

    @property
    def supports_display_change(self) -> bool:
        """Whether all three provenance classes contributed to this comparison."""
        return self.origins == frozenset(ValueOrigin)

    def find(self, needle: str, *, case_sensitive: bool = False) -> bool:
        """Search the raw and rendered values for ``needle``."""
        haystacks: list[str] = [self.name]
        for value in (self.left, self.right):
            for item in value.values():
                item = _unwrap(item)
                haystacks.append(str(item))
                haystacks.append(repr(item))

        if not case_sensitive:
            needle = needle.casefold()
            haystacks = [item.casefold() for item in haystacks]
        return any(needle in item for item in haystacks)

    def search(self, needle: str, *, case_sensitive: bool = False) -> bool:
        """Alias for :meth:`find`."""
        return self.find(needle, case_sensitive=case_sensitive)

    @property
    def is_display_change(self) -> bool:
        """Whether this field is a display-only change."""
        return self.display_only

    @property
    def is_source_change(self) -> bool:
        """Whether the raw event field differs."""
        return not self.source_same


def _compare_field(name: str, left: SourceValue, right: SourceValue) -> FieldComparison:
    origins = left.origins | right.origins

    if not left.origins or not right.origins:
        return FieldComparison(
            name=name,
            left=left,
            right=right,
            display_same=False,
            source_same=False,
            display_only=False,
            origins=origins,
            kind="missing",
        )

    source_same = _canonical(left.raw) == _canonical(right.raw)
    display_same = normalize_display(left.display) == normalize_display(right.display)

    for origin in origins:
        left_value = left.get(origin)
        right_value = right.get(origin)
        if left_value is None or right_value is None:
            continue
        source_same = source_same and _canonical(left_value) == _canonical(right_value)
        display_same = display_same and normalize_display(left_value) == normalize_display(right_value)

    display_only = not source_same and display_same and origins == frozenset(ValueOrigin)
    if source_same and display_same:
        kind = "same"
    elif display_only:
        kind = "display"
    else:
        kind = "source"

    return FieldComparison(
        name=name,
        left=left,
        right=right,
        display_same=display_same,
        source_same=source_same,
        display_only=display_only,
        origins=origins,
        kind=kind,
    )


@dataclass(frozen=True)
class EventComparison:
    """Comparison result for one aligned event pair."""

    identity: EventIdentity | None
    left: EventView | None
    right: EventView | None
    fields: tuple[FieldComparison, ...]
    status: str = "matched"
    identity_match: bool = True

    @property
    def differences(self) -> tuple[FieldComparison, ...]:
        """Fields whose source or display values differ."""
        return tuple(field for field in self.fields if not (field.source_same and field.display_same))

    @property
    def source_changes(self) -> tuple[FieldComparison, ...]:
        """Fields whose raw source values differ, even if they render the same."""
        return tuple(field for field in self.fields if not field.source_same)

    @property
    def display_changes(self) -> tuple[FieldComparison, ...]:
        """Fields that qualify as display-only changes under all three origins."""
        return tuple(field for field in self.fields if field.display_only)

    @property
    def is_duplicate(self) -> bool:
        """Only equal source and display values are duplicates."""
        return self.status == "matched" and not self.differences and not self.source_changes

    @property
    def has_differences(self) -> bool:
        return bool(self.differences or self.status != "matched" or not self.identity_match)

    def find(self, needle: str, *, case_sensitive: bool = False) -> tuple[FieldComparison, ...]:
        """Find a diff entry by any raw or rendered value."""
        return tuple(field for field in self.fields if field.find(needle, case_sensitive=case_sensitive))

    def search(self, needle: str, *, case_sensitive: bool = False) -> tuple[FieldComparison, ...]:
        """Alias for :meth:`find`."""
        return self.find(needle, case_sensitive=case_sensitive)

    @property
    def display_only(self) -> bool:
        """Whether this event pair has at least one display-only change."""
        return bool(self.display_changes)


ComparisonResult = EventComparison


@dataclass(frozen=True)
class EventSetComparison:
    """Comparison result for two sets of events aligned by identity."""

    comparisons: tuple[EventComparison, ...]

    def __iter__(self) -> Iterator[EventComparison]:
        return iter(self.comparisons)

    def __len__(self) -> int:
        return len(self.comparisons)

    def __getitem__(self, index: int | slice) -> EventComparison | tuple[EventComparison, ...]:
        return self.comparisons[index]

    @property
    def matches(self) -> tuple[EventComparison, ...]:
        return tuple(comparison for comparison in self.comparisons if comparison.status == "matched")

    @property
    def left_only(self) -> tuple[EventComparison, ...]:
        return tuple(comparison for comparison in self.comparisons if comparison.status == "left_only")

    @property
    def right_only(self) -> tuple[EventComparison, ...]:
        return tuple(comparison for comparison in self.comparisons if comparison.status == "right_only")

    @property
    def duplicates(self) -> tuple[EventComparison, ...]:
        return tuple(comparison for comparison in self.comparisons if comparison.is_duplicate)

    @property
    def changed(self) -> tuple[EventComparison, ...]:
        return tuple(comparison for comparison in self.comparisons if not comparison.is_duplicate)

    @property
    def differences(self) -> tuple[FieldComparison, ...]:
        """All differing fields across the aligned events."""
        return tuple(field for comparison in self.comparisons for field in comparison.differences)

    @property
    def source_changes(self) -> tuple[FieldComparison, ...]:
        """All raw-source differences across the aligned events."""
        return tuple(field for comparison in self.comparisons for field in comparison.source_changes)

    @property
    def display_changes(self) -> tuple[FieldComparison, ...]:
        """All display-only differences across the aligned events."""
        return tuple(field for comparison in self.comparisons for field in comparison.display_changes)

    def find(self, needle: str, *, case_sensitive: bool = False) -> tuple[FieldComparison, ...]:
        """Search every aligned event for a field difference."""
        results: list[FieldComparison] = []
        for comparison in self.comparisons:
            results.extend(comparison.find(needle, case_sensitive=case_sensitive))
        return tuple(results)

    def find_events(self, needle: str, *, case_sensitive: bool = False) -> tuple[EventComparison, ...]:
        """Search every aligned event and return the containing comparisons."""
        return tuple(
            comparison for comparison in self.comparisons if comparison.find(needle, case_sensitive=case_sensitive)
        )

    def search(self, needle: str, *, case_sensitive: bool = False) -> tuple[FieldComparison, ...]:
        """Alias for :meth:`find`."""
        return self.find(needle, case_sensitive=case_sensitive)


ReportComparison = EventSetComparison
ComparisonReport = EventSetComparison


def compare_events(
    left: EventView | Mapping[str, Any] | Any,
    right: EventView | Mapping[str, Any] | Any,
) -> EventComparison:
    """Compare two event records after extracting their identity and provenance."""
    left_view = EventView.from_record(left)
    right_view = EventView.from_record(right)

    identity_match = left_view.identity.matches(right_view.identity)
    if not identity_match:
        return EventComparison(
            identity=left_view.identity,
            left=left_view,
            right=right_view,
            fields=(),
            status="identity_mismatch",
            identity_match=False,
        )

    names = sorted(set(left_view.values) | set(right_view.values))
    fields = tuple(
        _compare_field(name, left_view.values.get(name, SourceValue()), right_view.values.get(name, SourceValue()))
        for name in names
    )
    return EventComparison(
        identity=left_view.identity,
        left=left_view,
        right=right_view,
        fields=fields,
    )


def _as_views(
    events: Iterable[Any] | EventView | Any,
    *,
    origin: ValueOrigin | str | None = None,
    include_template: bool = False,
) -> Iterator[EventView]:
    if isinstance(events, EventView):
        yield events
        return

    if isinstance(events, Mapping):
        yield EventView.from_record(events, origin=origin, include_template=include_template)
        return

    iter_events = getattr(events, "iter_events", None)
    if callable(iter_events):
        yield from iter_events()
        return

    default_origin = origin if origin is not None else getattr(events, "origin", None)
    for record in events:
        yield EventView.from_record(record, origin=default_origin, include_template=include_template)


def compare_event_sets(left: Iterable[Any] | Any, right: Iterable[Any] | Any) -> EventSetComparison:
    """Align two event sets on verifiable identity and compare every match."""
    right_views = list(_as_views(right))
    used: set[int] = set()
    comparisons: list[EventComparison] = []

    for left_view in _as_views(left):
        match_index = None
        if left_view.identity.is_verifiable:
            for index, right_view in enumerate(right_views):
                if index in used:
                    continue
                if left_view.identity.matches(right_view.identity):
                    match_index = index
                    break

        if match_index is None:
            comparisons.append(
                EventComparison(
                    identity=left_view.identity,
                    left=left_view,
                    right=None,
                    fields=(),
                    status="left_only",
                )
            )
            continue

        used.add(match_index)
        comparisons.append(compare_events(left_view, right_views[match_index]))

    for index, right_view in enumerate(right_views):
        if index in used:
            continue
        comparisons.append(
            EventComparison(
                identity=right_view.identity,
                left=None,
                right=right_view,
                fields=(),
                status="right_only",
            )
        )

    return EventSetComparison(tuple(comparisons))


def align_events(left: Iterable[Any] | Any, right: Iterable[Any] | Any) -> tuple[EventComparison, ...]:
    """Return aligned event comparison results."""
    return compare_event_sets(left, right).comparisons


compare_reports = compare_event_sets
