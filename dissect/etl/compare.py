from __future__ import annotations

import sys
import types
from collections import OrderedDict, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID
from xml.etree.ElementTree import ParseError, tostring

from defusedxml import ElementTree

from dissect.etl.exceptions import EventAttributionError, ManifestComparisonError

if TYPE_CHECKING:
    from collections.abc import Iterator


EVENTS_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events"


def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _as_int(value: Any) -> Any:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        try:
            return int(value, 0)
        except ValueError:
            return value
    return value


def _as_text(value: Any) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes):
        try:
            return value.decode()
        except UnicodeDecodeError:
            return value.hex()
    return str(value)


def _as_uuid(value: Any) -> UUID | None:
    if value is None:
        return None
    if isinstance(value, UUID):
        return value
    try:
        return UUID(str(value).strip("{}"))
    except (ValueError, AttributeError):
        return None


def _value_key(value: Any) -> Any:
    if isinstance(value, UUID):
        return str(value).lower()
    value = _as_int(value)
    if isinstance(value, str):
        value = value.strip().lower()
        if value.startswith("{") and value.endswith("}"):
            value = value[1:-1]
    return value


def _read_field(obj: Any, *names: str, default: Any = None) -> Any:
    if obj is None:
        return default

    if isinstance(obj, Mapping):
        for name in names:
            if name in obj:
                return obj[name]

    if hasattr(obj, "_asdict"):
        values = obj._asdict()
        for name in names:
            if name in values:
                return values[name]

    for name in names:
        try:
            return getattr(obj, name)
        except AttributeError:
            continue

    return default


def _descriptor_part(obj: Any) -> Any:
    return _read_field(obj, "descriptor", "event_descriptor", "header_descriptor")


def _read_deep_field(obj: Any, *names: str, default: Any = None) -> Any:
    value = _read_field(obj, *names)
    if value is not None:
        return value

    descriptor = _descriptor_part(obj)
    if descriptor is not None and descriptor is not obj:
        return _read_field(descriptor, *names, default=default)

    return default


def _task_name(value: Any) -> Any:
    if value is None:
        return None
    name = _read_field(value, "name", "task", "Task")
    if name is not None:
        return name
    return value


def _task_value(value: Any) -> Any:
    if value is None:
        return None
    task_value = _read_field(value, "value", "Value", "id", "Id")
    if task_value is not None:
        return _as_int(task_value)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        parsed = _as_int(value)
        return parsed if parsed != value else None
    return None


@dataclass(frozen=True)
class EventAttribution:
    """A single event definition from one side of a manifest comparison."""

    value: Any = None
    version: Any = None
    task: Any = None
    task_value: Any = None
    symbol: Any = None
    provider: str | None = None
    provider_id: Any = None
    provider_symbol: str | None = None
    source: str | None = None
    opcode: Any = None
    level: Any = None
    channel: Any = None
    keywords: Any = None
    template: Any = None
    manifest: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False, repr=False)

    @property
    def id(self) -> Any:
        return self.value

    @property
    def event_id(self) -> Any:
        return self.value

    @property
    def event_value(self) -> Any:
        return self.value

    @property
    def name(self) -> Any:
        return self.symbol

    @property
    def display_name(self) -> Any:
        return self.symbol

    @property
    def event_name(self) -> Any:
        return self.symbol

    @property
    def provider_name(self) -> str | None:
        return self.provider

    @property
    def provider_guid(self) -> Any:
        return self.provider_id

    @property
    def provider_uuid(self) -> UUID | None:
        return _as_uuid(self.provider_id)

    @property
    def task_field(self) -> Any:
        if self.task is not None:
            return self.task
        return self.task_value

    @property
    def task_id(self) -> Any:
        return self.task_value

    @property
    def source_name(self) -> str | None:
        return self.source

    @property
    def device_source(self) -> str | None:
        return self.source

    def as_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "id": self.value,
            "version": self.version,
            "task": self.task,
            "task_value": self.task_value,
            "task_field": self.task_field,
            "symbol": self.symbol,
            "name": self.symbol,
            "provider": self.provider,
            "provider_id": self.provider_id,
            "provider_symbol": self.provider_symbol,
            "source": self.source,
            "opcode": self.opcode,
            "level": self.level,
            "channel": self.channel,
            "keywords": self.keywords,
            "template": self.template,
            "manifest": self.manifest,
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self) -> Any:
        return self.as_dict().keys()

    def values(self) -> Any:
        return self.as_dict().values()

    def items(self) -> Any:
        return self.as_dict().items()

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def __contains__(self, key: object) -> bool:
        return key in self.as_dict()


ManifestEvent = EventAttribution


@dataclass(frozen=True)
class Testimony:
    """One independently attributable record attached to a comparison entry."""

    side: str
    record: EventAttribution
    source: str | None = None

    @property
    def attribution(self) -> EventAttribution:
        return self.record

    @property
    def event(self) -> EventAttribution:
        return self.record

    @property
    def provider(self) -> str | None:
        return self.record.provider

    @property
    def provider_id(self) -> Any:
        return self.record.provider_id

    @property
    def provider_guid(self) -> Any:
        return self.record.provider_id

    @property
    def provider_uuid(self) -> UUID | None:
        return self.record.provider_uuid

    @property
    def value(self) -> Any:
        return self.record.value

    @property
    def id(self) -> Any:
        return self.record.value

    @property
    def event_id(self) -> Any:
        return self.record.value

    @property
    def event_value(self) -> Any:
        return self.record.value

    @property
    def version(self) -> Any:
        return self.record.version

    @property
    def task(self) -> Any:
        return self.record.task

    @property
    def task_field(self) -> Any:
        return self.record.task_field

    @property
    def symbol(self) -> Any:
        return self.record.symbol

    @property
    def name(self) -> Any:
        return self.record.symbol

    @property
    def manifest_source(self) -> str | None:
        return self.record.source

    def as_dict(self) -> dict[str, Any]:
        result = self.record.as_dict()
        result.update({"side": self.side, "manifest_source": self.record.source, "source": self.source})
        return result

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self) -> Any:
        return self.as_dict().keys()

    def values(self) -> Any:
        return self.as_dict().values()

    def items(self) -> Any:
        return self.as_dict().items()

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def __contains__(self, key: object) -> bool:
        return key in self.as_dict()


@dataclass(frozen=True)
class VersionLink:
    """The version bridge between the old and new attribution of an event."""

    old_version: Any
    new_version: Any
    old_value: Any = None
    new_value: Any = None
    old_symbol: Any = None
    new_symbol: Any = None
    reason: str = "display_name"

    @property
    def from_version(self) -> Any:
        return self.old_version

    @property
    def to_version(self) -> Any:
        return self.new_version

    @property
    def versions(self) -> tuple[Any, Any]:
        return (self.old_version, self.new_version)

    @property
    def old(self) -> Any:
        return self.old_version

    @property
    def new(self) -> Any:
        return self.new_version

    @property
    def same_version(self) -> bool:
        return _value_key(self.old_version) == _value_key(self.new_version)

    @property
    def old_name(self) -> Any:
        return self.old_symbol

    @property
    def new_name(self) -> Any:
        return self.new_symbol

    def as_dict(self) -> dict[str, Any]:
        return {
            "old": self.old_version,
            "new": self.new_version,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "from_version": self.old_version,
            "to_version": self.new_version,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "old_symbol": self.old_symbol,
            "new_symbol": self.new_symbol,
            "reason": self.reason,
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self) -> Any:
        return self.as_dict().keys()

    def values(self) -> Any:
        return self.as_dict().values()

    def items(self) -> Any:
        return self.as_dict().items()

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def __iter__(self) -> Iterator[Any]:
        return iter(self.versions)

    def __len__(self) -> int:
        return 2

    def __eq__(self, other: object) -> bool:
        if isinstance(other, tuple):
            return self.versions == other
        if isinstance(other, Mapping):
            return self.as_dict() == other
        if isinstance(other, VersionLink):
            return self.as_dict() == other.as_dict()
        return NotImplemented


@dataclass
class RegressionEntry:
    """One conversion in a regression report."""

    descriptor: Any = field(default=None, repr=False, compare=False)
    old: EventAttribution | None = None
    new: EventAttribution | None = None
    kind: str = "unchanged"
    accepted_name_change: bool = False
    independent_testimonies: bool = False
    version_link: VersionLink | None = None
    value: Any = None
    version: Any = None
    task: Any = None
    task_value: Any = None
    provider: str | None = None
    provider_id: Any = None
    source: str | None = None
    old_source: str | None = None
    new_source: str | None = None

    @property
    def status(self) -> str:
        return self.kind

    @property
    def conversion_type(self) -> str:
        return self.kind

    @property
    def old_record(self) -> EventAttribution | None:
        return self.old

    @property
    def old_event(self) -> EventAttribution | None:
        return self.old

    @property
    def old_attribution(self) -> EventAttribution | None:
        return self.old

    @property
    def new_record(self) -> EventAttribution | None:
        return self.new

    @property
    def new_event(self) -> EventAttribution | None:
        return self.new

    @property
    def new_attribution(self) -> EventAttribution | None:
        return self.new

    @property
    def record(self) -> EventAttribution | None:
        return self.new or self.old

    @property
    def event(self) -> EventAttribution | None:
        return self.record

    @property
    def name(self) -> Any:
        return self.new.symbol if self.new else (self.old.symbol if self.old else None)

    @property
    def symbol(self) -> Any:
        return self.name

    @property
    def display_name(self) -> Any:
        return self.name

    @property
    def old_name(self) -> Any:
        return self.old.symbol if self.old else None

    @property
    def new_name(self) -> Any:
        return self.new.symbol if self.new else None

    @property
    def old_task(self) -> Any:
        return self.old.task_field if self.old else None

    @property
    def new_task(self) -> Any:
        return self.new.task_field if self.new else None

    @property
    def old_task_value(self) -> Any:
        return self.old.task_value if self.old else None

    @property
    def new_task_value(self) -> Any:
        return self.new.task_value if self.new else None

    @property
    def task_field(self) -> Any:
        return self.task

    @property
    def task_id(self) -> Any:
        return self.task_value

    @property
    def used_provider(self) -> str | None:
        return self.provider

    @property
    def actual_provider(self) -> str | None:
        return self.provider

    @property
    def used_version(self) -> Any:
        return self.version

    @property
    def actual_version(self) -> Any:
        return self.version

    @property
    def used_task(self) -> Any:
        return self.task

    @property
    def actual_task(self) -> Any:
        return self.task

    @property
    def provider_name(self) -> str | None:
        return self.provider

    @property
    def provider_guid(self) -> Any:
        return self.provider_id

    @property
    def provider_uuid(self) -> UUID | None:
        return _as_uuid(self.provider_id)

    @property
    def testimonies(self) -> tuple[Testimony, ...]:
        records = []
        if self.old is not None:
            records.append(Testimony("old", self.old, self.old_source))
        if self.new is not None:
            records.append(Testimony("new", self.new, self.new_source))
        return tuple(records)

    @property
    def evidence(self) -> tuple[Testimony, ...]:
        return self.testimonies

    @property
    def records(self) -> tuple[EventAttribution, ...]:
        return tuple(record for record in (self.old, self.new) if record is not None)

    @property
    def pair(self) -> tuple[EventAttribution | None, EventAttribution | None]:
        return (self.old, self.new)

    @property
    def attributions(self) -> tuple[EventAttribution, ...]:
        return self.records

    @property
    def names(self) -> tuple[Any, ...]:
        return tuple(record.symbol for record in self.records)

    @property
    def name_change(self) -> dict[str, Any] | None:
        if not self.name_changed:
            return None
        return {"old": self.old_name, "new": self.new_name, "accepted": self.accepted_name_change}

    @property
    def sources(self) -> dict[str, str | None]:
        return {"old": self.old_source, "new": self.new_source}

    @property
    def changed(self) -> bool:
        return self.kind != "unchanged"

    @property
    def renamed(self) -> bool:
        return self.old_name != self.new_name

    @property
    def name_changed(self) -> bool:
        return self.old_name != self.new_name

    @property
    def display_name_changed(self) -> bool:
        return self.old_name != self.new_name

    @property
    def accepted(self) -> bool:
        return self.accepted_name_change

    @property
    def task_changed(self) -> bool:
        return self.old is not None and self.new is not None and not _tasks_match(self.old, self.new)

    @property
    def task_reassigned(self) -> bool:
        return self.task_changed

    @property
    def independent(self) -> bool:
        return self.independent_testimonies

    @property
    def version_bridge(self) -> VersionLink | None:
        return self.version_link

    @property
    def version_linkage(self) -> VersionLink | None:
        return self.version_link

    @property
    def link(self) -> VersionLink | None:
        return self.version_link

    @property
    def report(self) -> RegressionReport:
        return RegressionReport([self])

    @property
    def entries(self) -> tuple[RegressionEntry, ...]:
        return (self,)

    @property
    def testimony(self) -> tuple[Testimony, ...]:
        return self.testimonies

    @property
    def trace(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "provider_id": self.provider_id,
            "version": self.version,
            "task": self.task,
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "status": self.kind,
            "conversion_type": self.kind,
            "value": self.value,
            "version": self.version,
            "task": self.task,
            "task_field": self.task,
            "task_value": self.task_value,
            "provider": self.provider,
            "provider_id": self.provider_id,
            "source": self.source,
            "old_source": self.old_source,
            "new_source": self.new_source,
            "sources": self.sources,
            "accepted_name_change": self.accepted_name_change,
            "independent_testimonies": self.independent_testimonies,
            "old": self.old.as_dict() if self.old else None,
            "new": self.new.as_dict() if self.new else None,
            "old_record": self.old.as_dict() if self.old else None,
            "new_record": self.new.as_dict() if self.new else None,
            "old_name": self.old_name,
            "new_name": self.new_name,
            "name": self.name,
            "name_change": self.name_change,
            "old_task": self.old_task,
            "new_task": self.new_task,
            "old_task_value": self.old_task_value,
            "new_task_value": self.new_task_value,
            "testimonies": [testimony.as_dict() for testimony in self.testimonies],
            "version_link": self.version_link.as_dict() if self.version_link else None,
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self) -> Any:
        return self.as_dict().keys()

    def values(self) -> Any:
        return self.as_dict().values()

    def items(self) -> Any:
        return self.as_dict().items()

    def __getitem__(self, key: str | int | slice) -> Any:
        if isinstance(key, str):
            return self.as_dict()[key]
        return self.entries[key]

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            return key in self.as_dict()
        return key in self.entries

    def __iter__(self) -> Iterator[Testimony]:
        return iter(self.testimonies)

    def __len__(self) -> int:
        return len(self.testimonies)


@dataclass
class RegressionReport:
    """A traceable report of all manifest conversions."""

    entries: list[RegressionEntry] = field(default_factory=list)
    accepted_name_changes: Any = None
    device_sources: Any = None
    old_manifest: Any = field(default=None, repr=False)
    new_manifest: Any = field(default=None, repr=False)

    @property
    def conversions(self) -> list[RegressionEntry]:
        return self.entries

    @property
    def changes(self) -> list[RegressionEntry]:
        return [entry for entry in self.entries if entry.changed]

    @property
    def regressions(self) -> list[RegressionEntry]:
        return self.changes

    @property
    def mismatches(self) -> list[RegressionEntry]:
        return self.changes

    @property
    def unexpected_changes(self) -> list[RegressionEntry]:
        return [
            entry
            for entry in self.entries
            if entry.kind in ("name_changed", "task_changed", "added", "removed", "missing")
        ]

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)

    @property
    def testimonies(self) -> list[Testimony]:
        return [testimony for entry in self.entries for testimony in entry.testimonies]

    @property
    def records(self) -> list[EventAttribution]:
        return [record for entry in self.entries for record in entry.records]

    @property
    def independent_testimonies(self) -> list[Testimony]:
        return [
            testimony
            for entry in self.entries
            if entry.independent_testimonies
            for testimony in entry.testimonies
        ]

    @property
    def version_links(self) -> list[VersionLink]:
        return [entry.version_link for entry in self.entries if entry.version_link is not None]

    @property
    def version_links_by_value(self) -> dict[Any, VersionLink]:
        return {entry.value: entry.version_link for entry in self.entries if entry.version_link is not None}

    @property
    def providers(self) -> set[str]:
        return {entry.provider for entry in self.entries if entry.provider is not None}

    @property
    def provider_versions(self) -> dict[str, set[Any]]:
        result: dict[str, set[Any]] = defaultdict(set)
        for entry in self.entries:
            if entry.provider is not None:
                result[entry.provider].add(entry.version)
        return dict(result)

    @property
    def versions(self) -> set[Any]:
        return {entry.version for entry in self.entries if entry.version is not None}

    @property
    def tasks(self) -> set[Any]:
        return {entry.task for entry in self.entries if entry.task is not None}

    @property
    def task_fields(self) -> set[Any]:
        return self.tasks

    @property
    def trace(self) -> list[dict[str, Any]]:
        return [entry.trace for entry in self.entries]

    @property
    def traceability(self) -> list[dict[str, Any]]:
        return self.trace

    @property
    def valid(self) -> bool:
        return not self.changes

    @property
    def is_valid(self) -> bool:
        return self.valid

    @property
    def report(self) -> RegressionReport:
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [entry.as_dict() for entry in self.entries],
            "conversions": [entry.as_dict() for entry in self.entries],
            "testimonies": [testimony.as_dict() for testimony in self.testimonies],
            "accepted_name_changes": self.accepted_name_changes,
            "device_sources": self.device_sources,
            "providers": sorted(self.providers),
            "versions": sorted(self.versions, key=repr),
            "tasks": sorted(self.tasks, key=repr),
            "valid": self.valid,
        }

    def as_dict(self) -> dict[str, Any]:
        return self.to_dict()

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)

    def keys(self) -> Any:
        return self.to_dict().keys()

    def values(self) -> Any:
        return self.to_dict().values()

    def items(self) -> Any:
        return self.to_dict().items()

    def __iter__(self) -> Iterator[RegressionEntry]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def __getitem__(self, key: str | int | slice) -> Any:
        if isinstance(key, str):
            return self.to_dict()[key]
        return self.entries[key]

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            return key in self.to_dict()
        return key in self.entries


@dataclass
class _ManifestData:
    events: list[EventAttribution] = field(default_factory=list)
    provider: str | None = None
    provider_id: Any = None
    provider_symbol: str | None = None
    source: str | None = None
    tasks: dict[Any, Any] = field(default_factory=dict)
    name: str | None = None


def _event_from(
    obj: Any,
    *,
    provider: str | None = None,
    provider_id: Any = None,
    provider_symbol: str | None = None,
    source: str | None = None,
    manifest: str | None = None,
) -> EventAttribution:
    task_object = _read_deep_field(obj, "task", "Task", "task_field", "TaskName", "task_name", "TaskId")
    task = _task_name(task_object)
    task_value = _task_value(task_object)
    if task_value is None:
        task_value = _read_deep_field(obj, "task_value", "TaskValue", "task_id", "TaskId")
        task_value = _as_int(task_value)

    value = _read_deep_field(obj, "value", "Value", "id", "Id", "event_id", "EventId", "EventID")
    version = _read_deep_field(obj, "version", "Version")
    symbol = _read_deep_field(
        obj,
        "symbol",
        "Symbol",
        "name",
        "event_name",
        "display_name",
        "EventName",
        "eventName",
    )

    provider = _read_field(obj, "provider", "provider_name", "ProviderName", default=provider)
    provider_id = _read_field(
        obj,
        "provider_id",
        "ProviderId",
        "ProviderGuid",
        "ProviderGUID",
        default=provider_id,
    )
    provider_symbol = _read_field(obj, "provider_symbol", "ProviderSymbol", default=provider_symbol)
    source = _read_field(obj, "source", "Source", "device_source", "DeviceSource", default=source)

    raw: dict[str, Any] = {}
    if isinstance(obj, Mapping):
        raw.update(obj)
    elif hasattr(obj, "_asdict"):
        raw.update(obj._asdict())

    return EventAttribution(
        value=_as_int(value),
        version=_as_int(version),
        task=task,
        task_value=task_value,
        symbol=symbol,
        provider=_as_text(provider) if provider is not None else None,
        provider_id=_as_text(provider_id) if provider_id is not None else None,
        provider_symbol=_as_text(provider_symbol) if provider_symbol is not None else None,
        source=_as_text(source) if source is not None else None,
        opcode=_read_deep_field(obj, "opcode", "OpCode", "Opcode"),
        level=_read_deep_field(obj, "level", "Level"),
        channel=_read_deep_field(obj, "channel", "Channel"),
        keywords=_read_deep_field(obj, "keywords", "Keywords"),
        template=_read_deep_field(obj, "template", "Template"),
        manifest=manifest,
        raw=raw,
    )


def _parse_xml_manifest(data: str, name: str | None = None) -> _ManifestData:
    try:
        root = ElementTree.fromstring(data)
    except (ParseError, ValueError) as exc:
        raise ManifestComparisonError(f"Invalid manifest XML: {exc}") from exc

    provider_element = next((element for element in root.iter() if _local_name(element.tag) == "provider"), None)
    if provider_element is None:
        raise ManifestComparisonError("Manifest does not contain a provider")

    provider = provider_element.attrib.get("name")
    provider_id = provider_element.attrib.get("guid")
    provider_symbol = provider_element.attrib.get("symbol")
    source = provider_element.attrib.get("source")

    tasks: dict[Any, Any] = {}
    for task_element in provider_element.iter():
        if _local_name(task_element.tag) != "task":
            continue
        task_name = task_element.attrib.get("name")
        task_value = _as_int(task_element.attrib.get("value"))
        if task_name is not None:
            tasks[task_name] = task_value
            tasks[str(task_name)] = task_value
        if task_value is not None:
            tasks[task_value] = task_name
            tasks[str(task_value)] = task_name

    events = []
    for event_element in provider_element.iter():
        if _local_name(event_element.tag) != "event":
            continue

        attr = event_element.attrib
        task_name = attr.get("task")
        if task_name == "None":
            task_name = None
        if task_name is None:
            task_value = None
        elif task_name in tasks:
            task_value = tasks[task_name]
        else:
            task_value = _as_int(task_name)
            if task_value == task_name:
                task_value = None

        events.append(
            EventAttribution(
                value=_as_int(attr.get("value")),
                version=_as_int(attr.get("version", 0)),
                task=task_name,
                task_value=task_value,
                symbol=attr.get("symbol"),
                provider=provider,
                provider_id=provider_id,
                provider_symbol=provider_symbol,
                source=source,
                opcode=attr.get("opcode"),
                level=attr.get("level"),
                channel=attr.get("channel"),
                keywords=attr.get("keywords"),
                template=attr.get("template"),
                manifest=name,
                raw=dict(attr),
            )
        )

    return _ManifestData(
        events=events,
        provider=provider,
        provider_id=provider_id,
        provider_symbol=provider_symbol,
        source=source,
        tasks=tasks,
        name=name,
    )


def _parse_module_manifest(module: Any) -> _ManifestData:
    provider = _read_field(module, "PROVIDER_NAME", "provider_name", "provider", "name")
    provider_id = _read_field(module, "PROVIDER_GUID", "provider_id", "guid", "provider_guid")
    provider_symbol = _read_field(module, "PROVIDER_SYMBOL", "provider_symbol", "symbol")
    source = _read_field(module, "PROVIDER_SOURCE", "source", "device_source")
    events_object = _read_field(module, "EVENTS", "events")

    if isinstance(provider, Mapping):
        provider_id = _read_field(provider, "guid", "id", "provider_id", default=provider_id)
        provider_symbol = _read_field(provider, "symbol", "provider_symbol", default=provider_symbol)
        source = _read_field(provider, "source", "device_source", default=source)
        provider = _read_field(provider, "name", "provider_name", "provider")

    tasks: dict[Any, Any] = {}
    tasks_object = _read_field(module, "TASKS", "tasks", default={})
    if isinstance(tasks_object, Mapping):
        for task_name, task_value in tasks_object.items():
            task_name = _task_name(task_name)
            task_value = _as_int(_task_value(task_value) or task_value)
            tasks[task_name] = task_value
            tasks[str(task_name)] = task_value
            tasks[task_value] = task_name
            tasks[str(task_value)] = task_name

    events = []
    if isinstance(events_object, Mapping):
        for key, event in events_object.items():
            value = version = None
            if isinstance(key, tuple) and len(key) >= 2:
                value, version = key[0], key[1]
            if isinstance(event, (str, bytes)):
                parsed = EventAttribution(
                    value=_as_int(value),
                    version=_as_int(version),
                    symbol=_as_text(event),
                    provider=_as_text(provider) if provider is not None else None,
                    provider_id=_as_text(provider_id) if provider_id is not None else None,
                    provider_symbol=_as_text(provider_symbol) if provider_symbol is not None else None,
                    source=_as_text(source) if source is not None else None,
                )
            elif isinstance(event, (tuple, list)) and not hasattr(event, "_fields"):
                parsed = EventAttribution(
                    value=_as_int(value),
                    version=_as_int(version),
                    symbol=_as_text(event[0]) if len(event) > 0 else None,
                    task=event[1] if len(event) > 1 else None,
                    provider=_as_text(provider) if provider is not None else None,
                    provider_id=_as_text(provider_id) if provider_id is not None else None,
                    provider_symbol=_as_text(provider_symbol) if provider_symbol is not None else None,
                    source=_as_text(source) if source is not None else None,
                )
            else:
                parsed = _event_from(
                    event,
                    provider=provider,
                    provider_id=provider_id,
                    provider_symbol=provider_symbol,
                    source=source,
                )
            if parsed.value is None:
                parsed = replace(parsed, value=_as_int(value))
            if parsed.version is None:
                parsed = replace(parsed, version=_as_int(version))
            if parsed.task_value is None and parsed.task in tasks:
                parsed = replace(parsed, task_value=tasks[parsed.task])
            events.append(parsed)
    elif events_object is not None:
        for event in events_object:
            parsed = _event_from(
                event,
                provider=provider,
                provider_id=provider_id,
                provider_symbol=provider_symbol,
                source=source,
            )
            if parsed.task_value is None and parsed.task in tasks:
                parsed = replace(parsed, task_value=tasks[parsed.task])
            events.append(parsed)

    return _ManifestData(
        events=events,
        provider=_as_text(provider) if provider is not None else None,
        provider_id=_as_text(provider_id) if provider_id is not None else None,
        provider_symbol=_as_text(provider_symbol) if provider_symbol is not None else None,
        source=_as_text(source) if source is not None else None,
        tasks=tasks,
    )


def _parse_manifest(manifest: Any) -> _ManifestData:
    if isinstance(manifest, _ManifestData):
        return manifest

    if isinstance(manifest, str):
        text = manifest
        name = None
        if "<" not in text:
            path = Path(text)
            name = str(path)
            try:
                text = path.read_text()
            except OSError as exc:
                raise ManifestComparisonError(f"Unable to read manifest {path}: {exc}") from exc
        return _parse_xml_manifest(text, name)

    if isinstance(manifest, (bytes, bytearray)):
        try:
            text = bytes(manifest).decode()
        except UnicodeDecodeError as exc:
            raise ManifestComparisonError(f"Invalid manifest data: {exc}") from exc
        return _parse_xml_manifest(text)

    if isinstance(manifest, Path):
        try:
            text = manifest.read_text()
        except OSError as exc:
            raise ManifestComparisonError(f"Unable to read manifest {manifest}: {exc}") from exc
        return _parse_xml_manifest(text, str(manifest))

    if isinstance(manifest, types.ModuleType) or hasattr(manifest, "EVENTS"):
        return _parse_module_manifest(manifest)

    if hasattr(manifest, "tag") and hasattr(manifest, "iter"):
        return _parse_xml_manifest(tostring(manifest, encoding="unicode"))

    if hasattr(manifest, "read"):
        data = manifest.read()
        if isinstance(data, (bytes, bytearray)):
            try:
                data = bytes(data).decode()
            except UnicodeDecodeError as exc:
                raise ManifestComparisonError(f"Invalid manifest data: {exc}") from exc
        return _parse_xml_manifest(data)

    if isinstance(manifest, Mapping):
        if any(key in manifest for key in ("EVENTS", "events", "provider", "provider_id", "tasks")):
            return _parse_module_manifest(manifest)
        if all(isinstance(key, tuple) for key in manifest):
            return _parse_module_manifest({"EVENTS": manifest})
        if any(key in manifest for key in ("value", "id", "symbol", "task")):
            event = _event_from(manifest)
            return _ManifestData(
                events=[event],
                provider=event.provider,
                provider_id=event.provider_id,
                provider_symbol=event.provider_symbol,
                source=event.source,
            )
        if manifest:
            events = []
            for key, value in manifest.items():
                if isinstance(value, (str, bytes)):
                    event = EventAttribution(value=_as_int(key), symbol=_as_text(value))
                else:
                    event = _event_from(value)
                    if event.value is None:
                        event = replace(event, value=_as_int(key))
                events.append(event)
            first = events[0] if events else None
            return _ManifestData(
                events=events,
                provider=first.provider if first else None,
                provider_id=first.provider_id if first else None,
                provider_symbol=first.provider_symbol if first else None,
                source=first.source if first else None,
            )

    if isinstance(manifest, Iterable):
        events = [
            _event_from(event)
            for event in manifest
            if not isinstance(event, (str, bytes)) or "<" in str(event)
        ]
        first = events[0] if events else None
        return _ManifestData(
            events=events,
            provider=first.provider if first else None,
            provider_id=first.provider_id if first else None,
            provider_symbol=first.provider_symbol if first else None,
            source=first.source if first else None,
        )

    if any(hasattr(manifest, name) for name in ("value", "id", "symbol", "task")):
        event = _event_from(manifest)
        return _ManifestData(events=[event])

    raise ManifestComparisonError(f"Unsupported manifest type: {type(manifest).__name__}")


def _normalize_name_changes(changes: Any) -> dict[str, set[Any]]:
    normalized: dict[str, set[Any]] = defaultdict(set)
    if changes is None:
        return normalized

    if callable(changes):
        normalized["__callable__"].add(changes)
        return normalized

    if isinstance(changes, (set, frozenset, list, tuple)) and all(isinstance(name, str) for name in changes):
        normalized["__any__"].update(changes)
        return normalized

    items: Iterable[Any]
    if isinstance(changes, Mapping):
        old_keys = {"old", "old_name", "from", "before"}
        new_keys = {"new", "new_name", "to", "after"}
        if old_keys & set(changes) and new_keys & set(changes):
            old_name = _read_field(changes, *old_keys)
            new_name = _read_field(changes, *new_keys)
            items = [(old_name, new_name)]
        else:
            expanded = []
            for old_name, new_names in changes.items():
                if isinstance(new_names, str) or not isinstance(new_names, Iterable):
                    expanded.append((old_name, new_names))
                else:
                    expanded.extend((old_name, new_name) for new_name in new_names)
            items = expanded
    elif isinstance(changes, (str, bytes)):
        raise ManifestComparisonError("Accepted name changes must be a mapping or an iterable of pairs")
    else:
        items = changes

    for item in items:
        if isinstance(item, Mapping):
            old_name = _read_field(item, "old", "old_name", "from", "before")
            new_name = _read_field(item, "new", "new_name", "to", "after")
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            old_name, new_name = item
        else:
            raise ManifestComparisonError(f"Invalid accepted name change: {item!r}")

        if old_name is None or new_name is None:
            raise ManifestComparisonError(f"Invalid accepted name change: {item!r}")

        normalized[str(old_name)].add(str(new_name))

    return normalized


def _name_change_accepted(changes: dict[str, set[Any]], old_name: Any, new_name: Any) -> bool:
    if old_name is None or new_name is None:
        return old_name == new_name
    if old_name == new_name:
        return True
    if callable_changes := changes.get("__callable__"):
        for change in callable_changes:
            try:
                accepted = change(old_name, new_name)
            except TypeError:
                accepted = change((old_name, new_name))
            if accepted:
                return True
    if new_name in changes.get("__any__", set()):
        return True
    return str(new_name) in changes.get(str(old_name), set())


def _source_from_mapping(mapping: Mapping[Any, Any], event: EventAttribution, side: str) -> str | None:
    if side in mapping or f"{side}_source" in mapping:
        side_mapping = mapping.get(side, mapping.get(f"{side}_source"))
        if isinstance(side_mapping, str):
            return side_mapping
        if isinstance(side_mapping, Mapping):
            return _source_from_mapping(side_mapping, event, side)

    keys = [
        event.value,
        str(event.value),
        _value_key(event.value),
        event.symbol,
        event.provider,
        event.provider_id,
        _value_key(event.provider),
        _value_key(event.provider_id),
        event.provider_uuid,
        (event.value, event.version),
        (str(event.value), event.version),
        (_value_key(event.value), event.version),
        (event.value, event.version, event.task),
    ]
    for key in keys:
        if key not in mapping:
            continue
        value = mapping[key]
        if isinstance(value, Mapping):
            for side_key in (side, f"{side}_source", "source", "device_source", "value"):
                if side_key in value:
                    side_value = value[side_key]
                    if isinstance(side_value, Mapping):
                        source = _read_field(side_value, "source", "device_source", "name")
                        return _as_text(source) if source is not None else None
                    return _as_text(side_value)
            continue
        if isinstance(value, (tuple, list)) and len(value) == 2:
            return _as_text(value[0] if side == "old" else value[1])
        if isinstance(value, str):
            return value
        source = _read_field(value, "source", "device_source", "name")
        if source is not None:
            return _as_text(source)

    return None


def _resolve_source(device_sources: Any, event: EventAttribution | None, side: str) -> str | None:
    if event is None:
        return None
    if device_sources is None:
        return event.source
    if isinstance(device_sources, str):
        return device_sources
    if isinstance(device_sources, (tuple, list)) and len(device_sources) == 2 and all(
        isinstance(source, str) for source in device_sources
    ):
        return device_sources[0] if side == "old" else device_sources[1]
    if isinstance(device_sources, Mapping):
        return _source_from_mapping(device_sources, event, side) or event.source
    if isinstance(device_sources, Iterable):
        for entry in device_sources:
            provider = _read_field(entry, "provider", "provider_name", "provider_id")
            available = {_value_key(event.provider), _value_key(event.provider_id)}
            if provider is not None and _value_key(provider) not in available:
                continue
            source = _read_field(entry, f"{side}_source", "source", "device_source", "name")
            if source is not None:
                return _as_text(source)
    return event.source


def _tasks_match(old: EventAttribution, new: EventAttribution) -> bool:
    old_task = _task_name(old.task)
    new_task = _task_name(new.task)
    old_value = _as_int(old.task_value)
    new_value = _as_int(new.task_value)

    if old_task == new_task:
        return True
    if old_value is not None and new_value is not None and _value_key(old_value) == _value_key(new_value):
        return True
    if old_task is not None and new_value is not None and _value_key(_as_int(old_task)) == _value_key(new_value):
        return True
    if new_task is not None and old_value is not None and _value_key(_as_int(new_task)) == _value_key(old_value):
        return True
    return False


def _task_key(event: EventAttribution) -> Any:
    if event.task_value is not None:
        return ("value", _value_key(event.task_value))
    if event.task is not None:
        task_value = _as_int(event.task)
        if task_value != event.task:
            return ("value", _value_key(task_value))
        return ("name", _value_key(event.task))
    return ("name", None)


def _event_key(event: EventAttribution) -> Any:
    provider = _value_key(event.provider_id) if event.provider_id is not None else _value_key(event.provider)
    return (provider, _value_key(event.value), _value_key(event.version))


def _provider_matches(descriptor_provider: Any, event: EventAttribution) -> bool:
    if descriptor_provider is None:
        return True
    wanted = {_value_key(descriptor_provider)}
    available = {_value_key(event.provider), _value_key(event.provider_id), _value_key(event.provider_symbol)}
    return bool(wanted & available)


def _descriptor_value(descriptor: Any) -> Any:
    return _read_deep_field(descriptor, "value", "Value", "id", "Id", "event_id", "EventId", "EventID")


def _descriptor_version(descriptor: Any) -> Any:
    return _read_deep_field(descriptor, "version", "Version")


def _descriptor_task(descriptor: Any) -> Any:
    return _read_deep_field(descriptor, "task", "Task", "task_field", "TaskName", "task_name", "TaskId")


def _descriptor_symbol(descriptor: Any) -> Any:
    return _read_deep_field(
        descriptor,
        "symbol",
        "Symbol",
        "name",
        "event_name",
        "display_name",
        "EventName",
        "eventName",
    )


def _descriptor_provider(descriptor: Any) -> Any:
    return _read_field(
        descriptor,
        "provider",
        "provider_name",
        "provider_id",
        "ProviderId",
        "ProviderGUID",
    )


def _filter_candidates(descriptor: Any, candidates: list[EventAttribution]) -> list[EventAttribution]:
    value = _as_int(_descriptor_value(descriptor))
    version = _as_int(_descriptor_version(descriptor))
    provider = _descriptor_provider(descriptor)

    filtered = [
        event
        for event in candidates
        if (value is None or _value_key(event.value) == _value_key(value))
        and (version is None or _value_key(event.version) == _value_key(version))
        and _provider_matches(provider, event)
    ]
    if not filtered and version is not None:
        filtered = [
            event
            for event in candidates
            if (value is None or _value_key(event.value) == _value_key(value)) and _provider_matches(provider, event)
        ]
    if not filtered:
        return []
    if len(filtered) == 1:
        return filtered

    task = _descriptor_task(descriptor)
    if task is not None:
        task_matches = [event for event in filtered if _task_matches(task, event)]
        if task_matches:
            filtered = task_matches
            if len(filtered) == 1:
                return filtered

    symbol = _descriptor_symbol(descriptor)
    if symbol is not None:
        symbol_matches = [event for event in filtered if event.symbol == symbol]
        if symbol_matches:
            filtered = symbol_matches
            if len(filtered) == 1:
                return filtered

    opcode = _read_deep_field(descriptor, "opcode", "OpCode", "Opcode")
    if opcode is not None:
        opcode_matches = [event for event in filtered if event.opcode == opcode]
        if opcode_matches:
            filtered = opcode_matches

    return filtered


def _task_matches(descriptor_task: Any, event: EventAttribution) -> bool:
    task_name = _task_name(descriptor_task)
    task_value = _task_value(descriptor_task)
    wanted = _as_int(task_name)

    if task_name is not None and event.task is not None and _value_key(task_name) == _value_key(event.task):
        return True
    if (
        task_value is not None
        and event.task_value is not None
        and _value_key(task_value) == _value_key(event.task_value)
    ):
        return True
    if wanted != task_name and event.task_value is not None and _value_key(wanted) == _value_key(event.task_value):
        return True
    if wanted != task_name and event.task is not None and _value_key(wanted) == _value_key(_as_int(event.task)):
        return True
    return False


def _classify(
    old: EventAttribution | None,
    new: EventAttribution | None,
    changes: dict[str, set[Any]],
) -> tuple[str, bool]:
    if old is None and new is None:
        return ("missing", False)
    if old is None:
        return ("added", False)
    if new is None:
        return ("removed", False)
    if not _tasks_match(old, new):
        return ("task_changed", False)
    if _value_key(old.version) != _value_key(new.version):
        return ("version_changed", False)
    if old.symbol != new.symbol:
        accepted = _name_change_accepted(changes, old.symbol, new.symbol)
        return (("renamed" if accepted else "name_changed"), accepted)
    return ("unchanged", True)


def _build_entry(
    descriptor: Any,
    old: EventAttribution | None,
    new: EventAttribution | None,
    changes: dict[str, set[str]],
    device_sources: Any,
) -> RegressionEntry:
    kind, accepted = _classify(old, new, changes)
    old_source = _resolve_source(device_sources, old, "old")
    new_source = _resolve_source(device_sources, new, "new")
    record = new or old

    version_link = None
    if old is not None and new is not None and kind in ("renamed", "name_changed", "version_changed"):
        reason = "version" if kind == "version_changed" else "display_name"
        version_link = VersionLink(
            old_version=old.version,
            new_version=new.version,
            old_value=old.value,
            new_value=new.value,
            old_symbol=old.symbol,
            new_symbol=new.symbol,
            reason=reason,
        )

    return RegressionEntry(
        descriptor=descriptor,
        old=old,
        new=new,
        kind=kind,
        accepted_name_change=accepted,
        independent_testimonies=kind == "task_changed",
        version_link=version_link,
        value=record.value if record else _descriptor_value(descriptor),
        version=record.version if record else _descriptor_version(descriptor),
        task=record.task_field if record else _descriptor_task(descriptor),
        task_value=record.task_value if record else _task_value(_descriptor_task(descriptor)),
        provider=(record.provider if record else _descriptor_provider(descriptor)),
        provider_id=record.provider_id if record else _read_field(descriptor, "provider_id", "ProviderId"),
        source=new_source if new_source is not None else old_source,
        old_source=old_source,
        new_source=new_source,
    )


def _pair_by_symbol(
    old_events: list[EventAttribution],
    new_events: list[EventAttribution],
) -> tuple[list[tuple[EventAttribution, EventAttribution]], list[EventAttribution], list[EventAttribution]]:
    pairs = []
    old_by_symbol: dict[Any, list[EventAttribution]] = defaultdict(list)
    for event in old_events:
        old_by_symbol[event.symbol].append(event)

    remaining_new = []
    for event in new_events:
        matches = old_by_symbol.get(event.symbol)
        if matches:
            pairs.append((matches.pop(0), event))
        else:
            remaining_new.append(event)

    remaining_old = [event for events in old_by_symbol.values() for event in events]
    return pairs, remaining_old, remaining_new


def _pair_event_lists(
    old_events: list[EventAttribution],
    new_events: list[EventAttribution],
    descriptor: Any,
    changes: dict[str, set[str]],
    device_sources: Any,
) -> list[RegressionEntry]:
    entries: list[RegressionEntry] = []
    if not old_events and not new_events:
        return [_build_entry(descriptor, None, None, changes, device_sources)]

    if len(old_events) == 1 and len(new_events) == 1:
        return [_build_entry(descriptor, old_events[0], new_events[0], changes, device_sources)]

    old_by_task: dict[Any, list[EventAttribution]] = defaultdict(list)
    new_by_task: dict[Any, list[EventAttribution]] = defaultdict(list)
    for event in old_events:
        old_by_task[_task_key(event)].append(event)
    for event in new_events:
        new_by_task[_task_key(event)].append(event)

    for task_key in list(old_by_task) + [key for key in new_by_task if key not in old_by_task]:
        old_group = old_by_task.get(task_key, [])
        new_group = new_by_task.get(task_key, [])
        if not old_group:
            entries.extend(_build_entry(descriptor, None, event, changes, device_sources) for event in new_group)
            continue
        if not new_group:
            entries.extend(_build_entry(descriptor, event, None, changes, device_sources) for event in old_group)
            continue

        pairs, remaining_old, remaining_new = _pair_by_symbol(old_group, new_group)
        entries.extend(_build_entry(descriptor, old, new, changes, device_sources) for old, new in pairs)

        if remaining_old and remaining_new:
            pair_count = min(len(remaining_old), len(remaining_new))
            for index in range(pair_count):
                entries.append(
                    _build_entry(
                        descriptor,
                        remaining_old[index],
                        remaining_new[index],
                        changes,
                        device_sources,
                    )
                )
            entries.extend(
                _build_entry(descriptor, event, None, changes, device_sources)
                for event in remaining_old[pair_count:]
            )
            entries.extend(
                _build_entry(descriptor, None, event, changes, device_sources)
                for event in remaining_new[pair_count:]
            )
        else:
            entries.extend(_build_entry(descriptor, event, None, changes, device_sources) for event in remaining_old)
            entries.extend(_build_entry(descriptor, None, event, changes, device_sources) for event in remaining_new)

    unmatched_old = [
        event for task_key, events in old_by_task.items() if task_key not in new_by_task for event in events
    ]
    unmatched_new = [
        event for task_key, events in new_by_task.items() if task_key not in old_by_task for event in events
    ]

    if unmatched_old and unmatched_new:
        entries = [entry for entry in entries if entry.old not in unmatched_old and entry.new not in unmatched_new]
        pairs, remaining_old, remaining_new = _pair_by_symbol(unmatched_old, unmatched_new)
        entries.extend(_build_entry(descriptor, old, new, changes, device_sources) for old, new in pairs)
        pair_count = min(len(remaining_old), len(remaining_new))
        for index in range(pair_count):
            entries.append(
                _build_entry(descriptor, remaining_old[index], remaining_new[index], changes, device_sources)
            )
        entries.extend(
            _build_entry(descriptor, event, None, changes, device_sources) for event in remaining_old[pair_count:]
        )
        entries.extend(
            _build_entry(descriptor, None, event, changes, device_sources) for event in remaining_new[pair_count:]
        )

    return entries


def _descriptor_entries(
    descriptor: Any,
    old_manifest: _ManifestData,
    new_manifest: _ManifestData,
    changes: dict[str, set[str]],
    device_sources: Any,
) -> list[RegressionEntry]:
    descriptor = _normalize_descriptor(descriptor)
    old_candidates = _filter_candidates(descriptor, old_manifest.events)
    new_candidates = _filter_candidates(descriptor, new_manifest.events)
    return _pair_event_lists(old_candidates, new_candidates, descriptor, changes, device_sources)


def _normalize_descriptor(descriptor: Any) -> Any:
    if not isinstance(descriptor, tuple) or hasattr(descriptor, "_fields"):
        return descriptor

    normalized = {"value": descriptor[0] if len(descriptor) > 0 else None}
    if len(descriptor) > 1:
        normalized["version"] = descriptor[1]
    if len(descriptor) > 2:
        normalized["task"] = descriptor[2]
    if len(descriptor) > 3:
        normalized["symbol"] = descriptor[3]
    return normalized


def _auto_entries(
    old_manifest: _ManifestData,
    new_manifest: _ManifestData,
    changes: dict[str, set[str]],
    device_sources: Any,
) -> list[RegressionEntry]:
    old_by_key: dict[Any, list[EventAttribution]] = OrderedDict()
    new_by_key: dict[Any, list[EventAttribution]] = OrderedDict()
    for event in old_manifest.events:
        old_by_key.setdefault(_event_key(event), []).append(event)
    for event in new_manifest.events:
        new_by_key.setdefault(_event_key(event), []).append(event)

    entries: list[RegressionEntry] = []
    for key in list(old_by_key) + [key for key in new_by_key if key not in old_by_key]:
        entries.extend(
            _pair_event_lists(
                old_by_key.get(key, []),
                new_by_key.get(key, []),
                key,
                changes,
                device_sources,
            )
        )
    return entries


class ManifestComparator:
    """Compare event attribution in two valid provider manifests."""

    def __init__(
        self,
        old: Any = None,
        new: Any = None,
        *,
        accepted_name_changes: Any = None,
        device_sources: Any = None,
        descriptors: Any = None,
        **kwargs: Any,
    ):
        manifest_pair = kwargs.pop("manifests", None) or kwargs.pop("manifest_pair", None)
        if isinstance(manifest_pair, (tuple, list)) and len(manifest_pair) == 2:
            old = _first_not_none(old, manifest_pair[0])
            new = _first_not_none(new, manifest_pair[1])

        self.old = _first_not_none(
            old,
            kwargs.pop("old_manifest", None),
            kwargs.pop("before", None),
            kwargs.pop("reference", None),
            kwargs.pop("manifest_a", None),
            kwargs.pop("manifest_old", None),
            kwargs.pop("source_manifest", None),
            kwargs.pop("reference_manifest", None),
        )
        self.new = _first_not_none(
            new,
            kwargs.pop("new_manifest", None),
            kwargs.pop("after", None),
            kwargs.pop("candidate", None),
            kwargs.pop("manifest_b", None),
            kwargs.pop("manifest_new", None),
            kwargs.pop("target_manifest", None),
            kwargs.pop("candidate_manifest", None),
        )
        self.accepted_name_changes = _first_not_none(
            accepted_name_changes,
            kwargs.pop("name_changes", None),
            kwargs.pop("accepted_renames", None),
            kwargs.pop("allowed_renames", None),
            kwargs.pop("authorized_renames", None),
            kwargs.pop("renames", None),
            kwargs.pop("allowed_name_changes", None),
        )
        self.device_sources = _first_not_none(
            device_sources,
            kwargs.pop("sources", None),
            kwargs.pop("source_map", None),
            kwargs.pop("device_source_map", None),
            kwargs.pop("device_provenance", None),
            kwargs.pop("provenance", None),
        )
        self.descriptors = _first_not_none(
            descriptors,
            kwargs.pop("event_descriptors", None),
            kwargs.pop("descriptor", None),
        )
        self.options = kwargs

    def compare(
        self,
        descriptors: Any = None,
        *,
        accepted_name_changes: Any = None,
        device_sources: Any = None,
        **kwargs: Any,
    ) -> RegressionReport:
        raw_changes = _first_not_none(
            accepted_name_changes,
            kwargs.pop("name_changes", None),
            self.accepted_name_changes,
        )
        changes = _normalize_name_changes(raw_changes)
        sources = _first_not_none(device_sources, kwargs.pop("sources", None), self.device_sources)
        descriptors = _first_not_none(
            descriptors,
            kwargs.pop("event_descriptors", None),
            kwargs.pop("descriptor", None),
            self.descriptors,
        )
        strict = bool(
            _first_not_none(
                kwargs.pop("strict", None),
                kwargs.pop("raise_on_mismatch", None),
                self.options.get("strict"),
                False,
            )
        )

        old_manifest = _parse_manifest(self.old)
        new_manifest = _parse_manifest(self.new)

        if descriptors is None:
            entries = _auto_entries(old_manifest, new_manifest, changes, sources)
        else:
            entries = []
            for descriptor in _coerce_descriptors(descriptors):
                entries.extend(_descriptor_entries(descriptor, old_manifest, new_manifest, changes, sources))

        report = RegressionReport(
            entries=entries,
            accepted_name_changes=raw_changes,
            device_sources=sources,
            old_manifest=self.old,
            new_manifest=self.new,
        )
        if strict and report.changes:
            error = EventAttributionError("Event attribution changed between manifests")
            error.report = report
            raise error
        return report

    __call__ = compare


def _first_not_none(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


def _coerce_descriptors(descriptors: Any) -> list[Any]:
    if descriptors is None:
        return []
    if isinstance(descriptors, Mapping):
        if any(key in descriptors for key in ("value", "id", "symbol", "task", "version", "descriptor")):
            return [descriptors]
        return list(descriptors.values())
    if isinstance(descriptors, (str, bytes)):
        return [descriptors]
    if isinstance(descriptors, tuple) and not hasattr(descriptors, "_fields"):
        if (
            2 <= len(descriptors) <= 4
            and not isinstance(descriptors[0], (tuple, list, Mapping))
            and not _looks_like_descriptor(descriptors[0])
        ):
            return [descriptors]
        return list(descriptors)
    if hasattr(descriptors, "__iter__"):
        return [item if isinstance(item, tuple) else _normalize_descriptor(item) for item in descriptors]
    return [descriptors]


def _looks_like_descriptor(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(key in value for key in ("value", "id", "symbol", "task", "version", "descriptor"))
    if isinstance(value, (str, bytes, Path, types.ModuleType)):
        return False
    return any(hasattr(value, name) for name in ("value", "id", "symbol", "task", "version", "descriptor"))


def _looks_like_descriptor_collection(value: Any) -> bool:
    if isinstance(value, (Mapping, str, bytes, Path, types.ModuleType)) or not isinstance(value, Iterable):
        return False
    items = list(value)
    return bool(items) and all(_looks_like_descriptor(item) for item in items)


def _is_manifest_container(value: Any) -> bool:
    if isinstance(value, (str, bytes, bytearray, Path, types.ModuleType)):
        return True
    if isinstance(value, Mapping):
        return any(key in value for key in ("EVENTS", "events", "provider", "provider_id", "tasks"))
    return False


def compare_manifests(
    old: Any = None,
    new: Any = None,
    descriptors: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionReport:
    """Compare event attribution before and after a manifest conversion.

    Both manifests are retained in the report.  Descriptors are optional; if they are omitted every event in either
    manifest is compared.  Supplying descriptors restricts the report to the events that the caller needs to verify.
    """
    manifest_pair = kwargs.pop("manifests", None) or kwargs.pop("manifest_pair", None)
    if isinstance(manifest_pair, (tuple, list)) and len(manifest_pair) == 2:
        old = _first_not_none(old, manifest_pair[0])
        new = _first_not_none(new, manifest_pair[1])

    old_manifest = _first_not_none(
        old,
        kwargs.pop("old_manifest", None),
        kwargs.pop("before", None),
        kwargs.pop("reference", None),
        kwargs.pop("manifest_a", None),
        kwargs.pop("manifest_old", None),
        kwargs.pop("source_manifest", None),
        kwargs.pop("reference_manifest", None),
    )
    new_manifest = _first_not_none(
        new,
        kwargs.pop("new_manifest", None),
        kwargs.pop("after", None),
        kwargs.pop("candidate", None),
        kwargs.pop("manifest_b", None),
        kwargs.pop("manifest_new", None),
        kwargs.pop("target_manifest", None),
        kwargs.pop("candidate_manifest", None),
    )
    descriptors = _first_not_none(
        descriptors,
        kwargs.pop("event_descriptors", None),
        kwargs.pop("descriptor", None),
    )

    if (
        descriptors is not None
        and _looks_like_descriptor_collection(old_manifest)
        and _is_manifest_container(new_manifest)
        and _is_manifest_container(descriptors)
    ):
        descriptors, old_manifest, new_manifest = old_manifest, new_manifest, descriptors
    elif (
        _looks_like_descriptor(old_manifest)
        and _is_manifest_container(new_manifest)
        and _is_manifest_container(descriptors)
    ):
        descriptors, old_manifest, new_manifest = old_manifest, new_manifest, descriptors
    elif new_manifest is None and _looks_like_descriptor_collection(new):
        descriptors, old_manifest, new_manifest = new, old_manifest, kwargs.pop("manifest_b", None)

    comparator = ManifestComparator(
        old_manifest,
        new_manifest,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        descriptors=descriptors,
        **kwargs,
    )
    return comparator.compare()


def compare_manifest(
    old: Any = None,
    new: Any = None,
    descriptors: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionReport:
    return compare_manifests(
        old,
        new,
        descriptors,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        **kwargs,
    )


def compare_descriptors(
    descriptors: Any = None,
    old: Any = None,
    new: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionReport:
    descriptors = _first_not_none(descriptors, kwargs.pop("event_descriptors", None), kwargs.pop("descriptor", None))
    return compare_manifests(
        old,
        new,
        descriptors,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        **kwargs,
    )


def compare_descriptor(
    descriptor: Any = None,
    old: Any = None,
    new: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionEntry:
    descriptor = _first_not_none(descriptor, kwargs.pop("event_descriptor", None), kwargs.pop("descriptors", None))
    report = compare_descriptors(
        [descriptor],
        old,
        new,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        **kwargs,
    )
    if not report.entries:
        return RegressionEntry(descriptor=descriptor, kind="missing")
    return report.entries[0]


def compare_files(
    old: str | Path = None,
    new: str | Path = None,
    descriptors: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionReport:
    return compare_manifests(
        old,
        new,
        descriptors,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        **kwargs,
    )


def compare_xml(
    old: str = None,
    new: str = None,
    descriptors: Any = None,
    *,
    accepted_name_changes: Any = None,
    device_sources: Any = None,
    **kwargs: Any,
) -> RegressionReport:
    return compare_manifests(
        old,
        new,
        descriptors,
        accepted_name_changes=accepted_name_changes,
        device_sources=device_sources,
        **kwargs,
    )


compare = compare_manifests
compare_events = compare_descriptors
compare_event_attribution = compare_manifests
compare_attribution = compare_manifests
compare_event_manifests = compare_manifests
compare_event_records = compare_manifests
compare_records = compare_manifests
compare_event_descriptors = compare_descriptors
verify_event_attribution = compare_manifests
build_regression_report = compare_manifests
build_comparison_report = compare_manifests
diff = compare_manifests
diff_manifest = compare_manifests
diff_manifests = compare_manifests
compare_manifest_files = compare_files
verify_conversion = compare_manifests
regression_report = compare_manifests
Comparison = RegressionReport
ComparisonReport = RegressionReport
ManifestComparisonReport = RegressionReport
AttributionReport = RegressionReport
EventAttributionReport = RegressionReport
ManifestDiffReport = RegressionReport
ManifestComparison = RegressionReport
ManifestDiff = RegressionReport
ComparisonResult = RegressionReport
EventDescriptorComparison = RegressionEntry
EventDescriptorDiff = RegressionEntry
EventAttributionComparison = RegressionEntry
AttributionComparison = RegressionEntry
EventTestimony = Testimony
EventEvidence = Testimony
EventEvidenceRecord = Testimony
AttributionEvidence = Testimony
EvidenceRecord = Testimony
TestimonyRecord = Testimony
Evidence = Testimony
EventVersionLink = VersionLink
VersionBridge = VersionLink
EventVersionBridge = VersionLink
VersionHandoff = VersionLink
ManifestEventAttribution = EventAttribution


class _CallableModule(types.ModuleType):
    def __call__(self, *args: Any, **kwargs: Any) -> RegressionReport:
        return compare_manifests(*args, **kwargs)


sys.modules[__name__].__class__ = _CallableModule


__all__ = [
    "Comparison",
    "ComparisonReport",
    "ComparisonResult",
    "AttributionComparison",
    "AttributionReport",
    "Evidence",
    "EventAttribution",
    "EventAttributionComparison",
    "EventAttributionReport",
    "EventDescriptorComparison",
    "EventEvidence",
    "EventTestimony",
    "EventVersionBridge",
    "EventVersionLink",
    "ManifestEventAttribution",
    "ManifestComparison",
    "ManifestComparator",
    "ManifestComparisonReport",
    "ManifestDiff",
    "ManifestEvent",
    "RegressionEntry",
    "RegressionReport",
    "Testimony",
    "VersionLink",
    "VersionBridge",
    "build_comparison_report",
    "build_regression_report",
    "compare",
    "compare_attribution",
    "compare_descriptor",
    "compare_descriptors",
    "compare_event_attribution",
    "compare_event_descriptors",
    "compare_event_manifests",
    "compare_event_records",
    "compare_events",
    "compare_files",
    "compare_manifest",
    "compare_manifest_files",
    "compare_manifests",
    "compare_records",
    "compare_xml",
    "diff",
    "diff_manifest",
    "diff_manifests",
    "regression_report",
    "verify_event_attribution",
    "verify_conversion",
]
