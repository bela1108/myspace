from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PureWindowsPath
from typing import TYPE_CHECKING, Any
from uuid import UUID

from dissect.etl import manifest

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from datetime import datetime

    from dissect.etl.etl import Event
    from dissect.etl.headers.headers import Header


class Verdict(str, Enum):
    """The result of checking a single event.

    ``NOT_PROVIDED`` is deliberately separate from ``MISMATCH``: an event for
    which the provider did not emit the identifying field is not evidence that
    the process was absent.
    """

    HIT = "hit"
    MISMATCH = "mismatch"
    NOT_PROVIDED = "not_provided"

    # Common spellings used by callers and report consumers.
    MATCH = "hit"  # noqa: PIE796
    CERTAIN_MISMATCH = "mismatch"  # noqa: PIE796
    NO_MATCH = "mismatch"  # noqa: PIE796
    UNKNOWN = "not_provided"  # noqa: PIE796
    FIELD_NOT_PROVIDED = "not_provided"  # noqa: PIE796
    MISSING = "not_provided"  # noqa: PIE796


PID_FIELDS = (
    "ProcessId",
    "ProcessID",
    "PID",
    "Pid",
    "process_id",
    "processId",
    "TargetProcessId",
    "TargetProcessID",
    "TargetPid",
    "TargetPID",
)
PID_HEADER_FIELDS = ("ProcessId",)

PROCESS_NAME_FIELDS = (
    "ProcessName",
    "ProcessFileName",
    "ProcessImageName",
    "ImageName",
    "Executable",
)

PROCESS_START_KEY_FIELDS = (
    "ProcessStartKey",
    "ProcessKey",
    "StartKey",
)

_INTEGER = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def _normalise_name(name: str) -> str:
    return re.sub(r"[^0-9a-z]", "", name.casefold())


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _INTEGER.match(value.strip()):
        return int(value, 0)
    if isinstance(value, bytes) and value:
        try:
            return int.from_bytes(value, "little")
        except (OverflowError, ValueError):
            return None
    return None


def _base_name(value: str) -> str:
    return PureWindowsPath(value.strip().strip("\"'")).name.casefold()


@dataclass(frozen=True, slots=True)
class ProcessSelector:
    """The process identity to look for in an ETL event.

    A PID is the usual selector.  A process name and a process start key can be
    supplied as well; the latter is useful when PIDs are reused during a trace.
    """

    pid: int | None = None
    name: str | None = None
    start_key: int | None = None

    @classmethod
    def from_value(cls, value: ProcessSelector | int | str | Mapping[str, Any] | None) -> ProcessSelector:
        if isinstance(value, cls):
            return value
        if value is None:
            return cls()
        if isinstance(value, bool):
            raise TypeError("process must be a PID, a process name or a ProcessSelector")
        if isinstance(value, int):
            return cls(pid=value)
        if isinstance(value, str):
            stripped = value.strip()
            if _INTEGER.match(stripped):
                return cls(pid=int(stripped, 0))
            return cls(name=stripped)
        if isinstance(value, Mapping):
            pid = value.get("pid", value.get("process_id", value.get("ProcessId")))
            name = value.get("name", value.get("process_name", value.get("ProcessName")))
            start_key = value.get("start_key", value.get("process_start_key", value.get("ProcessStartKey")))
            return cls(pid=_as_int(pid), name=str(name) if name is not None else None, start_key=_as_int(start_key))

        raise TypeError("process must be a PID, a process name or a ProcessSelector")

    def __bool__(self) -> bool:
        return self.pid is not None or self.name is not None or self.start_key is not None


@dataclass(frozen=True, slots=True)
class FieldEvidence:
    """One original field that contributed to a verdict."""

    name: str
    value: Any
    source: str
    path: str | None = None

    @property
    def location(self) -> str:
        return self.path or f"{self.source}.{self.name}"

    def __str__(self) -> str:
        return f"{self.location}={self.value!r}"


@dataclass
class Evidence:
    """The evidence for one event, including the original fields used."""

    verdict: Verdict
    record: Any = field(default=None, repr=False, compare=False)
    event: Event | None = field(default=None, repr=False, compare=False)
    field_evidence: tuple[FieldEvidence, ...] = ()
    checked_fields: tuple[str, ...] = ()
    missing_fields: tuple[str, ...] = ()
    reason: str = ""
    provider: str | None = None
    provider_id: UUID | None = None
    event_id: int | None = None
    version: int | None = None
    symbol: str | None = None
    timestamp: datetime | None = None
    phase: int = 1

    @property
    def status(self) -> Verdict:
        return self.verdict

    @property
    def matched(self) -> bool:
        return self.verdict is Verdict.HIT

    matches = matched

    @property
    def decided(self) -> bool:
        return self.verdict is not Verdict.NOT_PROVIDED

    @property
    def fields(self) -> dict[str, Any]:
        """Original field names mapped to their raw values."""
        return {evidence.name: evidence.value for evidence in self.field_evidence}

    @property
    def raw_fields(self) -> dict[str, Any]:
        """Original fields qualified by their location (for example ``header.ProcessId``)."""
        return {evidence.location: evidence.value for evidence in self.field_evidence}

    @property
    def sources(self) -> dict[str, str]:
        return {evidence.name: evidence.source for evidence in self.field_evidence}

    @property
    def field(self) -> str | None:
        return self.field_evidence[0].name if self.field_evidence else None

    @property
    def value(self) -> Any:
        return self.field_evidence[0].value if self.field_evidence else None

    @property
    def source(self) -> str | None:
        return self.field_evidence[0].source if self.field_evidence else None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation including the original fields."""
        return {
            "verdict": self.verdict.value,
            "reason": self.reason,
            "fields": self.fields,
            "raw_fields": self.raw_fields,
            "sources": self.sources,
            "checked_fields": list(self.checked_fields),
            "missing_fields": list(self.missing_fields),
            "provider": self.provider,
            "provider_id": str(self.provider_id) if self.provider_id is not None else None,
            "event_id": self.event_id,
            "version": self.version,
            "symbol": self.symbol,
            "timestamp": self.timestamp.isoformat() if hasattr(self.timestamp, "isoformat") else self.timestamp,
            "phase": self.phase,
        }

    def __bool__(self) -> bool:
        return self.verdict is Verdict.HIT


@dataclass
class EvidenceReport:
    """The three-way result of an evidence query."""

    hits: list[Evidence] = field(default_factory=list)
    mismatches: list[Evidence] = field(default_factory=list)
    not_provided: list[Evidence] = field(default_factory=list)
    skipped: list[Any] = field(default_factory=list)
    round: int = 1
    query: EvidenceQuery | None = field(default=None, repr=False)
    previous: EvidenceReport | None = field(default=None, repr=False)

    @property
    def matched(self) -> list[Evidence]:
        return self.hits

    matches = matched

    @property
    def mismatched(self) -> list[Evidence]:
        return self.mismatches

    @property
    def unknown(self) -> list[Evidence]:
        return self.not_provided

    missing = unknown

    @property
    def unresolved(self) -> list[Evidence]:
        return self.not_provided

    @property
    def decisions(self) -> list[Evidence]:
        return [*self.hits, *self.mismatches]

    @property
    def timestamps(self) -> list[datetime]:
        return sorted(evidence.timestamp for evidence in self.hits if evidence.timestamp is not None)

    @property
    def time_span(self) -> tuple[datetime, datetime] | None:
        timestamps = self.timestamps
        return (timestamps[0], timestamps[-1]) if timestamps else None

    def __iter__(self) -> Iterator[Evidence]:
        yield from self.hits
        yield from self.mismatches
        yield from self.not_provided

    def __len__(self) -> int:
        return len(self.hits) + len(self.mismatches) + len(self.not_provided)

    def summary(self) -> dict[str, int]:
        return {
            "hit": len(self.hits),
            "mismatch": len(self.mismatches),
            "not_provided": len(self.not_provided),
            "skipped": len(self.skipped),
            "round": self.round,
        }

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable report grouped by verdict."""
        return {
            "round": self.round,
            "summary": self.summary(),
            "hits": [evidence.as_dict() for evidence in self.hits],
            "mismatches": [evidence.as_dict() for evidence in self.mismatches],
            "not_provided": [evidence.as_dict() for evidence in self.not_provided],
        }

    def review(self) -> EvidenceReport:
        """Re-check ``NOT_PROVIDED`` events with secondary fields.

        The second pass uses the event header and header extensions (for example
        ``ProcessId`` and ``ProcessStartKey``).  Events that still do not carry
        identifying evidence remain in ``NOT_PROVIDED``; they are never promoted
        to a mismatch without an actual field value.
        """
        if self.query is None:
            return self

        hits = list(self.hits)
        mismatches = list(self.mismatches)
        unresolved = []

        for evidence in self.not_provided:
            reviewed = self.query.classify(evidence.record, phase=2)
            if reviewed is None:
                unresolved.append(evidence)
            elif reviewed.verdict is Verdict.HIT:
                hits.append(reviewed)
            elif reviewed.verdict is Verdict.MISMATCH:
                mismatches.append(reviewed)
            else:
                unresolved.append(reviewed)

        return EvidenceReport(
            hits=hits,
            mismatches=mismatches,
            not_provided=unresolved,
            skipped=list(self.skipped),
            round=self.round + 1,
            query=self.query,
            previous=self,
        )


@dataclass
class _EventView:
    record: Any = field(repr=False)
    event: Event | None = field(default=None, repr=False)
    header: Header | None = field(default=None, repr=False)
    payload: dict[str, Any] = field(default_factory=dict)
    header_fields: dict[str, Any] = field(default_factory=dict)
    extensions: list[dict[str, Any]] = field(default_factory=list)
    provider_id: UUID | None = None
    provider_name: str | None = None
    event_id: int | None = None
    version: int | None = None
    symbol: str | None = None
    timestamp: datetime | None = None


def _payload_values(event: Event | None) -> dict[str, Any]:
    if event is None:
        return {}

    struct = getattr(event, "_struct", None)
    values = getattr(struct, "__values__", None)
    if values is None:
        values = getattr(struct, "_values", None)
    if isinstance(values, Mapping):
        return dict(values)
    return {}


def _provider_name(provider_id: UUID | None, event: Event | None) -> str | None:
    if event is not None:
        try:
            name = event.provider_name()
        except (AttributeError, TypeError, ValueError):
            name = None
        if name:
            return name

    if provider_id is not None:
        try:
            return manifest.lookup(provider_id).PROVIDER_NAME
        except Exception:
            pass

    return None


def _view(record: Any) -> _EventView:
    if isinstance(record, Mapping):
        payload = record.get("payload", record.get("fields", record))
        header_fields = record.get("header", {})
        extensions = record.get("extensions", [])
        if not isinstance(payload, Mapping):
            payload = {}
        if not isinstance(header_fields, Mapping):
            header_fields = {}
        return _EventView(
            record=record,
            payload=dict(payload),
            header_fields=dict(header_fields),
            extensions=list(extensions) if isinstance(extensions, list) else [],
            provider_id=_uuid(record.get("provider_id")),
            provider_name=record.get("provider"),
            event_id=_as_int(record.get("event_id", record.get("id"))),
            version=_as_int(record.get("version")),
            symbol=record.get("symbol"),
            timestamp=record.get("timestamp"),
        )

    event = None
    header = None

    if hasattr(record, "event") and hasattr(record, "header"):
        # EventRecord from an ETL buffer.
        header = record.header
        try:
            event = record.event
        except Exception:
            event = None
    elif hasattr(record, "_struct") and hasattr(record, "_header"):
        event = record
        header = record._header
    elif hasattr(record, "additional_header_fields") and hasattr(record, "provider_id"):
        header = record

    if event is not None and header is None:
        header = getattr(event, "_header", None)

    provider_id = None
    if header is not None:
        try:
            provider_id = header.provider_id
        except Exception:
            provider_id = None

    if provider_id is None and event is not None:
        try:
            provider_id = event.provider_id()
        except Exception:
            provider_id = None

    header_fields: dict[str, Any] = {}
    extensions: list[dict[str, Any]] = []
    if header is not None:
        try:
            header_fields = dict(header.additional_header_fields())
        except Exception:
            header_fields = {}
        extensions = header_fields.pop("Extensions", [])
        if not isinstance(extensions, list):
            extensions = []

    payload = _payload_values(event)

    event_id = None
    version = None
    if header is not None:
        event_id = _as_int(getattr(header, "id", None))
        version = _as_int(getattr(header, "version", None))
        if event_id is None:
            event_id = _as_int(getattr(header, "opcode", None))

    symbol = None
    if event is not None:
        try:
            symbol = event.symbol()
        except (AttributeError, TypeError, ValueError):
            symbol = None

    timestamp = None
    if header is not None:
        try:
            timestamp = header.timestamp
        except Exception:
            timestamp = None
    if timestamp is None and event is not None:
        try:
            timestamp = event.ts()
        except Exception:
            timestamp = None

    return _EventView(
        record=record,
        event=event,
        header=header,
        payload=payload,
        header_fields=header_fields,
        extensions=extensions,
        provider_id=provider_id,
        provider_name=_provider_name(provider_id, event),
        event_id=event_id,
        version=version,
        symbol=symbol,
        timestamp=timestamp,
    )


def _uuid(value: Any) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if isinstance(value, bytes) and len(value) == 16:
        try:
            return UUID(bytes=value)
        except ValueError:
            return None
    if isinstance(value, str):
        try:
            return UUID(value.strip("{}"))
        except ValueError:
            return None
    return None


def _field_values(
    values: Mapping[str, Any], names: Sequence[str], source: str, prefix: str = ""
) -> list[FieldEvidence]:
    wanted = {_normalise_name(name) for name in names}
    result = []
    for name, value in values.items():
        if _normalise_name(str(name)) not in wanted:
            continue
        if isinstance(value, (Mapping, Sequence)) and not isinstance(value, (str, bytes, bytearray)):
            continue
        result.append(FieldEvidence(str(name), value, source, f"{prefix}.{name}" if prefix else f"{source}.{name}"))
    return result


class EvidenceQuery:
    """Offline evidence query for events belonging to one provider and process.

    The first pass only inspects fields from the event payload.  Providers are
    allowed to add or remove fields between event versions, so a missing field
    is reported as ``NOT_PROVIDED`` instead of being treated as absence of the
    process.  :meth:`EvidenceReport.review` performs a second pass over those
    events using header and extension fields.
    """

    def __init__(
        self,
        provider: str | UUID | None = None,
        process: ProcessSelector | int | str | Mapping[str, Any] | None = None,
        *,
        provider_id: str | UUID | None = None,
        pid: int | str | None = None,
        name: str | None = None,
        process_id: int | str | None = None,
        process_name: str | None = None,
        process_start_key: int | None = None,
        pid_fields: Sequence[str] = PID_FIELDS,
        name_fields: Sequence[str] = PROCESS_NAME_FIELDS,
        start_key_fields: Sequence[str] = PROCESS_START_KEY_FIELDS,
        header_pid_fields: Sequence[str] = PID_HEADER_FIELDS,
        include_header_in_first_pass: bool = False,
    ):
        if provider is None:
            provider = provider_id

        self.provider = provider
        self.provider_id = _uuid(provider)
        self.provider_name = provider if isinstance(provider, str) and self.provider_id is None else None
        self.pid_fields = tuple(pid_fields)
        self.name_fields = tuple(name_fields)
        self.start_key_fields = tuple(start_key_fields)
        self.header_pid_fields = tuple(header_pid_fields)
        self.include_header_in_first_pass = include_header_in_first_pass

        selector = ProcessSelector.from_value(process)
        pid = _as_int(pid) if pid is not None else None
        if pid is None:
            pid = _as_int(process_id) if process_id is not None else selector.pid
        name = name if name is not None else process_name if process_name is not None else selector.name
        start_key = _as_int(process_start_key) if process_start_key is not None else selector.start_key
        self.process = ProcessSelector(pid=pid, name=name, start_key=start_key)

        if not self.process:
            raise ValueError("a process id, process name or process start key is required")

    def _provider_matches(self, view: _EventView) -> bool:
        if self.provider is None:
            return True
        if self.provider_id is not None:
            return view.provider_id == self.provider_id
        if view.provider_name is not None and self.provider_name is not None:
            return _normalise_name(view.provider_name) == _normalise_name(self.provider_name)
        return False

    def _criteria(
        self, view: _EventView, include_header: bool
    ) -> tuple[list[tuple[str, Any, list[FieldEvidence]]], tuple[str, ...]]:
        criteria: list[tuple[str, Any, list[FieldEvidence]]] = []
        checked: list[str] = []

        payload = _field_values(view.payload, self.pid_fields, "payload")
        checked.extend(f"payload.{name}" for name in self.pid_fields)
        if include_header:
            header = _field_values(view.header_fields, self.header_pid_fields, "header")
            checked.extend(f"header.{name}" for name in self.header_pid_fields)
            extension = []
            for item in view.extensions:
                extension.extend(_field_values(item, self.header_pid_fields, "extension"))
            payload.extend(header)
            payload.extend(extension)
        if self.process.pid is not None:
            criteria.append(("ProcessId", self.process.pid, payload))

        names = _field_values(view.payload, self.name_fields, "payload")
        checked.extend(f"payload.{name}" for name in self.name_fields)
        if include_header:
            names.extend(_field_values(view.header_fields, self.name_fields, "header"))
        if self.process.name is not None:
            criteria.append(("ProcessName", self.process.name, names))

        start_keys = _field_values(view.payload, self.start_key_fields, "payload")
        checked.extend(f"payload.{name}" for name in self.start_key_fields)
        if include_header:
            start_keys.extend(_field_values(view.header_fields, self.start_key_fields, "header"))
            for item in view.extensions:
                start_keys.extend(_field_values(item, self.start_key_fields, "extension"))
        if self.process.start_key is not None:
            criteria.append(("ProcessStartKey", self.process.start_key, start_keys))

        return criteria, tuple(dict.fromkeys(checked))

    @staticmethod
    def _compare(criterion: str, expected: Any, field_evidence: FieldEvidence) -> bool | None:
        value = field_evidence.value
        if criterion == "ProcessName":
            if not isinstance(value, str):
                return None
            return _base_name(value) == _base_name(str(expected))

        actual = _as_int(value)
        expected_int = _as_int(expected)
        if actual is None or expected_int is None:
            return None
        return actual == expected_int

    def classify(self, record: Any, phase: int = 1) -> Evidence | None:
        """Classify one event, optionally on the second review pass."""
        view = _view(record)
        if not self._provider_matches(view):
            return None

        include_header = phase > 1 or self.include_header_in_first_pass
        criteria, checked = self._criteria(view, include_header)
        missing = tuple(name for name, _, fields in criteria if not fields)

        supporting: list[FieldEvidence] = []
        hits: list[str] = []
        conflicts: list[str] = []

        for name, expected, fields in criteria:
            if not fields:
                continue

            matches = []
            mismatches = []
            for field_evidence in fields:
                compared = self._compare(name, expected, field_evidence)
                if compared is True:
                    matches.append(field_evidence)
                elif compared is False:
                    mismatches.append(field_evidence)

            if matches:
                hits.append(name)
                supporting.extend(matches)
            elif mismatches:
                conflicts.append(name)
                supporting.extend(mismatches)

        if conflicts:
            verdict = Verdict.MISMATCH
            reason = f"{', '.join(conflicts)} does not match {self.process}"
        elif hits:
            verdict = Verdict.HIT
            reason = f"{', '.join(hits)} matches {self.process}"
        else:
            verdict = Verdict.NOT_PROVIDED
            reason = f"event {view.event_id} version {view.version} did not provide {', '.join(missing)}"

        # Keep one value per location but prefer the field that actually decided the verdict.
        deduped: dict[str, FieldEvidence] = {}
        for field_evidence in supporting:
            deduped.setdefault(field_evidence.location, field_evidence)

        return Evidence(
            verdict=verdict,
            record=view.record,
            event=view.event,
            field_evidence=tuple(deduped.values()),
            checked_fields=checked,
            missing_fields=missing if verdict is Verdict.NOT_PROVIDED else (),
            reason=reason,
            provider=view.provider_name,
            provider_id=view.provider_id,
            event_id=view.event_id,
            version=view.version,
            symbol=view.symbol,
            timestamp=view.timestamp,
            phase=phase,
        )

    def evaluate(self, record: Any, phase: int = 1) -> Evidence | None:
        """Alias for :meth:`classify`."""
        return self.classify(record, phase=phase)

    def query(self, events: Iterable[Any]) -> EvidenceReport:
        """Run the first evidence pass over an iterable of events."""
        hits: list[Evidence] = []
        mismatches: list[Evidence] = []
        not_provided: list[Evidence] = []
        skipped: list[Any] = []

        for record in events:
            evidence = self.classify(record)
            if evidence is None:
                skipped.append(record)
                continue
            if evidence.verdict is Verdict.HIT:
                hits.append(evidence)
            elif evidence.verdict is Verdict.MISMATCH:
                mismatches.append(evidence)
            else:
                not_provided.append(evidence)

        return EvidenceReport(
            hits=hits,
            mismatches=mismatches,
            not_provided=not_provided,
            skipped=skipped,
            query=self,
        )

    scan = query


def query(
    events: Iterable[Any],
    provider: str | UUID | None = None,
    process: ProcessSelector | int | str | Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> EvidenceReport:
    """Query an iterable of ETL events for evidence of a process."""
    return EvidenceQuery(provider=provider, process=process, **kwargs).query(events)


query_evidence = query
query_process = query
select_process_events = query
EvidenceStatus = Verdict
MatchStatus = Verdict
EvidenceResult = Evidence
ProcessEvidenceQuery = EvidenceQuery
QueryResult = EvidenceReport

__all__ = [
    "Evidence",
    "EvidenceQuery",
    "EvidenceReport",
    "EvidenceResult",
    "EvidenceStatus",
    "FieldEvidence",
    "MatchStatus",
    "ProcessEvidenceQuery",
    "ProcessSelector",
    "QueryResult",
    "Verdict",
    "query",
    "query_evidence",
    "query_process",
    "select_process_events",
]
