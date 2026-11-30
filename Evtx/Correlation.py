"""Offline correlation of task lifecycle evidence across preserved EVTX captures.

The correlation model deliberately separates three things that are often
conflated when reading event logs by timestamp or by task name alone:

* the execution instance (``instance_id``), which is the only grouping key;
* the source capture, which may observe only part of an execution; and
* the role an event plays (start, processing, terminal status, and so on).

Evidence is never reassigned by task name.  If an event lacks the configured
instance identifier, it is left unattributed and reported as such.  A terminal
event only proves the end of an execution when it carries the same instance
identifier and does not predate the start of that execution.
"""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Mapping, Optional, Sequence, Tuple, Union

from .Evtx import Evtx

UTC = timezone.utc


def _ensure_utc(value: datetime) -> datetime:
    """Return a timezone-aware UTC datetime, treating naive values as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ]"
    r"(?P<clock>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d+))?"
    r"(?P<offset>Z|[+-]\d{2}:?\d{2})?$"
)


def parse_timestamp(value: Union[str, datetime]) -> datetime:
    """Parse the timestamp forms emitted by EVTX and return UTC.

    EVTX files in the wild use both ``2016-07-08T18:12:51.681641Z`` and
    ``2016-07-08 18:12:51.681641+00:00``.  Fractions longer than six digits
    are truncated to microseconds, which is the resolution of ``datetime``.
    Timestamps without an offset are treated as UTC.
    """
    if isinstance(value, datetime):
        return _ensure_utc(value)

    text = str(value).strip()
    if not text:
        raise ValueError("empty timestamp")

    match = _TIMESTAMP_PATTERN.match(text)
    if match:
        fraction = match.group("fraction") or ""
        micro = "." + fraction[:6].ljust(6, "0") if fraction else ""
        offset = match.group("offset") or "+00:00"
        if offset == "Z":
            offset = "+00:00"
        elif ":" not in offset:
            offset = offset[:3] + ":" + offset[3:]
        text = "{}T{}{}{}".format(match.group("date"), match.group("clock"), micro, offset)

    try:
        return _ensure_utc(datetime.fromisoformat(text))
    except ValueError:
        # A final attempt for variants such as a trailing " UTC".
        cleaned = text.replace(" UTC", "+00:00")
        return _ensure_utc(datetime.fromisoformat(cleaned))


def format_timestamp(value: Optional[datetime]) -> str:
    if value is None:
        return "-"
    return _ensure_utc(value).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, order=True)
class TimeInterval:
    """A closed interval of wall-clock time."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        start = _ensure_utc(self.start)
        end = _ensure_utc(self.end)
        if end < start:
            raise ValueError("interval end precedes start: {}..{}".format(start, end))
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)

    def overlaps(self, other: "TimeInterval") -> bool:
        return self.start <= other.end and other.start <= self.end


@dataclass(frozen=True)
class EvidenceEvent:
    """A normalized event extracted from one preserved capture.

    ``data`` holds EventData values keyed by the ``Data/@Name`` attribute.
    ``system`` holds selected System values such as ``Provider``, ``Channel``,
    ``Computer``, ``EventID``, and ``EventRecordID``.  Field lookups check
    EventData first and then System, so a role selector can use either.
    """

    timestamp: datetime
    event_id: Union[int, str]
    data: Mapping[str, str] = field(default_factory=dict)
    system: Mapping[str, str] = field(default_factory=dict)
    record_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp", _ensure_utc(self.timestamp))

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        if name in self.data:
            return self.data[name]
        return self.system.get(name, default)


@dataclass
class EvidenceSource:
    """One independently preserved capture.

    ``arrival_order`` expresses when the capture became available to the
    investigator, not when its events happened.  A larger value means the
    capture arrived later.  ``coverage`` is an optional list of time intervals
    during which the capture was actually collecting records.  Gaps between
    those intervals belong to this source only and are never filled from a
    different capture.
    """

    source_id: str
    events: Sequence[EvidenceEvent]
    path: Optional[str] = None
    arrival_order: int = 0
    coverage: Optional[Sequence[Union[TimeInterval, Tuple[datetime, datetime]]]] = None
    description: str = ""
    skipped_records: int = 0

    def __post_init__(self) -> None:
        self.events = tuple(self.events)
        if self.coverage is not None:
            self.coverage = tuple(self.coverage)


@dataclass(frozen=True)
class RoleSelector:
    """Investigator-provided rules that map an event to a lifecycle role."""

    event_ids: Optional[Union[int, str, Iterable[Union[int, str]]]] = None
    provider: Optional[str] = None
    channel: Optional[str] = None
    fields: Mapping[str, str] = field(default_factory=dict)
    predicate: Optional[Callable[[EvidenceEvent], bool]] = None

    def __post_init__(self) -> None:
        if self.event_ids is not None and not isinstance(self.event_ids, (int, str)):
            object.__setattr__(self, "event_ids", tuple(self.event_ids))

    def matches(self, event: EvidenceEvent) -> bool:
        if self.event_ids is not None:
            event_id = str(event.event_id)
            candidates = (self.event_ids,) if isinstance(self.event_ids, (int, str)) else self.event_ids
            if event_id not in {str(candidate) for candidate in candidates}:
                return False
        if self.provider is not None and event.system.get("Provider") != self.provider:
            return False
        if self.channel is not None and event.system.get("Channel") != self.channel:
            return False
        for name, expected in self.fields.items():
            actual = event.get(name)
            if actual is None or str(actual) != str(expected):
                return False
        if self.predicate is not None and not self.predicate(event):
            return False
        return True


InstanceIdSpec = Union[str, Sequence[str], Mapping[str, Union[str, Sequence[str]]]]


@dataclass(frozen=True)
class CorrelationPlan:
    """The investigator's role map and instance identifier definition.

    Role order is the expected lifecycle order.  ``start_role`` defaults to
    the first role and ``terminal_role`` to the last role.  ``instance_id`` may
    be one field name, a sequence of field names forming a composite key, or a
    mapping from role name to field name(s).  A mapping may use ``"*"`` as the
    default for roles that are not listed.
    """

    roles: Mapping[str, RoleSelector]
    instance_id: InstanceIdSpec = "InstanceId"
    start_role: Optional[str] = None
    terminal_role: Optional[str] = None
    task_name_field: Optional[str] = None
    allow_terminal_before_start: bool = False

    def __post_init__(self) -> None:
        if not self.roles:
            raise ValueError("a correlation plan needs at least one role")

        role_names = list(self.roles)
        start_role = self.start_role or role_names[0]
        terminal_role = self.terminal_role or role_names[-1]
        if start_role not in self.roles:
            raise ValueError("unknown start role: {}".format(start_role))
        if terminal_role not in self.roles:
            raise ValueError("unknown terminal role: {}".format(terminal_role))

        object.__setattr__(self, "start_role", start_role)
        object.__setattr__(self, "terminal_role", terminal_role)

        if isinstance(self.instance_id, Mapping):
            missing = [role for role in role_names if role not in self.instance_id and "*" not in self.instance_id]
            if missing:
                raise ValueError("instance_id has no field mapping for roles: {}".format(", ".join(missing)))

    def role_order(self) -> Tuple[str, ...]:
        return tuple(self.roles)

    def instance_fields_for(self, role: str) -> Tuple[str, ...]:
        spec = self.instance_id
        if isinstance(spec, Mapping):
            spec = spec.get(role, spec.get("*"))
            if spec is None:
                raise ValueError("no instance identifier configured for role: {}".format(role))
        if isinstance(spec, str):
            return (spec,)
        fields = tuple(spec)
        if not fields:
            raise ValueError("instance identifier for role {} is empty".format(role))
        return fields

    def instance_id_for(self, role: str, event: EvidenceEvent) -> Optional[Tuple[Tuple[str, ...], str]]:
        values = []
        for name in self.instance_fields_for(role):
            value = event.get(name)
            if value is None:
                return None
            value = str(value).strip()
            if not value:
                return None
            values.append(value)
        return tuple(values), " / ".join(values)

    def describe_instance_id(self) -> str:
        spec = self.instance_id
        if isinstance(spec, str):
            return spec
        if isinstance(spec, Mapping):
            parts = []
            for role, value in spec.items():
                fields = (value,) if isinstance(value, str) else tuple(value)
                parts.append("{}={}".format(role, "/".join(fields)))
            return "; ".join(parts)
        return "/".join(spec)


@dataclass(frozen=True)
class AssignmentIssue:
    """Evidence that could not be safely assigned to one instance chain."""

    source_id: str
    record_id: str
    timestamp: datetime
    event_id: Union[int, str]
    reason: str
    detail: str


@dataclass(frozen=True)
class Observation:
    """An event assigned to a lifecycle role for one instance."""

    role: str
    event: EvidenceEvent
    source_id: str
    source_index: int
    source_arrival: int
    record_index: int

    @property
    def record_id(self) -> str:
        return self.event.record_id or str(self.record_index + 1)


@dataclass(frozen=True)
class SourcePosture:
    """What one independent capture can and cannot speak to."""

    source_id: str
    path: Optional[str]
    arrival_order: int
    event_count: int
    first_observed: Optional[datetime]
    last_observed: Optional[datetime]
    coverage: Tuple[TimeInterval, ...]
    gaps: Tuple[TimeInterval, ...]
    skipped_records: int = 0


@dataclass(frozen=True)
class UnprovenEnd:
    """The last proven position of a chain and why its end is not proven."""

    instance_id: str
    instance_key: Tuple[str, ...]
    last_proven_role: Optional[str]
    last_proven_time: Optional[datetime]
    expected_role: str
    reason: str
    source_postures: Tuple[SourcePosture, ...]


@dataclass(frozen=True)
class InstanceChain:
    """One execution instance reconstructed from possibly disjoint captures."""

    instance_id: str
    instance_key: Tuple[str, ...]
    task_name: Optional[str]
    observations: Tuple[Observation, ...]
    present_roles: Tuple[str, ...]
    missing_roles: Tuple[str, ...]
    late_arrivals: Tuple[Observation, ...]
    start_proven: bool
    end_proven: bool
    end_state: str
    unproven_end: Optional[UnprovenEnd]
    anomalies: Tuple[str, ...]

    def observations_for(self, role: str) -> Tuple[Observation, ...]:
        return tuple(observation for observation in self.observations if observation.role == role)


@dataclass(frozen=True)
class CorrelationReport:
    plan: CorrelationPlan
    chains: Tuple[InstanceChain, ...]
    sources: Tuple[SourcePosture, ...]
    issues: Tuple[AssignmentIssue, ...]

    def chain(self, instance_id: str) -> Optional[InstanceChain]:
        for chain in self.chains:
            if chain.instance_id == instance_id:
                return chain
        return None

    def render(self) -> str:
        lines = [
            "EVIDENCE CORRELATION REPORT",
            "roles: {}".format(" -> ".join(self.plan.role_order())),
            "instance id: {}".format(self.plan.describe_instance_id()),
            "",
            "Sources:",
        ]
        for posture in self.sources:
            lines.append("  {}".format(_describe_posture(posture)))

        lines.append("")
        if not self.chains:
            lines.append("Instances: none")
        else:
            lines.append("Instances:")

        for chain in self.chains:
            status = _end_state_label(chain.end_state)
            task = " task={}".format(chain.task_name) if chain.task_name else ""
            lines.append("")
            lines.append("INSTANCE {}{}  END {}".format(chain.instance_id, task, status))
            for observation in chain.observations:
                late = "  [late-arriving result]" if observation in chain.late_arrivals else ""
                lines.append(
                    "  {:<9} {}  {} #{}  arrival={}{}".format(
                        observation.role,
                        format_timestamp(observation.event.timestamp),
                        observation.source_id,
                        observation.record_id,
                        observation.source_arrival,
                        late,
                    )
                )
            if chain.missing_roles:
                lines.append("  missing roles: {}".format(", ".join(chain.missing_roles)))
            for anomaly in chain.anomalies:
                lines.append("  anomaly: {}".format(anomaly))

            if chain.unproven_end is not None:
                gap = chain.unproven_end
                position = "{}".format(format_timestamp(gap.last_proven_time))
                if gap.last_proven_role:
                    position = "{} @ {}".format(gap.last_proven_role, position)
                lines.append("  UNPROVEN END after {}".format(position))
                lines.append("    {}".format(gap.reason))
                for posture in gap.source_postures:
                    lines.append("    {}".format(_describe_posture(posture, after=gap.last_proven_time)))

        if self.issues:
            lines.append("")
            lines.append("Unattributed evidence:")
            for issue in self.issues:
                lines.append(
                    "  {} #{} {} event={} {}".format(
                        issue.source_id,
                        issue.record_id,
                        format_timestamp(issue.timestamp),
                        issue.event_id,
                        issue.detail,
                    )
                )

        return "\n".join(lines)

    def as_dict(self) -> dict:
        return {
            "roles": list(self.plan.role_order()),
            "start_role": self.plan.start_role,
            "terminal_role": self.plan.terminal_role,
            "instance_id": self.plan.describe_instance_id(),
            "sources": [_posture_dict(posture) for posture in self.sources],
            "instances": [_chain_dict(chain) for chain in self.chains],
            "unattributed": [
                {
                    "source_id": issue.source_id,
                    "record_id": issue.record_id,
                    "timestamp": format_timestamp(issue.timestamp),
                    "event_id": issue.event_id,
                    "reason": issue.reason,
                    "detail": issue.detail,
                }
                for issue in self.issues
            ],
        }


def correlate(sources: Sequence[EvidenceSource], plan: CorrelationPlan) -> CorrelationReport:
    """Correlate events from independent preserved captures into instance chains.

    Grouping is strictly by the configured instance identifier.  Events with a
    missing identifier, or events matching more than one role, are reported as
    unattributed rather than being guessed into a chain.
    """
    sources = tuple(sources)
    if not sources:
        raise ValueError("at least one evidence source is required")

    source_ids = [source.source_id for source in sources]
    if len(set(source_ids)) != len(source_ids):
        raise ValueError("source ids must be unique")

    postures = tuple(_build_posture(source) for source in sources)
    issues = []
    grouped = {}
    task_names = {}

    for source_index, source in enumerate(sources):
        for record_index, event in enumerate(source.events):
            matching_roles = [role for role, selector in plan.roles.items() if selector.matches(event)]
            record_id = event.record_id or str(record_index + 1)

            if not matching_roles:
                continue
            if len(matching_roles) > 1:
                issues.append(
                    AssignmentIssue(
                        source_id=source.source_id,
                        record_id=record_id,
                        timestamp=event.timestamp,
                        event_id=event.event_id,
                        reason="ambiguous_role",
                        detail="matches roles {}; not assigned".format(", ".join(matching_roles)),
                    )
                )
                continue

            role = matching_roles[0]
            instance = plan.instance_id_for(role, event)
            if instance is None:
                fields = "/".join(plan.instance_fields_for(role))
                issues.append(
                    AssignmentIssue(
                        source_id=source.source_id,
                        record_id=record_id,
                        timestamp=event.timestamp,
                        event_id=event.event_id,
                        reason="missing_instance_id",
                        detail="missing or empty instance id field(s) {}; not assigned".format(fields),
                    )
                )
                continue

            key, display = instance
            observation = Observation(
                role=role,
                event=event,
                source_id=source.source_id,
                source_index=source_index,
                source_arrival=source.arrival_order,
                record_index=record_index,
            )
            grouped.setdefault(key, []).append(observation)
            if plan.task_name_field:
                name = event.get(plan.task_name_field)
                if name is not None and str(name).strip():
                    task_names.setdefault(key, set()).add(str(name).strip())

    chains = [
        _build_chain(key, observations, plan, postures, task_names.get(key, set()))
        for key, observations in grouped.items()
    ]
    chains.sort(key=_chain_sort_key)

    issues.sort(key=lambda issue: (issue.timestamp, issue.source_id, issue.record_id))
    return CorrelationReport(
        plan=plan,
        chains=tuple(chains),
        sources=postures,
        issues=tuple(issues),
    )


def _build_posture(source: EvidenceSource) -> SourcePosture:
    timestamps = [event.timestamp for event in source.events]
    first_observed = min(timestamps) if timestamps else None
    last_observed = max(timestamps) if timestamps else None

    if source.coverage is not None:
        intervals = [_as_interval(value) for value in source.coverage]
    elif first_observed is not None and last_observed is not None:
        intervals = [TimeInterval(first_observed, last_observed)]
    else:
        intervals = []

    intervals.sort(key=lambda interval: (interval.start, interval.end))
    merged = []
    for interval in intervals:
        if merged and interval.start <= merged[-1].end:
            if interval.end > merged[-1].end:
                merged[-1] = TimeInterval(merged[-1].start, interval.end)
        else:
            merged.append(interval)

    gaps = tuple(TimeInterval(previous.end, current.start) for previous, current in zip(merged, merged[1:]))
    return SourcePosture(
        source_id=source.source_id,
        path=source.path,
        arrival_order=source.arrival_order,
        event_count=len(source.events),
        first_observed=first_observed,
        last_observed=last_observed,
        coverage=tuple(merged),
        gaps=gaps,
        skipped_records=source.skipped_records,
    )


def _as_interval(value: Union[TimeInterval, Tuple[datetime, datetime]]) -> TimeInterval:
    if isinstance(value, TimeInterval):
        return value
    start, end = value
    return TimeInterval(start, end)


def _build_chain(
    key: Tuple[str, ...],
    observations: Sequence[Observation],
    plan: CorrelationPlan,
    postures: Tuple[SourcePosture, ...],
    task_names: set,
) -> InstanceChain:
    order = {role: index for index, role in enumerate(plan.role_order())}
    ordered = tuple(
        sorted(
            observations,
            key=lambda observation: (
                order[observation.role],
                observation.event.timestamp,
                observation.source_arrival,
                observation.source_index,
                observation.record_index,
            ),
        )
    )
    present = tuple(role for role in plan.role_order() if any(observation.role == role for observation in ordered))
    missing = tuple(role for role in plan.role_order() if role not in present)
    display = " / ".join(key)
    anomalies = []

    if len(task_names) > 1:
        anomalies.append("instance id is associated with multiple task names: {}".format(", ".join(sorted(task_names))))
    task_name = sorted(task_names)[0] if task_names else None

    latest_by_role = {}
    for role in plan.role_order():
        role_times = [observation.event.timestamp for observation in ordered if observation.role == role]
        if role_times:
            latest_by_role[role] = max(role_times)

    previous_role = None
    for role in plan.role_order():
        if role not in latest_by_role:
            continue
        if previous_role is not None and latest_by_role[role] < latest_by_role[previous_role]:
            anomalies.append(
                "{} evidence at {} precedes {} evidence at {}".format(
                    role,
                    format_timestamp(latest_by_role[role]),
                    previous_role,
                    format_timestamp(latest_by_role[previous_role]),
                )
            )
        previous_role = role

    for role in dict.fromkeys((plan.start_role, plan.terminal_role)):
        role_times = sorted({observation.event.timestamp for observation in ordered if observation.role == role})
        if len(role_times) > 1:
            anomalies.append(
                "multiple distinct '{}' events for the same instance: {}".format(
                    role, ", ".join(format_timestamp(value) for value in role_times)
                )
            )

    start_observations = [observation for observation in ordered if observation.role == plan.start_role]
    terminal_observations = [observation for observation in ordered if observation.role == plan.terminal_role]
    start_proven = bool(start_observations)
    start_time = min((observation.event.timestamp for observation in start_observations), default=None)

    if plan.allow_terminal_before_start or start_time is None:
        valid_terminal = list(terminal_observations)
    else:
        valid_terminal = [
            observation for observation in terminal_observations if observation.event.timestamp >= start_time
        ]

    end_proven = start_proven and bool(valid_terminal)
    if start_proven and terminal_observations and len(valid_terminal) < len(terminal_observations):
        anomalies.append("terminal '{}' evidence predates the start of this instance".format(plan.terminal_role))

    if not start_proven:
        end_state = "unproven_start"
    elif end_proven:
        end_state = "proven"
    elif terminal_observations:
        end_state = "conflicted"
    else:
        end_state = "open"

    rank = {role: index for index, role in enumerate(plan.role_order())}
    late_arrivals = []
    for observation in ordered:
        if observation.role != plan.terminal_role:
            continue
        earlier = [candidate for candidate in ordered if rank[candidate.role] < rank[observation.role]]
        if earlier and observation.source_arrival > min(candidate.source_arrival for candidate in earlier):
            late_arrivals.append(observation)

    unproven_end = None
    if end_state != "proven":
        if not start_proven:
            last_proven_role = None
            last_proven_time = None
            reason = "start role '{}' was not observed; terminal evidence cannot be anchored to this instance".format(
                plan.start_role
            )
        else:
            non_terminal = [observation for observation in ordered if observation.role != plan.terminal_role]
            anchor = max(non_terminal or ordered, key=lambda observation: observation.event.timestamp)
            last_proven_role = anchor.role
            last_proven_time = anchor.event.timestamp
            if end_state == "conflicted":
                reason = "terminal role '{}' was observed only before the start of this instance".format(
                    plan.terminal_role
                )
            else:
                reason = "terminal role '{}' was not observed for this instance".format(plan.terminal_role)

        unproven_end = UnprovenEnd(
            instance_id=display,
            instance_key=key,
            last_proven_role=last_proven_role,
            last_proven_time=last_proven_time,
            expected_role=plan.terminal_role,
            reason=reason,
            source_postures=postures,
        )

    return InstanceChain(
        instance_id=display,
        instance_key=key,
        task_name=task_name,
        observations=ordered,
        present_roles=present,
        missing_roles=missing,
        late_arrivals=tuple(late_arrivals),
        start_proven=start_proven,
        end_proven=end_proven,
        end_state=end_state,
        unproven_end=unproven_end,
        anomalies=tuple(anomalies),
    )


def _chain_sort_key(chain: InstanceChain):
    anchor = min(observation.event.timestamp for observation in chain.observations)
    return anchor, chain.instance_id


def _end_state_label(end_state: str) -> str:
    return {
        "proven": "PROVEN",
        "open": "UNPROVEN (open)",
        "conflicted": "UNPROVEN (conflicting order)",
        "unproven_start": "UNPROVEN START",
    }.get(end_state, end_state.upper())


def _describe_posture(posture: SourcePosture, after: Optional[datetime] = None) -> str:
    observed = "{}..{}".format(format_timestamp(posture.first_observed), format_timestamp(posture.last_observed))
    coverage = _format_intervals(posture.coverage)
    gaps = posture.gaps
    if after is not None:
        gaps = tuple(gap for gap in gaps if gap.end > after)
    details = "{} (arrival={}): {} event(s); observed {}; coverage {}".format(
        posture.source_id, posture.arrival_order, posture.event_count, observed, coverage
    )
    if posture.path:
        details += "; path {}".format(posture.path)
    formatted_gaps = _format_intervals(gaps)
    if formatted_gaps != "-":
        details += "; independent gap(s) {}".format(formatted_gaps)
    if posture.skipped_records:
        details += "; {} unreadable record(s)".format(posture.skipped_records)
    return details


def _format_intervals(intervals: Sequence[TimeInterval]) -> str:
    if not intervals:
        return "-"
    return ", ".join(
        "{}..{}".format(format_timestamp(interval.start), format_timestamp(interval.end)) for interval in intervals
    )


def _posture_dict(posture: SourcePosture) -> dict:
    return {
        "source_id": posture.source_id,
        "path": posture.path,
        "arrival_order": posture.arrival_order,
        "event_count": posture.event_count,
        "first_observed": format_timestamp(posture.first_observed),
        "last_observed": format_timestamp(posture.last_observed),
        "coverage": [
            {"start": format_timestamp(interval.start), "end": format_timestamp(interval.end)}
            for interval in posture.coverage
        ],
        "gaps": [
            {"start": format_timestamp(interval.start), "end": format_timestamp(interval.end)}
            for interval in posture.gaps
        ],
        "skipped_records": posture.skipped_records,
    }


def _chain_dict(chain: InstanceChain) -> dict:
    return {
        "instance_id": chain.instance_id,
        "instance_key": list(chain.instance_key),
        "task_name": chain.task_name,
        "end_state": chain.end_state,
        "end_proven": chain.end_proven,
        "start_proven": chain.start_proven,
        "present_roles": list(chain.present_roles),
        "missing_roles": list(chain.missing_roles),
        "late_arrivals": [observation.record_id for observation in chain.late_arrivals],
        "observations": [
            {
                "role": observation.role,
                "timestamp": format_timestamp(observation.event.timestamp),
                "event_id": observation.event.event_id,
                "source_id": observation.source_id,
                "record_id": observation.record_id,
                "arrival_order": observation.source_arrival,
                "late_arrival": observation in chain.late_arrivals,
            }
            for observation in chain.observations
        ],
        "unproven_end": None
        if chain.unproven_end is None
        else {
            "after_role": chain.unproven_end.last_proven_role,
            "after_timestamp": format_timestamp(chain.unproven_end.last_proven_time),
            "expected_role": chain.unproven_end.expected_role,
            "reason": chain.unproven_end.reason,
            "source_postures": [_posture_dict(posture) for posture in chain.unproven_end.source_postures],
        },
        "anomalies": list(chain.anomalies),
    }


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_child(element: ET.Element, name: str) -> Optional[ET.Element]:
    for child in element:
        if _local_name(child.tag) == name:
            return child
    return None


def _event_from_record(record) -> EvidenceEvent:
    root = ET.fromstring(record.xml())
    event_element = root if _local_name(root.tag) == "Event" else root
    system_element = _find_child(event_element, "System")
    if system_element is None:
        raise ValueError("event has no System section")

    system = {}
    for child in system_element:
        name = _local_name(child.tag)
        if name == "Provider":
            system["Provider"] = child.get("Name") or ""
            if child.get("Guid"):
                system["ProviderGuid"] = child.get("Guid")
        elif name in (
            "EventID",
            "Channel",
            "Computer",
            "EventRecordID",
            "Level",
            "Task",
            "Opcode",
            "Keywords",
            "Version",
        ):
            system[name] = (child.text or "").strip()
        elif name == "TimeCreated":
            system["TimeCreated"] = child.get("SystemTime") or ""
        elif name == "Correlation":
            system["ActivityID"] = child.get("ActivityID") or ""
            system["RelatedActivityID"] = child.get("RelatedActivityID") or ""
        elif name == "Execution":
            system["ProcessID"] = child.get("ProcessID") or ""
            system["ThreadID"] = child.get("ThreadID") or ""
        elif name == "Security":
            system["UserID"] = child.get("UserID") or ""

    event_id_text = system.get("EventID", "")
    event_id = int(event_id_text) if event_id_text.isdigit() else event_id_text

    data = {}
    event_data = _find_child(event_element, "EventData")
    if event_data is not None:
        unnamed = 0
        for item in event_data:
            item_name = _local_name(item.tag)
            if item_name == "Data":
                key = item.get("Name")
                if not key:
                    unnamed += 1
                    key = "Data{}".format(unnamed)
                data[key] = item.text or ""
            elif (item.text or "").strip():
                data[item_name] = (item.text or "").strip()

    user_data = _find_child(event_element, "UserData")
    if user_data is not None:
        for item in user_data.iter():
            if item is user_data:
                continue
            value = (item.text or "").strip()
            if value and len(item) == 0:
                data.setdefault(_local_name(item.tag), value)

    timestamp_text = system.get("TimeCreated")
    timestamp = _ensure_utc(record.timestamp())
    if timestamp_text:
        try:
            timestamp = parse_timestamp(timestamp_text)
        except ValueError:
            # The record header still carries a usable timestamp.
            pass
    record_number = system.get("EventRecordID") or str(record.record_num())
    system["EventID"] = event_id_text

    return EvidenceEvent(
        timestamp=timestamp,
        event_id=event_id,
        data=data,
        system=system,
        record_id=record_number,
    )


def load_evtx_source(
    path: Union[str, os.PathLike],
    source_id: Optional[str] = None,
    arrival_order: int = 0,
    coverage: Optional[Sequence[Union[TimeInterval, Tuple[datetime, datetime]]]] = None,
    description: str = "",
) -> EvidenceSource:
    """Load one preserved EVTX file into an offline evidence source."""
    path = os.fspath(path)
    source_id = source_id or os.path.splitext(os.path.basename(path))[0]
    events = []
    skipped = 0

    with Evtx(path) as log:
        for record in log.records():
            try:
                events.append(_event_from_record(record))
            except (ET.ParseError, UnicodeDecodeError, ValueError, IndexError):
                skipped += 1

    return EvidenceSource(
        source_id=source_id,
        events=tuple(events),
        path=path,
        arrival_order=arrival_order,
        coverage=coverage,
        description=description,
        skipped_records=skipped,
    )


def load_correlation_manifest(
    manifest: Union[str, os.PathLike, Mapping],
) -> Tuple[Tuple[EvidenceSource, ...], CorrelationPlan]:
    """Load a JSON (or mapping) manifest describing sources and a plan.

    The manifest shape is::

        {
          "instance_id": "TaskInstanceId",
          "task_name_field": "TaskName",
          "roles": {
            "start": {"event_ids": [100]},
            "process": {"event_ids": [200]},
            "finish": {"event_ids": [201], "fields": {"Result": "done"}}
          },
          "sources": [
            {"id": "capture-a", "path": "a.evtx", "arrival_order": 1,
             "coverage": [["2026-11-30T10:00:00Z", "2026-11-30T10:04:00Z"]]}
          ]
        }

    Relative source paths are resolved against the manifest file's directory.
    """
    base_dir = os.getcwd()
    if isinstance(manifest, (str, os.PathLike)):
        manifest_path = os.fspath(manifest)
        base_dir = os.path.dirname(os.path.abspath(manifest_path))
        with open(manifest_path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    else:
        raw = manifest

    if not isinstance(raw, Mapping):
        raise ValueError("correlation manifest must be a JSON object")

    role_data = raw.get("roles")
    if not isinstance(role_data, Mapping) or not role_data:
        raise ValueError("correlation manifest needs a non-empty 'roles' object")

    roles = {}
    for name, spec in role_data.items():
        if not isinstance(spec, Mapping):
            raise ValueError("role {} must be an object".format(name))
        roles[name] = RoleSelector(
            event_ids=spec.get("event_ids"),
            provider=spec.get("provider"),
            channel=spec.get("channel"),
            fields=spec.get("fields", {}),
        )

    plan = CorrelationPlan(
        roles=roles,
        instance_id=raw.get("instance_id", "InstanceId"),
        start_role=raw.get("start_role"),
        terminal_role=raw.get("terminal_role"),
        task_name_field=raw.get("task_name_field"),
        allow_terminal_before_start=bool(raw.get("allow_terminal_before_start", False)),
    )

    sources = []
    for index, source_spec in enumerate(raw.get("sources", [])):
        if not isinstance(source_spec, Mapping) or "path" not in source_spec:
            raise ValueError("each source needs a 'path'")
        path = os.fspath(source_spec["path"])
        if not os.path.isabs(path):
            path = os.path.join(base_dir, path)
        coverage = None
        if source_spec.get("coverage"):
            coverage = [
                TimeInterval(parse_timestamp(start), parse_timestamp(end))
                for start, end in source_spec["coverage"]
            ]
        sources.append(
            load_evtx_source(
                path,
                source_id=source_spec.get("id"),
                arrival_order=source_spec.get("arrival_order", index),
                coverage=coverage,
                description=source_spec.get("description", ""),
            )
        )

    return tuple(sources), plan
