"""Replayable correlation for reused subject numbers in ETL evidence."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from itertools import combinations
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

__all__ = [
    "CorrelationEngine",
    "CorrelationResult",
    "CorrelationStatus",
    "IdentifierEpoch",
    "IdentifierLineage",
    "MatchingWindow",
    "Observation",
    "ReconciliationChange",
    "ReinstallMarker",
    "Relation",
    "SessionStart",
    "SubjectCluster",
    "coerce_time",
    "correlate",
    "correlate_records",
    "observation_from_etl_event",
    "observations_from_etl_events",
    "reconcile_subjects",
]


class CorrelationStatus(str, Enum):
    """Evidence classification for a subject association or cluster."""

    CONFIRMED = "confirmed_same_subject"
    SAME_IDENTIFIER_ONLY = "same_identifier_only"
    UNKNOWN_SOURCE = "unknown_source"


STATUS_CHINESE_LABELS: dict[CorrelationStatus, str] = {
    CorrelationStatus.CONFIRMED: "确认属于同一主体",
    CorrelationStatus.SAME_IDENTIFIER_ONLY: "只出现同编号",
    CorrelationStatus.UNKNOWN_SOURCE: "来源不明",
}


DEFAULT_SUBJECT_FIELDS: tuple[str, ...] = (
    "subject_id",
    "subject_code",
    "subject_number",
    "subject_no",
    "subject",
    "主体编号",
    "主体号",
    "主体标识",
    "终端编号",
    "终端号",
    "terminal_id",
    "terminal_number",
    "terminal_no",
    "unit_number",
    "unit_id",
    "station_id",
    "device_number",
    "device_id",
)

DEFAULT_PROVIDER_FIELDS: tuple[str, ...] = (
    "provider_id",
    "provider_guid",
    "ProviderId",
    "provider",
)

DEFAULT_GROUP_FIELDS: tuple[str, ...] = (
    "source_group",
    "group_id",
    "terminal_group",
    "factory_group",
    "group",
    "team",
    "组别",
    "分组",
)

DEFAULT_SESSION_FIELDS: tuple[str, ...] = (
    "session_id",
    "session_identifier",
    "SessionId",
    "session",
)

DEFAULT_TIME_FIELDS: tuple[str, ...] = ("timestamp", "event_time", "occurred_at", "time", "at")

DEFAULT_KIND_FIELDS: tuple[str, ...] = ("kind", "event_kind", "event_type", "record_type", "event_name")

DEFAULT_EVIDENCE_FIELDS: tuple[str, ...] = (
    "correlation_id",
    "CorrelationId",
    "activity_id",
    "ActivityId",
    "related_activity_id",
    "session_token",
    "SessionToken",
    "installation_id",
    "InstallId",
    "install_id",
    "device_fingerprint",
    "fingerprint",
    "device_key",
    "terminal_key",
    "subject_token",
    "evidence_id",
    "EvidenceId",
    "process_start_key",
    "ProcessStartKey",
    "event_key",
    "EventKey",
)

SESSION_START_TIME_FIELDS: tuple[str, ...] = (
    "started_at",
    "start_time",
    "session_started_at",
    "session_start",
    "timestamp",
    "time",
    "at",
)

MARKER_TIME_FIELDS: tuple[str, ...] = (
    "reinstall_at",
    "reset_at",
    "boundary_at",
    "effective_at",
    "marker_time",
    "timestamp",
    "time",
    "at",
)

MARKER_DISCOVERED_FIELDS: tuple[str, ...] = ("discovered_at", "detected_at", "found_at")

EXTENSION_EVIDENCE_FIELDS: tuple[tuple[str, str], ...] = (
    ("Guid", "related_activity_guid"),
    ("SessionId", "etl_session_id"),
    ("EventKey", "event_key"),
    ("ProcessStartKey", "process_start_key"),
    ("PsmKey", "psm_key"),
    ("InstanceId", "instance_id"),
)

_UTC_MAX = datetime.max.replace(tzinfo=timezone.utc)


def _as_text(value: Any) -> str | None:
    """Convert an identifier-like value to stable text."""
    if value is None:
        return None
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    text = str(value).strip()
    return text or None


def coerce_time(value: Any) -> datetime | None:
    """Normalize datetime, epoch seconds and ISO-8601 values to UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, bool):
        raise TypeError("boolean values are not valid timestamps")
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"unsupported timestamp: {value!r}") from exc
        return coerce_time(parsed)
    raise TypeError(f"unsupported timestamp type: {type(value).__name__}")


def _first_mapping(data: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]

    lowered = {_normalize_name(key): key for key in data}
    for key in keys:
        actual_key = lowered.get(_normalize_name(key))
        if actual_key is not None and data[actual_key] not in (None, ""):
            return data[actual_key]
    return None


def _normalize_name(name: Any) -> str:
    return re.sub(r"[\s_\-]+", "", str(name).lower())


def _slug(value: Any, limit: int = 100) -> str:
    text = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", str(value)).strip("-").lower()
    return text[:limit] or "unknown"


def _time_sort_key(value: datetime | None) -> datetime:
    return value or _UTC_MAX


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(item) for item in value]
    return value


class _Serializable:
    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return _jsonable(asdict(self))


@dataclass(slots=True)
class Observation(_Serializable):
    """One normalized ETL event or application record."""

    record_id: str
    timestamp: datetime | None = None
    provider_id: str | None = None
    subject_id: str | None = None
    source_group: str | None = None
    session_id: str | None = None
    kind: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    extensions: list[dict[str, Any]] = field(default_factory=list)
    header: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any],
        subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
    ) -> Observation:
        """Create an observation from a dictionary using common field aliases."""
        if isinstance(data, Observation):
            return data
        if not isinstance(data, Mapping):
            raise TypeError("Observation input must be a mapping or Observation")

        extensions = _first_mapping(data, ("extensions", "Extensions"))
        if not isinstance(extensions, list):
            extensions = []

        header = _first_mapping(data, ("header", "header_fields"))
        if not isinstance(header, Mapping):
            header = {}

        evidence = _first_mapping(data, ("evidence", "extension_evidence", "independent_evidence"))
        if not isinstance(evidence, Mapping):
            evidence = {}

        metadata = data.get("metadata")
        if not isinstance(metadata, Mapping):
            metadata = {}

        record_id = _as_text(_first_mapping(data, ("record_id", "id", "event_id", "EventId", "RecordId"))) or ""
        return cls(
            record_id=record_id,
            timestamp=coerce_time(_first_mapping(data, DEFAULT_TIME_FIELDS)),
            provider_id=_as_text(_first_mapping(data, DEFAULT_PROVIDER_FIELDS)),
            subject_id=_as_text(_first_mapping(data, subject_fields)),
            source_group=_as_text(_first_mapping(data, DEFAULT_GROUP_FIELDS)),
            session_id=_as_text(_first_mapping(data, DEFAULT_SESSION_FIELDS)),
            kind=_as_text(_first_mapping(data, DEFAULT_KIND_FIELDS)),
            evidence=dict(evidence),
            extensions=[dict(item) for item in extensions if isinstance(item, Mapping)],
            header=dict(header),
            payload=dict(data),
            metadata=dict(metadata),
        )


@dataclass(slots=True)
class SessionStart(_Serializable):
    """A session-start observation that defines a temporal matching window."""

    session_id: str
    started_at: datetime | None
    ended_at: datetime | None = None
    provider_id: str | None = None
    source_group: str | None = None
    subject_id: str | None = None
    record_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> SessionStart:
        if isinstance(data, SessionStart):
            return data
        session_id = _as_text(_first_mapping(data, (*DEFAULT_SESSION_FIELDS, "session")))
        if not session_id:
            raise ValueError("SessionStart requires a session_id")
        evidence = _first_mapping(data, ("evidence", "extension_evidence"))
        return cls(
            session_id=session_id,
            started_at=coerce_time(_first_mapping(data, SESSION_START_TIME_FIELDS)),
            ended_at=coerce_time(_first_mapping(data, ("ended_at", "end_time", "session_ended_at"))),
            provider_id=_as_text(_first_mapping(data, DEFAULT_PROVIDER_FIELDS)),
            source_group=_as_text(_first_mapping(data, DEFAULT_GROUP_FIELDS)),
            subject_id=_as_text(_first_mapping(data, DEFAULT_SUBJECT_FIELDS)),
            record_id=_as_text(_first_mapping(data, ("record_id", "id", "event_id"))),
            evidence=dict(evidence) if isinstance(evidence, Mapping) else {},
        )


@dataclass(slots=True)
class ReinstallMarker(_Serializable):
    """A later-discovered reinstall/reset boundary for an identifier lineage."""

    marker_id: str
    at: datetime | None
    provider_id: str | None = None
    source_group: str | None = None
    subject_id: str | None = None
    session_id: str | None = None
    discovered_at: datetime | None = None
    reason: str | None = None
    record_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ReinstallMarker:
        if isinstance(data, ReinstallMarker):
            return data
        marker_id = _as_text(_first_mapping(data, ("marker_id", "id", "event_id", "record_id"))) or ""
        at = coerce_time(_first_mapping(data, MARKER_TIME_FIELDS))
        if at is None:
            raise ValueError("ReinstallMarker requires a reinstall timestamp")
        evidence = _first_mapping(data, ("evidence", "marker_evidence"))
        return cls(
            marker_id=marker_id or f"reinstall-marker-{_slug(at.isoformat())}",
            at=at,
            provider_id=_as_text(_first_mapping(data, DEFAULT_PROVIDER_FIELDS)),
            source_group=_as_text(_first_mapping(data, DEFAULT_GROUP_FIELDS)),
            subject_id=_as_text(_first_mapping(data, DEFAULT_SUBJECT_FIELDS)),
            session_id=_as_text(_first_mapping(data, DEFAULT_SESSION_FIELDS)),
            discovered_at=coerce_time(_first_mapping(data, MARKER_DISCOVERED_FIELDS)),
            reason=_as_text(_first_mapping(data, ("reason", "note", "description"))),
            record_id=_as_text(_first_mapping(data, ("record_id", "event_id"))),
            evidence=dict(evidence) if isinstance(evidence, Mapping) else {},
        )


@dataclass(slots=True)
class MatchingWindow(_Serializable):
    """A time interval in which identifier and evidence may be matched."""

    window_id: str
    window_type: str
    start: datetime | None
    end: datetime | None
    epoch: int
    record_ids: list[str]
    basis: list[str]
    provider_id: str | None = None
    source_group: str | None = None
    subject_id: str | None = None
    session_id: str | None = None
    evidence: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Relation(_Serializable):
    """A classified relation between two records."""

    source_id: str
    target_id: str
    status: CorrelationStatus
    evidence: list[str] = field(default_factory=list)
    window_ids: list[str] = field(default_factory=list)
    reinstall_separated: bool = False
    provider_id: str | None = None
    subject_id: str | None = None
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SubjectCluster(_Serializable):
    """A proposed subject, an identifier-only cohort or an unknown source."""

    cluster_id: str
    status: CorrelationStatus
    record_ids: list[str]
    provider_id: str | None = None
    subject_id: str | None = None
    source_group: str | None = None
    epoch: int | None = None
    windows: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confirmed: bool = False


@dataclass(slots=True)
class ReconciliationChange(_Serializable):
    """One difference between two recomputed correlation results."""

    change_type: str
    description: str
    marker_id: str | None = None
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IdentifierEpoch(_Serializable):
    """One stable lifetime segment of a reused subject number."""

    epoch: int
    record_ids: list[str]
    source_group: str | None = None
    window_id: str | None = None
    window_ids: list[str] = field(default_factory=list)
    marker_ids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class IdentifierLineage(_Serializable):
    """All epochs observed for one provider-scoped subject number."""

    provider_id: str | None
    subject_id: str
    epochs: list[IdentifierEpoch] = field(default_factory=list)


@dataclass(slots=True)
class CorrelationResult(_Serializable):
    """Complete deterministic output of a correlation run."""

    clusters: list[SubjectCluster]
    relations: list[Relation]
    windows: list[MatchingWindow]
    assignments: dict[str, str]
    identifier_lineages: list[IdentifierLineage]
    markers: list[ReinstallMarker]
    sessions: list[SessionStart]
    changes: list[ReconciliationChange] = field(default_factory=list)
    marker_version: int = 0

    def relation_between(self, left_id: str, right_id: str) -> Relation | None:
        """Return the relation for an unordered record pair."""
        expected = tuple(sorted((left_id, right_id)))
        for relation in self.relations:
            actual = tuple(sorted((relation.source_id, relation.target_id)))
            if actual == expected:
                return relation
        return None

    def cluster_for(self, record_id: str) -> SubjectCluster | None:
        cluster_id = self.assignments.get(record_id)
        return next((cluster for cluster in self.clusters if cluster.cluster_id == cluster_id), None)

    def cluster_counts(self) -> dict[str, int]:
        counts = {status.value: 0 for status in CorrelationStatus}
        for cluster in self.clusters:
            counts[cluster.status.value] += 1
        return counts

    def relation_counts(self) -> dict[str, int]:
        counts = {status.value: 0 for status in CorrelationStatus}
        for relation in self.relations:
            counts[relation.status.value] += 1
        return counts


class _UnionFind:
    def __init__(self, identifiers: Sequence[str]) -> None:
        self.parent = {identifier: identifier for identifier in identifiers}
        self.size = dict.fromkeys(identifiers, 1)

    def find(self, identifier: str) -> str:
        while self.parent[identifier] != identifier:
            self.parent[identifier] = self.parent[self.parent[identifier]]
            identifier = self.parent[identifier]
        return identifier

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root == right_root:
            return
        if self.size[left_root] < self.size[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        self.size[left_root] += self.size[right_root]


def _subject_field_name(name: Any, subject_fields: Sequence[str]) -> bool:
    normalized = _normalize_name(name)
    return any(normalized == _normalize_name(field) for field in subject_fields)


def _add_evidence_token(tokens: set[str], namespace: str, name: Any, value: Any) -> None:
    text = _as_text(value)
    if text is None:
        return
    tokens.add(f"{namespace}:{_normalize_name(name)}={text}")


def _collect_evidence(
    observation: Observation,
    evidence_fields: Sequence[str],
    subject_fields: Sequence[str],
) -> set[str]:
    tokens: set[str] = set()

    for name, value in observation.evidence.items():
        if not _subject_field_name(name, subject_fields):
            _add_evidence_token(tokens, "evidence", name, value)

    for field_name in evidence_fields:
        value = _first_mapping(observation.payload, (field_name,))
        if value is None:
            value = _first_mapping(observation.metadata, (field_name,))
        if value is not None:
            _add_evidence_token(tokens, "payload", field_name, value)

    activity_id = _first_mapping(observation.header, ("activity_id", "ActivityId"))
    if activity_id is not None:
        _add_evidence_token(tokens, "etl_header", "activity_id", activity_id)

    for extension in observation.extensions:
        extension_type = _as_text(extension.get("ExtType")) or "unknown"
        for raw_name, evidence_name in EXTENSION_EVIDENCE_FIELDS:
            value = extension.get(raw_name)
            if value is not None and value != "":
                _add_evidence_token(tokens, f"etl_extension_{_normalize_name(extension_type)}", evidence_name, value)
        parent_guid = extension.get("ParentGuid")
        if parent_guid is not None:
            _add_evidence_token(tokens, f"etl_extension_{_normalize_name(extension_type)}", "parent_guid", parent_guid)

    if observation.session_id:
        _add_evidence_token(tokens, "session", "id", observation.session_id)

    return tokens


def _populate_extension_session(observation: Observation) -> None:
    if observation.session_id is not None:
        return
    for extension in observation.extensions:
        session_id = _first_mapping(extension, ("SessionId",))
        if session_id is not None:
            observation.session_id = _as_text(session_id)
            return


def _marker_matches(marker: ReinstallMarker, observation: Observation) -> bool:
    if marker.provider_id and observation.provider_id and marker.provider_id != observation.provider_id:
        return False

    if marker.subject_id and (observation.subject_id is None or marker.subject_id != observation.subject_id):
        return False
    if marker.source_group and (observation.source_group is None or marker.source_group != observation.source_group):
        return False
    if marker.session_id and (observation.session_id is None or marker.session_id != observation.session_id):
        return False

    if marker.evidence:
        observation_evidence = _collect_evidence(
            observation,
            DEFAULT_EVIDENCE_FIELDS,
            DEFAULT_SUBJECT_FIELDS,
        )
        marker_values = {_as_text(value) for value in marker.evidence.values()}
        marker_values.discard(None)
        if not any(any(value in token for token in observation_evidence) for value in marker_values):
            return False

    return True


def _pair_key(left_id: str, right_id: str) -> tuple[str, str]:
    return tuple(sorted((left_id, right_id)))  # type: ignore[return-value]


def _common_value(values: Sequence[str | None]) -> str | None:
    unique = {value for value in values if value is not None}
    return next(iter(unique)) if len(unique) == 1 else None


def correlate_records(
    records: Iterable[Observation | Mapping[str, Any]],
    *,
    reinstall_markers: Iterable[ReinstallMarker | Mapping[str, Any]] = (),
    sessions: Iterable[SessionStart | Mapping[str, Any]] = (),
    subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
    evidence_fields: Sequence[str] = DEFAULT_EVIDENCE_FIELDS,
) -> CorrelationResult:
    """Correlate records using evidence windows and reinstall epochs."""
    observations: list[Observation] = []
    used_ids: set[str] = set()
    for index, raw_record in enumerate(records):
        observation = (
            raw_record if isinstance(raw_record, Observation) else Observation.from_mapping(raw_record, subject_fields)
        )
        _populate_extension_session(observation)
        if not observation.record_id:
            observation.record_id = f"record-{index + 1:03d}"
        if observation.record_id in used_ids:
            observation.record_id = f"{observation.record_id}-{index + 1:03d}"
        used_ids.add(observation.record_id)
        observations.append(observation)

    session_starts = [item if isinstance(item, SessionStart) else SessionStart.from_mapping(item) for item in sessions]
    session_map: dict[str, SessionStart] = {}
    for session_start in session_starts:
        session_map.setdefault(session_start.session_id, session_start)

    for observation in observations:
        normalized_kind = _normalize_name(observation.kind or "")
        is_session_start = observation.metadata.get("is_session_start") is True or normalized_kind in {
            "sessionstart",
            "start",
        }
        if not is_session_start or not observation.session_id:
            continue
        existing = session_map.get(observation.session_id)
        if existing is None:
            session_start = SessionStart(
                session_id=observation.session_id,
                started_at=observation.timestamp,
                provider_id=observation.provider_id,
                source_group=observation.source_group,
                subject_id=observation.subject_id,
                record_id=observation.record_id,
            )
            session_map[observation.session_id] = session_start
            session_starts.append(session_start)
        elif existing.started_at is None and observation.timestamp is not None:
            existing.started_at = observation.timestamp

    for observation in observations:
        session_start = session_map.get(observation.session_id or "")
        if session_start is None:
            continue
        observation.provider_id = observation.provider_id or session_start.provider_id
        observation.source_group = observation.source_group or session_start.source_group

    markers = [
        marker if isinstance(marker, ReinstallMarker) else ReinstallMarker.from_mapping(marker)
        for marker in reinstall_markers
    ]
    markers.sort(key=lambda marker: (marker.at or _UTC_MAX, marker.marker_id))

    markers_by_record: dict[str, list[ReinstallMarker]] = {}
    epoch_by_record: dict[str, int] = {}
    for observation in observations:
        matching_markers = [marker for marker in markers if _marker_matches(marker, observation)]
        matching_markers.sort(key=lambda marker: (marker.at or _UTC_MAX, marker.marker_id))
        markers_by_record[observation.record_id] = matching_markers
        epoch_by_record[observation.record_id] = sum(
            1
            for marker in matching_markers
            if observation.timestamp is not None and marker.at is not None and marker.at <= observation.timestamp
        )

    evidence_by_record: dict[str, set[str]] = {
        observation.record_id: _collect_evidence(observation, evidence_fields, subject_fields)
        for observation in observations
    }
    observation_by_id = {observation.record_id: observation for observation in observations}

    windows: list[MatchingWindow] = []
    session_window_by_key: dict[tuple[str, int], str] = {}
    identifier_window_by_record: dict[str, str] = {}
    extension_window_by_token_epoch: dict[tuple[str, int], str] = {}

    session_members: dict[str, list[Observation]] = defaultdict(list)
    for observation in observations:
        if observation.session_id:
            session_members[observation.session_id].append(observation)

    for session_id, members in session_members.items():
        session_info = session_map.get(session_id)
        by_epoch: dict[int, list[Observation]] = defaultdict(list)
        for observation in members:
            by_epoch[epoch_by_record[observation.record_id]].append(observation)

        for epoch, epoch_members in by_epoch.items():
            ordered = sorted(epoch_members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
            times = [item.timestamp for item in ordered if item.timestamp is not None]
            start_candidates = list(times)
            end_candidates = list(times)
            basis = ["etl.header.timestamp"]

            if session_info is not None:
                basis.append("session.start_information")
                if session_info.started_at is not None:
                    start_candidates.append(session_info.started_at)
                if session_info.ended_at is not None:
                    end_candidates.append(session_info.ended_at)
            else:
                basis.append("event.extension.session_id")

            latest_time = max(times) if times else None
            boundary = next(
                (
                    marker
                    for marker in markers
                    if marker.at is not None
                    and (
                        marker.session_id == session_id
                        or (session_info is not None and marker.source_group == session_info.source_group)
                    )
                    and (latest_time is None or marker.at > latest_time)
                ),
                None,
            )
            if boundary is not None and boundary.at is not None:
                end_candidates.append(boundary.at)
                basis.append(f"reinstall.boundary:{boundary.marker_id}")

            window_id = f"window-session-{_slug(session_id)}-epoch-{epoch}"
            window = MatchingWindow(
                window_id=window_id,
                window_type="session",
                start=min(start_candidates) if start_candidates else None,
                end=(
                    session_info.ended_at
                    if session_info is not None and session_info.ended_at is not None
                    else max(end_candidates)
                    if end_candidates
                    else None
                ),
                epoch=epoch,
                record_ids=[item.record_id for item in ordered],
                basis=basis,
                provider_id=_common_value([item.provider_id for item in ordered]),
                source_group=_common_value([item.source_group for item in ordered]),
                session_id=session_id,
                evidence=sorted(set().union(*(evidence_by_record[item.record_id] for item in ordered))),
            )
            windows.append(window)
            session_window_by_key[(session_id, epoch)] = window_id

    code_cohorts: dict[tuple[str, str, str], list[Observation]] = defaultdict(list)
    code_lineages: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    for observation in observations:
        if observation.subject_id is None:
            continue
        provider_key = observation.provider_id or ""
        group_key = observation.source_group or ""
        code_cohorts[(provider_key, group_key, observation.subject_id)].append(observation)
        code_lineages[(provider_key, observation.subject_id)].append(observation)

    for (provider_key, group_key, subject_id), members in code_cohorts.items():
        by_epoch = defaultdict(list)
        for observation in members:
            by_epoch[epoch_by_record[observation.record_id]].append(observation)

        for epoch, epoch_members in by_epoch.items():
            ordered = sorted(epoch_members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
            representative = ordered[0]
            cohort_markers = markers_by_record[representative.record_id]
            before_marker = cohort_markers[epoch - 1] if 0 < epoch <= len(cohort_markers) else None
            after_marker = cohort_markers[epoch] if epoch < len(cohort_markers) else None
            times = [item.timestamp for item in ordered if item.timestamp is not None]

            start = (
                before_marker.at
                if before_marker is not None and before_marker.at is not None
                else min(times)
                if times
                else None
            )
            end = (
                after_marker.at
                if after_marker is not None and after_marker.at is not None
                else max(times)
                if times
                else None
            )
            session_starts = [
                session_map[item.session_id].started_at
                for item in ordered
                if item.session_id is not None
                and item.session_id in session_map
                and session_map[item.session_id].started_at is not None
            ]
            if session_starts:
                start = min([start, *session_starts] if start is not None else session_starts)

            basis = ["event.extension.subject_number", "etl.header.timestamp"]
            if before_marker is not None:
                basis.append(f"reinstall.boundary:{before_marker.marker_id}")
            if after_marker is not None:
                basis.append(f"reinstall.boundary:{after_marker.marker_id}")

            window_id = (
                f"window-identifier-{_slug(provider_key or 'unknown')}-{_slug(group_key or 'unknown')}-"
                f"{_slug(subject_id)}-epoch-{epoch}"
            )
            windows.append(
                MatchingWindow(
                    window_id=window_id,
                    window_type="identifier",
                    start=start,
                    end=end,
                    epoch=epoch,
                    record_ids=[item.record_id for item in ordered],
                    basis=basis,
                    provider_id=representative.provider_id,
                    source_group=representative.source_group,
                    subject_id=subject_id,
                    evidence=[f"subject_number:{subject_id}"],
                )
            )
            for item in ordered:
                identifier_window_by_record[item.record_id] = window_id

    evidence_members: dict[str, list[Observation]] = defaultdict(list)
    for observation in observations:
        for token in evidence_by_record[observation.record_id]:
            evidence_members[token].append(observation)

    for token, members in evidence_members.items():
        by_epoch = defaultdict(list)
        for observation in members:
            by_epoch[epoch_by_record[observation.record_id]].append(observation)

        for epoch, epoch_members in by_epoch.items():
            if len(epoch_members) < 2:
                continue
            ordered = sorted(epoch_members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
            times = [item.timestamp for item in ordered if item.timestamp is not None]
            window_id = f"window-extension-{_slug(token, limit=80)}-epoch-{epoch}"
            windows.append(
                MatchingWindow(
                    window_id=window_id,
                    window_type="extension",
                    start=min(times) if times else None,
                    end=max(times) if times else None,
                    epoch=epoch,
                    record_ids=[item.record_id for item in ordered],
                    basis=["event.extension.independent_evidence", f"evidence:{token}"],
                    provider_id=_common_value([item.provider_id for item in ordered]),
                    source_group=_common_value([item.source_group for item in ordered]),
                    evidence=[token],
                )
            )
            extension_window_by_token_epoch[(token, epoch)] = window_id

    union_find = _UnionFind([observation.record_id for observation in observations])
    edge_evidence: dict[tuple[str, str], set[str]] = defaultdict(set)
    edge_windows: dict[tuple[str, str], set[str]] = defaultdict(set)

    def add_evidence_edge(
        left: Observation, right: Observation, evidence: Sequence[str], window_id: str | None
    ) -> None:
        if epoch_by_record[left.record_id] != epoch_by_record[right.record_id]:
            return
        if left.provider_id and right.provider_id and left.provider_id != right.provider_id:
            return
        key = _pair_key(left.record_id, right.record_id)
        union_find.union(left.record_id, right.record_id)
        edge_evidence[key].update(evidence)
        if window_id:
            edge_windows[key].add(window_id)

    for (session_id, epoch), window_id in session_window_by_key.items():
        members = [item for item in session_members[session_id] if epoch_by_record[item.record_id] == epoch]
        for left, right in combinations(sorted(members, key=lambda item: item.record_id), 2):
            add_evidence_edge(left, right, [f"session:id={session_id}"], window_id)

    for token, members in evidence_members.items():
        by_epoch = defaultdict(list)
        for observation in members:
            by_epoch[epoch_by_record[observation.record_id]].append(observation)
        for epoch, epoch_members in by_epoch.items():
            if len(epoch_members) < 2:
                continue
            window_id = extension_window_by_token_epoch[(token, epoch)]
            for left, right in combinations(sorted(epoch_members, key=lambda item: item.record_id), 2):
                add_evidence_edge(left, right, [token], window_id)

    relations: dict[tuple[str, str], Relation] = {}
    for key, evidence in edge_evidence.items():
        left = observation_by_id[key[0]]
        right = observation_by_id[key[1]]
        relations[key] = Relation(
            source_id=key[0],
            target_id=key[1],
            status=CorrelationStatus.CONFIRMED,
            evidence=sorted(evidence),
            window_ids=sorted(edge_windows[key]),
            provider_id=_common_value([left.provider_id, right.provider_id]),
            subject_id=_common_value([left.subject_id, right.subject_id]),
            reasons=["independent_evidence_within_matching_window"],
        )

    for (_provider_key, subject_id), members in code_lineages.items():
        for left, right in combinations(sorted(members, key=lambda item: item.record_id), 2):
            key = _pair_key(left.record_id, right.record_id)
            separated = epoch_by_record[left.record_id] != epoch_by_record[right.record_id]
            window_ids = {
                identifier_window_by_record[record_id]
                for record_id in (left.record_id, right.record_id)
                if record_id in identifier_window_by_record
            }

            if key in relations:
                relation = relations[key]
                subject_token = f"subject_number:{subject_id}"
                if subject_token not in relation.evidence:
                    relation.evidence.append(subject_token)
                relation.window_ids = sorted(set(relation.window_ids) | window_ids)
                continue

            provider_known = left.provider_id is not None and right.provider_id is not None
            status = CorrelationStatus.SAME_IDENTIFIER_ONLY if provider_known else CorrelationStatus.UNKNOWN_SOURCE
            reasons = ["reused_subject_extension_only"]
            if separated:
                reasons.append("reinstall_boundary_between_epochs")
            if not provider_known:
                reasons.append("provider_scope_not_established")

            relations[key] = Relation(
                source_id=key[0],
                target_id=key[1],
                status=status,
                evidence=[f"subject_number:{subject_id}"],
                window_ids=sorted(window_ids),
                reinstall_separated=separated and provider_known,
                provider_id=left.provider_id if left.provider_id == right.provider_id else None,
                subject_id=subject_id,
                reasons=reasons,
            )

    root_members: dict[str, list[Observation]] = defaultdict(list)
    for observation in observations:
        root_members[union_find.find(observation.record_id)].append(observation)

    clusters: list[SubjectCluster] = []
    confirmed_record_ids: set[str] = set()

    for members in root_members.values():
        if len(members) < 2:
            continue
        ordered = sorted(members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
        record_ids = [item.record_id for item in ordered]
        confirmed_record_ids.update(record_ids)
        evidence: set[str] = set()
        cluster_windows: set[str] = set()
        for left_id, right_id in combinations(record_ids, 2):
            relation = relations.get(_pair_key(left_id, right_id))
            if relation is not None and relation.status == CorrelationStatus.CONFIRMED:
                evidence.update(relation.evidence)
                cluster_windows.update(relation.window_ids)

        clusters.append(
            SubjectCluster(
                cluster_id="",
                status=CorrelationStatus.CONFIRMED,
                record_ids=record_ids,
                provider_id=_common_value([item.provider_id for item in ordered]),
                subject_id=_common_value([item.subject_id for item in ordered]),
                source_group=_common_value([item.source_group for item in ordered]),
                windows=sorted(cluster_windows),
                evidence=sorted(evidence),
                confirmed=True,
            )
        )

    unresolved = [observation for observation in observations if observation.record_id not in confirmed_record_ids]
    unresolved_cohorts: dict[tuple[str, str, str, int], list[Observation]] = defaultdict(list)
    for observation in unresolved:
        if observation.subject_id is None:
            clusters.append(
                SubjectCluster(
                    cluster_id="",
                    status=CorrelationStatus.UNKNOWN_SOURCE,
                    record_ids=[observation.record_id],
                    provider_id=observation.provider_id,
                    source_group=observation.source_group,
                    epoch=epoch_by_record[observation.record_id],
                )
            )
        else:
            cohort_key = (
                observation.provider_id or "",
                observation.source_group or "",
                observation.subject_id,
                epoch_by_record[observation.record_id],
            )
            unresolved_cohorts[cohort_key].append(observation)

    for (provider_key, group_key, subject_id, epoch), members in unresolved_cohorts.items():
        ordered = sorted(members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
        record_ids = [item.record_id for item in ordered]
        cluster_windows = {
            identifier_window_by_record[record_id]
            for record_id in record_ids
            if record_id in identifier_window_by_record
        }
        clusters.append(
            SubjectCluster(
                cluster_id="",
                status=CorrelationStatus.SAME_IDENTIFIER_ONLY,
                record_ids=record_ids,
                provider_id=provider_key or None,
                subject_id=subject_id,
                source_group=group_key or None,
                epoch=epoch,
                windows=sorted(cluster_windows),
                evidence=[f"subject_number:{subject_id}"],
                confirmed=False,
            )
        )

    status_order = {
        CorrelationStatus.CONFIRMED: 0,
        CorrelationStatus.SAME_IDENTIFIER_ONLY: 1,
        CorrelationStatus.UNKNOWN_SOURCE: 2,
    }
    clusters.sort(
        key=lambda cluster: (
            status_order[cluster.status],
            min(
                (_time_sort_key(observation_by_id[record_id].timestamp) for record_id in cluster.record_ids),
                default=_UTC_MAX,
            ),
            cluster.record_ids[0],
        )
    )
    cluster_counters: dict[CorrelationStatus, int] = defaultdict(int)
    cluster_prefixes = {
        CorrelationStatus.CONFIRMED: "confirmed-subject",
        CorrelationStatus.SAME_IDENTIFIER_ONLY: "identifier-only",
        CorrelationStatus.UNKNOWN_SOURCE: "unknown-source",
    }
    assignments: dict[str, str] = {}
    for cluster in clusters:
        cluster_counters[cluster.status] += 1
        cluster.cluster_id = f"{cluster_prefixes[cluster.status]}-{cluster_counters[cluster.status]:03d}"
        for record_id in cluster.record_ids:
            assignments[record_id] = cluster.cluster_id

    lineages: list[IdentifierLineage] = []
    for (provider_key, subject_id), members in sorted(code_lineages.items(), key=lambda item: (item[0][0], item[0][1])):
        epoch_groups: dict[tuple[str, int], list[Observation]] = defaultdict(list)
        for observation in members:
            epoch_groups[(observation.source_group or "", epoch_by_record[observation.record_id])].append(observation)

        epochs: list[IdentifierEpoch] = []
        for (group_key, epoch), epoch_members in sorted(
            epoch_groups.items(), key=lambda item: (item[0][1], item[0][0])
        ):
            ordered = sorted(epoch_members, key=lambda item: (_time_sort_key(item.timestamp), item.record_id))
            record_ids = [item.record_id for item in ordered]
            window_ids = sorted(
                {
                    identifier_window_by_record[record_id]
                    for record_id in record_ids
                    if record_id in identifier_window_by_record
                }
            )
            cohort_markers = markers_by_record[ordered[0].record_id]
            marker_ids: list[str] = []
            if 0 < epoch <= len(cohort_markers) and cohort_markers[epoch - 1].marker_id not in marker_ids:
                marker_ids.append(cohort_markers[epoch - 1].marker_id)
            if epoch < len(cohort_markers) and cohort_markers[epoch].marker_id not in marker_ids:
                marker_ids.append(cohort_markers[epoch].marker_id)
            epochs.append(
                IdentifierEpoch(
                    epoch=epoch,
                    record_ids=record_ids,
                    source_group=group_key or None,
                    window_id=window_ids[0] if window_ids else None,
                    window_ids=window_ids,
                    marker_ids=marker_ids,
                )
            )
        lineages.append(IdentifierLineage(provider_id=provider_key or None, subject_id=subject_id, epochs=epochs))

    windows.sort(key=lambda window: (_time_sort_key(window.start), window.window_id))
    relation_list = sorted(relations.values(), key=lambda relation: (relation.source_id, relation.target_id))
    sessions_output = list(session_map.values())

    return CorrelationResult(
        clusters=clusters,
        relations=relation_list,
        windows=windows,
        assignments=assignments,
        identifier_lineages=lineages,
        markers=markers,
        sessions=sessions_output,
    )


def correlate(
    records: Iterable[Observation | Mapping[str, Any]],
    *,
    reinstall_markers: Iterable[ReinstallMarker | Mapping[str, Any]] = (),
    sessions: Iterable[SessionStart | Mapping[str, Any]] = (),
    subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
    evidence_fields: Sequence[str] = DEFAULT_EVIDENCE_FIELDS,
) -> CorrelationResult:
    """Convenience alias for the main correlation function."""
    return correlate_records(
        records,
        reinstall_markers=reinstall_markers,
        sessions=sessions,
        subject_fields=subject_fields,
        evidence_fields=evidence_fields,
    )


reconcile_subjects = correlate_records


def diff_correlation_results(
    before: CorrelationResult,
    after: CorrelationResult,
    new_marker_ids: Sequence[str] = (),
) -> list[ReconciliationChange]:
    """Compare two recomputed results and report identity/relation changes."""
    changes: list[ReconciliationChange] = [
        ReconciliationChange(
            change_type="reinstall_marker_discovered",
            description=f"Reinstall marker {marker_id} was added and relations were recomputed.",
            marker_id=marker_id,
            after={"marker_version": after.marker_version},
        )
        for marker_id in new_marker_ids
    ]

    before_relations = {_pair_key(relation.source_id, relation.target_id): relation for relation in before.relations}
    after_relations = {_pair_key(relation.source_id, relation.target_id): relation for relation in after.relations}
    for key, after_relation in after_relations.items():
        before_relation = before_relations.get(key)
        if before_relation is None:
            continue
        if before_relation.status != after_relation.status:
            changes.append(
                ReconciliationChange(
                    change_type="relation_reclassified",
                    description=(
                        f"Relation {key[0]} <-> {key[1]} changed from "
                        f"{before_relation.status.value} to {after_relation.status.value}."
                    ),
                    before={"status": before_relation.status.value},
                    after={"status": after_relation.status.value},
                )
            )
        if not before_relation.reinstall_separated and after_relation.reinstall_separated:
            changes.append(
                ReconciliationChange(
                    change_type="reinstall_separation_applied",
                    description=f"Records {key[0]} and {key[1]} are now separated by a reinstall boundary.",
                    before={"reinstall_separated": False},
                    after={"reinstall_separated": True},
                )
            )

    for record_id in sorted(set(before.assignments) | set(after.assignments)):
        before_cluster = before.assignments.get(record_id)
        after_cluster = after.assignments.get(record_id)
        if before_cluster != after_cluster:
            changes.append(
                ReconciliationChange(
                    change_type="assignment_reassigned",
                    description=f"Record {record_id} moved from {before_cluster} to {after_cluster}.",
                    before={"cluster_id": before_cluster},
                    after={"cluster_id": after_cluster},
                )
            )

    after_clusters_by_member = [set(cluster.record_ids) for cluster in after.clusters]
    for before_cluster in before.clusters:
        before_members = set(before_cluster.record_ids)
        intersecting = [members for members in after_clusters_by_member if before_members & members]
        if len(intersecting) > 1:
            changes.append(
                ReconciliationChange(
                    change_type="cluster_split",
                    description=f"Cluster {before_cluster.cluster_id} split into multiple recomputed clusters.",
                    before={"cluster_id": before_cluster.cluster_id, "record_ids": sorted(before_members)},
                    after={"record_sets": [sorted(members) for members in intersecting]},
                )
            )

    return changes


class CorrelationEngine:
    """Stateful replayable wrapper around the correlation function."""

    def __init__(
        self,
        records: Iterable[Observation | Mapping[str, Any]] = (),
        *,
        sessions: Iterable[SessionStart | Mapping[str, Any]] = (),
        reinstall_markers: Iterable[ReinstallMarker | Mapping[str, Any]] = (),
        subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
        evidence_fields: Sequence[str] = DEFAULT_EVIDENCE_FIELDS,
    ) -> None:
        self._records = list(records)
        self._sessions = list(sessions)
        self._markers = list(reinstall_markers)
        self._subject_fields = subject_fields
        self._evidence_fields = evidence_fields
        self.marker_version = 0
        self._result: CorrelationResult | None = None
        self._has_computed = False
        self._new_marker_ids: list[str] = []

    def add_record(self, record: Observation | Mapping[str, Any]) -> None:
        self._records.append(record)

    def add_session(self, session: SessionStart | Mapping[str, Any]) -> None:
        self._sessions.append(session)

    def add_reinstall_marker(self, marker: ReinstallMarker | Mapping[str, Any]) -> ReinstallMarker:
        normalized = marker if isinstance(marker, ReinstallMarker) else ReinstallMarker.from_mapping(marker)
        self._markers.append(normalized)
        self.marker_version += 1
        self._new_marker_ids.append(normalized.marker_id)
        return normalized

    def recompute(self) -> CorrelationResult:
        """Recompute all windows, clusters and relations from current inputs."""
        previous_result = self._result
        result = correlate_records(
            self._records,
            reinstall_markers=self._markers,
            sessions=self._sessions,
            subject_fields=self._subject_fields,
            evidence_fields=self._evidence_fields,
        )
        result.marker_version = self.marker_version

        if previous_result is None or not self._has_computed:
            result.changes = [
                ReconciliationChange(
                    change_type="initial_correlation",
                    description="Initial correlation computed from the current ETL and evidence inputs.",
                    after={
                        "clusters": len(result.clusters),
                        "relations": len(result.relations),
                        "windows": len(result.windows),
                        "marker_version": result.marker_version,
                    },
                )
            ]
        else:
            result.changes = diff_correlation_results(previous_result, result, self._new_marker_ids)

        self._new_marker_ids.clear()
        self._result = result
        self._has_computed = True
        return result

    @property
    def result(self) -> CorrelationResult | None:
        return self._result


def observation_from_etl_event(
    event: Any,
    *,
    record_id: str | None = None,
    subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
    evidence_fields: Sequence[str] = DEFAULT_EVIDENCE_FIELDS,
) -> Observation:
    """Adapt an Event, EventRecord or header-like ETL object."""
    header = getattr(event, "header", event)
    values: dict[str, Any] = {}

    event_values = getattr(event, "event_values", None)
    if callable(event_values):
        candidate = event_values()
        if isinstance(candidate, Mapping):
            values = dict(candidate)

    if not values:
        inner_event = getattr(event, "event", None)
        inner_values = getattr(inner_event, "event_values", None)
        if callable(inner_values):
            candidate = inner_values()
            if isinstance(candidate, Mapping):
                values = dict(candidate)

    if not values and hasattr(header, "additional_header_fields"):
        candidate = header.additional_header_fields()
        if isinstance(candidate, Mapping):
            values = dict(candidate)

    timestamp = getattr(header, "timestamp", None)
    provider_id = getattr(header, "provider_id", None)
    extensions = values.get("Extensions", [])
    if not isinstance(extensions, list):
        extensions = []

    return Observation(
        record_id=record_id or f"etl-record-{id(event)}",
        timestamp=coerce_time(timestamp),
        provider_id=_as_text(provider_id),
        subject_id=_as_text(_first_mapping(values, subject_fields)),
        source_group=_as_text(_first_mapping(values, DEFAULT_GROUP_FIELDS)),
        session_id=_as_text(_first_mapping(values, DEFAULT_SESSION_FIELDS)),
        extensions=[dict(item) for item in extensions if isinstance(item, Mapping)],
        header={key: value for key, value in values.items() if key != "Extensions"},
        payload=dict(values),
        metadata={"etl_adapter": True, "evidence_fields": list(evidence_fields)},
    )


def observations_from_etl_events(
    events: Iterable[Any],
    *,
    subject_fields: Sequence[str] = DEFAULT_SUBJECT_FIELDS,
    evidence_fields: Sequence[str] = DEFAULT_EVIDENCE_FIELDS,
) -> list[Observation]:
    """Adapt an iterable of ETL events or records to observations."""
    return [
        observation_from_etl_event(event, subject_fields=subject_fields, evidence_fields=evidence_fields)
        for event in events
    ]
