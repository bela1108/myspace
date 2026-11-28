"""Rebuild process families from ETL lifecycle observations.

Process ids inside an ETL trace are reused by the operating system, so a
bare pid column cannot correlate process scheduling events. This module
combines the header information that is already available on parsed records
(process id, timestamp and the process start key extension) with lifecycle
observations provided by the caller, and replays them into a family view of
unique process instances.

Parent relations that cannot be resolved to a single candidate are
suspended, and the conflicting evidence is kept for review. Observations can
be retracted again, after which the view is replayed and only the process
chains involved in the reuse lose their proof.
"""

from __future__ import annotations

import enum
import itertools
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.etl.headers.event import ExtType

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime

    from dissect.etl.headers.headers import Header


class ObservationKind(enum.Enum):
    """Type of lifecycle observation."""

    START = "start"
    STOP = "stop"


class EdgeStatus(enum.Enum):
    """Resolution status of a parent edge."""

    PROVEN = "proven"
    SUSPENDED = "suspended"
    MISSING = "missing"


class ProcessStatus(enum.Enum):
    """Proof status of a process instance."""

    PROVEN = "proven"
    UNPROVEN = "unproven"


def _header_start_key(header: Header) -> int | None:
    """Extract the process start key from the header extensions, if present."""
    for item in getattr(header, "header_extensions", []):
        if item.ext_type is ExtType.PROCESS_START_KEY:
            return item.data.get("ProcessStartKey")
    return None


@dataclass(frozen=True)
class LifecycleObservation:
    """A single process lifecycle observation provided by the caller."""

    kind: ObservationKind
    pid: int
    timestamp: datetime
    parent_pid: int | None = None
    start_key: int | None = None
    parent_start_key: int | None = None
    source: str | None = None

    @classmethod
    def start(cls, pid: int, timestamp: datetime, **kwargs: Any) -> LifecycleObservation:
        """Create a process start observation."""
        return cls(kind=ObservationKind.START, pid=pid, timestamp=timestamp, **kwargs)

    @classmethod
    def stop(cls, pid: int, timestamp: datetime, **kwargs: Any) -> LifecycleObservation:
        """Create a process stop observation."""
        return cls(kind=ObservationKind.STOP, pid=pid, timestamp=timestamp, **kwargs)

    @classmethod
    def from_header(cls, header: Header, kind: ObservationKind, **kwargs: Any) -> LifecycleObservation:
        """Create an observation from an existing event header.

        The process id and timestamp are taken from the header, together with
        the process start key extension when the header carries one.
        """
        kwargs.setdefault("start_key", _header_start_key(header))
        return cls(kind=kind, pid=header.process_id, timestamp=header.timestamp, **kwargs)


@dataclass(frozen=True)
class ParentEvidence:
    """Evidence kept for review when a parent relation cannot be proven."""

    observation_id: int
    child_key: tuple
    parent_pid: int
    parent_start_key: int | None
    candidate_keys: tuple[tuple, ...]
    reason: str


@dataclass
class ParentEdge:
    """The resolved parent relation of a process instance."""

    status: EdgeStatus
    parent: ProcessInstance | None = None
    evidence: ParentEvidence | None = None


@dataclass(eq=False)
class ProcessInstance:
    """A unique process instance, identified by pid and start key or start time."""

    pid: int
    start_key: int | None
    start_time: datetime
    observation_id: int
    source: str | None = None
    parent_pid: int | None = None
    parent_start_key: int | None = None
    stop_time: datetime | None = None
    implicit_stop: bool = False
    edge: ParentEdge | None = None
    children: list[ProcessInstance] = field(default_factory=list)
    status: ProcessStatus = ProcessStatus.UNPROVEN

    @property
    def key(self) -> tuple:
        """A stable identity for this instance, independent of the reused pid."""
        if self.start_key is not None:
            return (self.pid, self.start_key)
        return (self.pid, self.start_time)

    def ancestors(self) -> list[ProcessInstance]:
        """Walk the proven parent chain upwards, starting at the direct parent."""
        result = []
        seen = {id(self)}
        node = self.edge.parent if self.edge else None
        while node is not None and id(node) not in seen:
            seen.add(id(node))
            result.append(node)
            node = node.edge.parent if node.edge else None
        return result

    def descendants(self) -> list[ProcessInstance]:
        """Return all instances that descend from this instance."""
        result = []
        stack = list(self.children)
        while stack:
            node = stack.pop()
            result.append(node)
            stack.extend(node.children)
        return result

    def __repr__(self) -> str:
        return (
            f"<ProcessInstance pid={self.pid} start_key={self.start_key}"
            f" start_time={self.start_time} status={self.status.value}>"
        )


@dataclass(frozen=True)
class _LoggedObservation:
    observation_id: int
    observation: LifecycleObservation


def _match_stop(candidates: list[ProcessInstance], observation: LifecycleObservation) -> ProcessInstance | None:
    """Find the open instance a stop observation belongs to."""
    if observation.start_key is not None:
        keyed = [instance for instance in candidates if instance.start_key == observation.start_key]
        return keyed[-1] if keyed else None
    eligible = [instance for instance in candidates if instance.start_time <= observation.timestamp]
    if not eligible:
        return None
    return max(eligible, key=lambda instance: (instance.start_time, instance.observation_id))


class ProcessFamilyView:
    """A replayable family view of process instances.

    Lifecycle observations are kept in a log. Every change replays the log
    and re-derives the instances, their parent edges and their proof status,
    so retracting an observation only affects the chains that depended on it.
    """

    def __init__(self) -> None:
        self._observations: list[_LoggedObservation] = []
        self._next_id = 0
        self._instances: list[ProcessInstance] = []
        self._evidence: list[ParentEvidence] = []

    def observe(self, observation: LifecycleObservation) -> int:
        """Add a lifecycle observation, replay the view and return its id."""
        observation_id = self._next_id
        self._next_id += 1
        self._observations.append(_LoggedObservation(observation_id, observation))
        self._derive()
        return observation_id

    def observe_header(self, header: Header, kind: ObservationKind, **kwargs: Any) -> int:
        """Add a lifecycle observation built from an existing event header."""
        return self.observe(LifecycleObservation.from_header(header, kind, **kwargs))

    def retract(self, observation_id: int) -> None:
        """Remove an observation and replay the remaining ones."""
        for index, logged in enumerate(self._observations):
            if logged.observation_id == observation_id:
                del self._observations[index]
                self._derive()
                return
        raise KeyError(f"unknown observation id: {observation_id}")

    @property
    def instances(self) -> tuple[ProcessInstance, ...]:
        """All derived instances, ordered by start time."""
        return tuple(self._instances)

    @property
    def pending_review(self) -> tuple[ParentEvidence, ...]:
        """Evidence of conflicting parent relations kept for review."""
        return tuple(self._evidence)

    def find(self, pid: int) -> list[ProcessInstance]:
        """Return every instance that used the given pid, ordered by start time."""
        return [instance for instance in self._instances if instance.pid == pid]

    def roots(self) -> list[ProcessInstance]:
        """Return the instances that have a proven edge to no parent."""
        return [
            instance
            for instance in self._instances
            if instance.edge is not None and instance.edge.status is EdgeStatus.PROVEN and instance.edge.parent is None
        ]

    def unproven(self) -> list[ProcessInstance]:
        """Return the instances whose proof chain is incomplete."""
        return [instance for instance in self._instances if instance.status is ProcessStatus.UNPROVEN]

    def __iter__(self) -> Iterator[ProcessInstance]:
        return iter(self._instances)

    def _derive(self) -> None:
        logged = sorted(self._observations, key=lambda entry: (entry.observation.timestamp, entry.observation_id))
        instances: list[ProcessInstance] = []
        open_by_pid: dict[int, list[ProcessInstance]] = {}

        for entry in logged:
            observation = entry.observation
            if observation.kind is ObservationKind.START:
                instance = ProcessInstance(
                    pid=observation.pid,
                    start_key=observation.start_key,
                    start_time=observation.timestamp,
                    observation_id=entry.observation_id,
                    source=observation.source,
                    parent_pid=observation.parent_pid,
                    parent_start_key=observation.parent_start_key,
                )
                instances.append(instance)
                open_by_pid.setdefault(observation.pid, []).append(instance)
            else:
                match = _match_stop(open_by_pid.get(observation.pid, []), observation)
                if match is not None:
                    match.stop_time = observation.timestamp
                    open_by_pid[observation.pid].remove(match)

        by_pid: dict[int, list[ProcessInstance]] = {}
        for instance in instances:
            by_pid.setdefault(instance.pid, []).append(instance)
        for group in by_pid.values():
            group.sort(key=lambda instance: (instance.start_time, instance.observation_id))
            for previous, following in itertools.pairwise(group):
                if previous.stop_time is None:
                    # The pid was reused, so the previous instance must have
                    # ended when the next one started.
                    previous.stop_time = following.start_time
                    previous.implicit_stop = True

        self._evidence = []
        ordered = sorted(instances, key=lambda instance: (instance.start_time, instance.observation_id))
        for instance in ordered:
            instance.edge = self._resolve_parent(instance, instances)
        for instance in ordered:
            if instance.edge.parent is not None:
                instance.edge.parent.children.append(instance)
            instance.status = self._prove(instance, {})

        self._instances = ordered

    def _resolve_parent(self, instance: ProcessInstance, instances: list[ProcessInstance]) -> ParentEdge:
        parent_pid = instance.parent_pid
        if parent_pid is None or parent_pid == 0:
            return ParentEdge(EdgeStatus.PROVEN)

        candidates = [
            other
            for other in instances
            if other is not instance
            and other.pid == parent_pid
            and other.start_time <= instance.start_time
            and (other.stop_time is None or instance.start_time < other.stop_time)
        ]

        if instance.parent_start_key is not None:
            keyed = [
                other for other in instances if other.pid == parent_pid and other.start_key == instance.parent_start_key
            ]
            live = [other for other in keyed if other in candidates]
            if len(keyed) == 1 and len(live) == 1:
                return ParentEdge(EdgeStatus.PROVEN, live[0])
            merged = list(dict.fromkeys([*keyed, *candidates]))
            if not merged:
                return ParentEdge(EdgeStatus.MISSING)
            evidence = self._record_evidence(instance, merged, "parent start key does not identify a live process")
            return ParentEdge(EdgeStatus.SUSPENDED, evidence=evidence)

        if len(candidates) == 1:
            return ParentEdge(EdgeStatus.PROVEN, candidates[0])
        if not candidates:
            return ParentEdge(EdgeStatus.MISSING)
        evidence = self._record_evidence(instance, candidates, "multiple candidate parents for a reused pid")
        return ParentEdge(EdgeStatus.SUSPENDED, evidence=evidence)

    def _record_evidence(
        self, instance: ProcessInstance, candidates: list[ProcessInstance], reason: str
    ) -> ParentEvidence:
        evidence = ParentEvidence(
            observation_id=instance.observation_id,
            child_key=instance.key,
            parent_pid=instance.parent_pid,
            parent_start_key=instance.parent_start_key,
            candidate_keys=tuple(candidate.key for candidate in candidates),
            reason=reason,
        )
        self._evidence.append(evidence)
        return evidence

    def _prove(self, instance: ProcessInstance, memo: dict[ProcessInstance, ProcessStatus]) -> ProcessStatus:
        if instance in memo:
            return memo[instance]
        edge = instance.edge
        if edge is None or edge.status is not EdgeStatus.PROVEN:
            status = ProcessStatus.UNPROVEN
        elif edge.parent is None:
            status = ProcessStatus.PROVEN
        else:
            memo[instance] = ProcessStatus.UNPROVEN  # guard against cycles
            status = self._prove(edge.parent, memo)
        memo[instance] = status
        return status
