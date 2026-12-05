"""
Config-version release isolation coordinator for Huey.

The on-call release-gate scenario maps onto this module as follows:

* ``ConfigGate.suspend(version)`` pins a configuration version as
  suspended.  Every task message carries a serializable ``GateSpec`` in
  its ``gate`` keyword argument (see :func:`gate_aware`), naming its
  config version, lane (``release``/``public``), role (parent,
  success callback, ``on_error`` handler, retry, cleanup, outbound) and
  parent lineage.
* The primary parent task of a suspended version is still admitted so the
  release attempt can run and fail; the isolation decision then covers the
  side-effecting continuation plane: success callbacks (the pending
  outbound), ``on_error`` handlers and automatic retries.  They may only
  run when :meth:`ConfigGate.decide` returns an approved decision.
* :class:`GatedHuey.enqueue` is the single scheduling funnel.  It runs the
  same decision that is attached to the :class:`GatedResult` handle
  returned to callers, so result handles and callback scheduling share one
  isolation decision and cannot diverge.
* A ``pre_execute`` guard re-evaluates the decision at execution time.
  Callbacks that were already sitting in the broker queue when the version
  was suspended (finished parents with callbacks still queued) are diverted
  into the :class:`QuarantineLedger` instead of executing.
* :class:`LineageRegistry` plus :class:`TaskArchive` preserve parent
  relationships and the original serialized messages, so
  :meth:`ReleaseCoordinator.replay` can replay an old task id with its
  parent chain intact.
* Tasks on an approved (old-config, ``public``) lane pass through every
  checkpoint unchanged; public refresh and cleanup work completes as
  usual.

The layer only uses Huey's public extension points (``Huey`` subclass,
``enqueue`` override, ``pre_execute`` hook, result handles) and the
standard library.
"""

from __future__ import annotations

import inspect
import logging
import time
import uuid
from dataclasses import dataclass
from dataclasses import replace
from functools import wraps
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from huey.api import Result
from huey.api import ResultGroup
from huey.api import Huey
from huey.api import chord
from huey.api import group
from huey.exceptions import CancelExecution
from huey.exceptions import HueyException

logger = logging.getLogger('huey.contrib.release_gate')

#: Keyword used to carry the serializable :class:`GateSpec` on a task.
GATE_KWARG = 'gate'

#: Transient attribute set on a task while Huey requeues it as a retry.
RETRY_MARKER = '_release_gate_retry'

#: Name of the execution-time guard registered on :class:`GatedHuey`.
GATE_GUARD_NAME = 'release_gate_guard'

# Task roles.
ROLE_TASK = 'task'
ROLE_PARENT = 'parent'
ROLE_REFRESH = 'refresh'
ROLE_CALLBACK = 'callback'
ROLE_ERROR = 'error_handler'
ROLE_RETRY = 'retry'
ROLE_CLEANUP = 'cleanup'
ROLE_OUTBOUND = 'outbound'

#: Roles describing the task's own (admitted) execution rather than a
#: continuation.  Primary executions remain observable even when their
#: config version is suspended; the continuation plane is isolated.
PRIMARY_ROLES = (ROLE_TASK, ROLE_PARENT, ROLE_REFRESH)

POINT_SCHEDULE = 'schedule'
POINT_EXECUTION = 'execution'
POINT_REPLAY = 'replay'
POINT_RELEASE = 'release'
POINT_RETRY = 'retry'


class ActionSuspended(HueyException):
    """Raised when a caller reads a result handle for a quarantined action."""


class ReplayError(HueyException):
    """Raised when an old task id cannot be replayed from the archive."""


@dataclass(frozen=True)
class GateSpec:
    """Serializable policy metadata attached to one task message."""

    config_version: str = ''
    lane: str = 'public'
    role: str = ROLE_TASK
    root_id: Optional[str] = None
    parent_id: Optional[str] = None
    action: str = ''

    def to_dict(self) -> Dict[str, Any]:
        return {
            'config_version': self.config_version,
            'lane': self.lane,
            'role': self.role,
            'root_id': self.root_id,
            'parent_id': self.parent_id,
            'action': self.action,
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> 'GateSpec':
        if not data:
            return cls()
        return cls(
            config_version=data.get('config_version') or '',
            lane=data.get('lane') or 'public',
            role=data.get('role') or ROLE_TASK,
            root_id=data.get('root_id'),
            parent_id=data.get('parent_id'),
            action=data.get('action') or '',
        )

    def with_role(self, role: str) -> 'GateSpec':
        return replace(self, role=role)


@dataclass(frozen=True)
class GateDecision:
    """The single isolation verdict shared by handles and scheduling."""

    approved: bool
    reason: str
    config_version: str = ''
    role: str = ROLE_TASK
    point: str = POINT_SCHEDULE

    @property
    def held(self) -> bool:
        return not self.approved

    @classmethod
    def ok(cls, reason: str, spec: Optional[GateSpec] = None,
           point: str = POINT_SCHEDULE) -> 'GateDecision':
        return cls(True, reason,
                   spec.config_version if spec else '',
                   spec.role if spec else ROLE_TASK, point)

    @classmethod
    def blocked(cls, reason: str, spec: GateSpec,
               point: str = POINT_SCHEDULE) -> 'GateDecision':
        return cls(False, reason, spec.config_version, spec.role, point)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'approved': self.approved,
            'reason': self.reason,
            'config_version': self.config_version,
            'role': self.role,
            'point': self.point,
        }


@dataclass(frozen=True)
class _Suspension:
    reason: str
    suspended_at: float


class ConfigGate:
    """Configuration-version approval policy.

    A version is either approved (default) or suspended by the on-call
    engineer.  Suspending a version isolates its continuation/retry plane;
    see :meth:`decide` for the exact rule.
    """

    def __init__(self, suspended_versions: Optional[Dict[str, str]] = None,
                 hold_primary: bool = False):
        self._suspended: Dict[str, _Suspension] = {}
        self.hold_primary = hold_primary
        for version, reason in (suspended_versions or {}).items():
            self.suspend(version, reason)

    def suspend(self, config_version: str, reason: str =
                'suspended by on-call release gate') -> None:
        self._suspended[config_version] = _Suspension(reason, time.time())
        logger.warning('Release gate suspended config version %s: %s',
                       config_version, reason)

    def resume(self, config_version: str) -> bool:
        """Remove a suspension (approve the version again)."""
        return self._suspended.pop(config_version, None) is not None

    def approve(self, config_version: str) -> bool:
        return self.resume(config_version)

    def is_suspended(self, config_version: str) -> bool:
        return config_version in self._suspended

    def suspended_versions(self) -> List[str]:
        return sorted(self._suspended)

    def suspension_reason(self, config_version: str) -> Optional[str]:
        suspension = self._suspended.get(config_version)
        return suspension.reason if suspension else None

    def decide(self, spec: GateSpec,
               point: str = POINT_SCHEDULE) -> GateDecision:
        """Return the isolation decision for a task specification."""
        if not spec.config_version:
            return GateDecision.ok(
                'task has no config-version pin; passing through', spec,
                point)

        suspension = self._suspended.get(spec.config_version)
        if suspension is None:
            return GateDecision.ok(
                'config version %s is approved' % spec.config_version,
                spec, point)

        if spec.role in PRIMARY_ROLES and not self.hold_primary:
            return GateDecision.ok(
                'primary %s execution admitted for suspended version %s; '
                'its callbacks and retries remain isolated'
                % (spec.role, spec.config_version), spec, point)

        return GateDecision.blocked(
            'config version %s is suspended (%s); role %s is not an '
            'approved action' % (
                spec.config_version, suspension.reason, spec.role),
            spec, point)


@dataclass
class QuarantineEntry:
    hold_id: str
    task_id: str
    task_name: str
    spec: Optional[Dict[str, Any]]
    point: str
    reason: str
    decision: Dict[str, Any]
    created_at: float
    message: Optional[bytes] = None
    status: str = 'held'

    def to_dict(self) -> Dict[str, Any]:
        return {
            'hold_id': self.hold_id,
            'task_id': self.task_id,
            'task_name': self.task_name,
            'spec': self.spec,
            'point': self.point,
            'reason': self.reason,
            'decision': self.decision,
            'created_at': self.created_at,
            'status': self.status,
        }


class QuarantineLedger:
    """Records actions diverted by the gate instead of dispatching them."""

    def __init__(self) -> None:
        self._entries: List[QuarantineEntry] = []
        self._by_id: Dict[str, QuarantineEntry] = {}
        self._by_task: Dict[str, List[QuarantineEntry]] = {}

    def hold(self, task: Any, spec: Optional[GateSpec],
             decision: GateDecision, point: str,
             message: Optional[bytes] = None) -> QuarantineEntry:
        entry = QuarantineEntry(
            hold_id=uuid.uuid4().hex,
            task_id=task.id,
            task_name=getattr(task, 'name', type(task).__name__),
            spec=spec.to_dict() if spec is not None else None,
            point=point,
            reason=decision.reason,
            decision=decision.to_dict(),
            created_at=time.time(),
            message=message)
        self._entries.append(entry)
        self._by_id[entry.hold_id] = entry
        self._by_task.setdefault(task.id, []).append(entry)
        logger.info('Gate quarantined task %s (%s) at %s: %s',
                    task.id, entry.task_name, point, decision.reason)
        return entry

    def get(self, hold_id: str) -> Optional[QuarantineEntry]:
        return self._by_id.get(hold_id)

    def for_task(self, task_id: str) -> List[QuarantineEntry]:
        return list(self._by_task.get(task_id, ()))

    def entries(self) -> List[QuarantineEntry]:
        return list(self._entries)

    def held(self) -> List[QuarantineEntry]:
        return [entry for entry in self._entries if entry.status == 'held']

    def mark(self, hold_id: str, status: str) -> None:
        entry = self._by_id.get(hold_id)
        if entry is not None:
            entry.status = status

    def __len__(self) -> int:
        return len(self._entries)


@dataclass(frozen=True)
class LineageLink:
    task_id: str
    parent_id: Optional[str]
    root_id: Optional[str]
    config_version: str
    lane: str
    role: str
    task_name: str
    recorded_at: float


class LineageRegistry:
    """Parent/child relationships for gated task families."""

    def __init__(self) -> None:
        self._links: Dict[str, LineageLink] = {}

    def record(self, task: Any, spec: Optional[GateSpec]) -> LineageLink:
        link = LineageLink(
            task_id=task.id,
            parent_id=spec.parent_id if spec else None,
            root_id=spec.root_id if spec else None,
            config_version=spec.config_version if spec else '',
            lane=spec.lane if spec else '',
            role=spec.role if spec else ROLE_TASK,
            task_name=getattr(task, 'name', type(task).__name__),
            recorded_at=time.time())
        self._links[task.id] = link
        return link

    def get(self, task_id: str) -> Optional[LineageLink]:
        return self._links.get(task_id)

    def parent_of(self, task_id: str) -> Optional[str]:
        link = self._links.get(task_id)
        return link.parent_id if link else None

    def root_of(self, task_id: str) -> Optional[str]:
        link = self._links.get(task_id)
        return link.root_id if link else None

    def children_of(self, task_id: str) -> List[str]:
        return [tid for tid, link in self._links.items()
                if link.parent_id == task_id]

    def family(self, root_id: str) -> List[str]:
        return [tid for tid, link in self._links.items()
                if link.root_id == root_id or tid == root_id]

    def links(self) -> Dict[str, LineageLink]:
        return dict(self._links)

    def __len__(self) -> int:
        return len(self._links)


class TaskArchive:
    """Original serialized task messages keyed by task id for replay."""

    def __init__(self) -> None:
        self._messages: Dict[str, bytes] = {}

    def store(self, task: Any, huey: Huey) -> bytes:
        message = huey.serialize_task(task)
        self._messages[task.id] = message
        return message

    def get(self, task_id: str) -> Optional[bytes]:
        return self._messages.get(task_id)

    def ids(self) -> List[str]:
        return list(self._messages)


class AuditLog:
    """Append-only record of every gate decision and diversion."""

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []

    def add(self, kind: str, task: Any, spec: Optional[GateSpec],
            decision: GateDecision, point: str,
            **extra: Any) -> Dict[str, Any]:
        event = {
            'ts': time.time(),
            'kind': kind,
            'task_id': task.id,
            'task_name': getattr(task, 'name', type(task).__name__),
            'point': point,
            'spec': spec.to_dict() if spec is not None else None,
            'decision': decision.to_dict(),
        }
        event.update(extra)
        self.events.append(event)
        return event

    def for_task(self, task_id: str) -> List[Dict[str, Any]]:
        return [event for event in self.events if event['task_id'] == task_id]

    def of_kind(self, kind: str) -> List[Dict[str, Any]]:
        return [event for event in self.events if event['kind'] == kind]


class GatedResult:
    """Result-handle view that shares the coordinator's decision.

    For an approved dispatch this wraps Huey's own ``Result`` (or
    ``ResultGroup`` for a pipeline).  For a quarantined action there is no
    broker result; reading the handle raises :class:`ActionSuspended`
    instead of blocking forever, and :attr:`hold` points at the quarantine
    record.
    """

    def __init__(self, coordinator: 'ReleaseCoordinator', task: Any,
                 decision: GateDecision,
                 underlying: Optional[Any] = None,
                 hold: Optional[QuarantineEntry] = None) -> None:
        self._coordinator = coordinator
        self.task = task
        self.decision = decision
        self._underlying = underlying
        self.hold = hold

    @property
    def id(self) -> str:
        return self.task.id

    @property
    def held(self) -> bool:
        return self.decision.held

    @property
    def approved(self) -> bool:
        return self.decision.approved

    @property
    def underlying(self) -> Optional[Any]:
        return self._underlying

    def is_ready(self) -> bool:
        underlying = self._underlying
        if isinstance(underlying, Result):
            return underlying.is_ready()
        if isinstance(underlying, ResultGroup):
            return all(result.is_ready() for result in underlying)
        return False

    def get(self, *args: Any, **kwargs: Any) -> Any:
        if self.held:
            raise ActionSuspended(
                'task %s is suspended by release gate: %s'
                % (self.id, self.decision.reason))
        if self._underlying is None:
            return None
        return self._underlying.get(*args, **kwargs)

    __call__ = get

    def revoke(self, *args: Any, **kwargs: Any) -> Any:
        if isinstance(self._underlying, Result):
            return self._underlying.revoke(*args, **kwargs)
        return None

    def release_hold(self) -> Optional['GatedResult']:
        if self.hold is None:
            return None
        return self._coordinator.release_entry(self.hold.hold_id)

    def __repr__(self) -> str:
        state = 'held' if self.held else 'approved'
        return '<GatedResult: task %s (%s)>' % (self.id, state)


def gate_spec_from_task(task: Any) -> Optional[GateSpec]:
    """Extract the :class:`GateSpec` carried by a task message."""
    data = (getattr(task, 'kwargs', None) or {}).get(GATE_KWARG)
    if isinstance(data, GateSpec):
        return data
    if isinstance(data, dict):
        return GateSpec.from_dict(data)
    return None


def gate_aware(func: Any) -> Any:
    """Strip (or forward) the injected ``gate`` metadata keyword.

    Tasks registered on :class:`GatedHuey` are wrapped automatically, so
    user task functions stay unaware of the metadata keyword unless they
    explicitly declare a ``gate`` parameter or ``**kwargs``.
    """
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        accepts_gate = True
    else:
        accepts_gate = (
            GATE_KWARG in parameters or
            any(param.kind == inspect.Parameter.VAR_KEYWORD
                for param in parameters.values()))

    @wraps(func)
    def wrapper(*args: Any, gate: Any = None, **kwargs: Any) -> Any:
        if accepts_gate:
            return func(*args, gate=gate, **kwargs)
        return func(*args, **kwargs)

    wrapper.__gate_aware__ = True
    return wrapper


def drain_queue(huey: Huey, max_iterations: int = 10000) -> List[Any]:
    """Pump every currently-available message through Huey's real execute
    path.  Tasks enqueued during execution (approved callbacks/retries) are
    picked up; gate-diverted actions never enter the queue.
    """
    processed: List[Any] = []
    for _ in range(max_iterations):
        task = huey.dequeue()
        if task is None:
            break
        huey.execute(task)
        processed.append(task)
    return processed


def queued_tasks(huey: Huey) -> List[Any]:
    """Non-destructively deserialize the messages currently in the queue."""
    return huey.pending()


class ReleaseCoordinator:
    """Coordinates the isolation decision across handles and scheduling.

    One coordinator owns the policy (:class:`ConfigGate`), the quarantine
    ledger, the parent lineage registry, the task archive and the audit log.
    A :class:`GatedHuey` instance delegates its ``enqueue`` funnel and its
    execution guard to this object.
    """

    def __init__(self, gate: Optional[ConfigGate] = None,
                 lineage: Optional[LineageRegistry] = None,
                 quarantine: Optional[QuarantineLedger] = None,
                 archive: Optional[TaskArchive] = None,
                 audit: Optional[AuditLog] = None) -> None:
        self.gate = gate or ConfigGate()
        self.lineage = lineage or LineageRegistry()
        self.quarantine = quarantine or QuarantineLedger()
        self.archive = archive or TaskArchive()
        self.audit = audit or AuditLog()
        self.huey: Optional[Huey] = None

    def bind(self, huey: Huey) -> None:
        self.huey = huey

    # -- decision -------------------------------------------------------

    def _effective_spec(self, task: Any,
                         point: str) -> Optional[GateSpec]:
        spec = gate_spec_from_task(task)
        if spec is None:
            return None
        if point == POINT_RETRY or getattr(task, RETRY_MARKER, False):
            return spec.with_role(ROLE_RETRY)
        return spec

    def evaluate(self, task: Any,
                 point: str = POINT_SCHEDULE) -> tuple:
        """Return ``(spec, decision)`` using the shared policy."""
        spec = self._effective_spec(task, point)
        if spec is None:
            decision = GateDecision.ok(
                'task carries no gate metadata; passing through', None,
                point)
        else:
            decision = self.gate.decide(spec, point=point)
        return spec, decision

    # -- Huey integration points --------------------------------------

    def handle_enqueue(self, task: Any,
                       point: str = POINT_SCHEDULE) -> GatedResult:
        """The single scheduling funnel used by ``GatedHuey.enqueue``."""
        if self.huey is None:
            raise RuntimeError('ReleaseCoordinator is not bound to a Huey '
                               'instance')

        # Containers recurse through GatedHuey.enqueue for each member.
        if isinstance(task, (group, chord)):
            return Huey.enqueue(self.huey, task)

        spec, decision = self.evaluate(task, point)
        self.lineage.record(task, spec)
        try:
            message = self.archive.store(task, self.huey)
        except Exception:
            logger.exception('Unable to archive task %s', task.id)
            message = None
        self.audit.add('enqueue', task, spec, decision, point)

        if decision.approved:
            underlying = Huey.enqueue(self.huey, task)
            return GatedResult(self, task, decision, underlying=underlying)

        entry = self.quarantine.hold(
            task, spec, decision, point=point, message=message)
        self.audit.add('quarantine', task, spec, decision, point,
                       hold_id=entry.hold_id)
        return GatedResult(self, task, decision, hold=entry)

    def guard_execute(self, task: Any) -> None:
        """pre_execute checkpoint for messages already in the broker."""
        spec, decision = self.evaluate(task, POINT_EXECUTION)
        self.audit.add('execute', task, spec, decision, POINT_EXECUTION)
        if decision.approved:
            return

        try:
            message = self.huey.serialize_task(task) if self.huey else None
        except Exception:
            logger.exception('Unable to serialize held task %s', task.id)
            message = None
        entry = self.quarantine.hold(
            task, spec, decision, point=POINT_EXECUTION, message=message)
        self.audit.add('quarantine-execution', task, spec, decision,
                       POINT_EXECUTION, hold_id=entry.hold_id)
        raise CancelExecution(
            'release gate suspended task %s: %s' % (task.id, decision.reason))

    # -- authoring helpers ---------------------------------------------
    def submit(self, wrapper: Any, args: tuple = (), kwargs: Optional[dict] = None,
               gate: Optional[GateSpec] = None, task_id: Optional[str] = None,
               **s_kwargs: Any) -> GatedResult:
        """Build a task from a ``TaskWrapper`` and dispatch it gated."""
        if self.huey is None:
            raise RuntimeError('ReleaseCoordinator is not bound to a Huey instance')
        build_kwargs = dict(kwargs or {})
        if task_id is not None:
            s_kwargs['id'] = task_id
        task = wrapper.s(*args, **build_kwargs, **s_kwargs)
        if gate is not None:
            spec = gate if isinstance(gate, GateSpec) else GateSpec.from_dict(gate)
            task.kwargs[GATE_KWARG] = spec.to_dict()
        return self.handle_enqueue(task)

    def submit_task(self, task: Any,
                    point: str = POINT_SCHEDULE) -> GatedResult:
        """Dispatch an already-built (and possibly wired) task."""
        return self.handle_enqueue(task, point=point)

    def wire(self, parent: Any, child_wrapper: Any,
             gate: Optional[GateSpec] = None, args: tuple = (),
             kwargs: Optional[dict] = None, on: str = 'complete',
             **s_kwargs: Any) -> Any:
        """Create a gated child task and attach it as ``on_complete`` or
        ``on_error`` of ``parent``.

        The child's :class:`GateSpec` inherits the parent's config version
        and root, and records the parent task id so the lineage relation is
        preserved through serialization and replay.
        """
        parent_spec = gate_spec_from_task(parent)
        if gate is None:
            role = ROLE_ERROR if on == 'error' else ROLE_CALLBACK
            gate = GateSpec(
                config_version=parent_spec.config_version if parent_spec else '',
                lane=parent_spec.lane if parent_spec else 'public',
                role=role,
                root_id=parent_spec.root_id if parent_spec else None,
                parent_id=parent.id,
                action='')
        elif isinstance(gate, dict):
            gate = GateSpec.from_dict(gate)

        root_id = gate.root_id or (
            parent_spec.root_id if parent_spec else None) or parent.id
        gate = replace(gate, parent_id=parent.id, root_id=root_id)

        child = child_wrapper.s(*args, **(kwargs or {}), **s_kwargs)
        child.kwargs[GATE_KWARG] = gate.to_dict()
        if on == 'error':
            parent.error(child)
        elif on == 'complete':
            parent.then(child)
        else:
            raise ValueError('on must be "complete" or "error", got %r' % on)
        return child

    def record_graph(self, task: Any) -> None:
        """Record every node of a task's callback/error graph."""
        stack = [task]
        while stack:
            current = stack.pop()
            self.lineage.record(current, gate_spec_from_task(current))
            if current.on_complete is not None:
                stack.append(current.on_complete)
            if current.on_error is not None:
                stack.append(current.on_error)

    # -- replay and approval -------------------------------------------

    def replay(self, task_id: str,
               point: str = POINT_REPLAY) -> GatedResult:
        """Replay an archived task by its original id, preserving its
        parent/callback graph and lineage.
        """
        if self.huey is None:
            raise RuntimeError('ReleaseCoordinator is not bound to a Huey instance')
        message = self.archive.get(task_id)
        if message is None:
            raise ReplayError('no archived task found for id %r' % task_id)
        task = self.huey.deserialize_task(message)
        self.record_graph(task)
        return self.handle_enqueue(task, point=point)

    def release_entry(self, hold_id: str) -> Optional[GatedResult]:
        """Re-dispatch one quarantined action after approval."""
        entry = self.quarantine.get(hold_id)
        if entry is None or entry.message is None:
            return None
        if self.huey is None:
            raise RuntimeError('ReleaseCoordinator is not bound to a Huey instance')
        task = self.huey.deserialize_task(entry.message)
        result = self.handle_enqueue(task, point=POINT_RELEASE)
        entry.status = 'released' if result.approved else 'held'
        return result

    def release_held(self,
                     config_versions: Optional[List[str]] = None) -> List[GatedResult]:
        """Re-dispatch all (or one version's) quarantined actions."""
        results = []
        for entry in self.quarantine.held():
            spec = GateSpec.from_dict(entry.spec)
            if config_versions is not None and \
                    spec.config_version not in config_versions:
                continue
            result = self.release_entry(entry.hold_id)
            if result is not None:
                results.append(result)
        return results

    def approve_version(self, config_version: str) -> List[GatedResult]:
        """Approve a suspended version and release its quarantined actions."""
        self.gate.resume(config_version)
        return self.release_held(config_versions=[config_version])


class GatedHuey(Huey):
    """Huey subclass routing every scheduling decision through a
    :class:`ReleaseCoordinator`.

    The coordinator may be supplied explicitly (to share policy/ledger with
    application code) or a default one is created.
    """

    def __init__(self, name: str = 'gated-huey',
                 coordinator: Optional[ReleaseCoordinator] = None,
                 gate: Optional[ConfigGate] = None, **kwargs: Any) -> None:
        self.coordinator = coordinator or ReleaseCoordinator(gate=gate)
        super().__init__(name=name, **kwargs)
        self.coordinator.bind(self)
        self.pre_execute(GATE_GUARD_NAME)(self._gate_pre_execute)

    def task(self, *args: Any, **kwargs: Any) -> Any:
        decorator = super().task(*args, **kwargs)

        def gate_decorator(func: Any) -> Any:
            return decorator(gate_aware(func))

        return gate_decorator

    def enqueue(self, task: Any) -> GatedResult:
        return self.coordinator.handle_enqueue(task)

    def _requeue_task(self, task: Any, timestamp: Any,
                      retry_eta: Any = None) -> Any:
        setattr(task, RETRY_MARKER, True)
        try:
            return super()._requeue_task(task, timestamp, retry_eta)
        finally:
            setattr(task, RETRY_MARKER, False)

    def _gate_pre_execute(self, task: Any) -> None:
        self.coordinator.guard_execute(task)


def build_gated_huey(name: str = 'release-gate',
                     gate: Optional[ConfigGate] = None,
                     storage_class: Optional[type] = None,
                     **kwargs: Any) -> tuple:
    """Create a ``(coordinator, huey)`` pair with memory storage by default."""
    from huey.storage import MemoryStorage

    coordinator = ReleaseCoordinator(gate=gate)
    huey = GatedHuey(
        name, coordinator=coordinator,
        storage_class=storage_class or MemoryStorage, **kwargs)
    return coordinator, huey
