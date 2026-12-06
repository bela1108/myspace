"""Controlled intake gateway for converting inbound data into Huey tasks.

The outsourcing intake endpoint turns ordinary records into Huey tasks.  This
module is the boundary that performs the conversion under three checks:

1. **Real consumer eligibility** -- a task is only dispatched to a queue
   when a live Huey consumer is attached to that exact queue and the task
   identity exists in that consumer's registry.
2. **Registration identity** -- a requested task name is resolved inside
   the catalog of the entry channel.  A public name that is registered
   independently by the internal and outsourcing deployments never aliases
   the other channel's registration.
3. **Priority provenance** -- the enqueue priority is taken solely from the
   task class's explicit registration default (the ``priority=`` argument of
   ``Huey.task``).  Priority values carried by inbound records are audited and
   discarded; outsourcing dispatches can never reserve a controlled internal
   high-priority slot.

The module is storage-agnostic and works with any Huey storage backend.
"""

from __future__ import annotations

import itertools
import threading
import time
import uuid

from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import Optional
from typing import Tuple


# Entry channels.  The channel is trusted transport context: it is bound to
# the endpoint that received the record, never taken from the record body.
INTERNAL = 'internal'
OUTSOURCE = 'outsource'
CHANNELS = (INTERNAL, OUTSOURCE)

# Priority tiers.  Huey orders larger ``priority`` values first (see
# ``MemoryStorage.enqueue`` and the priority storages).  The controlled tier is
# reserved for tasks explicitly registered by the internal inspection service.
CONTROLLED_PRIORITY = 20
STANDARD_PRIORITY = 0
CONTROLLED_PRIORITY_THRESHOLD = 10


class IntakeGatewayError(Exception):
    """Base class for controlled-intake failures."""


class ConsumerNotEligible(IntakeGatewayError):
    """No live consumer is attached to the target queue/identity."""


class TaskIdentityNotFound(IntakeGatewayError):
    """The requested task name is not registered in the entry channel."""


class CrossChannelIdentityError(IntakeGatewayError):
    """The requested identity belongs to a different entry channel."""


class PrioritySourceViolation(IntakeGatewayError):
    """An inbound record tried to supply its own task priority."""


class OutsourcingBudgetViolation(IntakeGatewayError):
    """An outsourcing-provenance dispatch tried to use a controlled slot."""


class ControlledBudgetExhausted(IntakeGatewayError):
    """The controlled priority slot budget is fully occupied."""


@dataclass(frozen=True)
class ConversionSpec:
    """A converter's description of the Huey task to create.

    ``claimed_priority`` is untrusted data coming from the ordinary record;
    the gateway never forwards it to Huey.  ``requested_name`` may be a public
    task name (the ``name=`` used at decoration time) or a fully qualified
    registry identity (``module.TaskClass``).
    """

    requested_name: str
    args: Tuple[Any, ...] = ()
    kwargs: Dict[str, Any] = field(default_factory=dict)
    claimed_priority: Optional[int] = None
    source_ref: Optional[str] = None
    converter: Optional[str] = None


@dataclass(frozen=True)
class RegisteredTask:
    """An authoritative task registration visible through one channel."""

    channel: str
    public_name: str
    identity: str
    huey_name: str
    priority: Optional[int]
    controlled: bool
    wrapper: Any  # huey.api.TaskWrapper

    @property
    def priority_source(self) -> str:
        return 'task_registration:%s' % self.identity


@dataclass(frozen=True)
class SlotToken:
    """A reservation of one controlled high-priority slot."""

    token_id: str
    channel: str
    identity: str
    task_id: str
    priority: Optional[int]
    granted_at: float


@dataclass(frozen=True)
class DispatchReceipt:
    """Auditable result of a successful controlled conversion/dispatch."""

    task_id: str
    channel: str
    queue_name: str
    public_name: str
    identity: str
    effective_priority: Optional[int]
    priority_source: str
    claimed_priority_discarded: Optional[int]
    slot: Optional[SlotToken]
    source_ref: Optional[str]
    converter: Optional[str]
    enqueued_at: float

    def as_dict(self) -> Dict[str, Any]:
        return {
            'task_id': self.task_id,
            'channel': self.channel,
            'queue': self.queue_name,
            'public_name': self.public_name,
            'identity': self.identity,
            'priority': self.effective_priority,
            'priority_source': self.priority_source,
            'claimed_priority_discarded': self.claimed_priority_discarded,
            'slot': self.slot.token_id if self.slot else None,
            'source_ref': self.source_ref,
            'converter': self.converter,
        }


class TaskCatalog(object):
    """Channel-scoped index of task registrations.

    Each channel owns its own Huey instance and registry.  Indexing is
    explicit so that two deployments registering the same public task name
    (for example ``inspect_record``) remain distinct identities.
    """

    def __init__(self):
        self._by_public = {}  # (channel, public_name) -> RegisteredTask
        self._by_identity = {}  # (channel, identity) -> RegisteredTask

    def add(self, wrapper, channel, public_name=None, controlled=None):
        if channel not in CHANNELS:
            raise ValueError('Unknown channel %r; expected one of %s' %
                             (channel, CHANNELS))
        task_class = wrapper.task_class
        identity = wrapper.huey._registry.task_to_string(task_class)
        resolved_name = public_name or wrapper.name or task_class.__name__
        registered_priority = task_class.default_priority
        if controlled is None:
            controlled = (
                registered_priority is not None and
                registered_priority >= CONTROLLED_PRIORITY_THRESHOLD)

        entry = RegisteredTask(
            channel=channel,
            public_name=resolved_name,
            identity=identity,
            huey_name=wrapper.huey.name,
            priority=registered_priority,
            controlled=bool(controlled),
            wrapper=wrapper)

        public_key = (channel, resolved_name)
        if public_key in self._by_public:
            raise ValueError('Task %r already catalogued for channel %r' %
                             (resolved_name, channel))
        identity_key = (channel, identity)
        if identity_key in self._by_identity:
            raise ValueError('Identity %r already catalogued for channel %r' %
                             (identity, channel))
        self._by_public[public_key] = entry
        self._by_identity[identity_key] = entry
        return entry

    def resolve(self, channel, requested_name):
        """Resolve ``requested_name`` within ``channel`` only.

        Accepts either the public registration name or the fully qualified
        registry identity.  A name that exists under another channel is
        reported as a cross-channel attempt instead of being aliased.
        """
        if not isinstance(requested_name, str) or not requested_name.strip():
            raise TaskIdentityNotFound(
                'Empty task identity requested on channel %r' % channel)

        entry = self._by_public.get((channel, requested_name))
        if entry is None:
            entry = self._by_identity.get((channel, requested_name))
        if entry is not None:
            return entry

        for other in CHANNELS:
            if other == channel:
                continue
            foreign = (self._by_public.get((other, requested_name)) or
                       self._by_identity.get((other, requested_name)))
            if foreign is not None:
                raise CrossChannelIdentityError(
                    'Task %r is registered for channel %r (%s), but the '
                    'request arrived on channel %r; cross-channel dispatch '
                    'is refused.' %
                    (requested_name, other, foreign.identity, channel))

        raise TaskIdentityNotFound(
            'Task %r is not registered for channel %r' %
            (requested_name, channel))

    def get(self, channel, public_name):
        return self._by_public[(channel, public_name)]

    def entries(self, channel=None):
        if channel is None:
            return list(self._by_public.values())
        return [entry for entry in self._by_public.values()
                if entry.channel == channel]


class ConsumerLease(object):
    """A live consumer attachment used for eligibility verification."""

    def __init__(self, queue_name, huey, liveness, label=None):
        self.queue_name = queue_name
        self.huey = huey
        self.label = label or queue_name
        self._liveness = liveness
        self.attached_at = time.monotonic()

    def is_live(self):
        try:
            return bool(self._liveness())
        except Exception:
            return False


def _consumer_liveness(consumer):
    # A real huey.consumer.Consumer: its stop flag must be unset and at least
    # one worker execution thread/process must still be alive.
    if getattr(consumer, 'stop_flag', None) is not None and \
            consumer.stop_flag.is_set():
        return False
    workers = getattr(consumer, 'worker_threads', None) or []
    environment = getattr(consumer, 'environment', None)
    if workers and environment is not None:
        return any(environment.is_alive(process) for _, process in workers)
    return True


class ConsumerRoster(object):
    """Registry of the real consumers currently serving each queue."""

    def __init__(self):
        self._leases = []
        self._lock = threading.RLock()

    def attach_consumer(self, consumer, queue_name=None, label=None):
        queue_name = queue_name or consumer.huey.name
        lease = ConsumerLease(
            queue_name=queue_name,
            huey=consumer.huey,
            liveness=lambda: _consumer_liveness(consumer),
            label=label or getattr(consumer, 'name', None))
        with self._lock:
            self._leases.append(lease)
        return lease

    def attach_pump(self, huey, is_live, queue_name=None, label=None):
        """Attach a queue pump that drives the same dequeue/execute path as a
        Huey worker (used by deterministic runners and the demo).
        ``is_live`` is a zero-argument callable returning liveness."""
        lease = ConsumerLease(
            queue_name=queue_name or huey.name,
            huey=huey,
            liveness=is_live,
            label=label or ('pump:%s' % huey.name))
        with self._lock:
            self._leases.append(lease)
        return lease

    def detach(self, lease):
        with self._lock:
            try:
                self._leases.remove(lease)
            except ValueError:
                return False
        return True

    def live_for(self, queue_name):
        with self._lock:
            leases = list(self._leases)
        return [lease for lease in leases
                if lease.queue_name == queue_name and lease.is_live()]

    def require_eligible(self, queue_name, identity=None):
        live = self.live_for(queue_name)
        if not live:
            raise ConsumerNotEligible(
                'No live consumer is eligible for queue %r; refusing to '
                'dispatch.' % queue_name)
        if identity is not None:
            for lease in live:
                if identity in lease.huey._registry._registry:
                    return lease
            raise ConsumerNotEligible(
                'Live consumer(s) for queue %r do not know task '
                'identity %r' % (queue_name, identity))
        return live[0]


class ControlledPriorityBudget(object):
    """Quota ledger for the controlled high-priority slots.

    Controlled slots are part of the internal inspection queue's reserved
    budget.  Only catalog entries explicitly marked controlled (i.e. registered
    with a priority at/above the controlled threshold on the internal
    channel) may reserve a slot.  An outsourcing-provenance registration is
    always rejected, regardless of any priority claim in the inbound data.
    """

    def __init__(self, capacity=8, controlled_threshold=
                 CONTROLLED_PRIORITY_THRESHOLD):
        self.capacity = int(capacity)
        self.controlled_threshold = controlled_threshold
        self._active = {}
        self._granted = []
        self._lock = threading.RLock()

    def reserve(self, registered, task_id=None):
        if registered.channel != INTERNAL or not registered.controlled:
            raise OutsourcingBudgetViolation(
                'Task %r (channel=%s, controlled=%s) is not allowed to '
                'occupy a controlled priority slot; controlled slots are '
                'reserved for explicitly registered internal inspection '
                'tasks.' %
                (registered.identity, registered.channel,
                 registered.controlled))
        with self._lock:
            if len(self._active) >= self.capacity:
                raise ControlledBudgetExhausted(
                    'Controlled priority budget exhausted: %d/%d slots '
                    'occupied' % (len(self._active), self.capacity))
            token = SlotToken(
                token_id='slot-%s' % uuid.uuid4().hex[:12],
                channel=registered.channel,
                identity=registered.identity,
                task_id=task_id or 'task-%s' % uuid.uuid4().hex,
                priority=registered.priority,
                granted_at=time.monotonic())
            self._active[token.token_id] = token
            self._granted.append(token)
            return token

    def release(self, token):
        with self._lock:
            return self._active.pop(token.token_id, None) is not None

    @property
    def active_count(self):
        with self._lock:
            return len(self._active)

    @property
    def granted_count(self):
        with self._lock:
            return len(self._granted)

    def active_tokens(self):
        with self._lock:
            return list(self._active.values())

    def granted_tokens(self):
        with self._lock:
            return list(self._granted)

    def assert_only_internal_occupancy(self):
        """Raise if any occupied slot is held by a non-internal identity."""
        offenders = [token for token in self.active_tokens()
                      if token.channel != INTERNAL]
        if offenders:
            raise OutsourcingBudgetViolation(
                'Outsourcing tasks occupy controlled slots: %s' %
                [token.identity for token in offenders])
        return True


class IntakeGateway(object):
    """Converts a :class:`ConversionSpec` into a validated Huey dispatch.

    The gateway owns the ordering of the three safety checks and the priority
    authority rule.  It does not perform the conversion itself; a converter
    (the production adapter or a deterministic test double) produces the
    :class:`ConversionSpec`.
    """

    def __init__(self, catalog, roster, budget=None,
                 strict_priority_claims=False, audit_sink=None):
        self.catalog = catalog
        self.roster = roster
        self.budget = budget or ControlledPriorityBudget(capacity=10**9)
        self.strict_priority_claims = strict_priority_claims
        self._audit_sink = audit_sink
        self.receipts = []
        self.rejections = []
        self._lock = threading.RLock()

    def convert(self, converter, raw_record, channel):
        spec = converter.convert(raw_record)
        return self.dispatch(spec, channel)

    def dispatch(self, spec, channel):
        channel = self._normalize_channel(channel)
        try:
            receipt = self._dispatch(spec, channel)
        except IntakeGatewayError as exc:
            rejection = {
                'channel': channel,
                'requested_name': getattr(spec, 'requested_name', None),
                'claimed_priority': getattr(spec, 'claimed_priority', None),
                'source_ref': getattr(spec, 'source_ref', None),
                'error_type': type(exc).__name__,
                'error': str(exc),
                'at': time.time(),
            }
            with self._lock:
                self.rejections.append(rejection)
            if self._audit_sink is not None:
                self._audit_sink('rejected', rejection)
            raise
        with self._lock:
            self.receipts.append(receipt)
        if self._audit_sink is not None:
            self._audit_sink('dispatched', receipt.as_dict())
        return receipt

    def _dispatch(self, spec, channel):
        if not isinstance(spec, ConversionSpec):
            raise IntakeGatewayError('dispatch expects a ConversionSpec')

        # 1. Registration identity is resolved strictly within the entry
        #    channel's catalog (same-name collision safe).
        registered = self.catalog.resolve(channel, spec.requested_name)
        if registered.channel != channel:
            raise CrossChannelIdentityError(
                'Resolved registration channel %r does not match entry '
                'channel %r' % (registered.channel, channel))

        # 2. Verify a real, live consumer for the exact queue whose own
        #    registry contains this task identity.
        self.roster.require_eligible(registered.huey_name,
                                     registered.identity)

        # 3. Priority authority: only the explicit registration default is
        #    allowed to set the Huey priority.  Inbound claims are discarded
        #    (or rejected in strict mode).
        claimed = spec.claimed_priority
        if claimed is not None and self.strict_priority_claims:
            raise PrioritySourceViolation(
                'Inbound record %r supplied priority=%r; priority must come '
                'from the task registration %s' %
                (spec.source_ref, claimed, registered.identity))

        # Build the task through the registered wrapper without passing any
        # priority/retries override, so the class defaults from the decorator
        # are authoritative.
        task = registered.wrapper.s(*spec.args, **spec.kwargs)
        if task.priority != registered.priority:
            raise PrioritySourceViolation(
                'Task priority %r diverged from registered priority %r for '
                '%s' % (task.priority, registered.priority, registered.identity))

        slot = None
        if registered.controlled:
            slot = self.budget.reserve(registered, task_id=task.id)
        else:
            # Explicit defense-in-depth: non-controlled (including every
            # outsourcing) registration never touches the controlled ledger.
            self.budget.assert_only_internal_occupancy()

        receipt = DispatchReceipt(
            task_id=task.id,
            channel=channel,
            queue_name=registered.huey_name,
            public_name=registered.public_name,
            identity=registered.identity,
            effective_priority=task.priority,
            priority_source=registered.priority_source,
            claimed_priority_discarded=claimed,
            slot=slot,
            source_ref=spec.source_ref,
            converter=getattr(spec, 'converter', None),
            enqueued_at=time.time())

        registered.wrapper.huey.enqueue(task)
        return receipt

    @staticmethod
    def _normalize_channel(channel):
        if channel not in CHANNELS:
            raise IntakeGatewayError(
                'Unknown entry channel %r; expected one of %s' %
                (channel, CHANNELS))
        return channel


def drain_huey(huey, max_cycles=1000, idle_sleep=None):
    """Deterministically drive a Huey queue through dequeue/execute.

    This uses the exact ``Worker.loop`` core (``Huey.dequeue`` followed by
    ``Huey.execute``) and is intended for tests and the offline scenario
    runner.  Retries with ``retry_delay=0`` are re-enqueued immediately and
    drained within the same call.
    """
    processed = []
    for _ in itertools.count():
        if len(processed) >= max_cycles:
            raise RuntimeError('drain_huey exceeded max_cycles=%d' % max_cycles)
        task = huey.dequeue()
        if task is None:
            break
        huey.execute(task)
        processed.append(task)
    return processed
