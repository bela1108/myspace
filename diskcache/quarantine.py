"""Isolation ledger and sharded duty-message queue built on DiskCache.

The on-call (``duty``) message queue reuses DiskCache's ordered
``Cache.push`` / ``Cache.pull`` primitives (the same primitives behind
:class:`diskcache.Deque` and :class:`diskcache.Index`).  Messages live in
sharded, double-ended ordered namespaces.  An administrator can isolate a
pending-review body without losing its position: the exact ordered queue key
is recorded in a persistent *isolation ledger* and the row is removed from
the active queue.  Claim, preview and re-insertion all consult that same
ledger, so an isolated message can never be delivered to a worker and an
automatic retry can never publish an unreviewed body.

Ordering model
--------------
Each shard is a DiskCache prefix namespace ``dutyq-<shard>``.  ``push``
allocates monotonic 15-digit sequence coordinates (front pushes decrement the
minimum, back pushes increment the maximum) and stores keys as
``dutyq-<shard>-<seq>``.  The lexicographic order of the zero-padded suffix is
the queue order.  Isolation records the exact ``queue_key`` (and ``seq``) of
the removed row; release restores the payload with ``Cache.set`` under that
*same* key.  Coordinates are a total order, so after release the message
sits between exactly the same neighbours and the relative order of all
surviving original messages is provable from the stored keys.

Settlement of already-claimed messages
--------------------------------------
A message claimed by a worker has already been pulled out of the queue and a
claim record is kept in the ledger.  If administration isolates it while it
is in flight, the ledger records it as ``held`` with a link to the open
claim.  Every return-to-queue path (worker ``nack``/failure, lease-expiry
reclaim, explicit reinsert) passes through the ledger gate:

* active isolation record  -> the item is parked/kept in the isolation
  account and the claim is settled as ``quarantined``; no queue push happens;
* no isolation record      -> the claim is acked or the message is restored
  at its original coordinate (or pushed to the back, by policy).

Thus automatic retries cannot release an unreviewed body.

Expiry and limits
-----------------
* Message TTL is native DiskCache row expiry (``push(expire=...)``) and is
  lazily enforced by ``peek``/``pull`` plus :meth:`DutyQueue.purge_expired`.
* Claim leases give stale-worker detection;
  :meth:`DutyQueue.reclaim_expired_claims` routes timed-out claims through the
  same gated reinsertion.
* Isolation holds may carry an advisory TTL; expiring a hold never
  auto-releases unreviewed content unless an operator explicitly sweeps it.
* ``max_queue_size`` and ``max_isolated`` enforce hard count limits with
  ``reject`` (default) or ``evict_oldest`` queue policy.
"""

from __future__ import annotations

import itertools
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .core import Cache

__all__ = [
    'DutyQueue',
    'IsolationLedger',
    'DutyMessage',
    'Claim',
    'Preview',
    'IsolationRecord',
    'ClaimRecord',
    'OrderCoordinate',
    'Settlement',
    'RequeueResult',
    'Housekeeping',
    'DutyQueueError',
    'QueueEmpty',
    'QueueFull',
    'IsolationFull',
    'MessageNotFound',
    'ClaimNotFound',
    'NotIsolated',
    'InvalidIsolationState',
    'PositionConflict',
    'IsolationQueue',
    'IsolatedQueue',
    'QuarantineQueue',
    'ReviewQueue',
    'DutyMessageQueue',
    'QuarantineLedger',
    'IsolationAccount',
    'open_duty_queue',
]

SHARD_PREFIX = 'dutyq'
REC_KEY_PREFIX = 'rec:'
CLAIM_KEY_PREFIX = 'claim:'
MESSAGE_CLAIM_KEY_PREFIX = 'm2c:'
LOCATION_KEY_PREFIX = 'loc:'

STATE_INTENT = 'intent'
STATE_HELD = 'held'
STATE_RELEASED = 'released'
STATE_DISCARDED = 'discarded'
ACTIVE_STATES = (STATE_INTENT, STATE_HELD)

CLAIM_OPEN = 'open'
CLAIM_SETTLED = 'settled'
CLAIM_REQUEUED = 'requeued'
CLAIM_QUARANTINED = 'quarantined'
CLAIM_EXPIRED = 'expired'
CLAIM_SUPERSEDED = 'superseded'

ACK_OUTCOMES = {
    'ack', 'ok', 'success', 'succeeded', 'done', 'complete', 'completed',
    'committed',
}
RETRY_OUTCOMES = {
    'nack', 'fail', 'failed', 'failure', 'retry', 'error', 'exception',
    'timeout', 'timed_out',
}
RELEASE_DECISIONS = {'approve', 'release', 'released', 'unblock', 'pass'}
DISCARD_DECISIONS = {'reject', 'discard', 'drop', 'delete', 'deny'}


class DutyQueueError(Exception):
    """Base class for all duty-queue isolation errors."""


class QueueEmpty(DutyQueueError, IndexError):
    """Raised when a claim or endpoint peek finds no deliverable message."""


class QueueFull(DutyQueueError):
    """Raised when the active queue is at its configured count limit."""


class IsolationFull(DutyQueueError):
    """Raised when the isolation ledger is at its configured hold limit."""


class MessageNotFound(DutyQueueError):
    """Raised when a message id/key/value cannot be located."""


class ClaimNotFound(DutyQueueError):
    """Raised when a claim id has no claim record in the ledger."""


class NotIsolated(DutyQueueError):
    """Raised when release is requested for a message not held in isolation."""


class InvalidIsolationState(DutyQueueError):
    """Raised when a record state does not permit the requested transition."""


class PositionConflict(DutyQueueError):
    """Raised when an origin coordinate is occupied by another message."""


@dataclass
class DutyMessage:
    """A duty (on-call) message with a stable identity and reviewable body."""

    id: str
    body: Any = None
    shard: Optional[str] = None
    ttl: Optional[float] = None
    meta: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain dictionary representation."""
        return asdict(self)


@dataclass
class IsolationRecord:
    """One entry in the local isolation ledger (the isolation account).

    The record is the durable proof of where the message belonged: the exact
    queue key and numeric sequence coordinate captured at isolation time.
    """

    message_id: str
    state: str
    shard: str
    queue_key: str
    seq: int
    payload: DutyMessage
    reason: str = ''
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    claim_id: Optional[str] = None
    settlement: Optional[str] = None
    history: List[Dict[str, Any]] = field(default_factory=list)
    version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain dictionary representation."""
        return asdict(self)

    def add_event(self, event: str, now: float, **extra: Any) -> None:
        """Append a ledger history event and refresh ``updated_at``."""
        item: Dict[str, Any] = {'event': event, 'at': now}
        item.update(extra)
        self.history.append(item)
        self.updated_at = now


@dataclass
class ClaimRecord:
    """Durable lease/settlement record for one worker claim."""

    claim_id: str
    message_id: str
    shard: str
    queue_key: str
    seq: int
    payload: DutyMessage
    claimed_at: float
    worker_id: Optional[str] = None
    expires_at: Optional[float] = None
    status: str = CLAIM_OPEN
    outcome: Optional[str] = None
    settled_at: Optional[float] = None
    history: List[Dict[str, Any]] = field(default_factory=list)

    def add_event(self, event: str, now: float, **extra: Any) -> None:
        """Append a claim history event."""
        item: Dict[str, Any] = {'event': event, 'at': now}
        item.update(extra)
        self.history.append(item)


@dataclass
class Claim:
    """A message delivered to a worker together with its settlement handle."""

    claim_id: str
    message: DutyMessage
    shard: str
    key: str
    seq: int
    worker_id: Optional[str] = None
    lease_expires_at: Optional[float] = None

    @property
    def id(self) -> str:
        """Stable message id."""
        return self.message.id

    @property
    def body(self) -> Any:
        """Reviewable message body."""
        return self.message.body

    def __iter__(self) -> Iterator[Any]:
        """Allow ``key, message = claim`` DiskCache-pull style unpacking."""
        yield self.key
        yield self.message


@dataclass
class Preview:
    """A non-destructive view of an endpoint message and its coordinate."""

    key: str
    message: DutyMessage
    shard: str
    seq: int

    @property
    def id(self) -> str:
        """Stable message id."""
        return self.message.id

    @property
    def body(self) -> Any:
        """Message body."""
        return self.message.body

    def __iter__(self) -> Iterator[Any]:
        """Allow ``key, message = preview`` unpacking."""
        yield self.key
        yield self.message


@dataclass
class OrderCoordinate:
    """One ordered coordinate in a shard (queued or held in isolation)."""

    shard: str
    seq: int
    key: str
    message_id: str
    state: str

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain dictionary representation."""
        return asdict(self)


@dataclass
class Settlement:
    """Result of settling a worker claim against the isolation ledger."""

    claim_id: str
    message_id: str
    outcome: str
    settled: bool
    requeued: bool
    quarantined: bool
    key: Optional[str] = None
    record: Optional[IsolationRecord] = None


@dataclass
class RequeueResult:
    """Result of the gated re-insertion choke point."""

    message_id: str
    requeued: bool
    quarantined: bool
    key: Optional[str] = None
    position: Optional[str] = None
    record: Optional[IsolationRecord] = None


@dataclass
class Housekeeping:
    """Counts from an expiry/sweep pass."""

    queue_expired: int = 0
    claims_expired: int = 0
    holds_expired: int = 0


class IsolationLedger:
    """Persistent local account shared by claim, preview and reinsertion.

    The ledger is a dedicated DiskCache :class:`~diskcache.Cache` using
    ``eviction_policy='none'`` so accounting records are never size-evicted.
    It stores isolation records, claim leases, the message-to-claim index and
    the message-to-coordinate location index.
    """

    def __init__(
        self,
        directory: Optional[str] = None,
        *,
        cache: Optional[Cache] = None,
        clock: Any = time.time,
    ) -> None:
        if cache is None:
            cache = Cache(directory, eviction_policy='none')
            self._owns_cache = True
        else:
            self._owns_cache = False
        self._cache = cache
        self._clock = clock

    @property
    def cache(self) -> Cache:
        """Underlying DiskCache cache."""
        return self._cache

    @property
    def directory(self) -> str:
        """Directory backing the ledger."""
        return self._cache.directory

    def now(self) -> float:
        """Current time from the configured clock."""
        return self._clock()

    def set_value(self, key: str, value: Any) -> None:
        """Store a ledger value atomically."""
        self._cache.set(key, value, retry=True)

    def get_value(self, key: str, default: Any = None) -> Any:
        """Read a ledger value."""
        return self._cache.get(key, default, retry=True)

    def delete_key(self, key: str) -> bool:
        """Delete a ledger key."""
        return bool(self._cache.delete(key, retry=True))

    def keys_with_prefix(self, prefix: str) -> Iterator[str]:
        """Yield string ledger keys with ``prefix`` in database sort order."""
        for key in self._cache.iterkeys():
            if isinstance(key, str) and key.startswith(prefix):
                yield key

    def save_record(self, record: IsolationRecord) -> None:
        """Persist an isolation record keyed by message id."""
        self._cache.set(REC_KEY_PREFIX + record.message_id, record, retry=True)

    def get_record(self, message_id: str) -> Optional[IsolationRecord]:
        """Return the isolation record for ``message_id`` or ``None``."""
        record = self._cache.get(REC_KEY_PREFIX + str(message_id), None, retry=True)
        return record if isinstance(record, IsolationRecord) else None

    def active_record(self, message_id: str) -> Optional[IsolationRecord]:
        """Return the record while the message is held/intent, else ``None``."""
        record = self.get_record(message_id)
        if record is not None and record.state in ACTIVE_STATES:
            return record
        return None

    def list_records(
        self, states: Optional[Sequence[str]] = None
    ) -> List[IsolationRecord]:
        """List isolation records, optionally filtered by state."""
        wanted = None if states is None else set(states)
        records: List[IsolationRecord] = []
        for key in self.keys_with_prefix(REC_KEY_PREFIX):
            record = self._cache.get(key, retry=True)
            if isinstance(record, IsolationRecord):
                if wanted is None or record.state in wanted:
                    records.append(record)
        return records

    def count_active(self) -> int:
        """Count messages currently held in the isolation account."""
        return len(self.list_records(ACTIVE_STATES))

    def find_record_by_key(self, queue_key: str) -> Optional[IsolationRecord]:
        """Find an isolation record that owns the given queue coordinate."""
        for record in self.list_records():
            if record.queue_key == queue_key:
                return record
        return None

    def save_claim(self, claim: ClaimRecord) -> None:
        """Persist a claim record."""
        self._cache.set(CLAIM_KEY_PREFIX + claim.claim_id, claim, retry=True)

    def get_claim(self, claim_id: str) -> Optional[ClaimRecord]:
        """Return a claim record by id or ``None``."""
        claim = self._cache.get(CLAIM_KEY_PREFIX + str(claim_id), None, retry=True)
        return claim if isinstance(claim, ClaimRecord) else None

    def bind_message_claim(self, message_id: str, claim_id: str) -> None:
        """Index the current claim for a message."""
        self._cache.set(MESSAGE_CLAIM_KEY_PREFIX + str(message_id), claim_id, retry=True)

    def claim_id_for_message(self, message_id: str) -> Optional[str]:
        """Return the claim id currently bound to a message."""
        value = self._cache.get(MESSAGE_CLAIM_KEY_PREFIX + str(message_id), None, retry=True)
        return value if isinstance(value, str) else None

    def claim_for_message(self, message_id: str) -> Optional[ClaimRecord]:
        """Return the claim record bound to a message."""
        claim_id = self.claim_id_for_message(message_id)
        return self.get_claim(claim_id) if claim_id is not None else None

    def iter_claims(self, status: Optional[str] = None) -> List[ClaimRecord]:
        """List claim records, optionally filtered by status."""
        claims: List[ClaimRecord] = []
        for key in self.keys_with_prefix(CLAIM_KEY_PREFIX):
            claim = self._cache.get(key, retry=True)
            if isinstance(claim, ClaimRecord):
                if status is None or claim.status == status:
                    claims.append(claim)
        return claims

    def find_claim_by_key(self, queue_key: str) -> Optional[ClaimRecord]:
        """Find a claim record whose origin coordinate is ``queue_key``."""
        for claim in self.iter_claims():
            if claim.queue_key == queue_key:
                return claim
        return None

    def put_location(self, message_id: str, location: Dict[str, Any]) -> None:
        """Record the current queue/claim/isolation location of a message."""
        self._cache.set(LOCATION_KEY_PREFIX + str(message_id), location, retry=True)

    def get_location(self, message_id: str) -> Optional[Dict[str, Any]]:
        """Return the location map for a message or ``None``."""
        location = self._cache.get(LOCATION_KEY_PREFIX + str(message_id), None, retry=True)
        return location if isinstance(location, dict) else None

    def close(self) -> None:
        """Close the backing cache when the ledger owns it."""
        if self._owns_cache:
            self._cache.close()


def _normalize_decision(decision: str) -> str:
    """Normalize an admin review decision to ``approve`` or ``discard``."""
    value = str(decision).strip().lower()
    if value in RELEASE_DECISIONS:
        return 'approve'
    if value in DISCARD_DECISIONS:
        return 'discard'
    raise ValueError('unknown review decision: %r' % (decision,))


class DutyQueue:
    """Sharded dual-ended duty queue with a shared isolation ledger.

    Parameters
    ----------
    directory:
        Directory for the ordered queue Cache.  ``None`` uses a temporary
        directory (DiskCache manages it but does not delete it).
    shards:
        Number of shards (integer) or explicit shard labels.  Every shard is
        an independent ordered ``push``/``pull`` namespace and both endpoints
        are supported.
    ledger_directory:
        Directory for the isolation ledger.  Defaults to
        ``<directory>/isolation-ledger`` so a queue directory plus its ledger
        can be reopened together.
    max_queue_size:
        Maximum number of live messages across all shards (``None`` unlimited).
    max_isolated:
        Maximum number of concurrently held isolation records (``None``
        unlimited).
    message_ttl:
        Default TTL in seconds applied to enqueued rows.
    claim_lease:
        Default claim lease in seconds; expired open claims are reclaimable.
    hold_ttl:
        Default advisory TTL for isolation holds (never auto-releases).
    on_full:
        ``'reject'`` (default) raises :class:`QueueFull`; ``'evict_oldest'``
        removes the globally oldest front item before enqueue.
    clock:
        Callable returning epoch seconds, used for ledger/lease timestamps.
    recover_on_init:
        Finish interrupted isolation intents when the queue is opened.
    """

    def __init__(
        self,
        directory: Optional[str] = None,
        *,
        shards: Union[int, Sequence[str], str] = 1,
    ledger_directory: Optional[str] = None,
    ledger_dir: Optional[str] = None,
    isolation_directory: Optional[str] = None,
    shard_count: Optional[Union[int, Sequence[str]]] = None,
    num_shards: Optional[Union[int, Sequence[str]]] = None,
        ledger: Optional[IsolationLedger] = None,
        ledger_cache: Optional[Cache] = None,
        queue_cache: Optional[Cache] = None,
        cache: Optional[Cache] = None,
        max_queue_size: Optional[int] = None,
        max_isolated: Optional[int] = None,
        message_ttl: Optional[float] = None,
        claim_lease: Optional[float] = None,
        hold_ttl: Optional[float] = None,
        on_full: str = 'reject',
        on_isolation_full: str = 'reject',
        clock: Any = time.time,
        recover_on_init: bool = True,
    ) -> None:
        if shard_count is not None:
            shards = shard_count
        if num_shards is not None:
            shards = num_shards
        if isinstance(shards, int) and not isinstance(shards, bool):
            if shards < 1:
                raise ValueError('shards must be >= 1')
            self._shards: List[str] = [str(index) for index in range(shards)]
        elif isinstance(shards, str):
            self._shards = [shards]
        else:
            labels = [str(label) for label in shards]
            if not labels:
                raise ValueError('shards must not be empty')
            self._shards = labels
        self._shard_set = set(self._shards)

        if on_full not in ('reject', 'evict_oldest'):
            raise ValueError("on_full must be 'reject' or 'evict_oldest'")
        if on_isolation_full not in ('reject',):
            raise ValueError("on_isolation_full must be 'reject'")

        self._max_queue_size = None if max_queue_size is None else int(max_queue_size)
        self._max_isolated = None if max_isolated is None else int(max_isolated)
        if self._max_queue_size is not None and self._max_queue_size < 0:
            raise ValueError('max_queue_size must be >= 0')
        if self._max_isolated is not None and self._max_isolated < 0:
            raise ValueError('max_isolated must be >= 0')

        self._message_ttl = message_ttl
        self._claim_lease = claim_lease
        self._hold_ttl = hold_ttl
        self._on_full = on_full
        self._on_isolation_full = on_isolation_full
        self._clock = clock

        if queue_cache is not None:
            self._queue = queue_cache
            self._owns_queue = False
        elif cache is not None:
            self._queue = cache
            self._owns_queue = False
        else:
            self._queue = Cache(directory, eviction_policy='none')
            self._owns_queue = True

        ledger_path = ledger_directory or ledger_dir or isolation_directory
        if ledger is not None:
            self._ledger = ledger
            self._owns_ledger = False
        elif ledger_cache is not None:
            self._ledger = IsolationLedger(cache=ledger_cache, clock=clock)
            self._owns_ledger = False
        else:
            if ledger_path is None:
                ledger_path = os.path.join(self._queue.directory, 'isolation-ledger')
            self._ledger = IsolationLedger(ledger_path, clock=clock)
            self._owns_ledger = True

        self._lock = threading.RLock()
        self._rr = itertools.count()
        self._closed = False

        if recover_on_init:
            self.recover()

    # ------------------------------------------------------------------
    # Properties and coordinate helpers
    # ------------------------------------------------------------------

    @property
    def directory(self) -> str:
        """Directory backing the ordered queue cache."""
        return self._queue.directory

    @property
    def ledger_directory(self) -> str:
        """Directory backing the isolation ledger."""
        return self._ledger.directory

    @property
    def queue_cache(self) -> Cache:
        """Underlying DiskCache queue cache."""
        return self._queue

    @property
    def ledger(self) -> IsolationLedger:
        """Shared local isolation ledger."""
        return self._ledger

    def now(self) -> float:
        """Current time from the configured clock."""
        return self._clock()

    def __len__(self) -> int:
        """Number of live (non-expired) messages across all shards."""
        return self._count_queue_live()

    def is_isolated(self, message_id: str) -> bool:
        """Return whether ``message_id`` currently has an active hold."""
        return self._ledger.active_record(str(message_id)) is not None

    def list_isolated(self) -> List[IsolationRecord]:
        """List all active isolation records in ledger order."""
        return self._ledger.list_records(ACTIVE_STATES)

    def _prefix(self, shard: str) -> str:
        return '%s-%s' % (SHARD_PREFIX, shard)

    def _parse_key(self, key: str) -> Tuple[str, int]:
        prefix, _, suffix = str(key).rpartition('-')
        return prefix, int(suffix)

    def _select_shard(self, shard: Optional[Union[int, str]], message_id: str) -> str:
        if shard is None:
            if len(self._shards) == 1:
                return self._shards[0]
            return self._shards[next(self._rr) % len(self._shards)]
        label = str(shard)
        if label not in self._shard_set:
            raise ValueError(
                'unknown shard %r; known shards: %s' % (shard, ', '.join(self._shards))
            )
        return label

    def _shard_candidates(self, shard: Optional[Union[int, str]]) -> List[str]:
        if shard is not None:
            return [self._select_shard(shard, '')]
        if len(self._shards) == 1:
            return list(self._shards)
        start = next(self._rr) % len(self._shards)
        return [self._shards[(start + offset) % len(self._shards)]
                for offset in range(len(self._shards))]

    def _coerce_message(
        self,
        value: Any,
        message_id: Optional[str] = None,
        ttl: Optional[float] = None,
    ) -> DutyMessage:
        now = self.now()
        if isinstance(value, DutyMessage):
            message = value
            if message_id is not None:
                message.id = str(message_id)
            elif not message.id:
                message.id = uuid.uuid4().hex
            if ttl is not None:
                message.ttl = ttl
            return message

        if isinstance(value, dict):
            data = dict(value)
            mid = data.pop('id', None) or message_id or uuid.uuid4().hex
            body = data.pop('body', None)
            if body is None:
                body = data.pop('content', None)
            if body is None:
                body = data.pop('text', None)
            if body is None:
                body = value
            meta = data.pop('meta', None) or {}
            message_ttl = data.pop('ttl', None) if ttl is None else ttl
            return DutyMessage(
                id=str(mid),
                body=body,
                ttl=message_ttl,
                meta=dict(meta),
                created_at=now,
            )

        return DutyMessage(
            id=str(message_id) if message_id is not None else uuid.uuid4().hex,
            body=value,
            ttl=ttl,
            created_at=now,
        )

    def _iter_queue(self, label: str) -> Iterator[Tuple[str, int, DutyMessage]]:
        prefix = self._prefix(label) + '-'
        for key in self._queue.iterkeys():
            if not isinstance(key, str) or not key.startswith(prefix):
                continue
            message = self._queue.get(key, retry=True)
            if not isinstance(message, DutyMessage):
                continue
            _, seq = self._parse_key(key)
            yield key, seq, message

    def _count_shard_live(self, label: str) -> int:
        now = self.now()
        row = self._queue._sql(
            'SELECT COUNT(*) FROM Cache WHERE key LIKE ? AND raw = 1'
            ' AND (expire_time IS NULL OR expire_time > ?)',
            (self._prefix(label) + '-%', now),
        ).fetchone()
        return int(row[0])

    def _count_queue_live(self) -> int:
        return sum(self._count_shard_live(label) for label in self._shards)

    # ------------------------------------------------------------------
    # Enqueue (push) and capacity
    # ------------------------------------------------------------------

    def enqueue(
        self,
        value: Any = None,
        *,
        message_id: Optional[str] = None,
        shard: Optional[Union[int, str]] = None,
        side: str = 'back',
        ttl: Optional[float] = None,
        meta: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Add a message to a shard endpoint and return its ordered key.

        ``side='back'`` appends (FIFO tail); ``side='front'`` prepends (head).
        The returned key is the durable position coordinate used for exact
        re-insertion after isolation.
        """
        if side not in ('front', 'back'):
            raise ValueError("side must be 'front' or 'back'")
        message = self._coerce_message(value, message_id=message_id, ttl=ttl)
        if meta:
            message.meta.update(meta)
        label = self._select_shard(shard, message.id)
        effective_ttl = message.ttl if message.ttl is not None else self._message_ttl

        with self._lock:
            self._enforce_queue_cap()
            key = self._queue.push(
                message,
                prefix=self._prefix(label),
                side=side,
                expire=effective_ttl,
                retry=True,
            )
            _, seq = self._parse_key(key)
            self._ledger.put_location(message.id, {
                'message_id': message.id,
                'shard': label,
                'key': key,
                'seq': seq,
                'status': 'queued',
                'updated_at': self.now(),
            })
        return key

    def push(
        self,
        value: Any = None,
        *,
        side: str = 'back',
        shard: Optional[Union[int, str]] = None,
        ttl: Optional[float] = None,
        message_id: Optional[str] = None,
        meta: Optional[Dict[str, Any]] = None,
    ) -> str:
        """DiskCache ``push``-style alias for :meth:`enqueue`."""
        return self.enqueue(
            value, message_id=message_id, shard=shard, side=side,
            ttl=ttl, meta=meta,
        )

    def pushleft(self, value: Any = None, **kwargs: Any) -> str:
        """Push to the front (head) of the queue."""
        kwargs['side'] = 'front'
        return self.push(value, **kwargs)

    def append(self, value: Any, **kwargs: Any) -> str:
        """Deque-style append to the back."""
        return self.push(value, **kwargs)

    def appendleft(self, value: Any, **kwargs: Any) -> str:
        """Deque-style append to the front."""
        return self.pushleft(value, **kwargs)

    def put(self, value: Any = None, **kwargs: Any) -> str:
        """Mapping/queue-style alias for :meth:`enqueue`."""
        return self.enqueue(value, **kwargs)

    def _discard_oldest(self) -> None:
        best: Optional[Tuple[int, str, str, str]] = None
        for label in self._shards:
            key, envelope = self._queue.peek(
                prefix=self._prefix(label), default=(None, None),
                side='front', retry=True,
            )
            if key is None:
                continue
            _, seq = self._parse_key(key)
            if best is None or seq < best[0]:
                message = self._coerce_message(envelope)
                best = (seq, label, key, message.id)
        if best is None:
            return
        _, label, key, message_id = best
        self._queue.delete(key, retry=True)
        location = self._ledger.get_location(message_id)
        if location is not None:
            location['status'] = 'evicted'
            location['updated_at'] = self.now()
            self._ledger.put_location(message_id, location)

    def _enforce_queue_cap(self) -> None:
        if self._max_queue_size is None:
            return
        if self._count_queue_live() < self._max_queue_size:
            return
        if self._on_full == 'evict_oldest':
            self._discard_oldest()
            return
        raise QueueFull(
            'duty queue size limit %d reached' % self._max_queue_size
        )

    # ------------------------------------------------------------------
    # Preview (non-destructive, ledger checked)
    # ------------------------------------------------------------------

    def _peek_entry(
        self, side: str, shard: Optional[Union[int, str]]
    ) -> Optional[Preview]:
        for label in self._shard_candidates(shard):
            prefix = self._prefix(label)
            while True:
                key, envelope = self._queue.peek(
                    prefix=prefix, default=(None, None),
                    side=side, retry=True,
                )
                if key is None:
                    break
                message = self._coerce_message(envelope)
                record = self._ledger.active_record(message.id)
                if record is not None:
                    # Interrupted isolation intent: the ledger says isolated
                    # but the row is still present. Finish the removal and
                    # keep scanning so the isolated body is never previewed.
                    self._queue.delete(key, retry=True)
                    record.state = STATE_HELD
                    record.shard = label
                    record.queue_key = key
                    _, record.seq = self._parse_key(key)
                    record.payload = message
                    record.add_event('recover-during-preview', self.now())
                    self._ledger.save_record(record)
                    continue
                _, seq = self._parse_key(key)
                return Preview(key=key, message=message, shard=label, seq=seq)
        return None

    def preview(
        self,
        *,
        side: str = 'front',
        shard: Optional[Union[int, str]] = None,
    ) -> Optional[DutyMessage]:
        """Preview the endpoint message without claiming it.

        Returns the :class:`DutyMessage` or ``None`` when no deliverable
        message exists.  Isolated records are filtered through the shared
        ledger and never returned.
        """
        entry = self._peek_entry(side, shard)
        return entry.message if entry is not None else None

    def preview_entry(
        self,
        *,
        side: str = 'front',
        shard: Optional[Union[int, str]] = None,
    ) -> Optional[Preview]:
        """Like :meth:`preview` but returns the coordinate-rich ``Preview``."""
        return self._peek_entry(side, shard)

    def peek(
        self,
        *,
        side: str = 'back',
        shard: Optional[Union[int, str]] = None,
    ) -> DutyMessage:
        """Deque-style peek at the back (tail); raises if empty.

        Use :meth:`peekleft` for the front (head) or :meth:`preview` with an
        explicit ``side``.
        """
        entry = self._peek_entry(side, shard)
        if entry is None:
            raise QueueEmpty('peek from an empty duty queue')
        return entry.message

    def peekleft(self, shard: Optional[Union[int, str]] = None) -> DutyMessage:
        """Peek at the front (head) message without removing it."""
        return self.peek(side='front', shard=shard)

    def peekright(self, shard: Optional[Union[int, str]] = None) -> DutyMessage:
        """Peek at the back (tail) message without removing it."""
        return self.peek(side='back', shard=shard)

    # ------------------------------------------------------------------
    # Claim (destructive pull with a ledger lease)
    # ------------------------------------------------------------------

    def _park_pulled_isolated(
        self,
        record: IsolationRecord,
        key: str,
        message: DutyMessage,
        label: str,
    ) -> None:
        now = self.now()
        record.state = STATE_HELD
        record.shard = label
        record.queue_key = key
        _, record.seq = self._parse_key(key)
        record.payload = message
        record.settlement = 'pulled-while-isolated'
        record.add_event('park-pulled-isolated', now, key=key)
        self._ledger.save_record(record)
        self._ledger.put_location(message.id, {
            'message_id': message.id,
            'shard': label,
            'key': key,
            'seq': record.seq,
            'status': 'isolated',
            'updated_at': now,
        })

    def claim(
        self,
        worker_id: Optional[str] = None,
        *,
        side: str = 'front',
        shard: Optional[Union[int, str]] = None,
        lease: Optional[float] = None,
    ) -> Claim:
        """Claim the next deliverable message from either endpoint.

        The underlying DiskCache ``pull`` is atomic.  A claim record is
        written to the same isolation ledger so later isolation and retry
        settlement can see the in-flight item.  Raises :class:`QueueEmpty`
        when every candidate shard endpoint is empty.
        """
        if side not in ('front', 'back'):
            raise ValueError("side must be 'front' or 'back'")
        lease_seconds = self._claim_lease if lease is None else lease

        with self._lock:
            for label in self._shard_candidates(shard):
                prefix = self._prefix(label)
                while True:
                    key, envelope = self._queue.pull(
                        prefix=prefix, default=(None, None),
                        side=side, retry=True,
                    )
                    if key is None:
                        break
                    message = self._coerce_message(envelope)
                    record = self._ledger.active_record(message.id)
                    if record is not None:
                        # Defense in depth: a quarantined body pulled through
                        # a racing interleaving is parked, never delivered.
                        self._park_pulled_isolated(record, key, message, label)
                        continue

                    now = self.now()
                    claim_id = 'clm-' + uuid.uuid4().hex
                    expires_at = now + lease_seconds if lease_seconds else None
                    _, seq = self._parse_key(key)
                    claim_record = ClaimRecord(
                        claim_id=claim_id,
                        message_id=message.id,
                        shard=label,
                        queue_key=key,
                        seq=seq,
                        payload=message,
                        claimed_at=now,
                        worker_id=str(worker_id) if worker_id is not None else None,
                        expires_at=expires_at,
                    )
                    self._ledger.save_claim(claim_record)
                    self._ledger.bind_message_claim(message.id, claim_id)
                    self._ledger.put_location(message.id, {
                        'message_id': message.id,
                        'shard': label,
                        'key': key,
                        'seq': seq,
                        'status': 'claimed',
                        'claim_id': claim_id,
                        'claimed_at': now,
                        'updated_at': now,
                    })
                    return Claim(
                        claim_id=claim_id,
                        message=message,
                        shard=label,
                        key=key,
                        seq=seq,
                        worker_id=claim_record.worker_id,
                        lease_expires_at=expires_at,
                    )

        raise QueueEmpty('claim from an empty duty queue')

    def claim_batch(
        self,
        count: int,
        worker_id: Optional[str] = None,
        *,
        side: str = 'front',
        shard: Optional[Union[int, str]] = None,
        lease: Optional[float] = None,
    ) -> List[Claim]:
        """Claim up to ``count`` messages, stopping at the first empty."""
        claims: List[Claim] = []
        for _ in range(max(0, int(count))):
            try:
                claims.append(self.claim(
                    worker_id, side=side, shard=shard, lease=lease,
                ))
            except QueueEmpty:
                break
        return claims

    def pull(
        self,
        *,
        side: str = 'front',
        shard: Optional[Union[int, str]] = None,
        worker_id: Optional[str] = None,
        lease: Optional[float] = None,
    ) -> Tuple[str, DutyMessage]:
        """DiskCache-pull-style ``(key, message)`` claim, ledger wired."""
        claim = self.claim(worker_id, side=side, shard=shard, lease=lease)
        return claim.key, claim.message

    def pop(
        self,
        *,
        side: str = 'back',
        shard: Optional[Union[int, str]] = None,
        worker_id: Optional[str] = None,
        lease: Optional[float] = None,
    ) -> DutyMessage:
        """Deque-style pop from the back (default), backed by a claim."""
        return self.claim(worker_id, side=side, shard=shard, lease=lease).message

    def popleft(
        self,
        shard: Optional[Union[int, str]] = None,
        worker_id: Optional[str] = None,
        lease: Optional[float] = None,
    ) -> DutyMessage:
        """Deque-style popleft from the front, backed by a claim."""
        return self.pop(side='front', shard=shard, worker_id=worker_id, lease=lease)

    # ------------------------------------------------------------------
    # Isolation (admin quarantine) and target resolution
    # ------------------------------------------------------------------

    def _parse_key_label(self, key: str) -> Tuple[str, int]:
        prefix, seq = self._parse_key(key)
        marker = SHARD_PREFIX + '-'
        label = prefix[len(marker):] if prefix.startswith(marker) else prefix
        return label, seq

    def _find_in_queue(self, message_id: str) -> Optional[Dict[str, Any]]:
        for label in self._shards:
            for key, seq, message in self._iter_queue(label):
                if message.id == str(message_id):
                    return {
                        'kind': 'queued', 'message_id': message.id,
                        'shard': label, 'key': key, 'seq': seq,
                        'message': message, 'claim_id': None,
                    }
        return None

    def _resolve_target(
        self,
        message_id: Optional[str],
        key: Optional[str],
        message: Any,
        shard: Optional[Union[int, str]],
    ) -> Dict[str, Any]:
        if key is not None:
            key = str(key)
            label, seq = self._parse_key_label(key)
            envelope = self._queue.get(key, retry=True)
            if isinstance(envelope, DutyMessage):
                return {
                    'kind': 'queued', 'message_id': envelope.id,
                    'shard': label, 'key': key, 'seq': seq,
                    'message': envelope, 'claim_id': None,
                }
            record = self._ledger.find_record_by_key(key)
            if record is not None and record.state in ACTIVE_STATES:
                return {'kind': 'isolated', 'record': record}
            claim = self._ledger.find_claim_by_key(key)
            if claim is not None and claim.status == CLAIM_OPEN:
                return {'kind': 'claimed', 'claim': claim}
            raise MessageNotFound('no queue/ledger entry for key %r' % key)

        if message is not None and not isinstance(message, DutyMessage):
            message = self._coerce_message(message)

        if message is not None and isinstance(message, DutyMessage):
            if message.id and self._ledger.get_record(message.id) is not None:
                return self._resolve_target(message.id, None, None, shard)
            found = self._find_in_queue(message.id) if message.id else None
            if found is not None:
                return found
            for label in self._shards:
                for _key, _seq, candidate in self._iter_queue(label):
                    if candidate.body == message.body and candidate.meta == message.meta:
                        return {
                            'kind': 'queued', 'message_id': candidate.id,
                            'shard': label, 'key': _key, 'seq': _seq,
                            'message': candidate, 'claim_id': None,
                        }
            claim = self._ledger.claim_for_message(message.id) if message.id else None
            if claim is not None and claim.status == CLAIM_OPEN:
                return {'kind': 'claimed', 'claim': claim}
            raise MessageNotFound('message not found in queue or ledger')

        if message_id is None:
            raise MessageNotFound(
                'isolate requires message_id, key or message'
            )

        mid = str(message_id)
        record = self._ledger.get_record(mid)
        if record is not None and record.state in ACTIVE_STATES:
            return {'kind': 'isolated', 'record': record}

        location = self._ledger.get_location(mid)
        if location is not None:
            if location.get('status') == 'claimed':
                claim_id = location.get('claim_id')
                claim = (
                    self._ledger.get_claim(claim_id) if claim_id
                    else self._ledger.claim_for_message(mid)
                )
                if claim is not None and claim.status == CLAIM_OPEN:
                    return {'kind': 'claimed', 'claim': claim}
            if location.get('status') == 'queued':
                key = location['key']
                envelope = self._queue.get(key, retry=True)
                if isinstance(envelope, DutyMessage):
                    label, seq = self._parse_key_label(key)
                    return {
                        'kind': 'queued', 'message_id': mid,
                        'shard': label, 'key': key, 'seq': seq,
                        'message': envelope, 'claim_id': None,
                    }

        found = self._find_in_queue(mid)
        if found is not None:
            return found

        claim = self._ledger.claim_for_message(mid)
        if claim is not None and claim.status == CLAIM_OPEN:
            return {'kind': 'claimed', 'claim': claim}

        if record is not None:
            return {'kind': 'terminal', 'record': record}

        raise MessageNotFound('message id %r not found' % mid)

    def isolate(
        self,
        message_id: Optional[str] = None,
        *,
        key: Optional[str] = None,
        message: Any = None,
        reason: str = 'manual-review',
        hold_ttl: Optional[float] = None,
        shard: Optional[Union[int, str]] = None,
    ) -> IsolationRecord:
        """Isolate a pending-review message and preserve its position.

        Works for a message still in the queue (removed at its exact coordinate
        and recorded with the origin key/seq) and for one already claimed by
        a worker (the ledger takes over settlement so retry cannot release it).
        Isolating an already-held message is idempotent.
        """
        with self._lock:
            target = self._resolve_target(message_id, key, message, shard)
            now = self.now()

            if target['kind'] == 'isolated':
                return target['record']

            if target['kind'] == 'terminal':
                record = target['record']
                raise InvalidIsolationState(
                    'message %s is already %s' % (record.message_id, record.state)
                )

            if (
                self._max_isolated is not None
                and self._ledger.count_active() >= self._max_isolated
            ):
                raise IsolationFull(
                    'isolation ledger limit %d reached' % self._max_isolated
                )

            expires_at = now + hold_ttl if hold_ttl is not None else None

            if target['kind'] == 'queued':
                message = target['message']
                mid = message.id
                record = IsolationRecord(
                    message_id=mid,
                    state=STATE_INTENT,
                    shard=target['shard'],
                    queue_key=target['key'],
                    seq=target['seq'],
                    payload=message,
                    reason=reason,
                    created_at=now,
                    updated_at=now,
                    expires_at=expires_at,
                    settlement='queued-origin',
                )
                record.add_event('isolate-intent', now, reason=reason)
                self._ledger.save_record(record)

                deleted = self._queue.delete(target['key'], retry=True)

                if not deleted:
                    # A concurrent claim won the pull race; attach the claim.
                    claim = self._ledger.claim_for_message(mid)
                    if claim is not None and claim.status == CLAIM_OPEN:
                        record.claim_id = claim.claim_id
                        record.state = STATE_HELD
                        record.settlement = 'worker-claimed'
                        record.add_event('isolate-after-claim', now)
                        self._ledger.save_record(record)
                        claim.status = CLAIM_QUARANTINED
                        claim.settled_at = now
                        claim.add_event('quarantined-by-admin', now, reason=reason)
                        self._ledger.save_claim(claim)
                        self._ledger.put_location(mid, {
                            'message_id': mid,
                            'shard': record.shard,
                            'key': record.queue_key,
                            'seq': record.seq,
                            'status': 'isolated',
                            'claim_id': claim.claim_id,
                            'reason': reason,
                            'updated_at': now,
                        })
                        return record

                record.state = STATE_HELD
                record.updated_at = now
                record.add_event('isolate-held', now, deleted=bool(deleted))
                self._ledger.save_record(record)
                self._ledger.put_location(mid, {
                    'message_id': mid,
                    'shard': record.shard,
                    'key': record.queue_key,
                    'seq': record.seq,
                    'status': 'isolated',
                    'reason': reason,
                    'isolated_at': now,
                    'updated_at': now,
                })
                return record

            claim = target['claim']
            record = IsolationRecord(
                message_id=claim.message_id,
                state=STATE_HELD,
                shard=claim.shard,
                queue_key=claim.queue_key,
                seq=claim.seq,
                payload=claim.payload,
                reason=reason,
                created_at=now,
                updated_at=now,
                expires_at=expires_at,
                claim_id=claim.claim_id,
                settlement='worker-claimed',
            )
            record.add_event('isolate-claimed', now, worker=claim.worker_id)
            self._ledger.save_record(record)

            claim.status = CLAIM_QUARANTINED
            claim.settled_at = now
            claim.add_event('quarantined-by-admin', now, reason=reason)
            self._ledger.save_claim(claim)
            self._ledger.put_location(claim.message_id, {
                'message_id': claim.message_id,
                'shard': claim.shard,
                'key': claim.queue_key,
                'seq': claim.seq,
                'status': 'isolated',
                'claim_id': claim.claim_id,
                'reason': reason,
                'updated_at': now,
            })
            return record

    def quarantine(self, *args: Any, **kwargs: Any) -> IsolationRecord:
        """Alias for :meth:`isolate`."""
        return self.isolate(*args, **kwargs)

    # ------------------------------------------------------------------
    # Release (unblock) and gated re-insertion
    # ------------------------------------------------------------------

    def _restore_origin(
        self, record: IsolationRecord, ttl: Optional[float] = None
    ) -> str:
        key = record.queue_key
        existing = self._queue.get(key, retry=True)
        if isinstance(existing, DutyMessage):
            existing_message = self._coerce_message(existing)
            if existing_message.id != record.message_id:
                raise PositionConflict(
                    'origin key %s occupied by message %s' % (
                        key, existing_message.id,
                    )
                )
            return key

        effective_ttl = ttl if ttl is not None else record.payload.ttl
        if effective_ttl is None:
            effective_ttl = self._message_ttl
        self._queue.set(key, record.payload, expire=effective_ttl, retry=True)
        return key

    def release(
        self,
        message_id: Optional[str] = None,
        *,
        record: Optional[IsolationRecord] = None,
        decision: str = 'approve',
        ttl: Optional[float] = None,
        reason: str = 'review-approved',
    ) -> IsolationRecord:
        """Unblock an isolated message.

        ``decision='approve'`` (default) restores the payload under its exact
        original key so queue order is reconstructed.  ``decision='discard'``
        drops the body into the terminal discarded state without re-enqueue.
        """
        normalized = _normalize_decision(decision)
        with self._lock:
            current = record or self._ledger.get_record(str(message_id))
            if current is None:
                raise NotIsolated('message %r is not isolated' % message_id)
            if current.state not in ACTIVE_STATES:
                raise InvalidIsolationState(
                    'record %s is in state %s' % (current.message_id, current.state)
                )

            now = self.now()

            if normalized == 'discard':
                current.state = STATE_DISCARDED
                current.settlement = 'discarded-after-review'
                current.add_event('discard', now, reason=reason)
                self._ledger.save_record(current)
                self._ledger.put_location(current.message_id, {
                    'message_id': current.message_id,
                    'shard': current.shard,
                    'key': current.queue_key,
                    'seq': current.seq,
                    'status': 'discarded',
                    'updated_at': now,
                })
                return current

            restored_key = self._restore_origin(current, ttl=ttl)
            current.state = STATE_RELEASED
            current.settlement = 'released-at-origin'
            current.add_event('release', now, key=restored_key, reason=reason)
            self._ledger.save_record(current)
            self._ledger.put_location(current.message_id, {
                'message_id': current.message_id,
                'shard': current.shard,
                'key': current.queue_key,
                'seq': current.seq,
                'status': 'queued',
                'released_at': now,
                'updated_at': now,
            })

            claim_id = current.claim_id or self._ledger.claim_id_for_message(
                current.message_id
            )
            if claim_id is not None:
                claim = self._ledger.get_claim(claim_id)
                if claim is not None and claim.status == CLAIM_OPEN:
                    # The ledger has taken over the in-flight settlement;
                    # a late worker settle must not requeue a second copy.
                    claim.status = CLAIM_SUPERSEDED
                    claim.settled_at = now
                    claim.add_event('superseded-by-release', now)
                    self._ledger.save_claim(claim)

            return current

    def unquarantine(self, *args: Any, **kwargs: Any) -> IsolationRecord:
        """Alias for :meth:`release`."""
        return self.release(*args, **kwargs)

    def reinsert(
        self,
        message_id: Optional[str] = None,
        *,
        record: Optional[IsolationRecord] = None,
        claim: Optional[ClaimRecord] = None,
        claim_id: Optional[str] = None,
        position: str = 'origin',
        ttl: Optional[float] = None,
        decision: str = 'approve',
        reason: str = 'reinsert',
    ) -> Union[IsolationRecord, RequeueResult]:
        """Single re-insertion choke point wired to the ledger.

        With a message id/record it re-inserts an isolated item at its origin
        (review release).  With a claim (worker retry) it routes through the
        isolation gate and never pushes an active-isolated body.
        """
        if claim is not None or claim_id is not None:
            return self.requeue(
                claim_id=claim_id,
                claim=claim,
                position=position,
                ttl=ttl,
                reason=reason,
            )
        return self.release(
            message_id, record=record, decision=decision, ttl=ttl, reason=reason
        )

    # ------------------------------------------------------------------
    # Claim settlement and gated retry
    # ------------------------------------------------------------------

    def _find_claim_record(
        self,
        claim_id: Optional[str],
        message_id: Optional[str],
    ) -> Optional[ClaimRecord]:
        if claim_id is not None:
            return self._ledger.get_claim(str(claim_id))
        if message_id is not None:
            return self._ledger.claim_for_message(str(message_id))
        return None

    def _settlement_from_claim(self, claim: ClaimRecord) -> Settlement:
        quarantined = claim.status == CLAIM_QUARANTINED
        requeued = claim.status == CLAIM_REQUEUED
        settled = claim.status != CLAIM_OPEN
        record = self._ledger.get_record(claim.message_id)
        return Settlement(
            claim_id=claim.claim_id,
            message_id=claim.message_id,
            outcome=claim.outcome or claim.status,
            settled=settled,
            requeued=requeued,
            quarantined=quarantined,
            key=claim.queue_key,
            record=record,
        )

    def settle(
        self,
        claim_id: Optional[str] = None,
        *,
        message_id: Optional[str] = None,
        outcome: str = 'ack',
        claim: Optional[ClaimRecord] = None,
        position: str = 'origin',
        ttl: Optional[float] = None,
    ) -> Settlement:
        """Settle a worker claim.

        Ack outcomes close the claim.  Failure/retry outcomes enter the gated
        reinsertion path.  If the message is under active isolation the claim
        closes as ``quarantined`` and the body stays in the ledger; automatic
        retry never returns it to a worker queue.
        """
        with self._lock:
            current = claim or self._find_claim_record(claim_id, message_id)
            if current is None:
                raise ClaimNotFound('claim %r not found' % (claim_id or message_id,))

            if current.status != CLAIM_OPEN:
                return self._settlement_from_claim(current)

            now = self.now()
            record = self._ledger.active_record(current.message_id)

            if record is not None:
                current.status = CLAIM_QUARANTINED
                current.outcome = outcome
                current.settled_at = now
                current.add_event('settle-quarantined', now, outcome=outcome)
                self._ledger.save_claim(current)

                record.claim_id = current.claim_id
                record.settlement = 'settled-quarantined'
                record.add_event('claim-settled-quarantined', now, outcome=outcome)
                self._ledger.save_record(record)
                self._ledger.put_location(current.message_id, {
                    'message_id': current.message_id,
                    'shard': current.shard,
                    'key': current.queue_key,
                    'seq': current.seq,
                    'status': 'isolated',
                    'claim_id': current.claim_id,
                    'updated_at': now,
                })
                return Settlement(
                    claim_id=current.claim_id,
                    message_id=current.message_id,
                    outcome=outcome,
                    settled=True,
                    requeued=False,
                    quarantined=True,
                    key=current.queue_key,
                    record=record,
                )

            if str(outcome).strip().lower() in ACK_OUTCOMES:
                current.status = CLAIM_SETTLED
                current.outcome = outcome
                current.settled_at = now
                current.add_event('ack', now)
                self._ledger.save_claim(current)
                self._ledger.put_location(current.message_id, {
                    'message_id': current.message_id,
                    'shard': current.shard,
                    'key': current.queue_key,
                    'seq': current.seq,
                    'status': 'done',
                    'claim_id': current.claim_id,
                    'updated_at': now,
                })
                return Settlement(
                    claim_id=current.claim_id,
                    message_id=current.message_id,
                    outcome=outcome,
                    settled=True,
                    requeued=False,
                    quarantined=False,
                    key=current.queue_key,
                )

            return self._requeue_claim_record(
                current, outcome=outcome, position=position, ttl=ttl,
            )

    def ack(self, claim: Union[Claim, ClaimRecord, str]) -> Settlement:
        """Acknowledge a claim as successfully processed."""
        claim_id = claim.claim_id if isinstance(claim, (Claim, ClaimRecord)) else claim
        return self.settle(claim_id, outcome='ack')

    def nack(
        self,
        claim: Union[Claim, ClaimRecord, str],
        *,
        position: str = 'origin',
        ttl: Optional[float] = None,
        outcome: str = 'nack',
    ) -> Settlement:
        """Fail a claim and route it through the gated reinsertion."""
        claim_id = claim.claim_id if isinstance(claim, (Claim, ClaimRecord)) else claim
        return self.settle(
            claim_id, outcome=outcome, position=position, ttl=ttl,
        )

    def _requeue_claim_record(
        self,
        claim: ClaimRecord,
        *,
        outcome: str = 'retry',
        position: str = 'origin',
        ttl: Optional[float] = None,
        reason: str = 'retry',
    ) -> RequeueResult:
        record = self._ledger.active_record(claim.message_id)
        now = self.now()

        if record is not None:
            claim.status = CLAIM_QUARANTINED
            claim.outcome = outcome
            claim.settled_at = now
            claim.add_event('retry-blocked-by-isolation', now, reason=reason)
            self._ledger.save_claim(claim)

            record.state = STATE_HELD
            record.payload = claim.payload
            record.claim_id = claim.claim_id
            record.settlement = 'parked-from-retry'
            record.add_event('retry-parked', now, reason=reason)
            self._ledger.save_record(record)
            self._ledger.put_location(claim.message_id, {
                'message_id': claim.message_id,
                'shard': claim.shard,
                'key': record.queue_key,
                'seq': record.seq,
                'status': 'isolated',
                'claim_id': claim.claim_id,
                'updated_at': now,
            })
            return RequeueResult(
                message_id=claim.message_id,
                requeued=False,
                quarantined=True,
                key=record.queue_key,
                record=record,
            )

        if position == 'origin':
            key = claim.queue_key
            existing = self._queue.get(key, retry=True)
            if not isinstance(existing, DutyMessage):
                effective_ttl = ttl if ttl is not None else claim.payload.ttl
                if effective_ttl is None:
                    effective_ttl = self._message_ttl
                self._queue.set(key, claim.payload, expire=effective_ttl, retry=True)
        elif position == 'back':
            effective_ttl = ttl if ttl is not None else claim.payload.ttl
            if effective_ttl is None:
                effective_ttl = self._message_ttl
            key = self._queue.push(
                claim.payload, prefix=self._prefix(claim.shard),
                side='back', expire=effective_ttl, retry=True,
            )
            _, seq = self._parse_key(key)
            claim.queue_key = key
            claim.seq = seq
        else:
            raise ValueError("position must be 'origin' or 'back'")

        claim.status = CLAIM_REQUEUED
        claim.outcome = outcome
        claim.settled_at = now
        claim.add_event('requeued', now, position=position, key=key)
        self._ledger.save_claim(claim)
        self._ledger.put_location(claim.message_id, {
            'message_id': claim.message_id,
            'shard': claim.shard,
            'key': key,
            'seq': claim.seq,
            'status': 'queued',
            'claim_id': claim.claim_id,
            'requeued_at': now,
            'updated_at': now,
        })
        return RequeueResult(
            message_id=claim.message_id,
            requeued=True,
            quarantined=False,
            key=key,
            position=position,
        )

    def requeue(
        self,
        claim_id: Optional[str] = None,
        *,
        message_id: Optional[str] = None,
        claim: Optional[ClaimRecord] = None,
        position: str = 'origin',
        ttl: Optional[float] = None,
        reason: str = 'retry',
    ) -> RequeueResult:
        """Gated re-insertion for a worker retry.

        If the message has an active isolation record the retry is redirected
        into the ledger instead of the queue.  Otherwise the message is
        restored at its original coordinate (``position='origin'``) or pushed
        to the back (``position='back'``).
        """
        with self._lock:
            current = claim or self._find_claim_record(claim_id, message_id)
            if current is None:
                raise ClaimNotFound('claim %r not found' % (claim_id or message_id,))
            return self._requeue_claim_record(
                current, position=position, ttl=ttl, reason=reason
            )

    def reclaim_expired_claims(
        self, *, position: str = 'origin'
    ) -> List[RequeueResult]:
        """Requeue open claims whose lease has expired (stale workers).

        Routing goes through the same isolation gate, so a timed-out claim
        for an isolated message stays quarantined.
        """
        now = self.now()
        results: List[RequeueResult] = []
        for claim in self._ledger.iter_claims(status=CLAIM_OPEN):
            if claim.expires_at is not None and claim.expires_at <= now:
                claim.status = CLAIM_EXPIRED
                claim.settled_at = now
                claim.add_event('lease-expired', now)
                self._ledger.save_claim(claim)
                results.append(self.requeue(
                    claim_id=claim.claim_id, position=position, reason='lease-expired',
                ))
        return results

    # ------------------------------------------------------------------
    # Expiry / recovery / ordering proof
    # ------------------------------------------------------------------

    def purge_expired(self) -> Housekeeping:
        """Remove expired queue rows and report stale leases and hold TTLs.

        Message expiry uses DiskCache native row expiry.  Expired claim leases
        are reported; call :meth:`reclaim_expired_claims` to route them through
        the gated retry path.  Expired isolation holds are counted but never
        auto-released (unreviewed content stays safe); use
        :meth:`sweep_expired_holds` for an explicit operator policy.
        """
        queue_expired = int(self._queue.expire(retry=True) or 0)
        now = self.now()
        claims_expired = sum(
            1 for claim in self._ledger.iter_claims(status=CLAIM_OPEN)
            if claim.expires_at is not None and claim.expires_at <= now
        )
        holds_expired = sum(
            1 for record in self._ledger.list_records(ACTIVE_STATES)
            if record.expires_at is not None and record.expires_at <= now
        )
        return Housekeeping(
            queue_expired=queue_expired,
            claims_expired=claims_expired,
            holds_expired=holds_expired,
        )

    def sweep_expired_holds(
        self, action: str = 'keep'
    ) -> List[IsolationRecord]:
        """Apply an explicit policy to isolation holds past their hold TTL.

        ``'keep'`` (default) leaves them held; ``'release'`` restores each at
        its origin; ``'discard'`` terminates them.
        """
        if action not in ('keep', 'release', 'discard'):
            raise ValueError("action must be 'keep', 'release' or 'discard'")
        now = self.now()
        touched: List[IsolationRecord] = []
        for record in self._ledger.list_records(ACTIVE_STATES):
            if record.expires_at is None or record.expires_at > now:
                continue
            if action == 'keep':
                continue
            self.release(record.message_id, record=record,
                          decision='approve' if action == 'release' else 'discard',
                          reason='hold-ttl-sweep')
            touched.append(record)
        return touched

    def recover(self) -> int:
        """Finish isolation intents interrupted by a crash or reopen.

        A record in ``intent`` means the ledger committed before the queue row
        deletion.  On recovery the row is removed if still present and the
        record is promoted to ``held``.
        """
        fixed = 0
        now = self.now()
        for record in self._ledger.list_records((STATE_INTENT,)):
            existing = self._queue.get(record.queue_key, retry=True)
            if isinstance(existing, DutyMessage):
                self._queue.delete(record.queue_key, retry=True)
            record.state = STATE_HELD
            record.add_event('recover-held', now)
            self._ledger.save_record(record)
            fixed += 1
        return fixed

    def coordinates(
        self, shard: Optional[Union[int, str]] = None
    ) -> List[OrderCoordinate]:
        """Return all coordinates sorted by ``(shard, seq)``.

        Queued rows and active isolation records are merged at their original
        coordinates.  This is the total-order view used to prove relative
        order after release.
        """
        labels = [self._select_shard(shard, '')] if shard is not None else list(self._shards)
        coordinates: List[OrderCoordinate] = []
        for label in labels:
            for key, seq, message in self._iter_queue(label):
                coordinates.append(OrderCoordinate(
                    shard=label, seq=seq, key=key,
                    message_id=message.id, state='queued',
                ))
            for record in self._ledger.list_records(ACTIVE_STATES):
                if record.shard == label:
                    coordinates.append(OrderCoordinate(
                        shard=label, seq=record.seq, key=record.queue_key,
                        message_id=record.message_id, state='isolated',
                    ))
        coordinates.sort(key=lambda item: (item.shard, item.seq))
        return coordinates

    def worker_order(self, shard: Optional[Union[int, str]] = None) -> List[str]:
        """Return message ids workers can pull, in coordinate (FIFO) order."""
        return [item.message_id for item in self.coordinates(shard) if item.state == 'queued']

    def proven_order(self, shard: Optional[Union[int, str]] = None) -> List[str]:
        """Return the original coordinate order including held isolation slots."""
        return [item.message_id for item in self.coordinates(shard)]

    def coordinate_proof(self, message_id: str) -> Dict[str, Any]:
        """Return neighbor/coordinate evidence proving a message's position."""
        record = self._ledger.get_record(str(message_id))
        shard = record.shard if record is not None else None
        coordinates = self.coordinates(shard)
        index = next(
            (i for i, item in enumerate(coordinates) if item.message_id == str(message_id)),
            None,
        )
        if index is None and record is not None:
            coordinates = self.coordinates(record.shard)
            index = next(
                (i for i, item in enumerate(coordinates) if item.message_id == str(message_id)),
                None,
            )
        previous = coordinates[index - 1].to_dict() if index and index > 0 else None
        following = (
            coordinates[index + 1].to_dict()
            if index is not None and index + 1 < len(coordinates)
            else None
        )
        origin_key = record.queue_key if record is not None else None
        key_present = False
        if origin_key is not None:
            key_present = isinstance(self._queue.get(origin_key, retry=True), DutyMessage)
        return {
            'message_id': str(message_id),
            'origin_key': origin_key,
            'origin_seq': record.seq if record is not None else None,
            'state': record.state if record is not None else 'queued',
            'restored_at_origin': key_present,
            'previous': previous,
            'next': following,
            'coordinates': [item.to_dict() for item in coordinates],
        }

    def check_relative_order(
        self, expected: Sequence[str], shard: Optional[Union[int, str]] = None
    ) -> bool:
        """Check that ``expected`` ids appear in the proven coordinate order."""
        wanted = [str(message_id) for message_id in expected]
        actual = [
            message_id for message_id in self.proven_order(shard)
            if message_id in set(wanted)
        ]
        return actual == wanted

    def stats(self) -> Dict[str, Any]:
        """Return a small snapshot of queue, ledger and claim counts."""
        shards = {
            label: {'queued': self._count_shard_live(label)} for label in self._shards
        }
        return {
            'directory': self.directory,
            'ledger_directory': self.ledger_directory,
            'shards': shards,
            'queue_size': sum(item['queued'] for item in shards.values()),
            'isolated': self._ledger.count_active(),
            'open_claims': len(self._ledger.iter_claims(CLAIM_OPEN)),
            'max_queue_size': self._max_queue_size,
            'max_isolated': self._max_isolated,
        }

    def snapshot(self) -> Dict[str, Any]:
        """Return a JSON-friendly-ish full account snapshot."""
        return {
            'stats': self.stats(),
            'coordinates': [item.to_dict() for item in self.coordinates()],
            'records': [record.to_dict() for record in self._ledger.list_records()],
            'claims': [claim.__dict__ for claim in self._ledger.iter_claims()],
        }

    def close(self) -> None:
        """Close owned DiskCache handles."""
        if self._closed:
            return
        self._closed = True
        if self._owns_queue:
            self._queue.close()
        if self._owns_ledger:
            self._ledger.close()

    def __enter__(self) -> 'DutyQueue':
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


# Descriptive aliases for callers that prefer quarantine/review vocabulary.
IsolationQueue = DutyQueue
IsolatedQueue = DutyQueue
QuarantineQueue = DutyQueue
ReviewQueue = DutyQueue
DutyMessageQueue = DutyQueue
QuarantineLedger = IsolationLedger
IsolationAccount = IsolationLedger


def open_duty_queue(directory: Optional[str] = None, **kwargs: Any) -> DutyQueue:
    """Create (or reopen) a :class:`DutyQueue` backed by ``directory``."""
    return DutyQueue(directory, **kwargs)


def _scenario_demo() -> int:
    """Run the head/isolated-middle/tail acceptance scenario and print proof."""
    import shutil
    import tempfile

    directory = tempfile.mkdtemp(prefix='duty-quarantine-demo-')
    ledger_directory = os.path.join(directory, 'ledger')
    try:
        queue = DutyQueue(directory, ledger_directory=ledger_directory)
        originals = ['head-normal', 'middle-review', 'tail-normal']
        keys = {}
        for message_id in originals:
            keys[message_id] = queue.enqueue(
                'body-of-' + message_id, message_id=message_id,
            )
        original_order = queue.worker_order()
        assert original_order == originals, original_order

        record = queue.isolate('middle-review', reason='admin-review')
        assert record.state == STATE_HELD
        assert queue.worker_order() == ['head-normal', 'tail-normal']
        middle_key = keys['middle-review']

        queue.close()

        reopened = DutyQueue(directory, ledger_directory=ledger_directory)

        # Preview from both ends after reopen: only the ordinary neighbors.
        assert reopened.preview(side='front').id == 'head-normal'
        assert reopened.preview(side='back').id == 'tail-normal'

        # Workers pull from both ends.  The claimed neighbors are failed and
        # retried through the ledger gate, restoring their exact coordinates.
        pulled: List[str] = []
        head_claim = reopened.claim('demo-worker', side='front')
        pulled.append(head_claim.id)
        head_result = reopened.nack(head_claim)
        assert head_result.requeued and head_result.key == keys['head-normal']

        tail_claim = reopened.claim('demo-worker', side='back')
        pulled.append(tail_claim.id)
        tail_result = reopened.nack(tail_claim)
        assert tail_result.requeued and tail_result.key == keys['tail-normal']

        assert 'middle-review' not in pulled, pulled
        assert reopened.preview(side='front').id == 'head-normal'
        assert reopened.preview(side='back').id == 'tail-normal'

        proof_before = reopened.coordinate_proof('middle-review')
        assert proof_before['state'] == 'held'
        assert proof_before['restored_at_origin'] is False
        assert proof_before['origin_key'] == middle_key

        reopened.release('middle-review')
        final_order = reopened.worker_order()
        assert final_order == originals, final_order
        proof_after = reopened.coordinate_proof('middle-review')
        assert proof_after['restored_at_origin'] is True
        assert proof_after['origin_key'] == middle_key
        assert proof_after['previous']['message_id'] == 'head-normal'
        assert proof_after['next']['message_id'] == 'tail-normal'
        assert reopened.check_relative_order(originals)

        print('scenario directory:', directory)
        print('original order :', original_order)
        print('worker pulled  :', pulled)
        print('final order    :', final_order)
        print('origin key     :', proof_after['origin_key'])
        print('neighbors      :',
              proof_after['previous']['message_id'],
              '<-', proof_after['message_id'], '->',
              proof_after['next']['message_id'])
        print('ORDER PROOF OK')
        reopened.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    return 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(_scenario_demo())
