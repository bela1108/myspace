"""Delivery records and per-request delivery sessions.

The ledger records one decision per distinct authorized fragment scope (or
denied span). Browsers retry identical range requests, but retries only bump
the record's ``hits`` counter; they never append another authorization or
rejection, so repeated reads cannot inflate the audit record.

Every successful record references the approval ids that cover the delivered
span, making each readable fragment traceable to a review grant.
"""

from __future__ import annotations

import collections.abc as cabc
import itertools
import threading
import time
import typing as t
from dataclasses import dataclass

#: A request was allowed because its span is covered by approvals.
ALLOW = "allow"

#: A request was rejected by the coverage/version policy.
DENY = "deny"

#: Session states.
SESSION_STARTED = "started"
SESSION_COMPLETED = "completed"
SESSION_CLOSED_EARLY = "closed_early"


@dataclass(slots=True)
class DeliveryRecord:
    """One idempotent authorization or rejection decision."""

    key: str
    decision: str
    entity_id: str
    version: str
    start: int
    end: int
    status: int
    approval_ids: tuple[str, ...]
    reason: str | None
    first_seen: float
    last_seen: float
    #: Number of identical requests that produced this same decision.
    hits: int = 1


@dataclass(slots=True)
class DeliverySession:
    """Lifecycle of one actual WSGI response body transfer."""

    session_id: str
    record_key: str
    started_at: float
    state: str = SESSION_STARTED
    bytes_delivered: int = 0
    chunks: int = 0
    finished_at: float | None = None


class DeliveryLedger:
    """Thread-safe, idempotent delivery/audit ledger."""

    def __init__(self, *, clock: t.Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, DeliveryRecord] = {}
        self._sessions: list[DeliverySession] = []
        self._session_ids = itertools.count(1)
        self._clock = clock

    @staticmethod
    def make_key(
        decision: str, entity_id: str, version: str, start: int, end: int
    ) -> str:
        """Stable idempotency key for a fragment decision."""
        return f"{decision}:{entity_id}:{version}:{start}-{end}"

    def record_decision(
        self,
        *,
        decision: str,
        entity_id: str,
        version: str,
        start: int,
        end: int,
        status: int,
        approval_ids: t.Sequence[str] = (),
        reason: str | None = None,
        key: str | None = None,
    ) -> DeliveryRecord:
        """Record a decision, collapsing repeated identical requests.

        The first decision for a scope is stored; later identical requests
        increment :attr:`DeliveryRecord.hits` and update ``last_seen``.
        """
        record_key = key or self.make_key(decision, entity_id, version, start, end)
        now = self._clock()
        approval_tuple = tuple(approval_ids)

        with self._lock:
            record = self._records.get(record_key)

            if record is None:
                record = DeliveryRecord(
                    key=record_key,
                    decision=decision,
                    entity_id=entity_id,
                    version=version,
                    start=start,
                    end=end,
                    status=status,
                    approval_ids=approval_tuple,
                    reason=reason,
                    first_seen=now,
                    last_seen=now,
                    hits=1,
                )
                self._records[record_key] = record
            else:
                record.hits += 1
                record.last_seen = now
                # The first decision's traceability is authoritative; keep the
                # metadata current if a caller supplies it on a retry.
                if not record.approval_ids and approval_tuple:
                    record.approval_ids = approval_tuple

            return record

    def start_session(self, record: DeliveryRecord) -> DeliverySession:
        """Open a transfer session for a recorded authorization."""
        with self._lock:
            session = DeliverySession(
                session_id=f"delivery-{next(self._session_ids)}",
                record_key=record.key,
                started_at=self._clock(),
            )
            self._sessions.append(session)
            return session

    def add_session_bytes(self, session_id: str, count: int) -> None:
        """Account for one yielded chunk."""
        with self._lock:
            session = self._get_session_locked(session_id)
            session.bytes_delivered += count
            session.chunks += 1

    def complete_session(self, session_id: str) -> DeliverySession:
        """Mark a session finished because the iterator was exhausted."""
        with self._lock:
            session = self._get_session_locked(session_id)
            if session.state == SESSION_STARTED:
                session.state = SESSION_COMPLETED
                session.finished_at = self._clock()
            return session

    def close_session(self, session_id: str, expected_bytes: int) -> DeliverySession:
        """Close a session from the WSGI ``close()`` hook.

        A transfer that delivered every expected byte is considered completed;
        anything shorter is a mid-stream close (for example a browser seeking
        away or the client disconnecting).
        """
        with self._lock:
            session = self._get_session_locked(session_id)
            if session.state == SESSION_STARTED:
                if session.bytes_delivered >= expected_bytes:
                    session.state = SESSION_COMPLETED
                else:
                    session.state = SESSION_CLOSED_EARLY
                session.finished_at = self._clock()
            return session

    def _get_session_locked(self, session_id: str) -> DeliverySession:
        for session in self._sessions:
            if session.session_id == session_id:
                return session
        raise KeyError(f"unknown delivery session {session_id!r}")

    @property
    def records(self) -> tuple[DeliveryRecord, ...]:
        """All unique decisions in first-seen order."""
        with self._lock:
            return tuple(self._records.values())

    @property
    def sessions(self) -> tuple[DeliverySession, ...]:
        """All transfer sessions in start order."""
        with self._lock:
            return tuple(self._sessions)

    def decisions(self, decision: str) -> tuple[DeliveryRecord, ...]:
        with self._lock:
            return tuple(
                record
                for record in self._records.values()
                if record.decision == decision
            )

    def counts(self) -> dict[str, int]:
        """Unique decision counts, e.g. ``{"allow": 2, "deny": 1}``."""
        with self._lock:
            return {
                ALLOW: sum(
                    record.decision == ALLOW for record in self._records.values()
                ),
                DENY: sum(record.decision == DENY for record in self._records.values()),
            }

    def snapshot(self) -> dict[str, t.Any]:
        """JSON-serializable view of the delivery record."""
        with self._lock:
            return {
                "counts": self.counts(),
                "records": [
                    {
                        "key": record.key,
                        "decision": record.decision,
                        "entity_id": record.entity_id,
                        "version": record.version,
                        "range": [record.start, record.end],
                        "status": record.status,
                        "approval_ids": list(record.approval_ids),
                        "reason": record.reason,
                        "hits": record.hits,
                    }
                    for record in self._records.values()
                ],
                "sessions": [
                    {
                        "session_id": session.session_id,
                        "record_key": session.record_key,
                        "state": session.state,
                        "bytes_delivered": session.bytes_delivered,
                        "chunks": session.chunks,
                    }
                    for session in self._sessions
                ],
            }


class DeliveryTrackingIterable:
    """WSGI app iterator that reports transfer progress and close outcome.

    It wraps the Werkzeug range/file iterable. Every yielded chunk is accounted
    for, exhaustion completes the session, and ``close()`` distinguishes a
    finished transfer from a mid-stream close while always closing the
    underlying file chain.
    """

    def __init__(
        self,
        iterable: cabc.Iterable[bytes],
        session: DeliverySession,
        ledger: DeliveryLedger,
        expected_bytes: int,
    ) -> None:
        self._iterable = iter(iterable)
        self._session = session
        self._ledger = ledger
        self._expected_bytes = expected_bytes
        self._closed = False

    def __iter__(self) -> t.Self:
        return self

    def __next__(self) -> bytes:
        try:
            chunk = next(self._iterable)
        except StopIteration:
            self._ledger.complete_session(self._session.session_id)
            raise
        self._ledger.add_session_bytes(self._session.session_id, len(chunk))
        return chunk

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._ledger.close_session(self._session.session_id, self._expected_bytes)
        close = getattr(self._iterable, "close", None)
        if callable(close):
            close()
