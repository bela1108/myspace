"""Class-scoped connection budgets for multiple compliance levels.

urllib3 does not assign compliance labels or enforce authorization. This
optional module provides a small, explicit coordination pattern for callers
that already separate workloads into compliance classes: each class gets its
own pool, queue, retry history, clock, and coarse event log. The budget
policy is identical across classes, while no scheduler or state is shared
between classes.

The helper is intentionally deterministic for tests and offline callers:
inject a :class:`Clock` (or a test double) and every retry delay is measured
through that clock. Event details contain only coarse categories and scalar
counts/timings; URLs, exception messages, headers, queue contents, and
connection representations are never recorded.
"""

from __future__ import annotations

import errno
import queue
import time
import typing
from dataclasses import dataclass, field
from enum import Enum

from .connectionpool import HTTPConnectionPool
from .exceptions import (
    ConnectTimeoutError,
    EmptyPoolError,
    MaxRetryError,
    ReadTimeoutError,
)
from .util.retry import Retry

if typing.TYPE_CHECKING:
    from ._base_connection import BaseHTTPConnection
    from .response import BaseHTTPResponse

__all__ = (
    "BudgetPolicy",
    "Clock",
    "ComplianceCallLayer",
    "ComplianceEvent",
    "ComplianceEventLog",
    "ComplianceConnectionPool",
    "ControlledRetry",
    "EventKind",
    "MonotonicClock",
)

EventDetailValue = typing.Union[str, int, float, bool, None]


class Clock(typing.Protocol):
    """Controllable time source used by budgets and retry scheduling."""

    def now(self) -> float:
        """Return the current clock value in seconds."""
        ...

    def sleep(self, seconds: float) -> None:
        """Advance or block for ``seconds`` according to the implementation."""
        ...


@dataclass(frozen=True)
class MonotonicClock:
    """Production clock backed by :func:`time.monotonic` and :func:`time.sleep`."""

    def now(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class EventKind(str, Enum):
    """Coarse, cross-class-safe event names emitted by a class layer."""

    CALL_STARTED = "call_started"
    CALL_SUCCEEDED = "call_succeeded"
    TRANSPORT_ATTEMPT_STARTED = "transport_attempt_started"
    TRANSPORT_SUCCEEDED = "transport_succeeded"
    TRANSPORT_FAILED = "transport_failed"
    RETRY_SCHEDULED = "retry_scheduled"
    POOL_WAIT_STARTED = "pool_wait_started"
    POOL_WAIT_FINISHED = "pool_wait_finished"
    BUDGET_EXHAUSTED = "budget_exhausted"
    POOL_BUDGET_EXHAUSTED = "pool_budget_exhausted"


@dataclass(frozen=True)
class ComplianceEvent:
    """One auditable observation. Details must not contain request data."""

    kind: str
    at: float
    details: typing.Mapping[str, EventDetailValue] = field(default_factory=dict)

    def as_dict(self) -> dict[str, typing.Any]:
        return {"kind": self.kind, "at": self.at, **dict(self.details)}


class ComplianceEventLog:
    """Append-only event stream owned by one compliance class."""

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or MonotonicClock()
        self._events: list[ComplianceEvent] = []

    def record(
        self, kind: EventKind | str, **details: EventDetailValue
    ) -> ComplianceEvent:
        kind_value = kind.value if isinstance(kind, EventKind) else str(kind)
        event = ComplianceEvent(
            kind=kind_value, at=self._clock.now(), details=dict(details)
        )
        self._events.append(event)
        return event

    @property
    def events(self) -> tuple[ComplianceEvent, ...]:
        return tuple(self._events)

    def kinds(self) -> list[str]:
        return [event.kind for event in self._events]

    def retry_delays(self) -> list[float]:
        return [
            float(delay)
            for event in self._events
            if event.kind == EventKind.RETRY_SCHEDULED.value
            and isinstance(delay := event.details.get("delay"), (int, float))
        ]

    def as_dicts(self) -> list[dict[str, typing.Any]]:
        return [event.as_dict() for event in self._events]

    def __repr__(self) -> str:
        return f"<ComplianceEventLog events={len(self._events)}>"


@dataclass(frozen=True)
class BudgetPolicy:
    """Equivalent connection and retry budget for every compliance class."""

    max_attempts: int = 3
    backoff_factor: float = 0.2
    backoff_max: float = 1.0
    pool_wait_timeout: float | None = 0.5

    def __post_init__(self) -> None:
        if isinstance(self.max_attempts, bool) or not isinstance(
            self.max_attempts, int
        ):
            raise ValueError("max_attempts must be an integer")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if self.backoff_factor < 0:
            raise ValueError("backoff_factor must be non-negative")
        if self.backoff_max < 0:
            raise ValueError("backoff_max must be non-negative")
        if self.pool_wait_timeout is not None and self.pool_wait_timeout <= 0:
            raise ValueError("pool_wait_timeout must be positive or None")


def classify_transport_failure(error: BaseException) -> str:
    """Return a stable coarse reason without exposing the error message."""

    if isinstance(error, ConnectTimeoutError):
        return "connect_timeout"
    if isinstance(error, ReadTimeoutError):
        return "read_timeout"
    if isinstance(error, ConnectionResetError):
        return "connection_reset"
    if isinstance(error, BrokenPipeError):
        return "broken_pipe"
    if isinstance(error, OSError):
        if error.errno == errno.ECONNRESET:
            return "connection_reset"
        if error.errno == errno.EPIPE:
            return "broken_pipe"
        if error.errno in {errno.EAGAIN, errno.EWOULDBLOCK}:
            return "would_block"
        return "os_error"
    return "other"


class ControlledRetry(Retry):
    """Retry schedule driven by a class-local clock and event log."""

    def __init__(
        self,
        *,
        clock: Clock,
        event_log: ComplianceEventLog,
        **kwargs: typing.Any,
    ) -> None:
        super().__init__(**kwargs)
        self._compliance_clock = clock
        self._compliance_event_log = event_log

    def new(self, **kwargs: typing.Any) -> ControlledRetry:
        kwargs.setdefault("clock", self._compliance_clock)
        kwargs.setdefault("event_log", self._compliance_event_log)
        return typing.cast(ControlledRetry, super().new(**kwargs))

    def _schedule(self, delay: float, reason: str) -> None:
        safe_delay = max(0.0, float(delay))
        self._compliance_event_log.record(
            EventKind.RETRY_SCHEDULED,
            attempt=len(self.history) + 1,
            delay=safe_delay,
            reason=reason,
        )
        self._compliance_clock.sleep(safe_delay)

    def _sleep_backoff(self) -> None:
        self._schedule(self.get_backoff_time(), "backoff")

    def sleep_for_retry(self, response: BaseHTTPResponse) -> bool:
        delay = self.get_retry_after(response)
        if not delay:
            return False
        self._schedule(delay, "retry_after")
        return True


class ComplianceConnectionPool(HTTPConnectionPool):
    """Connection pool that emits class-local, coarse wait/transport events."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        compliance_clock: Clock | None = None,
        compliance_event_log: ComplianceEventLog | None = None,
        queue_cls: type[queue.LifoQueue[typing.Any]] | None = None,
        **kwargs: typing.Any,
    ) -> None:
        self.compliance_clock = compliance_clock or MonotonicClock()
        self.compliance_event_log = compliance_event_log or ComplianceEventLog(
            self.compliance_clock
        )
        if queue_cls is not None:
            self.QueueCls = queue_cls
        super().__init__(host, port, **kwargs)

    def _get_conn(self, timeout: float | None = None) -> BaseHTTPConnection:
        event_log = self.compliance_event_log
        clock = self.compliance_clock
        event_log.record(EventKind.POOL_WAIT_STARTED, timeout=timeout)
        started_at = clock.now()

        try:
            connection = super()._get_conn(timeout=timeout)
        except EmptyPoolError:
            event_log.record(
                EventKind.POOL_WAIT_FINISHED,
                waited=clock.now() - started_at,
                outcome="timeout",
            )
            raise
        except Exception:
            event_log.record(
                EventKind.POOL_WAIT_FINISHED,
                waited=clock.now() - started_at,
                outcome="error",
            )
            raise
        else:
            event_log.record(
                EventKind.POOL_WAIT_FINISHED,
                waited=clock.now() - started_at,
                outcome="acquired",
            )
            return connection

    def _make_request(
        self,
        connection: BaseHTTPConnection,
        method: str,
        url: str,
        **kwargs: typing.Any,
    ) -> BaseHTTPResponse:
        attempt = self.num_requests + 1
        self.compliance_event_log.record(
            EventKind.TRANSPORT_ATTEMPT_STARTED, attempt=attempt
        )
        try:
            response = super()._make_request(connection, method, url, **kwargs)
        except Exception as error:
            self.compliance_event_log.record(
                EventKind.TRANSPORT_FAILED,
                attempt=self.num_requests,
                failure_kind=classify_transport_failure(error),
            )
            raise
        else:
            self.compliance_event_log.record(
                EventKind.TRANSPORT_SUCCEEDED, attempt=self.num_requests
            )
            return response


class ComplianceCallLayer:
    """One public call entry point bound to one compliance class."""

    def __init__(
        self,
        level: str,
        pool: ComplianceConnectionPool,
        policy: BudgetPolicy,
        clock: Clock,
        event_log: ComplianceEventLog,
    ) -> None:
        if not isinstance(level, str) or not level.strip():
            raise ValueError("compliance level must be a non-empty string")
        self.level = level.strip()
        self.pool = pool
        self.policy = policy
        self.clock = clock
        self.event_log = event_log

    @classmethod
    def create(
        cls,
        level: str,
        *,
        host: str = "compliance.local",
        policy: BudgetPolicy | None = None,
        clock: Clock | None = None,
        event_log: ComplianceEventLog | None = None,
        connection_cls: type[BaseHTTPConnection] | None = None,
        queue_cls: type[queue.LifoQueue[typing.Any]] | None = None,
        connection_kwargs: typing.Mapping[str, typing.Any] | None = None,
        pool_options: typing.Mapping[str, typing.Any] | None = None,
    ) -> ComplianceCallLayer:
        budget_policy = policy or BudgetPolicy()
        budget_clock = clock or MonotonicClock()
        budget_events = event_log or ComplianceEventLog(budget_clock)
        pool = ComplianceConnectionPool(
            host,
            compliance_clock=budget_clock,
            compliance_event_log=budget_events,
            queue_cls=queue_cls,
            **dict(pool_options or {}),
        )
        if connection_cls is not None:
            pool.ConnectionCls = connection_cls
        if connection_kwargs:
            pool.conn_kw.update(dict(connection_kwargs))
        return cls(level, pool, budget_policy, budget_clock, budget_events)

    def request(
        self,
        method: str = "GET",
        path: str = "/",
        *,
        pool_timeout: float | None = None,
        **kwargs: typing.Any,
    ) -> BaseHTTPResponse:
        method = method.upper()
        retry = ControlledRetry(
            clock=self.clock,
            event_log=self.event_log,
            total=self.policy.max_attempts - 1,
            connect=self.policy.max_attempts - 1,
            read=self.policy.max_attempts - 1,
            other=self.policy.max_attempts - 1,
            redirect=0,
            status=self.policy.max_attempts - 1,
            allowed_methods=frozenset({method}),
            backoff_factor=self.policy.backoff_factor,
            backoff_max=self.policy.backoff_max,
            respect_retry_after_header=False,
        )
        self.event_log.record(EventKind.CALL_STARTED, method=method)
        event_index = len(self.event_log.events)
        effective_pool_timeout = (
            self.policy.pool_wait_timeout if pool_timeout is None else pool_timeout
        )

        try:
            response = self.pool.request(
                method,
                path,
                retries=retry,
                pool_timeout=effective_pool_timeout,
                **kwargs,
            )
        except MaxRetryError:
            self.event_log.record(
                EventKind.BUDGET_EXHAUSTED,
                limit=self.policy.max_attempts,
                used=self._transport_attempts_since(event_index),
            )
            raise
        except EmptyPoolError:
            self.event_log.record(
                EventKind.POOL_BUDGET_EXHAUSTED,
                timeout=effective_pool_timeout,
            )
            raise
        else:
            self.event_log.record(
                EventKind.CALL_SUCCEEDED,
                attempts=self._transport_attempts_since(event_index),
            )
            return response

    def _transport_attempts_since(self, event_index: int) -> int:
        return sum(
            event.kind == EventKind.TRANSPORT_ATTEMPT_STARTED.value
            for event in self.event_log.events[event_index:]
        )

    def close(self) -> None:
        self.pool.close()

    def __enter__(self) -> ComplianceCallLayer:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: typing.Any,
    ) -> typing.Literal[False]:
        self.close()
        return False

    def __repr__(self) -> str:
        return (
            f"<ComplianceCallLayer level={self.level!r} "
            f"budget_attempts={self.policy.max_attempts} "
            f"events={len(self.event_log.events)}>"
        )
