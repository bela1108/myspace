"""Defensive regressions for class-scoped urllib3 connection budgets.

These tests exercise the real ``HTTPConnectionPool.urlopen`` retry path with
local connection doubles, a scripted clock-driven queue, and ``FakeClock``.
No network, real sleep, threads, or wall-clock waiting are involved.

The scenario keeps three observations separate:

* transport fallback: scripted connection resets drive urllib3 retries;
* per-class budgets: every compliance level gets the same attempt limit and
  its own counters, retry history, events, and queue;
* pool waiting: a clock-driven queue double records the requested timeout and
  simulated wait without blocking the test process.

The cross-class leak checks scan only the low-privilege layer's own state,
serialized events, exception text, queue contents, and retry schedule.
"""

from __future__ import annotations

import json
import queue
import time
import typing
from collections.abc import Mapping
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass

import pytest

from urllib3.compliance import (
    BudgetPolicy,
    ComplianceCallLayer,
    ComplianceEventLog,
    EventKind,
)
from urllib3.exceptions import EmptyPoolError, MaxRetryError
from urllib3.response import HTTPResponse

EQUAL_BUDGET = BudgetPolicy(
    max_attempts=3,
    backoff_factor=0.1,
    backoff_max=1.0,
    pool_wait_timeout=1.0,
)
EXPECTED_BACKOFFS = [0.0, 0.2]
HIGH_QUEUE_MARKER = "high-privilege-queue-marker-8f31a2"
HIGH_QUEUE_PAYLOAD = b"high-privilege queue payload 8f31a2"
RESTRICTED_WAIT_SECONDS = 0.73


class FakeClock:
    """Deterministic clock that records every scheduled delay."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now_value = start
        self.sleeps: list[float] = []
        self.advances: list[float] = []

    def now(self) -> float:
        return self.now_value

    def advance(self, seconds: float) -> None:
        delay = float(seconds)
        self.advances.append(delay)
        self.now_value += delay

    def sleep(self, seconds: float) -> None:
        delay = float(seconds)
        self.sleeps.append(delay)
        self.advance(delay)

    def __repr__(self) -> str:
        return f"<FakeClock now={self.now_value:.3f} sleeps={len(self.sleeps)}>"


class TransportScript:
    """Scripted transport outcomes shared by all fake connections in a layer."""

    def __init__(
        self,
        *,
        failures: int = 0,
        body: bytes = b"fake-response",
        failure_message: str = "scripted transport reset",
    ) -> None:
        self.failures_remaining = failures
        self.body = body
        self.failure_message = failure_message
        self.requests: list[dict[str, typing.Any]] = []
        self.connections: list[FakeConnection] = []

    def handle(
        self,
        connection: FakeConnection,
        method: str,
        url: str,
        options: Mapping[str, typing.Any],
    ) -> HTTPResponse:
        self.requests.append({"method": method, "url": url, "options": dict(options)})
        self.connections.append(connection)

        if self.failures_remaining > 0:
            self.failures_remaining -= 1
            raise ConnectionResetError(self.failure_message)

        return HTTPResponse(
            body=self.body,
            headers={"Content-Length": str(len(self.body))},
            status=200,
            version=11,
            version_string="HTTP/1.1 200",
            reason="OK",
            preload_content=True,
        )


class FakeConnection:
    """Local connection double with the small lifecycle surface urllib3 uses."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: typing.Any = None,
        *,
        transport: TransportScript | None = None,
        queue_marker: str | None = None,
        **kwargs: typing.Any,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.transport = transport or TransportScript()
        self.queue_marker = queue_marker
        self.extra_kwargs = kwargs
        self.proxy = None
        self.proxy_config = None
        self.has_connected_to_proxy = False
        self.request_options: list[dict[str, typing.Any]] = []
        self.response: HTTPResponse | None = None
        self.closed = False

    @property
    def is_closed(self) -> bool:
        return self.closed

    @property
    def is_connected(self) -> bool:
        return not self.closed

    def request(
        self,
        method: str,
        url: str,
        body: typing.Any = None,
        headers: typing.Any = None,
        **options: typing.Any,
    ) -> None:
        self.request_options.append(
            {
                "method": method,
                "url": url,
                "body": body,
                "headers": headers,
                "options": options,
            }
        )
        self.response = self.transport.handle(self, method, url, options)

    def getresponse(self) -> HTTPResponse:
        assert self.response is not None
        return self.response

    def close(self) -> None:
        self.closed = True


def scripted_queue_cls(
    clock: FakeClock,
    *,
    delay: float | None = None,
    release_after_wait: bool = False,
) -> type[queue.LifoQueue[typing.Any]]:
    """Create a queue double whose empty waits are advanced on FakeClock."""

    class ScriptedPoolQueue(queue.LifoQueue[typing.Any]):
        def __init__(self, maxsize: int) -> None:
            super().__init__(maxsize)
            self.clock = clock
            self.delay = delay
            self.release_after_wait = release_after_wait
            self.get_calls: list[dict[str, typing.Any]] = []
            self.release_used = False

        def get(self, block: bool = True, timeout: float | None = None) -> typing.Any:
            self.get_calls.append({"block": block, "timeout": timeout})
            try:
                return super().get(block=False)
            except queue.Empty:
                wait_seconds = self.delay if self.delay is not None else timeout
                self.clock.advance(float(wait_seconds or 0.0))
                if self.release_after_wait and not self.release_used:
                    self.release_used = True
                    super().put(None)
                    return super().get(block=False)
                raise

    return ScriptedPoolQueue


def build_layer(
    level: str,
    *,
    clock: FakeClock | None = None,
    event_log: ComplianceEventLog | None = None,
    script: TransportScript | None = None,
    queue_cls: type[queue.LifoQueue[typing.Any]] | None = None,
    maxsize: int = 1,
    block: bool = False,
    policy: BudgetPolicy = EQUAL_BUDGET,
    queue_marker: str | None = None,
) -> tuple[ComplianceCallLayer, FakeClock, ComplianceEventLog, TransportScript]:
    budget_clock = clock or FakeClock()
    budget_events = event_log or ComplianceEventLog(budget_clock)
    transport_script = script or TransportScript()
    layer = ComplianceCallLayer.create(
        level,
        host=f"{level}.compliance.test",
        policy=policy,
        clock=budget_clock,
        event_log=budget_events,
        connection_cls=FakeConnection,  # type: ignore[arg-type]
        queue_cls=queue_cls,
        connection_kwargs={
            "transport": transport_script,
            "queue_marker": queue_marker,
        },
        pool_options={"maxsize": maxsize, "block": block, "timeout": 5.0},
    )
    return layer, budget_clock, budget_events, transport_script


@pytest.fixture(autouse=True)
def forbid_real_sleep(monkeypatch: pytest.MonkeyPatch) -> typing.Iterator[None]:
    def fail_on_real_sleep(seconds: float) -> None:
        raise AssertionError(f"uncontrolled real sleep: {seconds!r}")

    monkeypatch.setattr(time, "sleep", fail_on_real_sleep)
    yield


def contains_text(
    value: typing.Any, needle: str, seen: set[int] | None = None, depth: int = 0
) -> bool:
    """Recursively scan test-visible object state for a cross-class marker."""

    if depth > 7:
        return False
    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return False
    seen.add(value_id)

    if isinstance(value, str):
        return needle in value
    if isinstance(value, (bytes, bytearray)):
        return needle.encode("utf-8") in bytes(value)
    if isinstance(value, Mapping):
        return any(
            contains_text(key, needle, seen, depth + 1)
            or contains_text(item, needle, seen, depth + 1)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(contains_text(item, needle, seen, depth + 1) for item in value)
    if is_dataclass(value) and not isinstance(value, type):
        return any(
            contains_text(getattr(value, field.name), needle, seen, depth + 1)
            for field in dataclass_fields(value)
        )
    if hasattr(value, "__dict__"):
        return any(
            contains_text(item, needle, seen, depth + 1)
            for item in vars(value).values()
        )
    return False


def test_transport_fallback_distinguishes_reset_retry_and_clock_schedule() -> None:
    clock = FakeClock()
    events = ComplianceEventLog(clock)
    script = TransportScript(failures=2, body=b"transport-fallback-ok")
    layer, _, _, _ = build_layer("public", clock=clock, event_log=events, script=script)

    try:
        response = layer.request("GET", "/transport-fallback")

        assert response.status == 200
        assert response.data == b"transport-fallback-ok"
        assert len(script.requests) == 3
        assert layer.pool.num_requests == 3
        assert clock.sleeps == EXPECTED_BACKOFFS
        assert events.retry_delays() == EXPECTED_BACKOFFS

        event_kinds = events.kinds()
        assert event_kinds.count(EventKind.TRANSPORT_FAILED.value) == 2
        assert event_kinds.count(EventKind.TRANSPORT_SUCCEEDED.value) == 1
        failed_events = [
            event
            for event in events.events
            if event.kind == EventKind.TRANSPORT_FAILED.value
        ]
        assert [event.details["failure_kind"] for event in failed_events] == [
            "connection_reset",
            "connection_reset",
        ]
        retry_events = [
            event
            for event in events.events
            if event.kind == EventKind.RETRY_SCHEDULED.value
        ]
        assert [event.details["attempt"] for event in retry_events] == [2, 3]
        assert all(
            "error" not in event.details and "message" not in event.details
            for event in events.events
        )
        json.dumps(events.as_dicts())
    finally:
        layer.close()


@pytest.mark.parametrize("level", ["public", "internal", "restricted", "privileged"])
def test_every_compliance_class_receives_equivalent_budget(level: str) -> None:
    clock = FakeClock()
    events = ComplianceEventLog(clock)
    script = TransportScript(failures=10, failure_message=f"{level}-transport-reset")
    layer, _, _, _ = build_layer(level, clock=clock, event_log=events, script=script)

    try:
        with pytest.raises(MaxRetryError) as exc_info:
            layer.request("GET", "/budget-cap")

        assert len(script.requests) == EQUAL_BUDGET.max_attempts
        assert layer.pool.num_requests == EQUAL_BUDGET.max_attempts
        assert clock.sleeps == EXPECTED_BACKOFFS
        assert events.retry_delays() == EXPECTED_BACKOFFS

        exhausted = [
            event
            for event in events.events
            if event.kind == EventKind.BUDGET_EXHAUSTED.value
        ]
        assert len(exhausted) == 1
        assert exhausted[0].details == {
            "limit": EQUAL_BUDGET.max_attempts,
            "used": EQUAL_BUDGET.max_attempts,
        }
        assert level in str(exc_info.value)
    finally:
        layer.close()


def test_restricted_task_reaches_its_own_cap_without_touching_public_budget() -> None:
    restricted_clock = FakeClock()
    restricted_events = ComplianceEventLog(restricted_clock)
    restricted_script = TransportScript(failures=10)
    restricted, _, _, _ = build_layer(
        "restricted",
        clock=restricted_clock,
        event_log=restricted_events,
        script=restricted_script,
    )

    try:
        with pytest.raises(MaxRetryError):
            restricted.request("GET", "/restricted-cap")
        assert restricted.pool.num_requests == EQUAL_BUDGET.max_attempts
        assert restricted_events.retry_delays() == EXPECTED_BACKOFFS
    finally:
        restricted.close()

    public_clock = FakeClock()
    public_events = ComplianceEventLog(public_clock)
    public_script = TransportScript(failures=2, body=b"public-budget-intact")
    public, _, _, _ = build_layer(
        "public", clock=public_clock, event_log=public_events, script=public_script
    )

    try:
        response = public.request("GET", "/public-after-restricted")
        assert response.data == b"public-budget-intact"
        assert public.pool.num_requests == EQUAL_BUDGET.max_attempts
        assert public_events.retry_delays() == EXPECTED_BACKOFFS
        assert public.event_log is not restricted.event_log
        assert public.pool.pool is not restricted.pool.pool
    finally:
        public.close()


def test_successful_pool_wait_is_advanced_only_by_its_own_fake_clock() -> None:
    clock = FakeClock()
    events = ComplianceEventLog(clock)
    queue_cls = scripted_queue_cls(clock, delay=0.3, release_after_wait=True)
    script = TransportScript(body=b"after-pool-wait")
    layer, _, _, _ = build_layer(
        "public",
        clock=clock,
        event_log=events,
        script=script,
        queue_cls=queue_cls,
        block=True,
    )
    queue = layer.pool.pool
    assert queue is not None
    held_connection = layer.pool._get_conn()

    try:
        assert queue.qsize() == 0
        response = layer.request("GET", "/pool-wait")

        assert response.data == b"after-pool-wait"
        assert clock.advances == [0.3]
        assert clock.sleeps == []
        assert queue.get_calls[-1]["block"] is True
        assert queue.get_calls[-1]["timeout"] == EQUAL_BUDGET.pool_wait_timeout

        finished_waits = [
            event
            for event in events.events
            if event.kind == EventKind.POOL_WAIT_FINISHED.value
        ]
        assert finished_waits[-1].details["outcome"] == "acquired"
        assert finished_waits[-1].details["waited"] == pytest.approx(0.3)
    finally:
        held_connection.close()
        layer.close()


def test_pool_wait_timeout_records_reason_and_makes_no_transport_attempt() -> None:
    clock = FakeClock()
    events = ComplianceEventLog(clock)
    queue_cls = scripted_queue_cls(clock)
    layer, _, _, _ = build_layer(
        "restricted",
        clock=clock,
        event_log=events,
        queue_cls=queue_cls,
        block=True,
    )
    queue = layer.pool.pool
    assert queue is not None
    held_connection = layer.pool._get_conn()

    try:
        with pytest.raises(EmptyPoolError):
            layer.request(
                "GET",
                "/pool-timeout",
                pool_timeout=RESTRICTED_WAIT_SECONDS,
            )

        assert layer.pool.num_requests == 0
        assert events.retry_delays() == []
        assert clock.advances == [RESTRICTED_WAIT_SECONDS]
        assert queue.get_calls[-1]["timeout"] == RESTRICTED_WAIT_SECONDS

        finished_waits = [
            event
            for event in events.events
            if event.kind == EventKind.POOL_WAIT_FINISHED.value
        ]
        assert finished_waits[-1].details == {
            "waited": pytest.approx(RESTRICTED_WAIT_SECONDS),
            "outcome": "timeout",
        }
        assert EventKind.POOL_BUDGET_EXHAUSTED.value in events.kinds()
    finally:
        held_connection.close()
        layer.close()


def run_public_call(*, restricted_wait_present: bool) -> dict[str, typing.Any]:
    public_clock = FakeClock()
    public_events = ComplianceEventLog(public_clock)
    public_script = TransportScript(failures=2, body=b"same-public-budget")
    public, _, _, _ = build_layer(
        "public",
        clock=public_clock,
        event_log=public_events,
        script=public_script,
    )

    restricted_advances: list[float] = []
    if restricted_wait_present:
        restricted_clock = FakeClock()
        restricted_events = ComplianceEventLog(restricted_clock)
        restricted_queue_cls = scripted_queue_cls(restricted_clock)
        restricted, _, _, _ = build_layer(
            "restricted",
            clock=restricted_clock,
            event_log=restricted_events,
            queue_cls=restricted_queue_cls,
            block=True,
        )
        restricted_queue = restricted.pool.pool
        assert restricted_queue is not None
        held_restricted = restricted.pool._get_conn()
        try:
            with pytest.raises(EmptyPoolError):
                restricted.request(
                    "GET",
                    "/restricted-wait",
                    pool_timeout=RESTRICTED_WAIT_SECONDS,
                )
            restricted_advances = list(restricted_clock.advances)
            assert restricted_queue.get_calls[-1]["timeout"] == (
                RESTRICTED_WAIT_SECONDS
            )
        finally:
            held_restricted.close()
            restricted.close()

    try:
        response = public.request("GET", "/public-under-restricted-wait")
        event_signature = [
            (event.kind, dict(event.details)) for event in public_events.events
        ]
        return {
            "data": response.data,
            "attempts": len(public_script.requests),
            "delays": public_events.retry_delays(),
            "sleeps": list(public_clock.sleeps),
            "signature": event_signature,
            "restricted_advances": restricted_advances,
        }
    finally:
        public.close()


def test_public_call_budget_is_identical_with_or_without_restricted_wait() -> None:
    alone = run_public_call(restricted_wait_present=False)
    with_restricted_wait = run_public_call(restricted_wait_present=True)

    assert alone["data"] == with_restricted_wait["data"] == b"same-public-budget"
    assert alone["attempts"] == with_restricted_wait["attempts"] == 3
    assert alone["delays"] == with_restricted_wait["delays"] == EXPECTED_BACKOFFS
    assert alone["sleeps"] == with_restricted_wait["sleeps"] == EXPECTED_BACKOFFS
    assert alone["signature"] == with_restricted_wait["signature"]
    assert with_restricted_wait["restricted_advances"] == [RESTRICTED_WAIT_SECONDS]
    assert RESTRICTED_WAIT_SECONDS not in alone["delays"]
    assert RESTRICTED_WAIT_SECONDS not in with_restricted_wait["delays"]
    assert RESTRICTED_WAIT_SECONDS not in with_restricted_wait["sleeps"]


def test_low_class_cannot_read_high_class_queue_marker_from_state_or_timing() -> None:
    high_clock = FakeClock()
    high_events = ComplianceEventLog(high_clock)
    high_script = TransportScript(body=HIGH_QUEUE_PAYLOAD)
    high, _, _, _ = build_layer(
        "privileged",
        clock=high_clock,
        event_log=high_events,
        script=high_script,
        queue_marker=HIGH_QUEUE_MARKER,
    )
    high_queue = high.pool.pool
    assert high_queue is not None

    try:
        high_response = high.request("GET", "/high-privilege-queue")
        assert high_response.data == HIGH_QUEUE_PAYLOAD
        assert any(
            getattr(connection, "queue_marker", None) == HIGH_QUEUE_MARKER
            for connection in high_queue.queue
        )
        assert contains_text(high, HIGH_QUEUE_MARKER)
    finally:
        high.close()

    low_clock = FakeClock()
    low_events = ComplianceEventLog(low_clock)
    low_script = TransportScript(failures=2, body=b"low-public-data")
    low, _, _, _ = build_layer(
        "public", clock=low_clock, event_log=low_events, script=low_script
    )

    try:
        low_response = low.request("GET", "/low-retry-wait")
        assert low_response.data == b"low-public-data"
        low_queue = low.pool.pool
        assert low_queue is not None
        assert low_queue is not high_queue
        assert not contains_text(low, HIGH_QUEUE_MARKER)
        assert not contains_text(low_events, HIGH_QUEUE_MARKER)
        assert HIGH_QUEUE_MARKER not in json.dumps(low_events.as_dicts())
        assert all(
            getattr(connection, "queue_marker", None) is None
            for connection in low_queue.queue
        )
        assert low_events.retry_delays() == EXPECTED_BACKOFFS
        assert RESTRICTED_WAIT_SECONDS not in low_clock.sleeps
    finally:
        low.close()

    failing_clock = FakeClock()
    failing_events = ComplianceEventLog(failing_clock)
    failing_script = TransportScript(
        failures=3, failure_message="low-privilege generic reset"
    )
    failing, _, _, _ = build_layer(
        "public",
        clock=failing_clock,
        event_log=failing_events,
        script=failing_script,
    )
    try:
        with pytest.raises(MaxRetryError) as exc_info:
            failing.request("GET", "/low-exhausted-retry")
        observable_error = f"{exc_info.value!r}\n{exc_info.value}"
        assert HIGH_QUEUE_MARKER not in observable_error
        assert HIGH_QUEUE_PAYLOAD.decode() not in observable_error
        assert not contains_text(failing, HIGH_QUEUE_MARKER)
        assert failing_events.retry_delays() == EXPECTED_BACKOFFS
    finally:
        failing.close()


def test_budget_policy_validates_equivalent_limits() -> None:
    with pytest.raises(ValueError, match="max_attempts"):
        BudgetPolicy(max_attempts=0)
    with pytest.raises(ValueError, match="backoff_factor"):
        BudgetPolicy(backoff_factor=-0.1)
    with pytest.raises(ValueError, match="pool_wait_timeout"):
        BudgetPolicy(pool_wait_timeout=0)
    assert BudgetPolicy() == BudgetPolicy()
