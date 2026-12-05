from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

import anyio
import pytest

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import StreamingResponse
from starlette.routing import Route
from starlette.send_guard import (
    SendGuard,
    SendGuardClosed,
    SendGuardRevoked,
    SendGuardState,
    guarded_send,
)
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Message, Scope

ATTACHMENT_MARKERS = [f"ATTACH-SEG-{index}".encode() for index in range(1, 6)]
PROGRESS_MARKERS = [f"PROGRESS-{step}".encode() for step in (10, 20, 30, 40)]


@dataclass
class DriveResult:
    """Events captured by :class:`ASGIDriver` and the error, if any."""

    events: list[Message]
    error: Exception | None = None

    @property
    def starts(self) -> list[Message]:
        return [message for message in self.events if message["type"] == "http.response.start"]

    def body(self) -> bytes:
        return b"".join(
            bytes(message.get("body", b"")) for message in self.events if message["type"] == "http.response.body"
        )


EventHook = Callable[[Message, list[Message]], None]


class ASGIDriver:
    """A small local ASGI driver with TestClient-equivalent event capture.

    It drives an ASGI application directly on the running event loop, records
    every ``send`` event, and exposes a synchronous hook that runs after each
    event is recorded. The hook is the precise ``between events`` point used
    to withdraw a guard's eligibility.
    """

    def __init__(self, app: ASGIApp, *, spec_version: str = "2.4") -> None:
        self.app = app
        self.spec_version = spec_version

    def build_scope(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> Scope:
        return {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": self.spec_version},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("utf-8"),
            "query_string": b"",
            "headers": headers or [(b"host", b"testserver")],
            "client": ("testclient", 50000),
            "server": ("testserver", 80),
            "root_path": "",
        }

    async def drive(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: list[tuple[bytes, bytes]] | None = None,
        on_event: EventHook | None = None,
    ) -> DriveResult:
        events: list[Message] = []
        request_delivered = False
        disconnect = anyio.Event()

        async def receive() -> Message:
            nonlocal request_delivered
            if not request_delivered:
                request_delivered = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            events.append(message)
            if on_event is not None:
                on_event(message, events)

        error: Exception | None = None
        try:
            await self.app(self.build_scope(path, method=method, headers=headers), receive, send)
        except Exception as exc:  # The driver reports boundary failures.
            error = exc
        finally:
            disconnect.set()
        return DriveResult(events=events, error=error)


@dataclass
class AttachmentLease:
    report_id: str
    guard: SendGuard
    withdrawal_reason: str | None = None


class ReportRegistry:
    """In-memory report catalog holding per-attachment revocation handles."""

    def __init__(self) -> None:
        self.leases: dict[str, AttachmentLease] = {}
        self.audit: list[str] = []
        self.generator_closes: list[str] = []

    def lease_for(self, report_id: str) -> AttachmentLease:
        lease = self.leases.get(report_id)
        if lease is None:
            lease = AttachmentLease(report_id, SendGuard(name=f"attachment:{report_id}"))
            self.leases[report_id] = lease
        return lease

    def withdraw(self, report_id: str, reason: str = "manual withdrawal") -> None:
        lease = self.lease_for(report_id)
        lease.withdrawal_reason = reason
        lease.guard.revoke(reason)
        self.audit.append(f"withdraw:{report_id}:{reason}")

    async def record_outcome(self, report_id: str, guard: SendGuard) -> None:
        # Background callback: records how the attachment boundary ended. It
        # runs after the response stream, including when revocation aborts it.
        self.audit.append(f"attachment-outcome:{report_id}:{guard.state.value}")


def build_report_app(registry: ReportRegistry) -> Starlette:
    """Public progress stream plus revocable attachment download."""

    async def progress_endpoint(request: Request) -> StreamingResponse:
        report_id = request.path_params["report_id"]

        async def progress_chunks() -> AsyncIterator[bytes]:
            for marker in PROGRESS_MARKERS:
                await anyio.sleep(0)
                yield f"{report_id}:{marker.decode()}\n".encode()

        return StreamingResponse(progress_chunks(), media_type="text/plain; charset=utf-8")

    async def attachment_endpoint(request: Request) -> StreamingResponse:
        report_id = request.path_params["report_id"]
        lease = registry.lease_for(report_id)

        async def attachment_chunks() -> AsyncIterator[bytes]:
            try:
                for marker in ATTACHMENT_MARKERS:
                    await anyio.sleep(0)
                    yield marker + b"\n"
            finally:
                # Observed when the guarded send failure unwinds the generator.
                registry.generator_closes.append(report_id)

        return StreamingResponse(
            attachment_chunks(),
            headers={"Content-Disposition": f'attachment; filename="report-{report_id}.bin"'},
            media_type="application/octet-stream",
            send_guard=lease.guard,
            background=BackgroundTask(registry.record_outcome, report_id, lease.guard),
        )

    return Starlette(
        routes=[
            Route("/reports/{report_id}/progress", progress_endpoint),
            Route("/reports/{report_id}/attachment", attachment_endpoint),
        ]
    )


def _find_exception(exc: BaseException | None, target: type[Exception]) -> Exception | None:
    if exc is None:
        return None
    if isinstance(exc, target):
        return exc
    group = getattr(exc, "exceptions", None)
    if group is not None:
        for child in group:
            found = _find_exception(child, target)
            if found is not None:
                return found
    return None


@pytest.mark.anyio
@pytest.mark.parametrize("spec_version", ["2.4", "2.0"])
async def test_withdraw_between_events_blocks_post_revocation_markers(spec_version: str) -> None:
    registry = ReportRegistry()
    app = build_report_app(registry)
    driver = ASGIDriver(app, spec_version=spec_version)
    report_id = "report-045"
    lease = registry.lease_for(report_id)

    boundary_event_count: int | None = None

    def revoke_after_second_segment(message: Message, events: list[Message]) -> None:
        nonlocal boundary_event_count
        if message["type"] == "http.response.body" and b"ATTACH-SEG-2" in message.get("body", b""):
            boundary_event_count = len(events)
            registry.withdraw(report_id)

    results: dict[str, DriveResult] = {}

    async def run_attachment() -> None:
        results["attachment"] = await driver.drive(
            f"/reports/{report_id}/attachment", on_event=revoke_after_second_segment
        )

    async def run_progress_during_withdrawal() -> None:
        results["progress-during"] = await driver.drive(f"/reports/{report_id}/progress")

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(run_attachment)
        task_group.start_soon(run_progress_during_withdrawal)

    # The public progress page keeps serving after the attachment withdrawal.
    progress_after = await driver.drive(f"/reports/{report_id}/progress")

    attachment = results["attachment"]
    progress_during = results["progress-during"]

    revoked_error = _find_exception(attachment.error, SendGuardRevoked)
    assert revoked_error is not None
    assert lease.guard.state is SendGuardState.REVOKED
    assert lease.guard.reason == "manual withdrawal"

    # The hook ran at the boundary right after SEG-2 was recorded: the event
    # log then holds start plus the SEG-1 and SEG-2 body events.
    assert boundary_event_count == 3

    # Protocol compatibility: exactly one response start, still the original
    # 200 attachment response. No replacement error page or second start.
    assert len(attachment.starts) == 1
    start_message = attachment.starts[0]
    assert start_message["status"] == 200
    headers = {key.decode().lower(): value.decode() for key, value in start_message["headers"]}
    assert headers["content-type"] == "application/octet-stream"
    assert headers["content-disposition"] == f'attachment; filename="report-{report_id}.bin"'

    delivered_body = attachment.body().decode()
    assert "ATTACH-SEG-1" in delivered_body
    assert "ATTACH-SEG-2" in delivered_body
    for marker in ATTACHMENT_MARKERS[2:]:
        assert marker.decode() not in delivered_body

    body_events = [message for message in attachment.events if message["type"] == "http.response.body"]
    assert any(b"ATTACH-SEG-2" in message.get("body", b"") for message in body_events)
    assert not any(b"ATTACH-SEG-3" in message.get("body", b"") for message in body_events)

    # Unwinding closed the attachment generator; the stream stopped producing.
    assert registry.generator_closes == [report_id]

    # The background audit callback ran with the revoked permission state.
    assert f"withdraw:{report_id}:manual withdrawal" in registry.audit
    assert f"attachment-outcome:{report_id}:revoked" in registry.audit

    # Public progress was fully produced both concurrently and afterwards.
    for progress_result in (progress_during, progress_after):
        assert progress_result.error is None
        assert len(progress_result.starts) == 1
        assert progress_result.starts[0]["status"] == 200
        progress_body = progress_result.body().decode()
        for marker in PROGRESS_MARKERS:
            assert marker.decode() in progress_body


def test_report_app_happy_path_with_testclient() -> None:
    registry = ReportRegistry()
    app = build_report_app(registry)
    client = TestClient(app)

    progress = client.get("/reports/report-tc/progress")
    assert progress.status_code == 200
    for marker in PROGRESS_MARKERS:
        assert marker.decode() in progress.text

    attachment = client.get("/reports/report-tc/attachment")
    assert attachment.status_code == 200
    assert attachment.headers["content-disposition"] == 'attachment; filename="report-report-tc.bin"'
    for marker in ATTACHMENT_MARKERS:
        assert marker.decode() in attachment.text

    lease = registry.leases["report-tc"]
    assert lease.guard.state is SendGuardState.COMPLETED
    assert "attachment-outcome:report-tc:completed" in registry.audit


@pytest.mark.anyio
async def test_send_guard_forwards_events_and_completes_on_terminal_body() -> None:
    sent: list[Message] = []

    async def inner_send(message: Message) -> None:
        sent.append(message)

    guard = SendGuard(inner_send, name="unit")
    await guard({"type": "http.response.start", "status": 200, "headers": []})
    assert guard.response_started is True
    await guard({"type": "http.response.body", "body": b"a", "more_body": True})
    assert guard.state is SendGuardState.OPEN
    await guard({"type": "http.response.body", "body": b"", "more_body": False})
    assert guard.state is SendGuardState.COMPLETED
    assert guard.terminal_sent is True
    assert len(sent) == 3

    with pytest.raises(SendGuardClosed):
        await guard({"type": "http.response.body", "body": b"late", "more_body": True})
    assert len(sent) == 3


@pytest.mark.anyio
async def test_send_guard_revoke_fails_closed_before_later_events() -> None:
    sent: list[Message] = []

    async def inner_send(message: Message) -> None:
        sent.append(message)

    transitions: list[tuple[SendGuardState, SendGuardState]] = []
    guard = SendGuard(
        inner_send,
        name="attachment",
        on_state_change=lambda _guard, previous, target: transitions.append((previous, target)),
    )

    await guard({"type": "http.response.start", "status": 200, "headers": []})
    await guard({"type": "http.response.body", "body": b"SEG-1\n", "more_body": True})
    guard.revoke("operator recalled the report")

    assert guard.state is SendGuardState.REVOKED
    assert guard.eligible is False
    assert transitions == [(SendGuardState.OPEN, SendGuardState.REVOKED)]

    with pytest.raises(SendGuardRevoked):
        await guard({"type": "http.response.body", "body": b"SEG-2\n", "more_body": True})
    with pytest.raises(SendGuardRevoked):
        await guard({"type": "http.response.start", "status": 410, "headers": []})

    body_bodies = [message["body"] for message in sent if message["type"] == "http.response.body"]
    assert body_bodies == [b"SEG-1\n"]

    # Revocation is idempotent; revoking after normal completion is rejected.
    guard.revoke()
    completed = SendGuard()
    completed.complete()
    with pytest.raises(SendGuardClosed):
        completed.revoke()


@pytest.mark.anyio
async def test_send_guard_cancel_and_receive_disconnect() -> None:
    guard = SendGuard(name="cancellable")

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    guarded_receive = guard.wrap_receive(receive)
    message = await guarded_receive()
    assert message["type"] == "http.disconnect"
    assert guard.state is SendGuardState.CANCELLED

    with pytest.raises(SendGuardClosed):
        await guard({"type": "http.response.body", "body": b"x", "more_body": True})

    # Cancellation is idempotent.
    assert guard.cancel() is SendGuardState.CANCELLED


@pytest.mark.anyio
async def test_guard_revoked_before_start_sends_nothing() -> None:
    sent: list[Message] = []

    async def inner_send(message: Message) -> None:
        sent.append(message)

    guard = SendGuard(inner_send)
    guard.revoke()
    with pytest.raises(SendGuardRevoked):
        await guard({"type": "http.response.start", "status": 200, "headers": []})
    assert sent == []


def test_guarded_send_factory_binds_transport() -> None:
    async def send(message: Message) -> None: ...

    guard = guarded_send(send, name="factory")
    assert isinstance(guard, SendGuard)
    assert guard.name == "factory"
    assert guard.is_open
