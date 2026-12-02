from __future__ import annotations

from collections.abc import AsyncIterator

import anyio
import pytest

from starlette.middleware.revocation import (
    REVOCATION_GUARD_SCOPE_KEY,
    RevocationGuardMiddleware,
    RevocationGuardResponder,
    RevocationNotice,
)
from starlette.responses import PlainTextResponse, StreamingResponse
from starlette.types import Message, Receive, Scope, Send


def http_scope() -> Scope:
    return {
        "type": "http",
        "method": "GET",
        "path": "/cases/download",
        "headers": [],
        "asgi": {"version": "3.0", "spec_version": "2.4"},
    }


async def unexpected_receive() -> Message:
    raise AssertionError("receive should not be called")  # pragma: no cover


@pytest.mark.anyio
async def test_revocation_before_second_chunk_audits_only_first_delivery() -> None:
    delivered: list[Message] = []
    audited: list[tuple[int, bytes]] = []
    closed_hooks: list[str] = []
    iterator_closed = False
    guard: RevocationGuardResponder | None = None
    revocation_gate = anyio.Event()
    scope = http_scope()

    async def content() -> AsyncIterator[bytes]:
        nonlocal iterator_closed, guard
        try:
            yield b"chunk-1"
            guard = scope[REVOCATION_GUARD_SCOPE_KEY]  # type: ignore[typeddict-item]
            await guard.revoked.wait()
            yield b"chunk-2"  # pragma: no cover - delivery stops before this chunk
            yield b"chunk-3"  # pragma: no cover
        finally:
            iterator_closed = True

    async def revocation_channel(scope: Scope) -> AsyncIterator[RevocationNotice]:
        await revocation_gate.wait()
        yield RevocationNotice(reason="supervisor revoked authorization")

    async def send(message: Message) -> None:
        delivered.append(message)
        if message["type"] == "http.response.body":
            # The proxy confirms the first chunk; the supervisor revokes
            # authorization before the second chunk is sent.
            revocation_gate.set()

    app = RevocationGuardMiddleware(
        StreamingResponse(content()),
        revocation_channel,
        audit=lambda position, message: audited.append((position, message["body"])),
        on_close=lambda scope: closed_hooks.append("closed"),
    )
    await app(scope, unexpected_receive, send)

    bodies = [message["body"] for message in delivered if message["type"] == "http.response.body"]
    assert bodies == [b"chunk-1"]
    assert audited == [(1, b"chunk-1")]
    assert iterator_closed
    assert closed_hooks == ["closed"]
    assert guard is not None
    assert guard.last_permitted_position == 1
    assert guard.notice is not None
    assert guard.notice.reason == "supervisor revoked authorization"


@pytest.mark.anyio
async def test_plain_response_body_is_dropped_after_revocation() -> None:
    delivered: list[Message] = []
    audited: list[tuple[int, bytes]] = []
    revocation_gate = anyio.Event()
    scope = http_scope()

    async def revocation_channel(scope: Scope) -> AsyncIterator[RevocationNotice]:
        await revocation_gate.wait()
        yield RevocationNotice(reason="revoked before body")

    async def send(message: Message) -> None:
        delivered.append(message)
        if message["type"] == "http.response.start":
            revocation_gate.set()
            guard = scope[REVOCATION_GUARD_SCOPE_KEY]  # type: ignore[typeddict-item]
            await guard.revoked.wait()

    app = RevocationGuardMiddleware(
        PlainTextResponse("case-file"),
        revocation_channel,
        audit=lambda position, message: audited.append((position, message["body"])),
    )
    await app(scope, unexpected_receive, send)

    assert [message["type"] for message in delivered] == ["http.response.start"]
    assert audited == []


@pytest.mark.anyio
async def test_send_timeout_runs_timeout_cleanup() -> None:
    timeouts: list[str] = []
    closes: list[str] = []

    async def revocation_channel(scope: Scope) -> AsyncIterator[RevocationNotice]:
        await anyio.sleep_forever()
        yield RevocationNotice()  # pragma: no cover

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body":
            await anyio.sleep_forever()

    app = RevocationGuardMiddleware(
        PlainTextResponse("slow-case-file"),
        revocation_channel,
        send_timeout=0.01,
        on_timeout=lambda scope: timeouts.append("timeout"),
        on_close=lambda scope: closes.append("close"),
    )
    await app(http_scope(), unexpected_receive, send)

    assert timeouts == ["timeout"]
    assert closes == ["close"]


@pytest.mark.anyio
async def test_disconnect_runs_disconnect_cleanup_and_stops_sending() -> None:
    delivered: list[Message] = []
    disconnects: list[str] = []

    async def revocation_channel(scope: Scope) -> AsyncIterator[RevocationNotice]:
        await anyio.sleep_forever()
        yield RevocationNotice()  # pragma: no cover

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"case-file", "more_body": False})

    async def send(message: Message) -> None:
        delivered.append(message)

    middleware = RevocationGuardMiddleware(
        app,
        revocation_channel,
        on_disconnect=lambda scope: disconnects.append("disconnect"),
    )
    await middleware(http_scope(), receive, send)

    assert disconnects == ["disconnect"]
    assert [message["type"] for message in delivered] == ["http.response.start"]


@pytest.mark.anyio
async def test_full_delivery_without_revocation() -> None:
    delivered: list[Message] = []
    audited: list[tuple[int, bytes]] = []

    async def revocation_channel(scope: Scope) -> AsyncIterator[RevocationNotice]:
        await anyio.sleep_forever()
        yield RevocationNotice()  # pragma: no cover

    async def content() -> AsyncIterator[bytes]:
        yield b"chunk-1"
        yield b"chunk-2"

    async def send(message: Message) -> None:
        delivered.append(message)

    app = RevocationGuardMiddleware(
        StreamingResponse(content()),
        revocation_channel,
        audit=lambda position, message: audited.append((position, message["body"])),
    )
    await app(http_scope(), unexpected_receive, send)

    bodies = [message["body"] for message in delivered if message["type"] == "http.response.body"]
    assert bodies == [b"chunk-1", b"chunk-2", b""]
    assert audited == [(1, b"chunk-1"), (2, b"chunk-2"), (3, b"")]
