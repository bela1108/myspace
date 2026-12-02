from __future__ import annotations

from typing import Any

import anyio
import pytest

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException
from starlette.middleware.audit import (
    AuditStage,
    RequestAuditMiddleware,
    RequestAuditRecorder,
)
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send


def _scope(path: str = "/", method: str = "GET") -> Scope:
    return {"type": "http", "method": method, "path": path, "headers": []}


async def _request_receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


@pytest.mark.anyio
async def test_records_confirmed_response_bytes() -> None:
    records = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * 40, "more_body": False})

    async def send(message: Message) -> None:
        pass

    middleware = RequestAuditMiddleware(app, callback=records.append)
    await middleware(_scope("/ok"), _request_receive, send)

    assert records == [
        {
            "status_code": 200,
            "bytes_sent": 40,
            "stage": "success",
            "failures": [],
        }
    ]
    record = records[0]
    assert record.status == 200
    assert record.delivered_bytes == 40
    assert record.stage == AuditStage.COMPLETE
    assert record.context["method"] == "GET"
    assert record.context["path"] == "/ok"


@pytest.mark.anyio
async def test_successful_bytes_survive_a_failed_send() -> None:
    records = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * 40, "more_body": True})
        await send({"type": "http.response.body", "body": b"y" * 7, "more_body": False})

    async def send(message: Message) -> None:
        if message.get("body") == b"y" * 7:
            raise OSError("client left")

    middleware = RequestAuditMiddleware(app, callback=records.append)
    with pytest.raises(OSError, match="client left"):
        await middleware(_scope("/partial"), _request_receive, send)

    record = records[0]
    assert record.bytes_sent == 40
    assert record.stage == "send"
    assert record.stage == "client_disconnect"
    assert record.client_disconnected is True
    assert len(record.failures) == 1
    failure = record.failures[0]
    assert failure["stage"] == "send"
    assert failure["bytes"] == 7
    assert failure["error_type"] == "OSError"
    assert failure["error_message"] == "client left"


@pytest.mark.anyio
async def test_receive_disconnect_ends_the_request_without_counting_unfinished_send() -> None:
    records = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * 40, "more_body": True})
        assert (await receive())["type"] == "http.disconnect"
        await send({"type": "http.response.body", "body": b"z" * 5, "more_body": False})

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if message.get("body") == b"z" * 5:
            raise OSError("already disconnected")

    middleware = RequestAuditMiddleware(app, callback=records.append)
    with pytest.raises(OSError):
        await middleware(_scope("/disconnect"), receive, send)

    record = records[0]
    assert record.bytes_sent == 40
    assert record.client_disconnected is True
    assert record.failed_sends == [{"stage": "send", "bytes": 5}]


def test_streaming_client_disconnect_keeps_only_confirmed_bytes() -> None:
    records = []

    async def stream() -> Any:
        yield b"x" * 40
        await anyio.sleep(10)
        yield b"y" * 7

    async def endpoint(request: Request) -> Response:
        return StreamingResponse(stream())

    app = RequestAuditMiddleware(Starlette(routes=[Route("/", endpoint)]), callback=records.append)
    with TestClient(app) as client:
        with client.stream("GET", "/") as response:
            assert next(response.iter_bytes()) == b"x" * 40

    record = records[0]
    assert record.bytes_sent == 40
    assert record.client_disconnected is True
    assert record.stage == AuditStage.CLIENT_DISCONNECT
    assert record.failures == []


@pytest.mark.anyio
async def test_background_failure_is_reported_at_background_stage() -> None:
    records = []

    async def background() -> None:
        raise RuntimeError("background failed")

    async def endpoint(request: Request) -> Response:
        return PlainTextResponse("ok", background=BackgroundTask(background))

    app = Starlette(routes=[Route("/", endpoint)])
    middleware = RequestAuditMiddleware(app, callback=records.append)

    async def send(message: Message) -> None:
        pass

    with pytest.raises(RuntimeError, match="background failed"):
        await middleware(_scope(), _request_receive, send)

    record = records[0]
    assert record.bytes_sent == 2
    assert record.stage == AuditStage.BACKGROUND
    assert record.failed_background_tasks == [{"stage": "background", "bytes": 0, "error_message": "background failed"}]
    assert record.failed_sends == []


@pytest.mark.anyio
async def test_error_response_is_recorded_as_an_error_stage() -> None:
    records = []

    async def endpoint(request: Request) -> Response:
        raise HTTPException(status_code=404, detail="missing")

    app = Starlette(routes=[Route("/missing", endpoint)])
    middleware = RequestAuditMiddleware(app, callback=records.append)

    async def send(message: Message) -> None:
        pass

    await middleware(_scope("/missing"), _request_receive, send)

    record = records[0]
    assert record.status_code == 404
    assert record.bytes_sent == len(b"missing")
    assert record.stage == AuditStage.ERROR_RESPONSE


@pytest.mark.anyio
async def test_unhandled_error_page_is_counted_before_reporting() -> None:
    records = []

    async def endpoint(request: Request) -> Response:
        raise RuntimeError("unhandled")

    app = Starlette(routes=[Route("/", endpoint)])
    middleware = RequestAuditMiddleware(app, callback=records.append)

    async def send(message: Message) -> None:
        pass

    with pytest.raises(RuntimeError, match="unhandled"):
        await middleware(_scope(), _request_receive, send)

    record = records[0]
    assert record.status_code == 500
    assert record.bytes_sent == len(b"Internal Server Error")
    assert record.stage == AuditStage.ERROR_RESPONSE


@pytest.mark.anyio
async def test_report_is_sealed_once_when_exceptions_keep_following() -> None:
    records = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"1234", "more_body": False})
        raise RuntimeError("after response")

    async def send(message: Message) -> None:
        pass

    recorder = RequestAuditRecorder(app, callback=records.append, scope=_scope())
    with pytest.raises(RuntimeError, match="after response"):
        await recorder(_scope(), _request_receive, send)
    await recorder.seal(RuntimeError("another exception"))

    assert len(records) == 1
    assert records[0].stage == AuditStage.BACKGROUND


@pytest.mark.anyio
async def test_callback_exception_preserves_the_original_application_failure() -> None:
    callback_calls = 0

    def callback(record: Any) -> None:
        nonlocal callback_calls
        callback_calls += 1
        raise ValueError("callback failed")

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("application failed")

    middleware = RequestAuditMiddleware(app, callback=callback)

    async def send(message: Message) -> None:
        pass

    with pytest.raises(RuntimeError, match="application failed"):
        await middleware(_scope(), _request_receive, send)
    assert callback_calls == 1


@pytest.mark.anyio
async def test_callback_exception_on_success_keeps_original_response_semantics() -> None:
    sent: list[Message] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def callback(record: Any) -> None:
        raise ValueError("callback failed")

    middleware = RequestAuditMiddleware(app, callback=callback)

    async def send(message: Message) -> None:
        sent.append(message)

    with pytest.raises(ValueError, match="callback failed"):
        await middleware(_scope(), _request_receive, send)

    assert sent[0]["status"] == 204
    assert sent[1]["body"] == b""


@pytest.mark.anyio
async def test_context_is_bounded_and_does_not_include_query_or_headers() -> None:
    records = []
    scope = _scope("/" + "a" * 300)
    scope["headers"] = [(b"authorization", b"secret")]
    scope["query_string"] = b"token=secret"

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    middleware = RequestAuditMiddleware(app, callback=records.append, max_context_length=16)

    async def send(message: Message) -> None:
        pass

    await middleware(scope, _request_receive, send)
    record = records[0]
    assert len(record.context["path"]) == 16
    assert "query_string" not in record.context
    assert "headers" not in record.context
    assert "secret" not in str(record.context)


@pytest.mark.anyio
async def test_async_callback_is_supported() -> None:
    records = []

    async def callback(record: Any) -> None:
        records.append(record)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    middleware = RequestAuditMiddleware(app, callback=callback)

    async def send(message: Message) -> None:
        pass

    await middleware(_scope(), _request_receive, send)
    assert records[0].bytes_sent == 2
