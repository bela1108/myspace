import logging
from collections.abc import AsyncIterator
from typing import Any

import pytest

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.middleware.errors import ServerErrorMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.types import Receive, Scope, Send
from tests.types import TestClientFactory


def test_handler(
    test_client_factory: TestClientFactory,
) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("Something went wrong")

    def error_500(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Server Error"}, status_code=500)

    app = ServerErrorMiddleware(app, handler=error_500)
    client = test_client_factory(app, raise_server_exceptions=False)
    response = client.get("/")
    assert response.status_code == 500
    assert response.json() == {"detail": "Server Error"}


def test_debug_text(test_client_factory: TestClientFactory) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("Something went wrong")

    app = ServerErrorMiddleware(app, debug=True)
    client = test_client_factory(app, raise_server_exceptions=False)
    response = client.get("/")
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/plain")
    assert "RuntimeError: Something went wrong" in response.text


def test_debug_html(test_client_factory: TestClientFactory) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("Something went wrong")

    app = ServerErrorMiddleware(app, debug=True)
    client = test_client_factory(app, raise_server_exceptions=False)
    response = client.get("/", headers={"Accept": "text/html, */*"})
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/html")
    assert "RuntimeError" in response.text


def test_debug_after_response_sent(test_client_factory: TestClientFactory) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = Response(b"", status_code=204)
        await response(scope, receive, send)
        raise RuntimeError("Something went wrong")

    app = ServerErrorMiddleware(app, debug=True)
    client = test_client_factory(app)
    with pytest.raises(RuntimeError):
        client.get("/")


def test_debug_not_http(test_client_factory: TestClientFactory) -> None:
    """
    DebugMiddleware should just pass through any non-http messages as-is.
    """

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("Something went wrong")

    app = ServerErrorMiddleware(app)

    with pytest.raises(RuntimeError):
        client = test_client_factory(app)
        with client.websocket_connect("/"):
            pass  # pragma: no cover


def test_background_task(test_client_factory: TestClientFactory) -> None:
    accessed_error_handler = False

    def error_handler(request: Request, exc: Exception) -> Any:
        nonlocal accessed_error_handler
        accessed_error_handler = True

    def raise_exception() -> None:
        raise Exception("Something went wrong")

    async def endpoint(request: Request) -> Response:
        task = BackgroundTask(raise_exception)
        return Response(status_code=204, background=task)

    app = Starlette(
        routes=[Route("/", endpoint=endpoint)],
        exception_handlers={Exception: error_handler},
    )

    client = test_client_factory(app, raise_server_exceptions=False)
    response = client.get("/")
    assert response.status_code == 204
    assert accessed_error_handler


def test_nested_mount_uses_public_error_page(
    test_client_factory: TestClientFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="starlette.middleware.errors")
    inner_handler_called = False

    async def boom(request: Request) -> None:
        raise RuntimeError("SECRET failure")

    def inner_error(request: Request, exc: Exception) -> Response:
        nonlocal inner_handler_called
        inner_handler_called = True
        return PlainTextResponse("inner safe page", status_code=500)

    def public_error(request: Request, exc: Exception) -> Response:
        return PlainTextResponse("public safe page", status_code=500)

    inner_app = Starlette(
        debug=True,
        routes=[Route("/boom", boom)],
        exception_handlers={Exception: inner_error},
    )
    middle_app = Starlette(routes=[Mount("/inner", inner_app)], debug=True)
    public_app = Starlette(
        routes=[Mount("/middle", middle_app)],
        exception_handlers={Exception: public_error},
    )

    client = test_client_factory(public_app, raise_server_exceptions=False)
    response = client.get("/middle/inner/boom", headers={"X-Request-ID": "public-request"})

    assert response.status_code == 500
    assert response.text == "public safe page"
    assert "SECRET" not in response.text
    assert not inner_handler_called

    records = [record for record in caplog.records if record.name == "starlette.middleware.errors"]
    assert len(records) == 1
    assert getattr(records[0], "request_id") == "public-request"
    assert getattr(records[0], "exception_type") == "RuntimeError"
    assert "SECRET" not in caplog.text


def test_nested_mount_preserves_traceback_in_debug_mode(
    test_client_factory: TestClientFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="starlette.middleware.errors")

    async def boom(request: Request) -> None:
        raise RuntimeError("SECRET failure")

    inner_app = Starlette(debug=True, routes=[Route("/boom", boom)])
    middle_app = Starlette(routes=[Mount("/inner", inner_app)], debug=True)
    dev_app = Starlette(routes=[Mount("/middle", middle_app)], debug=True)

    client = test_client_factory(dev_app, raise_server_exceptions=False)
    response = client.get("/middle/inner/boom", headers={"X-Correlation-ID": "dev-request"})

    assert response.status_code == 500
    assert "RuntimeError" in response.text
    assert "SECRET failure" in response.text

    records = [record for record in caplog.records if record.name == "starlette.middleware.errors"]
    assert len(records) == 1
    assert getattr(records[0], "correlation_id") == "dev-request"
    assert getattr(records[0], "exception_type") == "RuntimeError"
    assert "SECRET" not in caplog.text


def test_public_boundary_does_not_use_mounted_error_handler(
    test_client_factory: TestClientFactory,
) -> None:
    mounted_handler_called = False

    async def boom(request: Request) -> None:
        raise RuntimeError("SECRET failure")

    def mounted_error(request: Request, exc: Exception) -> Response:
        nonlocal mounted_handler_called
        mounted_handler_called = True
        return PlainTextResponse(str(exc), status_code=500)

    inner_app = Starlette(
        debug=True,
        routes=[Route("/boom", boom)],
        exception_handlers={Exception: mounted_error},
    )
    public_app = Starlette(routes=[Mount("/tool", inner_app)])

    client = test_client_factory(public_app, raise_server_exceptions=False)
    response = client.get("/tool/boom")

    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert not mounted_handler_called


def test_nested_mount_stricter_inner_policy_wins(
    test_client_factory: TestClientFactory,
) -> None:
    async def boom(request: Request) -> None:
        raise RuntimeError("SECRET failure")

    def inner_error(request: Request, exc: Exception) -> Response:
        return PlainTextResponse("inner safe page", status_code=500)

    inner_app = Starlette(
        debug=False,
        routes=[Route("/boom", boom)],
        exception_handlers={Exception: inner_error},
    )
    middle_app = Starlette(routes=[Mount("/inner", inner_app)], debug=True)
    dev_app = Starlette(routes=[Mount("/middle", middle_app)], debug=True)

    client = test_client_factory(dev_app, raise_server_exceptions=False)
    response = client.get("/middle/inner/boom")

    assert response.status_code == 500
    assert response.text == "inner safe page"
    assert "Traceback" not in response.text


def test_mounted_background_task_error_is_logged_safely(
    test_client_factory: TestClientFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="starlette.middleware.errors")
    error_handler_called = False

    def raise_exception() -> None:
        raise RuntimeError("SECRET background failure")

    async def endpoint(request: Request) -> Response:
        return PlainTextResponse("response body", background=BackgroundTask(raise_exception))

    def public_error(request: Request, exc: Exception) -> Response:
        nonlocal error_handler_called
        error_handler_called = True
        return PlainTextResponse("public safe page", status_code=500)

    inner_app = Starlette(debug=True, routes=[Route("/background", endpoint)])
    public_app = Starlette(
        routes=[Mount("/tool", inner_app)],
        exception_handlers={Exception: public_error},
    )

    client = test_client_factory(public_app, raise_server_exceptions=False)
    response = client.get("/tool/background", headers={"X-Request-ID": "background-request"})

    assert response.status_code == 200
    assert response.text == "response body"
    assert error_handler_called

    records = [record for record in caplog.records if record.name == "starlette.middleware.errors"]
    assert len(records) == 1
    assert getattr(records[0], "request_id") == "background-request"
    assert getattr(records[0], "exception_type") == "RuntimeError"
    assert "SECRET" not in caplog.text


def test_mounted_error_after_first_chunk_does_not_append_error_page(
    test_client_factory: TestClientFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="starlette.middleware.errors")
    error_handler_called = False

    async def endpoint(request: Request) -> Response:
        async def body() -> AsyncIterator[bytes]:
            yield b"first chunk"
            raise RuntimeError("SECRET streaming failure")

        return StreamingResponse(body())

    def public_error(request: Request, exc: Exception) -> Response:
        nonlocal error_handler_called
        error_handler_called = True
        return PlainTextResponse("public safe page", status_code=500)

    inner_app = Starlette(debug=True, routes=[Route("/stream", endpoint)])
    public_app = Starlette(
        routes=[Mount("/tool", inner_app)],
        exception_handlers={Exception: public_error},
    )

    client = test_client_factory(public_app, raise_server_exceptions=False)
    with client.stream("GET", "/tool/stream", headers={"X-Request-ID": "stream-request"}) as response:
        assert response.status_code == 200
        chunks = list(response.iter_bytes())

    assert chunks == [b"first chunk"]
    assert error_handler_called

    records = [record for record in caplog.records if record.name == "starlette.middleware.errors"]
    assert len(records) == 1
    assert getattr(records[0], "request_id") == "stream-request"
    assert getattr(records[0], "exception_type") == "RuntimeError"
    assert "SECRET" not in caplog.text
