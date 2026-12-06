from __future__ import annotations

import pytest

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware.push import PushPromiseMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send


def make_scope(*, push_enabled: bool = True) -> Scope:
    extensions = {"http.response.push": {}} if push_enabled else {}
    return {
        "type": "http",
        "method": "GET",
        "path": "/",
        "raw_path": b"/",
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": [],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
        "extensions": extensions,
        "state": {},
    }


async def run_app(app: ASGIApp, scope: Scope) -> list[Message]:
    messages: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        messages.append(message)

    await app(scope, receive, send)
    return messages


def push_paths(messages: list[Message]) -> list[str]:
    return [message["path"] for message in messages if message["type"] == "http.response.push"]


@pytest.mark.anyio
async def test_private_homepage_can_push_public_stylesheet() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/static/style.css")
        response = PlainTextResponse("homepage", headers={"Cache-Control": "private, max-age=0"})
        await response(scope, receive, send)

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == ["/static/style.css"]
    assert [message["type"] for message in messages] == [
        "http.response.push",
        "http.response.start",
        "http.response.body",
    ]


@pytest.mark.anyio
async def test_public_response_does_not_push_internal_path() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/internal-document")
        await request.send_push_promise("/static/error.css")
        response = PlainTextResponse(
            "error",
            status_code=500,
            headers={"Cache-Control": "public, max-age=60"},
        )
        await response(scope, receive, send)

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == ["/static/error.css"]
    assert all("/preview/internal-document" not in str(message) for message in messages)


@pytest.mark.anyio
async def test_private_response_can_push_preview_path() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/internal-document")
        response = PlainTextResponse("homepage", headers={"Cache-Control": "private"})
        await response(scope, receive, send)

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == ["/preview/internal-document"]


@pytest.mark.anyio
async def test_response_without_cache_control_treats_internal_path_as_public_response() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/internal-document")
        response = PlainTextResponse("homepage")
        await response(scope, receive, send)

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == []


@pytest.mark.anyio
async def test_configured_public_paths_are_allowed_for_public_responses() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/assets/style.css")
        response = PlainTextResponse("homepage", headers={"Cache-Control": "public"})
        await response(scope, receive, send)

    middleware = PushPromiseMiddleware(app, public_paths=["/static", "/assets"])
    messages = await run_app(middleware, make_scope())

    assert push_paths(messages) == ["/assets/style.css"]


@pytest.mark.anyio
async def test_private_cache_control_in_repeated_header_controls_push_permission() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/internal-document")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"cache-control", b"public"),
                    (b"cache-control", b"private"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"homepage"})

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == ["/preview/internal-document"]


@pytest.mark.anyio
async def test_push_after_response_start_uses_same_cache_policy() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"cache-control", b"public")],
            }
        )
        await request.send_push_promise("/preview/internal-document")
        await request.send_push_promise("/static/style.css")
        await send({"type": "http.response.body", "body": b"homepage"})

    messages = await run_app(PushPromiseMiddleware(app), make_scope())

    assert push_paths(messages) == ["/static/style.css"]


@pytest.mark.anyio
async def test_mounted_app_uses_final_response_cache_headers() -> None:
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/internal-document")
        response = PlainTextResponse("mounted", headers={"Cache-Control": "public"})
        await response(scope, receive, send)

    app = PushPromiseMiddleware(Starlette(routes=[Mount("/mount", app=mounted_app)]))
    scope = make_scope()
    scope["path"] = "/mount/page"
    scope["raw_path"] = b"/mount/page"
    scope["app"] = app

    messages = await run_app(app, scope)

    assert push_paths(messages) == []


@pytest.mark.anyio
async def test_subapplication_cache_header_override_controls_push_permission() -> None:
    async def endpoint(request: Request) -> Response:
        await request.send_push_promise("/preview/internal-document")
        return PlainTextResponse("override", headers={"Cache-Control": "public"})

    async def override_headers(scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [
                    (name, value)
                    for name, value in message["headers"]
                    if name != b"cache-control"
                ]
                message["headers"].append((b"cache-control", b"private"))
            await send(message)

        await endpoint_app(scope, receive, send_with_headers)

    endpoint_app = Starlette(routes=[Route("/", endpoint)])
    app = PushPromiseMiddleware(override_headers)

    messages = await run_app(app, make_scope())

    assert push_paths(messages) == ["/preview/internal-document"]


@pytest.mark.anyio
async def test_public_error_page_replaces_private_homepage_push_policy() -> None:
    async def homepage(request: Request) -> Response:
        await request.send_push_promise("/preview/internal-document")
        raise HTTPException(status_code=500)

    async def handle_error(request: Request, exc: Exception) -> Response:
        return PlainTextResponse(
            "public error",
            status_code=500,
            headers={"Cache-Control": "public"},
        )

    app = PushPromiseMiddleware(
        Starlette(
            routes=[Route("/", homepage)],
            exception_handlers={500: handle_error},
        )
    )
    scope = make_scope()
    scope["app"] = app

    messages = await run_app(app, scope)

    assert push_paths(messages) == []
    assert all("/preview/internal-document" not in str(message) for message in messages)


@pytest.mark.anyio
async def test_without_push_extension_delivers_main_document() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/static/style.css")
        response = PlainTextResponse("homepage")
        await response(scope, receive, send)

    messages = await run_app(PushPromiseMiddleware(app), make_scope(push_enabled=False))

    assert push_paths(messages) == []
    assert [message["type"] for message in messages] == ["http.response.start", "http.response.body"]


@pytest.mark.anyio
async def test_buffered_push_promises_remain_scoped_to_request() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        await request.send_push_promise("/preview/first-document")
        response = PlainTextResponse("first", headers={"Cache-Control": "public"})
        await response(scope, receive, send)

    middleware = PushPromiseMiddleware(app)
    first_scope = make_scope()
    second_scope = make_scope()

    first_messages = await run_app(middleware, first_scope)
    second_messages = await run_app(middleware, second_scope)

    assert push_paths(first_messages) == []
    assert push_paths(second_messages) == []
    assert "starlette.push_promises" not in first_scope
    assert "starlette.push_promises" not in second_scope


@pytest.mark.anyio
async def test_non_http_scope_passes_through() -> None:
    received_scope: Scope | None = None

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal received_scope
        received_scope = scope

    scope: Scope = {"type": "websocket", "extensions": {"http.response.push": {}}}
    middleware = PushPromiseMiddleware(app)

    async def receive() -> Message:
        raise AssertionError("receive should not be called")  # pragma: no cover

    async def send(message: Message) -> None:
        raise AssertionError("send should not be called")  # pragma: no cover

    await middleware(scope, receive, send)

    assert received_scope is scope
