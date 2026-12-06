from __future__ import annotations

from collections.abc import Sequence

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class PushPromiseMiddleware:
    """Delay server push promises until the response cache policy is known."""

    def __init__(self, app: ASGIApp, public_paths: Sequence[str] = ("/static",)) -> None:
        self.app = app
        self.public_paths = tuple(public_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or "http.response.push" not in scope.get("extensions", {}):
            await self.app(scope, receive, send)
            return

        push_promises: list[Message] = []
        response_started = False
        response_is_public = False

        async def send_with_push_policy(message: Message) -> None:
            nonlocal response_is_public, response_started

            if message["type"] == "http.response.push":
                if not response_started:
                    push_promises.append(message)
                elif not response_is_public or _is_public_path(_message_path(message), self.public_paths):
                    await send(message)
                return

            if message["type"] == "http.response.start":
                response_started = True
                headers = Headers(raw=message.get("headers", []))
                cache_control = ", ".join(headers.getlist("cache-control"))
                response_is_public = not _is_private_cache(cache_control)
                for push_promise in push_promises:
                    path = _message_path(push_promise)
                    if _is_public_path(path, self.public_paths) or not response_is_public:
                        await send(push_promise)
                push_promises.clear()

            await send(message)

        await self.app(scope, receive, send_with_push_policy)


def _is_public_path(path: str, public_paths: Sequence[str]) -> bool:
    return any(
        path == public_path.rstrip("/") or path.startswith(public_path.rstrip("/") + "/")
        for public_path in public_paths
    )


def _message_path(message: Message) -> str:
    path = message["path"]
    assert isinstance(path, str)
    return path


def _is_private_cache(cache_control: str) -> bool:
    directives = {directive.strip().lower() for directive in cache_control.split(",") if directive.strip()}
    return any(directive == "private" or directive.startswith("private=") for directive in directives)
