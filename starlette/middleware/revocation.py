from __future__ import annotations

import inspect
from collections.abc import AsyncIterable, Callable
from typing import Any

import anyio

from starlette.types import ASGIApp, Message, Receive, Scope, Send

REVOCATION_GUARD_SCOPE_KEY = "starlette.revocation_guard"

RevocationChannel = Callable[[Scope], AsyncIterable["RevocationNotice"]]
AuditHook = Callable[[int, Message], Any]
CleanupHook = Callable[[Scope], Any]


class RevocationNotice:
    """A single notice emitted by the business-provided revocation channel."""

    def __init__(self, reason: str = "") -> None:
        self.reason = reason

    def __repr__(self) -> str:
        return f"RevocationNotice(reason={self.reason!r})"


class _RevocationStopped(Exception):
    pass


class RevocationGuardMiddleware:
    """Stop response delivery once the business revokes authorization mid-stream.

    Every outgoing ``http.response.body`` message is raced against the
    revocation channel. Chunks whose proxy confirmation (a completed ``send``)
    arrives first are recorded as the last permitted send position and reported
    to the audit hook. Once a revocation notice arrives first, no further
    messages are forwarded and the response iterator is unwound and closed.
    """

    def __init__(
        self,
        app: ASGIApp,
        revocation_channel: RevocationChannel,
        *,
        audit: AuditHook | None = None,
        send_timeout: float | None = None,
        on_disconnect: CleanupHook | None = None,
        on_timeout: CleanupHook | None = None,
        on_close: CleanupHook | None = None,
    ) -> None:
        self.app = app
        self.revocation_channel = revocation_channel
        self.audit = audit
        self.send_timeout = send_timeout
        self.on_disconnect = on_disconnect
        self.on_timeout = on_timeout
        self.on_close = on_close

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        responder = RevocationGuardResponder(
            self.app,
            self.revocation_channel,
            audit=self.audit,
            send_timeout=self.send_timeout,
            on_disconnect=self.on_disconnect,
            on_timeout=self.on_timeout,
            on_close=self.on_close,
        )
        await responder(scope, receive, send)


class RevocationGuardResponder:
    def __init__(
        self,
        app: ASGIApp,
        revocation_channel: RevocationChannel,
        *,
        audit: AuditHook | None,
        send_timeout: float | None,
        on_disconnect: CleanupHook | None,
        on_timeout: CleanupHook | None,
        on_close: CleanupHook | None,
    ) -> None:
        self.app = app
        self.revocation_channel = revocation_channel
        self.audit = audit
        self.send_timeout = send_timeout
        self.on_disconnect = on_disconnect
        self.on_timeout = on_timeout
        self.on_close = on_close
        self.response_started = False
        self.last_permitted_position = 0
        self.notice: RevocationNotice | None = None
        self._scope: Scope | None = None
        self._receive: Receive | None = None
        self._send: Send | None = None
        self._revoked: anyio.Event | None = None
        self._disconnect_handled = False
        self._timeout_handled = False
        self._close_handled = False

    @property
    def scope(self) -> Scope:
        assert self._scope is not None
        return self._scope

    @property
    def receive(self) -> Receive:
        assert self._receive is not None
        return self._receive

    @property
    def send(self) -> Send:
        assert self._send is not None
        return self._send

    @property
    def revoked(self) -> anyio.Event:
        assert self._revoked is not None
        return self._revoked

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        self._scope = scope
        self._receive = receive
        self._send = send
        self._revoked = anyio.Event()
        scope[REVOCATION_GUARD_SCOPE_KEY] = self
        try:
            async with anyio.create_task_group() as task_group:
                task_group.start_soon(self._watch_revocations)
                try:
                    await self.app(scope, self.receive_guarded, self.send_guarded)
                except _RevocationStopped:
                    pass
                finally:
                    task_group.cancel_scope.cancel()
        finally:
            await self.cleanup_on_close()
            scope.pop(REVOCATION_GUARD_SCOPE_KEY, None)

    async def _watch_revocations(self) -> None:
        notices = self.revocation_channel(self.scope)
        try:
            async for notice in notices:
                self.notice = notice
                self.revoked.set()
                return
        finally:
            aclose = getattr(notices, "aclose", None)
            if aclose is not None:
                with anyio.CancelScope(shield=True):
                    await aclose()

    async def receive_guarded(self) -> Message:
        message = await self.receive()
        if message["type"] == "http.disconnect":
            await self.cleanup_on_disconnect()
        return message

    async def send_guarded(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.response_started = True
            await self.send(message)
            return
        if message["type"] != "http.response.body":
            await self.send(message)
            return
        if self.revoked.is_set():
            raise _RevocationStopped
        if not await self._confirm_delivery(message):
            raise _RevocationStopped
        self.last_permitted_position += 1
        await self._run_hook(self.audit, self.last_permitted_position, message)

    async def _confirm_delivery(self, message: Message) -> bool:
        confirmed = False

        async def do_send() -> None:
            nonlocal confirmed
            await self.send(message)
            confirmed = True

        async def watch_revoked() -> None:
            await self.revoked.wait()

        try:
            with anyio.fail_after(self.send_timeout):
                async with anyio.create_task_group() as task_group:

                    async def first_wins(func: Callable[[], Any]) -> None:
                        await func()
                        task_group.cancel_scope.cancel()

                    task_group.start_soon(first_wins, do_send)
                    task_group.start_soon(first_wins, watch_revoked)
        except TimeoutError:
            await self.cleanup_on_timeout()
            return False
        return confirmed

    async def cleanup_on_disconnect(self) -> None:
        if self._disconnect_handled:
            return
        self._disconnect_handled = True
        self.revoked.set()
        await self._run_hook(self.on_disconnect, self.scope)

    async def cleanup_on_timeout(self) -> None:
        if self._timeout_handled:
            return
        self._timeout_handled = True
        self.revoked.set()
        await self._run_hook(self.on_timeout, self.scope)

    async def cleanup_on_close(self) -> None:
        if self._close_handled:
            return
        self._close_handled = True
        await self._run_hook(self.on_close, self.scope)

    @staticmethod
    async def _run_hook(hook: Callable[..., Any] | None, *args: Any) -> None:
        if hook is None:
            return
        result = hook(*args)
        if inspect.isawaitable(result):
            await result
