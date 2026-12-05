from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from starlette.types import Message, Receive, Send

__all__ = [
    "SendGuard",
    "SendGuardState",
    "SendGuardError",
    "SendGuardRevoked",
    "SendGuardClosed",
    "guarded_send",
]


class SendGuardState(StrEnum):
    """Lifecycle states of a guarded ASGI send boundary.

    ``OPEN`` is the only state in which events are forwarded. A guard leaves
    it exactly once, through a business withdrawal (``REVOKED``), a normal
    response completion (``COMPLETED``), or a transport cancellation
    (``CANCELLED``).
    """

    OPEN = "open"
    REVOKED = "revoked"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class SendGuardError(RuntimeError):
    """Base class for an event refused by a :class:`SendGuard`."""

    def __init__(self, guard: SendGuard, message: str) -> None:
        super().__init__(message)
        self.guard = guard

    @property
    def state(self) -> SendGuardState:
        return self.guard.state


class SendGuardRevoked(SendGuardError):
    """Raised when an event is sent after eligibility was manually withdrawn."""

    def __init__(self, guard: SendGuard) -> None:
        label = f"guard {guard.name!r}" if guard.name is not None else "send guard"
        reason = f" ({guard.reason})" if guard.reason else ""
        super().__init__(guard, f"{label} was revoked{reason}; the ASGI event was not sent.")


class SendGuardClosed(SendGuardError):
    """Raised when an event is sent after the response completed or was cancelled."""

    def __init__(self, guard: SendGuard) -> None:
        label = f"guard {guard.name!r}" if guard.name is not None else "send guard"
        super().__init__(
            guard,
            f"{label} is closed in state {guard.state.value!r}; the ASGI event was not sent.",
        )


StateChangeListener = Callable[["SendGuard", SendGuardState, SendGuardState], None]


class SendGuard:
    """Optional eligibility guard for an ASGI event-sending boundary.

    Wrap the server-provided ``send`` callable with a guard (or pass the guard
    itself as ``send``) and every ASGI event is checked against a one-way
    eligibility state machine. The guard fails closed: once the boundary is
    revoked, completed, or cancelled, later events never reach the wrapped
    transport, which keeps a partially sent response protocol-valid instead of
    rewriting its already-sent body into an error page.

    The three lifecycle permissions are tied together here:

    * Response completion — the terminal ``http.response.body`` (or final
      ``http.response.trailers``) transitions the guard to ``COMPLETED`` after
      the event has been forwarded. No further event may cross the boundary.
    * Cancellation — call :meth:`cancel` on client disconnect or task
      cancellation, or wrap ``receive`` with :meth:`wrap_receive` so an
      ``http.disconnect`` event transitions the guard to ``CANCELLED``.
    * Background callbacks — callbacks attached to the response run after the
      boundary reaches its final state. They may read :attr:`state` for audit
      or cleanup, but any event they send through the same guard is still
      gated by the same rules.

    ``revoke`` is the business-level withdrawal (for example a report
    attachment recalled by an operator while the download is in progress).
    It is distinct from transport cancellation and from normal completion.
    """

    def __init__(
        self,
        send: Send | None = None,
        *,
        name: str | None = None,
        on_state_change: StateChangeListener | None = None,
    ) -> None:
        self._send = send
        self._name = name
        self._on_state_change = on_state_change
        self._state = SendGuardState.OPEN
        self._reason: str | None = None
        self._response_started = False
        self._terminal_sent = False

    @property
    def name(self) -> str | None:
        """Optional human-readable label used in error messages."""
        return self._name

    @property
    def state(self) -> SendGuardState:
        """Current boundary lifecycle state."""
        return self._state

    @property
    def reason(self) -> str | None:
        """Reason recorded by the last explicit state transition, if any."""
        return self._reason

    @property
    def response_started(self) -> bool:
        """Whether an ``http.response.start`` event has crossed the boundary."""
        return self._response_started

    @property
    def terminal_sent(self) -> bool:
        """Whether the terminal response event has crossed the boundary."""
        return self._terminal_sent

    @property
    def is_open(self) -> bool:
        """Whether send eligibility is currently granted."""
        return self._state is SendGuardState.OPEN

    @property
    def eligible(self) -> bool:
        """Alias for :attr:`is_open`."""
        return self.is_open

    @property
    def is_revoked(self) -> bool:
        return self._state is SendGuardState.REVOKED

    @property
    def is_completed(self) -> bool:
        return self._state is SendGuardState.COMPLETED

    @property
    def is_cancelled(self) -> bool:
        return self._state is SendGuardState.CANCELLED

    def bind(self, send: Send) -> Send:
        """Attach (or replace) the wrapped transport ``send`` callable.

        Returns the guard itself, which is an ASGI ``Send`` callable.
        """
        self._send = send
        return self

    def revoke(self, reason: str | None = None) -> SendGuardState:
        """Withdraw send eligibility (manual/business revocation).

        Revoking an already revoked guard is idempotent. Revoking a guard
        whose response already completed or was cancelled raises
        :class:`SendGuardClosed`, because a finished transfer cannot be
        withdrawn at the event boundary.
        """
        return self._transition(SendGuardState.REVOKED, reason)

    def cancel(self, reason: str | None = None) -> SendGuardState:
        """Mark the boundary cancelled because the client disconnected or the
        serving task was cancelled.

        Cancelling an already cancelled guard is idempotent. Cancelling a
        completed guard raises :class:`SendGuardClosed`; normal completion
        takes precedence over a late cancellation signal.
        """
        return self._transition(SendGuardState.CANCELLED, reason)

    def complete(self, reason: str | None = None) -> SendGuardState:
        """Mark the response completed normally without sending an event.

        The guarded send path calls this automatically after the terminal
        event is forwarded. It is provided for drivers and custom transports
        that drive the lifecycle manually.
        """
        return self._transition(SendGuardState.COMPLETED, reason)

    def wrap_receive(self, receive: Receive) -> Receive:
        """Wrap an ASGI ``receive`` callable so ``http.disconnect`` cancels
        the guard.

        The wrapped callable returns every message unchanged; only the guard
        state is updated when a disconnect is observed while the guard is open.
        """

        async def guarded_receive() -> Message:
            message = await receive()
            if message.get("type") == "http.disconnect" and self._state is SendGuardState.OPEN:
                self._transition(SendGuardState.CANCELLED, "client disconnected")
            return message

        return guarded_receive

    async def __call__(self, message: Message) -> None:
        """Gate and forward one ASGI event at the sending boundary."""
        if self._state is SendGuardState.REVOKED:
            raise SendGuardRevoked(self)
        if self._state is not SendGuardState.OPEN:
            raise SendGuardClosed(self)

        message_type = message.get("type")

        if message_type == "http.response.start":
            self._response_started = True

        terminal = False
        if message_type == "http.response.body" and not message.get("more_body", False):
            terminal = True
        elif message_type == "http.response.trailers" and not message.get("more_trailers", False):
            terminal = True

        if self._send is not None:
            await self._send(message)

        if terminal:
            self._terminal_sent = True
            self._transition(SendGuardState.COMPLETED)

    def _transition(self, target: SendGuardState, reason: str | None = None) -> SendGuardState:
        current = self._state
        if current is target:
            return current

        if current is SendGuardState.COMPLETED or current is SendGuardState.CANCELLED:
            raise SendGuardClosed(self)

        if current is SendGuardState.REVOKED and target is not SendGuardState.CANCELLED:
            raise SendGuardRevoked(self)

        previous = current
        self._state = target
        if reason is not None:
            self._reason = reason
        if self._on_state_change is not None:
            self._on_state_change(self, previous, target)
        return target


def guarded_send(
    send: Send,
    *,
    name: str | None = None,
    on_state_change: StateChangeListener | None = None,
) -> SendGuard:
    """Create a :class:`SendGuard` already bound to ``send``."""
    return SendGuard(send, name=name, on_state_change=on_state_change)
