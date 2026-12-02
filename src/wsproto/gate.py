"""
wsproto/gate
~~~~~~~~~~~~~

Optional authorization gate for complete inbound data messages.

The gate sits at the event-delivery layer.  Frame parsing, extension
processing, and UTF-8 validation have already happened before a payload is
offered to a :class:`MessageGate`; the gate only decides whether a complete
message may be yielded to the application.
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from .events import Message


_MISSING = object()

_GENERATION_NAMES = frozenset(
    {
        "generation",
        "gen",
        "g",
        "generation_id",
        "generation_number",
        "permission_generation",
        "permission_epoch",
        "auth_generation",
        "authorization_generation",
        "epoch",
        "revision",
        "version",
        "permission",
        "authorization",
        "grant",
        "token",
        "perm",
        "auth",
    },
)

_MESSAGE_NAMES = frozenset(
    {"message", "event", "msg", "m", "data", "payload", "text", "body"},
)

_GATE_NAMES = frozenset({"gate", "message_gate", "permission_gate"})

_CONNECTION_NAMES = frozenset({"connection", "conn", "ws"})


def _coerce_decider(decider: Any) -> Callable[..., Any] | None:
    if decider is None:
        return None
    if callable(decider):
        return decider
    for attribute in ("decide", "authorize", "is_authorized", "allowed", "check"):
        method = getattr(decider, attribute, None)
        if callable(method):
            return method
    msg = "decider must be callable or expose a decide()/authorize() method"
    raise TypeError(msg)


def _pop_first(aliases: dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in aliases:
            return aliases.pop(name)
    return _MISSING


class MessageGate:
    """
    Optional gate for complete inbound business data messages.

    The caller supplies a *permission generation* and, optionally, a
    *decider*.  A data message is buffered at the event-delivery layer until
    its final frame arrives.  It is yielded only if the generation at the end
    of the message still matches the generation captured when the message
    started and the decider (if any) approves the complete message.  Thus a
    revocation that happens between the first and last fragment discards the
    whole message, including fragments that had already been accumulated.

    Control frames (ping, pong, and close) are not gated.  They follow the
    normal event path and are yielded even while a data message is pending.

    The gate never changes the protocol state and never sends a close frame.
    If an application wants to terminate a connection after a rejected or
    revoked message, it remains responsible for sending
    :class:`~wsproto.events.CloseConnection`; the peer remains responsible for
    answering a received close event as usual.

    Fields:

    .. attribute:: generation

       The caller's current permission generation.  Assign a new value (or
       call :meth:`revoke`) when permission is revoked.  Values are compared
       with ``==``.

    .. attribute:: decider

       A callable deciding whether the complete message is allowed under the
       final generation.  One-argument callables receive the complete
       :class:`~wsproto.events.Message` event.  Two-argument callables may
       receive ``(generation, message)`` or ``(message, generation)``; the
       parameter names are used to determine the order.  A callable may also
       use the parameter names ``data``/``payload`` to receive the message's
       payload directly.  ``None`` means the generation check alone decides.
    """

    generation: Any
    decider: Callable[..., Any] | None

    def __init__(
        self,
        generation: Any = _MISSING,
        decider: Any = None,
        **aliases: Any,
    ) -> None:
        if isinstance(generation, MessageGate) and decider is None and not aliases:
            self.generation = generation.generation
            self.decider = generation.decider
            return

        if generation is _MISSING:
            generation = _pop_first(
                aliases,
                "permission_generation",
                "permission_epoch",
                "auth_generation",
                "authorization_generation",
                "generation_id",
                "generation_number",
                "epoch",
                "revision",
                "version",
                "token",
                "permission",
                "gen",
                "perm",
                "auth",
            )
        if generation is _MISSING:
            generation = 0

        if decider is None:
            decider = _pop_first(
                aliases,
                "adjudicator",
                "authorizer",
                "is_authorized",
                "permission_decider",
                "decide",
                "authorize",
                "check",
                "allowed",
                "policy",
                "callback",
            )

        if aliases:
            unexpected = next(iter(aliases))
            msg = f"unexpected MessageGate argument {unexpected!r}"
            raise TypeError(msg)

        self.generation = generation
        self.decider = _coerce_decider(decider if decider is not _MISSING else None)

    def current_generation(self) -> Any:
        """Return the generation that will be used for the final decision."""
        generation = self.generation
        if callable(generation) and not isinstance(generation, type):
            try:
                return generation()
            except TypeError:
                return generation
        return generation

    @property
    def permission_generation(self) -> Any:
        """Alias for :attr:`generation`."""
        return self.generation

    @permission_generation.setter
    def permission_generation(self, value: Any) -> None:
        self.generation = value

    @property
    def permission_epoch(self) -> Any:
        """Alias for :attr:`generation`."""
        return self.generation

    @permission_epoch.setter
    def permission_epoch(self, value: Any) -> None:
        self.generation = value

    @property
    def epoch(self) -> Any:
        """Alias for :attr:`generation`."""
        return self.generation

    @epoch.setter
    def epoch(self, value: Any) -> None:
        self.generation = value

    @property
    def adjudicator(self) -> Callable[..., Any] | None:
        """Alias for :attr:`decider`."""
        return self.decider

    @adjudicator.setter
    def adjudicator(self, value: Any) -> None:
        self.decider = _coerce_decider(value)

    @property
    def authorizer(self) -> Callable[..., Any] | None:
        """Alias for :attr:`decider`."""
        return self.decider

    @authorizer.setter
    def authorizer(self, value: Any) -> None:
        self.decider = _coerce_decider(value)

    def set_generation(self, generation: Any) -> None:
        """Replace the current permission generation."""
        self.generation = generation

    def revoke(self, generation: Any = _MISSING) -> None:
        """Invalidate messages that started under the current generation.

        If *generation* is supplied it becomes the new generation.  Otherwise
        an integer generation is incremented, and any other value is replaced
        with a fresh opaque token.
        """
        if generation is not _MISSING:
            self.generation = generation
        elif isinstance(self.generation, int) and not isinstance(self.generation, bool):
            self.generation += 1
        else:
            self.generation = object()

    invalidate = revoke
    advance = revoke

    def evaluate(
        self,
        start_generation: Any,
        message: Message[Any],
        connection: Any = None,
    ) -> bool:
        """Return whether a complete message may be delivered."""
        final_generation = self.current_generation()
        if not _same_generation(start_generation, final_generation):
            return False
        decider = _coerce_decider(self.decider)
        if decider is None:
            return True
        return bool(_invoke_decider(decider, final_generation, message, self, connection))

    def __repr__(self) -> str:
        return f"MessageGate(generation={self.generation!r}, decider={self.decider!r})"

    is_authorized = evaluate
    authorize = evaluate
    allow = evaluate
    check = evaluate


def _same_generation(left: Any, right: Any) -> bool:
    try:
        return bool(left == right)
    except Exception:  # noqa: BLE001 - comparisons may be arbitrary user objects
        return left is right


def _invoke_decider(
    decider: Callable[..., Any],
    generation: Any,
    message: Message[Any],
    gate: MessageGate,
    connection: Any,
) -> Any:
    try:
        signature = inspect.signature(decider)
    except (TypeError, ValueError):
        return decider(message)

    parameters = list(signature.parameters.values())
    positional = [
        parameter
        for parameter in parameters
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        parameter.kind is inspect.Parameter.VAR_POSITIONAL for parameter in parameters
    )
    keyword_only = [
        parameter
        for parameter in parameters
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY
    ]

    if not positional:
        if has_varargs:
            return decider(generation, message)
        if keyword_only:
            keywords = _decider_keywords(keyword_only, generation, message, gate, connection)
            if keywords is not None:
                return decider(**keywords)
        return decider()

    arguments: list[Any] = []
    known = True
    for parameter in positional:
        name = parameter.name
        if name in _GENERATION_NAMES:
            arguments.append(generation)
        elif name in _MESSAGE_NAMES:
            arguments.append(message.data if name in {"data", "payload", "text", "body"} else message)
        elif name in _GATE_NAMES:
            arguments.append(gate)
        elif name in _CONNECTION_NAMES:
            arguments.append(connection)
        else:
            known = False
            break

    if known:
        if keyword_only:
            keywords = _decider_keywords(keyword_only, generation, message, gate, connection)
            if keywords is None:
                return decider(*arguments)
            return decider(*arguments, **keywords)
        return decider(*arguments)

    if len(positional) == 1:
        return decider(message)
    if len(positional) == 2:
        return decider(generation, message)
    return decider(generation, message, gate)


def _decider_keywords(
    parameters: list[inspect.Parameter],
    generation: Any,
    message: Message[Any],
    gate: MessageGate,
    connection: Any,
) -> dict[str, Any] | None:
    keywords: dict[str, Any] = {}
    for parameter in parameters:
        name = parameter.name
        if name in _GENERATION_NAMES:
            keywords[name] = generation
        elif name in _MESSAGE_NAMES:
            keywords[name] = (
                message.data if name in {"data", "payload", "text", "body"} else message
            )
        elif name in _GATE_NAMES:
            keywords[name] = gate
        elif name in _CONNECTION_NAMES:
            keywords[name] = connection
        else:
            return None
    return keywords


# Friendly aliases for callers that describe the same concept differently.
PermissionGate = MessageGate
BusinessMessageGate = MessageGate
AuthorizationGate = MessageGate
Gate = MessageGate
DeliveryGate = MessageGate
MessageFilter = MessageGate
MessageAuthorizationGate = MessageGate


__all__ = (
    "AuthorizationGate",
    "BusinessMessageGate",
    "DeliveryGate",
    "Gate",
    "MessageAuthorizationGate",
    "MessageFilter",
    "MessageGate",
    "PermissionGate",
)
