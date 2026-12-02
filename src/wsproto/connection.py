"""
wsproto/connection
~~~~~~~~~~~~~~~~~~

An implementation of a WebSocket connection.
"""
from __future__ import annotations

from collections import deque
from enum import Enum
from typing import TYPE_CHECKING

from .events import (
    BytesMessage,
    CloseConnection,
    Event,
    Message,
    Ping,
    Pong,
    TextMessage,
)
from .frame_protocol import CloseReason, FrameProtocol, Opcode, ParseFailed
from .gate import (  # noqa: F401 - permission/authorization gate aliases are re-exported
    AuthorizationGate,
    BusinessMessageGate,
    DeliveryGate,
    Gate,
    MessageAuthorizationGate,
    MessageFilter,
    MessageGate,
    PermissionGate,
    _coerce_decider,
    _same_generation,
)
from .utilities import LocalProtocolError

if TYPE_CHECKING:
    from collections.abc import Generator

    from .extensions import Extension
    from .frame_protocol import Frame


_UNSET = object()


class ConnectionState(Enum):
    """
    RFC 6455, Section 4 - Opening Handshake
    """

    #: The opening handshake is in progress.
    CONNECTING = 0
    #: The opening handshake is complete.
    OPEN = 1
    #: The remote WebSocket has initiated a connection close.
    REMOTE_CLOSING = 2
    #: The local WebSocket (i.e. this instance) has initiated a connection close.
    LOCAL_CLOSING = 3
    #: The closing handshake has completed.
    CLOSED = 4
    #: The connection was rejected during the opening handshake.
    REJECTING = 5


class ConnectionType(Enum):
    """An enumeration of connection types."""

    #: This connection will act as client and talk to a remote server
    CLIENT = 1

    #: This connection will as as server and waits for client connections
    SERVER = 2


CLIENT = ConnectionType.CLIENT
SERVER = ConnectionType.SERVER


class _PendingDataMessage:
    """A gated data message whose final frame has not arrived yet."""

    __slots__ = ("frame_finished", "gate", "generation", "opcode", "parts", "stale")

    def __init__(
        self,
        gate: MessageGate,
        generation: object,
        opcode: Opcode,
        data: bytes | bytearray | str,
        frame_finished: bool,
    ) -> None:
        self.gate = gate
        self.generation = generation
        self.opcode = opcode
        self.parts: list[bytes | bytearray | str] = [data]
        self.frame_finished = frame_finished
        self.stale = False

    def append(self, data: bytes | bytearray | str, frame_finished: bool) -> None:
        if not self.stale:
            self.parts.append(data)
        self.frame_finished = frame_finished

    def build(self) -> TextMessage | BytesMessage:
        if self.opcode is Opcode.TEXT:
            data = "".join(part for part in self.parts if isinstance(part, str))
            return TextMessage(
                data=data,
                frame_finished=self.frame_finished,
                message_finished=True,
            )
        data = b"".join(bytes(part) for part in self.parts)
        return BytesMessage(
            data=data,
            frame_finished=self.frame_finished,
            message_finished=True,
        )


def _coerce_message_gate(value: object) -> MessageGate | None:
    if value is None:
        return None
    if isinstance(value, MessageGate):
        return value
    if isinstance(value, (tuple, list)) and len(value) == 2:
        return MessageGate(value[0], value[1])
    generation = next(
        (
            getattr(value, name)
            for name in (
                "generation",
                "permission_generation",
                "permission_epoch",
                "auth_generation",
                "authorization_generation",
                "epoch",
            )
            if hasattr(value, name)
        ),
        _UNSET,
    )
    decider = next(
        (
            getattr(value, name)
            for name in (
                "decider",
                "adjudicator",
                "authorizer",
                "is_authorized",
                "decide",
                "authorize",
            )
            if hasattr(value, name)
        ),
        None,
    )
    if generation is not _UNSET:
        return MessageGate(generation, decider)
    if callable(value):
        return MessageGate(0, value)
    return MessageGate(value)


def _first_supplied(*values: object) -> object:
    for value in values:
        if value is not _UNSET:
            return value
    return _UNSET


def _first_not_none(*values: object) -> object | None:
    for value in values:
        if value is not None:
            return value
    return None


def _equivalent_gates(left: MessageGate | None, right: MessageGate | None) -> bool:
    if left is right:
        return True
    if left is None or right is None:
        return False
    return _same_generation(
        left.current_generation(),
        right.current_generation(),
    ) and left.decider == right.decider


def _is_gate_like(value: object) -> bool:
    if isinstance(value, MessageGate):
        return True
    return any(
        hasattr(value, name)
        for name in (
            "generation",
            "permission_generation",
            "permission_epoch",
            "auth_generation",
            "authorization_generation",
            "epoch",
        )
    )


def _make_data_event(
    opcode: Opcode,
    payload: bytes | bytearray | str,
    frame_finished: bool,
    message_finished: bool,
) -> TextMessage | BytesMessage:
    if opcode is Opcode.TEXT:
        assert isinstance(payload, str)
        return TextMessage(
            data=payload,
            frame_finished=frame_finished,
            message_finished=message_finished,
        )
    assert isinstance(payload, (bytes, bytearray))
    return BytesMessage(
        data=payload,
        frame_finished=frame_finished,
        message_finished=message_finished,
    )


class Connection:
    """
    A low-level WebSocket connection object.

    This wraps two other protocol objects, an HTTP/1.1 protocol object used
    to do the initial HTTP upgrade handshake and a WebSocket frame protocol
    object used to exchange messages and other control frames.
    """

    def __init__(
        self,
        connection_type: ConnectionType,
        extensions: list[Extension] | None = None,
        trailing_data: bytes = b"",
        message_gate: object | None = None,
        *,
        gate: object | None = None,
    ) -> None:
        """
        Constructor

        :param wsproto.connection.ConnectionType connection_type: Whether this
            object is on the client- or server-side of a connection.
            To initialise as a client pass ``CLIENT`` otherwise pass ``SERVER``.
        :param list extensions: The proposed extensions.
        :param bytes trailing_data: Data that has been received, but not yet
            processed.
        :param message_gate: Optional :class:`wsproto.gate.MessageGate` (or a
            compatible ``(generation, decider)`` pair/callable) used to deliver
            only authorized complete inbound data messages.  Control frames
            are unaffected.  The gate can also be supplied to :meth:`events`.
        """
        self.client = connection_type is ConnectionType.CLIENT
        self._events: deque[Event] = deque()
        self._proto = FrameProtocol(self.client, extensions or [])
        self._state = ConnectionState.OPEN
        self._message_gate = _coerce_message_gate(
            message_gate if message_gate is not None else gate,
        )
        self._pending_data_message: _PendingDataMessage | None = None
        self._ungated_message_open = False
        self._received_bytes = 0
        self._receive_marks: deque[tuple[int, MessageGate, object]] = deque()
        self.receive_data(trailing_data)

    @property
    def state(self) -> ConnectionState:
        return self._state

    @property
    def message_gate(self) -> MessageGate | None:
        """The optional gate applied to complete inbound data messages."""
        return self._message_gate

    @message_gate.setter
    def message_gate(self, value: object) -> None:
        self._message_gate = _coerce_message_gate(value)

    @property
    def gate(self) -> MessageGate | None:
        """Alias for :attr:`message_gate`."""
        return self._message_gate

    @gate.setter
    def gate(self, value: object) -> None:
        self._message_gate = _coerce_message_gate(value)

    @property
    def permission_generation(self) -> object | None:
        """The current gate generation, if a gate is installed."""
        if self._message_gate is None:
            return None
        return self._message_gate.generation

    @permission_generation.setter
    def permission_generation(self, value: object) -> None:
        self.set_permission_generation(value)

    @property
    def permission_epoch(self) -> object | None:
        """Alias for :attr:`permission_generation`."""
        return self.permission_generation

    @permission_epoch.setter
    def permission_epoch(self, value: object) -> None:
        self.set_permission_generation(value)

    def set_message_gate(
        self,
        generation: object = None,
        decider: object | None = None,
    ) -> MessageGate | None:
        """Install or replace the inbound data-message gate.

        With two arguments, *generation* is the current permission generation
        and *decider* is the approval callable.  With one argument, any value
        accepted by :class:`~wsproto.gate.MessageGate` may be passed, including
        an existing gate.  Passing ``None`` removes the gate.
        """
        if decider is not None:
            if isinstance(generation, MessageGate):
                generation.decider = _coerce_decider(decider)
                gate = generation
            else:
                gate = MessageGate(0 if generation is None else generation, decider)
        else:
            gate = _coerce_message_gate(generation)
        self._message_gate = gate
        return gate

    configure_message_gate = set_message_gate
    gate_messages = set_message_gate
    set_gate = set_message_gate
    configure_gate = set_message_gate

    def set_permission_generation(self, generation: object) -> None:
        """Update the generation used for the final authorization check."""
        if self._message_gate is None:
            self._message_gate = MessageGate(generation)
        else:
            self._message_gate.generation = generation

    def revoke_permission(self, generation: object = _UNSET) -> None:
        """Invalidate messages that started under the current generation."""
        if self._message_gate is None:
            self._message_gate = MessageGate(0)
        if generation is _UNSET:
            self._message_gate.revoke()
        else:
            self._message_gate.revoke(generation)

    revoke = revoke_permission
    revoke_authorization = revoke_permission
    invalidate_permission = revoke_permission

    def _resolve_message_gate(
        self,
        message_gate: object,
        gate: object,
        generation: object,
        permission_generation: object,
        permission_epoch: object,
        auth_generation: object,
        authorization_generation: object,
        epoch: object,
        decider: object | None,
        adjudicator: object | None,
        authorizer: object | None,
        is_authorized: object | None,
        aliases: dict[str, object],
    ) -> MessageGate | None:
        requested_generation = _first_supplied(
            generation,
            permission_generation,
            permission_epoch,
            auth_generation,
            authorization_generation,
            epoch,
            aliases.pop("revision", _UNSET),
            aliases.pop("version", _UNSET),
            aliases.pop("permission", _UNSET),
            aliases.pop("authorization", _UNSET),
            aliases.pop("grant", _UNSET),
            aliases.pop("token", _UNSET),
            aliases.pop("gen", _UNSET),
            aliases.pop("perm", _UNSET),
            aliases.pop("auth", _UNSET),
            aliases.pop("generation_id", _UNSET),
            aliases.pop("generation_number", _UNSET),
        )
        requested_decider = _first_not_none(
            decider,
            adjudicator,
            authorizer,
            is_authorized,
            aliases.pop("permission_decider", None),
            aliases.pop("policy", None),
            aliases.pop("callback", None),
            aliases.pop("decide", None),
            aliases.pop("authorize", None),
        )

        requested_gate = message_gate if message_gate is not _UNSET else gate
        if requested_gate is _UNSET:
            requested_gate = _first_supplied(
                aliases.pop("message_filter", _UNSET),
                aliases.pop("business_gate", _UNSET),
                aliases.pop("delivery_gate", _UNSET),
                aliases.pop("permission_gate", _UNSET),
                aliases.pop("authorization_gate", _UNSET),
            )

        if (
            requested_gate is _UNSET
            and requested_generation is not _UNSET
            and _is_gate_like(requested_generation)
        ):
            requested_gate = requested_generation
            requested_generation = _UNSET

        if (
            requested_gate is not _UNSET
            and requested_gate is not None
            and self._message_gate is not None
            and not _is_gate_like(requested_gate)
        ):
            if isinstance(requested_gate, (tuple, list)) and len(requested_gate) == 2:
                self._message_gate.generation = requested_gate[0]
                self._message_gate.decider = _coerce_decider(requested_gate[1])
            else:
                self._message_gate.generation = (
                    requested_generation
                    if requested_generation is not _UNSET
                    else requested_gate
                )
                if requested_decider is not None:
                    self._message_gate.decider = _coerce_decider(requested_decider)
                elif callable(requested_gate):
                    self._message_gate.decider = _coerce_decider(requested_gate)
            return self._message_gate

        if requested_gate is not _UNSET:
            resolved = _coerce_message_gate(requested_gate)
            if resolved is not None:
                if requested_generation is not _UNSET:
                    resolved.generation = requested_generation
                if requested_decider is not None:
                    resolved.decider = _coerce_decider(requested_decider)
            self._message_gate = resolved
        elif requested_generation is not _UNSET or requested_decider is not None:
            if self._message_gate is None:
                self._message_gate = MessageGate(
                    requested_generation if requested_generation is not _UNSET else 0,
                    requested_decider,
                )
            else:
                if requested_generation is not _UNSET:
                    self._message_gate.generation = requested_generation
                if requested_decider is not None:
                    self._message_gate.decider = _coerce_decider(requested_decider)

        if aliases:
            unexpected = next(iter(aliases))
            msg = f"unexpected events() argument {unexpected!r}"
            raise TypeError(msg)
        return self._message_gate

    def _pending_message_is_stale(self, gate: MessageGate | None) -> bool:
        pending = self._pending_data_message
        if pending is None:
            return False
        if not _equivalent_gates(pending.gate, gate):
            return True
        assert gate is not None
        return not _same_generation(pending.generation, gate.current_generation())

    def _drop_pending_if_stale(self, gate: MessageGate | None) -> None:
        pending = self._pending_data_message
        if pending is None or pending.stale:
            return
        if self._pending_message_is_stale(gate):
            pending.stale = True
            pending.parts.clear()

    def _discard_pending_message(self) -> None:
        self._pending_data_message = None
        self._ungated_message_open = False

    def _finish_pending_without_gate(self, frame: Frame) -> None:
        """Swallow the rest of a message when the gate was removed mid-message."""
        pending = self._pending_data_message
        if pending is None:
            return
        assert frame.opcode is pending.opcode
        if frame.message_finished:
            self._discard_pending_message()

    def _arrival_for_frame(
        self,
        active_gate: MessageGate | None,
        frame_start_offset: int | None,
    ) -> tuple[MessageGate | None, object]:
        if frame_start_offset is None:
            if active_gate is None:
                return None, None
            return active_gate, active_gate.current_generation()

        while self._receive_marks and self._receive_marks[0][0] <= frame_start_offset:
            self._receive_marks.popleft()
        if self._receive_marks and frame_start_offset < self._receive_marks[0][0]:
            # The first remaining mark covers this frame's first byte.
            _, arrival_gate, arrival_generation = self._receive_marks[0]
            return arrival_gate, arrival_generation

        if active_gate is None:
            return None, None
        return active_gate, active_gate.current_generation()

    def _gate_data_frame(
        self,
        gate: MessageGate,
        frame: Frame,
        arrival_gate: MessageGate | None = None,
        arrival_generation: object = _UNSET,
    ) -> TextMessage | BytesMessage | None:
        opcode = frame.opcode
        payload = frame.payload
        frame_finished = frame.frame_finished
        message_finished = frame.message_finished
        if opcode is Opcode.TEXT:
            assert isinstance(payload, str)
        else:
            assert opcode is Opcode.BINARY
            assert isinstance(payload, (bytes, bytearray))

        pending = self._pending_data_message
        if pending is None:
            start_generation = (
                arrival_generation
                if arrival_generation is not _UNSET
                else gate.current_generation()
            )
            start_gate = arrival_gate if arrival_gate is not None else gate
            if message_finished:
                event = _make_data_event(opcode, payload, frame_finished, True)
                if not _equivalent_gates(start_gate, gate):
                    return None
                if gate.evaluate(start_generation, event, self):
                    return event
                return None
            self._pending_data_message = _PendingDataMessage(
                start_gate,
                start_generation,
                opcode,
                payload,
                frame_finished,
            )
            if not _equivalent_gates(start_gate, gate):
                self._pending_data_message.stale = True
            return None

        assert opcode is pending.opcode
        pending.append(payload, frame_finished)
        if not message_finished:
            return None

        self._pending_data_message = None
        if pending.stale:
            return None
        event = pending.build()
        if gate.evaluate(pending.generation, event, self):
            return event
        return None

    def send(self, event: Event) -> bytes:
        data = b""
        if isinstance(event, Message) and self.state == ConnectionState.OPEN:
            data += self._proto.send_data(event.data, event.message_finished)
        elif isinstance(event, Ping) and self.state == ConnectionState.OPEN:
            data += self._proto.ping(event.payload)
        elif isinstance(event, Pong) and self.state == ConnectionState.OPEN:
            data += self._proto.pong(event.payload)
        elif isinstance(event, CloseConnection) and self.state in {
            ConnectionState.OPEN,
            ConnectionState.REMOTE_CLOSING,
        }:
            data += self._proto.close(event.code, event.reason)
            if self.state == ConnectionState.REMOTE_CLOSING:
                self._state = ConnectionState.CLOSED
            else:
                self._state = ConnectionState.LOCAL_CLOSING
        else:
            msg = f"Event {event} cannot be sent in state {self.state}."
            raise LocalProtocolError(
                msg,
            )
        return data

    def receive_data(self, data: bytes | None) -> None:
        """
        Pass some received data to the connection for handling.

        A list of events that the remote peer triggered by sending this data can
        be retrieved with :meth:`~wsproto.connection.Connection.events`.
        Passing bytes here does not itself apply every state transition caused
        by those events. For example, a remote close frame changes the
        connection state when its corresponding
        :class:`~wsproto.events.CloseConnection` event is yielded from
        :meth:`~wsproto.connection.Connection.events`.

        :param data: The data received from the remote peer on the network.
        :type data: ``bytes``
        """
        if data is None:
            # "If _The WebSocket Connection is Closed_ and no Close control
            # frame was received by the endpoint (such as could occur if the
            # underlying transport connection is lost), _The WebSocket
            # Connection Close Code_ is considered to be 1006."
            self._discard_pending_message()
            self._events.append(CloseConnection(code=CloseReason.ABNORMAL_CLOSURE))
            self._state = ConnectionState.CLOSED
            return

        if self.state in (ConnectionState.OPEN, ConnectionState.LOCAL_CLOSING):
            gate = self._message_gate
            generation = gate.current_generation() if gate is not None else _UNSET
            self._proto.receive_bytes(data)
            self._received_bytes += len(data)
            if gate is not None and data:
                self._receive_marks.append((self._received_bytes, gate, generation))
        elif self.state is ConnectionState.CLOSED:
            msg = "Connection already closed."
            raise LocalProtocolError(msg)
        else:
            pass  # pragma: no cover

    def events(
        self,
        message_gate: object = _UNSET,
        decider: object | None = None,
        *,
        gate: object = _UNSET,
        generation: object = _UNSET,
        permission_generation: object = _UNSET,
        permission_epoch: object = _UNSET,
        auth_generation: object = _UNSET,
        authorization_generation: object = _UNSET,
        epoch: object = _UNSET,
        adjudicator: object | None = None,
        authorizer: object | None = None,
        is_authorized: object | None = None,
        **aliases: object,
    ) -> Generator[Event, None, None]:
        """
        Return a generator that provides any events that have been generated
        by protocol activity.

        Iterating this generator can advance the connection state while
        received frames are converted into events. For example, yielding a
        remote :class:`~wsproto.events.CloseConnection` event moves the
        connection into
        :attr:`~wsproto.connection.ConnectionState.REMOTE_CLOSING`.

        An optional :class:`~wsproto.gate.MessageGate` may be supplied either
        here, on the connection, or through the ``generation``/``decider``
        keywords.  When a gate is active, data frames are accumulated until the
        complete message is available.  The message is yielded only if its
        final authorization is valid; otherwise every fragment is discarded.
        Ping, pong, and close events always take the normal path and are yielded
        even while a gated data message is pending.

        The gate is a delivery-layer policy only.  Frames are still parsed,
        extensions are still applied, and text is still UTF-8 validated before
        the gate sees the message.  A rejected message does not change the
        connection state and does not send a close frame; the application
        remains responsible for closing the connection if it chooses to do so.

        :returns: generator of :class:`Event <wsproto.events.Event>` subclasses
        """
        active_gate = self._resolve_message_gate(
            message_gate,
            gate,
            generation,
            permission_generation,
            permission_epoch,
            auth_generation,
            authorization_generation,
            epoch,
            decider,
            adjudicator,
            authorizer,
            is_authorized,
            aliases,
        )
        self._drop_pending_if_stale(active_gate)
        return self._events_for_gate(active_gate)

    def _events_for_gate(
        self,
        active_gate: MessageGate | None,
    ) -> Generator[Event, None, None]:
        while self._events:
            queued_event = self._events.popleft()
            if isinstance(queued_event, CloseConnection):
                self._discard_pending_message()
            yield queued_event

        try:
            for frame in self._proto.received_frames():
                frame_start_offset = self._proto.last_frame_start_offset
                arrival_gate, arrival_generation = self._arrival_for_frame(
                    active_gate,
                    frame_start_offset,
                )
                self._drop_pending_if_stale(active_gate)
                if frame.opcode is Opcode.PING:
                    assert frame.frame_finished
                    assert frame.message_finished
                    assert isinstance(frame.payload, (bytes, bytearray))
                    yield Ping(payload=frame.payload)

                elif frame.opcode is Opcode.PONG:
                    assert frame.frame_finished
                    assert frame.message_finished
                    assert isinstance(frame.payload, (bytes, bytearray))
                    yield Pong(payload=frame.payload)

                elif frame.opcode is Opcode.CLOSE:
                    assert isinstance(frame.payload, tuple)
                    code, reason = frame.payload
                    if self.state is ConnectionState.LOCAL_CLOSING:
                        self._state = ConnectionState.CLOSED
                    else:
                        self._state = ConnectionState.REMOTE_CLOSING
                    self._discard_pending_message()
                    yield CloseConnection(code=code, reason=reason)

                elif frame.opcode is Opcode.TEXT:
                    event = self._data_event(frame, active_gate, arrival_gate, arrival_generation)
                    if event is not None:
                        yield event

                elif frame.opcode is Opcode.BINARY:
                    event = self._data_event(frame, active_gate, arrival_gate, arrival_generation)
                    if event is not None:
                        yield event

                else:
                    pass  # pragma: no cover
        except ParseFailed as exc:
            self._discard_pending_message()
            yield CloseConnection(code=exc.code, reason=str(exc))

    def _data_event(
        self,
        frame: Frame,
        active_gate: MessageGate | None,
        arrival_gate: MessageGate | None,
        arrival_generation: object,
    ) -> TextMessage | BytesMessage | None:
        if active_gate is None:
            if self._pending_data_message is not None:
                self._finish_pending_without_gate(frame)
                return None
            event = _make_data_event(
                frame.opcode,
                frame.payload,
                frame.frame_finished,
                frame.message_finished,
            )
            self._ungated_message_open = not frame.message_finished
            return event

        if self._ungated_message_open:
            if frame.message_finished:
                self._ungated_message_open = False
            return None
        return self._gate_data_frame(
            active_gate,
            frame,
            arrival_gate,
            arrival_generation,
        )
