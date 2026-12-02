"""
wsproto/connection
~~~~~~~~~~~~~~~~~~

An implementation of a WebSocket connection.
"""
from __future__ import annotations

from collections import deque
from enum import Enum, auto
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
from .frame_protocol import CloseReason, Frame, FrameProtocol, Opcode, ParseFailed
from .utilities import LocalProtocolError

if TYPE_CHECKING:
    from collections.abc import Generator

    from .extensions import Extension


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


class MessageDeliveryState(Enum):
    """The lifecycle state of buffered application message data."""

    DELIVERED = auto()
    WAITING_DELIVERY = auto()
    CLOSED_CLEANUP = auto()


class ApplicationMessageQuota:
    """A bounded, in-memory queue for decoded application message events."""

    def __init__(self, max_bytes: int | None = None) -> None:
        if max_bytes is not None and max_bytes < 0:
            msg = "max_bytes must not be negative"
            raise ValueError(msg)

        self.max_bytes = max_bytes
        self.delivered_bytes = 0
        self._paused = False
        self._closed = False
        self._blocked_event: Message[bytes | bytearray | str] | None = None
        self._waiting: deque[tuple[Message[bytes | bytearray | str], int]] = deque()

    @property
    def state(self) -> MessageDeliveryState:
        if self._closed:
            return MessageDeliveryState.CLOSED_CLEANUP
        if self._paused or self._waiting:
            return MessageDeliveryState.WAITING_DELIVERY
        return MessageDeliveryState.DELIVERED

    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def waiting_bytes(self) -> int:
        return sum(size for _, size in self._waiting)

    @property
    def waiting_events(self) -> int:
        return len(self._waiting)

    def waiting_event_is_complete(self) -> bool:
        return bool(
            self.max_bytes is None
            or any(event.message_finished for event, _ in self._waiting),
        )

    def pause(self) -> None:
        if not self._closed:
            self._paused = True

    def resume(self) -> None:
        if not self._closed:
            self._paused = False

    def close(self) -> None:
        self._paused = False
        self._closed = True
        self._blocked_event = None

    def can_admit(self, event: Message[bytes | bytearray | str]) -> bool:
        if self._closed:
            return False
        if self.max_bytes is None:
            return True

        event_size = self.event_size(event)
        return self.waiting_bytes + event_size <= self.max_bytes

    def admit(self, event: Message[bytes | bytearray | str]) -> None:
        self._waiting.append((event, self.event_size(event)))

    def pop_waiting(self) -> Message[bytes | bytearray | str]:
        event, size = self._waiting.popleft()
        self.delivered_bytes += size
        return event

    def clear_waiting(self) -> int:
        cleared_bytes = self.waiting_bytes
        self._waiting.clear()
        return cleared_bytes

    def set_blocked(self, event: Message[bytes | bytearray | str]) -> None:
        self._blocked_event = event

    def clear_blocked_event(self) -> None:
        self._blocked_event = None

    @property
    def blocked_event(self) -> Message[bytes | bytearray | str] | None:
        return self._blocked_event

    def event_size(self, event: Message[bytes | bytearray | str]) -> int:
        if isinstance(event.data, str):
            return len(event.data.encode("utf-8"))
        return len(event.data)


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
        message_quota: int | ApplicationMessageQuota | None = None,
    ) -> None:
        """
        Constructor

        :param wsproto.connection.ConnectionType connection_type: Whether this
            object is on the client- or server-side of a connection.
            To initialise as a client pass ``CLIENT`` otherwise pass ``SERVER``.
        :param list extensions: The proposed extensions.
        :param bytes trailing_data: Data that has been received, but not yet
            processed.
        :param message_quota: The maximum decoded application-message bytes to
            retain, or ``None`` for the historical unbounded event stream.
        """
        self.client = connection_type is ConnectionType.CLIENT
        self._events: deque[Event] = deque()
        self._proto = FrameProtocol(self.client, extensions or [])
        if isinstance(message_quota, ApplicationMessageQuota):
            self.application_message_quota = message_quota
        else:
            self.application_message_quota = ApplicationMessageQuota(message_quota)
        self._blocked_frame: Frame | None = None
        self._state = ConnectionState.OPEN
        self.receive_data(trailing_data)

    @property
    def state(self) -> ConnectionState:
        return self._state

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
            self._events.append(CloseConnection(code=CloseReason.ABNORMAL_CLOSURE))
            self._blocked_frame = None
            self.application_message_quota.close()
            self._state = ConnectionState.CLOSED
            return

        if self.state in (ConnectionState.OPEN, ConnectionState.LOCAL_CLOSING):
            self._proto.receive_bytes(data)
        elif self.state is ConnectionState.CLOSED:
            msg = "Connection already closed."
            raise LocalProtocolError(msg)
        else:
            pass  # pragma: no cover

    def events(self) -> Generator[Event, None, None]:
        """
        Return a generator that provides any events that have been generated
        by protocol activity.

        Iterating this generator can advance the connection state while
        received frames are converted into events. For example, yielding a
        remote :class:`~wsproto.events.CloseConnection` event moves the
        connection into
        :attr:`~wsproto.connection.ConnectionState.REMOTE_CLOSING`.

        :returns: generator of :class:`Event <wsproto.events.Event>` subclasses
        """
        while self._events:
            yield self._events.popleft()

        try:
            while True:
                quota = self.application_message_quota
                if self._has_deliverable_waiting(quota):
                    yield quota.pop_waiting()
                    continue

                if quota.blocked_event is not None:
                    if self._replay_if_admittable(quota):
                        continue
                    should_stop = yield from self._drain_controls_while_blocked(quota)
                    if should_stop:
                        return
                    continue

                frame = self._received_frame()
                if frame is None:
                    return

                should_stop = yield from self._process_frame(frame, quota)
                if should_stop:
                    return
        except ParseFailed as exc:
            self._blocked_frame = None
            self.application_message_quota.close()
            yield CloseConnection(code=exc.code, reason=str(exc))

    @staticmethod
    def _has_deliverable_waiting(quota: ApplicationMessageQuota) -> bool:
        return (
            quota.waiting_events > 0
            and not quota.paused
            and quota.state is not MessageDeliveryState.CLOSED_CLEANUP
            and quota.waiting_event_is_complete()
        )

    def _drain_controls_while_blocked(
        self,
        quota: ApplicationMessageQuota,
    ) -> Generator[Event, None, bool]:
        frame = self._received_frame()
        if frame is None or not frame.opcode.iscontrol():
            return True

        yield from self._control_event(frame)
        return False

    def _replay_if_admittable(self, quota: ApplicationMessageQuota) -> bool:
        if quota.blocked_event is None or not quota.can_admit(quota.blocked_event):
            return False

        assert self._blocked_frame is not None
        blocked_frame = self._blocked_frame
        self._blocked_frame = None
        quota.clear_blocked_event()
        self._proto.replay_frame(blocked_frame)
        return True

    def _process_frame(
        self,
        frame: Frame,
        quota: ApplicationMessageQuota,
    ) -> Generator[Event, None, bool]:
        if frame.opcode.iscontrol():
            yield from self._control_event(frame)
            return False

        close_event = self._admit_application_event(frame, quota)
        if close_event is None:
            return False

        yield close_event
        return True

    def _admit_application_event(
        self,
        frame: Frame,
        quota: ApplicationMessageQuota,
    ) -> CloseConnection | None:
        event = self._application_event(frame)
        if quota.can_admit(event):
            quota.admit(event)
            return None

        self._blocked_frame = frame
        quota.set_blocked(event)
        if not self._is_message_too_big(event, quota):
            return None

        quota.close()
        self._blocked_frame = None
        self._state = ConnectionState.REMOTE_CLOSING
        return self._message_too_big_event(event)

    @staticmethod
    def _is_message_too_big(
        event: Message[bytes | bytearray | str],
        quota: ApplicationMessageQuota,
    ) -> bool:
        return (
            quota.max_bytes is not None
            and quota.event_size(event) > quota.max_bytes
        )

    @staticmethod
    def _message_too_big_event(
        event: Message[bytes | bytearray | str],
    ) -> CloseConnection:
        reason = "application message exceeds quota"
        if isinstance(event, TextMessage):
            reason = "text " + reason
        return CloseConnection(code=CloseReason.MESSAGE_TOO_BIG, reason=reason)

    @staticmethod
    def _application_event(frame: Frame) -> Message[bytes | bytearray | str]:
        if frame.opcode is Opcode.TEXT:
            assert isinstance(frame.payload, str)
            return TextMessage(
                data=frame.payload,
                frame_finished=frame.frame_finished,
                message_finished=frame.message_finished,
            )

        assert frame.opcode is Opcode.BINARY
        assert isinstance(frame.payload, (bytes, bytearray))
        return BytesMessage(
            data=frame.payload,
            frame_finished=frame.frame_finished,
            message_finished=frame.message_finished,
        )

    def _received_frame(self) -> Frame | None:
        try:
            return self._proto.received_frame()
        except StopIteration:
            return None

    def _control_event(self, frame: Frame) -> Generator[Event, None, None]:
        if frame.opcode is Opcode.PING:
            assert frame.frame_finished
            assert frame.message_finished
            assert isinstance(frame.payload, (bytes, bytearray))
            yield Ping(payload=frame.payload)
            return

        if frame.opcode is Opcode.PONG:
            assert frame.frame_finished
            assert frame.message_finished
            assert isinstance(frame.payload, (bytes, bytearray))
            yield Pong(payload=frame.payload)
            return

        assert frame.opcode is Opcode.CLOSE
        assert isinstance(frame.payload, tuple)
        code, reason = frame.payload
        quota = self.application_message_quota
        self._blocked_frame = None
        quota.close()
        if self.state is ConnectionState.LOCAL_CLOSING:
            self._state = ConnectionState.CLOSED
        else:
            self._state = ConnectionState.REMOTE_CLOSING
        yield CloseConnection(code=code, reason=reason)
