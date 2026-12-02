"""
wsproto
~~~~~~~

A WebSocket implementation.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .connection import (
    Connection,
    ConnectionState,
    ConnectionType,
    _coerce_message_gate,
)
from .gate import (
    AuthorizationGate,
    BusinessMessageGate,
    DeliveryGate,
    Gate,
    MessageAuthorizationGate,
    MessageFilter,
    MessageGate,
    PermissionGate,
)
from .handshake import H11Handshake

if TYPE_CHECKING:
    from collections.abc import Generator

    from .events import Event
    from .typing import Headers

__version__ = "1.3.2"


class WSConnection:
    """
    Represents the local end of a WebSocket connection to a remote peer.
    """

    def __init__(
        self,
        connection_type: ConnectionType,
        message_gate: object | None = None,
        *,
        gate: object | None = None,
    ) -> None:
        """
        Constructor

        :param wsproto.connection.ConnectionType connection_type: Controls
            whether the library behaves as a client or as a server.
        """
        self.client = connection_type is ConnectionType.CLIENT
        self.handshake = H11Handshake(connection_type)
        self.connection: Connection | None = None
        self._message_gate = message_gate if message_gate is not None else gate

    @property
    def state(self) -> ConnectionState:
        """
        :returns: Connection state
        :rtype: wsproto.connection.ConnectionState
        """
        if self.connection is None:
            return self.handshake.state
        return self.connection.state

    def initiate_upgrade_connection(
        self, headers: Headers, path: bytes | str,
    ) -> None:
        self.handshake.initiate_upgrade_connection(headers, path)

    def send(self, event: Event) -> bytes:
        """
        Generate network data for the specified event.

        When you want to communicate with a WebSocket peer, you should construct
        an event and pass it to this method. This method will return the bytes
        that you should send to the peer.

        :param wsproto.events.Event event: The event to generate data for
        :returns bytes: The data to send to the peer
        """
        data = b""
        if self.connection is None:
            data += self.handshake.send(event)
            self.connection = self.handshake.connection
            self._apply_message_gate()
        else:
            data += self.connection.send(event)
        return data

    def receive_data(self, data: bytes | None) -> None:
        """
        Feed network data into the connection instance.

        After calling this method, you should call :meth:`events` to see if the
        received data triggered any new events.

        :param bytes data: Data received from remote peer
        """
        if self.connection is None:
            self.handshake.receive_data(data)
            self.connection = self.handshake.connection
            self._apply_message_gate()
        else:
            self.connection.receive_data(data)

    def events(self, *args: object, **kwargs: object) -> Generator[Event, None, None]:
        """
        A generator that yields pending events.

        Each event is an instance of a subclass of
        :class:`wsproto.events.Event`.
        """
        yield from self.handshake.events()
        if self.connection is not None:
            yield from self.connection.events(*args, **kwargs)

    @property
    def message_gate(self) -> object | None:
        if self.connection is not None:
            return self.connection.message_gate
        return self._message_gate

    @message_gate.setter
    def message_gate(self, value: object) -> None:
        self._message_gate = value
        if self.connection is not None:
            self.connection.message_gate = value

    @property
    def gate(self) -> object | None:
        return self.message_gate

    @gate.setter
    def gate(self, value: object) -> None:
        self.message_gate = value

    def _apply_message_gate(self) -> None:
        if self.connection is not None and self._message_gate is not None:
            self.connection.message_gate = self._message_gate

    def set_message_gate(
        self,
        generation: object = None,
        decider: object | None = None,
    ) -> object:
        if self.connection is not None:
            result = self.connection.set_message_gate(generation, decider)
            self._message_gate = result
            return result
        if decider is not None:
            self._message_gate = MessageGate(0 if generation is None else generation, decider)
        else:
            self._message_gate = _coerce_message_gate(generation)
        return self._message_gate

    configure_message_gate = set_message_gate
    gate_messages = set_message_gate

    def set_permission_generation(self, generation: object) -> None:
        if self.connection is not None:
            self.connection.set_permission_generation(generation)
        elif isinstance(self._message_gate, MessageGate):
            self._message_gate.generation = generation
        else:
            self._message_gate = generation

    def revoke_permission(self, generation: object = ...) -> None:
        if self.connection is not None:
            if generation is ...:
                self.connection.revoke_permission()
            else:
                self.connection.revoke_permission(generation)
            self._message_gate = self.connection.message_gate
            return
        if isinstance(self._message_gate, MessageGate):
            if generation is ...:
                self._message_gate.revoke()
            else:
                self._message_gate.revoke(generation)
        else:
            self._message_gate = MessageGate(0 if generation is ... else generation)

    revoke = revoke_permission
    revoke_authorization = revoke_permission
    invalidate_permission = revoke_permission


__all__ = (
    "AuthorizationGate",
    "BusinessMessageGate",
    "ConnectionType",
    "DeliveryGate",
    "Gate",
    "MessageAuthorizationGate",
    "MessageFilter",
    "MessageGate",
    "PermissionGate",
    "WSConnection",
)
