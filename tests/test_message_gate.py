"""Tests for the optional inbound message gate."""

from __future__ import annotations

from typing import Any

import pytest

from wsproto.connection import CLIENT, SERVER, Connection, ConnectionState
from wsproto.events import (
    BytesMessage,
    CloseConnection,
    MessageGate,
    Ping,
    Pong,
    TextMessage,
)
from wsproto.extensions import Extension
from wsproto.frame_protocol import CloseReason, Opcode, RsvBits


class UpperCaseExtension(Extension):
    """An inbound-only extension used to prove extensions run before the gate."""

    name = "uppercase"

    def enabled(self) -> bool:
        return True

    def offer(self) -> bool | str:
        return True

    def frame_inbound_header(
        self,
        proto: Any,
        opcode: Opcode,
        rsv: RsvBits,
        payload_len: int,
    ) -> RsvBits:
        return RsvBits(False, False, False)

    def frame_inbound_payload_data(self, proto: Any, data: bytes) -> bytes:
        return data.upper()

    def frame_inbound_complete(self, proto: Any, fin: bool) -> bytes | None:
        return None


def connected_pair() -> tuple[Connection, Connection]:
    return Connection(CLIENT), Connection(SERVER)


def test_gate_buffers_fragments_and_delivers_complete_message() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(7, lambda message: True)

    server.receive_data(client.send(TextMessage(data="task ", message_finished=False)))
    assert list(server.events()) == []

    server.receive_data(client.send(TextMessage(data="update", message_finished=True)))
    events = list(server.events())

    assert len(events) == 1
    assert isinstance(events[0], TextMessage)
    assert events[0].data == "task update"
    assert events[0].message_finished


def test_revocation_between_receive_calls_drops_whole_message() -> None:
    client, server = connected_pair()
    gate = MessageGate(1, lambda message: True)
    server.message_gate = gate
    seen: list[object] = []

    server.receive_data(client.send(TextMessage(data="task ", message_finished=False)))
    gate.revoke()
    server.receive_data(client.send(TextMessage(data="update", message_finished=True)))

    for event in server.events():
        seen.append(event)
    assert seen == []
    assert server.state is ConnectionState.OPEN


def test_revocation_between_events_calls_drops_whole_message() -> None:
    client, server = connected_pair()
    gate = MessageGate(1, lambda message: True)
    server.message_gate = gate

    server.receive_data(client.send(TextMessage(data="task ", message_finished=False)))
    assert list(server.events()) == []

    gate.revoke()
    server.receive_data(client.send(TextMessage(data="update", message_finished=True)))
    assert list(server.events()) == []


def test_decider_sees_final_generation_and_complete_message() -> None:
    client, server = connected_pair()
    calls: list[tuple[object, TextMessage]] = []

    def decide(generation: object, message: TextMessage) -> bool:
        calls.append((generation, message))
        return generation == 3 and message.data == "complete"

    server.message_gate = MessageGate(3, decide)
    server.receive_data(client.send(TextMessage(data="comp", message_finished=False)))
    server.receive_data(client.send(TextMessage(data="lete", message_finished=True)))

    events = list(server.events())
    assert isinstance(events[0], TextMessage)
    assert events[0].data == "complete"
    assert calls[0][0] == 3
    assert calls[0][1].data == "complete"


def test_decider_can_reject_complete_message() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(1, lambda message: False)

    server.receive_data(client.send(TextMessage(data="task update")))

    assert list(server.events()) == []
    assert server.state is ConnectionState.OPEN


def test_ping_and_pong_keep_their_own_events_while_message_is_pending() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(1, lambda message: True)

    server.receive_data(
        client.send(TextMessage(data="task ", message_finished=False))
        + client.send(Ping(payload=b"ping"))
        + client.send(Pong(payload=b"pong"))
    )
    events = list(server.events())

    assert [type(event) for event in events] == [Ping, Pong]
    assert events[0].payload == b"ping"
    assert events[1].payload == b"pong"

    server.receive_data(client.send(TextMessage(data="update", message_finished=True)))
    events = list(server.events())
    assert isinstance(events[0], TextMessage)
    assert events[0].data == "task update"


def test_control_event_can_revoke_permission_mid_iteration() -> None:
    client, server = connected_pair()
    gate = MessageGate(1, lambda message: True)
    server.message_gate = gate
    server.receive_data(
        client.send(TextMessage(data="task ", message_finished=False))
        + client.send(Pong(payload=b"revoke"))
        + client.send(TextMessage(data="update", message_finished=True))
    )

    events = []
    for event in server.events():
        events.append(event)
        if isinstance(event, Pong):
            gate.revoke()

    assert len(events) == 1
    assert isinstance(events[0], Pong)


def test_close_discards_pending_message_and_keeps_close_event() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(1, lambda message: True)

    server.receive_data(client.send(TextMessage(data="task ", message_finished=False)))
    server.receive_data(
        client.send(CloseConnection(code=CloseReason.NORMAL_CLOSURE, reason="revoked")),
    )
    events = list(server.events())

    assert len(events) == 1
    assert isinstance(events[0], CloseConnection)
    assert events[0].reason == "revoked"
    assert server.state is ConnectionState.REMOTE_CLOSING


def test_invalid_text_is_rejected_before_the_gate() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(1, lambda message: True)

    # Bypass the text encoder so the wire contains invalid UTF-8.
    frame = client._proto._serialize_frame(Opcode.TEXT, b"\xff")
    server.receive_data(bytes(frame))
    events = list(server.events())

    assert len(events) == 1
    assert isinstance(events[0], CloseConnection)
    assert events[0].code is CloseReason.INVALID_FRAME_PAYLOAD_DATA


def test_extensions_run_before_the_gate() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, extensions=[UpperCaseExtension()])
    server.message_gate = MessageGate(1, lambda message: message.data == "TASK")

    server.receive_data(client.send(TextMessage(data="task")))
    events = list(server.events())

    assert len(events) == 1
    assert isinstance(events[0], TextMessage)
    assert events[0].data == "TASK"


def test_binary_message_is_gated_as_a_whole() -> None:
    client, server = connected_pair()
    server.message_gate = MessageGate(1, lambda message: message.data == b"abcdef")

    server.receive_data(client.send(BytesMessage(data=b"abc", message_finished=False)))
    server.receive_data(client.send(BytesMessage(data=b"def", message_finished=True)))
    events = list(server.events())

    assert len(events) == 1
    assert isinstance(events[0], BytesMessage)
    assert events[0].data == b"abcdef"


def test_next_message_under_new_generation_can_pass() -> None:
    client, server = connected_pair()
    gate = MessageGate(1, lambda generation, message: generation == 2)
    server.message_gate = gate

    server.receive_data(client.send(TextMessage(data="old ", message_finished=False)))
    gate.revoke(2)
    server.receive_data(client.send(TextMessage(data="message", message_finished=True)))
    assert list(server.events()) == []

    server.receive_data(client.send(TextMessage(data="new message")))
    events = list(server.events())
    assert len(events) == 1
    assert isinstance(events[0], TextMessage)
    assert events[0].data == "new message"


@pytest.mark.parametrize("keyword", ["generation", "permission_generation", "permission_epoch", "epoch"])
def test_events_accepts_permission_generation_keywords(keyword: str) -> None:
    client, server = connected_pair()
    server.receive_data(client.send(TextMessage(data="task update")))

    events = list(server.events(**{keyword: 5, "decider": lambda message: True}))

    assert len(events) == 1
    assert isinstance(events[0], TextMessage)


def test_events_accepts_generation_and_decider_positionally() -> None:
    client, server = connected_pair()
    server.receive_data(client.send(TextMessage(data="task update")))

    events = list(server.events(5, lambda generation, message: generation == 5))

    assert len(events) == 1
    assert isinstance(events[0], TextMessage)


def test_set_message_gate_helper() -> None:
    client, server = connected_pair()
    server.set_message_gate(1, lambda message: True)

    server.receive_data(client.send(TextMessage(data="task update")))

    assert len(list(server.events())) == 1
