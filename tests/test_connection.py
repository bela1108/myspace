from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from wsproto.connection import CLIENT, SERVER, Connection, ConnectionState
from wsproto.events import (
    BytesMessage,
    CloseConnection,
    Message,
    Ping,
    Pong,
    Request,
    TextMessage,
)
from wsproto.frame_protocol import CloseReason
from wsproto.utilities import LocalProtocolError


@dataclass
class DeliveryEvidenceCollector:
    control_round_trips: list[tuple[bytes, bytes]] = field(default_factory=list)
    pings_without_pong: list[bytes] = field(default_factory=list)
    pongs_without_ping: list[bytes] = field(default_factory=list)
    arrived_replies: set[str] = field(default_factory=set)
    application_acknowledgments: set[str] = field(default_factory=set)

    _pending_pings: set[bytes] = field(default_factory=set)
    _message_parts: list[str] = field(default_factory=list)

    def observe(self, event: object) -> None:
        if isinstance(event, Ping):
            self._pending_pings.add(event.payload)
            return

        if isinstance(event, Pong):
            if event.payload in self._pending_pings:
                self._pending_pings.remove(event.payload)
                self.control_round_trips.append((event.payload, event.payload))
            else:
                self.pongs_without_ping.append(event.payload)
            return

        if isinstance(event, Message) and isinstance(event.data, str):
            self._message_parts.append(event.data)
            if not event.message_finished:
                return

            data = "".join(self._message_parts)
            self._message_parts.clear()
            kind, _, payload = data.partition(":")
            if kind == "reply":
                self.arrived_replies.add(payload)
            elif kind == "ack":
                self.application_acknowledgments.update(
                    message_id for message_id in payload.split(",") if message_id
                )

    def finish(self) -> None:
        for payload in sorted(self._pending_pings):
            self.pings_without_pong.append(payload)
        self._pending_pings.clear()

    @property
    def delivered_replies(self) -> set[str]:
        return self.arrived_replies & self.application_acknowledgments

    @property
    def replies_missing_application_ack(self) -> set[str]:
        return self.arrived_replies - self.application_acknowledgments

    @property
    def acknowledgments_missing_reply(self) -> set[str]:
        return self.application_acknowledgments - self.arrived_replies

    @property
    def has_one_way_control_frames(self) -> bool:
        return bool(self.pings_without_pong or self.pongs_without_ping)


@pytest.mark.parametrize("client_sends", [True, False])
@pytest.mark.parametrize("final", [True, False])
def test_send_message(client_sends: bool, final: bool) -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)

    if client_sends:
        local = client
        remote = server
    else:
        local = server
        remote = client

    data = b"x" * 23
    remote.receive_data(local.send(BytesMessage(data=data, message_finished=final)))
    event = next(remote.events())
    assert isinstance(event, BytesMessage)
    assert event.data == data
    assert event.message_finished is final


@pytest.mark.parametrize("client_sends", [True, False])
@pytest.mark.parametrize(
    "code, reason",
    [(CloseReason.NORMAL_CLOSURE, "bye"), (CloseReason.GOING_AWAY, "👋👋")],
)
def test_closure(client_sends: bool, code: CloseReason, reason: str) -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)

    if client_sends:
        local = client
        remote = server
    else:
        local = server
        remote = client

    remote.receive_data(local.send(CloseConnection(code=code, reason=reason)))
    event = next(remote.events())
    assert isinstance(event, CloseConnection)
    assert event.code is code
    assert event.reason == reason

    assert remote.state is ConnectionState.REMOTE_CLOSING
    assert local.state is ConnectionState.LOCAL_CLOSING

    local.receive_data(remote.send(event.response()))
    event = next(local.events())
    assert isinstance(event, CloseConnection)
    assert event.code is code
    assert event.reason == reason

    assert remote.state is ConnectionState.CLOSED  # type: ignore[comparison-overlap]
    assert local.state is ConnectionState.CLOSED

    with pytest.raises(LocalProtocolError):
        local.receive_data(b"foobar")


def test_abnormal_closure() -> None:
    client = Connection(CLIENT)
    client.receive_data(None)
    event = next(client.events())
    assert isinstance(event, CloseConnection)
    assert event.code is CloseReason.ABNORMAL_CLOSURE
    assert client.state is ConnectionState.CLOSED


def test_close_whilst_closing() -> None:
    client = Connection(CLIENT)
    client.send(CloseConnection(code=CloseReason.NORMAL_CLOSURE))
    with pytest.raises(LocalProtocolError):
        client.send(CloseConnection(code=CloseReason.NORMAL_CLOSURE))


def test_send_after_close() -> None:
    client = Connection(CLIENT)
    client.send(CloseConnection(code=CloseReason.NORMAL_CLOSURE))
    with pytest.raises(LocalProtocolError):
        client.send(TextMessage(data="", message_finished=True))


@pytest.mark.parametrize("client_sends", [True, False])
def test_ping_pong(client_sends: bool) -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)

    if client_sends:
        local = client
        remote = server
    else:
        local = server
        remote = client

    payload = b"x" * 23
    remote.receive_data(local.send(Ping(payload=payload)))
    event = next(remote.events())
    assert isinstance(event, Ping)
    assert event.payload == payload

    local.receive_data(remote.send(event.response()))
    event = next(local.events())
    assert isinstance(event, Pong)
    assert event.payload == payload


def test_unsolicited_pong() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)

    payload = b"x" * 23
    server.receive_data(client.send(Pong(payload=payload)))
    event = next(server.events())
    assert isinstance(event, Pong)
    assert event.payload == payload


def test_control_frame_interleaved_with_fragmented_message() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)
    evidence = DeliveryEvidenceCollector()
    observed_types: list[str] = []

    wire_bytes = client.send(
        TextMessage(data="reply:review-1", message_finished=False),
    )
    wire_bytes += client.send(Ping(payload=b"liveness"))
    wire_bytes += client.send(TextMessage(data="", message_finished=True))
    server.receive_data(wire_bytes)

    response = b""
    for event in server.events():
        observed_types.append(type(event).__name__)
        evidence.observe(event)
        if isinstance(event, Ping):
            response = server.send(event.response())

    client.receive_data(response)
    pong = next(client.events())
    assert isinstance(pong, Pong)
    evidence.observe(pong)

    assert observed_types == ["TextMessage", "Ping", "TextMessage"]
    assert evidence.control_round_trips == [(b"liveness", b"liveness")]
    assert evidence.arrived_replies == {"review-1"}
    assert evidence.delivered_replies == set()


def test_one_way_control_frames_are_collected_separately() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)
    evidence = DeliveryEvidenceCollector()

    server.receive_data(client.send(Ping(payload=b"awaiting-pong")))
    evidence.observe(next(server.events()))

    client.receive_data(server.send(Pong(payload=b"unsolicited")))
    evidence.observe(next(client.events()))
    evidence.finish()

    assert evidence.control_round_trips == []
    assert evidence.has_one_way_control_frames is True
    assert evidence.pongs_without_ping == [b"unsolicited"]
    assert evidence.pings_without_pong == [b"awaiting-pong"]


def test_batch_application_ack_requires_each_reply_independently() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)
    evidence = DeliveryEvidenceCollector()

    for message_id in ("review-1", "review-2"):
        server.receive_data(
            client.send(TextMessage(data=f"reply:{message_id}")),
        )
        evidence.observe(next(server.events()))

    client.receive_data(
        server.send(TextMessage(data="ack:review-1,review-2,review-3")),
    )
    evidence.observe(next(client.events()))

    assert evidence.delivered_replies == {"review-1", "review-2"}
    assert evidence.acknowledgments_missing_reply == {"review-3"}


def test_ping_pong_proves_liveness_but_not_application_delivery() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)
    first_evidence = DeliveryEvidenceCollector()

    server.receive_data(
        client.send(TextMessage(data="reply:review-1")),
    )
    first_evidence.observe(next(server.events()))

    server.receive_data(client.send(Ping(payload=b"review-1-liveness")))
    ping = next(server.events())
    first_evidence.observe(ping)
    client.receive_data(server.send(ping.response()))
    first_evidence.observe(next(client.events()))

    assert first_evidence.control_round_trips == [
        (b"review-1-liveness", b"review-1-liveness"),
    ]
    assert first_evidence.arrived_replies == {"review-1"}
    assert first_evidence.delivered_replies == set()
    assert first_evidence.replies_missing_application_ack == {"review-1"}

    confirmed_evidence = DeliveryEvidenceCollector()
    server.receive_data(
        client.send(TextMessage(data="reply:review-2")),
    )
    confirmed_evidence.observe(next(server.events()))
    client.receive_data(server.send(TextMessage(data="ack:review-2")))
    confirmed_evidence.observe(next(client.events()))

    assert confirmed_evidence.control_round_trips == []
    assert confirmed_evidence.delivered_replies == {"review-2"}


@pytest.mark.parametrize("split_message", [True, False])
def test_data(split_message: bool) -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER)

    data = "ƒñö®∂😎"
    server.receive_data(
        client.send(TextMessage(data=data, message_finished=not split_message)),
    )
    event = next(server.events())
    assert isinstance(event, TextMessage)
    assert event.message_finished is not split_message


def test_frame_protocol_gets_fed_garbage() -> None:
    client = Connection(CLIENT)

    payload = b"x" * 23
    frame = b"\x09" + bytearray([len(payload)]) + payload

    client.receive_data(frame)
    event = next(client.events())
    assert isinstance(event, CloseConnection)
    assert event.code == CloseReason.PROTOCOL_ERROR


def test_send_invalid_event() -> None:
    client = Connection(CLIENT)
    with pytest.raises(LocalProtocolError):
        client.send(Request(target="/", host="wsproto"))


def test_receive_data_when_closed() -> None:
    client = Connection(CLIENT)
    client._state = ConnectionState.CLOSED
    with pytest.raises(LocalProtocolError):
        client.receive_data(b"something")
