from __future__ import annotations

import pytest

from wsproto.connection import (
    CLIENT,
    SERVER,
    ApplicationMessageQuota,
    Connection,
    ConnectionState,
    MessageDeliveryState,
)
from wsproto.events import (
    BytesMessage,
    CloseConnection,
    Ping,
    Pong,
    Request,
    TextMessage,
)
from wsproto.extensions import PerMessageDeflate
from wsproto.frame_protocol import CloseReason
from wsproto.utilities import LocalProtocolError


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


def test_application_message_quota_pause_resume_and_control_frames() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=ApplicationMessageQuota(8))

    server.application_message_quota.pause()
    server.receive_data(client.send(TextMessage(data="abc")))
    server.receive_data(client.send(Ping(payload=b"keep-alive")))
    server.receive_data(client.send(BytesMessage(data=b"defg")))

    assert list(server.events()) == [Ping(payload=b"keep-alive")]
    quota = server.application_message_quota
    assert quota.state is MessageDeliveryState.WAITING_DELIVERY
    assert (quota.waiting_events, quota.waiting_bytes) == (2, 7)
    assert quota.delivered_bytes == 0

    server.receive_data(client.send(Pong(payload=b"still-alive")))
    assert list(server.events()) == [Pong(payload=b"still-alive")]
    assert (quota.waiting_events, quota.waiting_bytes) == (2, 7)

    quota.resume()
    events = list(server.events())
    assert events == [
        TextMessage(data="abc"),
        BytesMessage(data=b"defg"),
    ]
    assert quota.state is MessageDeliveryState.DELIVERED
    assert quota.delivered_bytes == 7
    assert (quota.waiting_events, quota.waiting_bytes) == (0, 0)


def test_application_message_quota_buffers_fragments_before_delivery() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=8)

    server.receive_data(client.send(TextMessage(data="abc", message_finished=False)))
    assert list(server.events()) == []
    quota = server.application_message_quota
    assert quota.delivered_bytes == 0
    assert (quota.waiting_events, quota.waiting_bytes) == (1, 3)

    server.receive_data(client.send(TextMessage(data="de", message_finished=False)))
    assert list(server.events()) == []
    assert (quota.waiting_events, quota.waiting_bytes) == (2, 5)
    server.receive_data(client.send(TextMessage(data="fgh")))
    frame = server._proto.received_frame()
    assert frame is not None
    assert server._admit_application_event(frame, quota) is None
    event_iterator = server.events()
    assert (quota.waiting_events, quota.waiting_bytes) == (3, 8)
    assert quota.delivered_bytes == 0

    assert list(event_iterator) == [
        TextMessage(data="abc", message_finished=False),
        TextMessage(data="de", message_finished=False),
        TextMessage(data="fgh"),
    ]
    assert (quota.waiting_events, quota.waiting_bytes) == (0, 0)
    assert quota.delivered_bytes == 8


def test_application_message_quota_stops_before_exceeding_cache_limit() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=5)
    quota = server.application_message_quota

    server.receive_data(client.send(BytesMessage(data=b"ab")))
    server.receive_data(client.send(BytesMessage(data=b"cde")))
    server.receive_data(client.send(BytesMessage(data=b"fgh")))
    server.receive_data(client.send(Ping(payload=b"control")))

    quota.pause()
    assert list(server.events()) == [
        Ping(payload=b"control"),
    ]
    assert (quota.waiting_events, quota.waiting_bytes) == (2, 5)
    assert quota.delivered_bytes == 0
    assert isinstance(quota.blocked_event, BytesMessage)

    quota.resume()
    assert list(server.events()) == [
        BytesMessage(data=b"ab"),
        BytesMessage(data=b"cde"),
        BytesMessage(data=b"fgh"),
    ]
    assert quota.delivered_bytes == 8
    assert quota.blocked_event is None


def test_application_message_quota_rejects_oversized_decoded_message() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=5)

    server.receive_data(client.send(BytesMessage(data=b"abcdef")))
    event = next(server.events())

    assert isinstance(event, CloseConnection)
    assert event.code is CloseReason.MESSAGE_TOO_BIG
    quota = server.application_message_quota
    assert quota.state is MessageDeliveryState.CLOSED_CLEANUP
    assert server.state is ConnectionState.REMOTE_CLOSING
    assert quota.blocked_event is None
    assert (quota.waiting_events, quota.waiting_bytes) == (0, 0)


def test_application_message_quota_allows_empty_message_with_zero_capacity() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=0)

    server.receive_data(client.send(BytesMessage(data=b"")))

    assert list(server.events()) == [BytesMessage(data=b"")]
    assert server.application_message_quota.delivered_bytes == 0


def test_application_message_quota_retains_waiting_events_after_close() -> None:
    client = Connection(CLIENT)
    server = Connection(SERVER, message_quota=8)
    quota = server.application_message_quota

    quota.pause()
    server.receive_data(client.send(TextMessage(data="abc")))
    server.receive_data(client.send(CloseConnection(code=CloseReason.NORMAL_CLOSURE)))

    close_event = next(server.events())
    assert isinstance(close_event, CloseConnection)
    assert quota.state is MessageDeliveryState.CLOSED_CLEANUP
    assert (quota.waiting_events, quota.waiting_bytes) == (1, 3)

    assert list(server.events()) == []
    assert (quota.waiting_events, quota.waiting_bytes) == (1, 3)
    assert quota.clear_waiting() == 3
    assert (quota.waiting_events, quota.waiting_bytes) == (0, 0)


def test_application_message_quota_uses_decoded_compression_output() -> None:
    client_extension = PerMessageDeflate()
    server_extension = PerMessageDeflate()
    client_extension._enabled = True
    server_extension._enabled = True
    client = Connection(CLIENT, extensions=[client_extension])
    server = Connection(SERVER, extensions=[server_extension], message_quota=23)

    payload = b"x" * 23
    compressed_message = client.send(BytesMessage(data=payload))
    assert len(compressed_message) < len(payload)

    server.application_message_quota.pause()
    server.receive_data(compressed_message)
    server.receive_data(client.send(Ping(payload=b"control")))

    quota = server.application_message_quota
    assert list(server.events()) == [Ping(payload=b"control")]
    assert quota.waiting_bytes == 23
    assert quota.waiting_events == 1

    quota.resume()
    assert list(server.events()) == [BytesMessage(data=payload)]
    assert quota.delivered_bytes == 23


def test_application_message_quota_limits_compressed_message_by_decoded_size() -> None:
    client_extension = PerMessageDeflate()
    server_extension = PerMessageDeflate()
    client_extension._enabled = True
    server_extension._enabled = True
    client = Connection(CLIENT, extensions=[client_extension])
    server = Connection(SERVER, extensions=[server_extension], message_quota=10)

    payload = b"x" * 23
    compressed_message = client.send(BytesMessage(data=payload))
    assert len(compressed_message) == 12
    assert len(compressed_message) > 10

    server.receive_data(compressed_message)
    event = next(server.events())

    assert isinstance(event, CloseConnection)
    assert event.code is CloseReason.MESSAGE_TOO_BIG
    assert server.application_message_quota.waiting_bytes == 0
