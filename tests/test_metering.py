"""Tests for optional inbound disclosure metering."""

from __future__ import annotations

from typing import cast

import h11

from wsproto import WSConnection
from wsproto.connection import CLIENT, SERVER, Connection
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    CloseConnection,
    Event,
    Ping,
    Request,
    TextMessage,
)
from wsproto.extensions import PerMessageDeflate
from wsproto.frame_protocol import Opcode
from wsproto.metering import LedgerState, MeteringLedger
from wsproto.utilities import generate_accept_token, normed_header_dict


def _binary_frame(payload: bytes, *, fin: bool = True, opcode: int = 0x2) -> bytes:
    first = opcode | (0x80 if fin else 0)
    assert len(payload) <= 125
    return bytes([first, len(payload)]) + payload


def _enable_deflate() -> PerMessageDeflate:
    extension = PerMessageDeflate()
    extension.finalize("permessage-deflate")
    return extension


def _drain(connection: Connection) -> list[Event]:
    return list(connection.events())


def test_metering_is_off_by_default() -> None:
    client = Connection(CLIENT)
    assert client.meter is None

    server = Connection(SERVER)
    server.receive_data(client.send(BytesMessage(data=b"hello")))
    assert [type(event) for event in server.events()] == [BytesMessage]


def test_no_extension_reports_identity_columns() -> None:
    payload = b"archive-desk collaboration document"
    ledger = MeteringLedger()
    client = Connection(CLIENT)
    server = Connection(SERVER, meter=ledger)

    server.receive_data(client.send(BytesMessage(data=payload)))
    events = _drain(server)

    assert events == [BytesMessage(data=payload)]
    assert ledger.frame_bytes == len(payload)
    assert ledger.received_bytes == len(payload)
    assert ledger.extension_bytes == ledger.frame_bytes
    assert ledger.event_bytes == len(payload)
    assert len(ledger.binary_messages) == 1
    assert ledger.binary_messages[0].complete


def test_same_binary_content_in_two_encodings_has_distinct_ledger_columns() -> None:
    payload = b"archive-desk collaboration document\n" * 40

    identity_ledger = MeteringLedger()
    identity_client = Connection(CLIENT)
    identity_server = Connection(SERVER, meter=identity_ledger)
    identity_server.receive_data(
        identity_client.send(BytesMessage(data=payload)),
    )
    identity_events = _drain(identity_server)

    deflate_ledger = MeteringLedger()
    deflate_client = Connection(CLIENT, extensions=[_enable_deflate()])
    deflate_server = Connection(SERVER, extensions=[_enable_deflate()], meter=deflate_ledger)
    deflate_server.receive_data(deflate_client.send(BytesMessage(data=payload)))
    deflate_events = _drain(deflate_server)

    assert identity_events == [BytesMessage(data=payload)]
    assert deflate_events == [BytesMessage(data=payload)]

    # The frame column follows the encoding: identity carries the raw payload,
    # permessage-deflate carries the compressed payload.
    assert identity_ledger.frame_bytes == len(payload)
    assert deflate_ledger.frame_bytes < len(payload)
    assert identity_ledger.frame_bytes != deflate_ledger.frame_bytes

    # The extension column and the application-event column do not encode the
    # wire representation; both must report the one logical document.
    assert identity_ledger.extension_bytes == len(payload)
    assert deflate_ledger.extension_bytes == len(payload)
    assert identity_ledger.event_bytes == len(payload)
    assert deflate_ledger.event_bytes == len(payload)
    assert identity_ledger.extension_bytes == deflate_ledger.extension_bytes
    assert identity_ledger.event_bytes == deflate_ledger.event_bytes

    identity_ledger.settle()
    deflate_ledger.settle()
    assert identity_ledger.state is LedgerState.CLOSED
    assert deflate_ledger.state is LedgerState.CLOSED


def test_fragmented_compressed_message_keeps_one_settlement() -> None:
    payload = b"archive-desk collaboration document\n" * 20
    first = payload[: len(payload) // 2]
    second = payload[len(first) :]

    ledger = MeteringLedger()
    client = Connection(CLIENT, extensions=[_enable_deflate()])
    server = Connection(SERVER, extensions=[_enable_deflate()], meter=ledger)

    server.receive_data(
        client.send(BytesMessage(data=first, message_finished=False)),
    )
    # Deflate may buffer the first fragment, so its application event can be
    # an empty chunk.  The ledger still records the event honestly.
    assert _drain(server) == [BytesMessage(data=b"", message_finished=False)]
    server.receive_data(client.send(BytesMessage(data=second, message_finished=True)))
    assert _drain(server) == [BytesMessage(data=payload)]

    assert len(ledger.messages) == 1
    message = ledger.messages[0]
    assert message.frame_count == 2
    assert message.extension_bytes == len(payload)
    assert message.event_bytes == len(payload)
    assert message.event_count == 2
    assert message.complete


def test_mid_frame_close_is_settled_as_incomplete() -> None:
    payload = b"x" * 100
    ledger = MeteringLedger()
    client = Connection(CLIENT, meter=ledger)

    frame = _binary_frame(payload)
    client.receive_data(frame[:12])
    events = _drain(client)

    assert events == [
        BytesMessage(data=payload[:10], frame_finished=False, message_finished=False),
    ]
    assert ledger.frame_bytes == len(payload)
    assert ledger.received_bytes == 10
    assert ledger.extension_bytes == 10
    assert ledger.event_bytes == 10

    client.receive_data(None)
    close_events = _drain(client)
    assert close_events == [CloseConnection(code=1006, reason=None)]

    assert ledger.state is LedgerState.INCOMPLETE
    assert ledger.complete is False
    assert ledger.close_code == 1006
    assert ledger.frames[0].complete is False
    assert ledger.messages[0].complete is False


def test_buffered_data_observed_after_eof_is_still_metered() -> None:
    payload = b"buffered document"
    ledger = MeteringLedger()
    client = Connection(CLIENT, meter=ledger)

    client.receive_data(_binary_frame(payload))
    client.receive_data(None)
    events = _drain(client)

    assert events == [
        CloseConnection(code=1006, reason=None),
        BytesMessage(data=payload),
    ]
    assert ledger.frame_bytes == len(payload)
    assert ledger.extension_bytes == len(payload)
    assert ledger.event_bytes == len(payload)
    assert ledger.state is LedgerState.CLOSED


def test_next_message_on_same_connection_is_settled_separately() -> None:
    first = b"first document"
    second = b"second document"
    ledger = MeteringLedger()
    client = Connection(CLIENT, meter=ledger)

    client.receive_data(_binary_frame(first) + _binary_frame(second))
    events = _drain(client)

    assert events == [BytesMessage(data=first), BytesMessage(data=second)]
    assert len(ledger.messages) == 2
    assert ledger.messages[0].frame_bytes == len(first)
    assert ledger.messages[0].event_bytes == len(first)
    assert ledger.messages[1].frame_bytes == len(second)
    assert ledger.messages[1].event_bytes == len(second)
    assert ledger.frame_bytes == len(first) + len(second)
    assert ledger.event_bytes == len(first) + len(second)


def test_control_frames_are_evidence_but_not_binary_disclosure() -> None:
    payload = b"document"
    ledger = MeteringLedger()
    client = Connection(CLIENT, meter=ledger)

    client.receive_data(_binary_frame(b"ping payload", opcode=0x9) + _binary_frame(payload))
    events = _drain(client)

    assert events == [Ping(payload=b"ping payload"), BytesMessage(data=payload)]
    assert len(ledger.frames) == 2
    assert ledger.frames[0].message_index is None
    assert len(ledger.binary_messages) == 1
    assert ledger.frame_bytes == len(payload)
    assert ledger.event_bytes == len(payload)


def test_aggregate_columns_count_binary_rows_only() -> None:
    text = b"text document"
    binary = b"binary document"
    ledger = MeteringLedger()
    client = Connection(CLIENT, meter=ledger)

    client.receive_data(_binary_frame(text, opcode=0x1) + _binary_frame(binary))
    assert [type(event) for event in client.events()] == [TextMessage, BytesMessage]

    assert [message.opcode for message in ledger.messages] == [
        Opcode.TEXT,
        Opcode.BINARY,
    ]
    assert ledger.frame_bytes == len(binary)
    assert ledger.extension_bytes == len(binary)
    assert ledger.event_bytes == len(binary)
    assert ledger.totals().event_bytes == len(text) + len(binary)


def test_wsconnection_forwards_meter_to_established_connection() -> None:
    payload = b"post-handshake document"
    ledger = MeteringLedger()
    client = WSConnection(CLIENT, meter=ledger)

    server = h11.Connection(h11.SERVER)
    server.receive_data(client.send(Request(host="localhost", target="/")))
    request = cast("h11.Request", server.next_event())
    request_headers = normed_header_dict(request.headers)
    response = h11.InformationalResponse(
        status_code=101,
        headers=[
            (b"connection", b"Upgrade"),
            (b"upgrade", b"websocket"),
            (b"Sec-WebSocket-Accept", generate_accept_token(request_headers[b"sec-websocket-key"])),
        ],
    )
    client.receive_data(server.send(response))
    events = list(client.events())
    assert events == [AcceptConnection()]

    assert client.connection is not None
    assert client.connection.meter is ledger
    client.receive_data(_binary_frame(payload))
    assert [type(event) for event in client.events()] == [BytesMessage]
    assert ledger.event_bytes == len(payload)
