from typing import List

import pytest

from .._connection import NEED_DATA, PAUSED, Connection
from .._events import Data, EndOfMessage, Event, Request, Response
from .._state import CLIENT
from ..trailers import (
    APPROVED,
    INCOMPLETE_TRAILERS,
    INVALID_SIGNOFF,
    MISSING_SIGNOFF,
    MISSING_TRAILERS,
    PUBLIC_ROUTE,
    SCRATCH_ROUTE,
    SIGNOFF_NOT_DECLARED,
    VAULT_ROUTE,
    DeliveryRelay,
    DeliveryStateError,
    TrailerPolicy,
)


def _send_request(conn: Connection) -> None:
    conn.send(
        Request(method="GET", target="/", headers=[("Host", "example.com")])
    )
    conn.send(EndOfMessage())


def _drain(conn: Connection, relay: DeliveryRelay) -> List[object]:
    receipts: List[object] = []
    while True:
        event = conn.next_event()
        if event is NEED_DATA or event is PAUSED:
            break
        assert isinstance(event, Event)
        receipt = relay.feed(event)
        if receipt is not None:
            receipts.append(receipt)
    return receipts


FIRST_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Trailer: X-Trailer-Signoff, X-Diagnostic\r\n"
    b"X-Response: first\r\n"
    b"\r\n"
    b"5\r\nhello\r\n"
    b"0\r\n"
    b"X-Diagnostic: first-only\r\n"
    b"\r\n"
)

SECOND_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Trailer: X-Trailer-Signoff, X-Diagnostic\r\n"
    b"X-Response: second\r\n"
    b"\r\n"
    b"3\r\nabc\r\n"
    b"2\r\nde\r\n"
    b"0\r\n"
    b"X-Trailer-Signoff: valid\r\n"
    b"X-Diagnostic: second-only\r\n"
    b"\r\n"
)


def test_keepalive_entities_get_only_their_own_complete_signed_trailers() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(policy=TrailerPolicy())

    _send_request(conn)
    conn.receive_data(FIRST_RESPONSE)
    first_receipts = _drain(conn, relay)
    assert [receipt.route for receipt in first_receipts] == [SCRATCH_ROUTE]

    conn.start_next_cycle()
    _send_request(conn)
    conn.receive_data(SECOND_RESPONSE)
    second_receipts = _drain(conn, relay)
    assert [receipt.route for receipt in second_receipts] == [VAULT_ROUTE]

    # The first body never reached the evidence vault, but its transport-level
    # conclusion is still available in the internal scratch area.
    assert relay.vault.ids == (2,)
    assert relay.vault.lookup(1) is None
    first_conclusion = relay.scratch.lookup(1)
    assert first_conclusion is not None
    assert first_conclusion.complete is True
    assert first_conclusion.reason == MISSING_SIGNOFF
    assert first_conclusion.body == b"hello"
    assert first_conclusion.declared == (b"x-trailer-signoff", b"x-diagnostic")

    second = relay.vault.lookup(2)
    assert second is not None
    assert second.approved is True
    assert second.body == b"abcde"
    assert second.chunks == (b"abc", b"de")
    # Both fields were declared by this response and both arrived.
    assert second.trailers == (
        (b"x-trailer-signoff", b"valid"),
        (b"x-diagnostic", b"second-only"),
    )
    # Nothing from the first keep-alive cycle leaked into the second entity.
    assert (b"x-diagnostic", b"first-only") not in second.received_trailers
    assert dict(second.response.headers)[b"x-response"] == b"second"


def test_truly_missing_trailer_section_is_a_transport_conclusion() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(policy=TrailerPolicy())
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Trailer-Signoff, X-Diagnostic\r\n"
        b"\r\n"
        b"7\r\npayload\r\n"
        b"0\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(response)
    receipts = _drain(conn, relay)
    assert [receipt.route for receipt in receipts] == [SCRATCH_ROUTE]
    assert len(relay.vault) == 0

    conclusion = relay.scratch.lookup(1)
    assert conclusion is not None
    assert conclusion.reason == MISSING_TRAILERS
    assert conclusion.body == b"payload"
    assert conclusion.declared == (b"x-trailer-signoff", b"x-diagnostic")
    assert conclusion.received_trailers == ()


def test_chunk_split_across_reads_is_accumulated_for_one_entity() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(policy=TrailerPolicy())
    headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Trailer-Signoff\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(headers + b"5\r\nabc")
    _drain(conn, relay)
    conn.receive_data(b"de\r\n0\r\nX-Trailer-Signoff: valid\r\n\r\n")
    receipts = _drain(conn, relay)

    assert [receipt.route for receipt in receipts] == [VAULT_ROUTE]
    entity = relay.vault.lookup(1)
    assert entity is not None
    assert entity.body == b"abcde"
    # ``abc`` and ``de`` are two Data events inside the same chunk.
    assert entity.chunks == (b"abc", b"de")


def test_public_document_keeps_streaming_with_diagnostic_trailers() -> None:
    conn = Connection(our_role=CLIENT)
    outlet_events: List[Event] = []
    relay = DeliveryRelay(stream=outlet_events.append)
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Diagnostic\r\n"
        b"X-Document-Class: public\r\n"
        b"\r\n"
        b"5\r\nhello\r\n"
        b"5\r\nworld\r\n"
        b"0\r\n"
        b"X-Diagnostic: ordinary\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(response)
    receipts = _drain(conn, relay)
    assert [receipt.route for receipt in receipts] == [PUBLIC_ROUTE]
    assert len(relay.vault) == 0
    assert len(relay.scratch) == 0

    assert outlet_events[0].__class__ is Response
    assert outlet_events[1] == Data(data=b"hello", chunk_start=True, chunk_end=True)
    assert outlet_events[2] == Data(data=b"world", chunk_start=True, chunk_end=True)
    assert isinstance(outlet_events[3], EndOfMessage)
    assert outlet_events[3].headers == [(b"x-diagnostic", b"ordinary")]


def test_declared_but_incomplete_trailer_set_is_not_delivered() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(policy=TrailerPolicy())
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Trailer-Signoff, X-Diagnostic\r\n"
        b"\r\n"
        b"1\r\nz\r\n"
        b"0\r\n"
        b"X-Trailer-Signoff: valid\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(response)
    receipts = _drain(conn, relay)
    assert [receipt.route for receipt in receipts] == [SCRATCH_ROUTE]
    conclusion = relay.scratch.lookup(1)
    assert conclusion is not None
    assert conclusion.reason == INCOMPLETE_TRAILERS
    assert conclusion.missing_fields == (b"x-diagnostic",)


def test_undeclared_trailer_field_cannot_sign_off() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(policy=TrailerPolicy())
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Diagnostic\r\n"
        b"\r\n"
        b"1\r\nz\r\n"
        b"0\r\n"
        b"X-Trailer-Signoff: forged\r\n"
        b"X-Diagnostic: ordinary\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(response)
    _drain(conn, relay)
    conclusion = relay.scratch.lookup(1)
    assert conclusion is not None
    assert conclusion.reason == SIGNOFF_NOT_DECLARED
    # The forged field is kept as a diagnostic, never as an associated trailer.
    assert conclusion.trailers == ((b"x-diagnostic", b"ordinary"),)


def test_independent_verifier_can_reject_a_complete_trailer_set() -> None:
    conn = Connection(our_role=CLIENT)
    relay = DeliveryRelay(
        policy=TrailerPolicy(
            verify=lambda permitted, response: dict(permitted)[
                b"x-trailer-signoff"
            ]
            == b"valid"
        )
    )
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Trailer: X-Trailer-Signoff\r\n"
        b"\r\n"
        b"1\r\nz\r\n"
        b"0\r\n"
        b"X-Trailer-Signoff: forged\r\n"
        b"\r\n"
    )

    _send_request(conn)
    conn.receive_data(response)
    _drain(conn, relay)
    conclusion = relay.scratch.lookup(1)
    assert conclusion is not None
    assert conclusion.reason == INVALID_SIGNOFF
    assert len(relay.vault) == 0


def test_data_without_response_is_rejected() -> None:
    relay = DeliveryRelay()
    with pytest.raises(DeliveryStateError):
        relay.feed(Data(data=b"orphan"))
    with pytest.raises(DeliveryStateError):
        relay.feed(EndOfMessage())
