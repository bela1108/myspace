from typing import Set

import pytest

from .._connection import Connection
from .._diagnostics import EventEvidence
from .._events import (
    ConnectionClosed,
    EndOfMessage,
    InformationalResponse,
    Request,
    Response,
)
from .._state import ERROR, SERVER
from .._util import RemoteProtocolError


def _names(event: EventEvidence) -> Set[bytes]:
    return {header.name for header in event.headers}


def test_termination_report_uses_the_second_cycle_on_keep_alive() -> None:
    conn = Connection(SERVER, record_evidence=True)

    conn.receive_data(
        b"GET /first HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"X-First: first-value\r\n"
        b"\r\n"
    )
    assert type(conn.next_event()) is Request
    assert type(conn.next_event()) is EndOfMessage
    conn.send(
        Response(
            status_code=200,
            headers=[("Content-Length", "0"), ("X-First-Response", "first")],
        )
    )
    conn.send(EndOfMessage())

    conn.start_next_cycle()
    assert len(conn.evidence.completed) == 1
    first_cycle = conn.evidence.completed[0]
    assert first_cycle.cycle_number == 1

    conn.receive_data(
        b"GET /second HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"X-Second: second-value\r\n"
        b"\r\n"
    )
    assert type(conn.next_event()) is Request
    assert type(conn.next_event()) is EndOfMessage
    conn.send(Response(status_code=204, headers=[("X-Second-Response", "second")]))
    conn.send(EndOfMessage())
    conn.receive_data(b"")
    assert conn.next_event() == ConnectionClosed()

    report = conn.termination_report
    assert report is not None
    assert report.cycle_number == 2
    assert report.reason == "peer_closed"
    assert report.event_number == 5
    assert {header.name for header in report.headers} == {
        b"host",
        b"x-second",
        b"x-second-response",
    }
    assert b"x-first" not in {header.name for header in report.headers}
    assert b"x-first-response" not in {header.name for header in report.headers}

    assert report.requests[0].event_number == 1
    assert report.final_responses[0].event_number == 3
    assert _names(report.requests[0]) == {b"host", b"x-second"}
    assert "second-value" not in repr(report)

    assert first_cycle.termination is None
    assert {header.name for header in first_cycle.headers} == {
        b"host",
        b"x-first",
        b"content-length",
        b"x-first-response",
    }


def test_informational_and_final_responses_are_attributed_separately() -> None:
    conn = Connection(SERVER, record_evidence=True)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert type(conn.next_event()) is Request
    assert type(conn.next_event()) is EndOfMessage

    conn.send(
        Response(
            status_code=200,
            headers=[("Content-Length", "0"), ("X-Final", "final")],
        )
    )
    conn.send(EndOfMessage())
    conn.receive_data(b"")
    assert conn.next_event() == ConnectionClosed()

    report = conn.termination_report
    assert report is not None
    assert report.informational_responses == ()
    assert report.final_responses[0].event_number == 3
    assert _names(report.final_responses[0]) == {b"content-length", b"x-final"}


def test_informational_response_headers_keep_their_event_number() -> None:
    conn = Connection(SERVER, record_evidence=True)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert type(conn.next_event()) is Request
    assert type(conn.next_event()) is EndOfMessage

    conn.send(InformationalResponse(status_code=100, headers=[("X-Info", "continue")]))
    conn.send(
        Response(
            status_code=200,
            headers=[("Content-Length", "0"), ("X-Final", "final")],
        )
    )
    conn.send(EndOfMessage())
    conn.receive_data(b"")
    assert conn.next_event() == ConnectionClosed()

    report = conn.termination_report
    assert report is not None
    assert report.informational_responses[0].event_number == 3
    assert report.final_responses[0].event_number == 4
    assert _names(report.informational_responses[0]) == {b"x-info"}
    assert _names(report.final_responses[0]) == {b"content-length", b"x-final"}


def test_partial_header_block_is_reported_as_incomplete_message() -> None:
    conn = Connection(SERVER, record_evidence=True)
    conn.receive_data(
        b"GET /oops HTTP/1.1\r\n" b"Host: example.com\r\n" b"X-Partial: secret-value"
    )
    conn.receive_data(b"")

    with pytest.raises(RemoteProtocolError):
        conn.next_event()

    report = conn.termination_report
    assert report is not None
    assert report.reason == "peer_closed_incomplete"
    assert report.their_state is ERROR
    assert report.incomplete_messages[0].event_number == 1
    assert _names(report.incomplete_messages[0]) == {b"host", b"x-partial"}
    assert "secret-value" not in repr(report)


def test_duplicate_header_counts_and_values_are_not_retained() -> None:
    conn = Connection(SERVER, record_evidence=True)
    conn.receive_data(
        b"GET / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"X-Repeat: secret-one\r\n"
        b"X-Repeat: secret-two\r\n"
        b"\r\n"
    )
    assert type(conn.next_event()) is Request

    request = conn.evidence.current.requests[0]
    repeat = [header for header in request.headers if header.name == b"x-repeat"]
    assert len(repeat) == 1
    assert repeat[0].count == 2
    assert repeat[0].event_number == 1
    assert "secret-one" not in repr(conn.evidence.current)
    assert "secret-two" not in repr(conn.evidence.current)


def test_evidence_is_optional_and_does_not_change_normal_behavior() -> None:
    conn = Connection(SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert type(conn.next_event()) is Request
    assert type(conn.next_event()) is EndOfMessage
    assert conn.evidence.enabled is False
    assert conn.termination_report is None
    assert conn.evidence.current.events == ()
