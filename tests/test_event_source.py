from typing import AsyncIterator, Iterator

import httpx
import pytest

from httpx_sse import EventSource
from httpx_sse._decoders import SSEDecoder

# NOTE: the 'whatwg_example*' test cases are inspired by:
# https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation  # noqa: E501


def test_iter_sse_whatwg_example1() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data: YH00\n"
            yield b"data: +2\n"
            yield b"data: 10\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1

    assert events[0].event == "message"
    assert events[0].data == "YH00\n+2\n10"
    assert events[0].id == ""
    assert events[0].retry is None


def test_iter_sse_whatwg_example2() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b": test stream\n"
            yield b"\n"
            yield b"data: first event\n"
            yield b"id: 1\n"
            yield b"\n"
            yield b"data: second event\n"
            yield b"id\n"
            yield b"\n"
            yield b"data:  third event\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 3

    assert events[0].event == "message"
    assert events[0].data == "first event"
    assert events[0].id == "1"
    assert events[0].retry is None

    assert events[1].event == "message"
    assert events[1].data == "second event"
    assert events[1].id == ""
    assert events[1].retry is None

    assert events[2].event == "message"
    assert events[2].data == " third event"
    assert events[2].id == ""
    assert events[2].retry is None


def test_iter_sse_whatwg_example3() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data\n"
            yield b"\n"
            yield b"data\n"
            yield b"data\n"
            yield b"\n"
            yield b"data:\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 2

    assert events[0].event == "message"
    assert events[0].data == ""
    assert events[0].id == ""
    assert events[0].retry is None

    assert events[1].event == "message"
    assert events[1].data == "\n"
    assert events[1].id == ""
    assert events[1].retry is None


def test_iter_sse_whatwg_example4() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data:test\n"
            yield b"\n"
            yield b"data: test\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 2

    assert events[0].event == "message"
    assert events[0].data == "test"
    assert events[0].id == ""
    assert events[0].retry is None

    assert events[1].event == "message"
    assert events[1].data == "test"
    assert events[1].id == ""
    assert events[1].retry is None


def test_iter_sse_event() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"event: logline\n"
            yield b"data: New user connected\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1

    assert events[0].event == "logline"
    assert events[0].data == "New user connected"
    assert events[0].id == ""
    assert events[0].retry is None


def test_iter_sse_id_null() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data: test\n"
            yield b"id: 123\0\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1

    assert events[0].event == "message"
    assert events[0].data == "test"
    assert events[0].id == ""
    assert events[0].retry is None


def test_iter_sse_id_retry() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"retry: 10000\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1

    assert events[0].event == "message"
    assert events[0].data == ""
    assert events[0].id == ""
    assert events[0].retry == 10000


def test_iter_sse_id_retry_invalid() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"retry: 1667a\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 0


@pytest.mark.parametrize(
    "value",
    [
        "",
        "-100",
        "+100",
        " 100",
        "100 ",
        "1_00",
        "0100.0",
        "１００",
    ],
)
def test_iter_sse_retry_requires_ascii_digits(value: str) -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield f"retry: {value}\n\n".encode()

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    assert list(EventSource(response).iter_sse()) == []


@pytest.mark.parametrize("value", ["0", "000", "10000"])
def test_iter_sse_retry_accepts_ascii_digits(value: str) -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield f"retry: {value}\n\n".encode()

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1
    assert events[0].retry == int(value)


def test_iter_sse_retry_is_clamped_to_max_retry() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"retry: 10000\n\nretry: 5000\n\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response, max_retry=8000).iter_sse())
    assert [event.retry for event in events] == [8000, 5000]


def test_iter_sse_invalid_retry_keeps_pending_valid_retry() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"retry: 100\nretry: bad\n\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1
    assert events[0].retry == 100


def test_decoder_rejects_negative_max_retry() -> None:
    with pytest.raises(ValueError, match="max_retry"):
        SSEDecoder(max_retry=-1)


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 5, 8, 100])
def test_iter_sse_chunking_preserves_event_attribution(chunk_size: int) -> None:
    stream = (
        b"id: first\n"
        b"retry: 1200\n"
        b"data: first\n\n"
        b"retry: bad\n"
        b"data: second\n\n"
    )

    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            for index in range(0, len(stream), chunk_size):
                yield stream[index : index + chunk_size]

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert [(event.data, event.id, event.retry) for event in events] == [
        ("first", "first", 1200),
        ("second", "first", None),
    ]


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 20, 100])
def test_iter_sse_cr_chunking_preserves_event_attribution(
    chunk_size: int,
) -> None:
    stream = (
        b"id: one\r"
        b"retry: 100\r"
        b"data: hello\r\n"
        b"\r\n"
        b"retry: bad\r"
        b"data: world\r\n"
        b"\r\n"
    )

    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            for index in range(0, len(stream), chunk_size):
                yield stream[index : index + chunk_size]

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert [(event.data, event.id, event.retry) for event in events] == [
        ("hello", "one", 100),
        ("world", "one", None),
    ]


def test_iter_sse_blank_id_only_line_does_not_dispatch_event() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data: first\nid: first\n\n"
            yield b"id: second\n\n"
            yield b"data: second\n\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert [(event.data, event.id) for event in events] == [
        ("first", "first"),
        ("second", "second"),
    ]


def test_iter_sse_uncommitted_state_does_not_cross_connections() -> None:
    class FirstBody(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data: first\nid: first\nretry: 1000\n"

    class SecondBody(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"data: second\n\n"

    first_response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=FirstBody(),
    )
    assert list(EventSource(first_response).iter_sse()) == []

    second_response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=SecondBody(),
    )
    events = list(EventSource(second_response).iter_sse())
    assert len(events) == 1
    assert events[0].id == ""
    assert events[0].retry is None


def test_iter_sse_unknown_field() -> None:
    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"something: ignore\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 0


def test_unicode_line_separator_not_parsed_as_newline() -> None:
    """Test that Unicode line separator (U+2028) is not parsed as a newline.

    The SSE spec only allows CR, LF, or CRLF as line separators.
    Other Unicode newline characters should be preserved in the data.

    See: https://github.com/florimondmanca/httpx-sse/issues/34
    """

    class Body(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            # U+2028 is LINE SEPARATOR in UTF-8 encoding: \xe2\x80\xa8
            yield b"event: message\n"
            yield b'data: {"text":"Hello\xe2\x80\xa8World"}\n'
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=Body(),
    )

    events = list(EventSource(response).iter_sse())
    assert len(events) == 1

    assert events[0].event == "message"
    # The line separator should be preserved in the data, not treated as a line break
    assert events[0].data == '{"text":"Hello\u2028World"}'
    assert events[0].id == ""
    assert events[0].retry is None


@pytest.mark.asyncio
async def test_aiter_sse() -> None:
    class AsyncBody(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"data: YH00\n"
            yield b"data: +2\n"
            yield b"data: 10\n"
            yield b"\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=AsyncBody(),
    )

    events = [sse async for sse in EventSource(response).aiter_sse()]
    assert len(events) == 1

    assert events[0].event == "message"
    assert events[0].data == "YH00\n+2\n10"
    assert events[0].id == ""
    assert events[0].retry is None
