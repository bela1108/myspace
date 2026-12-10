import random
import tracemalloc
from typing import AsyncIterator, Iterator, List

import httpx
import pytest

from httpx_sse import EventSource


# A deliberately tricky payload: the leading BOM, plus confusable characters
# that must be delivered to downstream consumers byte for byte.
# U+FEFF doubles as an in-content byte order mark once the stream has started.
HOMOGLYPHS = "\ufeff\u200b\u0430\u2028"
UTF8_BOM = b"\xef\xbb\xbf"
SSE_TEXT = (
    f"data: first {HOMOGLYPHS}\n"
    f"id: 1\n"
    f"\n"
    f"event: update\n"
    f"data: second {HOMOGLYPHS}\n"
    f"id: 2\n"
    f"\n"
    # Comment line and a multi-line data field for good measure.
    f": keepalive\n"
    f"data: line one {HOMOGLYPHS}\n"
    f"data: line two\n"
    f"\n"
)
REFERENCE_STREAM = UTF8_BOM + SSE_TEXT.encode("utf-8")


class ChunkedBody(httpx.SyncByteStream):
    def __init__(self, data: bytes, sizes: List[int]) -> None:
        self._data = data
        self._sizes = iter(sizes)

    def __iter__(self) -> Iterator[bytes]:
        pos = 0
        while pos < len(self._data):
            size = next(self._sizes, len(self._data) - pos)
            yield self._data[pos : pos + size]
            pos += size


class AsyncChunkedBody(httpx.AsyncByteStream):
    def __init__(self, data: bytes, sizes: List[int]) -> None:
        self._data = data
        self._sizes = iter(sizes)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        pos = 0
        while pos < len(self._data):
            size = next(self._sizes, len(self._data) - pos)
            yield self._data[pos : pos + size]
            pos += size


def _split_sizes(length: int, rng: random.Random) -> List[int]:
    sizes: List[int] = []
    remaining = length
    while remaining > 0:
        size = rng.randint(1, 117)
        sizes.append(min(size, remaining))
        remaining -= sizes[-1]
    return sizes


def _assert_reference_events(events: List[object]) -> None:
    assert len(events) == 3

    assert events[0].event == "message"
    assert events[0].data == f"first {HOMOGLYPHS}"
    assert events[0].id == "1"

    assert events[1].event == "update"
    assert events[1].data == f"second {HOMOGLYPHS}"
    assert events[1].id == "2"

    assert events[2].event == "message"
    assert events[2].data == f"line one {HOMOGLYPHS}\nline two"
    assert events[2].id == "2"


@pytest.mark.parametrize("cut", range(1, 4), ids=lambda cut: f"bom-cut-{cut}")
def test_bom_split_across_first_three_bytes(cut: int) -> None:
    # The three BOM bytes may be split anywhere; the first event must survive.
    body = ChunkedBody(REFERENCE_STREAM, [cut, 7, 33, 64, 100, 117])
    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=body,
    )
    _assert_reference_events(list(EventSource(response).iter_sse()))


@pytest.mark.parametrize("seed", range(8))
def test_arbitrary_byte_splits_match_whole_stream(seed: int) -> None:
    rng = random.Random(seed)
    sizes = _split_sizes(len(REFERENCE_STREAM), rng)

    whole = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        content=REFERENCE_STREAM,
    )
    expected = list(EventSource(whole).iter_sse())

    chunked = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=ChunkedBody(REFERENCE_STREAM, sizes),
    )
    actual = list(EventSource(chunked).iter_sse())

    assert [(e.event, e.data, e.id) for e in actual] == [
        (e.event, e.data, e.id) for e in expected
    ]
    _assert_reference_events(actual)


@pytest.mark.asyncio
@pytest.mark.parametrize("seed", range(4))
async def test_async_matches_sync_under_byte_splits(seed: int) -> None:
    rng = random.Random(seed)
    sizes = _split_sizes(len(REFERENCE_STREAM), rng)
    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=AsyncChunkedBody(REFERENCE_STREAM, sizes),
    )
    events = [sse async for sse in EventSource(response).aiter_sse()]
    _assert_reference_events(events)


def test_only_outermost_bom_is_consumed() -> None:
    # A second U+FEFF is content and must be preserved character for character.
    stream = (
        UTF8_BOM
        + b"data: a\xef\xbb\xbfb\n\n"
        + b"data: \xef\xbb\xbf\n\n"
    )
    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=ChunkedBody(stream, [2, 5, 117, 3, 19, 117]),
    )
    events = list(EventSource(response).iter_sse())
    assert len(events) == 2
    assert events[0].data == "a\ufeffb"
    assert events[1].data == "\ufeff"


def test_bom_with_crlf_line_endings_across_chunks() -> None:
    stream = UTF8_BOM + b"data: first\r\n\r\ndata: second\r\n\r\n"
    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        # A size of 4 deliberately splits the BOM and every CRLF pair.
        stream=ChunkedBody(stream, [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4]),
    )
    events = list(EventSource(response).iter_sse())
    assert [event.data for event in events] == ["first", "second"]


def test_reconnect_reconsumes_leading_bom() -> None:
    # Each new connection owns its own outermost BOM; reconnecting must yield
    # the same events, IDs and data as reading the stream once in full.
    def connect() -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=ChunkedBody(REFERENCE_STREAM, [1, 17, 43, 99, 117]),
        )

    first = list(EventSource(connect()).iter_sse())
    second = list(EventSource(connect()).iter_sse())

    assert [(e.event, e.data, e.id) for e in first] == [
        (e.event, e.data, e.id) for e in second
    ]
    _assert_reference_events(first)


def test_first_event_delivered_without_waiting_for_second() -> None:
    pulled_after_first_event = False

    class SlowBody(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield UTF8_BOM + b"data: first\n\n"
            nonlocal pulled_after_first_event
            pulled_after_first_event = True
            yield b"data: second\n\n"

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=SlowBody(),
    )
    iterator = iter(EventSource(response).iter_sse())
    first = next(iterator)
    assert first.data == "first"
    assert pulled_after_first_event is False
    second = next(iterator)
    assert second.data == "second"
    assert pulled_after_first_event is True
    iterator.close()


class ReplayingBody(httpx.SyncByteStream):
    """Generates 26k short events over ~520 KiB without storing the stream.

    Each event only carries a short data field so the 26k events stay around
    520 KiB while still exercising every byte-boundary path repeatedly. Event
    and ID attribution are covered by the dedicated tests above.
    """

    event_count = 26_000
    id_cycle = 100
    data_text = "\ufeff"

    def __iter__(self) -> Iterator[bytes]:
        rng = random.Random(20261211)
        pending = bytearray(UTF8_BOM)
        for index in range(self.event_count):
            event = (
                f"id: {index % self.id_cycle}\n"
                f"data: {self.data_text}{index % self.id_cycle}\n\n"
            ).encode("utf-8")
            pending.extend(event)
            while len(pending) >= 117:
                size = rng.randint(1, 117)
                yield bytes(pending[:size])
                del pending[:size]
        while pending:
            size = rng.randint(1, 117)
            yield bytes(pending[:size])
            del pending[:size]


def test_large_replay_uses_bounded_workspace() -> None:
    total_bytes = sum(len(chunk) for chunk in ReplayingBody())
    # Approximately 520 KiB of replayed model output.
    assert 500 * 1024 <= total_bytes <= 540 * 1024

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=ReplayingBody(),
    )

    tracemalloc.start()
    try:
        count = 0
        peak_workspace = 0
        for sse in EventSource(response).iter_sse():
            count += 1
            current, _ = tracemalloc.get_traced_memory()
            peak_workspace = max(peak_workspace, current)
            assert sse.event == "message"
            assert sse.id == str((count - 1) % ReplayingBody.id_cycle)
            assert sse.data == (
                ReplayingBody.data_text + str((count - 1) % ReplayingBody.id_cycle)
            )
        assert count == ReplayingBody.event_count
        # Streaming parsing must not accumulate the ~520 KiB response.
        assert peak_workspace < 512 * 1024
    finally:
        tracemalloc.stop()
