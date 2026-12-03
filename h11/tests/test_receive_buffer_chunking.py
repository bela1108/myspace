"""Receive chunk boundaries must not change the decoded conversation.

The receive buffer may hand back body fragments in whatever sizes the incoming
packets happen to use.  These tests pin that freedom down: for a few small,
entirely fictional conversations we try every receive_data split into one, two
or three chunks, plus the maximally fragmented one-byte-at-a-time plan.
Each conversation sends a normal request first, then feeds the matching
response through a fresh client-side Connection.

Adjacent Data events are merged and their chunk markers are dropped before
comparison, because h11 explicitly allows Data events to be split arbitrarily
by buffering.  Everything else is compared exactly: event order, the protocol
state after every event, trailing bytes, the final stop sentinel, and whether
the connection may be reused.  On failure we report only the shortest
reproduction plan and the first divergence.
"""

import itertools
from typing import (
    Callable,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Type,
    cast,
)

import pytest

from .._connection import Connection, NEED_DATA, PAUSED
from .._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from .._state import CLIENT, SERVER
from .._util import LocalProtocolError, Sentinel

# Exhaustive three-chunk enumeration is deliberately small.  More fragments are
# covered by the one-byte-at-a-time plan below.
MAX_CHUNKS = 3

_END = "<end of stream>"

StateLabel = Tuple[str, ...]
TraceItem = Tuple[Event, StateLabel]


class _Observation(NamedTuple):
    trace: Tuple[TraceItem, ...]
    trailing_data: Tuple[bytes, bool]
    stop: Optional[Type[Sentinel]]
    error: Optional[Tuple[int, str, str]]
    reuse: Tuple[str, StateLabel]


class _Divergence(NamedTuple):
    where: str
    index: Optional[int]
    expected: object
    got: object


class _Conversation(NamedTuple):
    name: str
    request: Request
    response: bytes
    events: Tuple[Event, ...]


def _state_label(states: Dict[Type[Sentinel], Type[Sentinel]]) -> StateLabel:
    return tuple(
        "{}:{}".format(role.__name__, state.__name__)
        for role, state in sorted(states.items(), key=lambda item: item[0].__name__)
    )


def _normalize_trace(raw: Sequence[TraceItem]) -> Tuple[TraceItem, ...]:
    # Semantically the same rules as helpers.normalize_data_events, but the
    # state after each surviving event is kept alongside it.
    out: List[TraceItem] = []
    for event, label in raw:
        if type(event) is Data:
            event = Data(data=bytes(event.data))
            if out and type(out[-1][0]) is Data and out[-1][1] == label:
                previous = cast(Data, out[-1][0])
                out[-1] = (Data(data=previous.data + event.data), label)
                continue
        out.append((event, label))
    return tuple(out)


def _drain(conn: Connection, raw: List[TraceItem]) -> Optional[Type[Sentinel]]:
    while True:
        event = conn.next_event()
        if event is NEED_DATA or event is PAUSED:
            return cast(Type[Sentinel], event)
        event = cast(Event, event)
        raw.append((event, _state_label(dict(conn.states))))
        if type(event) is ConnectionClosed:
            return None


def _reuse_outcome(conn: Connection) -> Tuple[str, StateLabel]:
    before = _state_label(dict(conn.states))
    try:
        conn.start_next_cycle()
    except LocalProtocolError:
        return ("refused", before)
    return ("reused", _state_label(dict(conn.states)))


def _observe(
    make_conn: Callable[[], Connection], chunks: Sequence[bytes], eof: bool
) -> _Observation:
    conn = make_conn()
    raw: List[TraceItem] = []
    stop: Optional[Type[Sentinel]] = None
    error: Optional[Tuple[str, str]] = None
    try:
        for chunk in chunks:
            conn.receive_data(chunk)
            stop = _drain(conn, raw)
        if eof:
            conn.receive_data(b"")
            stop = _drain(conn, raw)
    except Exception as exc:
        error = (type(exc).__name__, str(exc))
    trace = _normalize_trace(raw)
    if error is None:
        reuse = _reuse_outcome(conn)
    else:
        # The exception itself is the divergence; don't obscure it by trying
        # to reuse a connection that never reached a normal stopping point.
        reuse = ("not attempted", _state_label(dict(conn.states)))
    indexed_error = None if error is None else (len(trace), error[0], error[1])
    return _Observation(trace, conn.trailing_data, stop, indexed_error, reuse)


def _chunk_plans(data: bytes) -> Iterable[Tuple[bytes, ...]]:
    # Shortest plans first, so the first failing plan has the fewest chunks
    # among everything already tested.
    yield (data,)
    for cut in range(1, len(data)):
        yield (data[:cut], data[cut:])
    for first, second in itertools.combinations(range(1, len(data)), 2):
        yield (data[:first], data[first:second], data[second:])
    fragmented = tuple(data[i : i + 1] for i in range(len(data)))
    if len(fragmented) > MAX_CHUNKS:
        yield fragmented


def _diff(
    expected: Sequence[object], got: Sequence[object]
) -> Optional[Tuple[int, object, object]]:
    for index in range(max(len(expected), len(got))):
        want = expected[index] if index < len(expected) else _END
        have = got[index] if index < len(got) else _END
        if want != have:
            return (index, want, have)
    return None


def _first_divergence(
    expected_events: Sequence[Event], baseline: _Observation, got: _Observation
) -> Optional[_Divergence]:
    got_events = tuple(event for event, _ in got.trace)
    event_diff = _diff(expected_events, got_events)
    if event_diff is not None:
        return _Divergence("event", *event_diff)

    baseline_labels = tuple(label for _, label in baseline.trace)
    got_labels = tuple(label for _, label in got.trace)
    state_diff = _diff(baseline_labels, got_labels)
    if state_diff is not None:
        return _Divergence("protocol state", *state_diff)

    if baseline.error != got.error:
        raised = got.error if got.error is not None else baseline.error
        assert raised is not None
        return _Divergence("exception", raised[0], baseline.error, got.error)
    if baseline.trailing_data != got.trailing_data:
        return _Divergence(
            "trailing data", None, baseline.trailing_data, got.trailing_data
        )
    if baseline.stop != got.stop:
        return _Divergence(
            "stop sentinel",
            None,
            _stop_name(baseline.stop),
            _stop_name(got.stop),
        )
    if baseline.reuse != got.reuse:
        return _Divergence("reuse", None, baseline.reuse, got.reuse)
    return None


def _stop_name(stop: Optional[Type[Sentinel]]) -> str:
    return "<connection closed>" if stop is None else stop.__name__


def _plan_repr(plan: Sequence[bytes], eof: bool) -> str:
    cuts: List[int] = []
    offset = 0
    for chunk in plan[:-1]:
        offset += len(chunk)
        cuts.append(offset)
    return "{} chunks (sizes {}), cuts at {}, eof {}".format(
        len(plan),
        [len(chunk) for chunk in plan],
        cuts,
        "after final byte" if eof else "not signalled",
    )


def _short(value: object, limit: int = 180) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _fail(
    conversation: _Conversation,
    eof: bool,
    plan: Sequence[bytes],
    divergence: _Divergence,
) -> None:
    if divergence.index is None:
        location = "first divergence in {}".format(divergence.where)
    else:
        location = "first divergence at event index {} ({})".format(
            divergence.index, divergence.where
        )
    pytest.fail(
        "{}: shortest chunk plan is {}; {}: expected {}, got {}".format(
            conversation.name,
            _plan_repr(plan, eof),
            location,
            _short(divergence.expected),
            _short(divergence.got),
        ),
        pytrace=False,
    )


def _shortest_failing_plan(
    plan: Sequence[bytes], fails: Callable[[Tuple[bytes, ...]], bool]
) -> Tuple[bytes, ...]:
    chunks = list(plan)
    while len(chunks) > 1:
        for index in range(len(chunks) - 1):
            candidate = tuple(
                chunks[:index]
                + [chunks[index] + chunks[index + 1]]
                + chunks[index + 2 :]
            )
            if fails(candidate):
                chunks = list(candidate)
                break
        else:
            break
    return tuple(chunks)


_CONVERSATIONS = [
    _Conversation(
        "interim response",
        Request(
            method="GET",
            target="/fiction",
            headers=[("Host", "example.test")],
        ),
        (
            b"HTTP/1.1 100 Continue\r\n"
            b"X-Aside: invented\r\n"
            b"\r\n"
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"4\r\nMyth\r\n"
            b"5\r\nlorem\r\n"
            b"0\r\nX-Trailer: fiction\r\n\r\n"
        ),
        (
            InformationalResponse(
                status_code=100,
                reason=b"Continue",
                headers=[("X-Aside", "invented")],
            ),
            Response(
                status_code=200,
                reason=b"OK",
                headers=[("Transfer-Encoding", "chunked")],
            ),
            Data(data=b"Mythlorem"),
            EndOfMessage(headers=[("X-Trailer", "fiction")]),
        ),
    ),
    _Conversation(
        "HEAD",
        Request(
            method="HEAD",
            target="/colophon",
            headers=[("Host", "example.test")],
        ),
        b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
        (
            Response(
                status_code=200,
                reason=b"OK",
                headers=[("Content-Length", "42")],
            ),
            EndOfMessage(),
        ),
    ),
    _Conversation(
        "normal close",
        Request(
            method="GET",
            target="/finale",
            headers=[("Host", "example.test")],
        ),
        b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nA fabricated epilogue.",
        (
            Response(
                status_code=200,
                reason=b"OK",
                headers=[("Content-Length", "22")],
            ),
            Data(data=b"A fabricated epilogue."),
            EndOfMessage(),
        ),
    ),
]


def _make_client(conversation: _Conversation) -> Callable[[], Connection]:
    def make_conn() -> Connection:
        conn = Connection(CLIENT)
        conn.send(conversation.request)
        conn.send(EndOfMessage())
        return conn

    return make_conn


def _expected_events(conversation: _Conversation, eof: bool) -> Tuple[Event, ...]:
    events = list(conversation.events)
    if eof:
        events.append(ConnectionClosed())
    return tuple(events)


# In a normal conversation EOF can only arrive after the final byte of a
# complete message.  We enumerate both legal positions: no EOF at all (the
# connection stays reusable) and EOF after that final byte (a normal close).
@pytest.mark.parametrize(
    "conversation",
    _CONVERSATIONS,
    ids=[conversation.name for conversation in _CONVERSATIONS],
)
@pytest.mark.parametrize("eof", [False, True], ids=["open", "eof"])
def test_receive_chunking_keeps_business_events(
    conversation: _Conversation, eof: bool
) -> None:
    data = conversation.response
    make_conn = _make_client(conversation)
    expected_events = _expected_events(conversation, eof)

    baseline = _observe(make_conn, (data,), eof)
    assert baseline.trailing_data == (b"", eof)
    if eof:
        assert baseline.trace[-1][0] == ConnectionClosed()
        assert baseline.stop is None
        assert baseline.reuse == ("refused", ("CLIENT:MUST_CLOSE", "SERVER:CLOSED"))
    else:
        assert baseline.trace[-1][0] == conversation.events[-1]
        assert baseline.stop is NEED_DATA
        assert baseline.reuse == ("reused", ("CLIENT:IDLE", "SERVER:IDLE"))

    baseline_divergence = _first_divergence(expected_events, baseline, baseline)
    if baseline_divergence is not None:
        _fail(conversation, eof, (data,), baseline_divergence)

    def fails(plan: Tuple[bytes, ...]) -> bool:
        observation = _observe(make_conn, plan, eof)
        return _first_divergence(expected_events, baseline, observation) is not None

    for plan in _chunk_plans(data):
        if len(plan) == 1:
            continue
        divergence = _first_divergence(
            expected_events, baseline, _observe(make_conn, plan, eof)
        )
        if divergence is None:
            continue
        shortest = _shortest_failing_plan(plan, fails)
        shortest_divergence = _first_divergence(
            expected_events, baseline, _observe(make_conn, shortest, eof)
        )
        assert shortest_divergence is not None
        _fail(conversation, eof, shortest, shortest_divergence)
