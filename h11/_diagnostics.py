"""Optional, privacy-preserving connection evidence.

This module deliberately records metadata only.  Header field values and
message bodies are never retained: a header is represented solely by its
normalized name, the number of times it occurred, and the event number of the
message that carried it.
"""

import re
from dataclasses import dataclass
from typing import cast, Dict, Iterator, List, Optional, Tuple, Type, Union

from ._abnf import field_name
from ._events import (
    Event,
    InformationalResponse,
    Request,
    Response,
)
from ._headers import Headers
from ._util import Sentinel

__all__ = [
    "HeaderEvidence",
    "EventEvidence",
    "CycleEvidence",
    "TerminationReport",
    "EvidenceLog",
    "TerminationReason",
]


REQUEST = "Request"
INFORMATIONAL_RESPONSE = "InformationalResponse"
RESPONSE = "Response"
INCOMPLETE_MESSAGE = "IncompleteMessage"


class TerminationReason:
    """Reasons that can appear in :attr:`TerminationReport.reason`."""

    PEER_CLOSED = "peer_closed"
    LOCAL_CLOSED = "local_closed"
    PEER_CLOSED_INCOMPLETE = "peer_closed_incomplete"
    RECEIVE_BUFFER_TOO_LONG = "receive_buffer_too_long"
    REMOTE_PROTOCOL_ERROR = "remote_protocol_error"
    LOCAL_PROTOCOL_ERROR = "local_protocol_error"
    SEND_FAILED = "send_failed"


_HEADER_WITH_VALUE_RE = re.compile(
    ("^(?P<field_name>" + field_name + ")\\s*:").encode("ascii")
)


@dataclass(frozen=True)
class HeaderEvidence:
    """A header name and how often it occurred in one message.

    ``name`` is the lowercased field name used by h11.  The value is not
    recorded.
    """

    name: bytes
    count: int
    event_number: int

    @property
    def occurrences(self) -> int:
        """Alias for :attr:`count`."""

        return self.count

    @property
    def event_id(self) -> int:
        """Alias for :attr:`event_number`."""

        return self.event_number


@dataclass(frozen=True)
class EventEvidence:
    """Metadata for a single processed or incomplete event."""

    event_number: int
    event_type: str
    role: Type[Sentinel]
    headers: Tuple[HeaderEvidence, ...] = ()

    @property
    def event_id(self) -> int:
        """Alias for :attr:`event_number`."""

        return self.event_number

    @property
    def kind(self) -> str:
        """A stable lowercase description of the event type."""

        return {
            REQUEST: "request",
            INFORMATIONAL_RESPONSE: "informational_response",
            RESPONSE: "response",
            INCOMPLETE_MESSAGE: "incomplete_message",
        }.get(self.event_type, self.event_type.lower())


def _select_events(
    events: Tuple[EventEvidence, ...], event_type: str
) -> Tuple[EventEvidence, ...]:
    return tuple(event for event in events if event.event_type == event_type)


def _header_evidence(headers: Headers, event_number: int) -> Tuple[HeaderEvidence, ...]:
    counts: Dict[bytes, int] = {}
    order: List[bytes] = []
    for name, _value in headers:
        if name not in counts:
            order.append(name)
            counts[name] = 0
        counts[name] += 1
    return tuple(
        HeaderEvidence(name=name, count=counts[name], event_number=event_number)
        for name in order
    )


def _partial_header_evidence(
    partial: bytes, event_number: int
) -> Tuple[HeaderEvidence, ...]:
    """Extract names from a possibly incomplete request/response header block.

    The first line is the request/status line and is skipped.  Complete header
    lines, including a final line without its terminating CRLF, are counted.
    Values are discarded immediately.
    """

    lines = partial.split(b"\n")
    if len(lines) < 2:
        return ()

    counts: Dict[bytes, int] = {}
    order: List[bytes] = []
    for line in lines[1:]:
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line:
            break
        if line[:1] in (b" ", b"\t"):
            continue
        match = _HEADER_WITH_VALUE_RE.match(line)
        if match is None:
            continue
        name = match.group("field_name").lower()
        if name not in counts:
            order.append(name)
            counts[name] = 0
        counts[name] += 1

    return tuple(
        HeaderEvidence(name=name, count=counts[name], event_number=event_number)
        for name in order
    )


@dataclass(frozen=True)
class TerminationReport:
    """What was known about a connection when it terminated.

    The report contains the role states, the event number that ended the
    connection, and header metadata for the events in that cycle.  Values are
    intentionally absent.
    """

    cycle_number: int
    reason: str
    event_number: int
    our_role: Type[Sentinel]
    their_role: Type[Sentinel]
    our_state: Type[Sentinel]
    their_state: Type[Sentinel]
    events: Tuple[EventEvidence, ...] = ()
    error_type: Optional[str] = None
    error_status_hint: Optional[int] = None

    @property
    def event_id(self) -> int:
        """Alias for :attr:`event_number`."""

        return self.event_number

    @property
    def states(self) -> Dict[Type[Sentinel], Type[Sentinel]]:
        return {self.our_role: self.our_state, self.their_role: self.their_state}

    @property
    def headers(self) -> Tuple[HeaderEvidence, ...]:
        return tuple(header for event in self.events for header in event.headers)

    @property
    def requests(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, REQUEST)

    @property
    def informational_responses(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, INFORMATIONAL_RESPONSE)

    @property
    def final_responses(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, RESPONSE)

    @property
    def incomplete_messages(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, INCOMPLETE_MESSAGE)


@dataclass(frozen=True)
class CycleEvidence:
    """Evidence collected for one request/response cycle."""

    cycle_number: int
    events: Tuple[EventEvidence, ...] = ()
    termination: Optional[TerminationReport] = None

    @property
    def headers(self) -> Tuple[HeaderEvidence, ...]:
        return tuple(header for event in self.events for header in event.headers)

    @property
    def requests(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, REQUEST)

    @property
    def informational_responses(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, INFORMATIONAL_RESPONSE)

    @property
    def final_responses(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, RESPONSE)

    @property
    def incomplete_messages(self) -> Tuple[EventEvidence, ...]:
        return _select_events(self.events, INCOMPLETE_MESSAGE)


class EvidenceLog:
    """An opt-in collection of per-cycle connection evidence.

    ``completed`` holds cycles archived by
    :meth:`Connection.start_next_cycle`.  ``current`` is the cycle still in
    progress.  Iterating over the log yields completed cycles followed by the
    current cycle.
    """

    def __init__(self, enabled: bool = True) -> None:
        self._enabled = enabled
        self._cycle_number = 1
        self._events: List[EventEvidence] = []
        self._termination: Optional[TerminationReport] = None
        self._completed: List[CycleEvidence] = []

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _enable(self) -> None:
        self._enabled = True

    def _set_cycle(self, cycle_number: int) -> None:
        self._cycle_number = cycle_number

    @property
    def current(self) -> CycleEvidence:
        return CycleEvidence(
            cycle_number=self._cycle_number,
            events=tuple(self._events),
            termination=self._termination,
        )

    @property
    def completed(self) -> Tuple[CycleEvidence, ...]:
        return tuple(self._completed)

    @property
    def archived(self) -> Tuple[CycleEvidence, ...]:
        return self.completed

    @property
    def cycles(self) -> Tuple[CycleEvidence, ...]:
        return self.completed + (self.current,)

    @property
    def termination_report(self) -> Optional[TerminationReport]:
        return self._termination

    @property
    def termination(self) -> Optional[TerminationReport]:
        return self._termination

    def report(self) -> Optional[TerminationReport]:
        return self._termination

    def _start_next_cycle(self) -> None:
        if not self._enabled:
            return
        self._completed.append(self.current)
        self._cycle_number += 1
        self._events = []
        self._termination = None

    def _record_event(
        self, role: Type[Sentinel], event: Event, event_number: int
    ) -> None:
        if not self._enabled:
            return

        headers: Tuple[HeaderEvidence, ...] = ()
        if type(event) in (Request, InformationalResponse, Response):
            header_event = cast(Union[Request, InformationalResponse, Response], event)
            headers = _header_evidence(header_event.headers, event_number)
        self._events.append(
            EventEvidence(
                event_number=event_number,
                event_type=type(event).__name__,
                role=role,
                headers=headers,
            )
        )

    def _record_incomplete(
        self,
        role: Type[Sentinel],
        event_number: int,
        partial: bytes,
        parse_headers: bool,
    ) -> None:
        if not self._enabled:
            return
        headers = (
            _partial_header_evidence(partial, event_number) if parse_headers else ()
        )
        self._events.append(
            EventEvidence(
                event_number=event_number,
                event_type=INCOMPLETE_MESSAGE,
                role=role,
                headers=headers,
            )
        )

    def _record_termination(
        self,
        reason: str,
        event_number: int,
        our_role: Type[Sentinel],
        their_role: Type[Sentinel],
        our_state: Type[Sentinel],
        their_state: Type[Sentinel],
        error_type: Optional[str] = None,
        error_status_hint: Optional[int] = None,
    ) -> None:
        if not self._enabled or self._termination is not None:
            return
        self._termination = TerminationReport(
            cycle_number=self._cycle_number,
            reason=reason,
            event_number=event_number,
            our_role=our_role,
            their_role=their_role,
            our_state=our_state,
            their_state=their_state,
            events=tuple(self._events),
            error_type=error_type,
            error_status_hint=error_status_hint,
        )

    def __iter__(self) -> Iterator[CycleEvidence]:
        return iter(self.cycles)

    def __len__(self) -> int:
        return len(self._completed) + 1

    def __getitem__(self, index: int) -> CycleEvidence:
        return self.cycles[index]
