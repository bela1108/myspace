"""
wsproto/metering
~~~~~~~~~~~~~~~~

Optional, opt-in accounting of inbound binary message disclosure.

Metering is disabled unless a :class:`MeteringLedger` is passed to
:class:`wsproto.connection.Connection` or :class:`wsproto.WSConnection`.
It deliberately keeps three independent quantities so that wire size and
application-visible size can be reconciled:

``frame_bytes``
    The payload length declared by the frame header(s), i.e. the bytes the
    frame says it carries before any extension has run.  With
    permessage-deflate this is the compressed length.

``extension_bytes``
    The number of bytes produced by the extension chain (after unmasking and
    extension processing, before the message decoder).  With no extension
    enabled this is the payload bytes that were actually received.

``event_bytes``
    The number of payload bytes exposed to the application through
    :class:`wsproto.events.BytesMessage` events.  This is only known while
    the application consumes :meth:`wsproto.connection.Connection.events`.

The ledger keeps per-frame and per-event evidence as well as one row per data
message, so consecutive messages on a connection are settled separately.  If
the connection closes while a frame or message is still open, those open
entries are finalized and the ledger is marked :attr:`LedgerState.INCOMPLETE`.

wsproto parses frames lazily, so drain ``Connection.events()`` before reading
the ledger; the frame and extension columns are populated as frames are parsed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .events import BytesMessage, CloseConnection, Event, Ping, Pong, TextMessage
from .frame_protocol import Opcode


class LedgerState(Enum):
    """Lifecycle of a :class:`MeteringLedger`."""

    #: The connection is still open and the ledger may receive more evidence.
    OPEN = "open"
    #: The connection closed with every frame and message fully settled.
    CLOSED = "closed"
    #: The connection closed while a frame or message was still open.
    INCOMPLETE = "incomplete"


@dataclass
class FrameEntry:
    """Evidence for a single inbound frame."""

    #: 1-based position of this frame in the connection's inbound stream.
    index: int
    #: Frame opcode.
    opcode: Opcode
    #: Whether the frame carries the FIN bit.
    fin: bool
    #: Payload length declared by the frame header.
    payload_length: int
    #: Payload bytes actually received so far (may be less than
    #: ``payload_length`` when the connection closes mid-frame).
    received: int = 0
    #: Bytes emitted by the extension chain for this frame, including any
    #: message-completion tail emitted by an extension.
    extension_bytes: int = 0
    #: Whether the whole frame payload was consumed.
    complete: bool = False
    #: Index of the data message this frame belongs to, or ``None`` for
    #: control frames.
    message_index: int | None = None


@dataclass
class MessageEntry:
    """Evidence for one data message, settled independently of its neighbours."""

    #: 1-based position of this message in the connection's inbound stream.
    index: int
    #: ``BINARY`` or ``TEXT``.
    opcode: Opcode
    #: Sum of header-declared payload lengths of the message's frames.
    frame_bytes: int = 0
    #: Sum of payload bytes actually received for the message's frames.
    received_bytes: int = 0
    #: Sum of bytes emitted by the extension chain for the message's frames.
    extension_bytes: int = 0
    #: Payload bytes exposed to the application in message events.
    event_bytes: int = 0
    #: Number of message events delivered for this message.
    event_count: int = 0
    #: Number of frames that make up this message.
    frame_count: int = 0
    #: Whether a final (``message_finished=True``) event was delivered.
    complete: bool = False


@dataclass(frozen=True)
class EventEntry:
    """Evidence for one event yielded to the application."""

    #: 1-based position of this event in the connection's inbound stream.
    index: int
    #: Event class name, e.g. ``"BytesMessage"`` or ``"CloseConnection"``.
    kind: str
    #: Payload bytes observed for this event.
    data_bytes: int
    #: Data message this event belongs to, if any.
    message_index: int | None = None
    #: ``Message.frame_finished`` for message events.
    frame_finished: bool | None = None
    #: ``Message.message_finished`` for message events.
    message_finished: bool | None = None


@dataclass(frozen=True)
class DisclosureTotals:
    """The three disclosure columns plus their supporting counts."""

    frame_bytes: int
    received_bytes: int
    extension_bytes: int
    event_bytes: int
    event_count: int
    frame_count: int
    message_count: int


class MeteringLedger:
    """
    Accumulates optional evidence about inbound binary message disclosure.

    Pass an instance to :class:`wsproto.connection.Connection` (or
    :class:`wsproto.WSConnection`) to enable metering.  Without one, wsproto
    does no metering work at all.

    The public lists (:attr:`frames`, :attr:`messages`, :attr:`events`) are the
    ledger itself; entries are appended as evidence arrives and open entries are
    mutated in place until they are complete.

    ``messages`` contains both binary and text data rows.  The aggregate
    ``frame_bytes``, ``extension_bytes``, and ``event_bytes`` properties count
    binary rows only; use :meth:`totals` to select another opcode.
    """

    def __init__(self) -> None:
        self.close_code: int | None = None
        self.close_reason: str | None = None
        self.frames: list[FrameEntry] = []
        self.messages: list[MessageEntry] = []
        self.events: list[EventEntry] = []

        self._transport_closed = False
        self._open_frame: FrameEntry | None = None
        self._open_message: MessageEntry | None = None
        self._next_frame = 0
        self._next_message = 0
        self._next_event = 0

    @property
    def state(self) -> LedgerState:
        """Current ledger state, derived from the evidence collected so far."""
        if not self._transport_closed:
            return LedgerState.OPEN
        if self._open_frame is not None or self._open_message is not None or any(not m.complete for m in self.messages):
            return LedgerState.INCOMPLETE
        return LedgerState.CLOSED

    @property
    def binary_messages(self) -> list[MessageEntry]:
        """Data message rows that carry ``BINARY`` payloads."""
        return [m for m in self.messages if m.opcode is Opcode.BINARY]

    @property
    def binary_totals(self) -> DisclosureTotals:
        """Aggregate binary disclosure columns."""
        return self._totals(self.binary_messages)

    def totals(self, opcode: Opcode | None = None) -> DisclosureTotals:
        """Aggregate columns for a message opcode, or all data messages."""
        messages = self.messages
        if opcode is not None:
            messages = [m for m in messages if m.opcode is opcode]
        return self._totals(messages)

    @staticmethod
    def _totals(messages: list[MessageEntry]) -> DisclosureTotals:
        return DisclosureTotals(
            frame_bytes=sum(m.frame_bytes for m in messages),
            received_bytes=sum(m.received_bytes for m in messages),
            extension_bytes=sum(m.extension_bytes for m in messages),
            event_bytes=sum(m.event_bytes for m in messages),
            event_count=sum(m.event_count for m in messages),
            frame_count=sum(m.frame_count for m in messages),
            message_count=len(messages),
        )

    @property
    def frame_bytes(self) -> int:
        """Header-declared payload bytes of binary messages."""
        return self.binary_totals.frame_bytes

    @property
    def received_bytes(self) -> int:
        """Actually received binary payload bytes, pre-extension."""
        return self.binary_totals.received_bytes

    @property
    def extension_bytes(self) -> int:
        """Binary payload bytes after extension processing."""
        return self.binary_totals.extension_bytes

    @property
    def event_bytes(self) -> int:
        """Binary payload bytes observed in application events."""
        return self.binary_totals.event_bytes

    @property
    def event_count(self) -> int:
        """Number of binary message events observed by the application."""
        return self.binary_totals.event_count

    @property
    def complete(self) -> bool:
        """Whether the ledger is settled and every message is complete."""
        return self.state is LedgerState.CLOSED

    def settle(self, code: int | None = None, reason: str | None = None) -> None:
        """Finalize the ledger as if the connection had closed."""
        self._close(code, reason)

    def _open_frame_entry(self, opcode: Opcode, fin: bool, payload_length: int) -> None:
        message_index = self._resolve_message(opcode)
        self._next_frame += 1
        entry = FrameEntry(
            index=self._next_frame,
            opcode=opcode,
            fin=fin,
            payload_length=payload_length,
            message_index=message_index,
        )
        self.frames.append(entry)
        self._open_frame = entry

        if message_index is not None:
            message = self.messages[message_index - 1]
            message.frame_bytes += payload_length
            message.frame_count += 1

    def _resolve_message(self, opcode: Opcode) -> int | None:
        if opcode is Opcode.BINARY or opcode is Opcode.TEXT:
            # A new data message before the previous one finished is a protocol
            # error; leave the old row as incomplete rather than merging them.
            self._open_message = None
            self._next_message += 1
            self._open_message = MessageEntry(
                index=self._next_message,
                opcode=opcode,
            )
            self.messages.append(self._open_message)
            return self._next_message

        if opcode is Opcode.CONTINUATION:
            if self._open_message is None:
                return None
            return self._open_message.index

        return None

    def _record_frame_chunk(
        self,
        received: int,
        extension_bytes: int,
        finished: bool,
    ) -> None:
        entry = self._open_frame
        if entry is None:
            return

        entry.received += received
        entry.extension_bytes += extension_bytes
        if entry.message_index is not None:
            message = self.messages[entry.message_index - 1]
            message.received_bytes += received
            message.extension_bytes += extension_bytes

        if finished:
            entry.complete = True
            self._open_frame = None

    def _record_event(self, event: Event) -> None:
        if isinstance(event, (BytesMessage, TextMessage)):
            data = event.data
            if isinstance(data, (bytes, bytearray)):
                data_bytes = len(data)
            else:
                data_bytes = len(data.encode("utf-8"))
            message = self._open_message
            message_index = None if message is None else message.index
            entry = EventEntry(
                index=self._next_event + 1,
                kind=type(event).__name__,
                data_bytes=data_bytes,
                message_index=message_index,
                frame_finished=event.frame_finished,
                message_finished=event.message_finished,
            )
            self._next_event += 1
            self.events.append(entry)

            if message is not None:
                message.event_bytes += data_bytes
                message.event_count += 1
                if event.message_finished:
                    message.complete = True
                    self._open_message = None
            return

        if isinstance(event, (Ping, Pong)):
            data_bytes = len(event.payload)
        elif isinstance(event, CloseConnection):
            data_bytes = (
                0
                if event.reason is None
                else len(
                    event.reason.encode("utf-8"),
                )
            )
        else:  # pragma: no cover - Connection only yields the events above
            return

        self._next_event += 1
        self.events.append(
            EventEntry(
                index=self._next_event,
                kind=type(event).__name__,
                data_bytes=data_bytes,
            ),
        )
        if isinstance(event, CloseConnection):
            self._close(event.code, event.reason)

    def _close(self, code: int | None = None, reason: str | None = None) -> None:
        if self._transport_closed:
            return

        self._transport_closed = True
        self.close_code = code
        self.close_reason = reason
