"""Bounded, defused parsing of length-framed XML documents.

The wire format handled here is deliberately small: every document is stored
as an unsigned length field followed by exactly that many bytes of ordinary
XML.  The default length field is a four byte big endian integer, but callers
may select another width or byte order.  A batch is an ordered collection of
such documents.  The collection can be supplied as one concatenated stream or
as an iterable of ``(identity, source)`` materials.

The public entry points are :func:`parse_batch` and
:func:`iterparse_batch`.  ``parse_batch`` builds a complete
:class:`BatchResult`; ``iterparse_batch`` exposes events as they are produced.
Both use :mod:`defusedxml.ElementTree` for the actual XML parsing.  In event
mode a material is committed only after its parser has reached the end of the
frame.  Events yielded before an error, an exhausted event budget, or a caller
cancellation remain available as partial evidence, but never make the material
look complete.

All reads go through :meth:`FrameReader._read_exact`, which loops over short
reads and never reads beyond the declared body of the current frame.  Each
frame gets a fresh :class:`FrameBudget`; a failure or budget overrun in one
material therefore does not alter the budget or result object of another.
"""

from __future__ import absolute_import

import hashlib
import inspect
import io
from enum import Enum
from xml.etree.ElementTree import ElementTree as _ElementTree

from .ElementTree import iterparse as _iterparse
from .ElementTree import parse as _parse


DEFAULT_HEADER_SIZE = 4
DEFAULT_CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_FRAME_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SKIP_BYTES = 256 * 1024 * 1024


_STATUS_SYNONYMS = {
    "pending": {"pending", "running", "started"},
    "committed": {"committed", "complete", "completed", "ok", "success", "done"},
    "incomplete": {"incomplete", "truncated", "short", "frame_incomplete"},
    "rejected": {"rejected", "parse_rejected", "parse_error", "invalid", "refused"},
    "cancelled": {"cancelled", "canceled", "aborted"},
    "budget_exceeded": {"budget_exceeded", "over_budget", "budget"},
}


class ItemStatus(str, Enum):
    """Terminal state of one material.

    ``COMMITTED`` is the only state that means the whole frame was seen and
    parsed.  Enum aliases are provided for callers that use slightly different
    spellings.
    """

    PENDING = "pending"
    RUNNING = "pending"
    COMMITTED = "committed"
    COMPLETE = "committed"
    INCOMPLETE = "incomplete"
    TRUNCATED = "incomplete"
    REJECTED = "rejected"
    PARSE_REJECTED = "rejected"
    CANCELLED = "cancelled"
    CANCELED = "cancelled"
    BUDGET_EXCEEDED = "budget_exceeded"

    def __str__(self):
        return self.value

    def __eq__(self, other):
        if isinstance(other, str):
            return other.lower() in _STATUS_SYNONYMS.get(self.value, {self.value})
        return str.__eq__(self, other)

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(self.value)

    @classmethod
    def coerce(cls, value):
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            lowered = value.lower()
            for member in cls:
                if lowered in _STATUS_SYNONYMS.get(member.value, {member.value}):
                    return member
        raise ValueError("unknown item status: {!r}".format(value))


class ArchiveError(Exception):
    """Base class for framed archive errors."""


class FrameError(ArchiveError):
    """A frame could not be read completely."""

    def __init__(
        self,
        message=None,
        identity=None,
        index=None,
        offset=None,
        declared_length=None,
        received=0,
        partial=b"",
        budget=None,
    ):
        super().__init__(message)
        self.message = message
        self.identity = identity
        self.index = index
        self.offset = offset
        self.declared_length = declared_length
        self.received = received
        self.partial = bytes(partial or b"")
        self.budget = budget
        self.can_continue = False

    def __str__(self):
        if self.message:
            return self.message
        return "{} (identity={!r}, declared={!r}, received={!r})".format(
            type(self).__name__, self.identity, self.declared_length, self.received
        )


class IncompleteFrame(FrameError):
    """The stream ended before the declared frame body was available."""


class TruncatedFrame(IncompleteFrame):
    """Alias for :class:`IncompleteFrame`."""


class FrameBudgetExceeded(FrameError):
    """A frame exceeded the byte or event budget assigned to it."""


class ParseRejected(ArchiveError):
    """The frame was complete but its XML was refused by the parser."""

    def __init__(self, message=None, identity=None, index=None, error=None):
        super().__init__(message)
        self.message = message
        self.identity = identity
        self.index = index
        self.error = error

    def __str__(self):
        if self.message:
            return self.message
        return "XML rejected for identity={!r}: {!r}".format(self.identity, self.error)


class CallerCancelled(ArchiveError):
    """The caller stopped consuming a material before it was complete."""

    def __init__(self, message=None, identity=None, index=None):
        super().__init__(message)
        self.message = message
        self.identity = identity
        self.index = index

    def __str__(self):
        if self.message:
            return self.message
        return "consumption cancelled for identity={!r}".format(self.identity)


ArchiveCancelled = CallerCancelled
Cancelled = CallerCancelled


class BudgetExceeded(ArchiveError):
    """Internal budget signal carrying bytes read so far."""

    def __init__(self, message=None, partial=b"", budget=None):
        super().__init__(message)
        self.message = message
        self.partial = bytes(partial or b"")
        self.budget = budget

    def __str__(self):
        return self.message or "frame budget exceeded"


class FrameBudget(object):
    """Limit and accounting object for one frame.

    ``used_bytes`` counts only bytes belonging to the frame body that were
    actually consumed for parsing.  Bytes deliberately skipped after an
    oversized frame are tracked separately, so an unread byte is never charged
    to another material.
    """

    __slots__ = ("max_bytes", "max_events", "used_bytes", "used_events", "skipped_bytes")

    def __init__(self, max_bytes=None, max_events=None):
        self.max_bytes = max_bytes
        self.max_events = max_events
        self.used_bytes = 0
        self.used_events = 0
        self.skipped_bytes = 0

    @property
    def consumed(self):
        return self.used_bytes

    @property
    def bytes_used(self):
        return self.used_bytes

    @property
    def events_used(self):
        return self.used_events

    @property
    def physical_bytes(self):
        return self.used_bytes + self.skipped_bytes

    @property
    def remaining(self):
        if self.max_bytes is None:
            return None
        return max(0, self.max_bytes - self.used_bytes)

    @property
    def exhausted(self):
        return (self.max_bytes is not None and self.used_bytes >= self.max_bytes) or (
            self.max_events is not None and self.used_events >= self.max_events
        )

    def copy(self):
        return FrameBudget(self.max_bytes, self.max_events)

    def charge_bytes(self, amount):
        if amount < 0:
            raise ValueError("amount must not be negative")
        if self.max_bytes is not None and self.used_bytes + amount > self.max_bytes:
            raise BudgetExceeded("byte budget exceeded", budget=self)
        self.used_bytes += amount

    def charge_event(self):
        if self.max_events is not None and self.used_events + 1 > self.max_events:
            raise BudgetExceeded("event budget exceeded", budget=self)
        self.used_events += 1

    def __repr__(self):
        return (
            "FrameBudget(max_bytes={!r}, max_events={!r}, "
            "used_bytes={!r}, used_events={!r})"
        ).format(self.max_bytes, self.max_events, self.used_bytes, self.used_events)


def _as_budget(template, max_bytes=None, max_events=None):
    if template is None:
        budget = FrameBudget()
    elif isinstance(template, FrameBudget):
        budget = template.copy()
    elif isinstance(template, int):
        if template < 0:
            raise ValueError("budget must not be negative")
        budget = FrameBudget(max_bytes=template)
    elif isinstance(template, dict):
        budget = FrameBudget(
            template.get("max_bytes", template.get("bytes")),
            template.get("max_events", template.get("events")),
        )
    else:
        budget = FrameBudget(
            getattr(template, "max_bytes", None), getattr(template, "max_events", None)
        )

    byte_caps = [cap for cap in (budget.max_bytes, max_bytes) if cap is not None]
    event_caps = [cap for cap in (budget.max_events, max_events) if cap is not None]
    budget.max_bytes = min(byte_caps) if byte_caps else None
    budget.max_events = min(event_caps) if event_caps else None
    return budget


class _IdentitySource(object):
    def __init__(self, identities):
        if identities is None:
            self._iterator = None
            self._callable = None
        elif callable(identities):
            self._iterator = None
            self._callable = identities
        elif isinstance(identities, dict):
            self._iterator = iter(identities.keys())
            self._callable = None
        else:
            self._iterator = iter(identities)
            self._callable = None

    def next(self, index, offset, declared_length):
        if self._callable is not None:
            try:
                return self._callable(index, offset, declared_length)
            except TypeError:
                try:
                    return self._callable(index, offset)
                except TypeError:
                    return self._callable(index)
        if self._iterator is not None:
            try:
                return next(self._iterator)
            except StopIteration:
                pass
        return index


class Frame(object):
    """One complete length-framed material."""

    __slots__ = (
        "identity",
        "index",
        "offset",
        "declared_length",
        "data",
        "budget",
        "header",
        "complete",
        "error",
    )

    def __init__(
        self,
        identity,
        index,
        offset,
        declared_length,
        data,
        budget=None,
        header=b"",
        complete=True,
        error=None,
    ):
        self.identity = identity
        self.index = index
        self.offset = offset
        self.declared_length = declared_length
        self.data = bytes(data)
        self.budget = budget
        self.header = bytes(header)
        self.complete = complete
        self.error = error

    @property
    def length(self):
        return len(self.data)

    @property
    def id(self):
        return self.identity

    @property
    def original_identity(self):
        return self.identity

    @property
    def received(self):
        return len(self.data)

    @property
    def payload(self):
        return self.data

    @property
    def bytes(self):
        return self.data

    @property
    def xml(self):
        return self.data

    @property
    def digest(self):
        return hashlib.sha256(self.data).hexdigest()

    @property
    def sha256(self):
        return self.digest

    def __len__(self):
        return len(self.data)

    def __repr__(self):
        return "Frame(identity={!r}, index={!r}, offset={!r}, length={!r})".format(
            self.identity, self.index, self.offset, len(self.data)
        )


class _PeekReader(object):
    """Small pushback wrapper used only for optional format detection."""

    def __init__(self, source):
        self.source = source
        self.buffer = b""

    def peek(self, amount):
        while len(self.buffer) < amount:
            chunk = self.source.read(amount - len(self.buffer))
            if not chunk:
                break
            if isinstance(chunk, str):
                raise TypeError("archive source must return bytes, not text")
            self.buffer += bytes(chunk)
        return self.buffer[:amount]

    def read(self, amount=-1):
        if amount is None or amount < 0:
            data = self.buffer + self.source.read()
            self.buffer = b""
            return data
        if self.buffer:
            data = self.buffer[:amount]
            self.buffer = self.buffer[amount:]
            if len(data) == amount:
                return data
        else:
            data = b""
        return data + self.source.read(amount - len(data))


def _detect_raw_xml(source):
    if _is_bytes(source):
        return source, bytes(source).lstrip().startswith(b"<")
    if not isinstance(source, _PeekReader):
        source = _PeekReader(source)
    return source, source.peek(64).lstrip().startswith(b"<")


class FrameReader(object):
    """Iterate over length-framed documents in one source stream.

    Short reads are retried until the requested header or body is complete.
    The reader stops at the first truncated body because the next frame
    boundary is unknowable after such a failure.  An oversized frame can be
    skipped as a whole, when ``skip_oversized`` is true, so later frames keep
    their original boundaries.
    """

    def __init__(
        self,
        source,
        identities=None,
        header_size=DEFAULT_HEADER_SIZE,
        byteorder="big",
        chunk_size=DEFAULT_CHUNK_SIZE,
        budget=None,
        max_frame_bytes=DEFAULT_MAX_FRAME_BYTES,
        max_events=None,
        length_includes_header=False,
        skip_oversized=True,
        max_skip_bytes=DEFAULT_MAX_SKIP_BYTES,
        yield_partial=False,
    ):
        if isinstance(source, (bytes, bytearray, memoryview)):
            source = io.BytesIO(bytes(source))
        if not hasattr(source, "read"):
            raise TypeError("source must be a binary file-like object or bytes")
        if not isinstance(header_size, int) or header_size <= 0:
            raise ValueError("header_size must be a positive integer")
        if chunk_size is None or chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if byteorder in ("<", "little", "le"):
            byteorder = "little"
        elif byteorder in (">", "!", "big", "be"):
            byteorder = "big"
        else:
            raise ValueError("byteorder must be 'big' or 'little'")

        self.source = source
        self.header_size = header_size
        self.byteorder = byteorder
        self.chunk_size = chunk_size
        self.max_frame_bytes = max_frame_bytes
        self.max_events = max_events
        self.length_includes_header = length_includes_header
        self.skip_oversized = skip_oversized
        self.max_skip_bytes = max_skip_bytes
        self.yield_partial = yield_partial
        self._budget_template = budget
        self._identities = _IdentitySource(identities)
        self._pending = b""
        self.index = 0
        self.offset = 0
        self._broken = False

    def __iter__(self):
        return self

    def __next__(self):
        if self._broken:
            raise StopIteration

        start = self.offset
        header, complete = self._read_exact(self.header_size, None, allow_eof=True)
        if not header:
            raise StopIteration

        identity = self._identities.next(self.index, start, None)
        budget = _as_budget(
            self._budget_template, self.max_frame_bytes, self.max_events
        )

        if not complete:
            self._broken = True
            error = IncompleteFrame(
                "frame header ended early",
                identity=identity,
                index=self.index,
                offset=start,
                declared_length=None,
                received=len(header),
                partial=header,
                budget=budget,
            )
            if self.yield_partial:
                return Frame(
                    identity,
                    self.index,
                    start,
                    None,
                    b"",
                    budget=budget,
                    header=header,
                    complete=False,
                    error=error,
                )
            raise error

        declared = int.from_bytes(header, self.byteorder, signed=False)
        body_length = declared - self.header_size if self.length_includes_header else declared
        if body_length < 0:
            self._broken = True
            error = FrameError(
                "frame length is smaller than its header",
                identity=identity,
                index=self.index,
                offset=start,
                declared_length=declared,
                received=0,
                budget=budget,
            )
            if self.yield_partial:
                return Frame(
                    identity,
                    self.index,
                    start,
                    declared,
                    b"",
                    budget=budget,
                    header=header,
                    complete=False,
                    error=error,
                )
            raise error

        if budget.max_bytes is not None and body_length > budget.max_bytes:
            error = FrameBudgetExceeded(
                "frame body exceeds byte budget",
                identity=identity,
                index=self.index,
                offset=start,
                declared_length=body_length,
                received=0,
                budget=budget,
            )
            self._advance(header, body_length, actual_body=0)
            if self.skip_oversized and body_length <= self.max_skip_bytes:
                skipped, complete_body = self._discard_exact(body_length)
                budget.skipped_bytes += skipped
                error.received = skipped
                if complete_body:
                    error.can_continue = True
                else:
                    self._broken = True
                    error.message = "frame body ended early while skipping"
            else:
                self._broken = True
            if self.yield_partial:
                return Frame(
                    identity,
                    self.index - 1,
                    start,
                    body_length,
                    b"",
                    budget=budget,
                    header=header,
                    complete=False,
                    error=error,
                )
            raise error

        try:
            body, complete = self._read_exact(body_length, budget, allow_eof=True)
        except BudgetExceeded as exc:
            partial = exc.partial
            error = FrameBudgetExceeded(
                "frame body exceeded byte budget",
                identity=identity,
                index=self.index,
                offset=start,
                declared_length=body_length,
                received=len(partial),
                partial=partial,
                budget=budget,
            )
            self._advance(header, body_length, actual_body=len(partial))
            remaining = body_length - len(partial)
            if self.skip_oversized and remaining <= self.max_skip_bytes:
                skipped, complete_body = self._discard_exact(remaining)
                budget.skipped_bytes += skipped
                error.received = len(partial) + skipped
                if complete_body:
                    error.can_continue = True
                else:
                    self._broken = True
                    error.message = "frame body ended early while skipping"
            else:
                self._broken = True
            if self.yield_partial:
                return Frame(
                    identity,
                    self.index - 1,
                    start,
                    body_length,
                    partial,
                    budget=budget,
                    header=header,
                    complete=False,
                    error=error,
                )
            raise error

        if not complete:
            self._broken = True
            error = IncompleteFrame(
                "frame body ended early",
                identity=identity,
                index=self.index,
                offset=start,
                declared_length=body_length,
                received=len(body),
                partial=body,
                budget=budget,
            )
            if self.yield_partial:
                return Frame(
                    identity,
                    self.index,
                    start,
                    body_length,
                    body,
                    budget=budget,
                    header=header,
                    complete=False,
                    error=error,
                )
            raise error

        frame = Frame(
            identity=identity,
            index=self.index,
            offset=start,
            declared_length=body_length,
            data=body,
            budget=budget,
            header=header,
        )
        self._advance(header, body_length, actual_body=len(body))
        return frame

    def _advance(self, header, declared_body, actual_body):
        # The logical position advances by the framing contract, not by the
        # amount a short-read implementation happened to return.
        self.offset += len(header) + declared_body
        self.index += 1

    def _discard_exact(self, length):
        discarded = 0
        remaining = length
        while remaining:
            chunk = self._read(min(remaining, self.chunk_size))
            if not chunk:
                break
            discarded += len(chunk)
            remaining -= len(chunk)
        return discarded, remaining == 0

    def _read_exact(self, length, budget=None, allow_eof=False):
        chunks = []
        remaining = length
        while remaining:
            if budget is not None and budget.max_bytes is not None:
                left = budget.max_bytes - budget.used_bytes
                if left <= 0:
                    raise BudgetExceeded(
                        "byte budget exceeded", partial=b"".join(chunks), budget=budget
                    )
                want = min(remaining, left, self.chunk_size)
            else:
                want = min(remaining, self.chunk_size)
            chunk = self._read(want)
            if not chunk:
                return b"".join(chunks), False
            if budget is not None:
                budget.charge_bytes(len(chunk))
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks), True

    def _read(self, amount):
        if amount <= 0:
            return b""
        if self._pending:
            chunk = self._pending[:amount]
            self._pending = self._pending[amount:]
            return chunk
        chunk = self.source.read(amount)
        if chunk is None:
            return b""
        if isinstance(chunk, str):
            raise TypeError("archive source must return bytes, not text")
        chunk = bytes(chunk)
        if len(chunk) > amount:
            self._pending = chunk[amount:]
            chunk = chunk[:amount]
        return chunk


class MaterialResult(object):
    """Isolated result for one framed material."""

    def __init__(self, identity, index, mode="tree", budget=None, frame=None):
        self.identity = identity
        self.key = identity
        self.index = index
        self.mode = mode
        self.status = ItemStatus.PENDING
        self.budget = budget if budget is not None else FrameBudget()
        self.frame = frame
        self.tree = None
        self._document = None
        self.events = []
        self.error = None
        self.exception = None
        self.reason = None
        self.offset = None
        self.declared_length = None
        self.received = 0
        self.skipped = 0
        self.data = None
        self.finished = False
        if frame is not None:
            self.offset = frame.offset
            self.declared_length = frame.declared_length
            self.received = len(frame.data)
            self.data = frame.data
            self.budget = frame.budget or self.budget
            self.skipped = self.budget.skipped_bytes

    @property
    def state(self):
        return self.status

    @state.setter
    def state(self, value):
        self.status = ItemStatus.coerce(value)

    @property
    def id(self):
        return self.identity

    @property
    def original_identity(self):
        return self.identity

    @property
    def document_id(self):
        return self.identity

    @property
    def source_id(self):
        return self.identity

    @property
    def document(self):
        return self._document

    @document.setter
    def document(self, value):
        self._document = value

    @property
    def root(self):
        return self._document

    @property
    def element(self):
        return self._document

    @property
    def committed(self):
        return self.status == ItemStatus.COMMITTED

    @property
    def complete(self):
        return self.committed

    @property
    def ok(self):
        return self.committed

    @property
    def incomplete(self):
        return self.status == ItemStatus.INCOMPLETE

    @property
    def rejected(self):
        return self.status == ItemStatus.REJECTED

    @property
    def is_complete(self):
        return self.committed

    @property
    def is_cancelled(self):
        return self.cancelled

    @property
    def is_rejected(self):
        return self.rejected

    @property
    def is_incomplete(self):
        return self.incomplete

    @property
    def cancelled(self):
        return self.status == ItemStatus.CANCELLED

    @property
    def pending(self):
        return self.status == ItemStatus.PENDING

    @property
    def partial(self):
        return not self.committed and (
            bool(self.events) or bool(self.received) or self.error is not None
        )

    @property
    def partial_events(self):
        return self.events if not self.committed else []

    @property
    def events_produced(self):
        return len(self.events)

    @property
    def consumed(self):
        return self.budget.used_bytes

    @property
    def physical_consumed(self):
        return self.budget.physical_bytes

    @property
    def remaining(self):
        return self.budget.remaining

    @property
    def budget_exceeded(self):
        return self.reason in ("budget_exceeded", "event_budget_exceeded")

    def commit(self, tree=None, document=None, events=None):
        if tree is not None:
            self.tree = tree
            self._document = document if document is not None else tree.getroot()
        elif document is not None:
            self._document = document
            self.tree = _ElementTree(document)
        if events is not None:
            self.events = list(events)
        self.status = ItemStatus.COMMITTED
        self.finished = True
        return self

    def reject(self, error, reason="parse_rejected"):
        self.status = ItemStatus.REJECTED
        self.error = error
        self.exception = error
        self.reason = reason
        self.finished = True
        return self

    def cancel(self, reason="caller_cancelled", error=None):
        self.status = ItemStatus.CANCELLED
        self.reason = reason
        if error is not None:
            self.error = error
            self.exception = error
        self.finished = True
        return self

    def mark_incomplete(self, error, reason="frame_incomplete"):
        self.status = ItemStatus.INCOMPLETE
        self.error = error
        self.exception = error
        self.reason = reason
        self.finished = True
        return self

    def __getitem__(self, key):
        if isinstance(key, str) and hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def __bool__(self):
        return self.committed

    __nonzero__ = __bool__

    def as_dict(self):
        return {
            "identity": self.identity,
            "index": self.index,
            "status": self.status.value,
            "mode": self.mode,
            "offset": self.offset,
            "declared_length": self.declared_length,
            "received": self.received,
            "consumed": self.consumed,
            "skipped": self.skipped,
            "events": len(self.events),
            "reason": self.reason,
            "error": None if self.error is None else repr(self.error),
        }

    def __repr__(self):
        return "MaterialResult(identity={!r}, status={!r}, kind={!r})".format(
            self.identity, self.status.value, self.mode
        )


class BatchResult(list):
    """Ordered results, also addressable by each material's original identity."""

    def __init__(self, iterable=()):
        super().__init__()
        self._by_identity = {}
        for item in iterable:
            self.append(item)

    def append(self, item):
        list.append(self, item)
        try:
            self._by_identity[item.identity] = item
        except TypeError:
            pass

    def __getitem__(self, key):
        if isinstance(key, slice):
            return BatchResult(list.__getitem__(self, key))
        try:
            if key in self._by_identity:
                return self._by_identity[key]
        except TypeError:
            pass
        if isinstance(key, int):
            return list.__getitem__(self, key)
        raise KeyError(key)

    def __contains__(self, key):
        if list.__contains__(self, key):
            return True
        try:
            return key in self._by_identity
        except TypeError:
            return False

    def get(self, key, default=None):
        try:
            return self[key]
        except (KeyError, IndexError, TypeError):
            return default

    def keys(self):
        return self._by_identity.keys()

    def values(self):
        return self._by_identity.values()

    def items(self):
        return self._by_identity.items()

    @property
    def by_identity(self):
        return self._by_identity

    @property
    def results(self):
        return list(self)

    @property
    def materials(self):
        return list(self)

    @property
    def documents(self):
        return {item.identity: item.document for item in self if item.committed}

    @property
    def events(self):
        return {item.identity: item.events for item in self if item.events}

    @property
    def errors(self):
        return {item.identity: item.error for item in self if item.error is not None}

    @property
    def committed(self):
        return [item for item in self if item.committed]

    @property
    def incomplete(self):
        return [item for item in self if item.incomplete]

    @property
    def rejected(self):
        return [item for item in self if item.rejected]

    @property
    def cancelled(self):
        return [item for item in self if item.cancelled]

    @property
    def pending(self):
        return [item for item in self if item.pending]

    @property
    def complete(self):
        return all(item.committed for item in self)

    @property
    def all_committed(self):
        return self.complete

    @property
    def status(self):
        if self.complete:
            return ItemStatus.COMMITTED
        if any(item.cancelled for item in self):
            return ItemStatus.CANCELLED
        if any(item.rejected for item in self):
            return ItemStatus.REJECTED
        if any(item.incomplete for item in self):
            return ItemStatus.INCOMPLETE
        return ItemStatus.PENDING

    @property
    def partial(self):
        return any(item.partial for item in self)

    @property
    def first(self):
        return self[0] if self else None

    def raise_for_errors(self):
        for item in self:
            if item.error is not None and not item.committed:
                raise item.error
        return self

    def __repr__(self):
        return "BatchResult({!r})".format(list(self))


class ArchiveEvent(tuple):
    """An iterparse event with its material identity attached.

    It still unpacks exactly like the ``(event, element)`` tuple produced by
    :func:`defusedxml.ElementTree.iterparse`.
    """

    def __new__(cls, event, element, identity=None, index=None, item=None):
        obj = tuple.__new__(cls, (event, element))
        obj.event = event
        obj.element = element
        obj.elem = element
        obj.identity = identity
        obj.index = index
        obj.item = item
        return obj


class _ConsumerCancelled(Exception):
    pass


class _BatchEventIterator(object):
    """Lazy event iterator with per-material commit bookkeeping."""

    def __init__(self, owner):
        self.owner = owner
        self.results = BatchResult()
        self._frame_source = owner._input_frames()
        self._frame = None
        self._item = None
        self._parser = None
        self._events = None
        self._root_start = None
        self._root_end = None
        self._closed = False
        self._exhausted = False

    def __iter__(self):
        return self

    def __next__(self):
        while True:
            if self._closed:
                raise StopIteration
            if self._parser is not None:
                event = self._next_event()
                if event is not None:
                    return event
                continue
            if not self._next_material():
                self._exhausted = True
                raise StopIteration

    def _next_material(self):
        try:
            frame, error = next(self._frame_source)
        except StopIteration:
            return False
        owner = self.owner
        if error is not None:
            item = _result_from_error(error, owner.mode)
            self.results.append(item)
            if owner.stop_on_error or not error.can_continue:
                self._closed = True
                return False
            return True

        item = MaterialResult(
            frame.identity, frame.index, owner.mode, budget=frame.budget, frame=frame
        )
        self.results.append(item)
        self._frame = frame
        self._item = item
        self._root_start = None
        self._root_end = None
        self._events = owner.events
        try:
            self._parser = _iterparse(
                io.BytesIO(frame.data),
                events=self._events,
                parser=owner.parser,
                forbid_dtd=owner.forbid_dtd,
                forbid_entities=owner.forbid_entities,
                forbid_external=owner.forbid_external,
            )
        except Exception as exc:
            self._reject(exc)
            return True
        return True

    def _next_event(self):
        owner = self.owner
        item = self._item
        try:
            event_name, element = next(self._parser)
            try:
                item.budget.charge_event()
            except BudgetExceeded as exc:
                error = FrameBudgetExceeded(
                    "event budget exceeded",
                    identity=item.identity,
                    index=item.index,
                    offset=item.offset,
                    declared_length=item.declared_length,
                    received=item.received,
                    budget=item.budget,
                )
                item.reject(error, "event_budget_exceeded")
                self._clear_parser()
                if owner.raise_errors:
                    raise error
                return None
        except StopIteration:
            if self._frame is not None and not self._frame.complete:
                _finalize_partial_frame(item, self._frame)
                self._clear_parser()
                if owner.raise_errors:
                    raise item.error
                return None
            document = self._root_end if self._root_end is not None else self._root_start
            item.commit(document=document, events=None)
            item.document = document
            self._clear_parser()
            return None
        except Exception as exc:
            self._reject(exc)
            return None

        if event_name == "start" and self._root_start is None:
            self._root_start = element
        if event_name == "end":
            self._root_end = element

        archive_event = ArchiveEvent(
            event_name, element, identity=item.identity, index=item.index, item=item
        )
        item.events.append(archive_event)
        item.received = max(item.received, len(item.data or b""))
        return archive_event

    def _reject(self, exc):
        item = self._item
        if self._frame is not None and not self._frame.complete:
            _finalize_partial_frame(item, self._frame, exc)
        else:
            item.reject(exc)
        self._clear_parser()
        if self.owner.raise_errors:
            if item.incomplete or item.budget_exceeded:
                raise item.error
            raise ParseRejected(
                "frame rejected", identity=item.identity, index=item.index, error=exc
            )

    def _clear_parser(self):
        parser, self._parser = self._parser, None
        if parser is not None:
            close = getattr(parser, "close", None)
            if close is not None:
                try:
                    close()
                except Exception:
                    pass
        self._frame = None
        self._item = None
        self._events = None

    def cancel(self, reason="caller_cancelled"):
        if self._item is not None and not self._item.finished:
            self._item.cancel(
                reason,
                CallerCancelled(reason, self._item.identity, self._item.index),
            )
        self.close()

    def close(self):
        if self._closed:
            return
        if self._item is not None and not self._item.finished:
            self._item.cancel(
                "caller_cancelled",
                CallerCancelled(
                    "caller stopped consuming events",
                    self._item.identity,
                    self._item.index,
                ),
            )
        self._clear_parser()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def _result_from_error(error, mode):
    item = MaterialResult(
        error.identity,
        error.index if error.index is not None else 0,
        mode,
        budget=error.budget if error.budget is not None else FrameBudget(),
    )
    item.offset = error.offset
    item.declared_length = error.declared_length
    item.received = error.received
    item.data = None
    item.skipped = item.budget.skipped_bytes
    if isinstance(error, FrameBudgetExceeded):
        item.reject(error, "budget_exceeded")
    else:
        item.mark_incomplete(error)
    return item


def _finalize_partial_frame(item, frame, parser_error=None):
    item.skipped = item.budget.skipped_bytes
    if frame is not None and frame.error is not None:
        item.received = max(item.received, frame.error.received)
    error = frame.error if frame is not None else None
    if error is None:
        error = parser_error
    if error is None:
        error = IncompleteFrame(
            "frame did not complete",
            identity=item.identity,
            index=item.index,
            offset=item.offset,
            declared_length=item.declared_length,
            received=item.received,
            budget=item.budget,
        )
    if isinstance(error, FrameBudgetExceeded):
        item.reject(error, "budget_exceeded")
    else:
        item.mark_incomplete(error, "frame_incomplete")
    return item


def _normalize_mode(mode, events):
    if mode is None:
        return "events" if events is not None else "tree"
    if isinstance(mode, bool):
        return "tree" if mode else "events"
    if not isinstance(mode, str):
        raise ValueError("mode must be 'tree' or 'events'")
    lowered = mode.lower()
    if lowered in ("tree", "element", "elementtree", "parse", "full"):
        return "tree"
    if lowered in ("events", "event", "iterparse", "stream", "pull", "ondemand"):
        return "events"
    raise ValueError("unknown batch mode: {!r}".format(mode))


def _apply_option_aliases(options):
    aliases = {
        "parse_mode": "mode",
        "parse": "mode",
        "parse_tree": "tree",
        "tree_mode": "tree",
        "use_tree": "tree",
        "keys": "identities",
        "ids": "identities",
        "source_identities": "identities",
        "max_bytes": "max_frame_bytes",
        "max_frame_size": "max_frame_bytes",
        "max_document_bytes": "max_frame_bytes",
        "max_document_size": "max_frame_bytes",
        "max_events_per_material": "max_events",
        "max_events_per_item": "max_events",
        "item_budget": "budget",
        "frame_budget": "budget",
        "per_item_budget": "budget",
        "buffer_size": "chunk_size",
        "read_size": "chunk_size",
        "bufsize": "chunk_size",
        "length_size": "header_size",
        "length_field_size": "header_size",
        "length_field_bytes": "header_size",
        "length_width": "header_size",
        "length_prefix_size": "header_size",
        "length_bytes": "header_size",
        "header_length": "header_size",
        "endian": "byteorder",
        "endianness": "byteorder",
        "byte_order": "byteorder",
        "event_types": "events",
        "event_filter": "events",
        "on_events": "on_event",
        "consumer": "on_event",
        "handler": "on_event",
        "strict": "raise_errors",
    }
    for old, new in aliases.items():
        if old in options and new not in options:
            options[new] = options.pop(old)
    if options.get("tree") is not None:
        tree = options.pop("tree")
        if "mode" not in options:
            options["mode"] = "tree" if tree else "events"
    return options


def _is_bytes(source):
    return isinstance(source, (bytes, bytearray, memoryview))


def _is_stream(source):
    return hasattr(source, "read")


def _looks_like_material_collection(source):
    if source is None or _is_bytes(source) or _is_stream(source):
        return False
    if isinstance(source, str):
        return False
    if isinstance(source, dict):
        return True
    if isinstance(source, (list, tuple)):
        return True
    return hasattr(source, "__iter__")


def _looks_like_event_names(value):
    if not isinstance(value, (tuple, list)):
        return False
    if not value:
        return True
    return all(
        isinstance(name, str) and name in ("start", "end", "comment", "pi")
        for name in value
    )


def _material_parts(material, index, default_framed=True):
    identity = index
    source = material
    framed = default_framed
    budget = None
    if isinstance(material, dict):
        identity = material.get("identity", material.get("id", material.get("key", index)))
        source = material.get("source", material.get("stream", material.get("data")))
        framed = material.get("framed", framed)
        budget = material.get("budget")
    elif isinstance(material, tuple):
        if len(material) == 2:
            identity, source = material
        elif len(material) == 3:
            identity, source, framed = material
            if not isinstance(framed, (bool, str)):
                budget = framed
                framed = default_framed
        elif len(material) == 4:
            identity, source, framed, budget = material
        else:
            raise ValueError(
                "material tuples must be (identity, source), "
                "(identity, source, framed), or (identity, source, framed, budget)"
            )
    else:
        for name in ("identity", "id", "key", "name"):
            if hasattr(material, name):
                identity = getattr(material, name)
                break
        for name in ("source", "stream", "data", "file", "path"):
            if hasattr(material, name):
                source = getattr(material, name)
                break
        if hasattr(material, "framed"):
            framed = material.framed
        if hasattr(material, "budget"):
            budget = material.budget
    if isinstance(source, str):
        source = source.encode("utf-8")
    return identity, source, framed, budget


class BatchReader(object):
    """Protected batch entry point for length-framed XML materials."""

    def __init__(
        self,
        source=None,
        mode=None,
        events=None,
        materials=None,
        identities=None,
        budget=None,
        max_frame_bytes=DEFAULT_MAX_FRAME_BYTES,
        max_events=None,
        chunk_size=DEFAULT_CHUNK_SIZE,
        header_size=DEFAULT_HEADER_SIZE,
        byteorder="big",
        length_includes_header=False,
        framed=True,
        skip_oversized=True,
        max_skip_bytes=DEFAULT_MAX_SKIP_BYTES,
        parser=None,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
        stop_on_error=False,
        raise_errors=False,
        on_event=None,
        **options
    ):
        if events is None and _looks_like_event_names(mode):
            events = mode
            mode = "events"
        elif materials is None and _looks_like_material_collection(mode):
            materials = mode
            mode = None
        options = _apply_option_aliases(dict(options))
        for name in ("sources", "items", "inputs", "streams"):
            if name in options:
                if materials is None:
                    materials = options.pop(name)
                else:
                    options.pop(name)
        if options.pop("event_mode", False):
            mode = "events"
        if "mode" in options and mode is None:
            mode = options.pop("mode")
        if "events" in options and events is None:
            events = options.pop("events")
        if "identities" in options and identities is None:
            identities = options.pop("identities")
        for name in (
            "budget",
            "max_frame_bytes",
            "max_events",
            "chunk_size",
            "header_size",
            "byteorder",
            "on_event",
            "raise_errors",
        ):
            if name in options:
                value = options.pop(name)
                if name == "budget":
                    budget = value
                elif name == "max_frame_bytes":
                    max_frame_bytes = value
                elif name == "max_events":
                    max_events = value
                elif name == "chunk_size":
                    chunk_size = value
                elif name == "header_size":
                    header_size = value
                elif name == "byteorder":
                    byteorder = value
                elif name == "on_event":
                    on_event = value
                elif name == "raise_errors":
                    raise_errors = value
        if options:
            unknown = next(iter(options))
            raise TypeError("unexpected batch option: {!r}".format(unknown))

        if materials is None and _looks_like_material_collection(source):
            materials = source
            source = None
        if materials is None and source is None:
            raise TypeError("a source stream or materials collection is required")
        if isinstance(source, str):
            source = source.encode("utf-8")

        self.source = source
        self.materials = materials
        self.mode = _normalize_mode(mode, events)
        self.events = events
        self.identities = identities
        self.budget = budget
        self.max_frame_bytes = max_frame_bytes
        self.max_events = max_events
        self.chunk_size = chunk_size
        self.header_size = header_size
        self.byteorder = byteorder
        self.length_includes_header = length_includes_header
        self.framed = framed
        self.skip_oversized = skip_oversized
        self.max_skip_bytes = max_skip_bytes
        self.parser = parser
        self.forbid_dtd = forbid_dtd
        self.forbid_entities = forbid_entities
        self.forbid_external = forbid_external
        self.stop_on_error = stop_on_error
        self.raise_errors = raise_errors
        self.on_event = on_event
        self._results = BatchResult()
        self._done = False
        self._active_iterator = None

    @property
    def results(self):
        if self._active_iterator is not None:
            return self._active_iterator.results
        return self._results

    def get(self, identity, default=None):
        return self.results.get(identity, default)

    def __getitem__(self, identity):
        return self.results[identity]

    def _new_frame_reader(self, source, identities=None, budget=None):
        return FrameReader(
            source,
            identities=identities,
            header_size=self.header_size,
            byteorder=self.byteorder,
            chunk_size=self.chunk_size,
            budget=self.budget if budget is None else budget,
            max_frame_bytes=self.max_frame_bytes,
            max_events=self.max_events,
            length_includes_header=self.length_includes_header,
            skip_oversized=self.skip_oversized,
            max_skip_bytes=self.max_skip_bytes,
            yield_partial=True,
        )

    def _raw_frame(self, identity, source, budget_template=None):
        budget = _as_budget(
            self.budget if budget_template is None else budget_template,
            self.max_frame_bytes,
            self.max_events,
        )
        if _is_bytes(source):
            data = bytes(source)
        elif _is_stream(source):
            chunks = []
            while True:
                try:
                    wanted = self.chunk_size
                    if budget.max_bytes is not None:
                        wanted = min(wanted, budget.max_bytes - budget.used_bytes)
                    if wanted <= 0:
                        raise BudgetExceeded("byte budget exceeded", budget=budget)
                    chunk = source.read(wanted)
                except BudgetExceeded as exc:
                    raise FrameBudgetExceeded(
                        "material exceeded byte budget",
                        identity=identity,
                        index=0,
                        offset=0,
                        declared_length=None,
                        received=len(b"".join(chunks)),
                        partial=b"".join(chunks),
                        budget=budget,
                    ) from exc
                if not chunk:
                    break
                if isinstance(chunk, str):
                    raise TypeError("archive source must return bytes, not text")
                chunk = bytes(chunk)
                try:
                    budget.charge_bytes(len(chunk))
                except BudgetExceeded as exc:
                    raise FrameBudgetExceeded(
                        "material exceeded byte budget",
                        identity=identity,
                        index=0,
                        offset=0,
                        declared_length=None,
                        received=len(b"".join(chunks)) + len(chunk),
                        partial=b"".join(chunks) + chunk,
                        budget=budget,
                    ) from exc
                chunks.append(chunk)
            data = b"".join(chunks)
        else:
            raise TypeError("material source must be bytes or a binary file-like object")
        return Frame(identity, 0, 0, len(data), data, budget=budget)

    def _input_frames(self):
        if self.materials is None:
            framed = self.framed
            if framed in ("auto", None):
                self.source, raw = _detect_raw_xml(self.source)
                framed = not raw
            if not framed:
                identity = 0
                if self.identities is not None:
                    identity = _IdentitySource(self.identities).next(0, 0, None)
                try:
                    yield self._raw_frame(identity, self.source), None
                except FrameError as exc:
                    yield None, exc
                return
            reader = self._new_frame_reader(self.source, self.identities)
            while True:
                try:
                    frame = next(reader)
                except StopIteration:
                    return
                except FrameError as exc:
                    yield None, exc
                    if not exc.can_continue:
                        return
                    continue
                except (OSError, IOError) as exc:
                    error = IncompleteFrame(
                        "stream read failed: {}".format(exc),
                        identity=reader.index,
                        index=reader.index,
                        offset=reader.offset,
                        declared_length=None,
                        received=0,
                        budget=_as_budget(
                            self.budget, self.max_frame_bytes, self.max_events
                        ),
                    )
                    yield None, error
                    return
                yield frame, None

        if isinstance(self.materials, dict):
            materials = list(self.materials.items())
        else:
            materials = list(self.materials)

        identity_source = (
            _IdentitySource(self.identities) if self.identities is not None else None
        )
        for index, material in enumerate(materials):
            identity, source, framed, material_budget = _material_parts(
                material, index, self.framed
            )
            if identity_source is not None and identity == index:
                identity = identity_source.next(index, 0, None)
            try:
                if framed is True or framed in ("auto", None):
                    source, raw = _detect_raw_xml(source)
                    if raw:
                        framed = False
                if not framed:
                    frame = self._raw_frame(identity, source, material_budget)
                    frame.index = index
                    yield frame, None
                    continue
                reader = self._new_frame_reader(source, [identity], material_budget)
                try:
                    frame = next(reader)
                except StopIteration:
                    error = IncompleteFrame(
                        "material contains no frame",
                        identity=identity,
                        index=0,
                        offset=0,
                        declared_length=None,
                        received=0,
                        budget=_as_budget(self.budget, self.max_frame_bytes, self.max_events),
                    )
                    error.index = index
                    error.can_continue = True
                    yield None, error
                    continue
                frame.index = index
                yield frame, None
            except FrameError as exc:
                # Each material has its own source and budget, so a broken
                # material does not make the next material boundary unknowable.
                exc.index = index
                exc.can_continue = True
                yield None, exc
            except (OSError, IOError) as exc:
                error = IncompleteFrame(
                    "material read failed: {}".format(exc),
                    identity=identity,
                    index=index,
                    offset=0,
                    declared_length=None,
                    received=0,
                    budget=_as_budget(
                        self.budget if material_budget is None else material_budget,
                        self.max_frame_bytes,
                        self.max_events,
                    ),
                )
                error.can_continue = True
                yield None, error

    def _parse_tree_item(self, item):
        frame = item.frame
        try:
            tree = _parse(
                io.BytesIO(frame.data),
                parser=self.parser,
                forbid_dtd=self.forbid_dtd,
                forbid_entities=self.forbid_entities,
                forbid_external=self.forbid_external,
            )
        except Exception as exc:
            item.reject(exc)
            if self.raise_errors:
                raise ParseRejected(
                    "frame rejected", identity=item.identity, index=item.index, error=exc
                )
            return False
        item.commit(tree=tree)
        return True

    def _consume_event(self, event_name, element, item):
        item.budget.charge_event()
        archive_event = ArchiveEvent(
            event_name, element, identity=item.identity, index=item.index, item=item
        )
        item.events.append(archive_event)
        if self.on_event is None:
            return True
        try:
            result = _call_event_callback(self.on_event, archive_event)
        except (StopIteration, _ConsumerCancelled, CallerCancelled):
            raise _ConsumerCancelled()
        if result is False:
            raise _ConsumerCancelled()
        return True

    def _parse_event_item(self, item):
        frame = item.frame
        root_start = None
        root_end = None
        parser = None
        try:
            parser = _iterparse(
                io.BytesIO(frame.data),
                events=self.events,
                parser=self.parser,
                forbid_dtd=self.forbid_dtd,
                forbid_entities=self.forbid_entities,
                forbid_external=self.forbid_external,
            )
            for event_name, element in parser:
                if event_name == "start" and root_start is None:
                    root_start = element
                if event_name == "end":
                    root_end = element
                self._consume_event(event_name, element, item)
        except _ConsumerCancelled:
            item.cancel(
                "caller_cancelled",
                CallerCancelled(
                    "caller cancelled event stream", item.identity, item.index
                ),
            )
            return "cancelled"
        except CallerCancelled:
            item.cancel(
                "caller_cancelled",
                CallerCancelled(
                    "caller cancelled event stream", item.identity, item.index
                ),
            )
            return "cancelled"
        except BudgetExceeded as exc:
            if frame is not None and not frame.complete:
                _finalize_partial_frame(item, frame, exc)
                if self.raise_errors:
                    raise item.error from exc
                return "rejected" if item.rejected else "incomplete"
            error = FrameBudgetExceeded(
                "event budget exceeded",
                identity=item.identity,
                index=item.index,
                offset=item.offset,
                declared_length=item.declared_length,
                received=item.received,
                budget=item.budget,
            )
            item.reject(error, "event_budget_exceeded")
            if self.raise_errors:
                raise error from exc
            return "rejected"
        except Exception as exc:
            if frame is not None and not frame.complete:
                _finalize_partial_frame(item, frame, exc)
                if self.raise_errors:
                    raise item.error from exc
                return "rejected" if item.rejected else "incomplete"
            item.reject(exc)
            if self.raise_errors:
                raise ParseRejected(
                    "frame rejected", identity=item.identity, index=item.index, error=exc
                ) from exc
            return "rejected"
        finally:
            if parser is not None:
                close = getattr(parser, "close", None)
                if close is not None:
                    try:
                        close()
                    except Exception:
                        pass
        if frame is not None and not frame.complete:
            _finalize_partial_frame(item, frame)
            if self.raise_errors:
                raise item.error
            return "rejected" if item.rejected else "incomplete"
        document = root_end if root_end is not None else root_start
        item.commit(document=document)
        return "committed"

    def read(self, mode=None):
        if self._done:
            return self._results
        mode = _normalize_mode(mode, self.events) if mode is not None else self.mode
        results = BatchResult()
        self._results = results
        for frame, error in self._input_frames():
            if error is not None:
                item = _result_from_error(error, mode)
                results.append(item)
                if self.stop_on_error or not error.can_continue:
                    break
                continue

            item = MaterialResult(
                frame.identity, frame.index, mode, budget=frame.budget, frame=frame
            )
            results.append(item)
            if mode == "tree":
                if frame.complete:
                    self._parse_tree_item(item)
                else:
                    _finalize_partial_frame(item, frame)
            else:
                outcome = self._parse_event_item(item)
                if outcome == "cancelled":
                    break
            if self.stop_on_error and not item.committed:
                break
        self._done = True
        return results

    def iterparse(self, events=None):
        if events is not None:
            self.events = events
        self.mode = "events"
        if self._active_iterator is not None and not self._active_iterator._closed:
            return self._active_iterator
        iterator = _BatchEventIterator(self)
        self._active_iterator = iterator
        return iterator

    def iter_materials(self, mode=None):
        mode = _normalize_mode(mode, self.events) if mode is not None else self.mode
        for frame, error in self._input_frames():
            if error is not None:
                item = _result_from_error(error, mode)
                yield item
                if self.stop_on_error or not error.can_continue:
                    return
                continue
            item = MaterialResult(
                frame.identity, frame.index, mode, budget=frame.budget, frame=frame
            )
            if mode == "tree":
                if frame.complete:
                    self._parse_tree_item(item)
                else:
                    _finalize_partial_frame(item, frame)
            else:
                outcome = self._parse_event_item(item)
                if outcome == "cancelled":
                    yield item
                    return
            yield item
            if self.stop_on_error and not item.committed:
                return

    def cancel(self):
        if self._active_iterator is not None:
            self._active_iterator.cancel()

    def close(self):
        if self._active_iterator is not None:
            self._active_iterator.close()


class ArchiveReader(BatchReader):
    pass


class FramedReader(BatchReader):
    pass


class BatchParser(BatchReader):
    pass


class Material(object):
    """Convenience material wrapper accepted by :class:`BatchReader`."""

    def __init__(self, identity, source, framed=True, budget=None):
        self.identity = identity
        self.source = source
        self.framed = framed
        self.budget = budget


Batch = BatchReader
Archive = BatchReader
FrameBatch = BatchReader


def _call_event_callback(callback, archive_event):
    try:
        signature = inspect.signature(callback)
    except (TypeError, ValueError):
        return callback(archive_event)
    positional = []
    varargs = False
    for parameter in signature.parameters.values():
        if parameter.kind == parameter.VAR_POSITIONAL:
            varargs = True
        elif parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD):
            positional.append(parameter)
    if varargs or len(positional) >= 3:
        return callback(archive_event.identity, archive_event.event, archive_event.element)
    if len(positional) == 2:
        return callback(archive_event.event, archive_event.element)
    if len(positional) == 1:
        return callback(archive_event)
    return callback()


def parse_batch(source=None, mode=None, events=None, materials=None, **kwargs):
    """Parse all framed XML materials and return a :class:`BatchResult`.

    ``source`` is either one stream containing concatenated frames or an
    iterable of materials.  A material may be a source by itself, an
    ``(identity, source)`` pair, a mapping, or a :class:`Material` instance.
    The identity is the key used by the returned result; with no explicit key,
    the zero-based material index is used.
    """
    if events is not None:
        kwargs.setdefault("events", events)
        if mode is None:
            mode = "events"
    if _looks_like_event_names(mode):
        kwargs.setdefault("events", mode)
        mode = "events"
    elif materials is None and _looks_like_material_collection(mode):
        materials = mode
        mode = None
    reader = BatchReader(source=source, materials=materials, mode=mode, **kwargs)
    return reader.read()


def iterparse_batch(source=None, mode="events", events=None, materials=None, **kwargs):
    """Return a lazy event iterator for framed XML materials.

    Each yielded :class:`ArchiveEvent` is tuple-compatible with
    ``(event, element)`` and additionally carries ``identity`` and ``index``.
    Access ``iterator.results`` for the accumulating per-material results.  A
    material is committed only after its frame has been consumed to EOF.
    """
    if _looks_like_event_names(mode):
        events = mode
        mode = "events"
    elif materials is None and _looks_like_material_collection(mode):
        materials = mode
        mode = "events"
    reader = BatchReader(
        source=source,
        materials=materials,
        mode=mode,
        events=events if events is not None else ("end",),
        **kwargs
    )
    return reader.iterparse()


def iter_materials(source=None, mode=None, events=None, materials=None, **kwargs):
    """Yield one :class:`MaterialResult` at a time."""
    if events is not None:
        kwargs.setdefault("events", events)
        if mode is None:
            mode = "events"
    if _looks_like_event_names(mode):
        kwargs.setdefault("events", mode)
        mode = "events"
    elif materials is None and _looks_like_material_collection(mode):
        materials = mode
        mode = None
    reader = BatchReader(source=source, materials=materials, mode=mode, **kwargs)
    for item in reader.iter_materials():
        yield item


def iter_frames(source, **kwargs):
    """Yield :class:`Frame` objects from one concatenated source."""
    return FrameReader(source, **kwargs)


read_frames = iter_frames
scan_frames = iter_frames
read_batch = parse_batch
parse_archive = parse_batch
parse_materials = parse_batch
read_materials = parse_batch
iter_archive = iterparse_batch
ItemResult = MaterialResult
BatchItem = MaterialResult
ArchiveItem = MaterialResult
BatchResults = BatchResult
ArchiveResult = BatchResult
Status = ItemStatus
FrameStatus = ItemStatus
ResultStatus = ItemStatus
IncompleteFrameError = IncompleteFrame
ParseRejectedError = ParseRejected
CallerCancelledError = CallerCancelled
parse_frames = parse_batch
parse_items = parse_batch
parse_many = parse_batch
iter_many = iterparse_batch
iterparse_many = iterparse_batch


__all__ = [
    "ArchiveCancelled",
    "ArchiveError",
    "ArchiveEvent",
    "ArchiveItem",
    "ArchiveReader",
    "ArchiveResult",
    "Archive",
    "Batch",
    "BatchItem",
    "BatchParser",
    "BatchReader",
    "BatchResult",
    "BatchResults",
    "BudgetExceeded",
    "CallerCancelled",
    "CallerCancelledError",
    "Cancelled",
    "Frame",
    "FrameBatch",
    "FrameBudget",
    "FrameBudgetExceeded",
    "FrameError",
    "FrameReader",
    "FrameStatus",
    "FramedReader",
    "IncompleteFrame",
    "IncompleteFrameError",
    "ItemResult",
    "ItemStatus",
    "Material",
    "MaterialResult",
    "ParseRejected",
    "ParseRejectedError",
    "ResultStatus",
    "Status",
    "TruncatedFrame",
    "iter_archive",
    "iter_frames",
    "iter_materials",
    "iter_many",
    "iterparse_batch",
    "iterparse_many",
    "parse_archive",
    "parse_batch",
    "parse_frames",
    "parse_items",
    "parse_many",
    "parse_materials",
    "read_batch",
    "read_frames",
    "read_materials",
    "scan_frames",
]
