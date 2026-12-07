# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
"""Staged, all-or-nothing ingestion of a trusted XML event stream.

``iterparse()`` is useful for peeking at an XML prolog or header in order to
route a document to the right processor.  A header alone is not evidence that
the rest of the document is safe or even present.  This module keeps the same
``defusedxml`` parser (and its security settings) alive for the entire stream,
exposes a header only as a :class:`RoutingLabel`, and commits
:class:`TrustedRecord` objects only after the event stream has reached EOF, the
configured security policy has remained active, and the consumed byte range is
known in full.

The receiver is deliberately conservative.  A short read, a closed event
generator, malformed/truncated XML, or a source identity change leaves the
receipt in :attr:`AcceptanceState.PENDING` and publishes no records.  A
security-policy violation produces :attr:`AcceptanceState.REJECTED`.
"""
from __future__ import absolute_import, print_function

import enum
import io
import os
from xml.etree.ElementTree import tostring as _tostring

from .common import DefusedXmlException
from .ElementTree import iterparse

__all__ = [
    "AcceptanceState",
    "AcceptanceStatus",
    "AcceptReceipt",
    "IncompleteStreamError",
    "RoutingLabel",
    "SourceIdentityError",
    "StageClosedError",
    "StagedEvidenceIngest",
    "StagedIntake",
    "StagedReceiver",
    "StagedTrustedIngest",
    "StagedTrustedIntake",
    "StagedTrustedReceiver",
    "TrustedIntake",
    "TrustedIntakeError",
    "TrustedReceiver",
    "TrustedRecord",
    "ingest",
    "receive",
]


class TrustedIntakeError(DefusedXmlException):
    """Base error for staged trusted ingestion."""


class IncompleteStreamError(TrustedIntakeError):
    """The input ended before every byte and XML event was consumed."""


class StageClosedError(TrustedIntakeError):
    """The event generator was closed before a trusted record could be made."""


class SourceIdentityError(TrustedIntakeError):
    """The source identity changed between the header and body stages."""


class AcceptanceState(str, enum.Enum):
    """Final state of a staged ingestion attempt."""

    PENDING = "pending"
    TRUSTED = "trusted"
    REJECTED = "rejected"


AcceptanceStatus = AcceptanceState


_IDENTITY_ATTRIBUTES = ("source_identity", "source_id", "input_id", "identity", "name")
_RECORD_SOURCE_ATTRIBUTES = ("source_id", "source", "origin", "input_id")
_ROUTE_ATTRIBUTES = ("handler", "processor", "route", "router")
_BATCH_ROOT_TAGS = (
    "batch",
    "case",
    "collection",
    "envelope",
    "feed",
    "records",
    "root",
)


def _local_name(name):
    if not isinstance(name, str):
        return name
    return name.rsplit("}", 1)[-1]


def _get_attribute(attributes, names):
    for key, value in attributes.items():
        if _local_name(key) in names and value is not None:
            return value
    return None


def _resolve_identity(source, explicit, path_identity=None):
    if explicit is not None:
        return explicit
    if path_identity is not None:
        return path_identity
    for attribute in _IDENTITY_ATTRIBUTES:
        try:
            value = getattr(source, attribute)
        except (AttributeError, TypeError):
            continue
        if value is not None and not callable(value):
            return value
    return id(source)


class _CountingReader(object):
    """A read adapter that records exactly which input units were consumed."""

    def __init__(self, stream, start_offset=0, identity=None):
        self._stream = stream
        self.start_offset = start_offset
        self.identity = identity
        self.bytes_read = 0
        self.saw_eof = False
        self.error = None
        self.text_mode = None

    def read(self, size=-1):
        try:
            data = self._stream.read(size)
        except Exception as exc:
            self.error = exc
            raise
        if data:
            if self.text_mode is None:
                self.text_mode = isinstance(data, str)
            self.bytes_read += len(data)
        else:
            self.saw_eof = True
        return data

    @property
    def position(self):
        return self.start_offset + self.bytes_read

    @property
    def consumed_range(self):
        return (self.start_offset, self.position)


class _ChunkReader(object):
    """File-like ``read`` interface over an iterable of byte/text chunks."""

    def __init__(self, iterable):
        self._iterator = iter(iterable)
        self._buffer = None
        self._pending_error = None

    def read(self, size=-1):
        if self._pending_error is not None and self._buffer is None:
            exc = self._pending_error
            self._pending_error = None
            raise exc
        if size is None or size < 0:
            chunks = []
            if self._buffer is not None:
                chunks.append(self._buffer)
                self._buffer = None
            try:
                chunks.extend(list(self._iterator))
            except Exception as exc:
                if not chunks:
                    raise
                self._pending_error = exc
            if not chunks:
                return b""
            if isinstance(chunks[0], str):
                return "".join(chunks)
            return b"".join(chunks)

        while self._buffer is None or len(self._buffer) < size:
            try:
                chunk = next(self._iterator)
            except StopIteration:
                break
            except Exception as exc:
                if self._buffer is None:
                    raise
                self._pending_error = exc
                break
            if not isinstance(chunk, (bytes, bytearray, str)):
                raise TypeError("XML chunks must be bytes or str")
            if isinstance(chunk, bytearray):
                chunk = bytes(chunk)
            if self._buffer is None:
                self._buffer = chunk
            elif isinstance(self._buffer, str) == isinstance(chunk, str):
                self._buffer += chunk
            else:
                raise TypeError("XML chunks must not mix bytes and str")
            if len(self._buffer) >= size:
                break

        if self._buffer is None:
            return b""
        data = self._buffer[:size]
        self._buffer = self._buffer[size:]
        if not self._buffer:
            self._buffer = None
        return data


def _open_source(source):
    """Return ``(stream, owned, path_identity)`` for a supported source form."""
    if hasattr(source, "read"):
        return source, False, None

    if isinstance(source, os.PathLike):
        path = os.fspath(source)
        return open(path, "rb"), True, path

    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        if data.lstrip().startswith(b"<"):
            return io.BytesIO(data), True, None
        path = os.fspath(data)
        return open(path, "rb"), True, path

    if isinstance(source, str):
        if source.lstrip().startswith("<"):
            return io.StringIO(source), True, None
        return open(source, "rb"), True, source

    if hasattr(source, "__iter__"):
        return _ChunkReader(source), False, None

    raise TypeError("source must be a path, XML string/bytes, file-like object, or iterable")


class RoutingLabel(str):
    """A routing-only result from the header stage.

    The label is a ``str`` for convenient comparisons (``label == "case"``),
    but also carries the source identity and the byte range consumed while
    looking at the header.  It never carries body records.
    """

    def __new__(
        cls,
        route,
        root_tag=None,
        attributes=None,
        header_tag=None,
        consumed_range=(0, 0),
        source_identity=None,
    ):
        route = "" if route is None else str(route)
        obj = str.__new__(cls, route)
        obj.root_tag = root_tag
        obj.attributes = dict(attributes or {})
        obj.header_tag = header_tag
        obj.consumed_range = tuple(consumed_range)
        obj.source_identity = source_identity
        obj.declared_source = None
        return obj

    @property
    def route(self):
        return str(self)

    @property
    def handler(self):
        return str(self)

    @property
    def processor(self):
        return str(self)

    @property
    def tag(self):
        return str(self)

    @property
    def routing_tag(self):
        return str(self)

    @property
    def label(self):
        return str(self)

    @property
    def bytes_consumed(self):
        return self.consumed_range[1] - self.consumed_range[0]

    def __repr__(self):
        return "RoutingLabel(route={!r}, root_tag={!r}, consumed_range={!r})".format(
            str(self), self.root_tag, self.consumed_range
        )


class TrustedRecord(object):
    """An evidence record that may only be published after trusted commit."""

    state = AcceptanceState.TRUSTED

    def __init__(self, element, routing_label, index, consumed_range=None):
        self.element = element
        self.routing_label = routing_label
        self.index = index
        self.tag = element.tag
        self.attributes = dict(element.attrib)
        self.id = _get_attribute(element.attrib, ("id", "evidence_id", "exhibit_id"))
        self.source = _get_attribute(element.attrib, _RECORD_SOURCE_ATTRIBUTES)
        self.text = element.text
        self.payload = _tostring(element, encoding="unicode")
        self.consumed_range = consumed_range

    @property
    def record(self):
        return self.element

    @property
    def route(self):
        return self.routing_label.route

    @property
    def trusted(self):
        return True

    def __repr__(self):
        return "TrustedRecord(id={!r}, tag={!r}, index={})".format(
            self.id, self.tag, self.index
        )


class AcceptReceipt(object):
    """Immutable outcome of a staged ingestion attempt."""

    def __init__(
        self,
        state,
        routing_label=None,
        records=(),
        consumed_range=(0, 0),
        source_identity=None,
        error=None,
        reason=None,
    ):
        self.state = AcceptanceState(state)
        self.routing_label = routing_label
        self.label = routing_label
        self.consumed_range = tuple(consumed_range)
        self.source_identity = source_identity
        self.error = error
        self.reason = reason
        if self.state is AcceptanceState.TRUSTED:
            self.records = tuple(records)
        else:
            self.records = ()

    @property
    def status(self):
        return self.state.value

    @property
    def acceptance_state(self):
        return self.state

    @property
    def accepted(self):
        return self.state is AcceptanceState.TRUSTED

    @property
    def trusted(self):
        return self.accepted

    @property
    def committed(self):
        return self.accepted

    @property
    def pending(self):
        return self.state is AcceptanceState.PENDING

    @property
    def rejected(self):
        return self.state is AcceptanceState.REJECTED

    @property
    def total_consumed_range(self):
        return self.consumed_range

    @property
    def byte_range(self):
        return self.consumed_range

    @property
    def range(self):
        return self.consumed_range

    @property
    def consumed(self):
        return self.consumed_range

    @property
    def start(self):
        return self.consumed_range[0]

    @property
    def start_offset(self):
        return self.consumed_range[0]

    @property
    def end(self):
        return self.consumed_range[1]

    @property
    def end_offset(self):
        return self.consumed_range[1]

    @property
    def bytes_consumed(self):
        return self.consumed_range[1] - self.consumed_range[0]

    @property
    def consumed_bytes(self):
        return self.bytes_consumed

    @property
    def record(self):
        return self.records[0] if self.records else None

    @property
    def trusted_records(self):
        return self.records

    def as_dict(self):
        return {
            "state": self.state.value,
            "route": self.routing_label.route if self.routing_label else None,
            "records": [record.id for record in self.records],
            "consumed_range": self.consumed_range,
            "source_identity": self.source_identity,
            "reason": self.reason,
        }

    def __repr__(self):
        return "AcceptReceipt(state={!r}, consumed_range={!r}, records={})".format(
            self.state.value, self.consumed_range, len(self.records)
        )


_MISSING = object()


class StagedTrustedIngest(object):
    """Two-stage, all-or-nothing ingestion over ``defusedxml.iterparse``.

    ``read_header()`` advances the existing event iterator only far enough to
    produce a :class:`RoutingLabel`.  ``commit()`` resumes the same iterator
    and only publishes records after EOF, with the same parser policy still in
    force.
    """

    def __init__(
        self,
        source,
        source_identity=None,
        header_tag="header",
        route_attributes=_ROUTE_ATTRIBUTES,
        record_tags=None,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
    ):
        self._raw_source = source
        self._explicit_identity = source_identity
        self._stream, self._owned, self._path_identity = _open_source(source)
        try:
            start_offset = int(self._stream.tell())
        except (AttributeError, OSError, TypeError, ValueError):
            start_offset = 0

        self._identity = _resolve_identity(
            source, source_identity, self._path_identity
        )
        self._reader = _CountingReader(self._stream, start_offset, self._identity)
        self._parser_kwargs = {
            "forbid_dtd": forbid_dtd,
            "forbid_entities": forbid_entities,
            "forbid_external": forbid_external,
        }
        self._events_finished = False
        self._events_closed_early = False
        self._events = self._make_events()
        self._header_tag = header_tag
        self._route_attributes = tuple(route_attributes)
        self._record_tags = None if record_tags is None else tuple(record_tags)

        self._root = None
        self._header_element = None
        self._depth = 0
        self._label = None
        self._header_done = False
        self._record_candidates = []
        self._state = AcceptanceState.PENDING
        self._error = None
        self._reason = None
        self._exhausted = False
        self._closed = False
        self._receipt = None

    def _make_events(self):
        try:
            yield from iterparse(
                self._reader, events=("start", "end"), **self._parser_kwargs
            )
        except GeneratorExit:
            self._events_closed_early = True
            raise
        else:
            self._events_finished = True

    def _next_event(self):
        try:
            return next(self._events)
        except StopIteration:
            self._exhausted = True
            return None
        except Exception as exc:
            self._exhausted = True
            self._remember_error(exc)
            return None

    def _remember_error(self, exc):
        if self._error is None:
            self._error = exc
        if isinstance(exc, TrustedIntakeError):
            if self._reason is None:
                self._reason = "{}".format(exc) or exc.__class__.__name__
        elif isinstance(exc, DefusedXmlException):
            self._state = AcceptanceState.REJECTED
            if self._reason is None:
                self._reason = "security policy violation: {}".format(exc)
        elif self._reason is None:
            self._reason = "{}".format(exc) or exc.__class__.__name__

    def _select_route(self, attributes, root_tag):
        for name in self._route_attributes:
            value = _get_attribute(attributes, (name,))
            if value:
                return value
        return root_tag

    def _finish_header(self):
        if self._root is None:
            self._header_done = True
            if self._reason is None:
                self._reason = "XML stream ended before a root element"
            return None

        root_tag = _local_name(self._root.tag)
        attributes = dict(self._root.attrib)
        header_tag = None
        if self._header_element is not None:
            header_tag = _local_name(self._header_element.tag)
            attributes.update(self._header_element.attrib)

        route = self._select_route(attributes, root_tag)
        label = RoutingLabel(
            route,
            root_tag=root_tag,
            attributes=attributes,
            header_tag=header_tag,
            consumed_range=self._reader.consumed_range,
            source_identity=self._identity,
        )
        label.declared_source = _get_attribute(attributes, _RECORD_SOURCE_ATTRIBUTES)
        self._label = label
        self._header_done = True
        return label

    def read_header(self):
        """Advance to the end of the header and return a routing label only."""
        if self._header_done:
            return self._label
        if self._closed:
            self._remember_error(StageClosedError("event stream closed before header"))
            self._header_done = True
            return None

        boundary = False
        while not boundary and not self._exhausted:
            event = self._next_event()
            if event is None:
                break
            kind, element = event
            if kind == "start":
                self._depth += 1
                if self._depth == 1:
                    self._root = element
                    if self._header_tag is None:
                        boundary = True
                elif self._depth == 2:
                    if (
                        self._header_tag is not None
                        and _local_name(element.tag) == _local_name(self._header_tag)
                    ):
                        self._header_element = element
                    elif self._header_tag is not None:
                        boundary = True
            else:
                if self._depth == 1:
                    boundary = True
                if self._header_element is not None and element is self._header_element:
                    boundary = True
                if self._depth > 0:
                    self._depth -= 1

        return self._finish_header()

    def _is_record(self, element):
        if self._header_element is not None and element is self._header_element:
            return False
        tag = _local_name(element.tag)
        if self._header_tag is not None and tag == _local_name(self._header_tag):
            return False
        if self._record_tags is None:
            if self._root is not None and _local_name(self._root.tag) not in _BATCH_ROOT_TAGS:
                return self._depth == 1
            return self._depth == 2
        if tag not in self._record_tags:
            return False
        return self._depth in (1, 2)

    def _collect(self, element):
        self._record_candidates.append(
            TrustedRecord(element, self._label, len(self._record_candidates))
        )

    def _source_is_unchanged(self):
        current = _resolve_identity(
            self._raw_source, self._explicit_identity, self._path_identity
        )
        return current == self._identity

    def _declared_sources_agree(self):
        if self._label is None or self._label.declared_source is None:
            return True
        expected = self._label.declared_source
        for record in self._record_candidates:
            if record.source is not None and record.source != expected:
                return False
        return True

    def commit(self, source=_MISSING):
        """Resume the header iterator, consume all events, and issue a receipt."""
        if self._receipt is not None:
            return self._receipt
        if source is not _MISSING:
            if source is self._raw_source:
                expected = self._identity
            else:
                expected = _resolve_identity(source, self._explicit_identity, None)
            if expected != self._identity:
                self._remember_error(SourceIdentityError("source identity changed"))
                self._state = AcceptanceState.REJECTED

        if self._closed:
            self._remember_error(StageClosedError("event stream closed before commit"))
        elif not self._header_done:
            self.read_header()

        while not self._exhausted and not self._closed:
            event = self._next_event()
            if event is None:
                break
            kind, element = event
            if kind == "start":
                self._depth += 1
            else:
                if self._label is not None and self._is_record(element):
                    self._collect(element)
                if self._depth > 0:
                    self._depth -= 1

        consumed_range = self._reader.consumed_range
        reason = self._reason
        error = self._error

        if self._state is AcceptanceState.REJECTED:
            state = AcceptanceState.REJECTED
        elif self._closed:
            state = AcceptanceState.PENDING
        elif error is not None:
            state = AcceptanceState.PENDING
        elif not self._source_is_unchanged():
            state = AcceptanceState.REJECTED
            error = SourceIdentityError("source identity changed during ingestion")
            reason = str(error)
        elif not self._declared_sources_agree():
            state = AcceptanceState.REJECTED
            error = SourceIdentityError("record source does not match header source")
            reason = str(error)
        elif self._label is None or self._root is None:
            state = AcceptanceState.PENDING
            if reason is None:
                reason = "no routing label was produced"
        elif not self._events_finished:
            state = AcceptanceState.PENDING
            error = StageClosedError("event generator closed before exhaustion")
            reason = str(error)
        elif not self._reader.saw_eof:
            state = AcceptanceState.PENDING
            error = IncompleteStreamError("input was not consumed to EOF")
            reason = str(error)
        else:
            state = AcceptanceState.TRUSTED
            reason = None

        records = []
        if state is AcceptanceState.TRUSTED:
            records = self._record_candidates
            for record in records:
                record.consumed_range = consumed_range

        self._receipt = AcceptReceipt(
            state,
            routing_label=self._label,
            records=records,
            consumed_range=consumed_range,
            source_identity=self._identity,
            error=error,
            reason=reason,
        )
        self._dispose()
        return self._receipt

    def accept(self):
        return self.commit()

    def finish(self):
        return self.commit()

    def stage_header(self):
        return self.read_header()

    def header(self):
        return self.read_header()

    def stage_body(self):
        return self.commit()

    def body(self):
        return self.commit().records

    def close(self):
        """Close the event generator; an uncommitted stream remains pending."""
        if self._receipt is None and not self._exhausted:
            self._remember_error(StageClosedError("event generator was closed early"))
        self._closed = True
        if not self._exhausted:
            try:
                self._events.close()
            except Exception as exc:
                self._remember_error(exc)
            self._exhausted = True
        self._dispose()

    abort = close

    def _dispose(self):
        if self._owned and self._stream is not None:
            try:
                self._stream.close()
            except Exception:
                pass
            self._stream = None

    @property
    def state(self):
        if self._receipt is not None:
            return self._receipt.state
        return self._state

    @property
    def status(self):
        return self.state.value

    @property
    def acceptance_state(self):
        return self.state

    @property
    def label(self):
        return self._label

    @property
    def routing_label(self):
        return self._label

    @property
    def route(self):
        return self._label.route if self._label is not None else None

    @property
    def receipt(self):
        return self._receipt

    @property
    def source_identity(self):
        return self._identity

    @property
    def consumed_range(self):
        return self._reader.consumed_range

    @property
    def records(self):
        if self._receipt is not None:
            return self._receipt.records
        return ()

    @property
    def events(self):
        return self._events

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if exc_type is None and self._receipt is None:
            self.commit()
        else:
            self.close()
        return False


StagedTrustedIntake = StagedTrustedIngest
StagedTrustedReceiver = StagedTrustedIngest
StagedEvidenceIngest = StagedTrustedIngest
StagedReceiver = StagedTrustedIngest
StagedIntake = StagedTrustedIngest
TrustedIntake = StagedTrustedIngest
TrustedReceiver = StagedTrustedIngest


def ingest(source, **kwargs):
    """Convenience wrapper: read the header and return the final receipt."""
    receiver = StagedTrustedIngest(source, **kwargs)
    receiver.read_header()
    return receiver.commit()


receive = ingest
