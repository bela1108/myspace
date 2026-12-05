'''
Read-only review of line-framed JSON event archives.

An archive that writes one JSON value per line can be left with a partial
value when its writer fails.  A later line may still be a perfectly valid
record.  Repairing that partial value from JSON tokens is unsafe: a parser
cannot know whether a token belongs to the abandoned record or to the next
one.  This module therefore treats the caller's frame separator (a newline by
default) as the only trusted boundary.  Every frame gets a fresh pure-Python
ijson parser, and only frames that consume completely become evidence.

The review is read-only.  It never writes to the source, never synthesizes a
missing delimiter, and never carries a damaged frame's events into the next
frame.  Memory use is bounded by one frame: the source is consumed in chunks,
and the accumulated event list belongs only to the frame currently under
review.
'''
from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass
from typing import Any, Iterator, NamedTuple, Optional, Sequence, Union

from ijson import common
from ijson.backends import python as _python


_DEFAULT_BUF_SIZE = 64 * 1024
_DEFAULT_SEPARATOR = b'\n'
_JSON_WHITESPACE = frozenset(b' \t\r\n')
_CONTAINER_EVENTS = frozenset(
    ('map_key', 'start_map', 'end_map', 'start_array', 'end_array')
)
_ERROR_POSITION_RE = re.compile(r'\bat (\d+)\b')


@dataclass(frozen=True)
class FrameSpan:
    '''Absolute byte span of one line-framed value.

    ``end`` includes the frame separator when one was present, so it is also a
    safe offset from which the next frame can be resumed.  ``payload_end``
    always points just past the value bytes and excludes that separator.
    '''

    index: int
    start: int
    end: int
    payload_end: int
    terminated: bool

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def payload_length(self) -> int:
        return self.payload_end - self.start

    @property
    def line_number(self) -> int:
        return self.index + 1

    @property
    def payload_span(self) -> tuple:
        '''Half-open byte range of the value bytes, excluding the separator.'''
        return (self.start, self.payload_end)


@dataclass(frozen=True)
class RecordIdentity:
    '''Identity of a verified record, distinct from its frame position.

    ``sequence`` counts accepted records; ``frame_index`` identifies the raw
    line; ``content_id`` is the archive-provided identity (for example the
    value under ``id``), and is intentionally not derived from a partial
    frame.
    '''

    sequence: int
    frame_index: int
    content_id: Any = None

    @property
    def record_id(self) -> Any:
        if self.content_id is not None:
            return self.content_id
        return self.sequence

    def __str__(self) -> str:
        return 'record#%d(frame=%d, id=%r)' % (
            self.sequence, self.frame_index, self.content_id
        )


class RecordedEvent(NamedTuple):
    '''One ijson event annotated with its frame and verified record identity.'''

    frame: FrameSpan
    prefix: str
    event: str
    value: Any
    identity: RecordIdentity
    event_index: int

    @property
    def kind(self) -> str:
        return 'event'


@dataclass(frozen=True)
class HalfEventMarker:
    '''Diagnostic marker for the last event seen in a damaged frame.

    This marker belongs to ``DamagedFrame`` only.  It is never attached to,
    merged into, or reused by the next verified record.
    '''

    frame: FrameSpan
    prefix: Optional[str]
    event: Optional[str]
    message: str

    def __str__(self) -> str:
        return '<half-event frame=%d prefix=%r event=%r>' % (
            self.frame.index, self.prefix, self.event
        )


@dataclass
class TrustedRecord:
    '''A frame whose complete value was verified by an independent parser.'''

    frame: FrameSpan
    identity: RecordIdentity
    events: Sequence[tuple]
    value: Any = None
    raw: Optional[bytes] = None
    checksum: Optional[str] = None
    event_count: int = 0

    kind = 'trusted'
    accepted = True

    @property
    def sequence(self) -> int:
        return self.identity.sequence

    @property
    def record_id(self) -> Any:
        return self.identity.record_id

    @property
    def content_id(self) -> Any:
        return self.identity.content_id

    @property
    def resume_at(self) -> int:
        return self.frame.end

    def annotated_events(self) -> tuple:
        return tuple(
            RecordedEvent(self.frame, prefix, event, value, self.identity, index)
            for index, (prefix, event, value) in enumerate(self.events)
        )

    def __repr__(self) -> str:
        return (
            '<TrustedRecord sequence=%d frame=%d span=[%d:%d) id=%r '
            'events=%d>' % (
                self.identity.sequence, self.frame.index, self.frame.start,
                self.frame.end, self.identity.content_id, self.event_count,
            )
        )


@dataclass
class DamagedFrame:
    '''A frame that could not be verified completely.

    Deliberately has no ``value`` or ``events`` attribute: events emitted
    before the failure are diagnostics (``last_prefix`` and ``half_event``),
    not evidence.  Parsing restarts only at the next trusted frame boundary.
    '''

    frame: FrameSpan
    reason: str
    message: str
    error_type: Optional[str] = None
    last_prefix: Optional[str] = None
    expected_prefix: Optional[str] = None
    last_event: Optional[str] = None
    error_position: Optional[int] = None
    half_event: Optional[HalfEventMarker] = None
    discarded_event_count: int = 0
    next_record_sequence: int = 0

    kind = 'damaged'
    accepted = False

    @property
    def resume_at(self) -> int:
        return self.frame.end

    @property
    def damaged_range(self) -> tuple:
        '''Value bytes that failed verification, excluding the frame boundary.'''
        return self.frame.payload_span

    @property
    def error_offset(self) -> Optional[int]:
        '''Best-effort byte offset of the parser error.

        ijson reports character positions; this is exact when the bytes before
        the error are ASCII.  ``frame.start``/``frame.end`` remain the exact
        byte evidence for the damaged interval.
        '''
        if self.error_position is None:
            return None
        return self.frame.start + self.error_position

    def __repr__(self) -> str:
        marker = ''
        if self.half_event is not None:
            marker = ' half_event=%r' % (self.half_event,)
        return (
            '<DamagedFrame frame=%d span=[%d:%d) reason=%s prefix=%r%s>' % (
                self.frame.index, self.frame.start, self.frame.end,
                self.reason, self.last_prefix, marker,
            )
        )


@dataclass
class FrameReview:
    '''Collected result of a review.  Use ``review_frames`` to stay streaming.'''

    results: Sequence[Union[TrustedRecord, DamagedFrame]]

    @property
    def trusted(self) -> tuple:
        return tuple(item for item in self.results if item.accepted)

    @property
    def records(self) -> tuple:
        return self.trusted

    @property
    def damaged(self) -> tuple:
        return tuple(item for item in self.results if not item.accepted)

    @property
    def damaged_ranges(self) -> tuple:
        return merge_damaged_ranges(self.damaged)

    @property
    def resume_at(self) -> Optional[int]:
        if not self.results:
            return None
        return self.results[-1].resume_at

    def __iter__(self) -> Iterator[Union[TrustedRecord, DamagedFrame]]:
        return iter(self.results)

    def __len__(self) -> int:
        return len(self.results)

    def __repr__(self) -> str:
        return '<FrameReview trusted=%d damaged=%d ranges=%r>' % (
            len(self.trusted), len(self.damaged), self.damaged_ranges
        )


class _EventSink:
    '''A sendable sink that keeps only the details the reviewer needs.'''

    __slots__ = (
        'events', 'keep_events', 'identity_fields', 'content_id',
        'last_prefix', 'expected_prefix', 'last_event', 'count',
    )

    def __init__(self, keep_events: bool, identity_fields: Sequence[str]):
        self.events = []
        self.keep_events = keep_events
        self.identity_fields = identity_fields
        self.content_id = None
        self.last_prefix = None
        self.expected_prefix = ''
        self.last_event = None
        self.count = 0

    def send(self, item) -> None:
        prefix, event, value = item
        self.count += 1
        self.last_prefix = prefix
        self.last_event = event
        if event == 'map_key':
            self.expected_prefix = (
                prefix + '.' + str(value) if prefix else str(value)
            )
        elif event == 'start_array':
            self.expected_prefix = (prefix + '.' if prefix else '') + 'item'
        else:
            self.expected_prefix = prefix
        if self.keep_events:
            self.events.append(item)
        if (
            self.content_id is None and
            event not in _CONTAINER_EVENTS and
            prefix in self.identity_fields
        ):
            self.content_id = value


class _OpenFrame:
    '''State for exactly one line; a fresh parser is created for each frame.'''

    __slots__ = (
        'index', 'start', 'sink', 'coro', 'had_non_ws', 'error', 'raw',
        'hasher', 'retain_raw', 'checksum',
    )

    def __init__(self, index, start, keep_events, identity_fields,
                 retain_raw, checksum, use_float):
        self.index = index
        self.start = start
        self.sink = _EventSink(keep_events, identity_fields)
        self.coro = _python.parse_coro(
            self.sink, multiple_values=False, use_float=use_float
        )
        self.had_non_ws = False
        self.error = None
        self.retain_raw = retain_raw
        self.raw = bytearray() if retain_raw else None
        self.checksum = checksum
        self.hasher = hashlib.sha256() if checksum else None

    def feed(self, data: bytes) -> None:
        if self.retain_raw:
            self.raw.extend(data)
        if self.hasher is not None:
            self.hasher.update(data)
        if not self.had_non_ws:
            for byte in data:
                if byte not in _JSON_WHITESPACE:
                    self.had_non_ws = True
                    break
        if self.error is not None:
            return
        try:
            self.coro.send(data)
        except Exception as exc:  # the parser reports through exceptions
            self.error = exc

    def finish(self, frame: FrameSpan, build_value: bool, include_events: bool,
               sequence: int) -> Union[TrustedRecord, DamagedFrame]:
        if self.error is None:
            try:
                self.coro.close()
            except StopIteration:
                pass
            except Exception as exc:
                self.error = exc

        if self.error is not None:
            return self._damaged(frame, self.error, sequence)
        if not self.had_non_ws:
            return self._damaged(
                frame, common.IncompleteJSONError('Empty framed value'),
                sequence,
            )

        events = self.sink.events
        value = None
        if build_value:
            builder = common.ObjectBuilder()
            try:
                for _, event, event_value in events:
                    builder.event(event, event_value)
            except Exception as exc:
                return self._damaged(frame, exc, sequence)
            value = builder.value

        identity = RecordIdentity(
            sequence, frame.index, self.sink.content_id
        )
        checksum = None
        if self.hasher is not None:
            checksum = self.hasher.hexdigest()
        raw = bytes(self.raw) if self.retain_raw else None
        return TrustedRecord(
            frame=frame,
            identity=identity,
            events=tuple(events) if include_events else (),
            value=value,
            raw=raw,
            checksum=checksum,
            event_count=self.sink.count,
        )

    def _damaged(self, frame: FrameSpan, error: Exception,
                 sequence: int) -> DamagedFrame:
        message = str(error)
        match = _ERROR_POSITION_RE.search(message)
        error_position = int(match.group(1)) if match else None
        reason = _classify_error(error, self.had_non_ws)
        marker = None
        if self.had_non_ws:
            marker = HalfEventMarker(
                frame, self.sink.expected_prefix, self.sink.last_event, message
            )
        return DamagedFrame(
            frame=frame,
            reason=reason,
            message=message,
            error_type=type(error).__name__,
            last_prefix=self.sink.last_prefix,
            expected_prefix=self.sink.expected_prefix,
            last_event=self.sink.last_event,
            error_position=error_position,
            half_event=marker,
            discarded_event_count=self.sink.count,
            next_record_sequence=sequence,
        )


def _classify_error(error: Exception, had_non_ws: bool) -> str:
    message = str(error)
    if not had_non_ws:
        return 'empty_frame'
    if isinstance(error, common.IncompleteJSONError):
        lower = message.lower()
        if 'utf-8' in lower or 'codec' in lower:
            return 'invalid_utf8'
        if 'string' in lower:
            return 'unterminated_string'
        return 'incomplete'
    if isinstance(error, _python.UnexpectedSymbol):
        return 'unexpected_token'
    if 'Additional data found' in message:
        return 'trailing_data'
    if 'Invalid JSON number' in message:
        return 'invalid_number'
    if isinstance(error, UnicodeDecodeError):
        return 'invalid_utf8'
    return 'parse_error'


def _as_bytes(chunk) -> bytes:
    if isinstance(chunk, bytes):
        return chunk
    if isinstance(chunk, (bytearray, memoryview)):
        return bytes(chunk)
    if isinstance(chunk, str):
        return chunk.encode('utf-8')
    raise TypeError('frame source must yield bytes or str, got %r' % type(chunk))


def _normalize_identity_fields(identity_field) -> tuple:
    if identity_field is None:
        return ()
    if isinstance(identity_field, str):
        return (identity_field,)
    return tuple(identity_field)


def _normalize_separator(frame_separator) -> bytes:
    separator = _as_bytes(frame_separator)
    if len(separator) != 1:
        raise ValueError('frame_separator must be exactly one byte')
    return separator


def _resolve_resume(resume_from, start_frame_index):
    if resume_from is None:
        return 0, 0 if start_frame_index is None else start_frame_index, 0
    if isinstance(resume_from, (TrustedRecord, DamagedFrame)):
        offset = resume_from.resume_at
        index = resume_from.frame.index + 1
        if isinstance(resume_from, TrustedRecord):
            sequence = resume_from.identity.sequence + 1
        else:
            sequence = resume_from.next_record_sequence
        if start_frame_index is not None:
            index = start_frame_index
        return offset, index, sequence
    if isinstance(resume_from, FrameSpan):
        offset = resume_from.end
        index = resume_from.index + 1
        if start_frame_index is not None:
            index = start_frame_index
        return offset, index, 0
    offset = int(resume_from)
    if offset < 0:
        raise ValueError('resume_from must not be negative')
    return offset, 0 if start_frame_index is None else start_frame_index, 0


def _prepare_source(source, resume_from):
    '''Wrap in-memory data as a reader; resume offsets require byte input.'''
    if isinstance(source, (bytes, bytearray, memoryview)):
        source = io.BytesIO(_as_bytes(source))
    elif isinstance(source, str):
        if resume_from:
            raise ValueError(
                'resume_from requires a byte source; text inputs have no '
                'stable byte offsets'
            )
        source = io.StringIO(source)
    return source


def _iter_chunks(source, buf_size: int, skip_bytes: int = 0):
    requested_skip = skip_bytes
    if buf_size <= 0:
        raise ValueError('buf_size must be positive')
    if hasattr(source, 'read'):
        if skip_bytes and hasattr(source, 'seek'):
            try:
                source.seek(skip_bytes)
            except (OSError, ValueError):
                pass
            else:
                skip_bytes = 0
        while True:
            chunk = source.read(buf_size)
            if chunk is None:
                continue
            if not chunk:
                break
            chunk = _as_bytes(chunk)
            if skip_bytes:
                taken = min(len(chunk), skip_bytes)
                skip_bytes -= taken
                chunk = chunk[taken:]
            if chunk:
                yield chunk
    elif hasattr(source, '__iter__'):
        for chunk in source:
            chunk = _as_bytes(chunk)
            if not chunk:
                continue
            if skip_bytes:
                taken = min(len(chunk), skip_bytes)
                skip_bytes -= taken
                chunk = chunk[taken:]
            if chunk:
                yield chunk
    else:
        raise TypeError('frame source must be bytes, str, a reader or an iterable')
    if skip_bytes:
        raise ValueError(
            'resume_from=%d is beyond the end of the source' % requested_skip
        )


def _scan_frames(source, buf_size, separator, resume_offset, frame_index,
                 sequence, identity_fields, include_events, build_value, retain_raw,
                 checksum, use_float):
    keep_events = include_events or build_value
    offset = resume_offset
    current = None

    def start_frame(start):
        return _OpenFrame(
            frame_index, start, keep_events, identity_fields,
            retain_raw, checksum, use_float
        )

    def finish_frame(end, payload_end, terminated):
        nonlocal current
        frame = FrameSpan(
            current.index, current.start, end, payload_end, terminated
        )
        result = current.finish(frame, build_value, include_events, sequence)
        current = None
        return result

    for chunk in _iter_chunks(source, buf_size, resume_offset):
        base = offset
        index = 0
        chunk_length = len(chunk)
        while index < chunk_length:
            separator_at = chunk.find(separator, index)
            if separator_at < 0:
                if current is None:
                    current = start_frame(base + index)
                current.feed(chunk[index:])
                index = chunk_length
                break

            if current is None:
                current = start_frame(base + index)
            if separator_at > index:
                current.feed(chunk[index:separator_at])
            result = finish_frame(
                base + separator_at + 1, base + separator_at, True
            )
            if result.accepted:
                sequence += 1
            frame_index += 1
            yield result
            index = separator_at + 1
        offset = base + chunk_length

    if current is not None:
        result = finish_frame(offset, offset, False)
        if result.accepted:
            sequence += 1
        yield result


def review_frames(
    source,
    *,
    buf_size: int = _DEFAULT_BUF_SIZE,
    frame_separator=_DEFAULT_SEPARATOR,
    resume_from=None,
    start_frame_index: Optional[int] = None,
    start_sequence: Optional[int] = None,
    identity_field='id',
    include_events: bool = True,
    build_value: bool = True,
    retain_raw: bool = False,
    checksum: bool = False,
    use_float: bool = False,
) -> Iterator[Union[TrustedRecord, DamagedFrame]]:
    '''Yield trusted records and damaged-frame diagnostics in source order.

    ``frame_separator`` is the external, trusted boundary.  A parser is never
    restarted at a token found inside a damaged frame.  ``resume_from`` is an
    absolute byte offset, a ``FrameSpan``, a ``TrustedRecord`` or a
    ``DamagedFrame``; resume only from a frame boundary (the ``resume_at``
    attribute is exactly such a boundary).
    '''
    separator = _normalize_separator(frame_separator)
    offset, index, sequence = _resolve_resume(resume_from, start_frame_index)
    if start_sequence is not None:
        sequence = start_sequence
    prepared = _prepare_source(source, offset)
    return _scan_frames(
        prepared, buf_size, separator, offset, index, sequence,
        _normalize_identity_fields(identity_field), include_events,
        build_value, retain_raw, checksum, use_float,
    )


def review_events(
    source,
    *,
    include_damage: bool = True,
    **kwargs,
) -> Iterator[Union[RecordedEvent, DamagedFrame]]:
    '''Yield event-level evidence, annotated with frame span and record id.

    Damaged frames are yielded as gap markers by default (never as events).
    Their ``half_event`` diagnostics stay on the marker; the following
    verified record is produced from a fresh parser and fresh identity.
    ``include_events`` is forced on for this view.
    '''
    kwargs['include_events'] = True
    for result in review_frames(source, **kwargs):
        if isinstance(result, DamagedFrame):
            if include_damage:
                yield result
            continue
        for index, (prefix, event, value) in enumerate(result.events):
            yield RecordedEvent(
                result.frame, prefix, event, value, result.identity, index
            )


def trusted_records(source, **kwargs) -> Iterator[TrustedRecord]:
    '''Yield only verified records; damaged intervals are omitted.'''
    for result in review_frames(source, **kwargs):
        if isinstance(result, TrustedRecord):
            yield result


def collect_review(source, **kwargs) -> FrameReview:
    '''Collect all results.  Prefer ``review_frames`` for bounded memory.'''
    return FrameReview(tuple(review_frames(source, **kwargs)))


def merge_damaged_ranges(items) -> tuple:
    '''Merge overlapping or adjacent damaged byte ranges.

    ``items`` may contain ``DamagedFrame`` objects or ``FrameSpan`` objects.
    '''
    ranges = []
    for item in items:
        span = item.frame if isinstance(item, DamagedFrame) else item
        ranges.append((span.start, span.end))
    if not ranges:
        return ()
    ranges.sort()
    merged = [list(ranges[0])]
    for start, end in ranges[1:]:
        if start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return tuple((start, end) for start, end in merged)


# Read-only review is the primary operation; these names cover the vocabulary
# used by archive/recovery callers without creating a second implementation.
recover_frames = review_frames
recover_events = review_events
audit_frames = review_frames
audit_events = review_events
scan_frames = review_frames
read_frames = review_frames
resume_frames = review_frames
review = review_frames
recover = review_frames
audit = review_frames


__all__ = [
    'FrameSpan', 'RecordIdentity', 'RecordedEvent', 'HalfEventMarker',
    'TrustedRecord', 'DamagedFrame', 'FrameReview', 'review_frames',
    'review_events', 'trusted_records', 'collect_review',
    'merge_damaged_ranges', 'recover_frames', 'recover_events',
    'audit_frames', 'audit_events', 'scan_frames', 'read_frames',
    'resume_frames', 'review', 'recover', 'audit',
]
