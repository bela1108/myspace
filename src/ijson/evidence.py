'''
Offline evidence path for truncated JSON arrays.

When a writer (for example a remote device) loses power while appending
objects to a JSON array, the bytes left on disk form an unclosed array.  The
regular ijson parser reports IncompleteJSONError and discards the work
already received.  This module provides the alternative evidence path:

- evidence_stream frames every complete top-level record at an exact
  absolute byte boundary, parsing each record independently with the pure
  Python ijson backend (each record is its own input boundary);
- the original order, record numbers and checksum fields are preserved
  untouched inside EvidenceRecord.value and EvidenceRecord.raw;
- the leftover bytes of the record being written at the interruption are
  isolated at their own byte boundary and reported as a TailMarker carrying
  a stable reason code;
- no closing bracket or brace is ever synthesized, so the result never claims
  that the truncated stream is a complete JSON document;
- all offsets and slices are byte accurate, including UTF-8 multibyte
  sequences split across read chunks.

Example::

    >>> from ijson.evidence import evidence_stream, TailMarker
    >>> for item in evidence_stream(open('cases.evd', 'rb'), buf_size=4096):
    ...     if isinstance(item, TailMarker):
    ...         print(item.reason, item.start, item.end)
    ...     else:
    ...         print(item.index, item.value['id'], item.start, item.end)
'''

from __future__ import annotations

import io

from ijson import common
from ijson.backends import python as _python


#: Vocabulary of tail reason codes, re-exported from the pure Python reader.
TailReason = _python.EvidenceTailReason


_ID_KEYS = frozenset({
    'id', 'ids', 'id_', 'uuid', 'guid',
    'seq', 'sequence', 'seq_no', 'seqno', 'serial', 'serial_no', 'serialnumber',
    'number', 'no', 'num', 'index', 'idx', 'order', 'order_no', 'orderno',
    'case_id', 'caseid', 'case_no', 'caseno', 'case_number',
    'record_id', 'recordid', 'record_no', 'recordno', 'record_number',
    'doc_id', 'doc_no',
    # Chinese domain labels used by case-record fixtures.
    '编号', '序号', '记录编号', '案件编号', '案件号', '案卷编号', '条目编号',
})

_CHECKSUM_KEYS = frozenset({
    'checksum', 'check_sum', 'checksum_data', 'checksumdata',
    'checksum_value', 'checksum_hex', 'checksum_algo',
    'crc', 'crc8', 'crc16', 'crc32', 'crc32c', 'crc64',
    'hash', 'hash_value', 'hashvalue', 'hash_data',
    'sha1', 'sha256', 'sha384', 'sha512', 'md5', 'digest',
    'integrity', 'integrity_check', 'verification', 'verify',
    # Chinese domain labels.
    '校验', '校验码', '校验值', '校验数据', '校验和', '哈希', '摘要', '完整性校验',
})


__all__ = (
    'TailReason',
    'EvidenceRecord', 'TailMarker', 'EvidenceReport',
    'EvidenceFrame', 'EvidenceTail', 'EvidenceFramer',
    'evidence_stream', 'evidence_parse', 'evidence_records',
    'evidence_stream_async', 'evidence_frames',
    'salvage', 'salvage_array', 'salvage_records', 'evidence_report',
    'read_evidence', 'recover', 'recover_array', 'rescue', 'rescue_array',
    'offline_evidence', 'collect_evidence', 'salvage_evidence',
    'evidence_recover', 'recover_records', 'evidence_path',
    'parse_evidence', 'evidence_event_stream', 'evidence_items',
)


def _extract_identity(value):
    '''Return the first (record number, checksum) pair found in a record.

    The record itself is never modified; this is only a convenience view over
    fields whose names vary across evidence formats.
    '''
    if not isinstance(value, dict):
        return None, None
    sequence = None
    checksum = None
    for key, item in value.items():
        normalized = str(key).strip().lower().replace('-', '_').replace(' ', '_')
        if sequence is None and normalized in _ID_KEYS:
            sequence = item
        if checksum is None and normalized in _CHECKSUM_KEYS:
            checksum = item
    return sequence, checksum


def _build_record(frame, map_type=None, use_float=False, **parse_config):
    '''Parse one framed element as an independent ijson input boundary.'''
    events = list(_python.basic_parse(
        io.BytesIO(frame.raw), use_float=use_float, **parse_config
    ))
    builder = common.ObjectBuilder(map_type=map_type)
    for event, value in events:
        builder.event(event, value)
    value = builder.value
    sequence, checksum = _extract_identity(value)
    return EvidenceRecord(
        index=frame.index,
        value=value,
        raw=frame.raw,
        start=frame.start,
        end=frame.end,
        events=events,
        sequence=sequence,
        checksum=checksum,
        map_type=map_type,
    )


class EvidenceRecord:
    '''One complete case record recovered from the evidence stream.

    The parsed record is available as value (and via mapping access such as
    record['id']); raw holds the exact original UTF-8 bytes of the element
    and start/end are its absolute byte boundary in the source.  index is the
    zero-based position in the original array, order the one-based ordinal.
    sequence and checksum are convenience views of the record's own number
    and checksum fields; the original values are preserved verbatim in
    value and raw.
    '''

    __slots__ = (
        'index', 'value', 'raw', 'start', 'end', 'events',
        'sequence', 'checksum', '_map_type',
    )

    def __init__(self, index, value, raw, start, end, events=None,
                 sequence=None, checksum=None, map_type=None):
        self.index = index
        self.value = value
        self.raw = raw
        self.start = start
        self.end = end
        self.events = events if events is not None else []
        self.sequence = sequence
        self.checksum = checksum
        self._map_type = map_type

    @property
    def order(self):
        '''One-based ordinal of this record in the original array.'''
        return self.index + 1

    @property
    def byte_start(self):
        return self.start

    @property
    def byte_end(self):
        return self.end

    @property
    def bytes(self):
        return self.raw

    @property
    def span(self):
        '''The (start, end) absolute byte span of the record.'''
        return self.start, self.end

    @property
    def record_id(self):
        '''The record's own number/id field, if a known key is present.'''
        return self.sequence

    def reparse(self, **parse_config):
        '''Independently re-parse raw through the pure Python backend.

        This gives a second, independent verification path for a recovered
        record: the bytes sliced at the boundary form a standalone JSON
        document and can be parsed without the truncated envelope.
        '''
        return _build_record(
            _FrameShim(self.index, self.start, self.end, self.raw),
            map_type=self._map_type, **parse_config,
        ).value

    def __getitem__(self, key):
        return self.value[key]

    def get(self, key, default=None):
        return self.value.get(key, default)

    def __contains__(self, key):
        return key in self.value

    def keys(self):
        return self.value.keys()

    def items(self):
        return self.value.items()

    def values(self):
        return self.value.values()

    def __len__(self):
        return len(self.value)

    def __eq__(self, other):
        if isinstance(other, EvidenceRecord):
            return (self.index == other.index and self.start == other.start
                    and self.end == other.end and self.raw == other.raw
                    and self.value == other.value)
        if isinstance(other, dict):
            return self.value == other
        return NotImplemented

    def __repr__(self):
        preview = repr(self.value)
        if len(preview) > 80:
            preview = preview[:77] + '...'
        return ('EvidenceRecord(order=%d, start=%d, end=%d, value=%s)'
                % (self.order, self.start, self.end, preview))


class _FrameShim:
    '''Minimal frame-like object used by EvidenceRecord.reparse.'''

    __slots__ = ('index', 'start', 'end', 'raw')

    def __init__(self, index, start, end, raw):
        self.index = index
        self.start = start
        self.end = end
        self.raw = raw


class TailMarker:
    '''Marker for the isolated leftover tail of an interrupted evidence run.

    The marker is produced as the terminal item of evidence_stream when the
    source ends before the array is closed.  Its reason is a stable code from
    TailReason and message is a human-readable explanation.  start, end and
    data isolate the incomplete record at its own byte boundary (the first
    byte of the unfinished element through EOF); suffix covers all bytes
    after the last complete record, including the separating comma and
    whitespace.
    '''

    __slots__ = (
        'reason', 'reason_code', 'code', 'message',
        'start', 'end', 'data', 'raw', 'bytes',
        'index', 'element_index', 'record_number',
        'separator', 'separator_start', 'suffix', 'suffix_start',
        'in_string', 'depth',
    )

    def __init__(self, tail):
        self.reason = tail.reason
        self.reason_code = tail.reason
        self.code = tail.reason
        self.message = tail.message
        self.start = tail.start
        self.end = tail.end
        self.data = tail.data
        self.raw = tail.data
        self.bytes = tail.data
        self.index = tail.index
        self.element_index = tail.index
        self.record_number = tail.index + 1
        self.separator = tail.separator
        self.separator_start = tail.separator_start
        self.suffix = tail.suffix
        self.suffix_start = tail.suffix_start
        self.in_string = tail.in_string
        self.depth = tail.depth

    @property
    def complete(self):
        '''False for a marker carried by the evidence stream.'''
        return self.reason is None

    @property
    def truncated(self):
        return self.reason is not None

    def __bool__(self):
        return True

    def __eq__(self, other):
        if isinstance(other, TailMarker):
            return (self.reason == other.reason and self.start == other.start
                    and self.end == other.end and self.data == other.data)
        return NotImplemented

    def __repr__(self):
        return ('TailMarker(reason=%r, record_number=%d, start=%d, end=%d, '
                'data=%r)'
                % (self.reason, self.record_number, self.start, self.end,
                   bytes(self.data[:48])))


class EvidenceReport:
    '''Batch result of salvage: recovered records plus the tail.

    The report is iterable and indexable over its records list, and supports
    len(report).  tail is None only when the array closed cleanly; otherwise
    it is the TailMarker explaining the leftover bytes.  complete mirrors
    tail is None; the evidence path never repairs an incomplete document, so
    complete is False for every power-loss input.
    '''

    __slots__ = ('records', 'tail', 'complete', 'total_bytes')

    def __init__(self, records, tail, total_bytes):
        self.records = list(records)
        self.tail = tail
        self.total_bytes = total_bytes
        self.complete = tail is None

    @property
    def count(self):
        return len(self.records)

    def __len__(self):
        return len(self.records)

    def __getitem__(self, index):
        return self.records[index]

    def __iter__(self):
        return iter(self.records)

    def __contains__(self, item):
        return item in self.records

    def __repr__(self):
        tail_reason = None if self.tail is None else self.tail.reason
        return ('EvidenceReport(records=%d, complete=%s, tail_reason=%r, '
                'total_bytes=%d)'
                % (len(self.records), self.complete, tail_reason,
                   self.total_bytes))


def _iter_backend_frames(source, buf_size):
    return _python.evidence_frames(source, buf_size=buf_size)


def evidence_stream(source, buf_size=64 * 1024, *, map_type=None,
                    use_float=False, **parse_config):
    '''Yield recovered EvidenceRecord items and a terminal tail marker.

    Complete top-level array elements are yielded in their original order as
    EvidenceRecord objects.  If the source ends before the array is closed,
    exactly one TailMarker is yielded last, carrying the isolated unfinished
    record bytes and an explicit reason code.  For a cleanly closed array
    only records are yielded (use salvage if the terminal completion state is
    needed).

    source may be bytes/str, a binary file-like object (reads are performed
    in buf_size chunks), or an iterable of byte chunks.  The pure Python
    backend is used for every record so the boundary semantics are identical
    everywhere.
    '''
    for item in _iter_backend_frames(source, buf_size):
        if isinstance(item, _python.EvidenceFrame):
            yield _build_record(
                item, map_type=map_type, use_float=use_float, **parse_config)
        elif item.reason is not None:
            yield TailMarker(item)


#: Descriptive alias for the event-stream entry point.
evidence_parse = evidence_stream

#: Alias matching the iterate-the-evidence vocabulary.
iter_evidence = evidence_stream


def evidence_records(source, buf_size=64 * 1024, *, map_type=None,
                     use_float=False, **parse_config):
    '''Yield only the complete EvidenceRecord items.

    The tail marker is consumed and discarded by this convenience wrapper;
    use evidence_stream or salvage to inspect the tail.
    '''
    for item in evidence_stream(
            source, buf_size=buf_size, map_type=map_type,
            use_float=use_float, **parse_config):
        if isinstance(item, EvidenceRecord):
            yield item


def salvage(source, buf_size=64 * 1024, *, map_type=None, use_float=False,
            **parse_config):
    '''Collect the full offline evidence report for source.

    Returns an EvidenceReport with every independently verified complete
    record in order and either None tail (clean array) or a TailMarker with
    the isolated partial record and its reason.  Nothing is ever appended to
    the input to force a complete JSON result.
    '''
    records = []
    tail = None
    total_bytes = 0
    for item in _iter_backend_frames(source, buf_size):
        if isinstance(item, _python.EvidenceFrame):
            records.append(_build_record(
                item, map_type=map_type, use_float=use_float, **parse_config))
        else:
            total_bytes = item.end
            if item.reason is not None:
                tail = TailMarker(item)
    return EvidenceReport(records, tail, total_bytes)


#: Explicit report-style aliases.
evidence_report = salvage
collect_evidence = salvage
salvage_array = salvage
salvage_records = salvage
read_evidence = salvage
recover = salvage
recover_array = salvage
rescue = salvage
rescue_array = salvage
offline_evidence = salvage
salvage_evidence = salvage
evidence_recover = salvage
recover_records = salvage
evidence_path = salvage
parse_evidence = evidence_stream
evidence_event_stream = evidence_stream
evidence_items = evidence_records


async def evidence_stream_async(source, buf_size=64 * 1024, *, map_type=None,
                                use_float=False, **parse_config):
    '''Async variant of evidence_stream for async readers/iterables.

    Accepts an async file-like object (with an async read) or an async
    iterable of byte chunks.  Framing and record parsing are the same pure
    Python byte-accurate path as the sync API.
    '''
    framer = _python.EvidenceFramer()

    async def _drain():
        for frame in framer.frames:
            yield _build_record(
                frame, map_type=map_type, use_float=use_float, **parse_config)
        framer.frames.clear()

    if common.is_async_file(source):
        while True:
            chunk = await source.read(buf_size)
            if not chunk:
                break
            framer.feed(chunk)
            async for record in _drain():
                yield record
    elif hasattr(source, '__aiter__'):
        async for chunk in source:
            framer.feed(chunk)
            async for record in _drain():
                yield record
    else:
        raise common.JSONError('Unknown async source type: %r' % type(source))

    terminal = framer.finish()
    if terminal.reason is not None:
        yield TailMarker(terminal)


# Re-export the low-level backend reader types for callers that want frames.
EvidenceFrame = _python.EvidenceFrame
EvidenceTail = _python.EvidenceTail
EvidenceFramer = _python.EvidenceFramer
evidence_frames = _python.evidence_frames
