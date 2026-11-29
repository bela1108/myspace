# pypcapfile.compare
"""
Offline reconciliation of explicitly paired packet records.

This module compares original byte ranges from two captures.  It does not
guess which records belong together and it does not infer an alignment: the
caller (the examiner) supplies both.  Each result segment keeps separate
evidence for the left and right capture, including the capture label, the
record index and the absolute offset in that record.

Three top-level outcomes are produced:

``shared``
    Both records observed the byte range.  Shared ranges are further split
    into ``match`` runs and ``conflict`` runs.  A conflict keeps the bytes
    from *both* sides; neither value is chosen for the other side.

``only_one_side``
    One record observed the range and the other record ended before it, so
    the other side makes no claim about those bytes at all.

``missing``
    At least one side explicitly declares the range in its pcap header
    (``packet_len``) but did not capture it (``capture_len``).  The missing
    bytes have no value in this module: they are never backfilled from the
    other side.

The compared bytes are called the *payload* here.  They are whatever window
the examiner aligned; use ``payload_offset`` to record where that window
starts inside the original packet so reports remain traceable.
"""

from __future__ import division

import binascii


SHARED = 'shared'
ONLY_ONE_SIDE = 'only_one_side'
MISSING = 'missing'

MATCH = 'match'
CONFLICT = 'conflict'

_OBSERVED = 'observed'
_MISSING = 'missing'
_ABSENT = 'absent'

SIDES = ('left', 'right')

__all__ = [
    'SHARED', 'ONLY_ONE_SIDE', 'MISSING', 'MATCH', 'CONFLICT',
    'ComparisonError', 'Evidence', 'Segment', 'CaptureRecord', 'Alignment',
    'PairComparison', 'ComparisonReport', 'compare', 'compare_pair',
    'compare_pairs', 'compare_payloads', 'compare_savefiles',
]


class ComparisonError(Exception):
    """Raised when an explicit pairing or alignment is unusable."""


def _as_bytes(data):
    """Return *data* as an immutable byte string."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    if isinstance(data, memoryview):
        return data.tobytes()
    raise TypeError('payload must be bytes, bytearray or memoryview')


def _hex(data):
    if data is None:
        return None
    return binascii.hexlify(data).decode('ascii')


class Evidence(object):
    """
    One side's contribution to a comparison segment.

    ``offset`` is the absolute byte offset in the original record.  Observed
    evidence carries the exact bytes that were read from that record.  Missing
    evidence carries no bytes at all: only the known extent of the gap.
    """

    __slots__ = ('side', 'source', 'packet_index', 'offset', 'data',
                 'length', 'missing')

    def __init__(self, side, source, packet_index, offset, data=None,
                 length=None, missing=False):
        if side not in SIDES:
            raise ValueError('side must be one of {0!r}'.format(SIDES))
        self.side = side
        self.source = source
        self.packet_index = int(packet_index)
        self.offset = int(offset)
        self.missing = bool(missing)

        if self.missing:
            if data is not None:
                raise ComparisonError('missing evidence cannot carry bytes')
            if length is None:
                raise ComparisonError('missing evidence requires a length')
            self.data = None
            self.length = int(length)
        else:
            if data is None:
                raise ComparisonError('observed evidence requires bytes')
            self.data = _as_bytes(data)
            self.length = len(self.data)
            if length is not None and int(length) != self.length:
                raise ComparisonError('evidence length does not match bytes')

        if self.length < 0:
            raise ComparisonError('evidence length cannot be negative')

    @property
    def end(self):
        """Absolute offset one past the last byte in the original record."""
        return self.offset + self.length

    @property
    def locator(self):
        """A compact, source-specific locator for reports."""
        return '{0}#{1}'.format(self.source, self.packet_index)

    def to_dict(self):
        result = {
            'side': self.side,
            'source': self.source,
            'locator': self.locator,
            'packet_index': self.packet_index,
            'offset': self.offset,
            'end': self.end,
            'length': self.length,
            'missing': self.missing,
        }
        if not self.missing:
            result['hex'] = _hex(self.data)
        return result

    def __repr__(self):
        if self.missing:
            return 'Evidence(missing {0} bytes at {1}:{2})'.format(
                self.length, self.locator, self.offset)
        return 'Evidence({0} bytes at {1}:{2})'.format(
            self.length, self.locator, self.offset)


class Segment(object):
    """
    A contiguous run of positions with the same comparison outcome.

    ``start`` and ``end`` are positions on the explicit alignment axis, with
    ``start`` inclusive and ``end`` exclusive.  ``left`` and ``right`` are
    :class:`Evidence` objects when the corresponding side observed or
    explicitly declared the run, otherwise ``None``.
    """

    __slots__ = ('start', 'end', 'kind', 'matched', 'left', 'right')

    def __init__(self, start, end, kind, left=None, right=None,
                 matched=None):
        if kind not in (SHARED, ONLY_ONE_SIDE, MISSING):
            raise ValueError('unknown segment kind: {0!r}'.format(kind))
        self.start = int(start)
        self.end = int(end)
        self.kind = kind
        self.matched = matched
        self.left = left
        self.right = right

    @property
    def length(self):
        return self.end - self.start

    @property
    def observed_sides(self):
        """Sides that actually recorded bytes in this segment."""
        sides = []
        if self.left is not None and not self.left.missing:
            sides.append('left')
        if self.right is not None and not self.right.missing:
            sides.append('right')
        return tuple(sides)

    @property
    def missing_sides(self):
        """Sides whose own header explicitly declares a gap here."""
        sides = []
        if self.left is not None and self.left.missing:
            sides.append('left')
        if self.right is not None and self.right.missing:
            sides.append('right')
        return tuple(sides)

    def evidence_for(self, side):
        if side == 'left':
            return self.left
        if side == 'right':
            return self.right
        raise ValueError('side must be one of {0!r}'.format(SIDES))

    def bytes_for(self, side):
        """The bytes this side itself recorded, or ``None``."""
        evidence = self.evidence_for(side)
        if evidence is None or evidence.missing:
            return None
        return evidence.data

    def to_dict(self):
        return {
            'start': self.start,
            'end': self.end,
            'length': self.length,
            'kind': self.kind,
            'matched': self.matched,
            'observed_sides': list(self.observed_sides),
            'missing_sides': list(self.missing_sides),
            'left': None if self.left is None else self.left.to_dict(),
            'right': None if self.right is None else self.right.to_dict(),
        }

    def __repr__(self):
        return 'Segment({0}:{1} {2}{3})'.format(
            self.start, self.end, self.kind,
            '' if self.matched is None else ' ' + str(self.matched))

    def describe(self):
        """A one-line conclusion naming every original source involved."""
        label = self.kind
        if self.kind == SHARED:
            label += ':match' if self.matched else ':conflict'
        parts = []
        for side in SIDES:
            evidence = self.evidence_for(side)
            if evidence is None:
                parts.append('{0}=absent'.format(side))
            elif evidence.missing:
                parts.append('{0}={1}[{2}:{3}](missing)'.format(
                    side, evidence.source, evidence.offset, evidence.end))
            elif self.kind == SHARED and not self.matched:
                parts.append('{0}={1}[{2}:{3}]={4}'.format(
                    side, evidence.source, evidence.offset, evidence.end,
                    _hex(evidence.data)))
            else:
                parts.append('{0}={1}[{2}:{3}]'.format(
                    side, evidence.source, evidence.offset, evidence.end))
        return '[{0}:{1}] {2} | {3}'.format(
            self.start, self.end, label, ' '.join(parts))


class CaptureRecord(object):
    """
    An original record's payload window.

    ``payload`` is the exact bytes under comparison.  ``payload_offset`` is
    the absolute offset of that window in the original packet, used only for
    provenance.  ``declared_len`` is the payload length advertised by the pcap
    header; when it exceeds ``len(payload)`` the difference is explicitly
    missing and is never synthesised.
    """

    __slots__ = ('side', 'source', 'packet_index', 'payload',
                 'payload_offset', 'declared_len')

    def __init__(self, side, source, packet_index, payload,
                 payload_offset=0, declared_len=None):
        if side not in SIDES:
            raise ValueError('side must be one of {0!r}'.format(SIDES))
        self.side = side
        self.source = source
        self.packet_index = int(packet_index)
        self.payload = _as_bytes(payload)
        self.payload_offset = int(payload_offset)
        if self.payload_offset < 0:
            raise ComparisonError('payload_offset cannot be negative')

        if declared_len is None:
            declared_len = len(self.payload)
        self.declared_len = int(declared_len)
        if self.declared_len < len(self.payload):
            # A record cannot declare less than it actually contains.
            self.declared_len = len(self.payload)

    @classmethod
    def from_packet(cls, side, source, packet_index, packet,
                    payload_offset=0, payload_len=None):
        """Build a record from a ``pcap_packet`` or a raw byte string."""
        if hasattr(packet, 'raw'):
            raw = packet.raw()
        else:
            raw = packet
        try:
            raw = _as_bytes(raw)
        except TypeError:
            raise ComparisonError(
                'packet must be raw bytes; load the savefile with layers=0')

        if payload_offset < 0 or payload_offset > len(raw):
            raise ComparisonError('payload_offset outside the record')
        if payload_len is None:
            payload = raw[payload_offset:]
        else:
            payload = raw[payload_offset:payload_offset + int(payload_len)]

        declared_len = None
        if hasattr(packet, 'packet_len'):
            declared_len = max(0, int(packet.packet_len) - int(payload_offset))
            if payload_len is not None:
                declared_len = min(declared_len, int(payload_len))

        return cls(side, source, packet_index, payload,
                   payload_offset=payload_offset,
                   declared_len=declared_len)

    @property
    def capture_len(self):
        return len(self.payload)

    @property
    def explicit_missing(self):
        return max(0, self.declared_len - len(self.payload))

    @property
    def locator(self):
        return '{0}#{1}'.format(self.source, self.packet_index)

    def __repr__(self):
        return 'CaptureRecord({0}, {1} bytes, declares {2})'.format(
            self.locator, len(self.payload), self.declared_len)


class Alignment(object):
    """
    An examiner-supplied pairing and payload alignment.

    Position ``p`` on the alignment axis refers to
    ``left.payload[left_offset + p]`` and
    ``right.payload[right_offset + p]``.  ``length`` optionally limits the
    compared axis; by default it covers every byte either record claims.
    """

    __slots__ = ('left', 'right', 'left_offset', 'right_offset', 'length')

    def __init__(self, left, right, left_offset=0, right_offset=0,
                 length=None):
        if not isinstance(left, CaptureRecord):
            raise TypeError('left must be a CaptureRecord')
        if not isinstance(right, CaptureRecord):
            raise TypeError('right must be a CaptureRecord')
        if left.side != 'left':
            raise ComparisonError("left record must have side 'left'")
        if right.side != 'right':
            raise ComparisonError("right record must have side 'right'")
        if left_offset < 0 or left_offset > len(left.payload):
            raise ComparisonError('left_offset outside the left payload')
        if right_offset < 0 or right_offset > len(right.payload):
            raise ComparisonError('right_offset outside the right payload')
        if length is not None and int(length) < 0:
            raise ComparisonError('length cannot be negative')

        self.left = left
        self.right = right
        self.left_offset = int(left_offset)
        self.right_offset = int(right_offset)
        self.length = None if length is None else int(length)

    def to_dict(self):
        return {
            'left': {
                'source': self.left.source,
                'packet_index': self.left.packet_index,
                'payload_offset': self.left.payload_offset,
                'capture_len': self.left.capture_len,
                'declared_len': self.left.declared_len,
                'alignment_offset': self.left_offset,
            },
            'right': {
                'source': self.right.source,
                'packet_index': self.right.packet_index,
                'payload_offset': self.right.payload_offset,
                'capture_len': self.right.capture_len,
                'declared_len': self.right.declared_len,
                'alignment_offset': self.right_offset,
            },
            'length': self.length,
        }


def _window(record, offset, limit):
    """Return (observed, declared) payload extents past *offset*."""
    observed = max(0, len(record.payload) - offset)
    declared = max(0, record.declared_len - offset)
    if declared < observed:
        declared = observed
    if limit is not None:
        observed = min(observed, limit)
        declared = min(declared, limit)
    return observed, declared


def _state(position, observed, declared):
    if position < observed:
        return _OBSERVED
    if position < declared:
        return _MISSING
    return _ABSENT


def _evidence(record, alignment_offset, start, end, state):
    length = end - start
    absolute = record.payload_offset + alignment_offset + start
    if state == _OBSERVED:
        relative = alignment_offset + start
        return Evidence(record.side, record.source, record.packet_index,
                        absolute,
                        data=record.payload[relative:relative + length])
    if state == _MISSING:
        return Evidence(record.side, record.source, record.packet_index,
                        absolute, missing=True, length=length)
    return None


def compare_pair(alignment):
    """Compare one explicit :class:`Alignment` and return a pair report."""
    if not isinstance(alignment, Alignment):
        raise TypeError('alignment must be an Alignment')

    left_observed, left_declared = _window(
        alignment.left, alignment.left_offset, alignment.length)
    right_observed, right_declared = _window(
        alignment.right, alignment.right_offset, alignment.length)
    axis_end = max(left_observed, left_declared,
                   right_observed, right_declared)

    left_payload = alignment.left.payload
    right_payload = alignment.right.payload

    runs = []
    current = None
    for position in range(axis_end):
        left_state = _state(position, left_observed, left_declared)
        right_state = _state(position, right_observed, right_declared)

        if left_state == _OBSERVED and right_state == _OBSERVED:
            kind = SHARED
            matched = (left_payload[alignment.left_offset + position] ==
                       right_payload[alignment.right_offset + position])
        elif left_state == _OBSERVED or right_state == _OBSERVED:
            # If the other side declares a gap, this is an explicit gap;
            # otherwise the other record simply ended before this position.
            if left_state == _MISSING or right_state == _MISSING:
                kind = MISSING
            else:
                kind = ONLY_ONE_SIDE
            matched = None
        elif left_state == _MISSING or right_state == _MISSING:
            kind = MISSING
            matched = None
        else:
            continue

        key = (kind, matched, left_state, right_state)
        if current is not None and current['key'] == key:
            current['end'] = position + 1
        else:
            if current is not None:
                runs.append(current)
            current = {'key': key, 'start': position, 'end': position + 1}
    if current is not None:
        runs.append(current)

    segments = []
    for run in runs:
        kind, matched, left_state, right_state = run['key']
        segments.append(Segment(
            run['start'], run['end'], kind,
            left=_evidence(alignment.left, alignment.left_offset,
                           run['start'], run['end'], left_state),
            right=_evidence(alignment.right, alignment.right_offset,
                            run['start'], run['end'], right_state),
            matched=matched))

    return PairComparison(alignment, segments, axis_end)


class PairComparison(object):
    """Result of comparing one explicitly aligned record pair."""

    def __init__(self, alignment, segments, axis_end):
        self.alignment = alignment
        self.segments = list(segments)
        self.axis_end = int(axis_end)

    def __iter__(self):
        return iter(self.segments)

    def __len__(self):
        return len(self.segments)

    def __getitem__(self, index):
        return self.segments[index]

    @property
    def left(self):
        return self.alignment.left

    @property
    def right(self):
        return self.alignment.right

    def select(self, kind=None, matched=None, side=None):
        """Filter segments by outcome, byte equality or observing side."""
        selected = []
        for segment in self.segments:
            if kind is not None and segment.kind != kind:
                continue
            if matched is not None and segment.matched is not matched:
                continue
            if side is not None and side not in segment.observed_sides:
                continue
            selected.append(segment)
        return selected

    @property
    def shared(self):
        return self.select(kind=SHARED)

    @property
    def matches(self):
        return self.select(kind=SHARED, matched=True)

    @property
    def conflicts(self):
        return self.select(kind=SHARED, matched=False)

    @property
    def only_one_side(self):
        return self.select(kind=ONLY_ONE_SIDE)

    @property
    def missing(self):
        return self.select(kind=MISSING)

    @property
    def observed_by_one_side(self):
        """Segments with bytes on exactly one side, including explicit gaps."""
        return [segment for segment in self.segments
                if len(segment.observed_sides) == 1]

    def summary(self):
        """Byte totals per outcome, suitable for an incident report."""
        totals = {
            'shared': 0,
            'shared_matched': 0,
            'conflict': 0,
            'only_left': 0,
            'only_right': 0,
            'missing_left': 0,
            'missing_right': 0,
            'missing_both': 0,
        }
        for segment in self.segments:
            if segment.kind == SHARED:
                totals['shared'] += segment.length
                if segment.matched:
                    totals['shared_matched'] += segment.length
                else:
                    totals['conflict'] += segment.length
            elif segment.kind == ONLY_ONE_SIDE:
                if 'left' in segment.observed_sides:
                    totals['only_left'] += segment.length
                else:
                    totals['only_right'] += segment.length
            elif segment.kind == MISSING:
                gaps = segment.missing_sides
                if len(gaps) == 2:
                    totals['missing_both'] += segment.length
                elif 'left' in gaps:
                    totals['missing_left'] += segment.length
                elif 'right' in gaps:
                    totals['missing_right'] += segment.length
        return totals

    def to_dict(self):
        return {
            'alignment': self.alignment.to_dict(),
            'axis_end': self.axis_end,
            'summary': self.summary(),
            'segments': [segment.to_dict() for segment in self.segments],
        }

    def __repr__(self):
        return 'PairComparison({0} segments, {1} axis bytes)'.format(
            len(self.segments), self.axis_end)

    def describe(self):
        """Human-readable conclusions for one explicitly paired record."""
        return '\n'.join(segment.describe() for segment in self.segments)


class ComparisonReport(object):
    """Comparison of several explicitly paired records."""

    def __init__(self, pairs):
        self.pairs = list(pairs)
        for pair in self.pairs:
            if not isinstance(pair, PairComparison):
                raise TypeError('pairs must contain PairComparison objects')

    def __iter__(self):
        return iter(self.pairs)

    def __len__(self):
        return len(self.pairs)

    def __getitem__(self, index):
        return self.pairs[index]

    @property
    def segments(self):
        result = []
        for pair in self.pairs:
            result.extend(pair.segments)
        return result

    def select(self, kind=None, matched=None, side=None):
        result = []
        for pair in self.pairs:
            result.extend(pair.select(kind=kind, matched=matched, side=side))
        return result

    @property
    def shared(self):
        return self.select(kind=SHARED)

    @property
    def matches(self):
        return self.select(kind=SHARED, matched=True)

    @property
    def conflicts(self):
        return self.select(kind=SHARED, matched=False)

    @property
    def only_one_side(self):
        return self.select(kind=ONLY_ONE_SIDE)

    @property
    def missing(self):
        return self.select(kind=MISSING)

    @property
    def observed_by_one_side(self):
        """Segments with bytes on exactly one side, including explicit gaps."""
        result = []
        for pair in self.pairs:
            result.extend(pair.observed_by_one_side)
        return result

    def summary(self):
        totals = {}
        for pair in self.pairs:
            for key, value in pair.summary().items():
                totals[key] = totals.get(key, 0) + value
        return totals

    def to_dict(self):
        return {
            'summary': self.summary(),
            'pairs': [pair.to_dict() for pair in self.pairs],
        }

    def __repr__(self):
        return 'ComparisonReport({0} pairs, {1} segments)'.format(
            len(self.pairs), len(self.segments))

    def describe(self):
        """Human-readable conclusions for every explicitly paired record."""
        blocks = []
        for index, pair in enumerate(self.pairs):
            blocks.append('pair {0}: left={1} right={2}'.format(
                index, pair.left.locator, pair.right.locator))
            blocks.append(pair.describe())
        return '\n'.join(blocks)


def compare(left, right, left_offset=0, right_offset=0, length=None):
    """Compare two records at an explicit payload alignment."""
    return compare_pair(Alignment(left, right, left_offset, right_offset,
                                  length))


def compare_pairs(alignments):
    """Compare several explicit :class:`Alignment` objects."""
    pairs = [compare_pair(alignment) for alignment in alignments]
    return ComparisonReport(pairs)


def compare_payloads(left_payload, right_payload, left_offset=0,
                     right_offset=0, left_declared_len=None,
                     right_declared_len=None, length=None,
                     left_source='left', right_source='right',
                     left_packet_index=0, right_packet_index=0):
    """
    Compare two raw payload windows without a pcap savefile.

    ``*_declared_len`` lets the caller express explicit capture truncation;
    leave it as ``None`` when the payload window is all the record claims.
    """
    left = CaptureRecord('left', left_source, left_packet_index, left_payload,
                         declared_len=left_declared_len)
    right = CaptureRecord('right', right_source, right_packet_index,
                          right_payload, declared_len=right_declared_len)
    return compare(left, right, left_offset=left_offset,
                   right_offset=right_offset, length=length)


def _normalise_pair(spec):
    if isinstance(spec, dict):
        return spec
    if isinstance(spec, (tuple, list)):
        if len(spec) == 2:
            return {'left_index': spec[0], 'right_index': spec[1]}
        if len(spec) in (4, 5):
            result = {
                'left_index': spec[0],
                'right_index': spec[1],
                'left_offset': spec[2],
                'right_offset': spec[3],
            }
            if len(spec) == 5:
                result['length'] = spec[4]
            return result
    raise ComparisonError(
        'pair spec must be a dict or a 2/4/5-tuple')


def compare_savefiles(left, right, pairs, left_source='left',
                      right_source='right'):
    """
    Compare records from two loaded savefiles using explicit pair specs.

    ``pairs`` is an iterable of dicts or tuples.  A dict accepts
    ``left_index``, ``right_index``, ``left_offset``, ``right_offset``,
    ``length``, ``left_payload_offset``, ``right_payload_offset``,
    ``left_payload_len`` and ``right_payload_len``.  Tuples may be
    ``(left_index, right_index)`` or
    ``(left_index, right_index, left_offset, right_offset[, length])``.

    No pairing or offset is inferred: every entry is used exactly as given.
    Both savefiles must be loaded eagerly and without layer decoding
    (``savefile.load_savefile(..., layers=0)``).
    """
    if isinstance(pairs, dict):
        pairs = sorted(pairs.items())
    elif (isinstance(pairs, (tuple, list)) and pairs and
          not isinstance(pairs[0], (dict, tuple, list))):
        pairs = [pairs]

    comparisons = []
    for spec in pairs:
        spec = _normalise_pair(spec)
        try:
            left_index = int(spec['left_index'])
            right_index = int(spec['right_index'])
        except KeyError:
            raise ComparisonError('pair spec requires left_index and '
                                  'right_index')

        left_packet = left.packets[left_index]
        right_packet = right.packets[right_index]
        left_record = CaptureRecord.from_packet(
            'left', left_source, left_index, left_packet,
            payload_offset=spec.get('left_payload_offset', 0),
            payload_len=spec.get('left_payload_len'))
        right_record = CaptureRecord.from_packet(
            'right', right_source, right_index, right_packet,
            payload_offset=spec.get('right_payload_offset', 0),
            payload_len=spec.get('right_payload_len'))
        comparisons.append(compare(
            left_record, right_record,
            left_offset=spec.get('left_offset', 0),
            right_offset=spec.get('right_offset', 0),
            length=spec.get('length')))

    return ComparisonReport(comparisons)
