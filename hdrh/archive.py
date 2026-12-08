'''
Time-anchored archive index for histogram logs split into shards.

Each shard is an HdrHistogram log (see :mod:`hdrh.log`) whose interval lines
carry timestamps relative to that shard's own reference point. Two shards may
use different reference points, so identical relative seconds do not imply the
same absolute moment. This module rebuilds absolute timestamps from the
trusted ``#[StartTime: ...]`` header, indexes every interval once, and keeps
only compact metadata resident (the compressed histoblobs stay on disk).

Intervals whose absolute time cannot be established are quarantined as
"pending verification" samples and never take part in a risk-window ruling.

The resident index stores one packed 64-byte record per interval: a query only
opens shards that actually overlap the requested range, so each shard is
scanned at most once per query.
'''
from __future__ import division

from bisect import bisect_left
import builtins
from collections import namedtuple
import os
import re
import struct

from hdrh.histogram import HdrHistogram

WINDOW_SECONDS = 20.0

# "#[StartTime: 1441812279.474 (seconds since epoch), ...]"
_RE_START_TIME = re.compile(r'#\[StartTime: *([\d\.]*) ')
# "#[BaseTime: 1441812279.474 (seconds since epoch)]"
_RE_BASE_TIME = re.compile(r'#\[BaseTime: *([\d\.]*) ')
_RE_INTERVAL = re.compile(r'([\d\.]*),([\d\.]*),([\d\.]*),(.*)')

# Packed resident record (exactly 64 bytes, standard little-endian):
#   absolute start sec          (float64, 8)
#   absolute end   sec          (float64, 8)
#   shard id                    (uint32,  4)
#   payload start column        (uint32,  4)  -- 0 or 1 for Tag= lines
#   payload byte offset         (uint64,  8)
#   payload byte length         (uint64,  8)
#   tag byte offset / length    (uint32 x2, 8)  -- 0 when untagged
#   total count                 (uint64,  8)
#   max value                   (uint64,  8)
_RECORD_STRUCT = struct.Struct('<ddIIQQIIQQ')
RECORD_SIZE = _RECORD_STRUCT.size
assert RECORD_SIZE == 64


ShardInfo = namedtuple('ShardInfo',
                       ['shard_id', 'path', 'anchor_sec', 'anchored',
                        'anchored_count', 'pending_count'])
# anchor_sec is the offset added to each logged interval timestamp to obtain
# absolute epoch seconds: the explicit BaseTime when present, otherwise the
# StartTime for relative logs or 0.0 for logs already stamped in epoch time.

WindowStats = namedtuple('WindowStats',
                         ['window_start', 'window_end', 'sample_count',
                          'total_count', 'percentiles', 'empty'])


class ArchiveIndex(object):
    '''Resident index over a collection of time-anchored histogram shards.'''

    def __init__(self, window_seconds=WINDOW_SECONDS):
        self.window_seconds = float(window_seconds)
        # shard_id -> ShardInfo
        self.shards = {}
        # packed 64-byte records, kept sorted on absolute start time
        self._records = bytearray()
        # parallel absolute-start array used for binary search pruning
        self._starts = []
        # packed records for intervals whose time anchor is missing
        self._pending = bytearray()
        self._shard_paths = {}
        self._built = False

    # ------------------------------------------------------------------ build
    def add_shard(self, path):
        '''Parse one shard exactly once and merge its anchored intervals.

        Returns the assigned shard id. Re-adding the same path is a no-op that
        returns the existing shard id.
        '''
        path = os.path.abspath(path)
        if path in self._shard_paths:
            return self._shard_paths[path]
        shard_id = len(self._shard_paths)
        self._shard_paths[path] = shard_id

        start_time = None
        base_time = None
        anchor_sec = 0.0
        anchored = False
        anchored_count = 0
        pending_count = 0
        new_records = []

        with builtins.open(path, 'rb') as handle:
            while True:
                line_offset = handle.tell()
                line = handle.readline()
                if not line:
                    break
                if line.startswith(b'#'):
                    match = _RE_START_TIME.match(line.decode('utf-8'))
                    if match:
                        start_time = float(match.group(1))
                        continue
                    match = _RE_BASE_TIME.match(line.decode('utf-8'))
                    if match:
                        base_time = float(match.group(1))
                    continue
                tag = b''
                payload_column = 0
                comma = 0
                body = line
                if line.startswith(b'Tag='):
                    comma = line.find(b',')
                    tag = line[4:comma]
                    payload_column = 1
                    body = line[comma + 1:]
                match = _RE_INTERVAL.match(body.decode('utf-8'))
                if not match:
                    # legend or other non-data line
                    continue

                rel_start = float(match.group(1))
                length = float(match.group(2))
                payload = match.group(4).rstrip('\r\n').encode('ascii')
                if start_time is None:
                    # No explicit StartTime header: no trusted common
                    # reference exists, so every interval stays pending.
                    anchored = False
                    anchor_sec = 0.0
                else:
                    anchored = True
                    if base_time is None:
                        # Same convention as HistogramLogReader: interval
                        # timestamps a year older than StartTime are relative
                        # to that StartTime, otherwise they are already epoch
                        # seconds and need no shift.
                        if rel_start < start_time - 365 * 24 * 3600.0:
                            base_time = start_time
                        else:
                            base_time = 0.0
                    # An explicit BaseTime, or the deduced shift above, is the
                    # only offset added to the interval's logged timestamp.
                    anchor_sec = base_time
                payload_offset = line_offset + match.start(4) + (
                    comma + 1 if payload_column else 0)
                payload_length = len(payload)

                histogram = HdrHistogram.decode(payload.decode('ascii'))
                total = histogram.get_total_count()
                max_value = histogram.get_max_value()

                if tag:
                    tag_offset = line_offset + 4
                    tag_len = len(tag)
                else:
                    tag_offset = 0
                    tag_len = 0

                record = _RECORD_STRUCT.pack(
                    anchor_sec + rel_start,
                    anchor_sec + rel_start + length,
                    shard_id,
                    payload_column,
                    payload_offset,
                    payload_length,
                    tag_offset,
                    tag_len,
                    total,
                    max_value)

                if anchored:
                    new_records.append(record)
                    anchored_count += 1
                else:
                    self._pending.extend(record)
                    pending_count += 1

        self.shards[shard_id] = ShardInfo(
            shard_id, path, anchor_sec, anchored,
            anchored_count, pending_count)

        if new_records:
            self._records.extend(b''.join(new_records))
            self._built = False
        return shard_id

    def build(self):
        '''Sort the resident index on absolute start time.'''
        record_count = len(self._records) // RECORD_SIZE
        packed = bytes(self._records)
        ordered = sorted(
            (packed[i * RECORD_SIZE:(i + 1) * RECORD_SIZE]
             for i in range(record_count)),
            key=lambda rec: _RECORD_STRUCT.unpack(rec)[0])
        self._records = bytearray(b''.join(ordered))
        self._starts = [
            _RECORD_STRUCT.unpack(
                self._records[i * RECORD_SIZE:(i + 1) * RECORD_SIZE])[0]
            for i in range(record_count)]
        self._built = True

    # ------------------------------------------------------------------ stats
    @property
    def resident_bytes(self):
        '''Bytes held in the resident index (records + start array).'''
        return len(self._records) + len(self._starts) * 8

    @property
    def record_count(self):
        return len(self._records) // RECORD_SIZE

    @property
    def pending(self):
        '''List of packed records lacking a trusted time anchor.'''
        return [self._pending[i:i + RECORD_SIZE]
                for i in range(0, len(self._pending), RECORD_SIZE)]

    @property
    def pending_count(self):
        return len(self._pending) // RECORD_SIZE

    # ---------------------------------------------------------------- helpers
    def _ensure_built(self):
        if not self._built:
            self.build()

    # ----------------------------------------------------------------- query
    def overlapping_records(self, range_start_sec, range_end_sec):
        '''Return packed records starting inside the half-open query range.

        Selection is ``range_start_sec <= interval_start < range_end_sec``:
        an interval starting exactly at the range end belongs to the next
        window. Only shards overlapping the range are opened when the payload
        is later decoded; the index itself is read-only here.
        '''
        self._ensure_built()
        if range_start_sec > range_end_sec:
            raise ValueError('range start must not be greater than end')
        lo = bisect_left(self._starts, range_start_sec)
        hi = bisect_left(self._starts, range_end_sec)
        return [self._records[i * RECORD_SIZE:(i + 1) * RECORD_SIZE]
                for i in range(lo, hi)]

    def query_histograms(self, range_start_sec, range_end_sec):
        '''Decode and return anchored interval histograms overlapping a range.

        Each overlapping shard file is opened once, in shard-id order, and is
        read with forward seeks. Intervals are returned in absolute-time
        order, then shard order for simultaneous starts.
        '''
        records = self.overlapping_records(range_start_sec, range_end_sec)
        return self._decode_records(records)

    def _decode_records(self, records):
        by_shard = {}
        for order, record in enumerate(records):
            fields = _RECORD_STRUCT.unpack(record)
            by_shard.setdefault(fields[2], []).append((order, fields))

        result = [None] * len(records)
        for shard_id in sorted(by_shard):
            shard = self.shards[shard_id]
            entries = sorted(by_shard[shard_id], key=lambda item: item[1][3])
            with builtins.open(shard.path, 'rb') as handle:
                for order, fields in entries:
                    (_start, _end, _sid, _column, payload_offset,
                     payload_length, tag_offset, tag_len, _total,
                     _max_value) = fields
                    handle.seek(payload_offset)
                    payload = handle.read(payload_length)
                    histogram = HdrHistogram.decode(payload.decode('ascii'))
                    if tag_len:
                        handle.seek(tag_offset)
                        histogram.set_tag(
                            handle.read(tag_len).decode('utf-8'))
                    histogram.set_start_time_stamp(fields[0] * 1000.0)
                    histogram.set_end_time_stamp(fields[1] * 1000.0)
                    result[order] = histogram
        return result

    def query_window(self, window_start_sec, percentiles=(50.0, 90.0, 99.0)):
        '''Aggregate one fixed window ``[start, start + window_seconds)``.

        An empty window borrows nothing from its neighbours: its sample and
        total counts are zero and its percentile values are all ``0``.
        Inclusion is half-open: an interval starting exactly at the window
        start is included; one starting exactly at the window end belongs to
        the next window.
        '''
        window_end = window_start_sec + self.window_seconds
        records = self.overlapping_records(window_start_sec, window_end)

        sample_count = len(records)
        total_count = sum(_RECORD_STRUCT.unpack(rec)[8] for rec in records)
        if not records:
            return WindowStats(
                window_start_sec, window_end, 0, 0,
                {pct: 0 for pct in percentiles}, True)

        histograms = self._decode_records(records)
        accumulated = histograms[0]
        for histogram in histograms[1:]:
            accumulated.add(histogram)
        values = {pct: accumulated.get_value_at_percentile(pct)
                  for pct in percentiles}
        return WindowStats(window_start_sec, window_end, sample_count,
                           total_count, values, False)

    def iter_windows(self, first_window_start_sec, last_window_start_sec=None,
                     percentiles=(50.0, 90.0, 99.0)):
        '''Yield consecutive fixed windows aligned on ``window_seconds``.

        Every window in the span is emitted, including empty ones, so adjacent
        readings can never fill a gap. The iteration stops after the window
        containing the last anchored interval (or ``last_window_start_sec``).
        '''
        self._ensure_built()
        if not self._starts:
            return
        span_end = (last_window_start_sec if last_window_start_sec is not None
                    else self._starts[-1])
        start = first_window_start_sec
        while start <= span_end:
            yield self.query_window(start, percentiles)
            start += self.window_seconds
