# pcapfile.index.py
"""
Streaming, read-only packet indexes for libpcap savefiles.

The index reads the savefile once, in bounded chunks, and retains only the
per-record header information, byte offsets, reason codes and SHA-256 digests.
It never keeps packet payloads in memory.  A record can subsequently be
re-opened at the recorded offset and checked against both its own digest and
the digest of the whole source file.
"""

import hashlib
import os
import struct
from collections import namedtuple

import pcapfile.linklayer as linklayer
from pcapfile import SourceChangedError, EvidenceMismatchError

# Exception aliases are also available from this module so an index-only
# import does not force callers to know which module defines them.
SourceChanged = SourceChangedError
SourceMismatchError = SourceChangedError
StaleIndexError = SourceChangedError
StaleSourceError = SourceChangedError
EvidenceMismatch = EvidenceMismatchError


_SAVEFILE_HEADER_SIZE = 24
_RECORD_HEADER_SIZE = 16
_READ_CHUNK = 64 * 1024


# Public reason/status values.  A record's ``reason`` explains why it did or
# did not enter the usable set of a sample.
STATUS_OK = 'ok'
STATUS_FILTERED = 'filtered'
STATUS_UNKNOWN_LINKTYPE = 'unknown_link_type'
STATUS_TRUNCATED = 'truncated'

REASON_OK = STATUS_OK
REASON_FILTERED = STATUS_FILTERED
REASON_SKIPPED = STATUS_FILTERED
REASON_UNKNOWN_LINKTYPE = STATUS_UNKNOWN_LINKTYPE
REASON_UNKNOWN_LINK_TYPE = STATUS_UNKNOWN_LINKTYPE
REASON_TRUNCATED = STATUS_TRUNCATED
REASON_INCOMPLETE = STATUS_TRUNCATED

OK = STATUS_OK
FILTERED = STATUS_FILTERED
SKIPPED = STATUS_FILTERED
UNKNOWN_LINKTYPE = STATUS_UNKNOWN_LINKTYPE
UNKNOWN_LINK_TYPE = STATUS_UNKNOWN_LINKTYPE
TRUNCATED = STATUS_TRUNCATED
INCOMPLETE = STATUS_TRUNCATED


class Status(object):
    """Namespaced aliases for the four record status values."""

    OK = STATUS_OK
    FILTERED = STATUS_FILTERED
    SKIPPED = STATUS_FILTERED
    UNKNOWN_LINKTYPE = STATUS_UNKNOWN_LINKTYPE
    UNKNOWN_LINK_TYPE = STATUS_UNKNOWN_LINKTYPE
    TRUNCATED = STATUS_TRUNCATED
    INCOMPLETE = STATUS_TRUNCATED


Reason = Status


class IndexHeader(namedtuple(
        'IndexHeader',
        'byteorder magic major minor tz_off ts_acc snaplen ll_type '
        'link_type link_type_name link_type_known has_decoder '
        'ns_resolution')):
    """Immutable summary of a savefile header."""

    __slots__ = ()

    def as_dict(self):
        return dict(self._asdict())

    @property
    def link_type_short(self):
        return self.link_type

    @property
    def link_type_full(self):
        return self.link_type_name


class RecordHeader(namedtuple('RecordHeader',
                              'timestamp timestamp_us capture_len packet_len')):
    """Immutable summary of one per-packet savefile header."""

    __slots__ = ()

    def as_dict(self):
        return dict(self._asdict())


class IndexEntry(namedtuple(
        'IndexEntry',
        'position offset body_offset timestamp timestamp_us capture_len '
        'packet_len link_type link_type_name reason detail available_len '
        'complete header_sha256 body_sha256 record_sha256 kind')):
    """A header-only index entry for a single capture record.

    ``offset`` is the absolute byte offset of the 16-byte record header in
    the source.  ``record_sha256`` covers the record header and every byte of
    the captured body that was present; it does not imply that the body is
    retained in the index.  For a truncated record, ``available_len`` is less
    than ``capture_len`` and ``complete`` is false.

    The namedtuple itself is immutable, so the index cannot be altered by
    changing an entry.
    """

    __slots__ = ()

    @property
    def status(self):
        return self.reason

    @property
    def skip_reason(self):
        return self.reason

    @property
    def why(self):
        return self.reason

    @property
    def reason_code(self):
        return self.reason

    @property
    def status_code(self):
        return self.reason

    @property
    def ok(self):
        return self.reason == STATUS_OK

    @property
    def skipped(self):
        return self.reason != STATUS_OK

    @property
    def filtered(self):
        return self.reason == STATUS_FILTERED

    @property
    def unknown_linktype(self):
        return self.reason == STATUS_UNKNOWN_LINKTYPE

    @property
    def unknown_link_type(self):
        return self.unknown_linktype

    @property
    def truncated(self):
        return self.reason == STATUS_TRUNCATED

    @property
    def incomplete(self):
        return self.truncated

    @property
    def body_len(self):
        return self.available_len

    @property
    def timestamp_ms(self):
        if self.timestamp_us is None:
            return None
        return self.timestamp_us / 1000

    @property
    def ll_type(self):
        return self.link_type

    @property
    def link_type_short(self):
        return linklayer.slookup(self.link_type)

    @property
    def link_type_full(self):
        return self.link_type_name

    @property
    def missing_len(self):
        if self.capture_len is None:
            return None
        return max(0, self.capture_len - self.available_len)

    @property
    def header_offset(self):
        return self.offset

    @property
    def file_offset(self):
        return self.offset

    @property
    def digest(self):
        return self.record_sha256

    @property
    def record_digest(self):
        return self.record_sha256

    @property
    def body_digest(self):
        return self.body_sha256

    @property
    def packet_sha256(self):
        return self.body_sha256

    @property
    def header_digest(self):
        return self.header_sha256

    @property
    def credentials(self):
        """Evidence needed to re-open and verify this exact record."""
        return {'position': self.position, 'offset': self.offset,
                'header_sha256': self.header_sha256,
                'record_sha256': self.record_sha256,
                'reason': self.reason}

    @property
    def evidence(self):
        return self.credentials

    @property
    def receipt(self):
        return self.credentials

    @property
    def proof(self):
        return self.credentials

    def as_dict(self):
        data = dict(self._asdict())
        data['status'] = self.reason
        data['body_offset'] = self.body_offset
        data['header_offset'] = self.offset
        data['missing_len'] = self.missing_len
        return data


class ReopenedRecord(namedtuple(
        'ReopenedRecord',
        'entry header data source_sha256 digest position offset')):
    """A record read back from the source by its indexed position."""

    __slots__ = ()

    def raw(self):
        return self.data

    def bytes(self):
        return self.data

    @property
    def packet(self):
        return self.data

    @property
    def payload(self):
        return self.data

    @property
    def raw_data(self):
        return self.data

    @property
    def record_sha256(self):
        return self.digest

    @property
    def body_sha256(self):
        return hashlib.sha256(self.data).hexdigest()

    @property
    def body_digest(self):
        return self.body_sha256

    @property
    def evidence(self):
        return self.data

    @property
    def reason(self):
        return self.entry.reason

    @property
    def status(self):
        return self.entry.reason

    @property
    def timestamp(self):
        return self.entry.timestamp

    @property
    def timestamp_us(self):
        return self.entry.timestamp_us

    @property
    def timestamp_ms(self):
        return self.entry.timestamp_ms

    @property
    def capture_len(self):
        return self.entry.capture_len

    @property
    def packet_len(self):
        return self.entry.packet_len

    @property
    def complete(self):
        return self.entry.complete

    def as_dict(self):
        return {'position': self.position, 'offset': self.offset,
                'reason': self.reason, 'timestamp': self.timestamp,
                'timestamp_us': self.timestamp_us,
                'capture_len': self.capture_len,
                'packet_len': self.packet_len,
                'complete': self.complete,
                'source_sha256': self.source_sha256,
                'body_sha256': self.body_sha256,
                'record_sha256': self.digest}


def _is_path(source):
    if isinstance(source, (str, bytes)):
        return True
    pathlike = getattr(os, 'PathLike', None)
    return pathlike is not None and isinstance(source, pathlike)


def _open_source(source):
    """Return (file object, should_close, display name)."""
    if _is_path(source):
        path = os.fspath(source) if hasattr(os, 'fspath') else source
        return open(path, 'rb'), True, path
    if not hasattr(source, 'read'):
        raise TypeError('source must be a path or a binary file object')
    return source, False, getattr(source, 'name', '<file object>')


def _source_identity(source):
    """Hash the complete source without retaining its contents."""
    handle, should_close, _name = _open_source(source)
    original = None
    try:
        try:
            original = handle.tell()
        except (AttributeError, OSError, IOError):
            original = None
        handle.seek(0)
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = handle.read(_READ_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        return size, digest.hexdigest()
    finally:
        if original is not None:
            try:
                handle.seek(original)
            except (AttributeError, OSError, IOError):
                pass
        if should_close:
            handle.close()


def _unpack_record_header(raw, byteorder):
    if byteorder == 'big':
        return RecordHeader(*struct.unpack('>IIII', raw))
    return RecordHeader(*struct.unpack('<IIII', raw))


def _resolve_filter(filter_fn, predicate, accept, select, selector, keep):
    candidates = [fn for fn in (filter_fn, predicate, accept, select, selector,
                              keep)
                  if fn is not None]
    if len(candidates) > 1:
        raise TypeError('pass only one filter/predicate/accept/select/'
                        'selector/keep')
    if candidates and not callable(candidates[0]):
        raise TypeError('filter must be callable')
    return candidates[0] if candidates else None


def _scan(source, filter_fn):
    handle, should_close, source_name = _open_source(source)
    original = None
    try:
        try:
            original = handle.tell()
        except (AttributeError, OSError, IOError):
            original = None

        handle.seek(0)
        raw_savefile_header = handle.read(_SAVEFILE_HEADER_SIZE)
        source_size = len(raw_savefile_header)
        if len(raw_savefile_header) != _SAVEFILE_HEADER_SIZE:
            from pcapfile import InvalidHeader
            raise InvalidHeader('savefile header incomplete: %d of 24 bytes'
                                % source_size)

        full_digest = hashlib.sha256()
        full_digest.update(raw_savefile_header)

        # Reuse the established header reader/validator.  It reads exactly the
        # 24-byte header and leaves the handle at the first record header.
        from pcapfile.savefile import _load_savefile_header
        handle.seek(0)
        savefile_header = _load_savefile_header(handle)
        if savefile_header.byteorder == b'big':
            byteorder = 'big'
        else:
            byteorder = 'little'

        ll_type = savefile_header.ll_type
        link_type_name = linklayer.lookup(ll_type)
        link_type_short = linklayer.slookup(ll_type)
        has_decoder = linklayer.clookup(ll_type) is not None
        link_type_known = link_type_name is not None
        index_header = IndexHeader(
            byteorder=byteorder, magic=savefile_header.magic,
            major=savefile_header.major, minor=savefile_header.minor,
            tz_off=savefile_header.tz_off, ts_acc=savefile_header.ts_acc,
            snaplen=savefile_header.snaplen, ll_type=ll_type,
            link_type=link_type_short, link_type_name=link_type_name,
            link_type_known=link_type_known, has_decoder=has_decoder,
            ns_resolution=bool(savefile_header.ns_resolution))

        entries = []
        offset = _SAVEFILE_HEADER_SIZE
        position = 0

        while True:
            raw_record_header = handle.read(_RECORD_HEADER_SIZE)
            source_size += len(raw_record_header)
            if not raw_record_header:
                break
            full_digest.update(raw_record_header)
            record_digest = hashlib.sha256(raw_record_header)

            if len(raw_record_header) != _RECORD_HEADER_SIZE:
                entries.append(IndexEntry(
                    position=position, offset=offset,
                    body_offset=offset + _RECORD_HEADER_SIZE,
                    timestamp=None, timestamp_us=None, capture_len=None,
                    packet_len=None, link_type=ll_type,
                    link_type_name=link_type_name,
                    reason=STATUS_TRUNCATED,
                    detail='record header incomplete: %d of 16 bytes available'
                    % len(raw_record_header),
                    available_len=len(raw_record_header), complete=False,
                    header_sha256=hashlib.sha256(raw_record_header).hexdigest(),
                    body_sha256=None,
                    record_sha256=record_digest.hexdigest(),
                    kind='record_header'))
                break

            record_header = _unpack_record_header(raw_record_header, byteorder)
            capture_len = record_header.capture_len
            remaining = capture_len
            body_read = 0
            body_digest = hashlib.sha256()
            while remaining > 0:
                chunk = handle.read(min(remaining, _READ_CHUNK))
                if not chunk:
                    break
                source_size += len(chunk)
                full_digest.update(chunk)
                record_digest.update(chunk)
                body_digest.update(chunk)
                body_read += len(chunk)
                remaining -= len(chunk)

            complete = body_read == capture_len
            if not complete:
                reason = STATUS_TRUNCATED
                detail = ('captured record body incomplete: %d of %d bytes '
                          'available' % (body_read, capture_len))
            elif not link_type_known or not has_decoder:
                reason = STATUS_UNKNOWN_LINKTYPE
                if link_type_known:
                    detail = 'link type %r has no packet decoder' % (ll_type,)
                else:
                    detail = 'no known link type for ll_type %r' % (ll_type,)
            else:
                reason = STATUS_OK
                detail = 'record indexed'

            entry = IndexEntry(
                position=position, offset=offset,
                body_offset=offset + _RECORD_HEADER_SIZE,
                timestamp=record_header.timestamp,
                timestamp_us=record_header.timestamp_us,
                capture_len=capture_len, packet_len=record_header.packet_len,
                link_type=ll_type, link_type_name=link_type_name,
                reason=reason, detail=detail, available_len=body_read,
                complete=complete,
                header_sha256=hashlib.sha256(raw_record_header).hexdigest(),
                body_sha256=body_digest.hexdigest(),
                record_sha256=record_digest.hexdigest(), kind='record')

            if reason == STATUS_OK and filter_fn is not None:
                if not filter_fn(entry):
                    entry = entry._replace(
                        reason=STATUS_FILTERED,
                        detail='record excluded by ordinary filter')

            entries.append(entry)
            offset += _RECORD_HEADER_SIZE + capture_len
            position += 1
            if not complete:
                break

        return {'header': index_header, 'entries': tuple(entries),
                'source_size': source_size,
                'source_sha256': full_digest.hexdigest(),
                'source_name': source_name}
    finally:
        if original is not None:
            try:
                handle.seek(original)
            except (AttributeError, OSError, IOError):
                pass
        if should_close:
            handle.close()


class PacketIndex(object):
    """Immutable, header-only index over a pcap savefile.

    ``PacketIndex(source)`` scans the file once.  The resulting index contains
    :class:`IndexEntry` objects with offsets, header fields, reason codes and
    digests, but no packet bodies.  ``reopen(source, position)`` reads a record
    back by its position in the report (negative positions also work) and
    verifies the source fingerprint and record digest before returning it.
    """

    __slots__ = ('_header', '_records', '_source_size', '_source_sha256',
                 '_source_name', '_filter')

    def __init__(self, source, filter=None, predicate=None, accept=None,
                 select=None, selector=None, keep=None):
        filter_fn = _resolve_filter(filter, predicate, accept, select,
                                    selector, keep)
        state = _scan(source, filter_fn)
        self._header = state['header']
        self._records = state['entries']
        self._source_size = state['source_size']
        self._source_sha256 = state['source_sha256']
        self._source_name = state['source_name']
        self._filter = filter_fn

    @property
    def header(self):
        return self._header

    @property
    def records(self):
        return self._records

    @property
    def entries(self):
        return self._records

    @property
    def packets(self):
        """Header-only records; payload bytes are never retained here."""
        return self._records

    @property
    def rows(self):
        return self._records

    @property
    def packet_count(self):
        return len(self._records)

    @property
    def source_size(self):
        return self._source_size

    @property
    def source_sha256(self):
        return self._source_sha256

    @property
    def source_digest(self):
        return self._source_sha256

    @property
    def fingerprint(self):
        return self._source_sha256

    @property
    def source_fingerprint(self):
        return self._source_sha256

    @property
    def source_hash(self):
        return self._source_sha256

    @property
    def source_name(self):
        return self._source_name

    @property
    def link_type(self):
        return self._header.ll_type

    @property
    def link_type_known(self):
        return self._header.link_type_known

    @property
    def skipped(self):
        return tuple(e for e in self._records if e.skipped)

    @property
    def selected(self):
        return tuple(e for e in self._records if e.ok)

    @property
    def filtered(self):
        return tuple(e for e in self._records if e.filtered)

    @property
    def truncated(self):
        return tuple(e for e in self._records if e.truncated)

    @property
    def unknown_linktype(self):
        return tuple(e for e in self._records
                     if e.reason == STATUS_UNKNOWN_LINKTYPE)

    @property
    def trailing_bytes(self):
        if self._records and self._records[-1].kind == 'record_header':
            return self._records[-1].available_len
        return 0

    @property
    def truncated_tail(self):
        return self.trailing_bytes > 0

    @property
    def complete(self):
        return all(entry.complete for entry in self._records)

    @property
    def reasons(self):
        counts = {STATUS_OK: 0, STATUS_FILTERED: 0,
                  STATUS_UNKNOWN_LINKTYPE: 0, STATUS_TRUNCATED: 0}
        for entry in self._records:
            counts[entry.reason] = counts.get(entry.reason, 0) + 1
        return counts

    @property
    def counts(self):
        return self.reasons

    @property
    def summary(self):
        summary = dict(self.reasons)
        summary.update({'records': len(self._records),
                        'source_size': self._source_size,
                        'source_sha256': self._source_sha256,
                        'link_type': self._header.link_type,
                        'link_type_known': self._header.link_type_known})
        return summary

    def __len__(self):
        return len(self._records)

    def __iter__(self):
        return iter(self._records)

    def __getitem__(self, position):
        return self._records[position]

    def __repr__(self):
        return ('<PacketIndex %s records=%d ok=%d skipped=%d sha256=%s>'
                % (self._source_name, len(self._records),
                   len(self.selected), len(self.skipped),
                   self._source_sha256))

    def entry_at(self, position):
        """Return the entry at a report position (negative is allowed)."""
        if isinstance(position, IndexEntry):
            try:
                return self._records[self._records.index(position)]
            except ValueError:
                raise IndexError('record entry is outside this index')
        if isinstance(position, int):
            try:
                return self._records[position]
            except IndexError:
                # Also accept a byte offset when no ordinal with that value
                # existed; row['position'] remains the primary addressing mode.
                return self.entry_at_offset(position)
        try:
            return self._records[position]
        except (IndexError, TypeError, ValueError):
            raise IndexError('record position %r is outside this index'
                             % (position,))

    def entry_at_offset(self, offset):
        """Return the entry whose record header begins at ``offset``."""
        for entry in self._records:
            if entry.offset == offset:
                return entry
        raise IndexError('no indexed record at byte offset %r' % (offset,))

    def verify_source(self, source=None):
        """Return True when ``source`` is byte-for-byte the indexed file."""
        if source is None:
            source = self._source_name
        try:
            size, digest = _source_identity(source)
        except (OSError, IOError):
            return False
        return size == self._source_size and digest == self._source_sha256

    source_matches = verify_source
    check_source = verify_source

    def source_changed(self, source=None):
        return not self.verify_source(source)

    def _assert_source(self, source=None):
        if source is None:
            source = self._source_name
        size, digest = _source_identity(source)
        if size != self._source_size or digest != self._source_sha256:
            raise SourceChangedError(
                'source capture changed since the index was built: expected '
                'size %d / sha256 %s, got size %d / sha256 %s'
                % (self._source_size, self._source_sha256, size, digest),
                expected_size=self._source_size, actual_size=size,
                expected_sha256=self._source_sha256, actual_sha256=digest)
        return size, digest

    def reopen(self, source=None, position=None, verify=True):
        """Read a record back at its report position and verify the evidence.

        ``source`` may be the same path/file object used to build the index or
        any byte-identical copy.  ``position`` is an index into
        :attr:`records`, an :class:`IndexEntry`, or, for convenience, the
        arguments may be supplied in the opposite order.  A changed source
        raises :class:`pcapfile.SourceChangedError`.
        """
        if source is None:
            source = self._source_name
        if position is None and isinstance(source, int):
            position, source = source, self._source_name
        elif isinstance(source, int) and not isinstance(position, int):
            source, position = position, source
        elif (isinstance(source, IndexEntry) and
              not isinstance(position, (int, IndexEntry))):
            source, position = position, source

        entry = self.entry_at(position)
        actual_sha256 = None
        if verify:
            try:
                _size, actual_sha256 = self._assert_source(source)
            except (OSError, IOError) as exc:
                raise SourceChangedError(
                    'source capture is unavailable: %s' % (exc,),
                    expected_size=self._source_size,
                    expected_sha256=self._source_sha256)

        handle, should_close, _name = _open_source(source)
        original = None
        try:
            try:
                original = handle.tell()
            except (AttributeError, OSError, IOError):
                original = None
            handle.seek(entry.offset)

            if entry.kind == 'record_header':
                raw = handle.read(entry.available_len)
                if len(raw) != entry.available_len:
                    raise EvidenceMismatchError(
                        'partial record header is shorter than indexed evidence')
                digest = hashlib.sha256(raw).hexdigest()
                if digest != entry.record_sha256:
                    raise EvidenceMismatchError(
                        'record digest does not match the index')
                return ReopenedRecord(entry=entry, header=None, data=raw,
                                      source_sha256=actual_sha256,
                                      digest=digest, position=entry.position,
                                      offset=entry.offset)

            raw_header = handle.read(_RECORD_HEADER_SIZE)
            if len(raw_header) != _RECORD_HEADER_SIZE:
                raise EvidenceMismatchError(
                    'record header at offset %d is incomplete' % entry.offset)
            header = _unpack_record_header(raw_header, self._header.byteorder)
            if (header.timestamp != entry.timestamp or
                    header.timestamp_us != entry.timestamp_us or
                    header.capture_len != entry.capture_len or
                    header.packet_len != entry.packet_len):
                raise EvidenceMismatchError(
                    'record header at offset %d does not match the index'
                    % entry.offset)

            data = handle.read(entry.available_len)
            if len(data) != entry.available_len:
                raise EvidenceMismatchError(
                    'record body at offset %d is incomplete' % entry.offset)
            digest = hashlib.sha256(raw_header + data).hexdigest()
            if digest != entry.record_sha256:
                raise EvidenceMismatchError(
                    'record digest at offset %d does not match the index'
                    % entry.offset)
            return ReopenedRecord(entry=entry, header=header, data=data,
                                  source_sha256=actual_sha256,
                                  digest=digest, position=entry.position,
                                  offset=entry.offset)
        finally:
            if original is not None:
                try:
                    handle.seek(original)
                except (AttributeError, OSError, IOError):
                    pass
            if should_close:
                handle.close()

    reopen_record = reopen
    read_record = reopen
    read = reopen
    open_record = reopen
    reopen_position = reopen
    read_at = reopen
    evidence_at = reopen

    def reopen_at_offset(self, source, offset, verify=True):
        return self.reopen(source, self.entry_at_offset(offset), verify=verify)

    def report(self):
        """Return the report as a list of plain dictionaries."""
        return [entry.as_dict() for entry in self._records]

    def as_dict(self):
        return {'header': self._header.as_dict(),
                'source_size': self._source_size,
                'source_sha256': self._source_sha256,
                'reasons': self.reasons,
                'records': self.report()}

    to_dict = as_dict


def build_index(source, filter=None, predicate=None, accept=None, select=None,
                selector=None, keep=None):
    """Build and return a :class:`PacketIndex` for a pcap source."""
    return PacketIndex(source, filter=filter, predicate=predicate,
                       accept=accept, select=select, selector=selector,
                       keep=keep)


index_savefile = build_index
load_index = build_index
PcapIndex = PacketIndex
PcapFileIndex = PacketIndex
pcap_index = PacketIndex
pcapfile_index = PacketIndex
create_index = build_index
index_pcap = build_index
scan_index = build_index
