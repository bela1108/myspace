"""
Explicit forensic output for OLE2/CFB containers (requires Python 3.7+).

This module answers a question that a plain stream-reading API cannot:
*which streams are actually present in the container, and which bytes of
each stream were actually acquired?*

A naive retrieval tool reports the same 'empty' result for two very
different situations:

- a stream that exists in the directory and is legitimately zero-length
  (AcquisitionStatus.EMPTY), and
- a stream that is declared in the directory but whose data sectors were
  never acquired / are not accessible in the container
  (AcquisitionStatus.NOT_ACQUIRED).

collect() reads only the container metadata that olefile already parses
(header, FAT, MiniFAT and directory) and records, for every directory
entry, the byte ranges of the container that are actually accessible.
It never reads, guesses or pads stream content: bytes that are not
present in the container are reported as not acquired, never fabricated.

Every record and every correlation conclusion is bound to a stable
StreamIdentity and to the Provenance of the acquisition it was observed
in.  The provenance display_name is a mutable external label only: it is
excluded from all equality/hashing, so renaming an exhibit never changes
the forensic state derived from it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum

from .olefile import (
    OleFileIO,
    STGTY_ROOT,
    STGTY_STORAGE,
    STGTY_STREAM,
    ENDOFCHAIN,
    MAXREGSECT,
)

__all__ = [
    'AcquisitionStatus',
    'ByteRange',
    'StreamIdentity',
    'Provenance',
    'StreamRecord',
    'Observation',
    'Conclusion',
    'ForensicReport',
    'collect',
    'correlate',
]


#: human-readable names for the directory entry types we report
_ENTRY_TYPE_NAMES = {
    STGTY_ROOT: 'root',
    STGTY_STORAGE: 'storage',
    STGTY_STREAM: 'stream',
}


class AcquisitionStatus(Enum):
    """Acquisition state of a single directory entry."""
    #: stream data fully accessible in the container
    ACQUIRED = 'acquired'
    #: stream data partially accessible (truncated chain)
    PARTIAL = 'partial'
    #: stream exists in the directory and is legitimately zero-length
    EMPTY = 'empty'
    #: stream declared in the directory but no data bytes were acquired
    NOT_ACQUIRED = 'not_acquired'
    #: not a stream (root/storage): no stream data to acquire
    NOT_APPLICABLE = 'not_applicable'


@dataclass(frozen=True)
class ByteRange:
    """A byte range of the container file that was actually acquired."""
    offset: int
    length: int


@dataclass(frozen=True)
class StreamIdentity:
    """
    Stable identity of a directory entry, independent of any acquisition.

    'sid' is the directory index inside one specific container; the
    correlation key() deliberately excludes it so the same logical
    stream can be matched across different materials.
    """
    path: tuple
    sid: int
    clsid: str
    entry_type: int
    declared_size: int

    def key(self):
        """Correlation key: path, CLSID and entry type (never the sid)."""
        return (self.path, self.clsid, self.entry_type)

    @property
    def type_name(self):
        return _ENTRY_TYPE_NAMES.get(self.entry_type, 'unknown')


@dataclass(frozen=True)
class Provenance:
    """
    Collection provenance of one acquisition (one container).

    'source_id' is the stable identifier of the acquired material (by
    default the SHA-256 of the container bytes).  'display_name',
    'collector' and 'collected_at' are mutable external annotations:
    they are excluded from equality and hashing so that the forensic
    state never follows a display name.
    """
    source_id: str
    display_name: str = field(default='', compare=False)
    collector: str = field(default='', compare=False)
    collected_at: str = field(default='', compare=False)


@dataclass(frozen=True)
class StreamRecord:
    """Forensic state of one directory entry in one acquisition."""
    identity: StreamIdentity
    status: AcquisitionStatus
    declared_size: int
    acquired_size: int
    #: byte ranges of the container actually acquired, never fabricated
    ranges: tuple
    provenance: Provenance


@dataclass(frozen=True)
class Observation:
    """One acquisition's view of a stream, bound to its provenance."""
    source_id: str
    status: AcquisitionStatus
    declared_size: int
    acquired_size: int


@dataclass(frozen=True)
class Conclusion:
    """
    Correlation conclusion for one stream identity across materials.

    Each observation is bound to the source_id of the acquisition it
    came from.  Display names are not part of a conclusion, so renaming
    an exhibit cannot change it.
    """
    identity: StreamIdentity
    observations: tuple

@dataclass(frozen=True)
class ForensicReport:
    """Explicit forensic output for one acquired container."""
    provenance: Provenance
    records: tuple

    def conclusions(self):
        """One conclusion per record, bound to this report's provenance."""
        return tuple(
            Conclusion(
                identity=record.identity,
                observations=(Observation(
                    source_id=self.provenance.source_id,
                    status=record.status,
                    declared_size=record.declared_size,
                    acquired_size=record.acquired_size,
                ),),
            )
            for record in self.records
        )

    def to_dict(self):
        return {
            'provenance': {
                'source_id': self.provenance.source_id,
                'display_name': self.provenance.display_name,
                'collector': self.provenance.collector,
                'collected_at': self.provenance.collected_at,
            },
            'records': [
                {
                    'path': '/'.join(str(part) for part in r.identity.path),
                    'sid': r.identity.sid,
                    'clsid': r.identity.clsid,
                    'entry_type': r.identity.type_name,
                    'status': r.status.value,
                    'declared_size': r.declared_size,
                    'acquired_size': r.acquired_size,
                    'ranges': [
                        {'offset': br.offset, 'length': br.length}
                        for br in r.ranges
                    ],
                }
                for r in self.records
            ],
        }

    def render(self):
        """Explicit human-readable forensic output."""
        lines = [
            'olefile forensic report',
            '  provenance.source_id   : %s' % self.provenance.source_id,
            '  provenance.display_name: %s' % (self.provenance.display_name or '-'),
            '  provenance.collector   : %s' % (self.provenance.collector or '-'),
            '  provenance.collected_at: %s' % (self.provenance.collected_at or '-'),
            '  directory entries: %d' % len(self.records),
        ]
        for record in self.records:
            path = '/' + '/'.join(str(part) for part in record.identity.path)
            if record.ranges:
                ranges = ' '.join(
                    '%d+%d' % (br.offset, br.length) for br in record.ranges)
            else:
                ranges = 'none'
            lines.append(
                '  [sid=%d] %s (%s) status=%s declared=%d acquired=%d ranges=%s'
                % (record.identity.sid, path, record.identity.type_name,
                   record.status.value, record.declared_size,
                   record.acquired_size, ranges))
        return chr(10).join(lines)


def _hash_container(source, ole):
    """Return the SHA-256 hex digest of the container bytes, or None."""
    data = None
    if isinstance(source, bytes):
        data = source
    elif isinstance(source, str):
        with open(source, 'rb') as fp:
            data = fp.read()
    elif ole.fp is not None:
        try:
            pos = ole.fp.tell()
            ole.fp.seek(0)
            data = ole.fp.read()
            ole.fp.seek(pos)
        except (OSError, IOError, AttributeError):
            data = None
    if data is None:
        return None
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _fat_chain(fat, start):
    """
    Follow a FAT/MiniFAT chain from 'start' without reading any stream
    content.  Stops at ENDOFCHAIN, at the first invalid entry, or at a
    loop.  Returns the list of sector indices declared by the chain.
    """
    chain = []
    visited = set()
    sect = start
    while sect != ENDOFCHAIN:
        if sect in visited or sect > MAXREGSECT or sect >= len(fat):
            break
        visited.add(sect)
        chain.append(sect)
        sect = fat[sect]
    return chain


def _sector_accessible(sect, sectorsize, filesize):
    """True if the whole sector lies inside the acquired container."""
    return (sect + 2) * sectorsize <= filesize


def _ranges_from_units(units):
    """
    Build merged ByteRanges from an ordered list of (offset, length)
    units.  Only adjacent units are merged.
    """
    ranges = []
    for offset, length in units:
        if ranges and offset == ranges[-1].offset + ranges[-1].length:
            prev = ranges[-1]
            ranges[-1] = ByteRange(prev.offset, prev.length + length)
        else:
            ranges.append(ByteRange(offset, length))
    return tuple(ranges)


def _stream_access(ole, entry):
    """
    Compute (acquired_size, ranges) for a stream entry using only the
    FAT/MiniFAT metadata.  No stream content is read; bytes whose sectors
    are missing from the container are reported as not acquired.
    """
    sectorsize = ole.sectorsize
    filesize = ole._filesize
    if entry.is_minifat:
        return _stream_access_minifat(ole, entry)
    chain = _fat_chain(ole.fat, entry.isectStart)
    units = []
    remaining = entry.size
    for sect in chain:
        if remaining <= 0:
            break
        if not _sector_accessible(sect, sectorsize, filesize):
            break
        units.append(((sect + 1) * sectorsize, min(sectorsize, remaining)))
        remaining -= sectorsize
    acquired = sum(length for _, length in units)
    return acquired, _ranges_from_units(units)


def _stream_access_minifat(ole, entry):
    """MiniFAT variant of _stream_access."""
    sectorsize = ole.sectorsize
    minisectorsize = ole.minisectorsize
    filesize = ole._filesize
    if ole.minifat is None:
        ole.loadminifat()
    minifat = ole.minifat
    # the mini stream itself lives in regular FAT sectors of the root entry
    root = ole.root
    container_sectors = []
    if root is not None and root.size > 0:
        for sect in _fat_chain(ole.fat, root.isectStart):
            if not _sector_accessible(sect, sectorsize, filesize):
                break
            container_sectors.append(sect)
    per_sector = sectorsize // minisectorsize
    chain = _fat_chain(minifat, entry.isectStart)
    units = []
    remaining = entry.size
    for mini_sect in chain:
        if remaining <= 0:
            break
        container_index = mini_sect // per_sector
        if container_index >= len(container_sectors):
            break
        offset = ((container_sectors[container_index] + 1) * sectorsize
                  + (mini_sect % per_sector) * minisectorsize)
        units.append((offset, min(minisectorsize, remaining)))
        remaining -= minisectorsize
    acquired = sum(length for _, length in units)
    return acquired, _ranges_from_units(units)

def _record_for_entry(ole, entry, path, provenance):
    identity = StreamIdentity(
        path=path,
        sid=entry.sid,
        clsid=entry.clsid,
        entry_type=entry.entry_type,
        declared_size=entry.size,
    )
    if entry.entry_type != STGTY_STREAM:
        return StreamRecord(
            identity=identity,
            status=AcquisitionStatus.NOT_APPLICABLE,
            declared_size=entry.size,
            acquired_size=0,
            ranges=(),
            provenance=provenance,
        )
    if entry.size == 0:
        # the stream exists and is legitimately empty: nothing to acquire
        return StreamRecord(
            identity=identity,
            status=AcquisitionStatus.EMPTY,
            declared_size=0,
            acquired_size=0,
            ranges=(),
            provenance=provenance,
        )
    acquired, ranges = _stream_access(ole, entry)
    if acquired >= entry.size:
        status = AcquisitionStatus.ACQUIRED
    elif acquired == 0:
        status = AcquisitionStatus.NOT_ACQUIRED
    else:
        status = AcquisitionStatus.PARTIAL
    return StreamRecord(
        identity=identity,
        status=status,
        declared_size=entry.size,
        acquired_size=acquired,
        ranges=ranges,
        provenance=provenance,
    )


def _iter_entries(node, prefix):
    """Yield (entry, path) for the whole storage tree below 'node'."""
    for kid in node.kids:
        path = prefix + (kid.name,)
        yield kid, path
        if kid.entry_type == STGTY_STORAGE:
            for item in _iter_entries(kid, path):
                yield item


def collect(source, display_name='', source_id=None, collector='',
            collected_at=''):
    """
    Collect an explicit forensic report for one OLE container.

    Reads the directory and computes the actually accessible byte ranges
    of every entry.  Stream content is never read, guessed or padded.

    :param source: path (str), container bytes, file-like object, or an
        already open OleFileIO
    :param display_name: mutable external label for this acquisition
        (never part of the forensic identity)
    :param source_id: stable identifier of the acquired material;
        defaults to the SHA-256 of the container bytes
    :param collector: who performed the acquisition (annotation only)
    :param collected_at: when the acquisition happened (annotation only)
    :returns: ForensicReport
    """
    own_ole = None
    if isinstance(source, OleFileIO):
        ole = source
    else:
        own_ole = ole = OleFileIO(source)
    try:
        if source_id is None:
            source_id = _hash_container(source, ole)
        if source_id is None:
            raise ValueError(
                'source_id is required: the container bytes are not '
                'available to derive a stable provenance identifier')
        provenance = Provenance(
            source_id=source_id,
            display_name=display_name,
            collector=collector,
            collected_at=collected_at,
        )
        records = [
            _record_for_entry(ole, ole.root, (), provenance),
        ]
        for entry, path in _iter_entries(ole.root, ()):
            records.append(_record_for_entry(ole, entry, path, provenance))
        return ForensicReport(provenance=provenance, records=tuple(records))
    finally:
        if own_ole is not None:
            own_ole.close()


def correlate(reports):
    """
    Correlate several forensic reports into conclusions.

    Each returned Conclusion is bound to a stable StreamIdentity and to
    the provenance (source_id) of every acquisition that observed it.
    Conclusions never contain display names, so changing an external
    label cannot change them.

    :param reports: iterable of ForensicReport
    :returns: tuple of Conclusion, sorted by stream path
    """
    grouped = {}
    for report in reports:
        for record in report.records:
            key = record.identity.key()
            grouped.setdefault(key, []).append((record, report.provenance))
    conclusions = []
    for key in sorted(grouped, key=lambda k: tuple(str(p) for p in k[0])):
        entries = grouped[key]
        identity = entries[0][0].identity
        observations = tuple(sorted(
            (
                Observation(
                    source_id=provenance.source_id,
                    status=record.status,
                    declared_size=record.declared_size,
                    acquired_size=record.acquired_size,
                )
                for record, provenance in entries
            ),
            key=lambda obs: obs.source_id,
        ))
        conclusions.append(Conclusion(identity=identity, observations=observations))
    return tuple(conclusions)
