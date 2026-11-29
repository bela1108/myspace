"""
Tests for olefile.forensic: explicit forensic output distinguishing a
legitimately zero-length stream from a stream that was declared in the
directory but never acquired, and provenance/identity-bound correlation
that does not follow external display names.
"""

from __future__ import print_function
import unittest

import io
import os
import struct
import sys

# Insert the olefile package relative to this test dir in the sys.path
# to make sure we test the right one, in case another olefile version
# is also installed in the main python path.
_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

import olefile
from olefile import forensic


SECTOR_SIZE = 512
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF

STGTY_EMPTY = 0
STGTY_STREAM = 2
STGTY_ROOT = 5


def _dir_entry(name, entry_type, sid_child=NOSTREAM, sid_right=NOSTREAM,
               isect_start=ENDOFCHAIN, size=0):
    if name:
        name_utf16 = name.encode('utf-16-le') + b'\x00\x00'
    else:
        name_utf16 = b''
    return struct.pack(
        '<64sHBBIII16sIQQIII',
        name_utf16.ljust(64, b'\x00'),
        len(name_utf16),
        entry_type,
        1,  # colour: black
        NOSTREAM,  # sid_left
        sid_right,
        sid_child,
        b'\x00' * 16,  # CLSID
        0,  # user flags
        0,  # creation time
        0,  # modification time
        isect_start,
        size & 0xFFFFFFFF,
        0,  # size high
    )


def _header(first_dir_sector, fat_sector):
    header = struct.pack(
        '<8s16sHHHHH6s9I',
        b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',  # signature
        b'\x00' * 16,  # header CLSID
        0x003E,  # minor version
        0x0003,  # major version: 512-byte sectors
        0xFFFE,  # byte order
        9,  # sector shift
        6,  # mini sector shift
        b'\x00' * 6,  # reserved
        0,  # num directory sectors (must be 0 for major version 3)
        1,  # num FAT sectors
        first_dir_sector,
        0,  # transaction signature
        4096,  # mini stream cutoff size
        ENDOFCHAIN,  # first MiniFAT sector
        0,  # num MiniFAT sectors
        ENDOFCHAIN,  # first DIFAT sector
        0,  # num DIFAT sectors
    )
    difat = [fat_sector] + [FREESECT] * 108
    return header + struct.pack('<109I', *difat)


def build_fixture(stream_specs):
    # Each spec is a dict with keys 'name', 'size' and either:
    # - 'data': bytes actually acquired for the stream, or
    # - 'isect_start': declared start sector whose bytes are NOT included
    #   in the container (a stream that was never acquired).
    dir_sector = 0
    fat_sector = 1
    next_sector = 2
    fat = [FREESECT] * 128
    fat[dir_sector] = ENDOFCHAIN
    fat[fat_sector] = FATSECT
    data_sectors = {}
    entries = []
    for spec in stream_specs:
        if 'data' in spec:
            data = spec['data']
            count = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
            start = next_sector
            for i in range(count):
                if i < count - 1:
                    fat[start + i] = start + i + 1
                else:
                    fat[start + i] = ENDOFCHAIN
                chunk = data[i * SECTOR_SIZE:(i + 1) * SECTOR_SIZE]
                data_sectors[start + i] = chunk.ljust(SECTOR_SIZE, b'\x00')
            next_sector += count
        else:
            start = spec['isect_start']
            # the FAT declares a valid chain, but the sector bytes were
            # never acquired and are simply absent from the container
            fat[start] = ENDOFCHAIN
        entries.append((spec['name'], start, spec['size']))
    dir_entries = [
        _dir_entry('Root Entry', STGTY_ROOT,
                   sid_child=1 if entries else NOSTREAM),
    ]
    for index in range(len(entries)):
        name, start, size = entries[index]
        if index + 1 < len(entries):
            sid_right = index + 2
        else:
            sid_right = NOSTREAM
        dir_entries.append(_dir_entry(
            name, STGTY_STREAM, sid_right=sid_right,
            isect_start=start, size=size))
    while len(dir_entries) % 4:
        dir_entries.append(_dir_entry('', STGTY_EMPTY))
    dir_data = b''.join(dir_entries)
    assert len(dir_data) == SECTOR_SIZE
    image = bytearray(_header(dir_sector, fat_sector))
    max_sector = max([fat_sector] + list(data_sectors))
    for sect in range(max_sector + 1):
        if sect == dir_sector:
            image += dir_data
        elif sect == fat_sector:
            image += struct.pack('<128I', *fat)
        else:
            image += data_sectors[sect]
    return bytes(image)


# Fixture A: a valid container holding a legitimately zero-length stream
# ('Empty') and a fully acquired 4096-byte stream ('Present').
FIXTURE_ZERO_LENGTH = build_fixture([
    {'name': 'Empty', 'size': 0, 'data': b''},
    {'name': 'Present', 'size': 4096, 'data': b'P' * 4096},
])

# Fixture B: a valid container whose directory declares a 4096-byte
# stream ('Missing') starting at sector 5, but those bytes were never
# acquired: the container simply does not contain that sector.
FIXTURE_NOT_ACQUIRED = build_fixture([
    {'name': 'Missing', 'size': 4096, 'isect_start': 5},
])


def _record(report, path):
    for record in report.records:
        if record.identity.path == path:
            return record
    raise KeyError(path)


class TestFixtures(unittest.TestCase):
    'Sanity checks: both fixtures are valid OLE files with a directory'

    def test_fixtures_are_valid_ole(self):
        self.assertTrue(olefile.isOleFile(FIXTURE_ZERO_LENGTH))
        self.assertTrue(olefile.isOleFile(FIXTURE_NOT_ACQUIRED))

    def test_fixtures_list_their_streams(self):
        ole = olefile.OleFileIO(io.BytesIO(FIXTURE_ZERO_LENGTH))
        self.assertEqual(sorted(ole.listdir()), [['Empty'], ['Present']])
        ole.close()
        ole = olefile.OleFileIO(io.BytesIO(FIXTURE_NOT_ACQUIRED))
        self.assertEqual(ole.listdir(), [['Missing']])
        ole.close()

    def test_naive_read_cannot_tell_empty_from_not_acquired(self):
        # a naive retrieval tool gets no bytes either way:
        ole = olefile.OleFileIO(io.BytesIO(FIXTURE_ZERO_LENGTH))
        self.assertEqual(ole.openstream('Empty').read(), b'')
        ole.close()
        ole = olefile.OleFileIO(io.BytesIO(FIXTURE_NOT_ACQUIRED))
        # with the default defect level, reading the never-acquired
        # stream silently returns the same empty result as the
        # legitimately empty stream: the two cannot be told apart
        data = ole.openstream('Missing').read()
        self.assertEqual(len(data), 0)
        ole.close()


class TestForensicReport(unittest.TestCase):
    'The forensic report must tell zero-length and not-acquired apart'

    def test_zero_length_stream_is_empty(self):
        report = forensic.collect(FIXTURE_ZERO_LENGTH,
                                  display_name='exhibit-zero')
        record = _record(report, ('Empty',))
        self.assertEqual(record.status, forensic.AcquisitionStatus.EMPTY)
        self.assertEqual(record.declared_size, 0)
        self.assertEqual(record.acquired_size, 0)
        self.assertEqual(record.ranges, ())

    def test_acquired_stream_ranges_are_mapped(self):
        report = forensic.collect(FIXTURE_ZERO_LENGTH)
        record = _record(report, ('Present',))
        self.assertEqual(record.status,
                         forensic.AcquisitionStatus.ACQUIRED)
        self.assertEqual(record.acquired_size, 4096)
        # sectors 2..9 of a 512-byte-sector container: one merged range
        self.assertEqual(record.ranges,
                         (forensic.ByteRange(offset=3 * 512, length=4096),))

    def test_unacquired_stream_is_not_acquired(self):
        report = forensic.collect(FIXTURE_NOT_ACQUIRED,
                                  display_name='exhibit-missing')
        record = _record(report, ('Missing',))
        self.assertEqual(record.status,
                         forensic.AcquisitionStatus.NOT_ACQUIRED)
        self.assertEqual(record.declared_size, 4096)
        self.assertEqual(record.acquired_size, 0)
        # no byte ranges are fabricated for content we cannot see
        self.assertEqual(record.ranges, ())

    def test_empty_and_not_acquired_are_distinct(self):
        report_zero = forensic.collect(FIXTURE_ZERO_LENGTH)
        report_missing = forensic.collect(FIXTURE_NOT_ACQUIRED)
        self.assertNotEqual(
            _record(report_zero, ('Empty',)).status,
            _record(report_missing, ('Missing',)).status)

    def test_explicit_output_mentions_status_and_provenance(self):
        report = forensic.collect(FIXTURE_NOT_ACQUIRED,
                                  display_name='exhibit-missing')
        rendered = report.render()
        self.assertIn('status=not_acquired', rendered)
        self.assertIn(report.provenance.source_id, rendered)
        as_dict = report.to_dict()
        self.assertEqual(as_dict['provenance']['display_name'],
                         'exhibit-missing')
        statuses = [r['status'] for r in as_dict['records']]
        self.assertIn('not_acquired', statuses)


class TestCorrelation(unittest.TestCase):
    'Conclusions bind stream identity and collection provenance'

    def test_conclusions_bind_identity_and_provenance(self):
        report_zero = forensic.collect(FIXTURE_ZERO_LENGTH,
                                       display_name='exhibit-A')
        report_missing = forensic.collect(FIXTURE_NOT_ACQUIRED,
                                          display_name='exhibit-B')
        # the two materials have distinct stable provenance identifiers
        self.assertNotEqual(report_zero.provenance.source_id,
                            report_missing.provenance.source_id)
        conclusions = forensic.correlate([report_zero, report_missing])
        by_path = dict((c.identity.path, c) for c in conclusions)
        # the zero-length stream is bound to its acquisition
        obs_empty = by_path[('Empty',)].observations
        self.assertEqual(len(obs_empty), 1)
        self.assertEqual(obs_empty[0].source_id,
                         report_zero.provenance.source_id)
        self.assertEqual(obs_empty[0].status,
                         forensic.AcquisitionStatus.EMPTY)
        # the not-acquired stream is bound to its own acquisition
        obs_missing = by_path[('Missing',)].observations
        self.assertEqual(len(obs_missing), 1)
        self.assertEqual(obs_missing[0].source_id,
                         report_missing.provenance.source_id)
        self.assertEqual(obs_missing[0].status,
                         forensic.AcquisitionStatus.NOT_ACQUIRED)

    def test_display_name_change_does_not_alter_forensic_state(self):
        before = forensic.collect(FIXTURE_ZERO_LENGTH,
                                  display_name='exhibit-A')
        # only the external display name changes, nothing else
        after = forensic.collect(FIXTURE_ZERO_LENGTH,
                                 display_name='exhibit-A-RENAMED')
        self.assertNotEqual(before.provenance.display_name,
                            after.provenance.display_name)
        # the stable provenance id and the whole report are unchanged
        self.assertEqual(before.provenance.source_id,
                         after.provenance.source_id)
        self.assertEqual(before, after)
        # and correlation conclusions do not follow the display name
        other = forensic.collect(FIXTURE_NOT_ACQUIRED,
                                 display_name='exhibit-B')
        self.assertEqual(forensic.correlate([before, other]),
                         forensic.correlate([after, other]))

    def test_olefileio_entry_point(self):
        ole = olefile.OleFileIO(io.BytesIO(FIXTURE_ZERO_LENGTH))
        report = ole.forensic_report(display_name='via-olefileio')
        self.assertEqual(_record(report, ('Empty',)).status,
                         forensic.AcquisitionStatus.EMPTY)
        # the OleFileIO passed by the caller stays open and usable
        self.assertEqual(ole.openstream('Present').read(), b'P' * 4096)
        ole.close()


if __name__ == '__main__':
    unittest.main()
