"""
Tests for OLE directory entry name handling: sample generation and regression.

The legacy archive system re-encodes plain directory entry names (UTF-16LE in
the directory, lowercased keys for lookup).  The new platform must both:

- find objects according to the OLE comparison rules (case-insensitive name
  matching, cf. [MS-CFB] 2.6.1), and
- register their original identity (the exact UTF-16 bytes of the name,
  indexed by SID, and the stream bytes they point to).

This module generates a limited set of legal OLE/CFB samples in memory,
varying letter case, entry order and non-ASCII characters, and compares the
results of directory tree walking, name comparison and original byte
indexing.  A dedicated group of samples displays identically but carries
different legal identities (NFC vs NFD Unicode forms), proving that name
normalization does not swallow a testimony.
"""

from __future__ import print_function
import unittest

import io
import os
import struct
import sys
import unicodedata

# Insert the olefile package relative to this test dir in the sys.path
# to make sure we test the right one, in case another olefile version
# is also installed in the main python path.
_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

import olefile
from olefile.olefile import OleFileError


# --- Minimal OLE/CFB sample generator ---------------------------------------

SECTOR_SIZE = 512
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF

# Streams of exactly the mini stream cutoff size are stored in the regular
# FAT chain, which keeps the generated samples minimal (no MiniFAT needed).
STREAM_SIZE = 4096
SECTORS_PER_STREAM = STREAM_SIZE // SECTOR_SIZE
DIR_ENTRIES_PER_SECTOR = SECTOR_SIZE // 128


def _pack_dir_entry(name, entry_type, sid_left, sid_right, sid_child,
                    isect_start, size):
    'Pack one 128-bytes directory entry (STRUCT_DIRENTRY).'
    name_utf16 = name.encode('utf-16-le')
    assert len(name_utf16) <= 62, 'name too long for a directory entry'
    name_raw = name_utf16 + b'\x00' * (64 - len(name_utf16))
    namelength = len(name_utf16) + 2  # including the null terminator
    return struct.pack(
        '<64sHBBIII16sIQQIII',
        name_raw, namelength, entry_type,
        1,                      # color: red (not relevant for parsing)
        sid_left, sid_right, sid_child,
        b'\x00' * 16,          # CLSID
        0,                      # user flags
        0, 0,                   # creation/modification timestamps
        isect_start, size, 0)


def _tree_links(ordered_sids):
    """
    Build a balanced binary tree over the given SIDs (in insertion order).
    Returns (root_sid, {sid: (sid_left, sid_right)}).
    """
    links = {}

    def recurse(sids):
        if not sids:
            return NOSTREAM
        mid = len(sids) // 2
        root = sids[mid]
        links[root] = (recurse(sids[:mid]), recurse(sids[mid + 1:]))
        return root

    return recurse(list(ordered_sids)), links


def stream_marker(sid, name):
    'Byte marker embedded at the start of each generated stream.'
    return b'OLEFILE-TEST|sid=%d|' % sid + name.encode('utf-8')


def build_ole_bytes(names):
    """
    Generate a minimal, legal OLE/CFB file (in-memory bytes) containing one
    root storage and one stream per name in ``names``, in the given order.

    Each stream is STREAM_SIZE bytes long and starts with stream_marker(sid,
    name) so that the original bytes can be traced back to their directory
    entry (indexed by SID).
    """
    names = list(names)
    nb_streams = len(names)
    nb_dir_entries = 1 + nb_streams  # root entry + one entry per stream
    nb_dir_sectors = -(-nb_dir_entries // DIR_ENTRIES_PER_SECTOR)
    first_stream_sector = 1 + nb_dir_sectors  # sector 0 is the FAT
    nb_sectors = first_stream_sector + SECTORS_PER_STREAM * nb_streams
    assert nb_sectors <= 128, 'sample too large for a single FAT sector'

    # FAT: sector 0 is the FAT itself, then the directory chain, then one
    # chain of SECTORS_PER_STREAM sectors per stream:
    fat = [FREESECT] * 128
    fat[0] = FATSECT
    for i in range(nb_dir_sectors):
        sector = 1 + i
        fat[sector] = sector + 1 if i < nb_dir_sectors - 1 else ENDOFCHAIN
    for index in range(nb_streams):
        base = first_stream_sector + SECTORS_PER_STREAM * index
        for j in range(SECTORS_PER_STREAM):
            fat[base + j] = (base + j + 1 if j < SECTORS_PER_STREAM - 1
                             else ENDOFCHAIN)

    # Red-black tree of the root's children, in insertion order:
    tree_root, links = _tree_links(range(1, nb_streams + 1))

    dir_entries = [_pack_dir_entry(
        'Root Entry', olefile.STGTY_ROOT, NOSTREAM, NOSTREAM,
        tree_root if nb_streams else NOSTREAM, ENDOFCHAIN, 0)]
    for index, name in enumerate(names):
        sid = index + 1
        sid_left, sid_right = links.get(sid, (NOSTREAM, NOSTREAM))
        dir_entries.append(_pack_dir_entry(
            name, olefile.STGTY_STREAM, sid_left, sid_right, NOSTREAM,
            first_stream_sector + SECTORS_PER_STREAM * index, STREAM_SIZE))
    while len(dir_entries) < nb_dir_sectors * DIR_ENTRIES_PER_SECTOR:
        dir_entries.append(b'\x00' * 128)  # empty entry (STGTY_EMPTY)

    header = struct.pack(
        '<8s16sHHHHH6sIIIIIIIII',
        b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',  # signature
        b'\x00' * 16,          # CLSID
        0x003E,                 # minor version
        3,                      # major version (512-bytes sectors)
        0xFFFE,                 # byte order
        9,                      # sector shift
        6,                      # mini sector shift
        b'\x00' * 6,           # reserved
        0,                      # number of directory sectors (version 3)
        1,                      # number of FAT sectors
        1,                      # first directory sector
        0,                      # transaction signature
        STREAM_SIZE,            # mini stream cutoff size
        ENDOFCHAIN,             # first MiniFAT sector
        0,                      # number of MiniFAT sectors
        ENDOFCHAIN,             # first DIFAT sector
        0)                      # number of DIFAT sectors
    difat = struct.pack('<109I', 0, *([FREESECT] * 108))
    fat_sector = struct.pack('<128I', *fat)

    parts = [header + difat, fat_sector, b''.join(dir_entries)]
    for index, name in enumerate(names):
        marker = stream_marker(index + 1, name)
        parts.append(marker + b'\x00' * (STREAM_SIZE - len(marker)))
    return b''.join(parts)


def open_sample(names, **kwargs):
    'Open a generated sample as an OleFileIO object.'
    return olefile.OleFileIO(io.BytesIO(build_ole_bytes(names)), **kwargs)


# --- Limited set of legal samples -------------------------------------------

# letter case variations:
SAMPLE_CASE = ['SummaryInformation', 'WordDocument', 'Data']
# non-ASCII names (NFC forms):
SAMPLE_NONASCII = ['caf\u00e9', '\u00c4pfel', '\u65e5\u672c\u8a9e',
                   '\u03a3\u03cd\u03bd\u03bf\u03c8\u03b7']
# same display, different legal identities: NFC vs NFD forms of "cafe":
SAMPLE_TWINS = ['caf\u00e9', 'cafe\u0301']
# same name differing only by case: a collision under the OLE comparison
# rules, recorded as a defect but still parsed:
SAMPLE_CASE_COLLISION = ['Data', 'DATA']


class TestSampleGeneration(unittest.TestCase):
    'The generated samples must be legal OLE files'

    def test_samples_are_recognized_as_ole(self):
        for names in (SAMPLE_CASE, SAMPLE_NONASCII, SAMPLE_TWINS):
            data = build_ole_bytes(names)
            self.assertGreaterEqual(len(data), olefile.MINIMAL_OLEFILE_SIZE)
            self.assertTrue(olefile.isOleFile(data=data))

    def test_entry_order_changes_the_bytes(self):
        'Order variation must produce different (still legal) samples'
        forward = build_ole_bytes(SAMPLE_CASE)
        backward = build_ole_bytes(list(reversed(SAMPLE_CASE)))
        self.assertNotEqual(forward, backward)
        self.assertTrue(olefile.isOleFile(data=backward))


class TestDirectoryTreeWalk(unittest.TestCase):
    'Directory tree walking (listdir) over the generated samples'

    def test_listdir_returns_all_entries_with_original_names(self):
        names = SAMPLE_CASE + SAMPLE_NONASCII
        with open_sample(names) as ole:
            found = ole.listdir()
        self.assertEqual(len(found), len(names))
        # listdir is sorted on name; the original form of each name (case
        # and non-ASCII characters) must be preserved:
        self.assertEqual(sorted(found), sorted([name] for name in names))

    def test_listdir_is_independent_of_entry_order(self):
        names = SAMPLE_CASE + SAMPLE_NONASCII
        orders = [names, list(reversed(names)), names[::2] + names[1::2]]
        results = []
        for order in orders:
            with open_sample(order) as ole:
                results.append(ole.listdir())
        for result in results[1:]:
            self.assertEqual(results[0], result)


class TestNameComparison(unittest.TestCase):
    'Name comparison follows the OLE rules: case-insensitive matching'

    def test_lookup_is_case_insensitive(self):
        with open_sample(SAMPLE_CASE) as ole:
            for name in SAMPLE_CASE:
                for variant in (name.lower(), name.upper(), name):
                    self.assertTrue(ole.exists(variant))
                    self.assertEqual(ole._find(variant), ole._find(name))

    def test_lookup_preserves_non_ascii_names(self):
        with open_sample(SAMPLE_NONASCII) as ole:
            for name in SAMPLE_NONASCII:
                self.assertTrue(ole.exists(name))
                self.assertTrue(ole.exists(name.upper()))
            self.assertFalse(ole.exists('caf\u00e8'))  # cafe-acute != cafe-grave

    def test_missing_name_is_not_found(self):
        with open_sample(SAMPLE_CASE) as ole:
            self.assertFalse(ole.exists('NoSuchStream'))
            self.assertRaises(IOError, ole._find, 'NoSuchStream')


class TestOriginalByteIndex(unittest.TestCase):
    'Original identity: UTF-16 bytes and stream bytes indexed by SID'

    def test_direntries_keep_original_utf16_bytes(self):
        names = SAMPLE_CASE + SAMPLE_NONASCII
        with open_sample(names) as ole:
            self.assertEqual(ole.direntries[0].name, 'Root Entry')
            for index, name in enumerate(names):
                entry = ole.direntries[index + 1]
                self.assertIsNotNone(entry)
                self.assertEqual(entry.sid, index + 1)
                # the exact UTF-16LE bytes of the original name:
                self.assertEqual(entry.name_utf16, name.encode('utf-16-le'))
                # and their decoding preserves case and non-ASCII form:
                self.assertEqual(entry.name, name)

    def test_stream_bytes_are_indexed_by_sid(self):
        names = SAMPLE_CASE + SAMPLE_NONASCII
        with open_sample(names) as ole:
            for index, name in enumerate(names):
                sid = index + 1
                entry = ole.direntries[sid]
                data = ole.openstream([entry.name]).read()
                self.assertEqual(len(data), STREAM_SIZE)
                self.assertTrue(data.startswith(stream_marker(sid, name)))


class TestNormalizationKeepsIdentities(unittest.TestCase):
    """
    Samples that display identically but carry different legal identities:
    name normalization must not swallow one of the testimonies.
    """

    def test_nfc_and_nfd_twins_both_survive(self):
        nfc, nfd = SAMPLE_TWINS
        # the two names display identically...
        self.assertEqual(unicodedata.normalize('NFC', nfc),
                         unicodedata.normalize('NFC', nfd))
        # ...but are different legal identities:
        self.assertNotEqual(nfc, nfd)
        self.assertNotEqual(nfc.encode('utf-16-le'), nfd.encode('utf-16-le'))

        with open_sample(SAMPLE_TWINS) as ole:
            # directory tree walking finds both entries:
            found = ole.listdir()
            self.assertEqual(len(found), 2)
            self.assertEqual(sorted(name for [name] in found),
                             sorted(SAMPLE_TWINS))
            # name comparison finds each identity by its exact form:
            sid_nfc = ole._find(nfc)
            sid_nfd = ole._find(nfd)
            self.assertNotEqual(sid_nfc, sid_nfd)
            # the normalized lookup keys did not collapse into one:
            self.assertEqual(len(ole.root.kids_dict), 2)
            # original byte indexing keeps both identities distinct:
            entry_nfc = ole.direntries[sid_nfc]
            entry_nfd = ole.direntries[sid_nfd]
            self.assertEqual(entry_nfc.name_utf16, nfc.encode('utf-16-le'))
            self.assertEqual(entry_nfd.name_utf16, nfd.encode('utf-16-le'))
            self.assertNotEqual(entry_nfc.name_utf16, entry_nfd.name_utf16)
            # and each identity still points to its own original bytes:
            self.assertTrue(ole.openstream([nfc]).read()
                            .startswith(stream_marker(sid_nfc, nfc)))
            self.assertTrue(ole.openstream([nfd]).read()
                            .startswith(stream_marker(sid_nfd, nfd)))

    def test_case_collision_is_reported_but_not_swallowed(self):
        'Names equal under the OLE rules: defect recorded, identities kept'
        with open_sample(SAMPLE_CASE_COLLISION) as ole:
            # the collision is reported as a parsing issue:
            self.assertTrue(any('Duplicate filename' in message
                                for _, message in ole.parsing_issues))
            # both entries remain indexed by SID with their original bytes:
            entries = [entry for entry in ole.direntries
                       if entry is not None and
                       entry.entry_type == olefile.STGTY_STREAM]
            self.assertEqual(len(entries), 2)
            self.assertEqual(sorted(entry.name for entry in entries),
                             sorted(SAMPLE_CASE_COLLISION))
            for entry in entries:
                self.assertEqual(entry.name_utf16,
                                 entry.name.encode('utf-16-le'))

    def test_case_collision_raises_in_strict_mode(self):
        'With raise_defects=DEFECT_INCORRECT the collision is an error'
        self.assertRaises(
            OleFileError,
            open_sample, SAMPLE_CASE_COLLISION,
            raise_defects=olefile.DEFECT_INCORRECT)


if __name__ == '__main__':
    unittest.main()
