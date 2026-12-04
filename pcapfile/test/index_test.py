#!/usr/bin/env python
"""Tests for the streaming, read-only packet index.

Every capture used here is created in a temporary file and removed again; no
repository sample files are read or written.
"""

import hashlib
import os
import struct
import tempfile
import unittest

from pcapfile import savefile
from pcapfile import SourceChangedError, EvidenceMismatchError


MAGIC = 0xa1b2c3d4
MAGIC_NS = 0xa1b23c4d


def _savefile(ll_type=1, records=(), magic=MAGIC, byteorder='<'):
    """Build pcap bytes.  A record is (ts, ts_us, capture_len, packet_len, body)."""
    raw = struct.pack(byteorder + 'IHHIIII', magic, 2, 4, 0, 0, 65535, ll_type)
    for timestamp, timestamp_us, capture_len, packet_len, body in records:
        raw += struct.pack(byteorder + 'IIII', timestamp, timestamp_us,
                           capture_len, packet_len)
        raw += body
    return raw


class TestCase(unittest.TestCase):
    """Packet index behaviour, using temporary captures only."""

    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            if os.path.exists(path):
                os.unlink(path)

    def make_capture(self, raw):
        fd, path = tempfile.mkstemp(prefix='pcapfile-index-', suffix='.pcap')
        os.close(fd)
        with open(path, 'wb') as capture:
            capture.write(raw)
        self.paths.append(path)
        return path

    def rewrite(self, path, raw):
        with open(path, 'wb') as capture:
            capture.write(raw)

    def copy_capture(self, path, raw):
        return self.make_capture(raw)

    def test_index_keeps_headers_and_digests_but_not_bodies(self):
        bodies = [b'first-body', b'second-body', b'third-body']
        records = [(i + 1, 0, len(body), len(body), body)
                   for i, body in enumerate(bodies)]
        raw = _savefile(1, records)
        path = self.make_capture(raw)

        index = savefile.build_index(path)

        self.assertEqual(3, len(index))
        self.assertEqual(3, len(index.records))
        self.assertEqual(index.records, index.entries)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), index.source_sha256)
        self.assertEqual(len(raw), index.source_size)
        self.assertEqual('ethernet', index.header.link_type)
        self.assertTrue(index.header.link_type_known)

        for position, entry in enumerate(index):
            self.assertEqual(position, entry.position)
            self.assertEqual(savefile.STATUS_OK, entry.reason)
            self.assertEqual(savefile.STATUS_OK, entry.status)
            self.assertTrue(entry.complete)
            self.assertEqual(len(bodies[position]), entry.available_len)
            self.assertTrue(entry.ok)
            self.assertFalse(entry.skipped)
            # The immutable entry must not retain the packet body.
            self.assertFalse(hasattr(entry, 'packet'))
            self.assertFalse(hasattr(entry, 'data'))

        report = index.report()
        self.assertEqual([0, 1, 2], [row['position'] for row in report])
        self.assertFalse(any('data' in row for row in report))
        self.assertFalse(any('packet' in row for row in report))

    def test_unknown_link_type_has_its_own_receipt(self):
        records = [(1, 0, 4, 4, b'abcd'), (2, 0, 4, 4, b'efgh')]
        path = self.make_capture(_savefile(999, records))
        index = savefile.build_index(path)

        self.assertFalse(index.header.link_type_known)
        self.assertFalse(index.header.has_decoder)
        self.assertEqual([savefile.STATUS_UNKNOWN_LINKTYPE] * 2,
                         [entry.reason for entry in index])
        for entry in index:
            self.assertTrue(entry.unknown_linktype)
            self.assertFalse(entry.filtered)
            self.assertFalse(entry.truncated)
            self.assertNotEqual('record indexed', entry.detail)

    def test_link_type_without_decoder_is_not_silently_usable(self):
        records = [(1, 0, 4, 4, b'abcd')]
        path = self.make_capture(_savefile(6, records))  # TOKEN_RING
        index = savefile.build_index(path)

        self.assertTrue(index.header.link_type_known)
        self.assertFalse(index.header.has_decoder)
        self.assertEqual(savefile.STATUS_UNKNOWN_LINKTYPE,
                         index.records[0].reason)

    def test_truncated_record_body_is_distinct_from_filtering(self):
        records = [(1, 0, 4, 4, b'abcd'), (2, 0, 10, 10, b'xyz')]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(path)

        self.assertEqual(2, len(index))
        self.assertEqual(savefile.STATUS_OK, index.records[0].reason)
        truncated = index.records[1]
        self.assertEqual(savefile.STATUS_TRUNCATED, truncated.reason)
        self.assertTrue(truncated.truncated)
        self.assertTrue(truncated.incomplete)
        self.assertFalse(truncated.complete)
        self.assertEqual(10, truncated.capture_len)
        self.assertEqual(3, truncated.available_len)
        self.assertEqual(3, truncated.body_len)
        self.assertEqual(7, truncated.missing_len)
        self.assertEqual([truncated], list(index.truncated))

    def test_truncated_record_header_is_also_explicit(self):
        valid = _savefile(1, [(1, 0, 4, 4, b'abcd')])
        path = self.make_capture(valid + b'\x02\x00\x00')
        index = savefile.build_index(path)

        self.assertEqual(2, len(index))
        partial = index.records[1]
        self.assertEqual(savefile.STATUS_TRUNCATED, partial.reason)
        self.assertEqual('record_header', partial.kind)
        self.assertEqual(3, partial.available_len)
        self.assertIsNone(partial.capture_len)
        self.assertFalse(partial.complete)

    def test_ordinary_filter_is_marked_not_dropped(self):
        records = [(i, 0, 4, 4, bytes([i]) * 4) for i in range(1, 5)]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(
            path, filter=lambda entry: entry.position % 2 == 0)

        self.assertEqual(
            [savefile.STATUS_OK, savefile.STATUS_FILTERED,
             savefile.STATUS_OK, savefile.STATUS_FILTERED],
            [entry.reason for entry in index])
        self.assertEqual(2, len(index.selected))
        self.assertEqual(2, len(index.filtered))
        self.assertEqual(2, len(index.skipped))
        self.assertEqual(2, index.reasons[savefile.STATUS_FILTERED])
        for entry in index.filtered:
            self.assertTrue(entry.filtered)
            self.assertNotEqual(savefile.STATUS_OK, entry.status)
            self.assertEqual('record excluded by ordinary filter', entry.detail)

    def test_reopen_by_position_returns_the_same_evidence(self):
        bodies = [b'alpha', b'beta', b'gamma']
        records = [(i + 1, i, len(body), len(body), body)
                   for i, body in enumerate(bodies)]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(path)

        for row in index.report():
            reopened = index.reopen(path, row['position'])
            entry = index.records[row['position']]
            self.assertEqual(bodies[row['position']], reopened.data)
            self.assertEqual(bodies[row['position']], reopened.raw())
            self.assertEqual(entry.record_sha256, reopened.digest)
            self.assertEqual(entry.timestamp, reopened.timestamp)
            self.assertEqual(entry.capture_len, reopened.capture_len)
            self.assertEqual(entry.packet_len, reopened.packet_len)
            self.assertEqual(row['offset'], reopened.offset)
            # Re-opening an unchanged source verifies the fingerprint.
            self.assertEqual(index.source_sha256, reopened.source_sha256)

        # Both argument orders and entry/byte-offset addressing work.
        self.assertEqual(bodies[0], index.reopen(0, path).data)
        self.assertEqual(bodies[1], index.reopen(path, index.records[1]).data)
        self.assertEqual(bodies[2], index.reopen_at_offset(
            path, index.records[2].offset).data)

    def test_reopen_works_with_an_open_file_and_restores_position(self):
        bodies = [b'one', b'two']
        records = [(i + 1, 0, len(body), len(body), body)
                   for i, body in enumerate(bodies)]
        path = self.make_capture(_savefile(1, records))

        with open(path, 'rb') as capture:
            index = savefile.build_index(capture)
            capture.seek(7)
            reopened = index.reopen(capture, 1)
            self.assertEqual(7, capture.tell())

        self.assertEqual(bodies[1], reopened.data)
        self.assertEqual(index.records[1].record_sha256, reopened.digest)

    def test_byte_identical_source_copy_is_accepted(self):
        records = [(1, 0, 4, 4, b'abcd')]
        raw = _savefile(1, records)
        path = self.make_capture(raw)
        index = savefile.build_index(path)

        copy_path = self.copy_capture(path, raw)
        self.assertTrue(index.verify_source(copy_path))
        self.assertEqual(b'abcd', index.reopen(copy_path, 0).data)

    def test_changed_source_has_a_clear_failure(self):
        records = [(1, 0, 4, 4, b'abcd'), (2, 0, 4, 4, b'efgh')]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(path)

        # Same size, different body: size alone is not allowed to hide a
        # changed capture.
        self.rewrite(path, _savefile(1, [
            (1, 0, 4, 4, b'abcd'), (2, 0, 4, 4, b'zzzz')]))
        self.assertFalse(index.verify_source(path))
        self.assertTrue(index.source_changed(path))
        with self.assertRaises(SourceChangedError):
            index.reopen(path, 0)

        # A wholly different capture supplied under another path is also
        # reported as a changed source, not silently read.
        other_path = self.make_capture(_savefile(1, [
            (9, 0, 3, 3, b'xyz')]))
        with self.assertRaises(SourceChangedError) as raised:
            index.reopen(other_path, 0)
        self.assertNotEqual(index.source_sha256, raised.exception.actual_sha256)
        self.assertEqual(index.source_size, raised.exception.expected_size)

        self.assertFalse(index.verify_source(path + '.missing'))

    def test_skipped_records_keep_reopenable_evidence(self):
        records = [(1, 0, 4, 4, b'abcd'), (2, 0, 10, 10, b'xyz')]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(
            path, filter=lambda entry: entry.position != 0)

        self.assertEqual(savefile.STATUS_FILTERED, index.records[0].reason)
        self.assertEqual(savefile.STATUS_TRUNCATED, index.records[1].reason)
        first = index.reopen(path, index.records[0])
        second = index.reopen(path, index.records[1])
        self.assertEqual(b'abcd', first.data)
        self.assertEqual(b'xyz', second.data)
        self.assertEqual(index.records[0].record_sha256, first.digest)
        self.assertEqual(index.records[1].record_sha256, second.digest)

        unknown_path = self.make_capture(_savefile(999, records[:1]))
        unknown = savefile.build_index(unknown_path)
        reopened = unknown.reopen(unknown_path, 0)
        self.assertEqual(savefile.STATUS_UNKNOWN_LINKTYPE,
                         reopened.reason)
        self.assertEqual(unknown.records[0].record_sha256, reopened.digest)

    def test_existing_savefile_output_is_preserved(self):
        bodies = [b'old-1', b'old-2']
        records = [(i + 1, 0, len(body), len(body), body)
                   for i, body in enumerate(bodies)]
        path = self.make_capture(_savefile(1, records))

        with open(path, 'rb') as capture:
            old = savefile.load_savefile(capture)
        index = savefile.build_index(path)

        self.assertTrue(old.valid)
        self.assertEqual(2, len(old.packets))
        for position, packet in enumerate(old.packets):
            self.assertEqual(packet.raw(), index.reopen(path, position).data)
            self.assertEqual(index.records[position].timestamp,
                             packet.timestamp)

    def test_big_endian_and_nanosecond_headers_round_trip(self):
        records = [(7, 123456789, 4, 4, b'abcd')]
        path = self.make_capture(_savefile(1, records, magic=MAGIC_NS,
                                           byteorder='>'))
        index = savefile.build_index(path)

        self.assertEqual('big', index.header.byteorder)
        self.assertTrue(index.header.ns_resolution)
        self.assertEqual(savefile.STATUS_OK, index.records[0].reason)
        reopened = index.reopen(path, 0)
        self.assertEqual(b'abcd', reopened.data)
        self.assertEqual(7, reopened.timestamp)
        self.assertEqual(123456789, reopened.timestamp_us)

    def test_digest_mismatch_is_reported_if_verification_is_bypassed(self):
        records = [(1, 0, 4, 4, b'abcd')]
        path = self.make_capture(_savefile(1, records))
        index = savefile.build_index(path)
        self.rewrite(path, _savefile(1, [(1, 0, 4, 4, b'wxyz')]))

        with self.assertRaises(EvidenceMismatchError):
            index.reopen(path, 0, verify=False)


if __name__ == '__main__':
    unittest.main()
