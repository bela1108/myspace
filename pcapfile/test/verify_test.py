#!/usr/bin/env python
"""
Test case for the read-only record verification entry point.
"""

import hashlib
import io
import struct
import unittest

from pcapfile import savefile
from pcapfile import verify


def build_capture(payloads, ns=False):
    """
    Build an in-memory pcap capture holding one record per payload.
    """
    magic = 0xa1b23c4d if ns else 0xa1b2c3d4
    capture = io.BytesIO()
    capture.write(struct.pack('<IhhIIII', magic, 2, 4, 0, 0, 65535, 1))
    for index, payload in enumerate(payloads):
        capture.write(struct.pack('<IIII', 1700000000 + index, 123456,
                                  len(payload), len(payload)))
        capture.write(payload)
    return capture.getvalue()


def record_range(capture, record_index):
    """
    Compute the (start, end) byte range of a record in a capture.
    """
    offset = verify.SAVEFILE_HEADER_LEN
    for index in range(record_index + 1):
        capture_len = struct.unpack('<I', capture[offset + 8:offset + 12])[0]
        end = offset + verify.RECORD_HEADER_LEN + capture_len
        if index == record_index:
            return (offset, end)
        offset = end
    raise IndexError(record_index)


class TestCase(unittest.TestCase):
    """
    Test case for the read-only verification of record snapshots.
    """
    payloads_a = [b'alpha-record-zero', b'alpha-record-one!']
    payloads_b = [b'bravo-record-zero', b'bravo-record-one!']

    @classmethod
    def setUpClass(cls):
        """
        Print an intro to identify this test suite when running multiple
        tests.
        """
        print('[+] loading verify tests')

    def setUp(self):
        """
        Set up two same-shaped in-memory captures whose records sit at
        identical offsets, as happens when two same-day pcaps are reviewed
        together.
        """
        self.capture_a = build_capture(self.payloads_a)
        self.capture_b = build_capture(self.payloads_b)
        self.range_a = record_range(self.capture_a, 1)
        self.range_b = record_range(self.capture_b, 1)
        assert self.range_a == self.range_b

    def snapshot(self, capture, byte_range):
        """
        Extract the raw record bytes a review photo would show.
        """
        start, end = byte_range
        return capture[start:end]

    def test_matching_snapshot_is_confirmed(self):
        """
        A snapshot taken from the actual evidence is confirmed, with the
        record length and the original precision readable from the receipt.
        """
        receipt = verify.verify_record(
            self.capture_a, 'evidence-A', 1,
            self.snapshot(self.capture_a, self.range_a), self.range_a)
        self.assertTrue(receipt.found)
        self.assertTrue(receipt.bytes_confirmed)
        self.assertTrue(receipt.range_confirmed)
        self.assertTrue(receipt.compatible)
        self.assertEqual(receipt.evidence_id, 'evidence-A')
        self.assertEqual(receipt.evidence_digest,
                         hashlib.sha256(self.capture_a).hexdigest())
        self.assertEqual(receipt.record_index, 1)
        self.assertEqual(receipt.byte_range, self.range_a)
        self.assertEqual(receipt.capture_len, len(self.payloads_a[1]))
        self.assertEqual(receipt.packet_len, len(self.payloads_a[1]))
        self.assertFalse(receipt.ns_resolution)

    def test_cross_delivered_snapshot_is_rejected(self):
        """
        A snapshot cross-delivered from the other capture at the same
        record offset is flagged incompatible, and the correct record in
        the evidence capture is left untouched.
        """
        claimed_range = self.range_b
        claimed_bytes = self.snapshot(self.capture_b, self.range_b)
        receipt = verify.verify_record(io.BytesIO(self.capture_a),
                                       'evidence-A', 1, claimed_bytes,
                                       claimed_range)
        self.assertTrue(receipt.found)
        self.assertFalse(receipt.bytes_confirmed)
        self.assertFalse(receipt.compatible)
        self.assertIn('incompatible', repr(receipt))
        # the receipt still binds evidence identity, record number, range
        self.assertEqual(receipt.evidence_id, 'evidence-A')
        self.assertEqual(receipt.evidence_digest,
                         hashlib.sha256(self.capture_a).hexdigest())
        self.assertEqual(receipt.record_index, 1)
        self.assertEqual(receipt.byte_range, self.range_a)
        self.assertEqual(receipt.capture_len, len(self.payloads_a[1]))
        # the declared range happens to coincide with the actual extent,
        # yet the mismatched bytes keep the claim incompatible
        self.assertTrue(receipt.range_confirmed)
        # the verification is read-only: the correct record in the
        # capture survives intact and is still loadable
        evidence_stream = io.BytesIO(self.capture_a)
        evidence_stream.name = 'evidence-A.pcap'
        capfile = savefile.load_savefile(evidence_stream)
        self.assertEqual(len(capfile.packets), 2)
        self.assertEqual(capfile.packets[1].raw(), self.payloads_a[1])
        self.assertEqual(capfile.packets[1].capture_len,
                         len(self.payloads_a[1]))

    def test_declared_range_mismatch_is_not_confirmed(self):
        """
        The caller-declared range is only confirmed when it matches the
        actual evidence, even if the snapshot bytes themselves match.
        """
        start, end = self.range_a
        receipt = verify.verify_record(
            self.capture_a, 'evidence-A', 1,
            self.snapshot(self.capture_a, self.range_a), (start, end + 1))
        self.assertTrue(receipt.bytes_confirmed)
        self.assertFalse(receipt.range_confirmed)
        self.assertFalse(receipt.compatible)

    def test_precision_and_length_read_back(self):
        """
        The original nanosecond precision and the record length remain
        readable from the receipt.
        """
        capture_ns = build_capture(self.payloads_a, ns=True)
        receipt = verify.verify_record(
            capture_ns, 'evidence-NS', 0,
            self.snapshot(capture_ns, record_range(capture_ns, 0)))
        self.assertTrue(receipt.compatible)
        self.assertTrue(receipt.ns_resolution)
        self.assertEqual(receipt.capture_len, len(self.payloads_a[0]))

    def test_missing_record_is_reported(self):
        """
        A record sequence number beyond the capture is reported as not
        found rather than confirmed.
        """
        receipt = verify.verify_record(self.capture_a, 'evidence-A', 7,
                                       b'anything')
        self.assertFalse(receipt.found)
        self.assertFalse(receipt.compatible)
        self.assertIsNone(receipt.byte_range)

    def test_stream_position_is_restored(self):
        """
        Verifying a file-like source does not consume or move the stream.
        """
        stream = io.BytesIO(self.capture_a)
        stream.seek(10)
        verify.verify_record(stream, 'evidence-A', 0,
                             self.snapshot(self.capture_a,
                                           record_range(self.capture_a, 0)))
        self.assertEqual(stream.tell(), 10)
        self.assertEqual(stream.getvalue(), self.capture_a)
