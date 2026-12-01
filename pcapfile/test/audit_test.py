#!/usr/bin/env python
"""Tests for local pcap review and byte-count reconciliation."""

import io
import struct
import unittest

from pcapfile import audit


GLOBAL_HEADER = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 10, 1)


def packet(ts_sec, ts_usec, payload, original_len=None):
    if original_len is None:
        original_len = len(payload)
    header = struct.pack('<IIII', ts_sec, ts_usec, len(payload),
                         original_len)
    return header + payload


def pcap(*packets):
    return GLOBAL_HEADER + b''.join(packets)


class AuditTestCase(unittest.TestCase):
    def test_complete_file_recomputes_both_byte_counts(self):
        capture = pcap(
            packet(10, 100, b'abcd'),
            packet(12, 200, b'efg'),
        )

        review = audit.review_savefile(io.BytesIO(capture))

        self.assertTrue(review.complete)
        self.assertEqual(review.original_bytes, 7)
        self.assertEqual(review.saved_bytes, 7)
        self.assertEqual(review.window, (10.0001, 12.0002))
        self.assertEqual(
            review.reconcile_event_report(7, 7),
            {'original_bytes_matches': True, 'saved_bytes_matches': True}
        )

    def test_capture_truncation_is_distinct_from_file_truncation(self):
        capture = pcap(
            packet(10, 0, b'abc', original_len=5),
            packet(11, 0, b'd'),
        )

        review = audit.review_savefile(io.BytesIO(capture))

        self.assertTrue(review.complete)
        self.assertEqual(review.records[0].source, audit.CAPTURE_TRUNCATED)
        self.assertEqual(review.records[1].source, audit.COMPLETE)
        self.assertEqual(review.original_bytes, 6)
        self.assertEqual(review.saved_bytes, 4)
        self.assertEqual(
            review.reconcile_event_report(6, 4),
            {'original_bytes_matches': True, 'saved_bytes_matches': True}
        )
        self.assertEqual(review.findings[0].source, audit.CAPTURE_TRUNCATED)

    def test_payload_truncation_keeps_saved_length_bounds(self):
        complete_first = packet(10, 0, b'ab')
        truncated_second = packet(11, 0, b'abcde', original_len=8)[:-2]
        capture = GLOBAL_HEADER + complete_first + truncated_second

        review = audit.review_savefile(io.BytesIO(capture))

        self.assertFalse(review.complete)
        self.assertEqual(len(review.records), 2)
        self.assertEqual(review.records[1].source, audit.OFFLINE_TRUNCATED)
        self.assertEqual(review.original_byte_bounds.lower, 10)
        self.assertIsNone(review.original_byte_bounds.upper)
        self.assertEqual(review.saved_byte_bounds.lower, 5)
        self.assertEqual(review.saved_byte_bounds.upper, 7)
        self.assertIsNone(review.original_bytes)
        self.assertIsNone(review.saved_bytes)
        self.assertTrue(review.original_byte_bounds.contains(10))
        self.assertFalse(review.original_byte_bounds.contains(9))
        self.assertTrue(review.saved_byte_bounds.contains(7))
        self.assertFalse(review.saved_byte_bounds.contains(8))
        self.assertEqual(review.findings[0].source,
                         audit.OFFLINE_TRUNCATED)

    def test_missing_packet_header_retains_missing_evidence_source(self):
        capture = pcap(packet(10, 0, b'ab'))
        capture += struct.pack('<II', 11, 0)

        review = audit.review_savefile(io.BytesIO(capture))

        self.assertFalse(review.complete)
        self.assertEqual(len(review.records), 1)
        self.assertEqual(review.findings[0].source, audit.MISSING)
        self.assertEqual(review.original_byte_bounds.lower, 2)
        self.assertIsNone(review.original_byte_bounds.upper)
        self.assertEqual(review.saved_byte_bounds.lower, 2)
        self.assertIsNone(review.saved_byte_bounds.upper)

    def test_zero_length_payload_is_a_complete_record(self):
        review = audit.review_savefile(io.BytesIO(pcap(
            packet(10, 0, b''),
            packet(11, 0, b'a'),
        )))

        self.assertTrue(review.complete)
        self.assertEqual(review.records[0].source, audit.COMPLETE)
        self.assertEqual(review.original_bytes, 1)
        self.assertEqual(review.saved_bytes, 1)

    def test_inconsistent_length_metadata_is_separate_source(self):
        bad_packet = struct.pack('<IIII', 10, 0, 5, 4) + b'abcde'

        review = audit.review_savefile(io.BytesIO(GLOBAL_HEADER + bad_packet))

        self.assertFalse(review.complete)
        self.assertEqual(review.findings[0].source,
                         audit.MALFORMED_METADATA)
        self.assertEqual(review.records[0].source,
                         audit.MALFORMED_METADATA)

    def test_merge_combines_overlapping_windows_and_notes(self):
        first = io.BytesIO(pcap(packet(10, 0, b'a'), packet(15, 0, b'b')))
        second = io.BytesIO(pcap(packet(14, 0, b'c'), packet(20, 0, b'd')))
        third = io.BytesIO(pcap(packet(30, 0, b'e')))

        review = audit.review_savefile([first, second, third])

        self.assertEqual(len(review.records), 5)
        self.assertEqual(review.original_bytes, 5)
        self.assertEqual(review.saved_bytes, 5)
        self.assertEqual(review.window,
                         [(10.0, 20.0), (30.0, 30.0)])
        self.assertEqual(review.notes, [])

    def test_adjacent_windows_are_merged(self):
        first = io.BytesIO(pcap(packet(10, 0, b'a'), packet(12, 0, b'b')))
        second = io.BytesIO(pcap(packet(12, 0, b'c'), packet(15, 0, b'd')))

        review = audit.review_savefile([first, second])

        self.assertEqual(review.window, (10.0, 15.0))

    def test_merge_retains_note_sources(self):
        first = io.BytesIO(pcap(packet(10, 0, b'ab')))
        second = io.BytesIO(GLOBAL_HEADER + packet(11, 0, b'abcde')[:-2])

        review = audit.review_savefile([first, second])

        self.assertEqual(len(review.notes), 1)
        self.assertEqual(review.findings[0].source,
                         audit.OFFLINE_TRUNCATED)
        self.assertIn(review.source.split(', ')[1], review.notes[0])
        self.assertIn(review.records[1].source,
                      [audit.OFFLINE_TRUNCATED])

    def test_truncated_global_header_is_missing_evidence(self):
        review = audit.review_savefile(io.BytesIO(GLOBAL_HEADER[:10]))

        self.assertFalse(review.complete)
        self.assertEqual(review.findings[0].source, audit.MISSING)
        self.assertEqual(review.window, (None, None))
        self.assertEqual(review.original_byte_bounds.lower, 0)
        self.assertEqual(review.saved_byte_bounds.lower, 0)


if __name__ == '__main__':
    unittest.main()
