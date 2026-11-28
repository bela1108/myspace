#!/usr/bin/env python
"""
Test cases for derivative savefile creation and offline verification.
"""

import json
import os
import struct
import tempfile
import unittest

from pcapfile import savefile
from pcapfile.derivative import (
    create_derivative,
    frame_digest,
    load_manifest,
    read_pcap_records,
    write_derivative_pcap,
)
from pcapfile.test.savefile_test import create_pcap
from pcapfile.verification import verify_derivative


class DerivativeTestCase(unittest.TestCase):
    """Provenance and approved-cut verification tests."""

    def setUp(self):
        self.temp_files = []
        self.original = self._write_source_pcap()
        _, records = read_pcap_records(self.original)
        self.source_count = len(records)

    def tearDown(self):
        for path in self.temp_files:
            if os.path.exists(path):
                os.unlink(path)

    def _new_path(self, suffix):
        descriptor, path = tempfile.mkstemp(suffix=suffix)
        os.close(descriptor)
        self.temp_files.append(path)
        return path

    def _write_source_pcap(self):
        tfile = create_pcap()
        path = self._new_path('.pcap')
        with open(tfile.name, 'rb') as src, open(path, 'wb') as dst:
            dst.write(src.read())
        tfile.close()
        if os.path.exists(tfile.name):
            os.unlink(tfile.name)
        return path

    def _build_approved_pair(self, approved_positions,
                             strip_data_region=False):
        derivative = self._new_path('.pcap')
        manifest_path = self._new_path('.json')
        manifest = create_derivative(
            self.original, derivative, manifest_path,
            approved_missing=approved_positions,
            strip_data_region=strip_data_region)
        return derivative, manifest_path, manifest

    def test_full_capture_verifies_without_cuts(self):
        derivative, manifest_path, manifest = self._build_approved_pair([])

        self.assertEqual(manifest['source_frame_count'], self.source_count)
        self.assertEqual(manifest['derivative_frame_count'],
                         self.source_count)
        self.assertEqual(manifest['approved_missing_positions'], [])

        report = verify_derivative(self.original, derivative,
                                   manifest_path)
        self.assertTrue(report.valid, report.errors)
        self.assertEqual(report.verified_frames, self.source_count)
        self.assertEqual(report.skipped_positions, [])

    def test_approved_positions_align_source_and_derivative(self):
        approved = [3, 10]
        derivative, manifest_path, manifest = \
            self._build_approved_pair(approved)

        self.assertEqual(manifest['approved_missing_positions'], approved)
        self.assertEqual(manifest['derivative_frame_count'],
                         self.source_count - len(approved))

        for entry in manifest['frames']:
            self.assertEqual(
                entry['source_index'] - entry['derivative_index'],
                len([position for position in approved
                     if position < entry['source_index']]))

        report = verify_derivative(self.original, derivative,
                                   load_manifest(manifest_path))
        self.assertTrue(report.valid, report.errors)
        self.assertEqual(report.approved_missing_positions, approved)

    def test_unapproved_removal_points_to_skipped_position(self):
        approved = [10]
        _, manifest_path, manifest = \
            self._build_approved_pair(approved)

        # Build a second derivative that also drops a benign record at
        # source position 5 without recording that cut in the manifest.
        header, records = read_pcap_records(self.original)
        unapproved_derivative = self._new_path('.pcap')
        surviving = [record for record in records
                     if record['source_index'] not in (5, 10)]
        write_derivative_pcap(unapproved_derivative, header, surviving)

        report = verify_derivative(self.original, unapproved_derivative,
                                   manifest_path)
        self.assertFalse(report.valid)
        self.assertEqual(len(report.skipped_positions), 1)
        skip = report.skipped_positions[0]
        self.assertEqual(skip['source_index'], 5)
        self.assertEqual(skip['derivative_index'], 5)
        self.assertTrue(any('source position 5' in error
                            for error in report.errors))

    def test_reindexed_manifest_still_locates_skip(self):
        # The manifest reindexes the surviving frames instead of admitting
        # the unapproved cut; physical comparison must still find it.
        approved = [10]
        _, approved_manifest_path, _ = self._build_approved_pair(approved)
        approved_manifest = load_manifest(approved_manifest_path)

        header, records = read_pcap_records(self.original)
        unapproved_derivative = self._new_path('.pcap')
        surviving = [record for record in records
                     if record['source_index'] not in (5, 10)]
        write_derivative_pcap(unapproved_derivative, header, surviving)

        frames = []
        for derivative_index, record in enumerate(surviving):
            frames.append({
                'source_index': record['source_index'],
                'derivative_index': derivative_index,
                'timestamp': record['timestamp'],
                'timestamp_us': record['timestamp_us'],
                'capture_len': record['capture_len'],
                'packet_len': record['packet_len'],
                'frame_digest': record['digest'],
            })
        reindexed_manifest = dict(approved_manifest)
        reindexed_manifest['frames'] = frames
        reindexed_manifest['derivative_frame_count'] = len(frames)
        reindexed_manifest['approved_missing_positions'] = [10]

        report = verify_derivative(self.original, unapproved_derivative,
                                   reindexed_manifest)
        self.assertFalse(report.valid)
        self.assertEqual([skip['source_index']
                          for skip in report.skipped_positions], [5])

    def test_stripped_data_region_keeps_verifiable_headers(self):
        derivative, manifest_path, manifest = \
            self._build_approved_pair([4], strip_data_region=True)

        self.assertTrue(manifest['data_region_stripped'])
        _, derivative_records = read_pcap_records(derivative)
        self.assertTrue(all(record['capture_len'] == 0
                            and record['frame'] == b''
                            for record in derivative_records))

        report = verify_derivative(self.original, derivative,
                                   manifest_path)
        self.assertFalse(report.valid)
        self.assertTrue(any('frame at derivative position'
                            in error for error in report.errors))

    def test_full_capture_after_stripping_round_trip(self):
        # A non-stripped derivative remains byte-for-byte comparable.
        derivative, manifest_path, _ = self._build_approved_pair([1])
        _, original_records = read_pcap_records(self.original)
        _, derivative_records = read_pcap_records(derivative)
        remaining = [record for record in original_records
                     if record['source_index'] != 1]
        self.assertEqual([record['digest'] for record in derivative_records],
                         [record['digest'] for record in remaining])

        report = verify_derivative(self.original, derivative,
                                   manifest_path)
        self.assertTrue(report.valid, report.errors)

    def test_tampered_frame_fails_provenance(self):
        derivative, manifest_path, manifest = self._build_approved_pair([])
        header, records = read_pcap_records(derivative)
        records[0] = dict(records[0])
        frame = bytearray(records[0]['frame'])
        frame[0] ^= 0x01
        records[0]['frame'] = bytes(frame)
        records[0]['digest'] = frame_digest(records[0]['frame'])
        tampered = self._new_path('.pcap')
        write_derivative_pcap(tampered, header, records)

        report = verify_derivative(self.original, tampered,
                                   manifest_path)
        self.assertFalse(report.valid)
        self.assertTrue(any('derivative position 0' in error
                            for error in report.errors))

    def test_manifest_is_json_and_loads(self):
        _, manifest_path, manifest = self._build_approved_pair([2, 7])
        with open(manifest_path, 'r') as file_h:
            on_disk = json.load(file_h)
        self.assertEqual(on_disk, manifest)
        self.assertEqual(load_manifest(manifest_path), manifest)

    def test_stripped_zero_length_record_loads(self):
        derivative, _, _ = self._build_approved_pair(
            [], strip_data_region=True)
        with open(derivative, 'rb') as file_h:
            capfile = savefile.load_savefile(file_h)
        self.assertEqual(len(capfile.packets), self.source_count)
        self.assertTrue(all(packet.capture_len == 0
                            for packet in capfile.packets))

    def test_duplicate_frames_still_pinpoint_skip(self):
        # Two frames may share identical payload (and digest); the full
        # packet identity must still find the unapproved cut precisely.
        duplicate_source = self._new_path('.pcap')
        frame = b'\x00' * 20
        with open(duplicate_source, 'wb') as file_h:
            file_h.write(struct.pack('<IhhIIII', 0xa1b2c3d4, 2, 4, 0, 0,
                                     65535, 1))
            for timestamp in (100, 200, 300):
                file_h.write(struct.pack('<IIII', timestamp, 0,
                                         len(frame), len(frame)))
                file_h.write(frame)

        full_derivative = self._new_path('.pcap')
        full_manifest = self._new_path('.json')
        create_derivative(duplicate_source, full_derivative,
                          full_manifest, approved_missing=[])

        header, records = read_pcap_records(duplicate_source)
        cut_derivative = self._new_path('.pcap')
        write_derivative_pcap(cut_derivative, header,
                              [records[0], records[2]])

        report = verify_derivative(duplicate_source, cut_derivative,
                                   full_manifest)
        self.assertFalse(report.valid)
        self.assertEqual([skip['source_index']
                          for skip in report.skipped_positions], [1])


if __name__ == '__main__':
    unittest.main()
