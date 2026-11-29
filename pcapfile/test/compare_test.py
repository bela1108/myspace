#!/usr/bin/env python
"""
Tests for offline reconciliation of explicitly paired packet records.

Every capture used here is built in memory from synthetic, well-formed
Ethernet/IPv4/UDP frames.  Length-limited captures are produced by writing
fewer bytes than the pcap record header declares, which is exactly the case
where a truncated capture must not be mistaken for a complete packet.
"""

import io
import json
import struct
import unittest

from pcapfile import compare
from pcapfile import savefile
from pcapfile.protocols.linklayer import ethernet
from pcapfile.protocols.network import ip


ETH_HEADER_LEN = 14
IP_HEADER_LEN = 20
UDP_HEADER_LEN = 8
PAYLOAD_OFFSET = ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN


class NamedBytesIO(io.BytesIO):
    """A BytesIO that behaves enough like a named capture file."""

    def __init__(self, data, name):
        io.BytesIO.__init__(self, data)
        self.name = name


def _ip_bytes(address):
    octets = [int(part) for part in address.split('.')]
    return bytes(bytearray(octets))


def _checksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def build_udp_frame(payload, sport=40000, dport=53):
    """Return a syntactically normal Ethernet/IPv4/UDP frame."""
    destination = b'\x02\x00\x00\x00\x00\x02'
    source = b'\x02\x00\x00\x00\x00\x01'
    ethernet_header = destination + source + struct.pack('!H', 0x0800)

    source_ip = _ip_bytes('192.0.2.10')
    destination_ip = _ip_bytes('192.0.2.20')
    udp_length = UDP_HEADER_LEN + len(payload)
    total_length = IP_HEADER_LEN + udp_length
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_length, 0x1234,
                         0, 64, 17, 0, source_ip, destination_ip)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_length, 0x1234,
                         0, 64, 17, _checksum(header), source_ip,
                         destination_ip)
    udp_header = struct.pack('!HHHH', sport, dport, udp_length, 0)
    return ethernet_header + header + udp_header + payload


def build_pcap(records):
    """Build a little-endian pcap from ``(captured, declared)`` records."""
    output = bytearray()
    output += struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for index, record in enumerate(records):
        if isinstance(record, tuple):
            captured, declared = record
        else:
            captured, declared = record, len(record)
        output += struct.pack('<IIII', 1000 + index, index,
                              len(captured), int(declared))
        output += captured
    return bytes(output)


def load_capture(records, name):
    """Load an in-memory capture whose records may be length-limited."""
    return savefile.load_savefile(NamedBytesIO(build_pcap(records), name))


class TestCase(unittest.TestCase):
    """Validate explicit, byte-level reconciliation of two captures."""

    def assert_provenance(self, pair, captures):
        """Every conclusion must resolve to bytes in its stated source."""
        for segment in pair:
            for side in ('left', 'right'):
                evidence = segment.evidence_for(side)
                if evidence is None:
                    continue
                packet = captures[side].packets[evidence.packet_index]
                raw = packet.raw()
                if evidence.missing:
                    self.assertIsNone(evidence.data)
                    self.assertEqual(raw[evidence.offset:evidence.end], b'')
                else:
                    self.assertEqual(raw[evidence.offset:evidence.end],
                                     evidence.data)
                    self.assertEqual(len(evidence.data), evidence.length)

    def test_normal_frame_parses(self):
        """The synthetic frames really are normal Ethernet/IPv4/UDP frames."""
        frame = build_udp_frame(b'normal frame')
        decoded = ethernet.Ethernet(frame)
        self.assertEqual(decoded.type, 0x0800)
        network = ip.IP(decoded.payload)
        self.assertEqual(network.v, 4)
        self.assertEqual(network.ttl, 64)

    def test_identical_frames_are_shared(self):
        """Identical records produce one matched shared range."""
        frame = build_udp_frame(b'shared payload')
        left = load_capture([frame], 'external.pcap')
        right = load_capture([frame], 'inside.pcap')

        report = compare.compare_savefiles(
            left, right, [{'left_index': 0, 'right_index': 0}],
            left_source='external.pcap', right_source='inside.pcap')
        pair = report[0]

        self.assertEqual(len(pair.shared), 1)
        segment = pair.shared[0]
        self.assertTrue(segment.matched)
        self.assertEqual(segment.length, len(frame))
        self.assertEqual(segment.bytes_for('left'), frame)
        self.assertEqual(segment.bytes_for('right'), frame)
        self.assertEqual(segment.left.source, 'external.pcap')
        self.assertEqual(segment.right.source, 'inside.pcap')
        self.assertEqual(pair.only_one_side, [])
        self.assertEqual(pair.missing, [])
        self.assertEqual(pair.conflicts, [])

        totals = report.summary()
        self.assertEqual(totals['shared'], len(frame))
        self.assertEqual(totals['shared_matched'], len(frame))
        self.assertEqual(totals['conflict'], 0)
        self.assertEqual(totals['missing_left'] + totals['missing_right'], 0)
        self.assertEqual(totals['only_left'] + totals['only_right'], 0)
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_truncated_capture_is_missing_not_shared(self):
        """An outside-only complete packet must not be reported as inside."""
        full = build_udp_frame(b'0123456789abcdef')
        cut = PAYLOAD_OFFSET + 5
        # The inside record header still declares the full packet, but only
        # the first ``cut`` bytes were captured.
        left = load_capture([full], 'external.pcap')
        right = load_capture([(full[:cut], len(full))], 'inside.pcap')

        report = compare.compare_savefiles(
            left, right, [(0, 0)],
            left_source='external.pcap', right_source='inside.pcap')
        pair = report[0]
        totals = report.summary()

        self.assertEqual(totals['shared'], cut)
        self.assertEqual(totals['shared_matched'], cut)
        self.assertEqual(totals['missing_right'], len(full) - cut)
        self.assertEqual(totals['missing_left'], 0)
        self.assertEqual(totals['only_left'], 0)
        self.assertEqual(totals['only_right'], 0)

        self.assertEqual(len(pair.missing), 1)
        gap = pair.missing[0]
        self.assertEqual(gap.length, len(full) - cut)
        self.assertEqual(gap.missing_sides, ('right',))
        self.assertEqual(gap.observed_sides, ('left',))
        self.assertIsNone(gap.bytes_for('right'))
        # The left bytes remain left evidence; they never become right bytes.
        self.assertEqual(gap.bytes_for('left'), full[cut:])
        self.assertEqual(gap.right.offset, cut)
        self.assertEqual(gap.right.end, len(full))
        self.assertEqual(len(right.packets[0].raw()), cut)
        self.assertEqual(len(pair.observed_by_one_side), 1)
        self.assertIsNone(pair.observed_by_one_side[0].bytes_for('right'))
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_shorter_record_is_only_one_side(self):
        """If the other record never claimed the bytes, they are one-sided."""
        full = build_udp_frame(b'abcdefghijklmnop')
        cut = PAYLOAD_OFFSET + 6
        left = load_capture([full], 'external.pcap')
        right = load_capture([full[:cut]], 'inside.pcap')

        pair = compare.compare_savefiles(
            left, right, [(0, 0)],
            left_source='external.pcap', right_source='inside.pcap')[0]
        totals = pair.summary()

        self.assertEqual(totals['shared'], cut)
        self.assertEqual(totals['only_left'], len(full) - cut)
        self.assertEqual(totals['only_right'], 0)
        self.assertEqual(totals['missing_left'], 0)
        self.assertEqual(totals['missing_right'], 0)

        self.assertEqual(len(pair.only_one_side), 1)
        segment = pair.only_one_side[0]
        self.assertEqual(segment.observed_sides, ('left',))
        self.assertIsNone(segment.right)
        self.assertEqual(segment.bytes_for('left'), full[cut:])
        self.assertIsNone(segment.bytes_for('right'))
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_conflicting_bytes_keep_both_sides(self):
        """A byte disagreement stays a conflict; neither side is rewritten."""
        left_frame = build_udp_frame(b'ABCDEFGH')
        right_frame = build_udp_frame(b'ABCXEFGH')
        left = load_capture([left_frame], 'external.pcap')
        right = load_capture([right_frame], 'inside.pcap')

        pair = compare.compare_savefiles(
            left, right, [(0, 0)],
            left_source='external.pcap', right_source='inside.pcap')[0]
        totals = pair.summary()

        self.assertEqual(totals['conflict'], 1)
        self.assertEqual(totals['shared'], len(left_frame))
        self.assertEqual(totals['shared_matched'], len(left_frame) - 1)
        self.assertEqual(len(pair.conflicts), 1)

        conflict = pair.conflicts[0]
        self.assertEqual(conflict.start, PAYLOAD_OFFSET + 3)
        self.assertEqual(conflict.length, 1)
        self.assertFalse(conflict.matched)
        self.assertEqual(conflict.bytes_for('left'), b'D')
        self.assertEqual(conflict.bytes_for('right'), b'X')
        self.assertNotEqual(conflict.bytes_for('left'),
                            conflict.bytes_for('right'))
        # Each byte still resolves to its own original record.
        self.assertEqual(left.packets[0].raw()[conflict.left.offset],
                         ord('D'))
        self.assertEqual(right.packets[0].raw()[conflict.right.offset],
                         ord('X'))
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_explicit_alignment_offsets(self):
        """Only the examiner-provided payload alignment is used."""
        shared = build_udp_frame(b'reconciled')
        prefixed = build_udp_frame(b'ZZZZreconciled')
        left = load_capture([prefixed], 'external.pcap')
        right = load_capture([shared], 'inside.pcap')

        pair = compare.compare_savefiles(
            left, right,
            [{'left_index': 0, 'right_index': 0,
              'left_offset': PAYLOAD_OFFSET + 4,
              'right_offset': PAYLOAD_OFFSET,
              'length': len(b'reconciled')}],
            left_source='external.pcap', right_source='inside.pcap')[0]

        self.assertEqual(len(pair.shared), 1)
        segment = pair.shared[0]
        self.assertTrue(segment.matched)
        self.assertEqual(segment.length, len(b'reconciled'))
        self.assertEqual(segment.left.offset, PAYLOAD_OFFSET + 4)
        self.assertEqual(segment.right.offset, PAYLOAD_OFFSET)
        self.assertEqual(segment.bytes_for('left'), b'reconciled')
        self.assertEqual(segment.bytes_for('right'), b'reconciled')
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_payload_window_maps_back_to_original_record(self):
        """A payload window keeps absolute offsets into the original packet."""
        payload = b'payload-window'
        frame = build_udp_frame(payload)
        capture = load_capture([frame], 'external.pcap')
        left = compare.CaptureRecord.from_packet(
            'left', 'external.pcap', 0, capture.packets[0],
            payload_offset=PAYLOAD_OFFSET)
        right = compare.CaptureRecord('right', 'inside.pcap', 0, payload)

        self.assertEqual(left.payload, payload)
        pair = compare.compare(left, right)
        segment = pair.shared[0]
        self.assertEqual(segment.left.offset, PAYLOAD_OFFSET)
        self.assertEqual(segment.left.end, PAYLOAD_OFFSET + len(payload))
        self.assertEqual(capture.packets[0].raw()[
            segment.left.offset:segment.left.end], payload)
        self.assertEqual(pair.summary()['shared_matched'], len(payload))

    def test_missing_on_both_sides_is_never_filled(self):
        """Two differently truncated records keep their own explicit gaps."""
        full = build_udp_frame(b'0123456789abcdefghij')
        left_cut = PAYLOAD_OFFSET + 4
        right_cut = PAYLOAD_OFFSET + 12
        left = load_capture([(full[:left_cut], len(full))], 'external.pcap')
        right = load_capture([(full[:right_cut], len(full))], 'inside.pcap')

        pair = compare.compare_savefiles(
            left, right, [(0, 0)],
            left_source='external.pcap', right_source='inside.pcap')[0]
        totals = pair.summary()

        self.assertEqual(totals['shared'], left_cut)
        self.assertEqual(totals['missing_left'], right_cut - left_cut)
        self.assertEqual(totals['missing_both'], len(full) - right_cut)
        self.assertEqual(totals['missing_right'], 0)
        self.assertEqual(totals['only_left'], 0)
        self.assertEqual(totals['only_right'], 0)

        for segment in pair.missing:
            for side in segment.missing_sides:
                self.assertIsNone(segment.bytes_for(side))
        both = [s for s in pair.missing if len(s.missing_sides) == 2]
        self.assertEqual(len(both), 1)
        self.assertEqual(both[0].bytes_for('left'), None)
        self.assertEqual(both[0].bytes_for('right'), None)
        self.assert_provenance(pair, {'left': left, 'right': right})

    def test_multiple_pairs_and_json_report(self):
        """Several explicitly paired records keep per-source conclusions."""
        first = build_udp_frame(b'first')
        second_left = build_udp_frame(b'second')
        second_right = build_udp_frame(b'secoNd')
        left = load_capture([first, second_left], 'external.pcap')
        right = load_capture([first, second_right], 'inside.pcap')

        report = compare.compare_savefiles(
            left, right, [(0, 0), (1, 1)],
            left_source='external.pcap', right_source='inside.pcap')

        self.assertEqual(len(report), 2)
        self.assertEqual(report.summary()['shared'],
                         len(first) + len(second_left))
        self.assertEqual(report.summary()['conflict'], 1)
        self.assertEqual(len(report.conflicts), 1)
        self.assertEqual(report.conflicts[0].left.source, 'external.pcap')
        self.assertEqual(report.conflicts[0].right.source, 'inside.pcap')

        encoded = json.dumps(report.to_dict())
        self.assertIn('external.pcap', encoded)
        self.assertIn('inside.pcap', encoded)

        text = report.describe()
        self.assertIn('external.pcap#1', text)
        self.assertIn('inside.pcap#1', text)
        self.assertIn('conflict', text)

    def test_explicit_length_limits_axis(self):
        """A supplied comparison length excludes bytes beyond the scope."""
        left_frame = build_udp_frame(b'abcdef')
        right_frame = build_udp_frame(b'abcXef')
        left = load_capture([left_frame], 'external.pcap')
        right = load_capture([right_frame], 'inside.pcap')

        pair = compare.compare_savefiles(
            left, right,
            [{'left_index': 0, 'right_index': 0,
              'length': PAYLOAD_OFFSET + 3}],
            left_source='external.pcap', right_source='inside.pcap')[0]

        self.assertEqual(pair.axis_end, PAYLOAD_OFFSET + 3)
        self.assertEqual(pair.summary()['conflict'], 0)
        self.assertEqual(pair.summary()['shared'], PAYLOAD_OFFSET + 3)

    def test_compare_payloads_without_savefile(self):
        """The raw-payload helper keeps explicit gaps and conflicts separate."""
        pair = compare.compare_payloads(
            b'abcd', b'abX', left_declared_len=6,
            left_source='external.bin', right_source='inside.bin')
        totals = pair.summary()

        self.assertEqual(totals['shared'], 3)
        self.assertEqual(totals['shared_matched'], 2)
        self.assertEqual(totals['conflict'], 1)
        self.assertEqual(totals['only_left'], 1)
        self.assertEqual(totals['missing_left'], 2)
        self.assertEqual(totals['missing_right'], 0)

        conflict = pair.conflicts[0]
        self.assertEqual(conflict.bytes_for('left'), b'c')
        self.assertEqual(conflict.bytes_for('right'), b'X')
        self.assertEqual(conflict.left.locator, 'external.bin#0')
        self.assertEqual(conflict.right.locator, 'inside.bin#0')
        for segment in pair.missing:
            self.assertIsNone(segment.bytes_for('left'))


if __name__ == '__main__':
    unittest.main()
