#!/usr/bin/env python
"""Tests for capture-point evidence summaries and accounting."""

import json
import os
import struct
import tempfile
import unittest

from pcapfile import evidence, linklayer, savefile
from pcapfile.test import protocols_linklayer_wifi as wifi_fixtures


ETHERNET_CAPTURE = os.path.join(
    os.path.dirname(__file__), 'test_data', 'http_conversation.pcap')


def _pcap_bytes(link_type, frames, tail=b''):
    data = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, link_type)
    for index, frame in enumerate(frames):
        data += struct.pack('<IIII', 1000 + index, index, len(frame), len(frame))
        data += frame
    return data + tail


def _wifi_pcap_bytes():
    return _pcap_bytes(127, [
        wifi_fixtures.PROBE_REQ_PACKET,
        wifi_fixtures.RTS_PACKET,
        wifi_fixtures.CTS_PACKET,
        wifi_fixtures.BEACON_PACKET,
        wifi_fixtures.DATA_AMSDU_WDS_PACKET,
    ])


def _strip_radiotap(frame):
    length = struct.unpack('<H', frame[2:4])[0]
    return frame[length:]


class TestCase(unittest.TestCase):
    """Validate evidence grouping, status accounting, and positions."""

    @classmethod
    def setUpClass(cls):
        print('[+] testing capture-point evidence summaries')

    def setUp(self):
        self.temp_paths = []

    def tearDown(self):
        for path in self.temp_paths:
            if os.path.exists(path):
                os.unlink(path)

    def write_temp(self, payload, suffix='.pcap'):
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        handle.write(payload)
        handle.close()
        self.temp_paths.append(handle.name)
        return handle.name

    def test_linktype_lookup_for_wifi(self):
        self.assertEqual(linklayer.lookup(127),
                         'LINKTYPE_IEEE802_11_RADIOTAP')
        self.assertEqual(linklayer.slookup(127), 'wifi')
        self.assertIsNotNone(linklayer.clookup(127))

    def test_ethernet_positions_and_levels(self):
        point = evidence.summarize_capture(ETHERNET_CAPTURE, label='eth-span')

        self.assertEqual(point.record_count, 28)
        self.assertEqual(point.status_counts[evidence.HIGHER_LAYER], 28)
        self.assertEqual(point.level_counts[evidence.LEVEL_TRANSPORT], 28)
        self.assertEqual(point.file_size, 4492)
        self.assertEqual(point.records[0].record_offset, 24)
        self.assertEqual(point.records[-1].data_end, 4492)
        self.assertEqual(point.higher_layer_units, 28)

        for record in point.records:
            self.assertEqual(record.status, evidence.HIGHER_LAYER)
            self.assertEqual(record.link_name, 'LINKTYPE_ETHERNET')
            self.assertEqual(record.captured_bytes, record.capture_len)

    def test_savefile_loads_wifi_link_layer(self):
        path = self.write_temp(_wifi_pcap_bytes())
        with open(path, 'rb') as capture:
            savefile_result = savefile.load_savefile(capture, layers=1)
        self.assertEqual(len(savefile_result.packets), 5)
        self.assertTrue(all(packet.packet is not None
                            for packet in savefile_result.packets))
        self.assertEqual(type(savefile_result.packets[-1].packet).__name__,
                         'QosData')

        raw_path = self.write_temp(_pcap_bytes(105, [
            _strip_radiotap(wifi_fixtures.DATA_AMSDU_WDS_PACKET),
        ]))
        with open(raw_path, 'rb') as capture:
            savefile_result = savefile.load_savefile(capture, layers=1)
        self.assertEqual(type(savefile_result.packets[0].packet).__name__,
                         'QosData')

    def test_mixed_package_accounting(self):
        wifi_path = self.write_temp(_wifi_pcap_bytes())
        report = evidence.summarize_package([
            ('eth-span', ETHERNET_CAPTURE),
            ('wifi-sensor', wifi_path),
        ])

        self.assertEqual(report.total_records, 33)
        self.assertEqual(report.status_counts[evidence.HIGHER_LAYER], 29)
        self.assertEqual(report.status_counts[evidence.LINK_ONLY], 4)
        self.assertEqual(report.unparsed_count, 0)
        self.assertEqual(report.higher_layer_units, 35)
        self.assertEqual(sum(report.status_counts.values()), 33)
        self.assertEqual(sum(point.record_count for point in report.points), 33)
        self.assertEqual(sum(run.count for run in report.reconciliation), 33)

        wifi = report.points[1]
        self.assertEqual(wifi.label, 'wifi-sensor')
        self.assertEqual(wifi.link_name, 'LINKTYPE_IEEE802_11_RADIOTAP')
        self.assertEqual(wifi.record_count, 5)
        self.assertEqual(wifi.status_counts[evidence.HIGHER_LAYER], 1)
        self.assertEqual(wifi.status_counts[evidence.LINK_ONLY], 4)
        self.assertEqual(wifi.records[-1].higher_units, 7)
        self.assertEqual(wifi.records[-1].level, evidence.LEVEL_TRANSPORT)
        self.assertEqual(wifi.file_size, 1501)
        self.assertEqual(wifi.records[-1].data_end, 1501)

        text = evidence.format_report(report)
        self.assertIn('eth-span', text)
        self.assertIn('wifi-sensor', text)
        self.assertIn('Evidence by source:', text)
        self.assertIn('IPv4/TCP=28', text)
        self.assertIn('Accounting: total=33', text)

    def test_unknown_link_and_truncated_tail_are_counted(self):
        unknown = self.write_temp(_pcap_bytes(999, [b'abc', b'def']))
        point = evidence.summarize_capture(unknown, label='unsupported')
        self.assertEqual(point.record_count, 2)
        self.assertEqual(point.status_counts[evidence.UNSUPPORTED_LINK], 2)
        self.assertEqual(point.unparsed_count, 2)

        frame = wifi_fixtures.PROBE_REQ_PACKET
        truncated = self.write_temp(_pcap_bytes(127, [frame], tail=b'12345678'))
        point = evidence.summarize_capture(truncated, label='truncated')
        self.assertEqual(point.record_count, 2)
        self.assertEqual(point.status_counts[evidence.LINK_ONLY], 1)
        self.assertEqual(point.status_counts[evidence.TRUNCATED], 1)
        self.assertEqual(point.unparsed_count, 1)
        self.assertEqual(point.records[-1].data_end, point.file_size)

    def test_layers_zero_is_an_explicit_status(self):
        point = evidence.summarize_capture(
            ETHERNET_CAPTURE, label='eth-span', layers=0)
        self.assertEqual(point.record_count, 28)
        self.assertEqual(point.status_counts[evidence.NOT_DECODED], 28)
        self.assertEqual(point.status_counts[evidence.HIGHER_LAYER], 0)
        self.assertEqual(point.unparsed_count, 28)

    def test_encrypted_wifi_payload_is_explicit(self):
        frame = bytearray(wifi_fixtures.DATA_AMSDU_WDS_PACKET)
        radiotap_len = struct.unpack('<H', frame[2:4])[0]
        frame[radiotap_len + 1] |= 0x40  # protected frame bit
        path = self.write_temp(_pcap_bytes(127, [bytes(frame)]))
        point = evidence.summarize_capture(path, label='wifi-secured')

        self.assertEqual(point.record_count, 1)
        self.assertEqual(point.status_counts[evidence.ENCRYPTED], 1)
        self.assertEqual(point.higher_layer_count, 0)
        self.assertEqual(point.unparsed_count, 0)

    def test_raw_80211_linktype_without_radiotap(self):
        path = self.write_temp(_pcap_bytes(105, [
            _strip_radiotap(wifi_fixtures.PROBE_REQ_PACKET),
            _strip_radiotap(wifi_fixtures.DATA_AMSDU_WDS_PACKET),
        ]))
        point = evidence.summarize_capture(path, label='wifi-raw')

        self.assertEqual(point.link_name, 'LINKTYPE_IEEE802_11')
        self.assertEqual(point.status_counts[evidence.LINK_ONLY], 1)
        self.assertEqual(point.status_counts[evidence.HIGHER_LAYER], 1)
        self.assertEqual(point.higher_layer_units, 7)

    def test_manifest_and_json_output(self):
        wifi_path = self.write_temp(_wifi_pcap_bytes())
        manifest_path = os.path.join(
            os.path.dirname(wifi_path), 'evidence-manifest.json')
        with open(manifest_path, 'w') as manifest:
            json.dump({'capture_points': [
                {'label': 'eth-span', 'path': ETHERNET_CAPTURE},
                {'label': 'wifi-sensor', 'path': wifi_path},
            ]}, manifest)
        self.temp_paths.append(manifest_path)

        sources = evidence.load_manifest(manifest_path)
        report = evidence.summarize_package(sources)
        self.assertEqual(report.total_records, 33)

        payload = report.to_dict(include_records=False)
        json.dumps(payload)
        self.assertEqual(payload['accounting']['sum_of_status_counts'], 33)
        self.assertEqual(payload['accounting']['sum_of_run_counts'], 33)

    def test_reconciliation_exposes_every_run(self):
        wifi_path = self.write_temp(_wifi_pcap_bytes())
        point = evidence.summarize_capture(wifi_path, label='wifi-sensor')
        runs = point.position_runs

        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0].ordinals, '1-4')
        self.assertEqual(runs[0].record_offsets, '24..386')
        self.assertEqual(runs[0].data_offsets, '40..884')
        self.assertEqual(runs[1].ordinals, '5')
        self.assertEqual(runs[1].record_offsets, '@885')
        self.assertEqual(runs[1].data_offsets, '901..1500')

        text = evidence.format_reconciliation(evidence.EvidenceReport([point], 3))
        self.assertIn('wifi-sensor', text)
        self.assertIn('901..1500', text)
