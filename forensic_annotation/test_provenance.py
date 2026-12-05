#!/usr/bin/env python3
"""Rulings and regression tests for the field provenance annotation."""

from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

from forensic_annotation.provenance import (
    CLASS_MISSING,
    CLASS_PHYSICAL_READ,
    CLASS_RULE_DERIVED,
    COLUMN_KEYS,
    Ledger,
    build_annotation,
    internet_checksum,
    inspect_frame,
    new_row,
    write_outputs,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _row_by_id(result, evidence_id):
    for row in result["rows"]:
        if row["evidence_id"] == evidence_id:
            return row
    raise KeyError(evidence_id)


def _entries_for(result, evidence_id, field_name):
    return [entry for entry in result["ledger"]
            if entry["evidence_id"] == evidence_id
            and entry["field"] == field_name]


class ProvenanceAnnotationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = build_annotation(REPO_ROOT)
        cls.rows = {row["evidence_id"]: row for row in cls.result["rows"]}

    def test_evidence_bundle_shape(self):
        summary = self.result["summary"]
        self.assertEqual(len(summary["evidence"]), 3)
        self.assertEqual(summary["frame_rows"], 30)
        self.assertEqual(len(self.result["column_spec"]), len(COLUMN_KEYS))
        for cls in (CLASS_PHYSICAL_READ, CLASS_RULE_DERIVED, CLASS_MISSING):
            self.assertIn(cls, summary["class_counts"])

    def test_http_pcap_all_frames_complete_and_crosschecked(self):
        pcap_rows = [row for eid, row in self.rows.items()
                     if eid.startswith("E1#")]
        self.assertEqual(len(pcap_rows), 28)
        for row in pcap_rows:
            self.assertEqual(row["record_truncated"], "false")
            self.assertEqual(row["ip_l3_truncated"], "false")
            self.assertEqual(row["transport_truncated"], "false")
            self.assertEqual(row["ip_checksum_valid"], "valid")
            self.assertEqual(row["tcp_checksum_valid"], "valid")
            self.assertTrue(row["flow_five_tuple"])

        first = self.rows["E1#f00"]
        self.assertEqual(first["ip_src"], "192.168.54.1")
        self.assertEqual(first["ip_dst"], "192.168.54.2")
        self.assertEqual(first["tcp_src_port"], 41852)
        self.assertEqual(first["tcp_dst_port"], 80)
        self.assertEqual(first["tcp_flags_str"], "S")
        self.assertEqual(first["tcp_seq"], 223930318)
        self.assertEqual(first["tcp_window"], 29200)
        self.assertEqual(first["tcp_checksum"], "0xd2f6")

        get_frame = self.rows["E1#f03"]
        self.assertIn("GET /?q=1 HTTP/1.1", get_frame["app_summary"])
        self.assertIn("Host=192.168.54.1:8080", get_frame["app_summary"])

        cross = self.result["summary"]["pypcapfile_crosscheck"]
        self.assertEqual(cross["mismatch"], 0)
        self.assertGreaterEqual(cross["match"], 700)
        self.assertEqual(cross["pypcapfile_raises_struct_error"], 1)

    def test_short_fragment_keeps_complete_l3_fields(self):
        short = self.rows["E2"]
        self.assertEqual(short["container"], "raw-ipv4")
        self.assertEqual(short["ip_version"], 4)
        self.assertEqual(short["ip_ihl"], 5)
        self.assertEqual(short["ip_header_len"], 20)
        self.assertEqual(short["ip_total_len"], 64)
        self.assertEqual(short["ip_id"], 0xdf0f)
        self.assertEqual(short["ip_flags"], 2)
        self.assertEqual(short["ip_flags_name"], "DF")
        self.assertEqual(short["ip_frag_off"], 0)
        self.assertEqual(short["ip_ttl"], 64)
        self.assertEqual(short["ip_protocol"], 6)
        self.assertEqual(short["ip_protocol_name"], "TCP")
        self.assertEqual(short["ip_checksum"], "0xc5bc")
        self.assertEqual(short["ip_checksum_valid"], "valid")
        self.assertEqual(short["ip_src"], "192.168.2.47")
        self.assertEqual(short["ip_dst"], "173.194.37.82")
        self.assertEqual(short["ip_captured_bytes"], 20)
        self.assertEqual(short["ip_declared_payload"], 44)
        self.assertEqual(short["ip_l3_truncated"], "true")
        self.assertEqual(short["transport_truncated"], "true")
        self.assertEqual(short["tcp_src_port"], "")
        self.assertEqual(short["tcp_dst_port"], "")
        self.assertEqual(short["tcp_flags"], "")
        self.assertEqual(short["flow_five_tuple"], "")
        self.assertIn("归档核对", short["source_combo"])

        src_read = _entries_for(self.result, "E2", "ip.src_u32")
        self.assertTrue(src_read and src_read[0]["provenance"] == CLASS_PHYSICAL_READ)
        tcp_port = _entries_for(self.result, "E2", "tcp.src_port")
        self.assertTrue(tcp_port and tcp_port[0]["provenance"] == CLASS_MISSING)
        self.assertIn("struct.error", tcp_port[0]["rule"])
        self.assertEqual(tcp_port[0]["crosscheck"],
                         "pypcapfile_raises_struct_error")

        findings = self.result["summary"]["truncation_findings"]
        self.assertTrue(any(f["evidence_id"] == "E2" for f in findings))

    def test_full_frame_crosschecks_against_pypcapfile(self):
        full = self.rows["E3"]
        self.assertEqual(full["eth_dst"], "01:02:03:04:05:06")
        self.assertEqual(full["eth_src"], "ff:ee:dd:cc:bb:aa")
        self.assertEqual(full["eth_type"], "0x0800")
        self.assertEqual(full["ip_src"], "173.194.37.82")
        self.assertEqual(full["ip_dst"], "192.168.2.47")
        self.assertEqual(full["tcp_src_port"], 80)
        self.assertEqual(full["tcp_dst_port"], 63964)
        self.assertEqual(full["tcp_flags"], "SYN,ACK")
        self.assertEqual(full["tcp_flags_str"], "SA")
        self.assertEqual(full["tcp_data_offset"], 40)
        self.assertEqual(full["tcp_window"], 14180)
        self.assertEqual(full["tcp_checksum"], "0x1b07")
        self.assertEqual(full["tcp_checksum_valid"], "valid")
        self.assertEqual(full["ip_checksum_valid"], "valid")
        self.assertIn("MSS=1430", full["tcp_options"])
        self.assertEqual(full["transport_truncated"], "false")

    def test_synthetic_truncated_ethernet_short_frame(self):
        eth_header = (REPO_ROOT / "samples" / "full_frame_ip_tcp.pkt").read_bytes()[:14]
        ip_fragment = (REPO_ROOT / "samples" / "ip.pkt").read_bytes()
        raw = eth_header + ip_fragment
        ledger = Ledger()
        row = new_row("SYNTH", "synthetic/truncated-eth+ip.pkt", 0,
                      "pcap+ethernet")
        facts = inspect_frame(
            evidence_id="SYNTH", artifact="synthetic/truncated", frame_no=0,
            raw=raw, linktype=1, record=None, ledger=ledger, row=row)
        self.assertTrue(facts["l3_complete"])
        self.assertTrue(facts["truncated_l3"])
        self.assertTrue(facts["truncated_transport"])
        self.assertEqual(row["eth_dst"], "01:02:03:04:05:06")
        self.assertEqual(row["ip_src"], "192.168.2.47")
        self.assertEqual(row["tcp_src_port"], "")
        self.assertEqual(row["tcp_seq"], "")
        missing_tcp = [e for e in ledger.entries
                       if e["layer"] == "tcp" and e["provenance"] == CLASS_MISSING]
        self.assertGreaterEqual(len(missing_tcp), 10)

    def test_outputs_round_trip_and_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_outputs(self.result, tmp)
            table_path = paths["frame_table"]
            with table_path.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                table_rows = list(reader)
                self.assertEqual(reader.fieldnames, COLUMN_KEYS)
            self.assertEqual(len(table_rows), 30)
            short_row = next(r for r in table_rows if r["evidence_id"] == "E2")
            self.assertEqual(short_row["tcp_src_port"], "")
            self.assertEqual(short_row["ip_src"], "192.168.2.47")

            with paths["field_provenance"].open(encoding="utf-8", newline="") as handle:
                ledger_rows = list(csv.DictReader(handle))
            self.assertTrue(any(
                r["evidence_id"] == "E2" and r["field"] == "tcp.src_port"
                and r["provenance"] == CLASS_MISSING for r in ledger_rows))

            with paths["column_provenance"].open(encoding="utf-8", newline="") as handle:
                columns = list(csv.DictReader(handle))
            self.assertEqual(len(columns), len(COLUMN_KEYS))
            for column in columns:
                self.assertIn(column["provenance_class"],
                              {CLASS_PHYSICAL_READ, CLASS_RULE_DERIVED, CLASS_MISSING})

            summary_text = paths["summary"].read_text(encoding="utf-8")
            self.assertIn("backfilled_transport_inadmissible", summary_text)

    def test_no_unsourced_transport_values_on_short_frame(self):
        short = self.rows["E2"]
        transport_columns = [
            "tcp_src_port", "tcp_dst_port", "tcp_seq", "tcp_ack",
            "tcp_flags_raw", "tcp_flags", "tcp_flags_str", "tcp_window",
            "tcp_checksum", "tcp_urgent", "tcp_options", "tcp_service",
        ]
        for column in transport_columns:
            self.assertEqual(short[column], "", column)

    def test_synthetic_udp_frame_and_truncated_udp_header(self):
        import struct

        udp_payload = b"hello"
        udp_len = 8 + len(udp_payload)
        udp_header = struct.pack("!HHHH", 12345, 53, udp_len, 0)
        udp_segment = udp_header + udp_payload
        src_u32 = struct.unpack("!I", bytes([1, 2, 3, 4]))[0]
        dst_u32 = struct.unpack("!I", bytes([5, 6, 7, 8]))[0]
        ip_total = 20 + len(udp_segment)
        ip_header_no_sum = struct.pack(
            "!BBHHHBBHII", 0x45, 0, ip_total, 0x1234, 0, 64, 17, 0,
            src_u32, dst_u32)
        ip_sum = internet_checksum(ip_header_no_sum)
        ip_header = struct.pack(
            "!BBHHHBBHII", 0x45, 0, ip_total, 0x1234, 0, 64, 17,
            ip_sum, src_u32, dst_u32)
        ethernet = bytes([0x0a] * 6) + bytes([0x0b] * 6) + struct.pack("!H", 0x0800)
        full_frame = ethernet + ip_header + udp_segment

        ledger = Ledger()
        row = new_row("SYNTH-UDP", "synthetic/udp", 0, "raw-ethernet")
        inspect_frame(evidence_id="SYNTH-UDP", artifact="synthetic/udp",
                      frame_no=0, raw=full_frame, linktype=1, record=None,
                      ledger=ledger, row=row)
        self.assertEqual(row["ip_protocol"], 17)
        self.assertEqual(row["ip_protocol_name"], "UDP")
        self.assertEqual(row["udp_src_port"], 12345)
        self.assertEqual(row["udp_dst_port"], 53)
        self.assertEqual(row["udp_len"], udp_len)
        self.assertEqual(row["udp_checksum"], "0x0000")
        self.assertIn("raw(5 bytes): 68656c6c6f", row["app_summary"])
        self.assertTrue(any(
            e["field"] == "udp.src_port"
            and e["provenance"] == CLASS_PHYSICAL_READ
            for e in ledger.entries))
        self.assertTrue(row["flow_five_tuple"].endswith("/udp"))

        truncated = ethernet + ip_header + udp_segment[:3]
        ledger2 = Ledger()
        row2 = new_row("SYNTH-UDP-SHORT", "synthetic/udp-short", 1,
                       "raw-ethernet")
        facts = inspect_frame(evidence_id="SYNTH-UDP-SHORT",
                             artifact="synthetic/udp-short", frame_no=1,
                             raw=truncated, linktype=1, record=None,
                             ledger=ledger2, row=row2)
        self.assertTrue(facts["truncated_transport"])
        self.assertEqual(row2["udp_src_port"], "")
        self.assertTrue(any(
            e["field"] == "udp.src_port"
            and e["provenance"] == CLASS_MISSING
            for e in ledger2.entries))

    def test_report_artifact_present(self):
        report = REPO_ROOT / "forensic_annotation" / "FIELD_PROVENANCE_REPORT.md"
        self.assertTrue(report.exists())
        text = report.read_text(encoding="utf-8")
        for keyword in ("物理读到", "解释规则派生", "资料缺失",
                        "归档核对", "身份采信", "pypcapfile"):
            self.assertIn(keyword, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
