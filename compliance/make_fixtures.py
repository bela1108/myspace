"""Generate the demo fixture pcaps and registered-window config.

Two healthy captures, each missing one segment of its registered window:

* edge-a (uplink+downlink): W1 loses (T+18, T+40); W2 is heartbeat-only
  with gap (T+78, T+100); W3 is heartbeat-only (full coverage,
  zero subscriber bytes).
* edge-b (downlink only):   W1 loses (T+25, T+45); W2 has no capture at
  all; W3 is heartbeat-only.

Heartbeat packets stay outside the subscriber net: they prove the probe
was alive without counting as directional traffic.
"""

from __future__ import annotations

import json
import os
import socket

import dpkt

BASE_TS = 1_700_000_000.0
SUBSCRIBER_NET = "10.0.0.0/24"
SUBSCRIBER = "10.0.0.7"
REMOTE = "203.0.113.9"
PROBE_A = "192.0.2.1"
PROBE_B = "192.0.2.2"

UPLINK_PAYLOAD = 100
DOWNLINK_PAYLOAD = 500
HEARTBEAT_PAYLOAD = 32

WINDOWS = [
    {"name": "W1", "start": BASE_TS, "end": BASE_TS + 60},
    {"name": "W2", "start": BASE_TS + 60, "end": BASE_TS + 120},
    {"name": "W3", "start": BASE_TS + 120, "end": BASE_TS + 180},
]


def _packet(src, dst, payload_len):
    udp = dpkt.udp.UDP(sport=40000, dport=53, data=b"x" * payload_len)
    udp.ulen = 8 + payload_len
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=dpkt.ip.IP_PROTO_UDP,
        data=udp,
    )
    ip.len = 20 + udp.ulen
    return dpkt.ethernet.Ethernet(
        src=b"\x02\x00\x00\x00\x00\x01",
        dst=b"\x02\x00\x00\x00\x00\x02",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )


def _uplink(ts):
    return ts, _packet(SUBSCRIBER, REMOTE, UPLINK_PAYLOAD)


def _downlink(ts):
    return ts, _packet(REMOTE, SUBSCRIBER, DOWNLINK_PAYLOAD)


def _heartbeat(ts):
    return ts, _packet(PROBE_A, PROBE_B, HEARTBEAT_PAYLOAD)


def _every_second(start, end):
    """Inclusive 1 Hz timestamps from start to end."""
    ts = start
    while ts <= end + 1e-9:
        yield ts
        ts += 1.0


def _span(lo, hi):
    return _every_second(BASE_TS + lo, BASE_TS + hi)


def build_edge_a():
    records = []
    for i, ts in enumerate(_span(0, 18)):
        records.append(_uplink(ts) if i % 2 == 0 else _downlink(ts))
    for i, ts in enumerate(_span(40, 59)):
        records.append(_uplink(ts) if i % 2 == 0 else _downlink(ts))
    for ts in _span(60, 78):
        records.append(_heartbeat(ts))
    for ts in _span(100, 119):
        records.append(_heartbeat(ts))
    for ts in _span(120, 180):
        records.append(_heartbeat(ts))
    return records


def build_edge_b():
    records = []
    for ts in _span(0, 25):
        records.append(_downlink(ts))
    for ts in _span(45, 59):
        records.append(_downlink(ts))
    for ts in _span(120, 180):
        records.append(_heartbeat(ts))
    return records


def _write_pcap(path, records):
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_EN10MB)
        for ts, pkt in sorted(records, key=lambda item: item[0]):
            writer.writepkt(pkt, ts=ts)


def generate(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    edge_a = os.path.join(out_dir, "edge-a.pcap")
    edge_b = os.path.join(out_dir, "edge-b.pcap")
    _write_pcap(edge_a, build_edge_a())
    _write_pcap(edge_b, build_edge_b())
    config = {
        "subscriber_nets": [SUBSCRIBER_NET],
        "gap_tolerance_sec": 2.5,
        "full_coverage_ratio": 0.99,
        "capture_points": [
            {
                "name": "edge-a",
                "pcap": "edge-a.pcap",
                "responsibilities": ["uplink", "downlink"],
            },
            {
                "name": "edge-b",
                "pcap": "edge-b.pcap",
                "responsibilities": ["downlink"],
            },
        ],
        "windows": WINDOWS,
    }
    config_path = os.path.join(out_dir, "config.json")
    with open(config_path, "w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)
    return config_path


if __name__ == "__main__":
    print(generate(os.path.join(os.path.dirname(__file__), "fixtures")))
