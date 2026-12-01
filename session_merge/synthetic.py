"""Deterministic dual-point synthetic pcap + mapping-event fixture.

The fixture exercises every rule the evidence service must implement:

* ``main``   -- one legitimate session captured at both points around an
  upgraded gateway; an explicit ``change`` mapping proves the NAT translation;
  includes a TCP retransmission;
* ``cont``   -- the same inner five-tuple is reused by two TCP incarnations
  before/after the upgrade; the old/new mapping events translate them to
  *different* outer five-tuples.  They are two evidence segments linked as a
  same-five-tuple continuation, never one connection;
* ``negative`` -- two sessions with identical/near-identical TCP sequences
  and payloads but **no** mapping event linking the endpoints.  They must be
  rejected as a merge (``no_mapping_proof``) and stay separate;
* ``unproven_leg`` -- a complete mapping whose outer endpoint has no capture
  at the other point (missing endpoint) -> ``unproven``;
* ``unproven_mapping`` -- mapping event with missing ports while both legs
  exist -> ``unproven`` (endpoint incomplete);
* ``duplicate`` -- the exact same packets collected by both points on a
  shared span -> ``duplicate_capture`` dedup.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dpkt.tcp

from .models import Endpoint, MappingEvent
from .mappings import write_mapping_events
from .pcap_io import build_tcp_frame, write_pcap

# Fixed clock so the fixture is reproducible and tests are stable.
BASE_TS = 1764600000.0
UPGRADE_AT = BASE_TS + 120.0
WINDOW_END = BASE_TS + 1000.0

POINT_LAN = "cp-lan"
POINT_WAN = "cp-wan"

MAC_LAN_CLIENT = b"\x02\x00\x00\x00\x00\x10"
MAC_LAN_GATEWAY = b"\x02\x00\x00\x00\x00\x01"
MAC_WAN_GATEWAY = b"\x02\x00\x00\x00\x00\x02"
MAC_WAN_UPSTREAM = b"\x02\x00\x00\x00\x00\x03"
MAC_DUP_HOST_A = b"\x02\x00\x00\x00\x00\x20"
MAC_DUP_HOST_B = b"\x02\x00\x00\x00\x00\x21"

LAN_PCAP_NAME = "cp_lan.pcap"
WAN_PCAP_NAME = "cp_wan.pcap"
MAPPINGS_NAME = "mapping_events.jsonl"
MANIFEST_NAME = "scenario_manifest.json"

WAN_OFFSET = 0.0006
DUP_OFFSET = 0.0004


@dataclass
class LogicalSegment:
    dt: float
    c2s: bool
    flags: int
    seq: int
    ack: int
    payload: bytes = b""


class TcpScript:
    """Small deterministic TCP conversation script with correct seq/ack."""

    def __init__(self, isn_c: int, isn_s: int):
        self.isn_c = isn_c
        self.isn_s = isn_s
        self.c_next = isn_c + 1
        self.s_next = isn_s + 1
        self.segments: List[LogicalSegment] = []
        self._last_data: Optional[LogicalSegment] = None

    def syn(self, dt: float) -> "TcpScript":
        self.segments.append(LogicalSegment(
            dt=dt, c2s=True, flags=dpkt.tcp.TH_SYN, seq=self.isn_c, ack=0))
        return self

    def synack(self, dt: float) -> "TcpScript":
        self.segments.append(LogicalSegment(
            dt=dt, c2s=False, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK,
            seq=self.isn_s, ack=self.isn_c + 1))
        return self

    def ack(self, dt: float, c2s: bool) -> "TcpScript":
        if c2s:
            self.segments.append(LogicalSegment(
                dt=dt, c2s=True, flags=dpkt.tcp.TH_ACK,
                seq=self.c_next, ack=self.s_next))
        else:
            self.segments.append(LogicalSegment(
                dt=dt, c2s=False, flags=dpkt.tcp.TH_ACK,
                seq=self.s_next, ack=self.c_next))
        return self

    def data(self, dt: float, c2s: bool, payload: bytes,
             flags: int = dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK) -> "TcpScript":
        if c2s:
            segment = LogicalSegment(
                dt=dt, c2s=True, flags=flags, seq=self.c_next, ack=self.s_next,
                payload=payload)
            self.c_next += len(payload)
        else:
            segment = LogicalSegment(
                dt=dt, c2s=False, flags=flags, seq=self.s_next, ack=self.c_next,
                payload=payload)
            self.s_next += len(payload)
        self.segments.append(segment)
        self._last_data = segment
        return self

    def retransmit_last(self, dt: float) -> "TcpScript":
        """Re-emit the most recent data segment with identical sequence."""
        if self._last_data is None:
            raise RuntimeError("no data segment to retransmit")
        original = self._last_data
        self.segments.append(LogicalSegment(
            dt=dt, c2s=original.c2s, flags=original.flags,
            seq=original.seq, ack=original.ack, payload=original.payload))
        return self

    def fin(self, dt: float, c2s: bool) -> "TcpScript":
        if c2s:
            self.segments.append(LogicalSegment(
                dt=dt, c2s=True, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK,
                seq=self.c_next, ack=self.s_next))
            self.c_next += 1
        else:
            self.segments.append(LogicalSegment(
                dt=dt, c2s=False, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK,
                seq=self.s_next, ack=self.c_next))
            self.s_next += 1
        return self

    def handshake_and_close(self, *, data_c2s: List[Tuple[float, bytes]],
                            data_s2c: List[Tuple[float, bytes]],
                            close_dt: float = 0.09) -> "TcpScript":
        """Convenience: 3-way handshake, data, orderly FIN close."""
        self.syn(0.0)
        self.synack(0.001)
        self.ack(0.002, c2s=True)
        for dt, payload in data_c2s:
            self.data(dt, True, payload)
        for dt, payload in data_s2c:
            self.data(dt, False, payload)
        self.fin(close_dt, True)
        self.ack(close_dt + 0.001, c2s=False)
        self.fin(close_dt + 0.010, False)
        self.ack(close_dt + 0.011, c2s=True)
        return self


def materialize(
    script: TcpScript,
    *,
    base_ts: float,
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
    client_mac: bytes,
    server_mac: bytes,
    ts_offset: float = 0.0,
) -> List[Tuple[float, bytes]]:
    """Render a logical script into dpkt Ethernet frames for one vantage."""
    frames: List[Tuple[float, bytes]] = []
    for segment in script.segments:
        ts = base_ts + segment.dt + ts_offset
        if segment.c2s:
            frame = build_tcp_frame(
                ts=ts, src_ip=client_ip, src_port=client_port,
                dst_ip=server_ip, dst_port=server_port,
                seq=segment.seq, ack=segment.ack, flags=segment.flags,
                payload=segment.payload, src_mac=client_mac, dst_mac=server_mac)
        else:
            frame = build_tcp_frame(
                ts=ts, src_ip=server_ip, src_port=server_port,
                dst_ip=client_ip, dst_port=client_port,
                seq=segment.seq, ack=segment.ack, flags=segment.flags,
                payload=segment.payload, src_mac=server_mac, dst_mac=client_mac)
        frames.append(frame)
    return frames


def _mapping_events() -> List[MappingEvent]:
    return [
        MappingEvent(
            event_id="map-main-old", gateway_id="gw-edge-01", kind="create",
            timestamp=BASE_TS,
            valid_from=BASE_TS, valid_to=UPGRADE_AT,
            inside=Endpoint("10.0.0.20", 50000),
            outside=Endpoint("198.51.100.20", 33000),
            note="mapping before gateway upgrade"),
        MappingEvent(
            event_id="map-main-new", gateway_id="gw-edge-01", kind="change",
            timestamp=UPGRADE_AT, valid_from=UPGRADE_AT, valid_to=WINDOW_END,
            inside=Endpoint("10.0.0.20", 50000),
            outside=Endpoint("198.51.100.20", 49152),
            replaces="map-main-old",
            note="gateway upgrade replaced the address mapping"),
        MappingEvent(
            event_id="map-cont-old", gateway_id="gw-edge-01", kind="create",
            timestamp=BASE_TS, valid_from=BASE_TS, valid_to=UPGRADE_AT,
            inside=Endpoint("10.0.0.30", 41000),
            outside=Endpoint("198.51.100.30", 55000),
            note="same inner five-tuple, old outer mapping"),
        MappingEvent(
            event_id="map-cont-new", gateway_id="gw-edge-01", kind="change",
            timestamp=UPGRADE_AT, valid_from=UPGRADE_AT, valid_to=WINDOW_END,
            inside=Endpoint("10.0.0.30", 41000),
            outside=Endpoint("198.51.100.30", 41000),
            replaces="map-cont-old",
            note="same inner five-tuple reused after upgrade with new outer mapping"),
        MappingEvent(
            event_id="map-decoy-adjacent-port", gateway_id="gw-edge-01", kind="create",
            timestamp=BASE_TS, valid_from=BASE_TS, valid_to=WINDOW_END,
            inside=Endpoint("10.0.0.40", 44001),
            outside=Endpoint("198.51.100.40", 44001),
            note="adjacent-port decoy; must not prove the 44000 negative pair"),
        MappingEvent(
            event_id="map-unproven-52000", gateway_id="gw-edge-01", kind="create",
            timestamp=UPGRADE_AT, valid_from=UPGRADE_AT, valid_to=WINDOW_END,
            inside=Endpoint("10.0.0.50", 52000),
            outside=Endpoint("198.51.100.50", 52000),
            note="mapping exists but the outer capture is missing"),
        MappingEvent(
            event_id="map-incomplete-60000", gateway_id="gw-edge-01", kind="create",
            timestamp=UPGRADE_AT, valid_from=UPGRADE_AT, valid_to=WINDOW_END,
            inside=Endpoint("10.0.0.60", None),
            outside=Endpoint("198.51.100.60", None),
            note="mapping record missing endpoint ports; cannot prove five-tuple"),
    ]


def _build_scripts() -> Dict[str, Any]:
    """Return ``(lan_frames, wan_frames, scenario_info)`` material."""
    lan_frames: List[Tuple[float, bytes]] = []
    wan_frames: List[Tuple[float, bytes]] = []
    scenarios: Dict[str, Any] = {}

    # --- main proven session with one retransmission --------------------
    main = TcpScript(isn_c=100000, isn_s=900000)
    main.syn(0.0).synack(0.001).ack(0.002, c2s=True)
    main.data(0.010, True, b"GET /evidence/session-py150-022 HTTP/1.1\r\n"
                                 b"Host: gw.example\r\n\r\n")
    main.retransmit_last(0.050)
    main.data(0.060, True, b"X-Evidence-Id: dual-point-022\r\n"
                          b"X-Mapping-Proof: explicit-event\r\n\r\n")
    main.data(0.070, False, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                            b"Content-Length: 14\r\n\r\nEVIDENCE-MERGE")
    main.ack(0.080, c2s=True)
    main.fin(0.090, True).ack(0.091, c2s=False).fin(0.100, False).ack(0.101, c2s=True)
    lan_frames += materialize(
        main, base_ts=BASE_TS + 150.0, client_ip="10.0.0.20", client_port=50000,
        server_ip="203.0.113.10", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    wan_frames += materialize(
        main, base_ts=BASE_TS + 150.0, client_ip="198.51.100.20", client_port=49152,
        server_ip="203.0.113.10", server_port=80,
        client_mac=MAC_WAN_GATEWAY, server_mac=MAC_WAN_UPSTREAM,
        ts_offset=WAN_OFFSET)
    scenarios["main"] = {
        "description": "Legitimate session merged via map-main-new; includes one retransmit",
        "lan_tuple": "10.0.0.20:50000 -> 203.0.113.10:80",
        "wan_tuple": "198.51.100.20:49152 -> 203.0.113.10:80",
        "mapping_event": "map-main-new",
        "expected_status": "proven",
        "expected_basis": "mapping_event",
        "script_segments": len(main.segments),
    }

    # --- continuation incarnation 1: before upgrade, old outer mapping ---
    cont1 = TcpScript(isn_c=300100, isn_s=300200)
    cont1.handshake_and_close(
        data_c2s=[(0.010, b"CONTINUATION-INCARNATION-ONE\r\n")],
        data_s2c=[(0.020, b"OLD-MAPPING-GENERATION\r\n")],
        close_dt=0.030)
    lan_frames += materialize(
        cont1, base_ts=BASE_TS + 90.0, client_ip="10.0.0.30", client_port=41000,
        server_ip="203.0.113.20", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    wan_frames += materialize(
        cont1, base_ts=BASE_TS + 90.0, client_ip="198.51.100.30", client_port=55000,
        server_ip="203.0.113.20", server_port=80,
        client_mac=MAC_WAN_GATEWAY, server_mac=MAC_WAN_UPSTREAM,
        ts_offset=WAN_OFFSET)
    scenarios["continuation_old"] = {
        "description": "Same inner 5-tuple incarnation #1 under map-cont-old",
        "lan_tuple": "10.0.0.30:41000 -> 203.0.113.20:80",
        "wan_tuple": "198.51.100.30:55000 -> 203.0.113.20:80",
        "mapping_event": "map-cont-old",
        "expected_status": "proven",
        "expected_basis": "mapping_event",
        "script_segments": len(cont1.segments),
    }

    # --- continuation incarnation 2: after upgrade, new outer mapping ----
    cont2 = TcpScript(isn_c=700100, isn_s=700200)
    cont2.handshake_and_close(
        data_c2s=[(0.010, b"CONTINUATION-INCARNATION-TWO\r\n")],
        data_s2c=[(0.020, b"NEW-MAPPING-GENERATION-AFTER-UPGRADE\r\n")],
        close_dt=0.030)
    lan_frames += materialize(
        cont2, base_ts=BASE_TS + 160.0, client_ip="10.0.0.30", client_port=41000,
        server_ip="203.0.113.20", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    wan_frames += materialize(
        cont2, base_ts=BASE_TS + 160.0, client_ip="198.51.100.30", client_port=41000,
        server_ip="203.0.113.20", server_port=80,
        client_mac=MAC_WAN_GATEWAY, server_mac=MAC_WAN_UPSTREAM,
        ts_offset=WAN_OFFSET)
    scenarios["continuation_new"] = {
        "description": "Same inner 5-tuple incarnation #2 under map-cont-new (new ISN)",
        "lan_tuple": "10.0.0.30:41000 -> 203.0.113.20:80",
        "wan_tuple": "198.51.100.30:41000 -> 203.0.113.20:80",
        "mapping_event": "map-cont-new",
        "expected_status": "proven",
        "expected_basis": "mapping_event",
        "script_segments": len(cont2.segments),
    }

    # --- negative control: sequence look-alike, no mapping proof -------
    negative = TcpScript(isn_c=510000, isn_s=520000)
    negative.handshake_and_close(
        data_c2s=[
            (0.010, b"NEGATIVE-CONTROL-SEQ-MATCH-AAAA\r\n"),
            (0.020, b"NEGATIVE-CONTROL-SEQ-MATCH-BBBB\r\n"),
        ],
        data_s2c=[(0.030, b"LOOK-ALIKE-RESPONSE-CCCC\r\n")],
        close_dt=0.040)
    lan_frames += materialize(
        negative, base_ts=BASE_TS + 200.0, client_ip="10.0.0.40", client_port=44000,
        server_ip="203.0.113.30", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    wan_frames += materialize(
        negative, base_ts=BASE_TS + 200.0, client_ip="198.51.100.40", client_port=44000,
        server_ip="203.0.113.30", server_port=80,
        client_mac=MAC_WAN_GATEWAY, server_mac=MAC_WAN_UPSTREAM,
        ts_offset=WAN_OFFSET + 0.0001)
    scenarios["negative_sequence_lookalike"] = {
        "description": "Similar/identical sequences across points but NO mapping event",
        "lan_tuple": "10.0.0.40:44000 -> 203.0.113.30:80",
        "wan_tuple": "198.51.100.40:44000 -> 203.0.113.30:80",
        "mapping_event": None,
        "decoy_mapping": "map-decoy-adjacent-port (port 44001, must not match)",
        "expected_status": "rejected_no_mapping_proof",
        "expected_separate_sessions": 2,
        "script_segments": len(negative.segments),
    }

    # --- unproven: mapping present, outer capture missing ---------------
    unproven_leg = TcpScript(isn_c=600000, isn_s=610000)
    unproven_leg.handshake_and_close(
        data_c2s=[(0.010, b"MISSING-PEER-CAPTURE-SCENARIO\r\n")],
        data_s2c=[(0.020, b"NO-OUTER-POINT-PACKETS\r\n")],
        close_dt=0.030)
    lan_frames += materialize(
        unproven_leg, base_ts=BASE_TS + 250.0, client_ip="10.0.0.50", client_port=52000,
        server_ip="203.0.113.50", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    scenarios["unproven_missing_leg"] = {
        "description": "Mapping proves translation but the other point has no endpoint capture",
        "lan_tuple": "10.0.0.50:52000 -> 203.0.113.50:80",
        "wan_tuple": "198.51.100.50:52000 -> 203.0.113.50:80 (absent from pcap)",
        "mapping_event": "map-unproven-52000",
        "expected_status": "unproven",
        "expected_reason": "missing_endpoint_capture",
        "script_segments": len(unproven_leg.segments),
    }

    # --- unproven: mapping event missing endpoint ports -----------------
    incomplete = TcpScript(isn_c=620000, isn_s=630000)
    incomplete.handshake_and_close(
        data_c2s=[(0.010, b"INCOMPLETE-MAPPING-ENDPOINT\r\n")],
        data_s2c=[(0.020, b"IP-ONLY-MAPPING-RECORD\r\n")],
        close_dt=0.030)
    incomplete_frames_lan = materialize(
        incomplete, base_ts=BASE_TS + 280.0, client_ip="10.0.0.60", client_port=60000,
        server_ip="203.0.113.60", server_port=80,
        client_mac=MAC_LAN_CLIENT, server_mac=MAC_LAN_GATEWAY)
    incomplete_frames_wan = materialize(
        incomplete, base_ts=BASE_TS + 280.0, client_ip="198.51.100.60", client_port=60000,
        server_ip="203.0.113.60", server_port=80,
        client_mac=MAC_WAN_GATEWAY, server_mac=MAC_WAN_UPSTREAM,
        ts_offset=WAN_OFFSET)
    lan_frames += incomplete_frames_lan
    wan_frames += incomplete_frames_wan
    scenarios["unproven_incomplete_mapping"] = {
        "description": "Both captures exist but the mapping event omits ports",
        "lan_tuple": "10.0.0.60:60000 -> 203.0.113.60:80",
        "wan_tuple": "198.51.100.60:60000 -> 203.0.113.60:80",
        "mapping_event": "map-incomplete-60000 (ports null)",
        "expected_status": "unproven",
        "expected_reason": "mapping_endpoint_incomplete",
        "script_segments": len(incomplete.segments),
    }

    # --- duplicate collection: identical packets at both points ---------
    duplicate = TcpScript(isn_c=700000, isn_s=710000)
    duplicate.handshake_and_close(
        data_c2s=[(0.010, b"DUPLICATE-COLLECTION-PAYLOAD-0001\r\n")],
        data_s2c=[(0.020, b"DUPLICATE-COLLECTION-REPLY-0002\r\n")],
        close_dt=0.030)
    dup_lan = materialize(
        duplicate, base_ts=BASE_TS + 320.0, client_ip="172.16.0.10", client_port=51000,
        server_ip="172.16.0.20", server_port=80,
        client_mac=MAC_DUP_HOST_A, server_mac=MAC_DUP_HOST_B)
    dup_wan = materialize(
        duplicate, base_ts=BASE_TS + 320.0, client_ip="172.16.0.10", client_port=51000,
        server_ip="172.16.0.20", server_port=80,
        client_mac=MAC_DUP_HOST_A, server_mac=MAC_DUP_HOST_B,
        ts_offset=DUP_OFFSET)
    lan_frames += dup_lan
    wan_frames += dup_wan
    scenarios["duplicate_collection"] = {
        "description": "Same wire packets collected by both points (identical 5-tuple)",
        "tuple": "172.16.0.10:51000 <-> 172.16.0.20:80",
        "mapping_event": None,
        "expected_status": "proven",
        "expected_basis": "packet_identity",
        "expected_duplicate_pairs": len(duplicate.segments),
        "script_segments": len(duplicate.segments),
    }

    return {
        "lan_frames": lan_frames,
        "wan_frames": wan_frames,
        "events": _mapping_events(),
        "scenarios": scenarios,
        "counts": {
            POINT_LAN: len(lan_frames),
            POINT_WAN: len(wan_frames),
            "mapping_events": len(_mapping_events()),
        },
    }


def build_fixture(outdir: str | Path) -> Dict[str, Any]:
    """Generate the full dual-point fixture under ``outdir``."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    material = _build_scripts()
    lan_path = write_pcap(outdir / LAN_PCAP_NAME, material["lan_frames"])
    wan_path = write_pcap(outdir / WAN_PCAP_NAME, material["wan_frames"])
    mappings_path = write_mapping_events(outdir / MAPPINGS_NAME, material["events"])
    manifest = {
        "fixture": "dual_point_gateway_mapping_evidence",
        "generator": "session_merge.synthetic",
        "base_ts": BASE_TS,
        "upgrade_at": UPGRADE_AT,
        "points": {
            POINT_LAN: {"pcap": LAN_PCAP_NAME, "role": "inner/gateway-LAN tap"},
            POINT_WAN: {"pcap": WAN_PCAP_NAME, "role": "outer/gateway-WAN tap"},
        },
        "files": {
            "lan_pcap": str(lan_path.name),
            "wan_pcap": str(wan_path.name),
            "mapping_events": MAPPINGS_NAME,
        },
        "counts": material["counts"],
        "scenarios": material["scenarios"],
        "guardrail": (
            "negative_sequence_lookalike has similar TCP sequences but no mapping "
            "event; the service must keep it as two standalone sessions with a "
            "rejected no_mapping_proof decision"
        ),
    }
    manifest_path = outdir / MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                            encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    manifest["lan_pcap_path"] = str(lan_path)
    manifest["wan_pcap_path"] = str(wan_path)
    manifest["mappings_path"] = str(mappings_path)
    return manifest
