"""dpkt-based pcap reading and frame construction for the offline service."""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

import dpkt

from .models import PointPacket


def inet_aton(ip: str) -> bytes:
    return socket.inet_aton(ip)


def read_pcap(path: str | Path, point_id: str) -> List[PointPacket]:
    """Read a libpcap file and extract TCP/IPv4 packet records.

    Non-IPv4/non-TCP frames are skipped (the evidence service focuses on TCP
    sessions); the pcap itself is parsed entirely with dpkt.
    """
    packets: List[PointPacket] = []
    path = Path(path)
    with path.open("rb") as handle:
        reader = dpkt.pcap.Reader(handle)
        datalink = reader.datalink()
        for index, (ts, raw) in enumerate(reader):
            record = _parse_frame(raw, ts, point_id, index, datalink)
            if record is not None:
                packets.append(record)
    return packets


def _parse_frame(
    raw: bytes, ts: float, point_id: str, index: int, datalink: int
) -> Optional[PointPacket]:
    try:
        if datalink == dpkt.pcap.DLT_EN10MB:
            frame = dpkt.ethernet.Ethernet(raw)
            if not isinstance(frame.data, dpkt.ip.IP):
                return None
            ip = frame.data
        elif datalink in (dpkt.pcap.DLT_RAW, dpkt.pcap.DLT_IPV4):
            ip = dpkt.ip.IP(raw)
        elif datalink == dpkt.pcap.DLT_LINUX_SLL:
            frame = dpkt.sll.SLL(raw)
            if not isinstance(frame.data, dpkt.ip.IP):
                return None
            ip = frame.data
        else:
            # Fall back to Ethernet decoding; dpkt raises on bad frames.
            frame = dpkt.ethernet.Ethernet(raw)
            if not isinstance(frame.data, dpkt.ip.IP):
                return None
            ip = frame.data
    except (dpkt.UnpackError, struct.error):
        return None

    if ip.p != dpkt.ip.IP_PROTO_TCP:
        return None
    tcp = ip.data
    if not isinstance(tcp, dpkt.tcp.TCP):
        return None

    payload = bytes(tcp.data) if isinstance(tcp.data, (bytes, bytearray)) else b""
    src_ip = socket.inet_ntoa(ip.src)
    dst_ip = socket.inet_ntoa(ip.dst)
    return PointPacket(
        record_id=f"{point_id}:{index:06d}",
        point_id=point_id,
        index=index,
        ts=float(ts),
        src_ip=src_ip,
        src_port=int(tcp.sport),
        dst_ip=dst_ip,
        dst_port=int(tcp.dport),
        flags=int(tcp.flags),
        seq=int(tcp.seq),
        ack=int(tcp.ack),
        payload=payload,
        frame_len=len(raw),
        datalink=datalink,
    )

def build_tcp_frame(
    *,
    ts: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    src_mac: bytes = b"\x02\x00\x00\x00\x00\x10",
    dst_mac: bytes = b"\x02\x00\x00\x00\x00\x01",
    ttl: int = 64,
) -> Tuple[float, bytes]:
    """Build one Ethernet/IPv4/TCP frame with dpkt (checksums auto-filled)."""
    tcp = dpkt.tcp.TCP(
        sport=src_port,
        dport=dst_port,
        seq=seq & 0xFFFFFFFF,
        ack=ack & 0xFFFFFFFF,
        flags=flags,
        win=64240,
    )
    if payload:
        tcp.data = payload
    ip = dpkt.ip.IP(
        src=inet_aton(src_ip),
        dst=inet_aton(dst_ip),
        p=dpkt.ip.IP_PROTO_TCP,
        ttl=ttl,
    )
    ip.data = tcp
    eth = dpkt.ethernet.Ethernet(
        src=src_mac,
        dst=dst_mac,
        type=dpkt.ethernet.ETH_TYPE_IP,
    )
    eth.data = ip
    return ts, bytes(eth)


def write_pcap(path: str | Path, frames: Iterable[Tuple[float, bytes]]) -> Path:
    """Write frames (timestamp, raw bytes) to a classic little-endian pcap."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(frames, key=lambda item: (item[0], item[1]))
    with path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle, linktype=dpkt.pcap.DLT_EN10MB)
        for ts, frame in ordered:
            writer.writepkt(frame, ts=ts)
    return path


def read_pcap_points(
    point_paths: Sequence[Tuple[str, str]],
) -> dict:
    """Read ``[(point_id, path), ...]`` into ``{point_id: [PointPacket]}``."""
    result = {}
    for point_id, path in point_paths:
        result[point_id] = read_pcap(path, point_id)
    return result
