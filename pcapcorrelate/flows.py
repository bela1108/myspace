"""
Parse a savefile into TCP flows with retransmission de-duplication.

Retransmissions and SPAN-mirror duplicates share the same (direction,
sequence number, payload hash), so they collapse into a single unique
segment while their occurrence count is preserved as review evidence.
"""

import hashlib
import socket
import struct

from pcapfile import savefile
from pcapfile.protocols.network import ip
from pcapfile.protocols.transport import tcp

TCP_PROTOCOL = 6


def _ip_text(value):
    return socket.inet_ntoa(struct.pack('!I', value))


class Segment(object):
    def __init__(self, seq, payload, ts):
        self.seq = seq
        self.payload = payload
        self.first_ts = ts
        self.last_ts = ts
        self.count = 1

    @property
    def digest(self):
        return hashlib.sha1(self.payload).hexdigest()

    def observe(self, ts):
        self.count += 1
        self.first_ts = min(self.first_ts, ts)
        self.last_ts = max(self.last_ts, ts)


class Direction(object):
    """One half of a flow: unique segments plus duplicate statistics."""

    def __init__(self, src, sport, dst, dport):
        self.src = src
        self.sport = sport
        self.dst = dst
        self.dport = dport
        self.segments = {}
        self.duplicates = 0

    def add(self, seq, payload, ts):
        key = (seq, hashlib.sha1(payload).hexdigest())
        if key in self.segments:
            self.segments[key].observe(ts)
            self.duplicates += 1
        else:
            self.segments[key] = Segment(seq, payload, ts)

    @property
    def stream(self):
        ordered = sorted(self.segments.values(),
                         key=lambda seg: seg.seq)
        return b''.join(seg.payload for seg in ordered)

    @property
    def stream_digest(self):
        return hashlib.sha1(self.stream).hexdigest()

    @property
    def unique_bytes(self):
        return sum(len(seg.payload) for seg in self.segments.values())


class Flow(object):
    def __init__(self, key):
        self.key = key
        self.directions = {}
        self.first_ts = None
        self.last_ts = None
        self.packet_count = 0

    def add(self, src, sport, dst, dport, seq, payload, ts):
        self.packet_count += 1
        self.first_ts = ts if self.first_ts is None else min(
            self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(
            self.last_ts, ts)
        dkey = (src, sport, dst, dport)
        if dkey not in self.directions:
            self.directions[dkey] = Direction(src, sport, dst, dport)
        self.directions[dkey].add(seq, payload, ts)

    @property
    def duplicates(self):
        return sum(d.duplicates for d in self.directions.values())

    @property
    def data_directions(self):
        return [d for d in self.directions.values() if d.unique_bytes]

    def summary(self):
        return {
            'key': self.key,
            'first_ts': self.first_ts,
            'last_ts': self.last_ts,
            'packets': self.packet_count,
            'duplicates': self.duplicates,
            'directions': [{
                'src': d.src, 'sport': d.sport,
                'dst': d.dst, 'dport': d.dport,
                'unique_bytes': d.unique_bytes,
                'stream_digest': d.stream_digest,
            } for d in self.directions.values()],
        }


def flow_key(src, sport, dst, dport):
    a, b = (src, sport), (dst, dport)
    lo, hi = (a, b) if a <= b else (b, a)
    return '%s:%d-%s:%d' % (lo[0], lo[1], hi[0], hi[1])


def load_flows(path):
    """Parse a savefile into a dict of flow_key -> Flow."""
    with open(path, 'rb') as handle:
        capfile = savefile.load_savefile(handle)
    flows = {}
    for pkt in capfile.packets:
        raw = pkt.raw()
        if len(raw) < 14 or struct.unpack('!H', raw[12:14])[0] != 0x0800:
            continue
        ip_pkt = ip.IP(raw[14:])
        if ip_pkt.p != TCP_PROTOCOL:
            continue
        tcp_pkt = tcp.TCP(ip_pkt.payload)
        src, dst = _ip_text(ip_pkt.src), _ip_text(ip_pkt.dst)
        ts = pkt.timestamp + pkt.timestamp_us / 1000000.0
        key = flow_key(src, tcp_pkt.src_port, dst, tcp_pkt.dst_port)
        if key not in flows:
            flows[key] = Flow(key)
        flows[key].add(src, tcp_pkt.src_port, dst, tcp_pkt.dst_port,
                       tcp_pkt.seqnum, tcp_pkt.payload, ts)
    return flows
