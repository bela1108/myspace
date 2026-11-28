"""
Minimal libpcap savefile writer (Ethernet/IPv4/TCP), stdlib only.

Checksums are left zeroed: the correlation tooling parses headers and
payloads only, and offline review does not depend on valid checksums.
"""

import struct

_PCAP_MAGIC = 0xa1b2c3d4
_LINKTYPE_ETHERNET = 1


def _ethernet_frame(payload):
    dst = b'\x02\x00\x00\x00\x00\x02'
    src = b'\x02\x00\x00\x00\x00\x01'
    return dst + src + struct.pack('!H', 0x0800) + payload


def _ipv4_packet(src, dst, payload, proto=6, ident=0):
    total_len = 20 + len(payload)
    header = struct.pack('!BBHHHBBHII',
                         0x45, 0, total_len, ident, 0, 64, proto, 0,
                         struct.unpack('!I', src)[0],
                         struct.unpack('!I', dst)[0])
    return header + payload


def tcp_segment(src_ip, dst_ip, src_port, dst_port, seq, ack,
                flags, payload=b'', win=65535):
    """Build a full Ethernet/IPv4/TCP frame.

    flags is an integer bitmask: FIN=1 SYN=2 RST=4 PSH=8 ACK=16.
    """
    tcp_header = struct.pack('!HHIIBBHHH',
                             src_port, dst_port, seq, ack,
                             5 << 4, flags, win, 0, 0)
    ip_packet = _ipv4_packet(src_ip, dst_ip, tcp_header + payload)
    return _ethernet_frame(ip_packet)


def write_pcap(path, packets):
    """Write packets=[(ts_float, frame_bytes), ...] to a savefile."""
    packets = sorted(packets, key=lambda item: item[0])
    with open(path, 'wb') as handle:
        handle.write(struct.pack('<IHHiIII', _PCAP_MAGIC, 2, 4, 0, 0,
                                 65535, _LINKTYPE_ETHERNET))
        for ts, frame in packets:
            ts_sec = int(ts)
            ts_usec = int(round((ts - ts_sec) * 1000000))
            handle.write(struct.pack('<IIII', ts_sec, ts_usec,
                                     len(frame), len(frame)))
            handle.write(frame)
