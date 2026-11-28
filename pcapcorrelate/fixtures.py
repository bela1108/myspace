"""
Generate paired test captures for the two-monitoring-point scenario.

Side A and side B observe the same traffic, but:
  * side B's clock is offset by CLOCK_SKEW_SECONDS;
  * both sides contain normal TCP retransmissions;
  * side B additionally contains SPAN-mirror duplicate packets;
  * two independent connections carry byte-identical payloads, so
    payload-only matching is genuinely ambiguous.
"""

import socket

from pcapcorrelate.pcapwrite import tcp_segment, write_pcap

CLOCK_SKEW_SECONDS = 2.5
MIRROR_DELAY_SECONDS = 0.020

SYN, ACK, FIN, PSH = 0x02, 0x10, 0x01, 0x08

UNIQUE_PAYLOAD = b'GET /report/alpha HTTP/1.1\r\nHost: example\r\n\r\n'
SHARED_PAYLOAD = b'GET /shared-resource HTTP/1.1\r\nHost: example\r\n\r\n'
RESP_PAYLOAD = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'


def _ip(text):
    return socket.inet_aton(text)


def _connection_events(base_ts, client, server, sport, dport,
                       payload, retransmit=False):
    """Return a list of (offset, frame) events for one connection."""
    isn_c, isn_s = 1000, 5000
    src, dst = _ip(client), _ip(server)
    events = [
        (0.000, tcp_segment(src, dst, sport, dport, isn_c, 0, SYN)),
        (0.010, tcp_segment(dst, src, dport, sport, isn_s, isn_c + 1,
                            SYN | ACK)),
        (0.020, tcp_segment(src, dst, sport, dport, isn_c + 1,
                            isn_s + 1, ACK)),
        (0.030, tcp_segment(src, dst, sport, dport, isn_c + 1,
                            isn_s + 1, ACK | PSH, payload)),
        (0.045, tcp_segment(dst, src, dport, sport, isn_s + 1,
                            isn_c + 1 + len(payload), ACK | PSH,
                            RESP_PAYLOAD)),
        (0.060, tcp_segment(src, dst, sport, dport,
                            isn_c + 1 + len(payload), isn_s + 1 +
                            len(RESP_PAYLOAD), FIN | ACK)),
    ]
    if retransmit:
        # Normal TCP retransmission: identical seq and payload, later.
        events.append((0.090, tcp_segment(src, dst, sport, dport,
                                          isn_c + 1, isn_s + 1,
                                          ACK | PSH, payload)))
    return events


# (base_ts, client, server, sport, dport, payload, retransmit)
SCENARIO = [
    (100.0, '10.0.0.1', '10.0.0.2', 49152, 80, UNIQUE_PAYLOAD, True),
    (110.0, '10.0.0.1', '10.0.0.3', 49200, 8080, SHARED_PAYLOAD, False),
    (140.0, '10.0.0.1', '10.0.0.3', 49300, 8080, SHARED_PAYLOAD, True),
]

# Seen only by side A (e.g. outside side B's mirror port).
A_ONLY = (170.0, '10.0.0.9', '10.0.0.2', 51000, 443,
          b'CLIENT-ONLY-HELLO', False)


def generate(directory):
    """Write side_a.pcap and side_b.pcap into directory."""
    side_a, side_b = [], []
    for spec in SCENARIO:
        base_ts = spec[0]
        for offset, frame in _connection_events(base_ts, *spec[1:]):
            side_a.append((base_ts + offset, frame))
            # Side B: skewed clock plus small mirror/network delay.
            side_b.append((base_ts + offset + CLOCK_SKEW_SECONDS +
                           MIRROR_DELAY_SECONDS, frame))
    for offset, frame in _connection_events(A_ONLY[0], *A_ONLY[1:]):
        side_a.append((A_ONLY[0] + offset, frame))
    # SPAN mirror duplication on side B only: exact duplicate of the
    # first connection's data segment, captured twice by the mirror.
    dup = _connection_events(100.0, *SCENARIO[0][1:])[3]
    side_b.append((100.0 + dup[0] + CLOCK_SKEW_SECONDS +
                   MIRROR_DELAY_SECONDS + 0.001, dup[1]))

    path_a = directory + '/side_a.pcap'
    path_b = directory + '/side_b.pcap'
    write_pcap(path_a, side_a)
    write_pcap(path_b, side_b)
    return path_a, path_b
