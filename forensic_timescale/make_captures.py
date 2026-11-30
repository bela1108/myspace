#!/usr/bin/env python3
"""Deterministic generator of synthetic pcap captures for time-scale
forensics. Pure stdlib, no network access: every frame is built in memory.

Run from the repository root:

    python3 forensic_timescale/make_captures.py

Outputs land in forensic_timescale/captures/ and are byte-for-byte
reproducible across runs (no wall clock, no randomness).
"""

import hashlib
import os
import struct
import sys

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")

# pcap magic numbers, written as the first 4 bytes of the global header.
MAGIC_US = 0xA1B2C3D4  # microsecond resolution
MAGIC_NS = 0xA1B23C4D  # nanosecond resolution

LINKTYPE_ETHERNET = 1
SNAPLEN = 65535

# --- quantization policy (declared, fixed) ---------------------------------
# Fine -> coarse conversion uses floor (truncation toward zero). All
# timestamps in this fixture are non-negative, so floor == truncation.
NS_PER_S = 1_000_000_000
NS_PER_US = 1_000


def ns_to_us_floor(ts_ns):
    """Quantize a nanosecond timestamp to microseconds by flooring."""
    return (ts_ns // NS_PER_US) * NS_PER_US


# --- synthetic frame builder ------------------------------------------------

def _ipv4_checksum(header):
    if len(header) % 2:
        header += bytes(1)
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_frame(payload):
    """Minimal Ethernet II / IPv4 / UDP frame with a valid IPv4 checksum.

    UDP checksum is 0, which is legal for UDP over IPv4 (RFC 768).
    Addresses use 10.0.0.0/8 and locally administered MACs; nothing here
    ever touches a network.
    """
    eth = (bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]) +   # dst MAC
           bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]) +   # src MAC
           struct.pack(">H", 0x0800))                      # EtherType IPv4

    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", 40000, 40001, udp_len, 0)

    total_len = 20 + udp_len
    ip_wo_sum = struct.pack(">BBHHHBBH4s4s",
                            0x45, 0, total_len, 0x1234, 0x4000,
                            64, 17, 0,
                            bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    csum = _ipv4_checksum(ip_wo_sum)
    ip = struct.pack(">BBHHHBBH4s4s",
                     0x45, 0, total_len, 0x1234, 0x4000,
                     64, 17, csum,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return eth + ip + udp + payload


# --- pcap writer ------------------------------------------------------------

def write_pcap(path, records, resolution, byteorder):
    """Write a pcap savefile.

    records: list of (ts_ns, frame_bytes) with ts_ns in nanoseconds since
             the epoch; the file stores whatever the resolution implies.
    resolution: "us" or "ns" -- sets the magic and the fractional field.
    byteorder: "little" or "big" -- sets how every header field is packed.
    """
    if resolution == "us":
        magic = MAGIC_US
        quantum = NS_PER_US          # 1 us = 1000 ns
    elif resolution == "ns":
        magic = MAGIC_NS
        quantum = 1
    else:
        raise ValueError(resolution)
    endian = "<" if byteorder == "little" else ">"

    out = bytearray()
    out += struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0,
                       SNAPLEN, LINKTYPE_ETHERNET)
    for ts_ns, frame in records:
        # The fractional field is derived from the same integer ns value,
        # so a "us" file is exactly the floored quantization of the "ns"
        # source -- this is the transform under study, done explicitly.
        ts_sec = ts_ns // NS_PER_S
        frac = (ts_ns % NS_PER_S) // quantum
        out += struct.pack(endian + "IIII", ts_sec, frac,
                           len(frame), len(frame))
        out += frame
    with open(path, "wb") as fh:
        fh.write(out)
    return bytes(out)


# --- fixture definition -----------------------------------------------------
# Two payloads, reused across sequences so that the microsecond exports of
# seq_a and seq_b come out byte-identical even though the true nanosecond
# order differs.
FRAME_P1 = build_frame(b"PKT-1")
FRAME_P2 = build_frame(b"PKT-2")

T_LO = 1_000_000_400   # 1.000000400 s -- floors to 1_000_000 us
T_HI = 1_000_000_900   # 1.000000900 s -- floors to 1_000_000 us

SEQUENCES = {
    # True order: P1 (400 ns) strictly before P2 (900 ns).
    "seq_a": [(T_LO, FRAME_P1), (T_HI, FRAME_P2)],
    # Same two instants, opposite assignment: P2 (400 ns) is really the
    # earlier event, but is written second. Record order != time order.
    "seq_b": [(T_HI, FRAME_P1), (T_LO, FRAME_P2)],
    # Boundary cases: epoch zero, exact quantum multiples, a second
    # boundary crossing, and a true tie.
    "boundary": [
        (0,             build_frame(b"BND-0")),  # epoch boundary
        (999_999_999,   build_frame(b"BND-1")),  # last ns before 1 s
        (1_000_000_000, build_frame(b"BND-2")),  # exact us multiple
        (1_000_000_000, build_frame(b"BND-3")),  # true tie with BND-2
        (1_000_000_001, build_frame(b"BND-4")),  # 1 ns past the quantum
    ],
}

# Which files each sequence produces. seq_a additionally gets a big-endian
# microsecond export to prove the byte-order transform is lossless.
EXPORTS = [
    ("seq_a", "ns", "little"),
    ("seq_a", "us", "little"),
    ("seq_a", "us", "big"),
    ("seq_b", "ns", "little"),
    ("seq_b", "us", "little"),
    ("boundary", "ns", "little"),
    ("boundary", "us", "little"),
]


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    manifest = []
    for seq_name, resolution, byteorder in EXPORTS:
        fname = "{}_{}_{}.pcap".format(seq_name, resolution,
                                       "le" if byteorder == "little" else "be")
        path = os.path.join(OUT_DIR, fname)
        blob = write_pcap(path, SEQUENCES[seq_name], resolution, byteorder)
        digest = hashlib.sha256(blob).hexdigest()
        manifest.append((fname, len(blob), digest))
        print("{}  {} bytes  sha256:{}".format(fname, len(blob), digest))
    print("wrote {} capture(s) to {}".format(len(manifest), OUT_DIR))
    return 0


if __name__ == "__main__":
    sys.exit(main())
