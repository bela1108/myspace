#!/usr/bin/env python3
"""Build the controlled two-source demonstration capture files.

Two libpcap savefiles describe the same local exercise but use different
link-layer headers:

* ``physical_eth.pcap``  -> LINKTYPE_ETHERNET (1), recorded on the physical
  interface.  pypcapfile has an Ethernet constructor for this link type, so
  network/transport layers can be decoded.
* ``virtual_ap_sll.pcap`` -> LINKTYPE_LINUX_SLL (113), saved through the
  virtual access point.  pypcapfile ships no SLL constructor
  (``linklayer.clookup(113) is None``), so only the record layer plus the raw
  link-header bytes are observable through the library.

Each file contains exactly three frames.  Frame ``i`` in the two files forms a
nominal pair, but pairing is only an index used to feed the controlled
correlation entry point; the entry point itself never trusts ordering, names or
timestamps and only compares visible protocol fields.
"""

import os
import struct

ETH_P_IP = 0x0800
LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113

HOST_A = bytes.fromhex("02000000000a")
HOST_B = bytes.fromhex("02000000000b")


def ipv4_tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
              payload=b"", ip_id=0x1234, ttl=64):
    """Return a minimal IPv4/TCP segment without IP/TCP checksum handling."""
    tcp_offset = 5
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (tcp_offset << 4),
        flags,
        8192,
        0,
        0,
    )
    tcp_segment = tcp_header + payload
    total_len = 20 + len(tcp_segment)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id,
        0,
        ttl,
        6,
        0,
        socket_inet_aton(src_ip),
        socket_inet_aton(dst_ip),
    )
    return ip_header + tcp_segment


def socket_inet_aton(text):
    return bytes(int(part) for part in text.split("."))


def ethernet_frame(dst_mac, src_mac, eth_type, payload):
    return dst_mac + src_mac + struct.pack("!H", eth_type) + payload


def sll_frame(packet_type, addr, protocol, payload):
    """Build a 16-byte Linux cooked capture v1 header plus payload."""
    padded_addr = addr.ljust(8, b"\x00")
    return struct.pack(">HHH8sH", packet_type, 1, len(addr),
                       padded_addr, protocol) + payload


def write_pcap(path, link_type, records):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 65535, link_type))
        for timestamp, frame in records:
            handle.write(struct.pack("<IIII", timestamp, 0,
                                     len(frame), len(frame)))
            handle.write(frame)


def build_frames():
    """Return (ethernet records, sll records) for the three nominal pairs."""
    # Pair 1 (weak, link-only): the SLL copy is truncated inside its link
    # payload, so the virtual AP source exposes only its link header.
    # Pair 2 (strong, upper layer): full frames on both sides.  pypcapfile can
    # decode the Ethernet side through IPv4/TCP; the SLL side is given an
    # explicit in-demo parser to model a capture whose upper layer is readable.
    pair1_ip = ipv4_tcp("10.0.0.10", "10.0.0.20", 44321, 80,
                        seq=1000, ack=0, flags=0x02, ip_id=0x1111)
    pair2_ip = ipv4_tcp("10.0.0.10", "10.0.0.20", 51234, 443,
                        seq=2000, ack=500, flags=0x10, ip_id=0x2222)
    # Pair 3 (unconfirmed): conflicting protocol field and an SLL payload that
    # does not contain an IPv4 header, so no shared visible layer matches.
    pair3_eth_payload = ipv4_tcp("10.0.0.10", "10.0.0.20", 60001, 80,
                                 seq=3000, ack=0, flags=0x02, ip_id=0x3333)
    pair3_sll_payload = b"\x06" + b"VAP-RAW-CAPTURE-NO-IP-HDR" + b"\x00" * 4

    eth_records = [
        (1700000000, ethernet_frame(HOST_B, HOST_A, ETH_P_IP, pair1_ip)),
        (1700000005, ethernet_frame(HOST_B, HOST_A, ETH_P_IP, pair2_ip)),
        (1700000010, ethernet_frame(HOST_B, HOST_A, ETH_P_IP,
                                    pair3_eth_payload)),
    ]

    # SLL packet type 0 = sent by us; the address field mirrors the Ethernet
    # source so the link layer carries a comparable address.
    pair1_truncated = sll_frame(0, HOST_A, ETH_P_IP, pair1_ip)[:19]
    sll_records = [
        (1700000001, pair1_truncated),
        (1700000006, sll_frame(0, HOST_A, ETH_P_IP, pair2_ip)),
        (1700000011, sll_frame(0, HOST_A, 0x0003, pair3_sll_payload)),
    ]
    return eth_records, sll_records


def main():
    out_dir = os.path.join(os.path.dirname(__file__), "captures")
    os.makedirs(out_dir, exist_ok=True)
    eth_records, sll_records = build_frames()
    eth_path = os.path.join(out_dir, "physical_eth.pcap")
    sll_path = os.path.join(out_dir, "virtual_ap_sll.pcap")
    write_pcap(eth_path, LINKTYPE_ETHERNET, eth_records)
    write_pcap(sll_path, LINKTYPE_LINUX_SLL, sll_records)
    print("wrote", eth_path)
    print("wrote", sll_path)


if __name__ == "__main__":
    main()
