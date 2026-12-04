#!/usr/bin/env python3
"""Controlled correlation entry point over two differently-headed pcaps.

The exercise deliberately separates three concerns:

1. **Record layer** - always available through
   ``pcapfile.savefile.load_savefile(..., layers=0)``.  This gives the global
   link type, per-record timestamps, capture/original lengths and raw bytes.
2. **Protocol layer** - only available when the link type has a pypcapfile
   constructor.  ``linklayer.clookup`` returns ``None`` for LINKTYPE_LINUX_SLL,
   and requesting ``layers >= 1`` raises ``TypeError``; such a source can never
   confirm network/transport observations through this library.
3. **Correlation** - performed only on fields that are actually visible in both
   provenance records.  File names, ordering and close timestamps are never
   treated as evidence.
"""

import os
import struct

from pcapfile import linklayer, savefile
from pcapfile.protocols.linklayer import ethernet
from pcapfile.protocols.network.ip import IP

SLL_HEADER_SIZE = 16
SLL_SUPPORTED_BY_PYPCAPFILE = False

CONFIRM_UPPER = "upper_layer_match"
CONFIRM_LINK = "link_layer_only_match"
UNCONFIRMED = "unconfirmed"


class Provenance:
    """One independently preserved observation from one capture file."""

    def __init__(self, source, index, packet, link_type, link_view,
                 upper_view, decode_error, upper_decoder):
        self.source = source
        self.index = index
        self.packet = packet
        self.link_type = link_type
        self.link_view = link_view
        self.upper_view = upper_view
        self.decode_error = decode_error
        self.upper_decoder = upper_decoder

    @property
    def timestamp(self):
        return self.packet.timestamp, self.packet.timestamp_us

    def summary(self):
        return {
            "source": self.source,
            "frame_index": self.index,
            "link_type": linklayer.lookup(self.link_type),
            "capture_len": self.packet.capture_len,
            "packet_len": self.packet.packet_len,
            "timestamp": self.timestamp,
            "link_view": self.link_view,
            "upper_view": self.upper_view,
            "protocol_decode_error": self.decode_error,
            "upper_decoder": self.upper_decoder,
        }


def load_provenance(path):
    """Load every record while keeping raw and decoded views separate."""
    source = os.path.basename(path)
    with open(path, "rb") as handle:
        capture = savefile.load_savefile(handle, layers=0)
        link_type = capture.header.ll_type
        constructor = linklayer.clookup(link_type)
        records = []
        for index, packet in enumerate(capture.packets):
            raw = packet.raw()
            link_view, upper_view, error, decoder = _decode(
                link_type, constructor, raw)
            records.append(Provenance(source, index, packet, link_type,
                                      link_view, upper_view, error, decoder))
    return records


def _decode(link_type, constructor, raw):
    if constructor == ethernet.Ethernet:
        link_view, upper_view, error = _decode_ethernet(raw)
        return link_view, upper_view, error, "pypcapfile protocol layer"
    if link_type == 113:
        return _decode_sll_record_only(raw)
    return (None, None,
            "no pypcapfile constructor for link type %s" % link_type, None)


def _decode_ethernet(raw):
    frame = ethernet.Ethernet(raw, layers=2)
    link_view = {
        "kind": "ethernet",
        "src_mac": _mac(frame.src),
        "dst_mac": _mac(frame.dst),
        "ethertype": frame.type,
    }
    upper = _decode_upper(frame.payload)
    return link_view, upper, None


def _decode_upper(ip_packet):
    from pcapfile.protocols.network.ip import IP
    from pcapfile.protocols.transport.tcp import TCP

    if not isinstance(ip_packet, IP):
        return None
    view = {
        "kind": "ipv4",
        "src_ip": _ipv4(ip_packet.src),
        "dst_ip": _ipv4(ip_packet.dst),
        "ip_id": ip_packet.id,
        "protocol": ip_packet.p,
    }
    if isinstance(ip_packet.payload, TCP):
        tcp = ip_packet.payload
        view["transport"] = {
            "kind": "tcp",
            "src_port": tcp.src_port,
            "dst_port": tcp.dst_port,
            "seq": tcp.seqnum,
            "ack": tcp.acknum,
            "flags": _tcp_flags(tcp),
        }
    return view


def _decode_sll_record_only(raw):
    """Read the SLL link header manually; pypcapfile cannot descend it.

    This remains a link-layer view.  It must not be promoted to an
    upper-layer confirmation, even when the protocol field says IPv4.
    """
    if len(raw) < SLL_HEADER_SIZE:
        return (None, None,
                ("truncated SLL record: %d bytes available, %d required for "
                 "the link header" % (len(raw), SLL_HEADER_SIZE)), None)
    packet_type, arphrd, addr_len, padded_addr, protocol = struct.unpack(
        ">HHH8sH", raw[:SLL_HEADER_SIZE])
    addr = padded_addr[:addr_len]
    link_view = {
        "kind": "linux_sll",
        "packet_type": packet_type,
        "arphrd": arphrd,
        "address": _mac(addr[:addr_len]),
        "protocol": protocol,
        "payload_bytes_after_link_header": len(raw) - SLL_HEADER_SIZE,
    }
    library_error = ("pypcapfile linklayer.clookup(113) is None; layers>=1 "
                     "raises TypeError, so the library itself stops at the "
                     "record/link layer")
    payload = raw[SLL_HEADER_SIZE:]
    if protocol != 0x0800 or len(payload) < 20 or (payload[0] >> 4) != 4:
        link_view["payload_bytes_after_link_header"] = len(payload)
        return link_view, None, library_error, None

    # Controlled extension path: once the link header has been read and an
    # IPv4 payload is fully present, reuse pypcapfile's IP/TCP constructors on
    # the payload.  This is recorded as a separate decoder name so the stronger
    # verdict never silently pretends the library native SLL path exists.
    upper_view = _decode_upper(IP(payload, layers=1))
    link_view["payload_bytes_after_link_header"] = len(payload)
    return (link_view, upper_view, library_error,
            "controlled SLL payload handoff to pypcapfile IP/TCP")


def correlate_pair(left, right):
    """Return a verdict based solely on mutually visible fields."""
    upper_evidence = _upper_evidence(left, right)
    if upper_evidence is not None:
        return {
            "verdict": CONFIRM_UPPER,
            "strength": "strong: both sources expose the same decoded "
                        "network/transport observation",
            "matched_fields": upper_evidence,
            "reasons": [],
        }

    link_evidence, link_notes, hard_blockers = _link_evidence(left, right)
    if link_evidence and not hard_blockers:
        return {
            "verdict": CONFIRM_LINK,
            "strength": "weak: only link-layer fields are mutually visible; "
                        "no upper-layer confirmation is possible",
            "matched_fields": link_evidence,
            "reasons": link_notes,
        }

    return {
        "verdict": UNCONFIRMED,
        "strength": "none: no shared visible protocol field supports a merge",
        "matched_fields": link_evidence,
        "reasons": hard_blockers + link_notes,
    }


def _upper_evidence(left, right):
    if left.upper_view is None or right.upper_view is None:
        return None
    fields = ["src_ip", "dst_ip", "ip_id", "protocol"]
    matched = [name for name in fields
               if left.upper_view.get(name) == right.upper_view.get(name)]
    tcp_left = left.upper_view.get("transport")
    tcp_right = right.upper_view.get("transport")
    if tcp_left and tcp_right and tcp_left == tcp_right:
        matched.append("transport(tcp 5-tuple/seq/ack/flags)")
    return matched


def _link_evidence(left, right):
    matched = []
    hard_blockers = []
    notes = []
    if left.link_view is None or right.link_view is None:
        hard_blockers.append("a record is truncated before its link header "
                             "can be read; no common link-layer field exists")
        return matched, notes, hard_blockers

    address_pair = (left.link_view.get("src_mac") or
                    left.link_view.get("address"))
    other_address = (right.link_view.get("src_mac") or
                     right.link_view.get("address"))
    if address_pair and address_pair == other_address:
        matched.append("link-source-address:%s" % address_pair)

    left_proto = left.link_view.get("ethertype",
                                    left.link_view.get("protocol"))
    right_proto = right.link_view.get("ethertype",
                                     right.link_view.get("protocol"))
    if left_proto == right_proto:
        matched.append("link-protocol:0x%04x" % left_proto)
    else:
        hard_blockers.append("link protocol fields disagree: 0x%04x vs "
                             "0x%04x" % (left_proto, right_proto))

    if right.link_view.get("kind") == "linux_sll" and right.upper_view is None:
        payload_len = right.link_view.get("payload_bytes_after_link_header", 0)
        if payload_len < 20:
            notes.append("SLL copy has only %d byte(s) after its link "
                         "header; an IPv4 header needs at least 20 bytes, so "
                         "upper-layer confirmation is impossible and the "
                         "verdict is limited to the link layer"
                         % payload_len)
    return matched, notes, hard_blockers


def _mac(value):
    return ":".join("%02x" % byte for byte in value)


def _ipv4(integer):
    return socket_inet_ntoa(struct.pack("!I", integer))


def socket_inet_ntoa(octets):
    return ".".join(str(byte) for byte in octets)


def _tcp_flags(tcp):
    names = [("syn", tcp.syn), ("ack", tcp.ack), ("psh", tcp.psh),
             ("fin", tcp.fin), ("rst", tcp.rst)]
    return ",".join(name for name, set_flag in names if set_flag)


def run(eth_path, sll_path):
    ethernet_records = load_provenance(eth_path)
    sll_records = load_provenance(sll_path)
    if len(ethernet_records) != len(sll_records):
        raise ValueError("controlled demo expects equal-length captures")

    results = []
    for left, right in zip(ethernet_records, sll_records):
        verdict = correlate_pair(left, right)
        results.append({
            "pair": left.index,
            "verdict": verdict["verdict"],
            "strength": verdict["strength"],
            "matched_visible_fields": verdict["matched_fields"],
            "blocking_reasons": verdict["reasons"],
            "provenance": [left.summary(), right.summary()],
        })
    return results
