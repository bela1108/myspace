#!/usr/bin/python
"""
Evidence summaries for capture points.

A forensic package is often assembled from several capture points: a switched
Ethernet mirror, one or more Wi-Fi sensors, and possibly exports from tools
that do not use a link type this package can decode.  This module keeps the
packet accounting explicit while the link (and, when requested, network and
transport) layers are being decoded.

The important invariant is simple::

    total records == sum(records in each source) == sum(status counts)

Every record receives exactly one status.  Records that cannot be decoded are
not omitted from the report; they remain in one of the explicit buckets below.

Status values
-------------
``higher_layer``
    At least one IPv4 packet was decoded.  If ``layers >= 3`` and the IPv4
    protocol is TCP or UDP, the transport header was decoded as well.
``link_only``
    The link frame was decoded, but it carries no supported network-layer
    protocol (for example a Wi-Fi beacon, an EAPOL frame, or a non-SNAP LLC
    payload).
``encrypted``
    A protected Wi-Fi data frame.  The link header is available, but the
    payload cannot be inspected without keys.
``unsupported_link``
    No decoder exists for the capture's link type.
``decode_failed``
    A decoder for the link type exists, but it rejected the frame.
``truncated``
    The record (or the link/network header needed for the requested depth) is
    incomplete.
``not_decoded``
    Decoding was not requested, or a higher-layer protocol is present but this
    package has no decoder for it (for example ARP or IPv6).

All byte offsets in this module are absolute offsets from the beginning of the
capture file.  The 24-byte global header and each 16-byte per-record header are
included, so a position can be checked directly with ``xxd`` or a hex editor.
"""

from __future__ import print_function

import collections
import json
import os
import struct

from pcapfile import linklayer, savefile
from pcapfile.protocols.linklayer import ethernet, wifi
from pcapfile.protocols.network import ip


HIGHER_LAYER = 'higher_layer'
LINK_ONLY = 'link_only'
ENCRYPTED = 'encrypted'
UNSUPPORTED_LINK = 'unsupported_link'
DECODE_FAILED = 'decode_failed'
TRUNCATED = 'truncated'
NOT_DECODED = 'not_decoded'

STATUSES = (HIGHER_LAYER, LINK_ONLY, ENCRYPTED, UNSUPPORTED_LINK,
            DECODE_FAILED, TRUNCATED, NOT_DECODED)

# These are statuses where no useful parsing happened (or the parsing stopped
# before it could produce higher-layer evidence).  ``link_only`` and
# ``encrypted`` are deliberately not included: their link layer was decoded and
# their meaning is already explicit.
UNPARSED_STATUSES = (UNSUPPORTED_LINK, DECODE_FAILED, TRUNCATED, NOT_DECODED)

LEVEL_LINK = 'L2'
LEVEL_NETWORK = 'L3'
LEVEL_TRANSPORT = 'L4'
LEVELS = (LEVEL_LINK, LEVEL_NETWORK, LEVEL_TRANSPORT)

STATUS_DESCRIPTIONS = {
    HIGHER_LAYER: 'network/transport layer decoded',
    LINK_ONLY: 'link decoded; no supported network payload',
    ENCRYPTED: 'protected Wi-Fi payload; not inspectable',
    UNSUPPORTED_LINK: 'no decoder for the capture link type',
    DECODE_FAILED: 'link decoder rejected the frame',
    TRUNCATED: 'record or required header is incomplete',
    NOT_DECODED: 'decoding skipped or higher-layer decoder unavailable',
}

VLAN_ETHERTYPES = (0x8100, 0x88a8, 0x9100)
IPV4_ETHERTYPE = 0x0800
ARP_ETHERTYPE = 0x0806
IPV6_ETHERTYPE = 0x86dd
HIGHER_LAYER_ETHERTYPES = (IPV4_ETHERTYPE, ARP_ETHERTYPE, IPV6_ETHERTYPE)

_SNAP_DSAP = 0xaa
_SNAP_SSAP = 0xaa


class EvidenceError(Exception):
    """Raised when an evidence report would not reconcile."""


def _new_counts():
    return dict((status, 0) for status in STATUSES)


def _new_levels():
    counts = dict((level, 0) for level in LEVELS)
    counts[None] = 0
    return counts


def _text(value):
    """Return a printable text value without losing non-ASCII bytes."""
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode('ascii')
        except UnicodeDecodeError:
            return value.decode('latin-1')
    if isinstance(value, bytearray):
        return _text(bytes(value))
    return str(value)


def _format_mac(value):
    if value is None:
        return None
    if isinstance(value, bytes) and len(value) == 6:
        return ':'.join('%02x' % byte for byte in bytearray(value))
    if isinstance(value, bytearray):
        return ':'.join('%02x' % byte for byte in value)
    return _text(value)


def _format_ipv4(value):
    if value is None:
        return None
    if isinstance(value, int):
        try:
            return ip.parse_ipv4(value).decode('ascii')
        except Exception:
            return str(value)
    return _text(value)


def _first_not_none(*values):
    for value in values:
        if value is not None:
            return value
    return None


def _ethertype_from_bytes(value):
    if value is None or len(value) != 2:
        return None
    return struct.unpack('!H', value)[0]


class _Classification(object):
    """Mutable result of decoding one record."""

    __slots__ = ('status', 'level', 'reason', 'link_src', 'link_dst',
                 'src', 'dst', 'network', 'transport', 'src_port',
                 'dst_port', 'link_protocol', 'higher_units', 'notes')

    def __init__(self):
        self.status = LINK_ONLY
        self.level = None
        self.reason = None
        self.link_src = None
        self.link_dst = None
        self.src = None
        self.dst = None
        self.network = None
        self.transport = None
        self.src_port = None
        self.dst_port = None
        self.link_protocol = None
        self.higher_units = 0
        self.notes = []

    def add_note(self, note):
        if note and note not in self.notes:
            self.notes.append(note)

    def finalize(self):
        parts = []
        if self.reason:
            parts.append(self.reason)
        for note in self.notes:
            if note not in parts:
                parts.append(note)
        self.reason = '; '.join(parts) if parts else None
        return self


def _apply_ipv4(payload, layers, result):
    """Decode an IPv4 header and, if requested, its transport header."""
    if len(payload) < 20:
        result.status = TRUNCATED
        result.reason = 'IPv4 header needs 20 bytes, only %d captured' % len(payload)
        return

    try:
        packet = ip.IP(payload)
    except Exception as exc:
        result.status = DECODE_FAILED
        result.reason = 'IPv4 decode failed: %s' % exc
        return

    result.network = 'IPv4'
    result.src = _format_ipv4(packet.src)
    result.dst = _format_ipv4(packet.dst)
    result.level = LEVEL_NETWORK
    result.status = HIGHER_LAYER
    result.higher_units += 1

    header_len = max(packet.hl * 4, 20)
    expected_payload = max(packet.len - header_len, 0)
    available_payload = len(packet.payload)
    if packet.len and expected_payload > available_payload:
        result.add_note(
            'IPv4 payload truncated: header says %d bytes, %d captured' %
            (expected_payload, available_payload))

    if layers < 3:
        result.add_note('transport layer not requested (layers=%d)' % layers)
        return

    ctor, name = ip.payload_type(packet.p)
    if ctor is None:
        result.add_note('IPv4 protocol 0x%02x has no transport decoder' % packet.p)
        return

    try:
        segment = ctor(packet.payload)
    except Exception as exc:
        result.add_note('%s decode failed: %s' % (name, exc))
        return

    result.transport = name
    result.level = LEVEL_TRANSPORT
    result.src_port = getattr(segment, 'src_port', None)
    result.dst_port = getattr(segment, 'dst_port', None)


def _skip_vlan(data, ethertype, offset):
    """Walk 802.1Q/802.1ad tags and return the inner EtherType/offset."""
    tags = 0
    while ethertype in VLAN_ETHERTYPES and len(data) >= offset + 4:
        ethertype = struct.unpack('!H', data[offset + 2:offset + 4])[0]
        offset += 4
        tags += 1
    return ethertype, offset, tags


def _classify_ethernet(data, layers, result):
    if len(data) < 14:
        result.status = TRUNCATED
        result.reason = 'Ethernet header needs 14 bytes, only %d captured' % len(data)
        return

    try:
        frame = ethernet.Ethernet(data)
    except Exception as exc:
        result.status = DECODE_FAILED
        result.reason = 'Ethernet decode failed: %s' % exc
        return

    result.link_src = _format_mac(frame.src)
    result.link_dst = _format_mac(frame.dst)
    result.level = LEVEL_LINK
    ethertype, offset = frame.type, 14
    ethertype, offset, vlan_tags = _skip_vlan(data, ethertype, offset)
    if vlan_tags:
        result.add_note('%d VLAN tag(s)' % vlan_tags)
    result.link_protocol = 'EtherType 0x%04x' % ethertype

    if ethertype not in HIGHER_LAYER_ETHERTYPES:
        result.status = LINK_ONLY
        result.reason = 'EtherType 0x%04x has no supported network payload' % ethertype
        return

    if layers < 2:
        result.status = NOT_DECODED
        result.reason = ('EtherType 0x%04x indicates a network protocol, '
                         'but layers=%d stops at the link layer' %
                         (ethertype, layers))
        return

    if ethertype == IPV4_ETHERTYPE:
        _apply_ipv4(data[offset:], layers, result)
        return

    if ethertype == ARP_ETHERTYPE:
        result.status = NOT_DECODED
        result.reason = 'ARP payload present; no ARP decoder in pypcapfile'
        return

    if ethertype == IPV6_ETHERTYPE:
        result.status = NOT_DECODED
        result.reason = 'IPv6 payload present; no IPv6 decoder in pypcapfile'
        return


def _wifi_payload_offset(frame):
    """Return the offset of the first byte after the 802.11 MAC header."""
    _, qos_idx, _, _, _, _, _ = frame.strip_mac_addrs()
    is_qos = bool(getattr(frame, 'subtype', 0) & 0x08)
    offset = qos_idx + (2 if is_qos else 0)
    if is_qos and getattr(frame, 'order', 0):
        offset += 4  # HT Control field is present when Order is set.
    if getattr(frame, 'wep', 0):
        offset += 8  # CCMP/TKIP extended IV.
    return offset


def _wifi_amsdu_present(frame, data):
    """Read the A-MSDU present bit even without radiotap metadata."""
    if getattr(frame, 'amsdupresent', 0):
        return True
    if getattr(frame, 'category', None) != 2:
        return False
    if not (getattr(frame, 'subtype', 0) & 0x08):
        return False
    try:
        _, qos_idx, _, _, _, _, _ = frame.strip_mac_addrs()
    except Exception:
        return False
    if len(data) < qos_idx + 2:
        return False
    qos_control = struct.unpack('<H', data[qos_idx:qos_idx + 2])[0]
    return bool(qos_control & 0x0080)


def _set_wifi_link_addresses(frame, result):
    """Fill link addresses from the 802.11 MAC header when needed."""
    if result.link_src is not None and result.link_dst is not None:
        return
    try:
        _, _, sa, ta, ra, da, bssid = frame.strip_mac_addrs()
    except Exception:
        return
    if result.link_src is None:
        result.link_src = _format_mac(_first_not_none(sa, ta, bssid))
    if result.link_dst is None:
        result.link_dst = _format_mac(_first_not_none(da, ra))


def _llc_from_raw(data, offset):
    """Parse a SNAP LLC header at ``offset``; return a small dict or None."""
    if len(data) < offset + 2:
        return None

    dsap = data[offset]
    ssap = data[offset + 1]
    if dsap != _SNAP_DSAP or ssap != _SNAP_SSAP:
        return {'snap': False, 'dsap': dsap, 'ssap': ssap}

    if len(data) < offset + 8:
        return None

    ethertype = struct.unpack('!H', data[offset + 6:offset + 8])[0]
    payload_offset = offset + 8
    ethertype, payload_offset, vlan_tags = _skip_vlan(
        data, ethertype, payload_offset)
    return {
        'snap': True,
        'dsap': dsap,
        'ssap': ssap,
        'control': data[offset + 2],
        'oui': data[offset + 3:offset + 6],
        'ethertype': ethertype,
        'payload_offset': payload_offset,
        'vlan_tags': vlan_tags,
    }


def _wifi_name(frame):
    name = getattr(frame, 'name', None)
    if name:
        return _text(name)
    return frame.__class__.__name__


def _classify_wifi_data(frame, data, layers, result):
    _set_wifi_link_addresses(frame, result)
    if getattr(frame, 'wep', 0):
        result.status = ENCRYPTED
        result.reason = 'protected Wi-Fi data frame (WEP/CCMP bit set)'
        return

    try:
        offset = _wifi_payload_offset(frame)
    except Exception as exc:
        result.status = DECODE_FAILED
        result.reason = 'Wi-Fi MAC header decode failed: %s' % exc
        return

    if _wifi_amsdu_present(frame, data):
        if (getattr(frame, 'amsdupresent', 0) and
                isinstance(getattr(frame, 'payload', None), list)):
            _classify_wifi_amsdu(frame, layers, result)
        else:
            _classify_wifi_amsdu_raw(frame, data, layers, result, offset)
        return

    if len(data) <= offset:
        if getattr(frame, 'subtype', None) in (4, 12):  # Null / QoS Null
            result.status = LINK_ONLY
            result.reason = 'Wi-Fi null-data frame carries no MSDU'
        else:
            result.status = TRUNCATED
            result.reason = ('Wi-Fi data frame ends before its LLC header '
                             '(offset %d, %d bytes captured)' % (offset, len(data)))
        return

    llc = _llc_from_raw(data, offset)
    if llc is None:
        result.status = TRUNCATED
        result.reason = ('Wi-Fi LLC header is incomplete at offset %d' % offset)
        return

    if not llc['snap']:
        result.status = LINK_ONLY
        result.reason = ('non-SNAP LLC payload (DSAP=0x%02x, SSAP=0x%02x)' %
                         (llc['dsap'], llc['ssap']))
        return

    _classify_wifi_ethertype(llc['ethertype'], data[llc['payload_offset']:],
                             layers, result, llc)


def _classify_wifi_ethertype(ethertype, payload, layers, result, llc=None):
    if llc is not None and llc.get('vlan_tags'):
        result.add_note('%d VLAN tag(s)' % llc['vlan_tags'])
    result.link_protocol = 'SNAP EtherType 0x%04x' % ethertype

    if ethertype not in HIGHER_LAYER_ETHERTYPES:
        result.status = LINK_ONLY
        result.reason = ('SNAP EtherType 0x%04x has no supported network '
                         'payload' % ethertype)
        return

    if layers < 2:
        result.status = NOT_DECODED
        result.reason = ('SNAP EtherType 0x%04x indicates a network protocol, '
                         'but layers=%d stops at the link layer' %
                         (ethertype, layers))
        return

    if ethertype == IPV4_ETHERTYPE:
        _apply_ipv4(payload, layers, result)
        return

    if ethertype == ARP_ETHERTYPE:
        result.status = NOT_DECODED
        result.reason = 'ARP payload present; no ARP decoder in pypcapfile'
        return

    result.status = NOT_DECODED
    result.reason = 'IPv6 payload present; no IPv6 decoder in pypcapfile'


def _classify_wifi_amsdu(frame, layers, result):
    msdus = frame.payload or []
    if not msdus:
        result.status = LINK_ONLY
        result.reason = 'A-MSDU flag set, but no MSDU was decoded'
        return

    ipv4_seen = 0
    not_decoded = None
    failed = None
    higher_before = result.higher_units

    first = msdus[0]
    if result.link_src is None:
        result.link_src = _format_mac(_first_not_none(
            first.get('wlan.sa'), frame.sa, frame.ta, frame.bssid))
    if result.link_dst is None:
        result.link_dst = _format_mac(_first_not_none(
            first.get('wlan.da'), frame.da, frame.ra))

    for msdu in msdus:
        llc = msdu.get('llc') or {}
        ethertype = _ethertype_from_bytes(llc.get('type'))
        payload = msdu.get('payload')

        if ethertype == IPV4_ETHERTYPE:
            if layers < 2:
                not_decoded = ('A-MSDU contains IPv4, but layers=%d stops at '
                               'the link layer' % layers)
                continue
            if payload is None:
                continue
            _apply_ipv4(payload, layers, result)
            if result.status == HIGHER_LAYER:
                ipv4_seen += 1
            elif result.status in (TRUNCATED, DECODE_FAILED):
                failed = (result.status, result.reason)
        elif ethertype in HIGHER_LAYER_ETHERTYPES:
            not_decoded = ('A-MSDU contains EtherType 0x%04x, which has no '
                           'decoder in pypcapfile' % ethertype)

    if result.higher_units > higher_before:
        result.status = HIGHER_LAYER
        result.add_note('A-MSDU: %d MSDU(s), %d IPv4' % (len(msdus), ipv4_seen))
        return

    if not_decoded:
        result.status = NOT_DECODED
        result.reason = not_decoded
        return

    if failed:
        result.status, result.reason = failed
        return

    result.status = LINK_ONLY
    result.reason = ('A-MSDU with %d MSDU(s); no supported network payload' %
                     len(msdus))


def _classify_wifi_amsdu_raw(frame, data, layers, result, offset):
    """Parse A-MSDU subframes directly when the QosData helper did not."""
    higher_before = result.higher_units
    count = 0
    ipv4_seen = 0
    not_decoded = None
    failed = None

    while offset + 14 <= len(data):
        length = struct.unpack('!H', data[offset + 12:offset + 14])[0]
        if length < 8:
            break
        end = offset + 14 + length
        if end > len(data):
            result.status = TRUNCATED
            result.reason = ('A-MSDU subframe says %d bytes, only %d captured' %
                             (length, len(data) - offset - 14))
            return

        count += 1
        if result.link_src is None:
            result.link_src = _format_mac(data[offset + 6:offset + 12])
        if result.link_dst is None:
            result.link_dst = _format_mac(data[offset:offset + 6])

        llc = _llc_from_raw(data, offset + 14)
        if llc is None or not llc['snap']:
            pass
        elif llc['ethertype'] == IPV4_ETHERTYPE:
            if layers < 2:
                not_decoded = ('A-MSDU contains IPv4, but layers=%d stops at '
                               'the link layer' % layers)
            else:
                _apply_ipv4(data[llc['payload_offset']:end], layers, result)
                if result.status == HIGHER_LAYER:
                    ipv4_seen += 1
                elif result.status in (TRUNCATED, DECODE_FAILED):
                    failed = (result.status, result.reason)
        elif llc['ethertype'] in HIGHER_LAYER_ETHERTYPES:
            not_decoded = ('A-MSDU contains EtherType 0x%04x, which has no '
                           'decoder in pypcapfile' % llc['ethertype'])

        subframe_len = 14 + length
        offset = end + ((4 - (subframe_len % 4)) % 4)

    if result.higher_units > higher_before:
        result.status = HIGHER_LAYER
        result.add_note('A-MSDU: %d MSDU(s), %d IPv4' % (count, ipv4_seen))
        return
    if not_decoded:
        result.status = NOT_DECODED
        result.reason = not_decoded
        return
    if failed:
        result.status, result.reason = failed
        return

    result.status = LINK_ONLY
    result.reason = ('A-MSDU with %d MSDU(s); no supported network payload' %
                     count)


def _classify_wifi(data, layers, result, no_rtap=False):
    if len(data) < 4:
        result.status = TRUNCATED
        result.reason = 'Wi-Fi frame needs at least 4 bytes, only %d captured' % len(data)
        return

    try:
        frame = wifi.WIFI(data, no_rtap=no_rtap)
    except Exception as exc:
        result.status = DECODE_FAILED
        result.reason = 'Wi-Fi decode failed: %s' % exc
        return

    if not isinstance(frame, wifi.Wifi):
        result.status = DECODE_FAILED
        result.reason = 'Wi-Fi decoder did not return a frame'
        return

    category = getattr(frame, 'category', None)
    subtype = getattr(frame, 'subtype', None)
    result.level = LEVEL_LINK
    name = _wifi_name(frame)
    result.link_protocol = '802.11 %s' % _text(getattr(frame, 'name', None) or 'frame')

    result.link_src = _format_mac(_first_not_none(
        getattr(frame, 'sa', None), getattr(frame, 'ta', None),
        getattr(frame, 'bssid', None)))
    result.link_dst = _format_mac(_first_not_none(
        getattr(frame, 'da', None), getattr(frame, 'ra', None)))

    if isinstance(frame, wifi.Unknown):
        result.status = LINK_ONLY
        result.reason = ('unknown Wi-Fi category/subtype (%s/%s)' %
                         (category, subtype))
        return

    if category == 0:
        result.status = LINK_ONLY
        result.reason = 'Wi-Fi management frame: %s' % name
        return

    if category == 1:
        result.status = LINK_ONLY
        result.reason = 'Wi-Fi control frame: %s' % name
        return

    if category == 2:
        _classify_wifi_data(frame, data, layers, result)
        return

    result.status = LINK_ONLY
    result.reason = 'Wi-Fi category %s is not a data-bearing frame' % category


def _decode_record(data, link_type, layers):
    result = _Classification()

    if layers <= 0:
        result.status = NOT_DECODED
        result.reason = 'decoding not requested (layers=0)'
        return result.finalize()

    if linklayer.clookup(link_type) is None:
        result.status = UNSUPPORTED_LINK
        result.reason = 'no decoder for link type %d' % link_type
        return result.finalize()

    try:
        if link_type == 1:
            _classify_ethernet(data, layers, result)
        elif link_type in (105, 127):
            _classify_wifi(data, layers, result, no_rtap=(link_type == 105))
        else:
            result.status = UNSUPPORTED_LINK
            result.reason = 'no evidence decoder for link type %d' % link_type
    except Exception as exc:
        result.status = DECODE_FAILED
        result.reason = 'link decoder failed: %s' % exc

    return result.finalize()


class PacketEvidence(object):
    """Evidence and position for a single capture record."""

    __slots__ = ('ordinal', 'record_offset', 'data_offset', 'data_end',
                 'capture_len', 'captured_bytes', 'packet_len', 'timestamp',
                 'timestamp_us', 'status', 'level', 'reason', 'link_type',
                 'link_name', 'link_src', 'link_dst', 'src', 'dst', 'network',
                 'transport', 'src_port', 'dst_port', 'link_protocol',
                 'higher_units')

    def __init__(self, ordinal, record_offset, data_offset, data_end,
                 capture_len, captured_bytes, packet_len, timestamp,
                 timestamp_us, status, level, reason, link_type, link_name,
                 link_src=None, link_dst=None, src=None, dst=None,
                 network=None, transport=None, src_port=None, dst_port=None,
                 link_protocol=None, higher_units=0):
        self.ordinal = ordinal
        self.record_offset = record_offset
        self.data_offset = data_offset
        self.data_end = data_end
        self.capture_len = capture_len
        self.captured_bytes = captured_bytes
        self.packet_len = packet_len
        self.timestamp = timestamp
        self.timestamp_us = timestamp_us
        self.status = status
        self.level = level
        self.reason = reason
        self.link_type = link_type
        self.link_name = link_name
        self.link_src = link_src
        self.link_dst = link_dst
        self.src = src
        self.dst = dst
        self.network = network
        self.transport = transport
        self.src_port = src_port
        self.dst_port = dst_port
        self.link_protocol = link_protocol
        self.higher_units = higher_units

    @property
    def endpoint(self):
        """Best available source/destination pair for display."""
        if self.src is not None or self.dst is not None:
            return (self.src, self.dst)
        return (self.link_src, self.link_dst)

    @property
    def protocol(self):
        if self.transport:
            return '%s/%s' % (self.network, self.transport)
        if self.network:
            return self.network
        return self.link_protocol

    def to_dict(self):
        return {
            'ordinal': self.ordinal,
            'record_offset': self.record_offset,
            'data_offset': self.data_offset,
            'data_end': self.data_end,
            'capture_len': self.capture_len,
            'captured_bytes': self.captured_bytes,
            'packet_len': self.packet_len,
            'timestamp': self.timestamp,
            'timestamp_us': self.timestamp_us,
            'status': self.status,
            'level': self.level,
            'reason': self.reason,
            'link_type': self.link_type,
            'link_name': self.link_name,
            'link_src': self.link_src,
            'link_dst': self.link_dst,
            'src': self.src,
            'dst': self.dst,
            'network': self.network,
            'transport': self.transport,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'link_protocol': self.link_protocol,
            'higher_units': self.higher_units,
        }


class PositionRun(object):
    """A contiguous run of records sharing one status."""

    __slots__ = ('source', 'status', 'first_ordinal', 'last_ordinal',
                 'first_record_offset', 'last_record_offset',
                 'first_data_offset', 'last_data_end')

    def __init__(self, source, status, record):
        self.source = source
        self.status = status
        self.first_ordinal = record.ordinal
        self.last_ordinal = record.ordinal
        self.first_record_offset = record.record_offset
        self.last_record_offset = record.record_offset
        self.first_data_offset = record.data_offset
        self.last_data_end = record.data_end

    def extend(self, record):
        self.last_ordinal = record.ordinal
        self.last_record_offset = record.record_offset
        self.last_data_end = record.data_end

    @property
    def count(self):
        return self.last_ordinal - self.first_ordinal + 1

    @property
    def ordinals(self):
        if self.first_ordinal == self.last_ordinal:
            return str(self.first_ordinal)
        return '%d-%d' % (self.first_ordinal, self.last_ordinal)

    @property
    def record_offsets(self):
        if self.first_record_offset == self.last_record_offset:
            return '@%d' % self.first_record_offset
        return '%d..%d' % (self.first_record_offset,
                           self.last_record_offset)

    @property
    def data_offsets(self):
        if self.first_data_offset == self.last_data_end:
            return '@%d' % self.first_data_offset
        return '%d..%d' % (self.first_data_offset, self.last_data_end - 1)

    def to_dict(self):
        return {
            'source': self.source,
            'status': self.status,
            'count': self.count,
            'ordinals': self.ordinals,
            'first_ordinal': self.first_ordinal,
            'last_ordinal': self.last_ordinal,
            'first_record_offset': self.first_record_offset,
            'last_record_offset': self.last_record_offset,
            'first_data_offset': self.first_data_offset,
            'last_data_end': self.last_data_end,
        }


class CapturePointEvidence(object):
    """Evidence summary and accounting for one capture file."""

    def __init__(self, label, path, link_type, link_name, byteorder,
                 records, file_size):
        self.label = label
        self.path = path
        self.link_type = link_type
        self.link_name = link_name
        self.byteorder = byteorder
        self.records = records
        self.file_size = file_size

        self.record_count = len(records)
        self.status_counts = _new_counts()
        self.level_counts = _new_levels()
        self.higher_layer_units = 0

        for record in records:
            if record.status not in self.status_counts:
                raise EvidenceError('unknown record status: %s' % record.status)
            self.status_counts[record.status] += 1
            if record.level not in self.level_counts:
                raise EvidenceError('unknown evidence level: %s' % record.level)
            self.level_counts[record.level] += 1
            self.higher_layer_units += record.higher_units

        self._runs = self._build_runs()
        self.validate()

    @property
    def higher_layer_count(self):
        return self.status_counts[HIGHER_LAYER]

    @property
    def unparsed_count(self):
        return sum(self.status_counts[status] for status in UNPARSED_STATUSES)

    @property
    def non_higher_layer_count(self):
        return self.record_count - self.higher_layer_count

    @property
    def position_runs(self):
        return list(self._runs)

    def _build_runs(self):
        runs = []
        for record in self.records:
            if (runs and runs[-1].status == record.status and
                    runs[-1].last_ordinal + 1 == record.ordinal):
                runs[-1].extend(record)
            else:
                runs.append(PositionRun(self.label, record.status, record))
        return tuple(runs)

    def validate(self):
        if self.record_count != sum(self.status_counts.values()):
            raise EvidenceError(
                '%s: %d records but status counts sum to %d' %
                (self.label, self.record_count, sum(self.status_counts.values())))

        for status in STATUSES:
            run_count = sum(run.count for run in self._runs
                            if run.status == status)
            if run_count != self.status_counts[status]:
                raise EvidenceError(
                    '%s: status %s has %d records but runs sum to %d' %
                    (self.label, status, self.status_counts[status], run_count))

        previous_end = 24
        for record in self.records:
            if record.record_offset < previous_end:
                raise EvidenceError('%s: overlapping or unordered record offsets' %
                                    self.label)
            if record.data_end > self.file_size:
                raise EvidenceError(
                    '%s: record %d extends to %d, past file size %d' %
                    (self.label, record.ordinal, record.data_end, self.file_size))
            previous_end = record.data_end

    def to_dict(self, include_records=True):
        out = {
            'label': self.label,
            'path': self.path,
            'link_type': self.link_type,
            'link_name': self.link_name,
            'byteorder': self.byteorder,
            'file_size': self.file_size,
            'record_count': self.record_count,
            'status_counts': dict(self.status_counts),
            'level_counts': dict((str(k), v)
                                 for k, v in self.level_counts.items()),
            'higher_layer_units': self.higher_layer_units,
            'unparsed_count': self.unparsed_count,
            'non_higher_layer_count': self.non_higher_layer_count,
            'position_runs': [run.to_dict() for run in self._runs],
        }
        if include_records:
            out['records'] = [record.to_dict() for record in self.records]
        return out


class EvidenceReport(object):
    """Evidence summary across a package of capture points."""

    def __init__(self, points, decode_layers):
        self.points = list(points)
        self.decode_layers = decode_layers
        self.total_records = sum(point.record_count for point in self.points)
        self.status_counts = _new_counts()
        self.level_counts = _new_levels()
        self.higher_layer_units = 0

        for point in self.points:
            for status in STATUSES:
                self.status_counts[status] += point.status_counts[status]
            for level in self.level_counts:
                self.level_counts[level] += point.level_counts.get(level, 0)
            self.higher_layer_units += point.higher_layer_units

        self.validate()

    @property
    def higher_layer_count(self):
        return self.status_counts[HIGHER_LAYER]

    @property
    def unparsed_count(self):
        return sum(self.status_counts[status] for status in UNPARSED_STATUSES)

    @property
    def non_higher_layer_count(self):
        return self.total_records - self.higher_layer_count

    @property
    def reconciliation(self):
        rows = []
        for point in self.points:
            rows.extend(point.position_runs)
        return rows

    def validate(self):
        point_total = sum(point.record_count for point in self.points)
        if point_total != self.total_records:
            raise EvidenceError('point totals do not add up')

        status_total = sum(self.status_counts.values())
        if status_total != self.total_records:
            raise EvidenceError(
                'total records %d but status counts sum to %d' %
                (self.total_records, status_total))

        run_total = sum(run.count for run in self.reconciliation)
        if run_total != self.total_records:
            raise EvidenceError(
                'total records %d but position runs sum to %d' %
                (self.total_records, run_total))

        for point in self.points:
            point.validate()

    def to_dict(self, include_records=True):
        return {
            'decode_layers': self.decode_layers,
            'total_records': self.total_records,
            'status_counts': dict(self.status_counts),
            'level_counts': dict((str(k), v)
                                 for k, v in self.level_counts.items()),
            'higher_layer_count': self.higher_layer_count,
            'non_higher_layer_count': self.non_higher_layer_count,
            'unparsed_count': self.unparsed_count,
            'higher_layer_units': self.higher_layer_units,
            'accounting': {
                'sum_of_status_counts': sum(self.status_counts.values()),
                'sum_of_point_records': sum(
                    point.record_count for point in self.points),
                'sum_of_run_counts': sum(
                    run.count for run in self.reconciliation),
            },
            'capture_points': [
                point.to_dict(include_records=include_records)
                for point in self.points
            ],
            'reconciliation': [run.to_dict()
                               for run in self.reconciliation],
        }


class _RawRecord(object):
    __slots__ = ('ordinal', 'record_offset', 'data_offset', 'capture_len',
                 'captured_bytes', 'packet_len', 'timestamp', 'timestamp_us',
                 'data', 'truncated', 'reason')

    def __init__(self, ordinal, record_offset, data_offset, capture_len,
                 captured_bytes, packet_len, timestamp, timestamp_us, data,
                 truncated=False, reason=None):
        self.ordinal = ordinal
        self.record_offset = record_offset
        self.data_offset = data_offset
        self.capture_len = capture_len
        self.captured_bytes = captured_bytes
        self.packet_len = packet_len
        self.timestamp = timestamp
        self.timestamp_us = timestamp_us
        self.data = data
        self.truncated = truncated
        self.reason = reason

    @property
    def data_end(self):
        return self.data_offset + self.captured_bytes


def _file_size(file_h):
    try:
        return os.fstat(file_h.fileno()).st_size
    except (AttributeError, OSError):
        pass

    try:
        position = file_h.tell()
        file_h.seek(0, os.SEEK_END)
        size = file_h.tell()
        file_h.seek(position)
        return size
    except (AttributeError, OSError):
        return None


def _read_records(file_h, file_size):
    """Read every pcap record, including incomplete trailing records."""
    header = savefile._load_savefile_header(file_h)
    endian = '>' if header.byteorder == b'big' else '<'
    try:
        offset = file_h.tell()
    except (AttributeError, OSError):
        offset = 24
    ordinal = 1
    records = []

    while True:
        record_offset = offset
        raw_header = file_h.read(16)
        if not raw_header:
            break

        if len(raw_header) < 16:
            records.append(_RawRecord(
                ordinal, record_offset, record_offset, len(raw_header),
                len(raw_header), 0, 0, 0, raw_header, truncated=True,
                reason='incomplete record header: %d of 16 bytes' %
                len(raw_header)))
            offset = record_offset + len(raw_header)
            break

        (timestamp, timestamp_us, capture_len, packet_len) = struct.unpack(
            endian + 'IIII', raw_header)
        data_offset = record_offset + 16

        if file_size is not None:
            remaining = max(file_size - data_offset, 0)
            to_read = min(capture_len, remaining)
        else:
            to_read = capture_len
        data = file_h.read(to_read)
        captured = len(data)
        offset = data_offset + captured

        truncated = captured != capture_len
        reason = None
        if truncated:
            reason = ('record body truncated: header says %d bytes, %d captured' %
                      (capture_len, captured))

        records.append(_RawRecord(
            ordinal, record_offset, data_offset, capture_len, captured,
            packet_len, timestamp, timestamp_us, data,
            truncated=truncated, reason=reason))
        ordinal += 1

        if truncated:
            break

    return header, records, offset


def _link_name(link_type):
    name = linklayer.lookup(link_type)
    if name:
        return name
    return 'LINKTYPE_%d' % link_type


def _build_record_evidence(raw, link_type, link_name, layers):
    if raw.truncated:
        classification = _Classification()
        classification.status = TRUNCATED
        classification.reason = raw.reason
        classification.finalize()
    else:
        classification = _decode_record(raw.data, link_type, layers)

    return PacketEvidence(
        ordinal=raw.ordinal,
        record_offset=raw.record_offset,
        data_offset=raw.data_offset,
        data_end=raw.data_end,
        capture_len=raw.capture_len,
        captured_bytes=raw.captured_bytes,
        packet_len=raw.packet_len,
        timestamp=raw.timestamp,
        timestamp_us=raw.timestamp_us,
        status=classification.status,
        level=classification.level,
        reason=classification.reason,
        link_type=link_type,
        link_name=link_name,
        link_src=classification.link_src,
        link_dst=classification.link_dst,
        src=classification.src,
        dst=classification.dst,
        network=classification.network,
        transport=classification.transport,
        src_port=classification.src_port,
        dst_port=classification.dst_port,
        link_protocol=classification.link_protocol,
        higher_units=classification.higher_units,
    )


def _open_source(source):
    if hasattr(source, 'read'):
        return source, False
    path = os.fspath(source)
    return open(path, 'rb'), True


def _source_name(source):
    name = getattr(source, 'name', None)
    if name is not None:
        return _text(name)
    try:
        return _text(os.fspath(source))
    except TypeError:
        return '<capture>'


def summarize_capture(source, label=None, layers=3):
    """Summarize one capture file (path or binary file object).

    ``layers`` follows the usual pypcapfile meaning: 1 decodes the link layer,
    2 adds the network layer, and 3 adds the transport layer.  Positions and
    status accounting are available even when ``layers=0``.
    """
    file_h, should_close = _open_source(source)
    try:
        try:
            file_h.seek(0)
        except (AttributeError, OSError):
            pass
        size = _file_size(file_h)
        if size == 0:
            size = None
        header, raw_records, end_offset = _read_records(file_h, size)
        if size is None:
            size = end_offset
    finally:
        if should_close:
            file_h.close()

    link_name = _link_name(header.ll_type)
    records = [
        _build_record_evidence(raw, header.ll_type, link_name, layers)
        for raw in raw_records
    ]

    if label is None:
        label = _source_name(source)
    else:
        label = _text(label)

    return CapturePointEvidence(
        label=label,
        path=_source_name(source),
        link_type=header.ll_type,
        link_name=link_name,
        byteorder=_text(header.byteorder),
        records=records,
        file_size=size,
    )


def _normalise_sources(sources):
    if isinstance(sources, dict):
        return [(label, source) for label, source in sources.items()]

    if (isinstance(sources, (str, bytes)) or hasattr(sources, 'read') or
            hasattr(sources, '__fspath__')):
        return [(None, sources)]

    entries = []
    for item in sources:
        if (isinstance(item, (tuple, list)) and len(item) == 2 and
                not hasattr(item, 'read') and not isinstance(item, (str, bytes))):
            entries.append((item[0], item[1]))
        else:
            entries.append((None, item))
    return entries


def summarize_package(sources, layers=3):
    """Summarize a package containing one or more capture points.

    ``sources`` may be a path/file object, a list of paths/file objects, a
    ``{label: source}`` mapping, or a list of ``(label, source)`` pairs.
    """
    points = []
    used_labels = {}

    for label, source in _normalise_sources(sources):
        if label is None:
            label = _source_name(source)
        base = _text(label)
        used_labels[base] = used_labels.get(base, 0) + 1
        if used_labels[base] > 1:
            label = '%s#%d' % (base, used_labels[base])
        points.append(summarize_capture(source, label=label, layers=layers))

    return EvidenceReport(points, layers)


def load_manifest(manifest_path):
    """Load a JSON manifest of capture points.

    Accepted shapes::

        [{"label": "wifi-1", "path": "wifi.pcap"}]
        {"capture_points": [{"label": "eth-span", "path": "eth.pcap"}]}

    Relative capture paths are resolved against the manifest directory.
    """
    with open(manifest_path, 'r') as manifest_file:
        manifest = json.load(manifest_file)

    if isinstance(manifest, dict):
        entries = (manifest.get('capture_points') or
                   manifest.get('sources') or manifest.get('captures'))
        if entries is None:
            raise EvidenceError(
                'manifest object needs capture_points, sources, or captures')
    else:
        entries = manifest

    if not isinstance(entries, list):
        raise EvidenceError('manifest capture list must be an array')

    base_dir = os.path.dirname(os.path.abspath(manifest_path))
    result = []
    for index, entry in enumerate(entries):
        if isinstance(entry, str):
            path = entry
            label = os.path.basename(entry)
        elif isinstance(entry, dict):
            path = entry.get('path') or entry.get('file') or entry.get('capture')
            if not path:
                raise EvidenceError('manifest entry %d has no path' % index)
            label = entry.get('label') or entry.get('name') or os.path.basename(path)
        else:
            raise EvidenceError('invalid manifest entry at index %d' % index)

        if not os.path.isabs(path):
            path = os.path.join(base_dir, path)
        result.append((label, path))

    return result


def _format_table(headers, rows, align_right=None):
    if align_right is None:
        align_right = set()
    widths = [len(str(header)) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(str(value)))

    def render(row):
        cells = []
        for index, value in enumerate(row):
            value = str(value)
            if index in align_right:
                cells.append(value.rjust(widths[index]))
            else:
                cells.append(value.ljust(widths[index]))
        return '  '.join(cells).rstrip()

    lines = [render(headers), '  '.join('-' * width for width in widths)]
    lines.extend(render(row) for row in rows)
    return '\n'.join(lines)


def format_summary(report):
    """Render a per-source status table."""
    headers = ['SOURCE', 'LINKTYPE', 'RECORDS', HIGHER_LAYER, LINK_ONLY,
               ENCRYPTED, UNSUPPORTED_LINK, DECODE_FAILED, TRUNCATED,
               NOT_DECODED]
    rows = []
    for point in report.points:
        rows.append([
            point.label,
            point.link_name,
            point.record_count,
        ] + [point.status_counts[status] for status in STATUSES])

    rows.append(['TOTAL', '', report.total_records] +
                [report.status_counts[status] for status in STATUSES])

    lines = [_format_table(headers, rows, align_right=set(range(2, len(headers))))]
    lines.append('')
    lines.append('Status meanings:')
    for status in STATUSES:
        lines.append('  %-17s %s' % (status, STATUS_DESCRIPTIONS[status]))
    lines.append('')
    lines.append(
        'Higher-layer evidence: %d/%d records; %d decoded network/transport '
        'unit(s).' % (report.higher_layer_count, report.total_records,
                      report.higher_layer_units))
    lines.append(
        'Unparsed (unsupported_link + decode_failed + truncated + '
        'not_decoded): %d/%d records.' %
        (report.unparsed_count, report.total_records))
    lines.append(
        'Accounting: total=%d, status sum=%d, point sum=%d.' %
        (report.total_records, sum(report.status_counts.values()),
         sum(point.record_count for point in report.points)))
    return '\n'.join(lines)


def format_source_evidence(report):
    """Show which decoded protocols/statuses make up each source's count."""
    lines = ['Evidence by source:']
    for point in report.points:
        higher = collections.Counter()
        other = collections.Counter()
        for record in point.records:
            if record.status == HIGHER_LAYER:
                higher[record.protocol or 'higher layer'] += 1
            else:
                label = record.link_protocol or record.status
                other[(record.status, label)] += 1

        pieces = []
        for protocol, count in sorted(higher.items(),
                                      key=lambda item: (-item[1], item[0])):
            units = sum(record.higher_units for record in point.records
                        if record.status == HIGHER_LAYER and
                        (record.protocol or 'higher layer') == protocol)
            suffix = ''
            if units != count:
                suffix = ' (%d units)' % units
            pieces.append('%s=%d%s' % (protocol, count, suffix))

        for (status, label), count in sorted(
                other.items(), key=lambda item: (-item[1], item[0][0],
                                                 item[0][1])):
            pieces.append('%s/%s=%d' % (status, label, count))

        lines.append('  %-22s %s' % (point.label, '; '.join(pieces) or '-'))
    return '\n'.join(lines)


def format_reconciliation(report):
    """Render contiguous position runs, one status group per row."""
    headers = ['SOURCE', 'STATUS', 'RECORDS', 'ORDINALS',
               'RECORD-OFFSETS', 'DATA-OFFSETS']
    rows = []
    for run in report.reconciliation:
        rows.append([
            run.source,
            run.status,
            run.count,
            run.ordinals,
            run.record_offsets,
            run.data_offsets,
        ])

    lines = [_format_table(headers, rows, align_right={2})]
    lines.append('')
    lines.append(
        'Offsets are absolute byte offsets in each capture file. '
        'RECORD-OFFSETS covers each 16-byte record header; DATA-OFFSETS '
        'covers captured packet bytes (inclusive).')
    lines.append(
        'Reconciliation: records=%d, status sum=%d, run sum=%d.' %
        (report.total_records, sum(report.status_counts.values()),
         sum(run.count for run in report.reconciliation)))
    return '\n'.join(lines)


def format_records(report):
    """Render one line per record for detailed spot checks."""
    headers = ['SOURCE', 'ORD', 'STATUS', 'LEVEL', 'RECORD-OFF', 'DATA-OFF',
               'LEN', 'SOURCE -> DEST', 'PROTOCOL', 'REASON']
    rows = []
    for point in report.points:
        for record in point.records:
            src, dst = record.endpoint
            endpoint = '%s -> %s' % (src or '-', dst or '-')
            rows.append([
                point.label, record.ordinal, record.status,
                record.level or '-', record.record_offset,
                record.data_offset, record.captured_bytes, endpoint,
                record.protocol or '-', record.reason or '-',
            ])
    return _format_table(headers, rows, align_right={1, 4, 5, 6})


def format_report(report, include_records=False):
    """Render a complete text report."""
    parts = [format_summary(report), '', format_source_evidence(report), '',
             format_reconciliation(report)]
    if include_records:
        parts.extend(['', format_records(report)])
    return '\n'.join(parts)
