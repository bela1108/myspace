"""pcap ingestion powered by ``pypcapfile``.

Responsibilities:

* parse classic libpcap savefiles through :func:`pcapfile.savefile.load_savefile`;
* compute the original 1-based record ordinal and the exact byte offset of
  each record header (the 24-byte global header plus ``16 + capture_len``
  per record);
* split naive concatenations of several pcap files (multiple global headers)
  into segments so stitched evidence still yields per-segment locations;
* decode Ethernet/IPv4/TCP/UDP with pypcapfile's protocol classes and extract
  the fictional session identifiers from application payloads.

The module never accesses the network and never guesses collection points.
"""

from __future__ import annotations

import io
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from pcapfile.savefile import load_savefile
from pcapfile.protocols.linklayer.ethernet import Ethernet
from pcapfile.protocols.network.ip import IP, parse_ipv4
from pcapfile.protocols.transport.tcp import TCP
from pcapfile.protocols.transport.udp import UDP

from forensic_slice.model import FlowEndpoint, sha256_hex, utc_iso

#: (magic bytes on disk, struct endian, nanosecond resolution)
PCAP_MAGICS: list[tuple[bytes, str, bool]] = [
    (b"\xd4\xc3\xb2\xa1", "<", False),  # 0xa1b2c3d4 little-endian
    (b"\xa1\xb2\xc3\xd4", ">", False),  # big-endian
    (b"\x4d\x3c\xb2\xa1", "<", True),   # 0xa1b23c4d little-endian ns
    (b"\xa1\xb2\x3c\x4d", ">", True),   # big-endian ns
]

DEFAULT_SESSION_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    (
        "session-id-kv",
        re.compile(
            r"session[\s_\-]*id\s*[:=]\s*[\"']?([A-Za-z0-9][A-Za-z0-9._\-]{0,63})",
            re.IGNORECASE,
        ),
    ),
    (
        "session-kv",
        re.compile(
            r"session\s*[:=]\s*[\"']?([A-Za-z0-9][A-Za-z0-9._\-]{0,63})",
            re.IGNORECASE,
        ),
    ),
    (
        "ses-token",
        re.compile(r"\b(SES[-_][A-Za-z0-9][A-Za-z0-9._\-]{0,63})\b"),
    ),
    (
        "chinese-session-number",
        re.compile(r"会话编号\s*[:：=]\s*([A-Za-z0-9][A-Za-z0-9._\-]{0,63})"),
    ),
    (
        "chinese-session",
        re.compile(r"会话\s*[:：=]\s*([A-Za-z0-9][A-Za-z0-9._\-]{0,63})"),
    ),
]

PRINTABLE_PREVIEW_LIMIT = 240


class _NamedBytesIO(io.BytesIO):
    """BytesIO with a name attribute; pypcapfile logs input_file.name."""

    def __init__(self, data: bytes, name: str) -> None:
        super().__init__(data)
        self._named_name = name

    @property
    def name(self) -> str:  # type: ignore[override]
        return self._named_name


def file_sha256(path: str | Path) -> str:
    digest = hashlib_sha256_file(path)
    return digest


def hashlib_sha256_file(path: str | Path) -> str:
    import hashlib

    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


@dataclass
class RawRecord:
    """One packet record as parsed from a pcap segment."""

    ordinal: int                 # 1-based record index inside the segment
    record_offset: int           # record-header offset relative to segment start
    absolute_offset: int         # record-header offset inside the physical file
    timestamp: float
    ts_sec: int
    ts_frac: int
    ns_resolution: bool
    frame: bytes
    record_header_raw: bytes
    capture_len: int
    packet_len: int
    linktype: int
    byteorder: str
    segment_index: int = 0
    segment_start: int = 0


@dataclass
class PcapSegment:
    index: int
    start: int
    end: int
    blob: bytes
    sha256: str
    linktype: int
    byteorder: str
    ns_resolution: bool
    records: list[RawRecord] = field(default_factory=list)


@dataclass
class PhysicalCapture:
    path: Path
    sha256: str
    segments: list[PcapSegment]

    @property
    def records(self) -> list[RawRecord]:
        result: list[RawRecord] = []
        for segment in self.segments:
            result.extend(segment.records)
        return result


def _match_magic(data: bytes, offset: int) -> Optional[tuple[str, bool]]:
    for magic, endian, ns in PCAP_MAGICS:
        if data.startswith(magic, offset):
            return endian, ns
    return None


def _valid_header(data: bytes, offset: int) -> Optional[tuple[str, bool, int]]:
    """Validate a 24-byte pcap global header at ``offset``."""
    match = _match_magic(data, offset)
    if match is None or offset + 24 > len(data):
        return None
    endian, ns = match
    try:
        _magic, major, minor, tz_off, ts_acc, snaplen, linktype = struct.unpack(
            endian + "IhhIIII", data[offset : offset + 24]
        )
    except struct.error:
        return None
    if major != 2 or tz_off != 0 or ts_acc != 0:
        return None
    if linktype > 100000 or snaplen > 0xFFFF_FFFF:
        return None
    return endian, ns, linktype


def _walk_records_end(data: bytes, start: int, endian: str) -> Optional[int]:
    """Walk packet records from ``start`` (global header start); return end.

    The returned offset is immediately after the last record.  ``None`` means
    the record chain is malformed/truncated.
    """
    position = start + 24
    total = len(data)
    while True:
        # A valid pcap global header at a record boundary marks the start of
        # the next segment in a naive concatenation.
        if _valid_header(data, position) is not None:
            return position
        if position + 16 > total:
            return position if position == total else None
        try:
            _ts_sec, _ts_frac, capture_len, _packet_len = struct.unpack(
                endian + "IIII", data[position : position + 16]
            )
        except struct.error:
            return None
        if capture_len > total - (position + 16) or capture_len > 64 * 1024 * 1024:
            return None
        position += 16 + capture_len
        if position > total:
            return None
        if position == total:
            return total


def split_pcap_segments(data: bytes) -> list[tuple[int, int]]:
    """Split (possibly concatenated) pcap bytes into ``(start, end)`` spans.

    A naive ``cat a.pcap b.pcap`` produces two global headers.  We greedily
    walk each valid header and its records; when the record chain ends exactly
    at another magic, that begins the next segment.  False magic occurrences
    inside packet payloads fail header/chain validation and are skipped.
    """
    spans: list[tuple[int, int]] = []
    position = 0
    total = len(data)
    while position < total:
        header = _valid_header(data, position)
        if header is None:
            next_magic = _find_next_magic(data, position + 1)
            if next_magic is None:
                break
            position = next_magic
            continue
        endian = header[0]
        end = _walk_records_end(data, position, endian)
        if end is None or end <= position + 24:
            next_magic = _find_next_magic(data, position + 4)
            if next_magic is None:
                break
            position = next_magic
            continue
        spans.append((position, end))
        position = end
    return spans


def _find_next_magic(data: bytes, start: int) -> Optional[int]:
    best: Optional[int] = None
    for magic, _endian, _ns in PCAP_MAGICS:
        index = data.find(magic, start)
        if index != -1 and (best is None or index < best):
            best = index
    return best


def _parse_segment(
    blob: bytes, segment_index: int, segment_start: int
) -> PcapSegment:
    header_info = _valid_header(blob, 0)
    if header_info is None:
        raise ValueError("segment does not contain a valid pcap global header")
    endian, ns_resolution, linktype = header_info
    handle = _NamedBytesIO(blob, f"<pcap-segment-{segment_index}>")
    try:
        savefile = load_savefile(handle, layers=0, verbose=False)
    finally:
        handle.close()
    if savefile is None:
        raise ValueError("pypcapfile failed to parse pcap segment")

    records: list[RawRecord] = []
    offset = 24
    for ordinal, packet in enumerate(savefile.packets, start=1):
        frame = packet.packet
        if not isinstance(frame, bytes):
            # With layers=0 pypcapfile returns the captured frame as bytes.
            frame = bytes(frame)
        record_header_raw = blob[offset : offset + 16]
        frac_divisor = 1_000_000_000 if ns_resolution else 1_000_000
        timestamp = packet.timestamp + packet.timestamp_us / frac_divisor
        records.append(
            RawRecord(
                ordinal=ordinal,
                record_offset=offset,
                absolute_offset=segment_start + offset,
                timestamp=timestamp,
                ts_sec=int(packet.timestamp),
                ts_frac=int(packet.timestamp_us),
                ns_resolution=ns_resolution,
                frame=frame,
                record_header_raw=record_header_raw,
                capture_len=int(packet.capture_len),
                packet_len=int(packet.packet_len),
                linktype=int(linktype),
                byteorder=endian,
                segment_index=segment_index,
                segment_start=segment_start,
            )
        )
        offset += 16 + int(packet.capture_len)

    return PcapSegment(
        index=segment_index,
        start=segment_start,
        end=segment_start + len(blob),
        blob=blob,
        sha256=sha256_hex(blob),
        linktype=int(linktype),
        byteorder=endian,
        ns_resolution=ns_resolution,
        records=records,
    )


def load_physical_capture(path: str | Path) -> PhysicalCapture:
    """Load a pcap file (or naive concatenation) with full location metadata."""
    capture_path = Path(path).expanduser().resolve()
    data = capture_path.read_bytes()
    spans = split_pcap_segments(data)
    if not spans:
        raise ValueError(f"no supported pcap data found in {capture_path}")
    segments: list[PcapSegment] = []
    for index, (start, end) in enumerate(spans):
        blob = data[start:end]
        segments.append(_parse_segment(blob, index, start))
    return PhysicalCapture(
        path=capture_path,
        sha256=sha256_hex(data),
        segments=segments,
    )


def format_mac(value: bytearray | bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def extract_application_payload(frame: bytes, linktype: Optional[int]) -> Optional[bytes]:
    """Return the L4 payload using pypcapfile decoders; ``None`` if undecodable."""
    try:
        if linktype == 1:  # Ethernet
            ethernet = Ethernet(frame, layers=0)
            ethertype = int(ethernet.type)
            network = bytes(ethernet.payload)
            if ethertype == 0x8100 and len(network) >= 4:  # 802.1Q VLAN
                ethertype = struct.unpack("!H", network[2:4])[0]
                network = network[4:]
            if ethertype != 0x0800:
                return None
            return _extract_ip_payload(network)
        if linktype in (101, 228, 229):  # raw IPv4 / Linux raw
            return _extract_ip_payload(frame)
        if linktype == 0:  # BSD loopback: 4-byte address family prefix
            if len(frame) > 4:
                return _extract_ip_payload(frame[4:])
        return None
    except Exception:
        return None


def decode_flow(frame: bytes, linktype: Optional[int]) -> FlowEndpoint:
    """Decode endpoint/flow metadata with pypcapfile; never raises."""
    flow = FlowEndpoint()
    try:
        if linktype == 1:
            ethernet = Ethernet(frame, layers=0)
            flow.src_mac = format_mac(ethernet.src)
            flow.dst_mac = format_mac(ethernet.dst)
            ethertype = int(ethernet.type)
            network = bytes(ethernet.payload)
            if ethertype == 0x8100 and len(network) >= 4:
                ethertype = struct.unpack("!H", network[2:4])[0]
                network = network[4:]
            if ethertype == 0x0800:
                _fill_ip_flow(network, flow)
        elif linktype in (101, 228, 229):
            _fill_ip_flow(frame, flow)
        elif linktype == 0 and len(frame) > 4:
            _fill_ip_flow(frame[4:], flow)
    except Exception:
        return flow
    return flow


def _fill_ip_flow(ip_bytes: bytes, flow: FlowEndpoint) -> None:
    ip_packet = IP(ip_bytes, layers=0)
    flow.src_ip = parse_ipv4(int(ip_packet.src)).decode("ascii")
    flow.dst_ip = parse_ipv4(int(ip_packet.dst)).decode("ascii")
    protocol = int(ip_packet.p)
    flow.protocol = {6: "tcp", 17: "udp"}.get(protocol, str(protocol))
    layer4 = bytes(ip_packet.payload)
    if protocol == 6:
        tcp = TCP(layer4, layers=0)
        flow.src_port = int(tcp.src_port)
        flow.dst_port = int(tcp.dst_port)
    elif protocol == 17:
        udp = UDP(layer4)
        flow.src_port = int(udp.src_port)
        flow.dst_port = int(udp.dst_port)


def _extract_ip_payload(ip_bytes: bytes) -> Optional[bytes]:
    ip_packet = IP(ip_bytes, layers=0)
    protocol = int(ip_packet.p)
    layer4 = bytes(ip_packet.payload)
    if protocol == 6:
        tcp = TCP(layer4, layers=0)
        return bytes(tcp.payload)
    if protocol == 17:
        udp = UDP(layer4)
        return bytes(udp.payload)
    return layer4


def _match_patterns(
    text: str, custom_regex: Optional[str]
) -> tuple[Optional[str], Optional[str]]:
    if custom_regex:
        try:
            pattern = re.compile(custom_regex)
        except re.error:
            pattern = re.compile(custom_regex, re.IGNORECASE)
        match = pattern.search(text)
        if match:
            session_id = match.group(1) if match.groups() else match.group(0)
            return session_id.strip(), "custom-regex"
    for name, pattern in DEFAULT_SESSION_PATTERNS:
        target = (
            text.encode("utf-8", errors="replace")
            if isinstance(pattern.pattern, bytes)
            else text
        )
        match = pattern.search(target)
        if match:
            matched = match.group(1)
            if isinstance(matched, bytes):
                matched = matched.decode("utf-8", errors="replace")
            return matched.strip(), name
    return None, None


def extract_session_id(
    app_payload: Optional[bytes],
    frame: bytes,
    custom_regex: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Extract a fictional session identifier from payload then raw frame."""
    if app_payload:
        text = app_payload.decode("utf-8", errors="replace")
        session_id, extractor = _match_patterns(text, custom_regex)
        if session_id:
            return session_id, extractor
    frame_text = frame.decode("utf-8", errors="replace")
    return _match_patterns(frame_text, custom_regex)


def payload_preview(data: Optional[bytes], limit: int = PRINTABLE_PREVIEW_LIMIT) -> str:
    if not data:
        return ""
    text = data.decode("utf-8", errors="replace")
    cleaned = "".join(ch if (ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32) else "?" for ch in text)
    return cleaned[:limit]


def iso_timestamp(timestamp: float) -> str:
    return utc_iso(timestamp) or ""
