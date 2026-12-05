"""Truncation-safe field provenance annotation between pypcapfile and tables.

Pipeline position:

    pcap bytes / raw fragment
        -> pypcapfile savefile.load_savefile / layer structs (reference parse)
        -> this module: bounds-checked walk + three-class provenance ledger
        -> table export CSV + column provenance CSV + summary JSON

Classes (see FIELD_PROVENANCE_REPORT.md):

* physical_read  物理读到: wire/record fields directly unpacked from bytes
* rule_derived   解释规则派生: values from named deterministic decode rules
* missing        资料缺失: required source bytes are absent from the fragment

A table cell populated for a missing field without another traced source is an
unsupported backfill and must not be used as identity evidence.
"""

from __future__ import annotations

import csv
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pcapfile.linklayer as linklayer  # noqa: E402
from pcapfile import savefile  # noqa: E402
from pcapfile.protocols.linklayer.ethernet import Ethernet  # noqa: E402
from pcapfile.protocols.network.ip import IP, parse_ipv4  # noqa: E402
from pcapfile.protocols.transport.tcp import TCP  # noqa: E402

CLASS_PHYSICAL_READ = "physical_read"
CLASS_RULE_DERIVED = "rule_derived"
CLASS_MISSING = "missing"

CLASS_LABELS_ZH = {
    CLASS_PHYSICAL_READ: "物理读到",
    CLASS_RULE_DERIVED: "解释规则派生",
    CLASS_MISSING: "资料缺失",
}

USE_READ_CORE = "read_core"
USE_DERIVED = "derived_reference"
USE_VERIFY = "verification"
USE_LOOKUP = "lookup_reference"
USE_ARCHIVE = "archive_crosscheck"
USE_MISSING = "missing_unusable"
USE_BACKFILL = "backfill_inadmissible"

LEDGER_FIELDS = [
    "evidence_id", "artifact", "frame_no", "layer", "column", "field",
    "value", "provenance", "source", "byte_range", "pypcapfile_ref",
    "rule", "testimony_use", "crosscheck", "note",
]

# (column key, Chinese display name, layer, display-value class,
#  read source, interpretation rule, pypcapfile mapping, testimony use)
COLUMN_SPEC = [
    ("evidence_id", "证据编号", "container", CLASS_PHYSICAL_READ,
     "证据集合分配", "证据登记", "evidence registry", USE_READ_CORE),
    ("artifact", "证据文件", "container", CLASS_PHYSICAL_READ,
     "工作区样本路径", "证据登记", "-", USE_READ_CORE),
    ("frame_no", "帧序号", "container", CLASS_PHYSICAL_READ,
     "pcap 记录顺序或样本序号", "记录顺序", "pcapfile.packets index", USE_READ_CORE),
    ("container", "容器类型", "container", CLASS_RULE_DERIVED,
     "文件格式判定", "magic/扩展名规则", "savefile._load_savefile_header", USE_DERIVED),
    ("pcap_ts_utc", "pcap时间(UTC)", "pcap_record", CLASS_RULE_DERIVED,
     "记录头 ts_sec+ts_usec", "Unix 时间戳换算 UTC ISO-8601",
     "pcap_packet.timestamp/timestamp_us", USE_DERIVED),
    ("pcap_ts_sec", "时间戳秒", "pcap_record", CLASS_PHYSICAL_READ,
     "pcap 记录头 0:4", "struct <I 直读", "pcap_packet.timestamp", USE_READ_CORE),
    ("pcap_ts_usec", "时间戳微秒", "pcap_record", CLASS_PHYSICAL_READ,
     "pcap 记录头 4:8", "struct <I 直读", "pcap_packet.timestamp_us", USE_READ_CORE),
    ("caplen", "捕获长度 caplen", "pcap_record", CLASS_PHYSICAL_READ,
     "pcap 记录头 8:12", "struct <I = incl_len", "pcap_packet.capture_len", USE_READ_CORE),
    ("origlen", "原始长度 origlen", "pcap_record", CLASS_PHYSICAL_READ,
     "pcap 记录头 12:16", "struct <I = orig_len", "pcap_packet.packet_len", USE_READ_CORE),
    ("record_truncated", "记录级截断", "pcap_record", CLASS_RULE_DERIVED,
     "caplen 与 origlen", "caplen < origlen 判定", "savefile._read_a_packet", USE_VERIFY),
    ("eth_dst", "以太网目的MAC", "ethernet", CLASS_RULE_DERIVED,
     "帧字节 0:6", "6 字节格式化为 aa:bb:cc:dd:ee:ff",
     "Ethernet.dst (bytearray)", USE_DERIVED),
    ("eth_src", "以太网源MAC", "ethernet", CLASS_RULE_DERIVED,
     "帧字节 6:12", "6 字节格式化为 aa:bb:cc:dd:ee:ff",
     "Ethernet.src (bytearray)", USE_DERIVED),
    ("eth_type", "EtherType", "ethernet", CLASS_PHYSICAL_READ,
     "帧字节 12:14", "struct !H 直读", "Ethernet.type", USE_READ_CORE),
    ("eth_type_name", "以太类型名称", "ethernet", CLASS_RULE_DERIVED,
     "EtherType 查表", "payload_type: 0x0800 -> IPv4",
     "ethernet.payload_type", USE_LOOKUP),
    ("ip_version", "IP版本", "ipv4", CLASS_PHYSICAL_READ,
     "IP 首字节高 4 位", "wire 位域直读(必须=4)", "IP.v", USE_READ_CORE),
    ("ip_ihl", "IHL(32位字)", "ipv4", CLASS_PHYSICAL_READ,
     "IP 首字节低 4 位", "wire 位域直读", "IP.hl", USE_READ_CORE),
    ("ip_header_len", "IP头长度(字节)", "ipv4", CLASS_RULE_DERIVED,
     "IHL", "IHL*4", "IP payload_start=hl*4", USE_DERIVED),
    ("ip_tos", "TOS/DSCP字节", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 1", "struct !B 直读", "IP.tos", USE_READ_CORE),
    ("ip_dscp", "DSCP", "ipv4", CLASS_RULE_DERIVED,
     "TOS 高 6 位", "tos>>2 (RFC2474)", "- (库未暴露)", USE_DERIVED),
    ("ip_ecn", "ECN", "ipv4", CLASS_RULE_DERIVED,
     "TOS 低 2 位", "tos&0x03 (RFC3168)", "- (库未暴露)", USE_DERIVED),
    ("ip_total_len", "IP总长度(声明)", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 2:4", "struct !H 直读", "IP.len", USE_READ_CORE),
    ("ip_id", "IP标识 ID", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 4:6", "struct !H 直读", "IP.id", USE_READ_CORE),
    ("ip_flags", "IP标志(3位原值)", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 6:8 高 3 位", "16bit 字段 >>13", "IP.flags", USE_READ_CORE),
    ("ip_flags_name", "IP标志名称", "ipv4", CLASS_RULE_DERIVED,
     "flags 位域", "R/DF/MF 位命名 (RFC791)", "- (库仅给整数)", USE_DERIVED),
    ("ip_frag_off", "片偏移", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 6:8 低 13 位", "16bit 字段 &0x1fff", "IP.off", USE_READ_CORE),
    ("ip_ttl", "TTL", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 8", "struct !B 直读", "IP.ttl", USE_READ_CORE),
    ("ip_protocol", "协议号", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 9", "struct !B 直读", "IP.p", USE_READ_CORE),
    ("ip_protocol_name", "协议名称", "ipv4", CLASS_RULE_DERIVED,
     "协议号查表", "6->TCP, 17->UDP", "ip.payload_type", USE_LOOKUP),
    ("ip_checksum", "IP校验和(原值)", "ipv4", CLASS_PHYSICAL_READ,
     "IP 字节 10:12", "struct !H 直读", "IP.sum", USE_READ_CORE),
    ("ip_checksum_valid", "IP校验和核验", "ipv4", CLASS_RULE_DERIVED,
     "整个 IP 头", "RFC1071 反码求和重算比对", "- (库只存值不核验)", USE_VERIFY),
    ("ip_src", "源IP(点分)", "ipv4", CLASS_RULE_DERIVED,
     "IP 字节 12:16 的 u32", "u32 -> dotted-quad (parse_ipv4)",
     "IP.src + parse_ipv4", USE_DERIVED),
    ("ip_dst", "目的IP(点分)", "ipv4", CLASS_RULE_DERIVED,
     "IP 字节 16:20 的 u32", "u32 -> dotted-quad (parse_ipv4)",
     "IP.dst + parse_ipv4", USE_DERIVED),
    ("ip_options", "IP选项解码", "ipv4", CLASS_RULE_DERIVED,
     "IHL>5 时的选项字节", "按 option kind/length 规则解码",
     "IP.opt / parse_options", USE_DERIVED),
    ("ip_captured_bytes", "实读IP层字节数", "ipv4", CLASS_RULE_DERIVED,
     "捕获帧中 IP 起始到帧尾", "切片长度计数", "pcap_packet.capture_len", USE_VERIFY),
    ("ip_declared_payload", "声明IP载荷字节", "ipv4", CLASS_RULE_DERIVED,
     "IP.total_len 与 IHL", "total_len - header_len", "IP.len/IP.hl", USE_DERIVED),
    ("ip_l3_truncated", "网络层截断", "ipv4", CLASS_RULE_DERIVED,
     "实读 IP 字节 vs 声明总长度", "captured_ip_bytes < total_len 判定",
     "- (库无截断模型)", USE_ARCHIVE),
    ("tcp_src_port", "TCP源端口", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 0:2", "struct !H 直读", "TCP.src_port", USE_READ_CORE),
    ("tcp_dst_port", "TCP目的端口", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 2:4", "struct !H 直读", "TCP.dst_port", USE_READ_CORE),
    ("tcp_seq", "TCP序列号", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 4:8", "struct !I 直读", "TCP.seqnum", USE_READ_CORE),
    ("tcp_ack", "TCP确认号", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 8:12", "struct !I 直读", "TCP.acknum", USE_READ_CORE),
    ("tcp_data_offset", "TCP头长度(字节)", "tcp", CLASS_RULE_DERIVED,
     "TCP 字节 12 高 4 位", "data_offset_nibble*4", "TCP.data_offset", USE_DERIVED),
    ("tcp_flags_raw", "TCP标志字节(hex)", "tcp", CLASS_PHYSICAL_READ,
     "TCP 字节 13", "struct !B 直读", "TCP 标志位来源字节", USE_READ_CORE),
    ("tcp_flags", "TCP标志(位解码)", "tcp", CLASS_RULE_DERIVED,
     "TCP 字节 13 位掩码", "URG/ACK/PSH/RST/SYN/FIN 按 RFC793 掩码",
     "TCP.urg/ack/psh/rst/syn/fin", USE_DERIVED),
    ("tcp_flags_str", "TCP标志简写", "tcp", CLASS_RULE_DERIVED,
     "已解码标志位", "S/A/R/F/U/P 拼接规则", "TCP.__str__", USE_LOOKUP),
    ("tcp_window", "TCP窗口", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 14:16", "struct !H 直读", "TCP.win", USE_READ_CORE),
    ("tcp_checksum", "TCP校验和(原值)", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 16:18", "struct !H 直读", "TCP.sum", USE_READ_CORE),
    ("tcp_checksum_valid", "TCP校验和核验", "tcp", CLASS_RULE_DERIVED,
     "TCP 段 + IPv4 伪头", "RFC1071 + 伪头重算比对", "- (库只存值不核验)", USE_VERIFY),
    ("tcp_urgent", "TCP紧急指针", "tcp", CLASS_PHYSICAL_READ,
     "TCP 头字节 18:20", "struct !H 直读", "库未暴露(tcp.py 注释保留)", USE_READ_CORE),
    ("tcp_options", "TCP选项解码", "tcp", CLASS_RULE_DERIVED,
     "data_offset 之后的选项区", "kind/length 规则(MSS/WScale/SACK/TS)",
     "TCP.opt", USE_DERIVED),
    ("tcp_payload_len", "TCP载荷字节", "tcp", CLASS_RULE_DERIVED,
     "TCP 头之后到帧尾", "len(raw[data_offset:])", "len(TCP.payload)", USE_DERIVED),
    ("tcp_service", "端口服务(查表参考)", "tcp", CLASS_RULE_DERIVED,
     "端口查表", "常见端口名规则", "- (库无服务表)", USE_LOOKUP),
    ("transport_truncated", "传输层截断", "tcp", CLASS_RULE_DERIVED,
     "IP 载荷实读字节 vs 最小头", "tcp_avail<20 判定",
     "TCP.__init__ 对短缓冲抛 struct.error", USE_ARCHIVE),
    ("udp_src_port", "UDP源端口", "udp", CLASS_PHYSICAL_READ,
     "UDP 头字节 0:2", "struct !H 直读", "UDP.src_port", USE_READ_CORE),
    ("udp_dst_port", "UDP目的端口", "udp", CLASS_PHYSICAL_READ,
     "UDP 头字节 2:4", "struct !H 直读", "UDP.dst_port", USE_READ_CORE),
    ("udp_len", "UDP长度", "udp", CLASS_PHYSICAL_READ,
     "UDP 头字节 4:6", "struct !H 直读", "UDP.len", USE_READ_CORE),
    ("udp_checksum", "UDP校验和(原值)", "udp", CLASS_PHYSICAL_READ,
     "UDP 头字节 6:8", "struct !H 直读", "UDP.sum", USE_READ_CORE),
    ("app_summary", "应用层摘要", "payload", CLASS_RULE_DERIVED,
     "TCP/UDP 载荷字节", "HTTP 报文/文本规则解析", "TCP.payload", USE_DERIVED),
    ("l3_endpoint_pair", "网络层端点对", "derived", CLASS_RULE_DERIVED,
     "ip_src+ip_dst 直读字段组合", "端点对组合规则",
     "IP.src/IP.dst + parse_ipv4", USE_ARCHIVE),
    ("flow_five_tuple", "五元组", "derived", CLASS_RULE_DERIVED,
     "IP 两端 + 传输端口 + 协议", "5 字段组合;任一直读字段缺失则不可成立",
     "跨层组合", USE_READ_CORE),
    ("source_combo", "来源充分的字段组合", "derived", CLASS_RULE_DERIVED,
     "本帧各层齐备情况", "来源充分性判定规则", "annotation 层裁定", USE_READ_CORE),
]

COLUMN_KEYS = [spec[0] for spec in COLUMN_SPEC]

PORT_NAMES = {
    22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 8080: "http-proxy", 8443: "https-alt",
}

EVIDENCE_SPECS = [
    {
        "eid": "E1",
        "path": "pcapfile/test/test_data/http_conversation.pcap",
        "kind": "pcap",
        "role": "仓库随附 libpcap 捕获：28 帧完整 HTTP 会话（批准过滤样本）",
    },
    {
        "eid": "E2",
        "path": "samples/ip.pkt",
        "kind": "raw_ip",
        "role": "20 字节小片段：仅完整 IPv4 固定头，IP 声明总长 64",
    },
    {
        "eid": "E3",
        "path": "samples/full_frame_ip_tcp.pkt",
        "kind": "raw_eth",
        "role": "74 字节完整 Ethernet+IPv4+TCP(SYN-ACK) 参照帧",
    },
]


def new_row(evidence_id: str, artifact: str, frame_no, container: str) -> dict:
    row = {key: "" for key in COLUMN_KEYS}
    row.update({
        "evidence_id": evidence_id,
        "artifact": artifact,
        "frame_no": "" if frame_no is None else frame_no,
        "container": container,
    })
    return row


class Ledger:
    """Collects provenance entries across all evidence units."""

    def __init__(self):
        self.entries: list[dict] = []

    def add(self, *, evidence_id: str, artifact: str, frame_no,
            layer: str, column: str, field: str, value,
            provenance: str, source: str, byte_range: str,
            pypcapfile_ref: str, rule: str, testimony_use: str,
            note: str = "", crosscheck: str = "") -> dict:
        entry = {
            "evidence_id": evidence_id,
            "artifact": artifact,
            "frame_no": "" if frame_no is None else frame_no,
            "layer": layer,
            "column": column,
            "field": field,
            "value": "" if value is None else str(value),
            "provenance": provenance,
            "source": source,
            "byte_range": byte_range,
            "pypcapfile_ref": pypcapfile_ref,
            "rule": rule,
            "testimony_use": testimony_use,
            "crosscheck": crosscheck,
            "note": note,
        }
        self.entries.append(entry)
        return entry


def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum, returned as the complement."""
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def checksum_valid_over_header(header: bytes, stored: int) -> bool:
    zeroed = bytearray(header)
    if len(zeroed) < 12:
        return False
    zeroed[10:12] = b"\x00\x00"
    return internet_checksum(bytes(zeroed)) == stored


def transport_checksum_valid(ip_src: int, ip_dst: int, protocol: int,
                             segment: bytes, stored: int) -> bool:
    zeroed = bytearray(segment)
    if len(zeroed) < 18:
        return False
    zeroed[16:18] = b"\x00\x00"
    pseudo = struct.pack("!IIBBH", ip_src, ip_dst, 0, protocol, len(segment))
    return internet_checksum(pseudo + bytes(zeroed)) == stored


def format_mac(raw: bytes) -> str:
    return ":".join("%02x" % byte for byte in raw)


def decode_ip_options(options: bytes) -> str:
    parts: list[str] = []
    index = 0
    while index < len(options):
        kind = options[index]
        if kind == 0:
            parts.append("EOL")
            break
        if kind == 1:
            parts.append("NOP")
            index += 1
            continue
        if index + 1 >= len(options):
            parts.append("malformed-option")
            break
        length = options[index + 1]
        if length < 2 or index + length > len(options):
            parts.append("malformed-option")
            break
        body = options[index + 2:index + length]
        if kind == 0x55 and len(body) >= 8:
            uat = struct.unpack("!Q", body[6:14])[0] if len(body) >= 14 else 0
            parts.append("UAT(0x55,uat=%d)" % uat)
        else:
            parts.append("opt%d(len=%d)" % (kind, length))
        index += length
    return "; ".join(parts)


def decode_tcp_options(options: bytes) -> str:
    parts: list[str] = []
    index = 0
    while index < len(options):
        kind = options[index]
        if kind == 0:
            parts.append("EOL")
            break
        if kind == 1:
            parts.append("NOP")
            index += 1
            continue
        if index + 1 >= len(options):
            parts.append("malformed-option")
            break
        length = options[index + 1]
        if length < 2 or index + length > len(options):
            parts.append("malformed-option")
            break
        body = options[index + 2:index + length]
        if kind == 2 and length == 4:
            parts.append("MSS=%d" % struct.unpack("!H", body)[0])
        elif kind == 3 and length == 3:
            parts.append("WSCALE=%d" % body[0])
        elif kind == 4 and length == 2:
            parts.append("SACK_PERMITTED")
        elif kind == 8 and length == 10:
            tsval, tsecr = struct.unpack("!II", body)
            parts.append("TIMESTAMP(tsval=%d,tsecr=%d)" % (tsval, tsecr))
        else:
            parts.append("opt%d" % kind)
        index += length
    return "; ".join(parts)


def parse_http_message(payload: bytes):
    if not payload:
        return None
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        text = payload.decode("latin-1")
    lines = text.split("\r\n")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return {"start_line": lines[0] if lines else "", "headers": headers}


def summarize_application(payload: bytes) -> str:
    message = parse_http_message(payload)
    if message is not None and message["start_line"].startswith(
            ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "HTTP/1.")):
        summary = message["start_line"]
        headers = message["headers"]
        if "host" in headers:
            summary += " | Host=%s" % headers["host"]
        if "server" in headers:
            summary += " | Server=%s" % headers["server"]
        if "user-agent" in headers:
            summary += " | UA=%s" % headers["user-agent"]
        return summary
    stripped = payload.lstrip()
    if stripped[:15].lower().startswith(b"<!doctype html") or b"<html" in payload[:300].lower():
        return "HTML: " + payload[:60].decode("latin-1").replace("\r", " ").replace("\n", " ")
    return "raw(%d bytes): %s" % (len(payload), payload[:32].hex())


def tcp_flag_names(flags_byte: int) -> str:
    names = []
    for mask, name in ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
                       (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")):
        if flags_byte & mask:
            names.append(name)
    return ",".join(names)


def tcp_flag_shorthand(flags_byte: int) -> str:
    shorthand = ""
    for mask, char in ((0x02, "S"), (0x10, "A"), (0x04, "R"),
                       (0x01, "F"), (0x20, "U"), (0x08, "P")):
        if flags_byte & mask:
            shorthand += char
    return shorthand


def ip_flag_names(flags3: int) -> str:
    names = []
    if flags3 & 0x4:
        names.append("RESERVED")
    if flags3 & 0x2:
        names.append("DF")
    if flags3 & 0x1:
        names.append("MF")
    return ",".join(names)


def annotate_tcp_layer(*, add, row, raw, transport_offset,
                       ip_src, ip_dst, src_dotted, dst_dotted,
                       ip_total_len, ip_header_len) -> dict:
    segment = raw[transport_offset:]
    avail = len(segment)
    result = {"complete": False, "truncated": avail < 20, "ports": None}
    if avail < 20:
        row["transport_truncated"] = "true"
        for column, field_name in [
                ("tcp_src_port", "tcp.src_port"),
                ("tcp_dst_port", "tcp.dst_port"),
                ("tcp_seq", "tcp.seq"),
                ("tcp_ack", "tcp.ack"),
                ("tcp_data_offset", "tcp.data_offset"),
                ("tcp_flags_raw", "tcp.flags_raw"),
                ("tcp_flags", "tcp.flags"),
                ("tcp_flags_str", "tcp.flags_str"),
                ("tcp_window", "tcp.window"),
                ("tcp_checksum", "tcp.checksum"),
                ("tcp_checksum_valid", "tcp.checksum_valid"),
                ("tcp_urgent", "tcp.urgent"),
                ("tcp_options", "tcp.options"),
                ("tcp_payload_len", "tcp.payload_len"),
                ("tcp_service", "tcp.service"),
                ("app_summary", "app.summary")]:
            add(layer="tcp", column=column, field=field_name, value=None,
                provenance=CLASS_MISSING,
                source="TCP 固定头需 20 字节，实读仅 %d 字节" % avail,
                byte_range="tcp[0:20] 不可得",
                pypcapfile_ref="TCP.__init__",
                rule="struct.unpack('!HHIIBBHHH', packet[:20]) (tcp.py:31) "
                     "对短缓冲抛 struct.error，pypcapfile 无缺失模型",
                testimony_use=USE_MISSING,
                note="表格此行任何 TCP 显示值都只能来自补写，须标注来源且不得作身份采信")
        add(layer="tcp", column="transport_truncated",
            field="tcp.truncated", value=True,
            provenance=CLASS_RULE_DERIVED, source="IP 载荷实读长度 < 20",
            byte_range="tcp[0:20]", pypcapfile_ref="TCP.__init__ 抛错点",
            rule="最小 TCP 头 20 字节边界判定", testimony_use=USE_ARCHIVE)
        add(layer="derived", column="flow_five_tuple",
            field="flow.five_tuple", value=None,
            provenance=CLASS_MISSING,
            source="传输端口/协议段缺失", byte_range="-",
            pypcapfile_ref="-",
            rule="五元组要求 tcp.src_port/dst_port 直读字段齐备",
            testimony_use=USE_MISSING,
            note="仅剩 IP 端点对，不能构成传输层身份组合")
        return result

    src_port, dst_port, seqnum, acknum = struct.unpack("!HHII", segment[:12])
    offset_byte = segment[12]
    flags_byte = segment[13]
    window, checksum, urgent = struct.unpack("!HHH", segment[14:20])
    offset_nibble = offset_byte >> 4
    data_offset = 4 * offset_nibble
    flags_text = tcp_flag_names(flags_byte) or "(none)"
    flags_short = tcp_flag_shorthand(flags_byte)
    declared_seg = max(0, ip_total_len - ip_header_len)
    check_segment = segment[:declared_seg] if 0 < declared_seg <= avail else segment
    checksum_ok = transport_checksum_valid(ip_src, ip_dst, 6, check_segment, checksum)
    options_raw = segment[20:data_offset] if data_offset > 20 else b""
    options_text = decode_tcp_options(options_raw) if options_raw else "(无选项)"
    payload = segment[data_offset:] if data_offset >= 20 else b""
    service = PORT_NAMES.get(dst_port) or PORT_NAMES.get(src_port) or ""

    row.update({
        "tcp_src_port": src_port,
        "tcp_dst_port": dst_port,
        "tcp_seq": seqnum,
        "tcp_ack": acknum,
        "tcp_data_offset": data_offset,
        "tcp_flags_raw": "0x%02x" % flags_byte,
        "tcp_flags": flags_text,
        "tcp_flags_str": flags_short,
        "tcp_window": window,
        "tcp_checksum": "0x%04x" % checksum,
        "tcp_checksum_valid": "valid" if checksum_ok else "INVALID",
        "tcp_urgent": urgent,
        "tcp_options": options_text,
        "tcp_payload_len": len(payload),
        "tcp_service": service,
        "transport_truncated": "false",
        "flow_five_tuple": "%s:%d <-> %s:%d/tcp" % (
            src_dotted, src_port, dst_dotted, dst_port),
    })
    result.update({"complete": True, "ports": (src_port, dst_port)})

    add(layer="tcp", column="tcp_src_port", field="tcp.src_port",
        value=src_port, provenance=CLASS_PHYSICAL_READ,
        source="TCP bytes 0:2", byte_range="tcp[0:2]",
        pypcapfile_ref="TCP.src_port", rule="struct !H (tcp.py:32)",
        testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_dst_port", field="tcp.dst_port",
        value=dst_port, provenance=CLASS_PHYSICAL_READ,
        source="TCP bytes 2:4", byte_range="tcp[2:4]",
        pypcapfile_ref="TCP.dst_port", rule="struct !H (tcp.py:33)",
        testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_seq", field="tcp.seq", value=seqnum,
        provenance=CLASS_PHYSICAL_READ, source="TCP bytes 4:8",
        byte_range="tcp[4:8]", pypcapfile_ref="TCP.seqnum",
        rule="struct !I (tcp.py:34)", testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_ack", field="tcp.ack", value=acknum,
        provenance=CLASS_PHYSICAL_READ, source="TCP bytes 8:12",
        byte_range="tcp[8:12]", pypcapfile_ref="TCP.acknum",
        rule="struct !I (tcp.py:35)", testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_data_offset", field="tcp.data_offset_nibble",
        value=offset_nibble, provenance=CLASS_PHYSICAL_READ,
        source="TCP byte12 high nibble", byte_range="tcp[12]",
        pypcapfile_ref="fields[4]>>4", rule="wire 位域直读",
        testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_data_offset", field="tcp.data_offset",
        value=data_offset, provenance=CLASS_RULE_DERIVED,
        source="tcp.data_offset_nibble", byte_range="tcp[12]",
        pypcapfile_ref="TCP.data_offset",
        rule="4*(nibble) 换算为字节 (tcp.py:37)", testimony_use=USE_DERIVED)
    add(layer="tcp", column="tcp_flags_raw", field="tcp.flags_byte",
        value=flags_byte, provenance=CLASS_PHYSICAL_READ,
        source="TCP byte13", byte_range="tcp[13]",
        pypcapfile_ref="TCP 标志位来源 fields[5]",
        rule="struct !B (tcp.py:31)", testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_flags", field="tcp.flags_decode",
        value=flags_text, provenance=CLASS_RULE_DERIVED,
        source="tcp.flags_byte", byte_range="tcp[13]",
        pypcapfile_ref="TCP.urg/ack/psh/rst/syn/fin",
        rule="按 RFC793 掩码取位 (tcp.py:39-44)", testimony_use=USE_DERIVED)
    add(layer="tcp", column="tcp_flags_str", field="tcp.flags_shorthand",
        value=flags_short, provenance=CLASS_RULE_DERIVED,
        source="tcp.flags_decode", byte_range="tcp[13]",
        pypcapfile_ref="TCP.__str__",
        rule="S/A/R/F/U 字符拼接 (tcp.py:58-68)", testimony_use=USE_LOOKUP)
    add(layer="tcp", column="tcp_window", field="tcp.window", value=window,
        provenance=CLASS_PHYSICAL_READ, source="TCP bytes 14:16",
        byte_range="tcp[14:16]", pypcapfile_ref="TCP.win",
        rule="struct !H (tcp.py:45)", testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_checksum", field="tcp.checksum",
        value="0x%04x" % checksum, provenance=CLASS_PHYSICAL_READ,
        source="TCP bytes 16:18", byte_range="tcp[16:18]",
        pypcapfile_ref="TCP.sum", rule="struct !H (tcp.py:46)",
        testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_checksum_valid",
        field="tcp.checksum_valid",
        value="valid" if checksum_ok else "INVALID",
        provenance=CLASS_RULE_DERIVED, source="TCP 段 + IPv4 伪头",
        byte_range="tcp[0:%d]" % len(check_segment), pypcapfile_ref="-",
        rule="RFC1071 含伪头重算；pypcapfile 不核验",
        testimony_use=USE_VERIFY)
    add(layer="tcp", column="tcp_urgent", field="tcp.urgent_ptr",
        value=urgent, provenance=CLASS_PHYSICAL_READ,
        source="TCP bytes 18:20", byte_range="tcp[18:20]",
        pypcapfile_ref="库未保存(urg_offset 注释 tcp.py:47)",
        rule="struct !H 直读", testimony_use=USE_READ_CORE)
    if options_raw:
        add(layer="tcp", column="tcp_options", field="tcp.options_raw",
            value=options_raw.hex(), provenance=CLASS_PHYSICAL_READ,
            source="TCP options bytes", byte_range="tcp[20:%d]" % data_offset,
            pypcapfile_ref="TCP.opt",
            rule="切片 packet[20:data_offset] (tcp.py:54)",
            testimony_use=USE_READ_CORE)
    add(layer="tcp", column="tcp_options", field="tcp.options_decoded",
        value=options_text, provenance=CLASS_RULE_DERIVED,
        source="tcp.options_raw", byte_range="tcp[20:%d]" % data_offset,
        pypcapfile_ref="TCP.opt",
        rule="选项 kind/length 规则解码", testimony_use=USE_DERIVED)
    add(layer="tcp", column="tcp_payload_len", field="tcp.payload_len",
        value=len(payload), provenance=CLASS_RULE_DERIVED,
        source="TCP 头后字节切片", byte_range="tcp[%d:end]" % data_offset,
        pypcapfile_ref="len(TCP.payload)",
        rule="len(segment[data_offset:]) (tcp.py:55)",
        testimony_use=USE_VERIFY)
    add(layer="tcp", column="tcp_service", field="tcp.service_name",
        value=service or "(无知名端口)", provenance=CLASS_RULE_DERIVED,
        source="tcp.src_port/tcp.dst_port", byte_range="tcp[0:4]",
        pypcapfile_ref="-",
        rule="常见端口名查表；属登记信息而非线路字段",
        testimony_use=USE_LOOKUP)
    add(layer="derived", column="flow_five_tuple",
        field="flow.five_tuple",
        value="%s:%d <-> %s:%d/%s" % (src_dotted, src_port,
                                      dst_dotted, dst_port, "tcp"),
        provenance=CLASS_RULE_DERIVED,
        source="ip.src/ip.dst + tcp.src_port/dst_port + ip.protocol",
        byte_range="ip[12:20]+tcp[0:4]",
        pypcapfile_ref="跨 IP/TCP 对象组合",
        rule="五元组组合规则；五个原子字段均为物理直读",
        testimony_use=USE_READ_CORE)

    if payload:
        summary = summarize_application(payload)
        row["app_summary"] = summary
        add(layer="payload", column="app_summary", field="app.payload_bytes",
            value=payload.hex(), provenance=CLASS_PHYSICAL_READ,
            source="TCP 载荷原始字节", byte_range="tcp[%d:end]" % data_offset,
            pypcapfile_ref="TCP.payload",
            rule="载荷切片直读 (tcp.py:55)", testimony_use=USE_READ_CORE)
        add(layer="payload", column="app_summary", field="app.summary",
            value=summary, provenance=CLASS_RULE_DERIVED,
            source="app.payload_bytes", byte_range="tcp[%d:end]" % data_offset,
            pypcapfile_ref="TCP.payload",
            rule="HTTP/文本报文规则解析；应用层自称信息仅作线索",
            testimony_use=USE_DERIVED)
        message = parse_http_message(payload)
        if message and message["start_line"].startswith(("GET ", "POST ", "HTTP/1.")):
            for header_name, column_name in (("host", "http_host"),
                                             ("server", "http_server"),
                                             ("user-agent", "http_user_agent")):
                if header_name in message["headers"]:
                    add(layer="payload", column="app_summary",
                        field="http.%s" % header_name,
                        value=message["headers"][header_name],
                        provenance=CLASS_RULE_DERIVED,
                        source="HTTP 头字段文本",
                        byte_range="tcp 载荷内", pypcapfile_ref="-",
                        rule="HTTP 头解析；Host 是应用层自称，不能替代网络层身份",
                        testimony_use=USE_LOOKUP)
    else:
        add(layer="payload", column="app_summary", field="app.payload_len",
            value=0, provenance=CLASS_RULE_DERIVED,
            source="TCP 载荷切片长度为 0", byte_range="-",
            pypcapfile_ref="TCP.payload == b''",
            rule="零长载荷是协议观察事实，不是资料缺失",
            testimony_use=USE_READ_CORE)
    return result


def annotate_udp_layer(*, add, row, raw, transport_offset,
                       ip_src, ip_dst, src_dotted, dst_dotted,
                       ip_total_len, ip_header_len) -> dict:
    segment = raw[transport_offset:]
    avail = len(segment)
    result = {"complete": False, "truncated": avail < 8, "ports": None}
    if avail < 8:
        row["transport_truncated"] = "true"
        for column, field_name in [("udp_src_port", "udp.src_port"),
                                   ("udp_dst_port", "udp.dst_port"),
                                   ("udp_len", "udp.len"),
                                   ("udp_checksum", "udp.checksum")]:
            add(layer="udp", column=column, field=field_name, value=None,
                provenance=CLASS_MISSING,
                source="UDP 固定头需 8 字节，实读仅 %d 字节" % avail,
                byte_range="udp[0:8] 不可得", pypcapfile_ref="UDP.__init__",
                rule="struct.unpack('!HHHH', packet[:8]) (udp.py:27)",
                testimony_use=USE_MISSING)
        return result
    src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", segment[:8])
    checksum_ok = None
    if checksum == 0:
        checksum_status = "zero(IPv4 允许,未核验)"
    else:
        checksum_ok = transport_checksum_valid(ip_src, ip_dst, 17, segment[:udp_len], checksum)
        checksum_status = "valid" if checksum_ok else "INVALID"
    payload = segment[8:]
    service = PORT_NAMES.get(dst_port) or PORT_NAMES.get(src_port) or ""
    row.update({
        "udp_src_port": src_port, "udp_dst_port": dst_port,
        "udp_len": udp_len, "udp_checksum": "0x%04x" % checksum,
        "app_summary": summarize_application(payload) if payload else "",
        "transport_truncated": "false",
        "tcp_service": service,
        "flow_five_tuple": "%s:%d <-> %s:%d/udp" % (
            src_dotted, src_port, dst_dotted, dst_port),
    })
    result.update({"complete": True, "ports": (src_port, dst_port)})
    for column, field_name, value, ref, rule in [
            ("udp_src_port", "udp.src_port", src_port, "UDP.src_port",
             "struct !H (udp.py:28)"),
            ("udp_dst_port", "udp.dst_port", dst_port, "UDP.dst_port",
             "struct !H (udp.py:29)"),
            ("udp_len", "udp.len", udp_len, "UDP.len",
             "struct !H (udp.py:30)"),
            ("udp_checksum", "udp.checksum", "0x%04x" % checksum,
             "UDP.sum", "struct !H (udp.py:31)")]:
        add(layer="udp", column=column, field=field_name, value=value,
            provenance=CLASS_PHYSICAL_READ, source="UDP 头字段",
            byte_range="udp[0:8]", pypcapfile_ref=ref, rule=rule,
            testimony_use=USE_READ_CORE)
    add(layer="udp", column="udp_checksum", field="udp.checksum_valid",
        value=checksum_status, provenance=CLASS_RULE_DERIVED,
        source="UDP 段 + IPv4 伪头", byte_range="udp[0:%d]" % udp_len,
        pypcapfile_ref="-", rule="RFC1071 伪头核验；0 表示 IPv4 未启用",
        testimony_use=USE_VERIFY)
    add(layer="derived", column="flow_five_tuple", field="flow.five_tuple",
        value=row["flow_five_tuple"], provenance=CLASS_RULE_DERIVED,
        source="IP+UDP 直读字段组合", byte_range="ip[12:20]+udp[0:4]",
        pypcapfile_ref="跨层组合", rule="五元组组合规则",
        testimony_use=USE_READ_CORE)
    return result


def inspect_frame(*, evidence_id: str, artifact: str, frame_no,
                  raw: bytes, linktype, record: dict | None,
                  ledger: Ledger, row: dict) -> dict:
    """Bounds-checked walk of one frame; annotates every field occurrence."""
    facts = {"l3_offset": 0, "l3_complete": False,
             "truncated_l3": False, "transport_complete": False,
             "truncated_transport": False}

    def add(**kwargs):
        return ledger.add(evidence_id=evidence_id, artifact=artifact,
                          frame_no=frame_no, **kwargs)

    if record is not None:
        ts_sec = record["ts_sec"]
        ts_usec = record["ts_usec"]
        caplen = record["caplen"]
        origlen = record["origlen"]
        ts_iso = datetime.fromtimestamp(ts_sec, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S") + ".%06dZ" % ts_usec
        for column, field_name, value, cls, source, byte_range, ref, rule, use in [
                ("pcap_ts_sec", "pcap.ts_sec", ts_sec, CLASS_PHYSICAL_READ,
                 "记录头 0:4", "record[0:4]", "pcap_packet.timestamp",
                 "struct <I (savefile.py:223)", USE_READ_CORE),
                ("pcap_ts_usec", "pcap.ts_usec", ts_usec, CLASS_PHYSICAL_READ,
                 "记录头 4:8", "record[4:8]", "pcap_packet.timestamp_us",
                 "struct <I (savefile.py:224)", USE_READ_CORE),
                ("pcap_ts_utc", "pcap.time_utc", ts_iso, CLASS_RULE_DERIVED,
                 "ts_sec+ts_usec", "-", "pcap_packet.timestamp_ms",
                 "Unix  epoch -> UTC ISO-8601", USE_DERIVED),
                ("caplen", "pcap.caplen", caplen, CLASS_PHYSICAL_READ,
                 "记录头 8:12", "record[8:12]", "pcap_packet.capture_len",
                 "struct <I incl_len (savefile.py:224)", USE_READ_CORE),
                ("origlen", "pcap.origlen", origlen, CLASS_PHYSICAL_READ,
                 "记录头 12:16", "record[12:16]", "pcap_packet.packet_len",
                 "struct <I orig_len (savefile.py:224)", USE_READ_CORE)]:
            add(layer="pcap_record", column=column, field=field_name,
                value=value, provenance=cls, source=source,
                byte_range=byte_range, pypcapfile_ref=ref, rule=rule,
                testimony_use=use)
        truncated_record = caplen < origlen
        row["record_truncated"] = str(truncated_record).lower()
        row["pcap_ts_utc"] = ts_iso
        row["pcap_ts_sec"] = ts_sec
        row["pcap_ts_usec"] = ts_usec
        row["caplen"] = caplen
        row["origlen"] = origlen
        add(layer="pcap_record", column="record_truncated",
            field="pcap.truncated_record", value=truncated_record,
            provenance=CLASS_RULE_DERIVED,
            source="caplen vs origlen", byte_range="-",
            pypcapfile_ref="savefile._read_a_packet",
            rule="caplen < origlen => 记录级截断", testimony_use=USE_VERIFY)
    else:
        for column, field_name in [
                ("pcap_ts_utc", "pcap.time_utc"),
                ("pcap_ts_sec", "pcap.ts_sec"),
                ("pcap_ts_usec", "pcap.ts_usec"),
                ("caplen", "pcap.caplen"),
                ("origlen", "pcap.origlen"),
                ("record_truncated", "pcap.truncated_record")]:
            add(layer="pcap_record", column=column, field=field_name,
                value=None, provenance=CLASS_MISSING,
                source="该证据是裸片段，不含 pcap 记录头", byte_range="-",
                pypcapfile_ref="-", rule="容器元数据缺失",
                testimony_use=USE_MISSING,
                note="若片段来自同事的 pcap，应回到 pcap 记录头读取这些字段")

    l3_offset = 0
    if linktype == 1 and len(raw) >= 14:
        dst_mac, src_mac = raw[0:6], raw[6:12]
        ethertype = struct.unpack("!H", raw[12:14])[0]
        type_name = {0x0800: "IPv4"}.get(ethertype, "unknown")
        row["eth_dst"] = format_mac(dst_mac)
        row["eth_src"] = format_mac(src_mac)
        row["eth_type"] = "0x%04x" % ethertype
        row["eth_type_name"] = type_name
        add(layer="ethernet", column="eth_dst", field="eth.dst_bytes",
            value=dst_mac.hex(), provenance=CLASS_PHYSICAL_READ,
            source="帧字节 0:6", byte_range="frame[0:6]",
            pypcapfile_ref="Ethernet.dst",
            rule="struct !6s (ethernet.py:20)", testimony_use=USE_READ_CORE)
        add(layer="ethernet", column="eth_dst", field="eth.dst_display",
            value=format_mac(dst_mac), provenance=CLASS_RULE_DERIVED,
            source="eth.dst_bytes", byte_range="frame[0:6]",
            pypcapfile_ref="Ethernet.__str__",
            rule="每字节 %02x 以冒号连接", testimony_use=USE_DERIVED)
        add(layer="ethernet", column="eth_src", field="eth.src_bytes",
            value=src_mac.hex(), provenance=CLASS_PHYSICAL_READ,
            source="帧字节 6:12", byte_range="frame[6:12]",
            pypcapfile_ref="Ethernet.src",
            rule="struct !6s (ethernet.py:20)", testimony_use=USE_READ_CORE)
        add(layer="ethernet", column="eth_src", field="eth.src_display",
            value=format_mac(src_mac), provenance=CLASS_RULE_DERIVED,
            source="eth.src_bytes", byte_range="frame[6:12]",
            pypcapfile_ref="Ethernet.__str__",
            rule="每字节 %02x 以冒号连接", testimony_use=USE_DERIVED)
        add(layer="ethernet", column="eth_type", field="eth.ethertype",
            value=ethertype, provenance=CLASS_PHYSICAL_READ,
            source="帧字节 12:14", byte_range="frame[12:14]",
            pypcapfile_ref="Ethernet.type",
            rule="struct !H (ethernet.py:20)", testimony_use=USE_READ_CORE)
        add(layer="ethernet", column="eth_type_name",
            field="eth.ethertype_name", value=type_name,
            provenance=CLASS_RULE_DERIVED, source="eth.ethertype",
            byte_range="frame[12:14]",
            pypcapfile_ref="ethernet.payload_type",
            rule="EtherType 查表 0x0800->IPv4 (ethernet.py:68)",
            testimony_use=USE_LOOKUP)
        l3_offset = 14
    elif linktype == 1:
        add(layer="ethernet", column="eth_dst", field="eth.header",
            value=None, provenance=CLASS_MISSING,
            source="帧不足 14 字节，Ethernet 头不完整",
            byte_range="frame[0:14]", pypcapfile_ref="Ethernet.__init__",
            rule="struct !6s6sH 需要 14 字节", testimony_use=USE_MISSING)
    else:
        for column, field_name in [("eth_dst", "eth.dst"),
                                   ("eth_src", "eth.src"),
                                   ("eth_type", "eth.ethertype"),
                                   ("eth_type_name", "eth.ethertype_name")]:
            add(layer="ethernet", column=column, field=field_name,
                value=None, provenance=CLASS_MISSING,
                source="片段以 IPv4 头起始，无 Ethernet 封装",
                byte_range="-", pypcapfile_ref="-",
                rule="raw IPv4 数据报形态(samples/ip.pkt)",
                testimony_use=USE_MISSING)

    ip_start = l3_offset
    if len(raw) - ip_start < 20:
        facts["l3_complete"] = False
        for column, field_name in [
                ("ip_version", "ip.version"), ("ip_ihl", "ip.ihl"),
                ("ip_total_len", "ip.total_len"), ("ip_id", "ip.id"),
                ("ip_ttl", "ip.ttl"), ("ip_protocol", "ip.protocol"),
                ("ip_checksum", "ip.checksum"), ("ip_src", "ip.src"),
                ("ip_dst", "ip.dst")]:
            add(layer="ipv4", column=column, field=field_name, value=None,
                provenance=CLASS_MISSING,
                source="IPv4 固定头 20 字节不可得",
                byte_range="ip[%d:%d]" % (ip_start, ip_start + 20),
                pypcapfile_ref="IP.__init__",
                rule="struct !BBHHHBBHII 需要 packet[:20] (ip.py:35)",
                testimony_use=USE_MISSING)
        row["source_combo"] = "来源不足：IPv4 固定头不完整"
        add(layer="derived", column="source_combo", field="combo.verdict",
            value=row["source_combo"], provenance=CLASS_RULE_DERIVED,
            source="逐层齐备性检查", byte_range="-",
            pypcapfile_ref="-", rule="来源充分性判定",
            testimony_use=USE_MISSING)
        return facts

    first_byte = raw[ip_start]
    version = first_byte >> 4
    ihl_nibble = first_byte & 0x0F
    tos = raw[ip_start + 1]
    total_len = struct.unpack("!H", raw[ip_start + 2:ip_start + 4])[0]
    ip_id = struct.unpack("!H", raw[ip_start + 4:ip_start + 6])[0]
    frag_field = struct.unpack("!H", raw[ip_start + 6:ip_start + 8])[0]
    flags3 = frag_field >> 13
    frag_off = frag_field & 0x1FFF
    ttl = raw[ip_start + 8]
    protocol = raw[ip_start + 9]
    ip_sum = struct.unpack("!H", raw[ip_start + 10:ip_start + 12])[0]
    src_u32 = struct.unpack("!I", raw[ip_start + 12:ip_start + 16])[0]
    dst_u32 = struct.unpack("!I", raw[ip_start + 16:ip_start + 20])[0]
    header_len = ihl_nibble * 4
    ip_captured_bytes = len(raw) - ip_start
    l3_truncated = ip_captured_bytes < total_len
    facts.update({"l3_offset": ip_start, "l3_complete": True,
                  "truncated_l3": l3_truncated})

    src_dotted = parse_ipv4(src_u32).decode("ascii")
    dst_dotted = parse_ipv4(dst_u32).decode("ascii")
    proto_name = {6: "TCP", 17: "UDP"}.get(protocol, "unknown(%d)" % protocol)
    flags_name = ip_flag_names(flags3)
    header_for_check = raw[ip_start:ip_start + min(header_len, ip_captured_bytes)]
    ip_checksum_ok = checksum_valid_over_header(header_for_check, ip_sum)

    row.update({
        "ip_version": version, "ip_ihl": ihl_nibble,
        "ip_header_len": header_len, "ip_tos": tos,
        "ip_dscp": tos >> 2, "ip_ecn": tos & 3,
        "ip_total_len": total_len, "ip_id": ip_id,
        "ip_flags": flags3, "ip_flags_name": flags_name or "(none)",
        "ip_frag_off": frag_off, "ip_ttl": ttl,
        "ip_protocol": protocol, "ip_protocol_name": proto_name,
        "ip_checksum": "0x%04x" % ip_sum,
        "ip_checksum_valid": "valid" if ip_checksum_ok else "INVALID",
        "ip_src": src_dotted, "ip_dst": dst_dotted,
        "ip_captured_bytes": ip_captured_bytes,
        "ip_declared_payload": max(0, total_len - header_len),
        "ip_l3_truncated": str(l3_truncated).lower(),
        "l3_endpoint_pair": "%s <-> %s" % (src_dotted, dst_dotted),
    })

    ip_entries = [
        ("ip_version", "ip.version", version, CLASS_PHYSICAL_READ,
         "IP byte0 high nibble", "ip[0]", "IP.v",
         "magic>>4，断言 version=4 (ip.py:32-34)", USE_READ_CORE),
        ("ip_ihl", "ip.ihl", ihl_nibble, CLASS_PHYSICAL_READ,
         "IP byte0 low nibble", "ip[0]", "IP.hl",
         "fields[0]&0x0f (ip.py:40)", USE_READ_CORE),
        ("ip_header_len", "ip.header_len_bytes", header_len, CLASS_RULE_DERIVED,
         "ip.ihl", "ip[0]", "IP payload_start=hl*4",
         "IHL(32位字)*4=头字节 (ip.py:57)", USE_DERIVED),
        ("ip_tos", "ip.tos", tos, CLASS_PHYSICAL_READ,
         "IP byte1", "ip[1]", "IP.tos", "struct !B (ip.py:41)", USE_READ_CORE),
        ("ip_dscp", "ip.dscp", tos >> 2, CLASS_RULE_DERIVED,
         "ip.tos", "ip[1]", "-", "TOS 高6位=DSCP (RFC2474)", USE_DERIVED),
        ("ip_ecn", "ip.ecn", tos & 3, CLASS_RULE_DERIVED,
         "ip.tos", "ip[1]", "-", "TOS 低2位=ECN (RFC3168)", USE_DERIVED),
        ("ip_total_len", "ip.total_len", total_len, CLASS_PHYSICAL_READ,
         "IP bytes 2:4", "ip[2:4]", "IP.len",
         "struct !H (ip.py:42)", USE_READ_CORE),
        ("ip_id", "ip.id", ip_id, CLASS_PHYSICAL_READ,
         "IP bytes 4:6", "ip[4:6]", "IP.id",
         "struct !H (ip.py:43)", USE_READ_CORE),
        ("ip_flags", "ip.flags", flags3, CLASS_PHYSICAL_READ,
         "IP bytes 6:8 high3", "ip[6:8]", "IP.flags",
         "frag_field>>13 (ip.py:44)", USE_READ_CORE),
        ("ip_flags_name", "ip.flags_name", flags_name or "(none)",
         CLASS_RULE_DERIVED, "ip.flags", "ip[6:8]", "-",
         "RFC791 标志位命名", USE_DERIVED),
        ("ip_frag_off", "ip.frag_off", frag_off, CLASS_PHYSICAL_READ,
         "IP bytes 6:8 low13", "ip[6:8]", "IP.off",
         "frag_field&0x1fff (ip.py:45)", USE_READ_CORE),
        ("ip_ttl", "ip.ttl", ttl, CLASS_PHYSICAL_READ,
         "IP byte8", "ip[8]", "IP.ttl", "struct !B (ip.py:46)", USE_READ_CORE),
        ("ip_protocol", "ip.protocol", protocol, CLASS_PHYSICAL_READ,
         "IP byte9", "ip[9]", "IP.p", "struct !B (ip.py:46)", USE_READ_CORE),
        ("ip_protocol_name", "ip.protocol_name", proto_name,
         CLASS_RULE_DERIVED, "ip.protocol", "ip[9]",
         "ip.payload_type", "协议号查表 6->TCP/17->UDP (ip.py:106)",
         USE_LOOKUP),
        ("ip_checksum", "ip.checksum", "0x%04x" % ip_sum,
         CLASS_PHYSICAL_READ, "IP bytes 10:12", "ip[10:12]", "IP.sum",
         "struct !H (ip.py:47)", USE_READ_CORE),
        ("ip_checksum_valid", "ip.checksum_valid",
         "valid" if ip_checksum_ok else "INVALID", CLASS_RULE_DERIVED,
         "完整 IP 头", "ip[0:%d]" % header_len, "-",
         "RFC1071 重算；pypcapfile 只存值不核验", USE_VERIFY),
        ("ip_src", "ip.src_u32", src_u32, CLASS_PHYSICAL_READ,
         "IP bytes 12:16", "ip[12:16]", "IP.src",
         "struct !I (ip.py:46)", USE_READ_CORE),
        ("ip_src", "ip.src_dotted", src_dotted, CLASS_RULE_DERIVED,
         "ip.src_u32", "ip[12:16]", "parse_ipv4",
         "u32->BBBB 反序点分 (ip.py:83-88)", USE_DERIVED),
        ("ip_dst", "ip.dst_u32", dst_u32, CLASS_PHYSICAL_READ,
         "IP bytes 16:20", "ip[16:20]", "IP.dst",
         "struct !I (ip.py:47)", USE_READ_CORE),
        ("ip_dst", "ip.dst_dotted", dst_dotted, CLASS_RULE_DERIVED,
         "ip.dst_u32", "ip[16:20]", "parse_ipv4",
         "u32->BBBB 反序点分 (ip.py:83-88)", USE_DERIVED),
    ]
    for column, field_name, value, cls, source, byte_range, ref, rule, use in ip_entries:
        add(layer="ipv4", column=column, field=field_name, value=value,
            provenance=cls, source=source, byte_range=byte_range,
            pypcapfile_ref=ref, rule=rule, testimony_use=use,
            note=("短帧 IP 头完整且校验通过，可作归档核对锚点"
                  if field_name == "ip.checksum_valid" and l3_truncated else ""))

    if ihl_nibble > 5:
        opt_end = header_len
        available_opts = raw[ip_start + 20:ip_start + min(opt_end, ip_captured_bytes)]
        if len(available_opts) >= opt_end - 20:
            opt_text = decode_ip_options(available_opts)
            row["ip_options"] = opt_text
            add(layer="ipv4", column="ip_options", field="ip.options_raw",
                value=available_opts.hex(), provenance=CLASS_PHYSICAL_READ,
                source="IP 选项字节", byte_range="ip[20:%d]" % header_len,
                pypcapfile_ref="IP.opt",
                rule="切片 packet[0x14:hl*4] (ip.py:57)",
                testimony_use=USE_READ_CORE)
            add(layer="ipv4", column="ip_options",
                field="ip.options_decoded", value=opt_text,
                provenance=CLASS_RULE_DERIVED, source="ip.options_raw",
                byte_range="ip[20:%d]" % header_len,
                pypcapfile_ref="IP.opt_parsed/parse_options",
                rule="option kind/length 规则；0x55 UAT 见 ip.py:131-143",
                testimony_use=USE_DERIVED)
        else:
            add(layer="ipv4", column="ip_options", field="ip.options",
                value=None, provenance=CLASS_MISSING,
                source="IHL 声明选项区超出实读字节",
                byte_range="ip[20:%d]" % header_len,
                pypcapfile_ref="IP.opt", rule="选项区截断",
                testimony_use=USE_MISSING)
    else:
        add(layer="ipv4", column="ip_options", field="ip.options",
            value="(IHL=5, 无选项)", provenance=CLASS_RULE_DERIVED,
            source="ip.ihl=5", byte_range="-",
            pypcapfile_ref="IP.opt=b''",
            rule="IHL=5 => 头长 20，无选项", testimony_use=USE_DERIVED)

    add(layer="ipv4", column="ip_captured_bytes",
        field="ip.captured_bytes", value=ip_captured_bytes,
        provenance=CLASS_RULE_DERIVED, source="raw slice length",
        byte_range="ip[0:end]", pypcapfile_ref="pcap_packet.capture_len",
        rule="len(frame)-l3_offset", testimony_use=USE_VERIFY)
    add(layer="ipv4", column="ip_declared_payload",
        field="ip.declared_payload", value=max(0, total_len - header_len),
        provenance=CLASS_RULE_DERIVED, source="ip.total_len/ip.header_len",
        byte_range="-", pypcapfile_ref="IP.len/IP.hl",
        rule="total_len - IHL*4", testimony_use=USE_DERIVED)
    add(layer="ipv4", column="ip_l3_truncated", field="ip.l3_truncated",
        value=l3_truncated, provenance=CLASS_RULE_DERIVED,
        source="ip.captured_bytes vs ip.total_len", byte_range="-",
        pypcapfile_ref="-",
        rule="实读 IP 字节 < 声明总长度 => 短帧/过滤截断",
        testimony_use=USE_ARCHIVE)
    add(layer="derived", column="l3_endpoint_pair",
        field="flow.l3_pair", value="%s <-> %s" % (src_dotted, dst_dotted),
        provenance=CLASS_RULE_DERIVED,
        source="ip.src_dotted+ip.dst_dotted", byte_range="ip[12:20]",
        pypcapfile_ref="IP.src/IP.dst", rule="网络端点对组合",
        testimony_use=USE_ARCHIVE)

    transport_offset = ip_start + header_len
    common = dict(add=add, row=row, raw=raw,
                  transport_offset=transport_offset,
                  ip_src=src_u32, ip_dst=dst_u32,
                  src_dotted=src_dotted, dst_dotted=dst_dotted,
                  ip_total_len=total_len, ip_header_len=header_len)
    if protocol == 6:
        transport_result = annotate_tcp_layer(**common)
    elif protocol == 17:
        transport_result = annotate_udp_layer(**common)
    else:
        transport_result = {"complete": False, "truncated": False}
        add(layer="transport", column="flow_five_tuple",
            field="flow.five_tuple", value=None,
            provenance=CLASS_MISSING,
            source="协议号 %d 非 TCP/UDP，标注器未解码" % protocol,
            byte_range="-",
            pypcapfile_ref="ip.payload_type -> (None,'unknown')",
            rule="pypcapfile 仅内置 TCP/UDP 解码",
            testimony_use=USE_MISSING)

    facts["transport_complete"] = transport_result.get("complete", False)
    facts["truncated_transport"] = transport_result.get("truncated", False)

    if facts["transport_complete"]:
        if record is not None:
            combo = ("pcap 记录头 + Ethernet + IPv4 + %s 固定头全部齐备，"
                     "字段组合来源充分" % proto_name)
            use = USE_READ_CORE
        else:
            combo = ("Ethernet + IPv4 + %s 固定头齐备（裸样本无 pcap 记录头"
                     "时间戳/长度），协议字段组合来源充分" % proto_name)
            use = USE_READ_CORE
    elif l3_truncated or facts["truncated_transport"]:
        combo = ("仅 IPv4 固定头完整可读；传输层字节缺失。网络层字段组合可用于"
                 "归档核对，传输层身份结果不得采信")
        use = USE_ARCHIVE
    else:
        combo = "网络层完整但传输协议未解码；仅网络层事实可用"
        use = USE_ARCHIVE
    row["source_combo"] = combo
    add(layer="derived", column="source_combo", field="combo.verdict",
        value=combo, provenance=CLASS_RULE_DERIVED,
        source="逐层齐备性与截断判定", byte_range="-",
        pypcapfile_ref="-", rule="来源充分性裁定规则",
        testimony_use=use)
    return facts


@dataclass
class Observation:
    evidence_id: str
    artifact: str
    frame_no: object
    raw: bytes
    record: dict | None
    row: dict
    pcap_pkt: object = None
    decoded: object = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_crosschecks(observations: list[Observation],
                    ledger: Ledger) -> list[dict]:
    """Compare annotated values against pypcapfile's own parsed objects."""
    checks: list[dict] = []
    index = {(entry["evidence_id"], entry["field"]): entry
             for entry in ledger.entries}

    def stamp(eid, field_name, status, detail=""):
        entry = index.get((eid, field_name))
        if entry is not None:
            entry["crosscheck"] = status
        checks.append({"evidence_id": eid, "field": field_name,
                       "result": status, "detail": detail})

    def compare_int(eid, field_name, expected):
        entry = index.get((eid, field_name))
        if entry is None:
            stamp(eid, field_name, "missing_ledger_entry")
            return
        try:
            actual = int(entry["value"], 0) if entry["value"].startswith("0x") else int(entry["value"])
        except ValueError:
            actual = entry["value"]
        stamp(eid, field_name,
              "match" if actual == expected else "mismatch",
              "annotated=%r pypcapfile=%r" % (actual, expected))

    for obs in observations:
        eid = obs.evidence_id
        if obs.record is not None and obs.pcap_pkt is not None:
            pkt = obs.pcap_pkt
            compare_int(eid, "pcap.ts_sec", pkt.timestamp)
            compare_int(eid, "pcap.ts_usec", pkt.timestamp_us)
            compare_int(eid, "pcap.caplen", pkt.capture_len)
            compare_int(eid, "pcap.origlen", pkt.packet_len)

        eth_obj = obs.decoded if obs.decoded is not None else None
        ip_obj = None
        tcp_obj = None

        if eth_obj is None and obs.row.get("eth_type"):
            try:
                eth_obj = Ethernet(obs.raw)
                ip_obj = IP(eth_obj.payload)
                if obs.row.get("tcp_src_port"):
                    tcp_obj = TCP(ip_obj.payload)
            except Exception as exc:  # noqa: BLE001 - recorded as a check result
                stamp(eid, "pypcapfile.layer", "parse_error",
                      "%s: %s" % (type(exc).__name__, exc))
        elif eth_obj is not None:
            candidate_ip = getattr(eth_obj, "payload", None)
            if isinstance(candidate_ip, IP):
                ip_obj = candidate_ip
                candidate_tcp = getattr(ip_obj, "payload", None)
                if isinstance(candidate_tcp, TCP):
                    tcp_obj = candidate_tcp

        if ip_obj is None and obs.row.get("ip_version") and obs.record is None:
            try:
                ip_obj = IP(obs.raw)
            except Exception as exc:  # noqa: BLE001
                stamp(eid, "ip.version", "parse_error",
                      "%s: %s" % (type(exc).__name__, exc))

        if eth_obj is not None and hasattr(eth_obj, "dst"):
            entry = index.get((eid, "eth.dst_bytes"))
            expected_dst = bytes(eth_obj.dst).hex()
            status = "match" if entry and entry["value"] == expected_dst else "mismatch"
            stamp(eid, "eth.dst_bytes", status,
                  "annotated=%s pypcapfile=%s" % (
                      entry["value"] if entry else None, expected_dst))
            compare_int(eid, "eth.ethertype", eth_obj.type)

        if ip_obj is not None:
            for field_name, expected in [
                    ("ip.version", ip_obj.v),
                    ("ip.ihl", ip_obj.hl),
                    ("ip.tos", ip_obj.tos),
                    ("ip.total_len", ip_obj.len),
                    ("ip.id", ip_obj.id),
                    ("ip.flags", ip_obj.flags),
                    ("ip.frag_off", ip_obj.off),
                    ("ip.ttl", ip_obj.ttl),
                    ("ip.protocol", ip_obj.p),
                    ("ip.checksum", ip_obj.sum),
                    ("ip.src_u32", ip_obj.src),
                    ("ip.dst_u32", ip_obj.dst)]:
                compare_int(eid, field_name, expected)

        if tcp_obj is not None:
            for field_name, expected in [
                    ("tcp.src_port", tcp_obj.src_port),
                    ("tcp.dst_port", tcp_obj.dst_port),
                    ("tcp.seq", tcp_obj.seqnum),
                    ("tcp.ack", tcp_obj.acknum),
                    ("tcp.data_offset", tcp_obj.data_offset),
                    ("tcp.window", tcp_obj.win),
                    ("tcp.checksum", tcp_obj.sum)]:
                compare_int(eid, field_name, expected)
        elif str(obs.row.get("ip_protocol")) == "6" and not obs.row.get("tcp_src_port"):
            try:
                if ip_obj is not None:
                    TCP(ip_obj.payload)
                else:
                    TCP(obs.raw[20:])
                stamp(eid, "tcp.src_port", "pypcapfile_parsed_unexpectedly")
            except struct.error as exc:
                stamp(eid, "tcp.src_port", "pypcapfile_raises_struct_error",
                      "TCP.__init__ on truncated transport: %s" % exc)
    return checks


def build_annotation(repo_root: str | Path | None = None) -> dict:
    root = Path(repo_root) if repo_root is not None else _REPO_ROOT
    ledger = Ledger()
    rows: list[dict] = []
    observations: list[Observation] = []
    evidence_meta: list[dict] = []

    for spec in EVIDENCE_SPECS:
        path = root / spec["path"]
        data = path.read_bytes()
        evidence_meta.append({
            "evidence_id": spec["eid"],
            "artifact": spec["path"],
            "sha256": sha256_bytes(data),
            "bytes": len(data),
            "kind": spec["kind"],
            "role": spec["role"],
        })

        if spec["kind"] == "pcap":
            with path.open("rb") as handle:
                cap0 = savefile.load_savefile(handle, layers=0)
            with path.open("rb") as handle:
                cap3 = savefile.load_savefile(handle, layers=3)
            header = cap0.header
            ll_name = linklayer.lookup(header.ll_type)
            ll_name = ll_name[1] if isinstance(ll_name, tuple) and ll_name else str(header.ll_type)
            for field_name, value, ref, rule in [
                    ("pcap_file.magic", "0x%08x" % header.magic,
                     "__pcap_header__.magic", "magic 判定字节序与格式 (savefile.py:101-113)"),
                    ("pcap_file.version", "%d.%d" % (header.major, header.minor),
                     "header.major/minor", "pcap 2.4 格式版本"),
                    ("pcap_file.snaplen", header.snaplen, "header.snaplen",
                     "快照长度字段，不代表实际截断"),
                    ("pcap_file.linktype", "%d (%s)" % (header.ll_type, ll_name),
                     "header.ll_type", "LINKTYPE_ETHERNET=1 (linklayer.py:14)"),
                    ("pcap_file.byteorder", header.byteorder.decode("ascii", "replace"),
                     "header.byteorder", "由 magic 端序推断")]:
                ledger.add(evidence_id=spec["eid"], artifact=spec["path"],
                           frame_no="", layer="pcap_file",
                           column=field_name.split(".", 1)[1],
                           field=field_name, value=value,
                           provenance=CLASS_PHYSICAL_READ,
                           source="pcap 全局头 24 字节",
                           byte_range="file[0:24]",
                           pypcapfile_ref=ref, rule=rule,
                           testimony_use=USE_READ_CORE)
            for index, packet in enumerate(cap0.packets):
                eid = "%s#f%02d" % (spec["eid"], index)
                row = new_row(eid, spec["path"], index, "pcap+ethernet")
                record = {
                    "ts_sec": packet.timestamp,
                    "ts_usec": packet.timestamp_us,
                    "caplen": packet.capture_len,
                    "origlen": packet.packet_len,
                }
                inspect_frame(evidence_id=eid, artifact=spec["path"],
                              frame_no=index, raw=packet.packet,
                              linktype=header.ll_type, record=record,
                              ledger=ledger, row=row)
                rows.append(row)
                observations.append(Observation(
                    evidence_id=eid, artifact=spec["path"], frame_no=index,
                    raw=packet.packet, record=record, row=row,
                    pcap_pkt=packet, decoded=cap3.packets[index].packet))
        elif spec["kind"] == "raw_ip":
            eid = spec["eid"]
            row = new_row(eid, spec["path"], None, "raw-ipv4")
            inspect_frame(evidence_id=eid, artifact=spec["path"], frame_no=None,
                          raw=data, linktype=None, record=None,
                          ledger=ledger, row=row)
            rows.append(row)
            observations.append(Observation(
                evidence_id=eid, artifact=spec["path"], frame_no=None,
                raw=data, record=None, row=row))
        elif spec["kind"] == "raw_eth":
            eid = spec["eid"]
            row = new_row(eid, spec["path"], None, "raw-ethernet")
            inspect_frame(evidence_id=eid, artifact=spec["path"], frame_no=None,
                          raw=data, linktype=1, record=None,
                          ledger=ledger, row=row)
            rows.append(row)
            observations.append(Observation(
                evidence_id=eid, artifact=spec["path"], frame_no=None,
                raw=data, record=None, row=row))

    checks = run_crosschecks(observations, ledger)
    class_counts = {CLASS_PHYSICAL_READ: 0, CLASS_RULE_DERIVED: 0,
                    CLASS_MISSING: 0}
    by_artifact: dict[str, dict] = {}
    for entry in ledger.entries:
        class_counts[entry["provenance"]] = class_counts.get(entry["provenance"], 0) + 1
        bucket = by_artifact.setdefault(entry["artifact"], {
            CLASS_PHYSICAL_READ: 0, CLASS_RULE_DERIVED: 0, CLASS_MISSING: 0})
        bucket[entry["provenance"]] = bucket.get(entry["provenance"], 0) + 1

    cross_tally = {"match": 0, "mismatch": 0, "pypcapfile_raises_struct_error": 0,
                   "other": 0}
    for check in checks:
        if check["result"] == "match":
            cross_tally["match"] += 1
        elif check["result"] == "mismatch":
            cross_tally["mismatch"] += 1
        elif check["result"].startswith("pypcapfile_raises"):
            cross_tally["pypcapfile_raises_struct_error"] += 1
        else:
            cross_tally["other"] += 1

    truncation_findings = []
    for row in rows:
        flags = []
        if row.get("record_truncated") == "true":
            flags.append("record caplen<origlen")
        if row.get("ip_l3_truncated") == "true":
            flags.append("IP bytes %s < total_len %s" % (
                row.get("ip_captured_bytes"), row.get("ip_total_len")))
        if row.get("transport_truncated") == "true":
            flags.append("transport header bytes missing")
        if flags:
            truncation_findings.append({
                "evidence_id": row["evidence_id"],
                "artifact": row["artifact"],
                "frame_no": row["frame_no"],
                "findings": flags,
                "l3_endpoint_pair": row.get("l3_endpoint_pair", ""),
            })

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "tool": "forensic_annotation/provenance.py",
        "taxonomy": CLASS_LABELS_ZH,
        "evidence": evidence_meta,
        "frame_rows": len(rows),
        "ledger_entries": len(ledger.entries),
        "class_counts": class_counts,
        "by_artifact": by_artifact,
        "truncation_findings": truncation_findings,
        "pypcapfile_crosscheck": cross_tally,
        "crosscheck_mismatches": [c for c in checks if c["result"] == "mismatch"],
        "rulings": [
            {
                "code": "complete_combination_testimony",
                "statement": "完整帧中 pcap 记录头、Ethernet、IPv4、TCP/UDP 直读字段经 pypcapfile 交叉核验一致，其字段组合来源充分，可用于正式证词；点分地址、标志名、端口服务名等派生列仅作呈现与参考。",
            },
            {
                "code": "derived_columns_reference_only",
                "statement": "已许可查看的派生显示列（格式化 MAC/IP、标志命名、协议/端口查表、校验和核验、HTTP 头）可作线索与归档核对，不能脱离其直读来源单独作为身份依据。",
            },
            {
                "code": "short_frame_l3_archive",
                "statement": "samples/ip.pkt 为 20 字节短帧，IPv4 固定头 20 字节完整且校验和 0xc5bc 核验通过；源/目的地址、TTL、协议号、ID、标志等网络层字段可用于归档核对。",
            },
            {
                "code": "backfilled_transport_inadmissible",
                "statement": "该短帧 IP 声明总长 64 但实读仅 20 字节，TCP 头 0 字节可得，pypcapfile 解码 TCP 时抛 struct.error；表格中补写的 TCP 端口/序号/标志等传输层结果无本帧字节来源，不得作为身份采信依据，也不得用完整参照帧 E3 的五元组回填本帧。",
            },
        ],
    }
    return {"rows": rows, "ledger": ledger.entries,
            "column_spec": COLUMN_SPEC, "summary": summary}


def write_outputs(result: dict, out_dir: str | Path) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    table_path = out / "frame_table.csv"
    with table_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMN_KEYS)
        writer.writeheader()
        writer.writerows(result["rows"])

    ledger_path = out / "field_provenance.csv"
    with ledger_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=LEDGER_FIELDS)
        writer.writeheader()
        writer.writerows(result["ledger"])

    columns_path = out / "column_provenance.csv"
    with columns_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["column", "display_name_zh", "layer",
                         "provenance_class", "provenance_zh",
                         "read_source", "interpretation_rule",
                         "pypcapfile_ref", "testimony_use"])
        for key, zh, layer, cls, source, rule, ref, use in result["column_spec"]:
            writer.writerow([key, zh, layer, cls, CLASS_LABELS_ZH[cls],
                             source, rule, ref, use])

    summary_path = out / "provenance_summary.json"
    summary = dict(result["summary"])
    summary["outputs"] = [
        "frame_table.csv", "field_provenance.csv",
        "column_provenance.csv", "provenance_summary.json",
    ]
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")

    return {"frame_table": table_path, "field_provenance": ledger_path,
            "column_provenance": columns_path, "summary": summary_path}
