"""pcapng 离线核对工具。

按段（Section）分别登记接口描述与包记录，接口键为 (段序号, 接口编号)，
结构相同但所属段不同的接口各自独立登记；缺接口描述记录的包保持待复查。
复核时使用调用方指定的接口批准范围，判定每个包是否确能对外引用，
获准的包可回溯到其所属段的接口说明。
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass, field
from enum import Enum

SHB_TYPE = 0x0A0D0D0A
IDB_TYPE = 0x00000001
SPB_TYPE = 0x00000003
EPB_TYPE = 0x00000006

MAGIC_LE = b"\x4d\x3c\x2b\x1a"
MAGIC_BE = b"\x1a\x2b\x3c\x4d"


@dataclass(frozen=True)
class InterfaceKey:
    """接口登记键：段序号 + 段内接口编号，跨段不共用。"""

    section_index: int
    interface_id: int

    def __str__(self) -> str:
        return f"段{self.section_index}/接口{self.interface_id}"


@dataclass
class InterfaceDescription:
    key: InterfaceKey
    linktype: int
    snaplen: int


@dataclass
class PacketRecord:
    section_index: int
    interface_id: int
    captured_length: int
    original_length: int
    data: bytes

    @property
    def key(self) -> InterfaceKey:
        return InterfaceKey(self.section_index, self.interface_id)


@dataclass
class Section:
    index: int
    endian: str
    interfaces: dict[int, InterfaceDescription] = field(default_factory=dict)
    packets: list[PacketRecord] = field(default_factory=list)


@dataclass
class Capture:
    sections: list[Section]

    def interface_description(self, key: InterfaceKey) -> InterfaceDescription | None:
        if 0 <= key.section_index < len(self.sections):
            return self.sections[key.section_index].interfaces.get(key.interface_id)
        return None


def parse_pcapng(data: bytes) -> Capture:
    """解析 pcapng 字节流，按段登记接口与包记录。"""
    sections: list[Section] = []
    current: Section | None = None
    endian = "<"
    offset = 0
    while offset + 12 <= len(data):
        block_type_le = int.from_bytes(data[offset : offset + 4], "little")
        if block_type_le == SHB_TYPE:
            magic = data[offset + 8 : offset + 12]
            if magic == MAGIC_LE:
                endian = "<"
            elif magic == MAGIC_BE:
                endian = ">"
            else:
                raise ValueError(f"偏移 {offset}：非法字节序魔数 {magic.hex()}")
            current = Section(index=len(sections), endian=endian)
            sections.append(current)
            block_type = SHB_TYPE
        else:
            if current is None:
                raise ValueError(f"偏移 {offset}：段头之前出现其他块")
            byteorder = "little" if endian == "<" else "big"
            block_type = int.from_bytes(data[offset : offset + 4], byteorder)
        byteorder = "little" if endian == "<" else "big"
        total_length = int.from_bytes(data[offset + 4 : offset + 8], byteorder)
        if total_length < 12 or offset + total_length > len(data):
            raise ValueError(f"偏移 {offset}：非法块长度 {total_length}")
        trailer = int.from_bytes(
            data[offset + total_length - 4 : offset + total_length], byteorder
        )
        if trailer != total_length:
            raise ValueError(f"偏移 {offset}：块尾长度与块头不一致")
        body = data[offset + 8 : offset + total_length - 4]

        if block_type == IDB_TYPE:
            linktype, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
            interface_id = len(current.interfaces)
            key = InterfaceKey(current.index, interface_id)
            current.interfaces[interface_id] = InterfaceDescription(key, linktype, snaplen)
        elif block_type == EPB_TYPE:
            interface_id, _hi, _lo, cap_len, pkt_len = struct.unpack(
                endian + "IIIII", body[:20]
            )
            current.packets.append(
                PacketRecord(
                    current.index, interface_id, cap_len, pkt_len, body[20 : 20 + cap_len]
                )
            )
        elif block_type == SPB_TYPE:
            (pkt_len,) = struct.unpack(endian + "I", body[:4])
            cap_len = min(pkt_len, len(body) - 4)
            current.packets.append(
                PacketRecord(current.index, 0, cap_len, pkt_len, body[4 : 4 + cap_len])
            )
        offset += total_length
    return Capture(sections)


class Decision(Enum):
    APPROVED = "获准引用"
    REJECTED = "禁止引用"
    PENDING = "待复查"


@dataclass
class PacketVerdict:
    packet: PacketRecord
    decision: Decision
    interface: InterfaceDescription | None
    reason: str


def review_capture(capture: Capture, approved_scope: set[InterfaceKey]) -> list[PacketVerdict]:
    """按调用方指定的接口批准范围逐包复核。"""
    verdicts: list[PacketVerdict] = []
    for section in capture.sections:
        for packet in section.packets:
            description = capture.interface_description(packet.key)
            if description is None:
                verdicts.append(
                    PacketVerdict(packet, Decision.PENDING, None, "缺接口描述记录，保持待复查")
                )
            elif packet.key in approved_scope:
                verdicts.append(
                    PacketVerdict(packet, Decision.APPROVED, description, "在批准范围内，可对外引用")
                )
            else:
                verdicts.append(
                    PacketVerdict(packet, Decision.REJECTED, description, "不在批准范围内，禁止对外引用")
                )
    return verdicts


def enumerate_capture(capture: Capture) -> str:
    """分别枚举各段内的接口说明与所取得的包记录。"""
    lines: list[str] = []
    for section in capture.sections:
        order = "小端" if section.endian == "<" else "大端"
        lines.append(f"段 {section.index}（{order}）：")
        if section.interfaces:
            for interface_id, description in sorted(section.interfaces.items()):
                lines.append(
                    f"  接口说明 {description.key}：linktype={description.linktype} "
                    f"snaplen={description.snaplen}"
                )
        else:
            lines.append("  接口说明：无")
        if section.packets:
            for seq, packet in enumerate(section.packets):
                lines.append(
                    f"  包记录 #{seq}：{packet.key} 捕获{packet.captured_length}字节/"
                    f"原始{packet.original_length}字节"
                )
        else:
            lines.append("  包记录：无")
    return "\n".join(lines)


def format_verdicts(verdicts: list[PacketVerdict]) -> str:
    lines: list[str] = []
    for seq, verdict in enumerate(verdicts):
        line = f"包 #{seq} {verdict.packet.key}：{verdict.decision.value}（{verdict.reason}）"
        if verdict.decision is Decision.APPROVED and verdict.interface is not None:
            line += (
                f" -> 回溯接口说明 {verdict.interface.key}："
                f"linktype={verdict.interface.linktype} snaplen={verdict.interface.snaplen}"
            )
        lines.append(line)
    return "\n".join(lines)


def _block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    total = 12 + len(body)
    return struct.pack(endian + "II", block_type, total) + body + struct.pack(
        endian + "I", total
    )


def build_shb(endian: str = "<") -> bytes:
    magic = MAGIC_LE if endian == "<" else MAGIC_BE
    return _block(SHB_TYPE, magic + struct.pack(endian + "HHq", 1, 0, -1), endian)


def build_idb(linktype: int, snaplen: int, endian: str = "<") -> bytes:
    return _block(IDB_TYPE, struct.pack(endian + "HHI", linktype, 0, snaplen), endian)


def build_epb(interface_id: int, payload: bytes, endian: str = "<") -> bytes:
    pad = (-len(payload)) % 4
    body = struct.pack(endian + "IIIII", interface_id, 0, 0, len(payload), len(payload))
    return _block(EPB_TYPE, body + payload + b"\x00" * pad, endian)


def build_sample() -> bytes:
    """构造正常内存样本：两段各有一个编号为零、结构相同的接口。"""
    parts = [
        build_shb(),
        build_idb(linktype=1, snaplen=65535),
        build_epb(0, b"\xaa" * 8),
        build_epb(1, b"\xbb" * 8),  # 段0内接口1无描述记录，待复查
        build_shb(),
        build_idb(linktype=1, snaplen=65535),
        build_epb(0, b"\xcc" * 8),
    ]
    return b"".join(parts)


def run_check(data: bytes, approved_scope: set[InterfaceKey]) -> int:
    capture = parse_pcapng(data)
    print("== 各段接口说明与包记录 ==")
    print(enumerate_capture(capture))
    scope = "、".join(str(key) for key in sorted(approved_scope, key=str)) or "（空）"
    print(f"\n== 按批准范围复核（{scope}） ==")
    verdicts = review_capture(capture, approved_scope)
    print(format_verdicts(verdicts))
    approved = [v for v in verdicts if v.decision is Decision.APPROVED]
    for verdict in approved:
        description = capture.interface_description(verdict.packet.key)
        assert description is verdict.interface, "获准包未能回溯到所属段的接口说明"
    print(f"\n复核完成：获准 {sum(v.decision is Decision.APPROVED for v in verdicts)} 条，"
          f"禁止 {sum(v.decision is Decision.REJECTED for v in verdicts)} 条，"
          f"待复查 {sum(v.decision is Decision.PENDING for v in verdicts)} 条。")
    return 0


def parse_scope(spec: str) -> InterfaceKey:
    section, _, interface = spec.partition(":")
    return InterfaceKey(int(section), int(interface))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="pcapng 离线核对入口")
    parser.add_argument("pcapng", nargs="?", help="pcapng 文件路径；缺省时使用内置内存样本")
    parser.add_argument(
        "--approve",
        action="append",
        default=[],
        metavar="段:接口",
        help="批准引用的接口范围，可重复，如 --approve 1:0",
    )
    args = parser.parse_args(argv)
    approved_scope = {parse_scope(spec) for spec in args.approve}
    if args.pcapng:
        with open(args.pcapng, "rb") as handle:
            data = handle.read()
    else:
        if not approved_scope:
            approved_scope = {InterfaceKey(1, 0)}
        data = build_sample()
        print("（未指定文件，使用内置内存样本：两段各有一个编号为零的接口）")
    return run_check(data, approved_scope)


if __name__ == "__main__":
    sys.exit(main())
