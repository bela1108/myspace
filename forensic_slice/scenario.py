"""Deterministic offline scenario generator for the forensic slice task.

Builds a small but faithful evidence corpus under samples/forensic_scenario
(or any requested directory):

* pcaps/segment_alpha_cpA.pcap -- isolated experiment segment A, collection
  point CP-ALPHA;
* pcaps/segment_bravo_cpB.pcap -- isolated segment B, collection point
  CP-BRAVO; it reuses the fictional session ids and overlapping time window
  and contains a byte-identical payload for SES-FIC-0001;
* pcaps/mirror_alpha_copy.pcap -- byte-for-byte mirror of the alpha capture,
  described by a reliable manifest entry;
* pcaps/segment_unattested.pcap -- a capture with the same session id but
  NO reliable collection-point attribution;
* stitched/alpha_bravo_naive_concat.pcap -- naive binary concatenation of the
  alpha and bravo files (two pcap global headers);
* collection_manifest.json -- reliable collection notes with SHA-256.

All traffic is synthetic and generated with the standard library; the tool
under test parses the result with pypcapfile. Nothing here uses the network.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
from ipaddress import IPv4Address
from pathlib import Path
from typing import Optional

from forensic_slice.model import SCHEMA_MANIFEST

#: 2026-12-05T00:00:00Z == 2026-12-05 08:00 Asia/Shanghai.
BASE_TS = 1796428800

SESSION_SHARED = "SES-FIC-0001"
SESSION_ALPHA_ONLY = "SES-FIC-0002"
SESSION_BRAVO_ONLY = "SES-FIC-0003"

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10


def mac_bytes(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def tcp_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    ip_id: int = 1,
) -> bytes:
    """Build an Ethernet/IPv4/TCP frame (checksums zero; parsers ignore)."""
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        8192,
        0,
        0,
    )
    tcp_segment = tcp_header + payload
    ip_total_length = 20 + len(tcp_segment)
    ip_header = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        ip_total_length,
        ip_id & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        int(IPv4Address(src_ip)),
        int(IPv4Address(dst_ip)),
    )
    return (
        mac_bytes(dst_mac)
        + mac_bytes(src_mac)
        + struct.pack("!H", 0x0800)
        + ip_header
        + tcp_segment
    )


def write_pcap(path: Path, records: list[tuple[int, int, bytes]]) -> Path:
    """Write a little-endian microsecond classic pcap (linktype Ethernet)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<I", 0xA1B2C3D4))
        handle.write(struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
        for ts_sec, ts_us, frame in records:
            handle.write(struct.pack("<IIII", ts_sec, ts_us, len(frame), len(frame)))
            handle.write(frame)
    return path


def evidence_payload(session_id: str, blob_id: str, extra: bytes = b"") -> bytes:
    lines = [
        b"FORFIC-EVIDENCE/1.0",
        b"CASE-ID: MYSPACE-PY140-024",
        f"SESSION-ID: {session_id}".encode("ascii"),
        f"PAYLOAD-BLOB: {blob_id}".encode("ascii"),
        b"OFFLINE-FICTIONAL-SAMPLE-ONLY",
        b"",
    ]
    return b"\r\n".join(lines) + b"\r\n" + extra


#: Byte-identical payload placed in BOTH isolated segments for SES-FIC-0001.
SHARED_PAYLOAD = evidence_payload(
    SESSION_SHARED,
    "DUP-BLOB-7F3A9C21",
    extra=b"X-SHARED-MARKER: " + b"Q" * 48 + b"\r\n",
)


class FlowBuilder:
    """Append a realistic TCP conversation carrying marker payloads."""

    def __init__(
        self,
        records: list[tuple[int, int, bytes]],
        *,
        client_mac: str,
        server_mac: str,
        client_ip: str,
        server_ip: str,
        client_port: int,
        server_port: int = 9000,
        ip_id_start: int = 100,
    ) -> None:
        self.records = records
        self.client_mac = client_mac
        self.server_mac = server_mac
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.client_port = client_port
        self.server_port = server_port
        self.ip_id = ip_id_start
        self.client_seq = 1000
        self.server_seq = 5000

    def _next_ip_id(self) -> int:
        self.ip_id += 1
        return self.ip_id

    def handshake(self, offset_seconds: int, *, base_us: int = 0) -> None:
        client_to_server = dict(
            src_mac=self.client_mac,
            dst_mac=self.server_mac,
            src_ip=self.client_ip,
            dst_ip=self.server_ip,
            src_port=self.client_port,
            dst_port=self.server_port,
        )
        server_to_client = dict(
            src_mac=self.server_mac,
            dst_mac=self.client_mac,
            src_ip=self.server_ip,
            dst_ip=self.client_ip,
            src_port=self.server_port,
            dst_port=self.client_port,
        )
        self.records.append(
            (
                BASE_TS + offset_seconds,
                base_us,
                tcp_frame(
                    **client_to_server,
                    seq=self.client_seq,
                    ack=0,
                    flags=FLAG_SYN,
                    ip_id=self._next_ip_id(),
                ),
            )
        )
        self.client_seq += 1
        self.records.append(
            (
                BASE_TS + offset_seconds,
                base_us + 100,
                tcp_frame(
                    **server_to_client,
                    seq=self.server_seq,
                    ack=self.client_seq,
                    flags=FLAG_SYN | FLAG_ACK,
                    ip_id=self._next_ip_id(),
                ),
            )
        )
        self.server_seq += 1
        self.records.append(
            (
                BASE_TS + offset_seconds,
                base_us + 200,
                tcp_frame(
                    **client_to_server,
                    seq=self.client_seq,
                    ack=self.server_seq,
                    flags=FLAG_ACK,
                    ip_id=self._next_ip_id(),
                ),
            )
        )

    def send_data(
        self,
        offset_seconds: int,
        payload: bytes,
        *,
        us: int = 0,
        from_client: bool = True,
    ) -> None:
        if from_client:
            sender = dict(
                src_mac=self.client_mac,
                dst_mac=self.server_mac,
                src_ip=self.client_ip,
                dst_ip=self.server_ip,
                src_port=self.client_port,
                dst_port=self.server_port,
            )
            receiver_ack = dict(
                src_mac=self.server_mac,
                dst_mac=self.client_mac,
                src_ip=self.server_ip,
                dst_ip=self.client_ip,
                src_port=self.server_port,
                dst_port=self.client_port,
            )
            seq = self.client_seq
            ack = self.server_seq
        else:
            sender = dict(
                src_mac=self.server_mac,
                dst_mac=self.client_mac,
                src_ip=self.server_ip,
                dst_ip=self.client_ip,
                src_port=self.server_port,
                dst_port=self.client_port,
            )
            receiver_ack = dict(
                src_mac=self.client_mac,
                dst_mac=self.server_mac,
                src_ip=self.client_ip,
                dst_ip=self.server_ip,
                src_port=self.client_port,
                dst_port=self.server_port,
            )
            seq = self.server_seq
            ack = self.client_seq

        self.records.append(
            (
                BASE_TS + offset_seconds,
                us,
                tcp_frame(
                    **sender,
                    seq=seq,
                    ack=ack,
                    flags=FLAG_PSH | FLAG_ACK,
                    payload=payload,
                    ip_id=self._next_ip_id(),
                ),
            )
        )
        if from_client:
            self.client_seq += len(payload)
            self.records.append(
                (
                    BASE_TS + offset_seconds,
                    us + 100,
                    tcp_frame(
                        **receiver_ack,
                        seq=self.server_seq,
                        ack=self.client_seq,
                        flags=FLAG_ACK,
                        ip_id=self._next_ip_id(),
                    ),
                )
            )
        else:
            self.server_seq += len(payload)
            self.records.append(
                (
                    BASE_TS + offset_seconds,
                    us + 100,
                    tcp_frame(
                        **receiver_ack,
                        seq=self.client_seq,
                        ack=self.server_seq,
                        flags=FLAG_ACK,
                        ip_id=self._next_ip_id(),
                    ),
                )
            )


def build_alpha_records() -> list[tuple[int, int, bytes]]:
    records: list[tuple[int, int, bytes]] = []
    shared_flow = FlowBuilder(
        records,
        client_mac="02:41:41:00:00:10",
        server_mac="02:41:41:00:00:20",
        client_ip="10.20.1.10",
        server_ip="10.20.1.20",
        client_port=49152,
        ip_id_start=100,
    )
    shared_flow.handshake(10, base_us=0)
    shared_flow.send_data(11, SHARED_PAYLOAD, us=123)

    alpha_only = FlowBuilder(
        records,
        client_mac="02:41:41:00:00:11",
        server_mac="02:41:41:00:00:20",
        client_ip="10.20.1.11",
        server_ip="10.20.1.20",
        client_port=49153,
        ip_id_start=200,
    )
    alpha_only.handshake(200, base_us=500)
    alpha_only.send_data(
        201,
        evidence_payload(SESSION_ALPHA_ONLY, "ALPHA-ONLY-BLOB-02"),
        us=0,
    )
    alpha_only.send_data(
        202,
        b"FORFIC-EVIDENCE/1.0\r\nSESSION-ID: SES-FIC-0002\r\nX-SEQ: 2\r\n",
        us=200,
    )
    return records


def build_bravo_records() -> list[tuple[int, int, bytes]]:
    records: list[tuple[int, int, bytes]] = []
    shared_flow = FlowBuilder(
        records,
        client_mac="02:42:42:00:00:10",
        server_mac="02:42:42:00:00:20",
        client_ip="10.30.2.10",
        server_ip="10.30.2.20",
        client_port=51234,
        ip_id_start=300,
    )
    shared_flow.handshake(100, base_us=0)
    shared_flow.send_data(101, SHARED_PAYLOAD, us=456)

    bravo_only = FlowBuilder(
        records,
        client_mac="02:42:42:00:00:11",
        server_mac="02:42:42:00:00:20",
        client_ip="10.30.2.11",
        server_ip="10.30.2.20",
        client_port=51235,
        ip_id_start=400,
    )
    bravo_only.handshake(400, base_us=700)
    bravo_only.send_data(
        401,
        evidence_payload(SESSION_BRAVO_ONLY, "BRAVO-ONLY-BLOB-03"),
        us=0,
    )
    return records


def build_unattested_records() -> list[tuple[int, int, bytes]]:
    records: list[tuple[int, int, bytes]] = []
    flow = FlowBuilder(
        records,
        client_mac="02:43:43:00:00:10",
        server_mac="02:43:43:00:00:20",
        client_ip="10.40.3.10",
        server_ip="10.40.3.20",
        client_port=52000,
        ip_id_start=500,
    )
    flow.handshake(500, base_us=0)
    flow.send_data(
        501,
        evidence_payload(SESSION_SHARED, "UNATTESTED-BLOB-9E"),
        us=0,
    )
    return records


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_scenario(output_dir: Optional[str | Path] = None) -> Path:
    """Generate the full offline scenario and return the scenario directory."""
    root = Path(output_dir) if output_dir is not None else (
        Path(__file__).resolve().parents[1] / "samples" / "forensic_scenario"
    )
    pcaps_dir = root / "pcaps"
    stitched_dir = root / "stitched"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    stitched_dir.mkdir(parents=True, exist_ok=True)

    alpha_path = pcaps_dir / "segment_alpha_cpA.pcap"
    bravo_path = pcaps_dir / "segment_bravo_cpB.pcap"
    unattested_path = pcaps_dir / "segment_unattested.pcap"
    mirror_path = pcaps_dir / "mirror_alpha_copy.pcap"
    stitched_path = stitched_dir / "alpha_bravo_naive_concat.pcap"
    manifest_path = root / "collection_manifest.json"

    write_pcap(alpha_path, build_alpha_records())
    write_pcap(bravo_path, build_bravo_records())
    write_pcap(unattested_path, build_unattested_records())
    shutil.copyfile(alpha_path, mirror_path)
    stitched_path.write_bytes(alpha_path.read_bytes() + bravo_path.read_bytes())

    alpha_sha = sha256_file(alpha_path)
    bravo_sha = sha256_file(bravo_path)
    unattested_sha = sha256_file(unattested_path)
    mirror_sha = sha256_file(mirror_path)
    stitched_sha = sha256_file(stitched_path)

    manifest = {
        "schema": SCHEMA_MANIFEST,
        "case_id": "MYSPACE-PY140-024",
        "note": (
            "事故资料来自两个互相隔离的实验网段，会话编号为虚构且存在重叠时间；"
            "采集点归属只以本采集说明和显式映射为准，不得由载荷相同或文件名推断。"
            "镜像副本仅在本说明声明且离线 SHA-256 核验一致时方可明确关联。"
        ),
        "time_reference": (
            "All timestamps are synthetic and anchored at "
            "2026-12-05T00:00:00Z (08:00 Asia/Shanghai)."
        ),
        "sources": [
            {
                "source_id": "src-alpha-cpa",
                "path": "pcaps/segment_alpha_cpA.pcap",
                "collection_point": "CP-ALPHA",
                "collection_point_label": "隔离实验网段 A（alpha 段）采集点",
                "capture_id": "CAP-CP-ALPHA-20261205",
                "role": "primary",
                "sha256": alpha_sha,
                "custody_note": "网段 A 镜像端口离线录制，经典 pcap 微秒精度；样例数据全部虚构。",
            },
            {
                "source_id": "src-bravo-cpb",
                "path": "pcaps/segment_bravo_cpB.pcap",
                "collection_point": "CP-BRAVO",
                "collection_point_label": "隔离实验网段 B（bravo 段）采集点",
                "capture_id": "CAP-CP-BRAVO-20261205",
                "role": "primary",
                "sha256": bravo_sha,
                "custody_note": "网段 B 与网段 A 物理隔离，独立录制；复用虚构会话编号与重叠时间。",
            },
            {
                "source_id": "src-mirror-alpha",
                "path": "pcaps/mirror_alpha_copy.pcap",
                "collection_point": "CP-ALPHA",
                "collection_point_label": "隔离实验网段 A（alpha 段）采集点",
                "capture_id": "CAP-CP-ALPHA-20261205",
                "role": "mirror",
                "mirror_of": "CAP-CP-ALPHA-20261205",
                "origin_source_id": "src-alpha-cpa",
                "sha256": mirror_sha,
                "custody_note": "带可靠采集说明的镜像副本：归档时逐字节复制自 CP-ALPHA 原始录制，SHA-256 与原件一致。",
            },
            {
                "source_id": "src-unattested-01",
                "path": "pcaps/segment_unattested.pcap",
                "collection_point": None,
                "collection_point_label": None,
                "capture_id": "CAP-UNATTESTED-20261205",
                "role": "unknown",
                "sha256": unattested_sha,
                "custody_note": "来源不明的导出文件，缺少可靠采集说明；查询时不得推断其采集点。",
            },
            {
                "source_id": "src-stitched-ab",
                "path": "stitched/alpha_bravo_naive_concat.pcap",
                "collection_point": None,
                "capture_id": "CAP-STITCHED-AB-20261205",
                "role": "stitched",
                "sha256": stitched_sha,
                "custody_note": "测试用 naive 拼接文件（alpha 与 bravo 整文件二进制相接，含两个 pcap 全局头）；"
                "应由分段哈希匹配回 src-alpha-cpa / src-bravo-cpb。",
            },
        ],
    }
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return root
