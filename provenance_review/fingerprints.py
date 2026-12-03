"""哈希与稳定标识工具。

本模块只处理摘要（SHA-256 文件指纹、detect-secrets 的 SHA-1 密钥摘要），
不读取或保存任何密钥明文语义。
"""

from __future__ import annotations

import datetime as _dt
import hashlib
from pathlib import Path
from typing import Optional


def utc_now() -> str:
    """返回 UTC ISO-8601 秒级时间戳（用于留痕）。"""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """流式计算文件 SHA-256；调用方应确保文件存在。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha1_text(text: str) -> str:
    """与 detect-secrets PotentialSecret.hash_secret 一致的摘要算法。"""
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def is_sha256_hex(value: Optional[str]) -> bool:
    return bool(value) and len(value) == 64 and all(
        ch in "0123456789abcdef" for ch in value.lower()
    )


def occurrence_id(detector_type: str, path: str, hashed_secret: str,
                  line_number: Optional[int]) -> str:
    """生成稳定的发现点标识（行号变化不影响摘要身份，仅参与 id 区分）。"""
    raw = f"{detector_type}|{path}|{hashed_secret}|{line_number or 0}"
    return "OCC-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()


def finding_id(detector_type: str, hashed_secret: str) -> str:
    """同一 (检测器类型, 密钥摘要) 聚合为一个案件发现项。"""
    raw = f"{detector_type}|{hashed_secret}"
    return "SUM-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16].upper()


def gap_id(code: str, finding_id_value: Optional[str], paths: list[str]) -> str:
    raw = f"{code}|{finding_id_value or ''}|{','.join(sorted(paths))}"
    return "GAP-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10].upper()


def short_digest(value: str, length: int = 12) -> str:
    """报告中使用的短摘要前缀（完整摘要仍保留在 JSON 记录中）。"""
    if len(value) <= length:
        return value
    return value[:length] + "..."
