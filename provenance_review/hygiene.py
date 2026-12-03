"""记录保密检查：确保案件记录中不含密钥明文或工件内容。

案件流程本身只写入摘要/哈希；本模块提供独立的兜底扫描，
对 case_store 下所有文本文件检查已知明文片段是否泄漏。
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable
from typing import List
from typing import Sequence


def find_plaintext_leaks(record_dir: str | Path,
                         forbidden_values: Sequence[str]) -> List[str]:
    """扫描记录目录，返回发生明文命中的文件路径列表（不回显命中内容）。"""
    root = Path(record_dir)
    leaks: List[str] = []
    values = [value for value in forbidden_values if value]
    if not root.exists():
        return leaks
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(value in text for value in values):
            leaks.append(str(file_path))
    return leaks


def contains_any(text: str, forbidden_values: Iterable[str]) -> bool:
    return any(value and value in text for value in forbidden_values)
