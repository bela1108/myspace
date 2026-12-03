"""调用方提供的构建清单（build manifest）加载与校验。

清单 schema 见 fixtures/build_manifest.json：每个工件条目声明
artifact_id / path / sha256 / kind / build_step 以及 inputs（源文件节点）。
路径一律相对于清单文件所在目录解析；案件记录中统一保存相对案件根的 POSIX 路径。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Tuple

from .models import BuildInput
from .models import BuildLink


class ManifestError(ValueError):
    """构建清单缺失必需字段或格式不合法。"""


def load_manifest(path: str | Path) -> Tuple[Dict[str, Any], List[BuildLink]]:
    """读取并规范化构建清单，返回 (原始 dict, BuildLink 列表)。"""
    manifest_path = Path(path)
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ManifestError(f"构建清单不存在: {manifest_path}") from exc
    except json.JSONDecodeError as exc:
        raise ManifestError(f"构建清单不是合法 JSON: {manifest_path}: {exc}") from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("artifacts"), list):
        raise ManifestError(
            f"构建清单 {manifest_path} 必须包含 artifacts 数组"
        )

    links: List[BuildLink] = []
    seen_artifact_ids: set[str] = set()
    for index, entry in enumerate(raw["artifacts"]):
        if not isinstance(entry, dict):
            raise ManifestError(f"artifacts[{index}] 必须是对象")
        artifact_id = entry.get("artifact_id")
        artifact_path = entry.get("path")
        if not artifact_id or not artifact_path:
            raise ManifestError(
                f"artifacts[{index}] 缺少 artifact_id 或 path: {entry!r}"
            )
        if artifact_id in seen_artifact_ids:
            raise ManifestError(f"构建清单中 artifact_id 重复: {artifact_id}")
        seen_artifact_ids.add(artifact_id)

        inputs: List[BuildInput] = []
        for input_index, item in enumerate(entry.get("inputs", []) or []):
            if not isinstance(item, dict) or not item.get("path"):
                raise ManifestError(
                    f"{artifact_id}.inputs[{input_index}] 缺少 path"
                )
            inputs.append(
                BuildInput(
                    path=str(item["path"]).replace("\\", "/"),
                    role=str(item.get("role", "source")),
                    sha256=item.get("sha256"),
                    size=item.get("size"),
                )
            )

        links.append(
            BuildLink(
                artifact_id=str(artifact_id),
                path=str(artifact_path).replace("\\", "/"),
                kind=str(entry.get("kind", "unknown")),
                build_step=str(entry.get("build_step", "")),
                sha256=entry.get("sha256"),
                size=entry.get("size"),
                build_command=entry.get("build_command"),
                inputs=inputs,
                manifest_ref=manifest_path.name,
            )
        )

    return raw, links


def manifest_base_dir(manifest_path: str | Path) -> Path:
    return Path(manifest_path).resolve().parent


def to_posix_rel(path: Path, root: Path) -> str:
    """把绝对路径转换为相对 root 的 POSIX 风格路径；无法相对时返回绝对 POSIX。"""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()
