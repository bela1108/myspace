"""detect-secrets 发现对象与 baseline 读写的适配层。

本模块是本包与 detect-secrets 的唯一接触面：

* 扫描时使用 SecretsCollection.scan_file，得到真正的 PotentialSecret 发现对象；
* baseline 读取使用 detect_secrets.core.baseline.load_from_file / load，
  经 PotentialSecret.load_secret_from_dict 重建发现对象；
* baseline 写入使用 detect_secrets.core.baseline.save_to_file；
* 从发现对象提取记录时只取 PotentialSecret.json() 的摘要字段，
  绝不读取或持久化 secret_value 明文。
"""

from __future__ import annotations

from pathlib import Path
from typing import List
from typing import Tuple

from detect_secrets.core import baseline as ds_baseline
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.settings import default_settings

from .fingerprints import occurrence_id
from .models import FilePin
from .models import Occurrence


def scan_file_discoveries(root: str | Path,
                          relative_path: str) -> List[PotentialSecret]:
    """用全部内置检测器扫描 root 下的单个文件，返回 PotentialSecret 列表。

    每次调用都在 default_settings() 上下文中进行，确保默认插件全部启用
    （detect-secrets 的全新 Settings 默认插件配置为空）。
    """
    collection = SecretsCollection(root=str(root))
    with default_settings():
        collection.scan_file(relative_path)
    discoveries: List[PotentialSecret] = []
    for _filename, secret in collection:
        discoveries.append(secret)
    return discoveries


def scan_paths_to_baseline(root: str | Path,
                           relative_paths: List[str],
                           baseline_path: str | Path) -> SecretsCollection:
    """扫描一批相对 root 的文件，并把结果写成标准 detect-secrets baseline。

    写入前把每个 PotentialSecret.filename 归一化为相对路径，保证 baseline
    可在不同检出目录间人工核对、不携带绝对路径。
    """
    root_path = Path(root)
    collection = SecretsCollection(root=str(root_path))
    with default_settings():
        for relative_path in relative_paths:
            collection.scan_file(relative_path)
        for filename, secrets in collection.data.items():
            for secret in secrets:
                secret.filename = filename
        ds_baseline.save_to_file(collection, str(baseline_path))
    return collection


def load_baseline_discoveries(
    baseline_path: str | Path,
) -> List[Tuple[str, PotentialSecret]]:
    """读取 detect-secrets baseline，重建发现对象。

    返回 (baseline 结果键路径, PotentialSecret) 列表。结果键是 baseline
    中 results 下的文件名（通常为相对路径），以它作为案件中的来源路径。
    """
    baseline_path = Path(baseline_path)
    raw_baseline = ds_baseline.load_from_file(str(baseline_path))
    collection = ds_baseline.load(raw_baseline, filename=str(baseline_path))
    return [(filename, secret) for filename, secret in collection]


def verify_baseline_file(baseline_path: str | Path) -> int:
    """重新解析一个 baseline 文件并返回其中发现对象总数（用于自检）。"""
    return len(load_baseline_discoveries(baseline_path))


def occurrence_from_discovery(path: str,
                              secret: PotentialSecret,
                              origin: str,
                              pin: FilePin | None) -> Occurrence:
    """把 PotentialSecret 安全转换为案件 Occurrence（只取摘要字段）。"""
    data = secret.json()
    hashed_secret = str(data["hashed_secret"])
    detector_type = str(data["type"])
    line_number = data.get("line_number")
    return Occurrence(
        occurrence_id=occurrence_id(
            detector_type,
            path,
            hashed_secret,
            int(line_number) if line_number else None,
        ),
        detector_type=detector_type,
        hashed_secret=hashed_secret,
        path=path,
        line_number=int(line_number) if line_number else None,
        origin=origin,
        pin_sha256=pin.sha256 if pin is not None else None,
        pin_size=pin.size if pin is not None else None,
    )


def write_case_baseline(case, baseline_path: str | Path) -> None:
    """把案件中的全部 Occurrence 重建为 PotentialSecret 并写出标准 baseline。

    这一步演示“发现对象 + baseline 写入”的闭环：案件记录本身不含明文，
    重建出的 PotentialSecret 只携带 hashed_secret（与 baseline 格式一致）。
    """
    collection = SecretsCollection()
    for occurrence in case.occurrences:
        secret = PotentialSecret(
            type=occurrence.detector_type,
            filename=occurrence.path,
            secret="",
            line_number=occurrence.line_number or 0,
        )
        secret.secret_hash = occurrence.hashed_secret
        secret.secret_value = None
        collection.data[occurrence.path].add(secret)

    with default_settings():
        ds_baseline.save_to_file(collection, str(baseline_path))
