"""案件存储：建案、持久化 case.json、追加日志与补录材料登记。

case_store 目录布局：

    case_store/<case_id>/
        case.json                 # 完整案件记录（仅摘要/哈希/元数据）
        journal.jsonl             # 追加式事件日志
        baselines/case-baseline.json
        reports/                  # 每次重审的 JSON/Markdown 报告与 latest 指针
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from . import CASE_SCHEMA
from .fingerprints import sha256_file
from .fingerprints import utc_now
from .ingest import load_baseline_discoveries
from .ingest import occurrence_from_discovery
from .ingest import write_case_baseline
from .manifest import load_manifest
from .models import CaseRecord
from .models import FilePin
from .models import HistoricalLead
from .models import Occurrence
from .models import ROLE_ARTIFACT
from .models import ROLE_SOURCE
from .models import ROLE_UNKNOWN
from .models import Supplement


CASE_FILE = "case.json"
JOURNAL_FILE = "journal.jsonl"
BASELINE_DIR = "baselines"
REPORT_DIR = "reports"
CASE_BASELINE_NAME = "case-baseline.json"


class CaseStoreError(RuntimeError):
    pass


def case_dir(case_store_root: str | Path, case_id: str) -> Path:
    return Path(case_store_root) / case_id


def case_json_path(case_dir_path: str | Path) -> Path:
    return Path(case_dir_path) / CASE_FILE


def reports_dir(case_dir_path: str | Path) -> Path:
    return Path(case_dir_path) / REPORT_DIR


def ensure_case_layout(case_dir_path: str | Path) -> Path:
    directory = Path(case_dir_path)
    (directory / BASELINE_DIR).mkdir(parents=True, exist_ok=True)
    (directory / REPORT_DIR).mkdir(parents=True, exist_ok=True)
    return directory


def load_case(case_dir_path: str | Path) -> CaseRecord:
    path = case_json_path(case_dir_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CaseStoreError(f"案件记录不存在: {path}") from exc
    except json.JSONDecodeError as exc:
        raise CaseStoreError(f"案件记录不是合法 JSON: {path}: {exc}") from exc
    return CaseRecord.from_dict(data)


def save_case(case_dir_path: str | Path, case: CaseRecord) -> None:
    directory = ensure_case_layout(case_dir_path)
    case.updated_at = utc_now()
    target = directory / CASE_FILE
    temporary = directory / (CASE_FILE + ".tmp")
    temporary.write_text(
        json.dumps(case.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, target)


def append_journal(case_dir_path: str | Path, event: Dict[str, Any]) -> None:
    directory = ensure_case_layout(case_dir_path)
    event = {"ts": utc_now(), **event}
    with (directory / JOURNAL_FILE).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")


def load_leads(lead_paths: List[str | Path]) -> List[HistoricalLead]:
    leads: List[HistoricalLead] = []
    for lead_path in lead_paths:
        data = json.loads(Path(lead_path).read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else [data]
        for item in items:
            leads.append(HistoricalLead(**item))
    return leads


def _build_pins(root: Path, paths: List[str]) -> Dict[str, FilePin]:
    pins: Dict[str, FilePin] = {}
    captured = utc_now()
    for relative in sorted(set(paths)):
        if not relative:
            continue
        file_path = root / relative
        if file_path.is_file():
            pins[relative] = FilePin(
                path=relative,
                sha256=sha256_file(file_path),
                size=file_path.stat().st_size,
                captured_at=captured,
            )
    return pins


def _resolve_role(path: str, links, input_to_links) -> tuple[str, Optional[str], Optional[str]]:
    """返回 (role, artifact_id, artifact_kind)。"""
    for link in links:
        if link.path == path:
            return ROLE_ARTIFACT, link.artifact_id, link.kind
    if path in input_to_links:
        return ROLE_SOURCE, None, None
    normalized = path.replace("\\", "/")
    if "/generated/" in normalized or normalized.startswith("generated/"):
        # 路径落在生成目录但清单未登记：按工件侧处理并留给分级产生缺口。
        return ROLE_ARTIFACT, None, "generated_unlisted"
    return ROLE_UNKNOWN, None, None


def build_case(
    *,
    case_id: str,
    root: str | Path,
    manifest_path: str | Path,
    baseline_paths: List[str | Path],
    lead_paths: Optional[List[str | Path]] = None,
    title: Optional[str] = None,
    case_store_root: Optional[str | Path] = None,
) -> CaseRecord:
    """从调用方清单 + detect-secrets baseline + 历史线索建立案件记录。"""
    root_path = Path(root).resolve()
    manifest_file = Path(manifest_path)
    if not manifest_file.is_absolute():
        manifest_file = root_path / manifest_file
    manifest_raw, links = load_manifest(manifest_file)

    lead_files = [Path(p) for p in (lead_paths or [])]
    lead_files = [
        p if p.is_absolute() else root_path / p for p in lead_files
    ]
    leads = load_leads(lead_files) if lead_files else []

    # 收集清单涉及的全部路径，用于哈希留痕。
    manifest_paths: List[str] = []
    for link in links:
        manifest_paths.append(link.path)
        manifest_paths.extend(item.path for item in link.inputs)

    input_to_links: Dict[str, List[Any]] = {}
    for link in links:
        for item in link.inputs:
            input_to_links.setdefault(item.path, []).append(link)

    # 读取 baseline 发现对象并转换为安全的 Occurrence（去重）。
    occurrences: List[Occurrence] = []
    seen_keys: set[tuple[str, str, str]] = set()
    baseline_refs: List[str] = []
    occurrence_paths: List[str] = []
    for baseline_arg in baseline_paths:
        baseline_file = Path(baseline_arg)
        if not baseline_file.is_absolute():
            baseline_file = root_path / baseline_file
        baseline_refs.append(
            str(baseline_file.relative_to(root_path))
            if baseline_file.is_relative_to(root_path)
            else str(baseline_file)
        )
        for result_path, secret in load_baseline_discoveries(baseline_file):
            path = result_path.replace("\\", "/")
            key = (path, secret.type, secret.secret_hash)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            occurrence_paths.append(path)
            pin = None  # pin 在统一收集后回填
            occurrence = occurrence_from_discovery(
                path, secret, origin=f"baseline:{Path(baseline_refs[-1]).name}", pin=pin
            )
            role, artifact_id, artifact_kind = _resolve_role(
                path, links, input_to_links
            )
            occurrence.role = role
            occurrence.artifact_id = artifact_id
            occurrence.artifact_kind = artifact_kind
            occurrences.append(occurrence)

    pins = _build_pins(root_path, manifest_paths + occurrence_paths)
    for occurrence in occurrences:
        pin = pins.get(occurrence.path)
        if pin is not None:
            occurrence.pin_sha256 = pin.sha256
            occurrence.pin_size = pin.size

    store_root = Path(case_store_root) if case_store_root else root_path / "case_store"
    directory = ensure_case_layout(case_dir(store_root, case_id))

    now = utc_now()
    case = CaseRecord(
        case_id=case_id,
        title=title or f"来源溯源案件 {case_id}",
        schema_version=CASE_SCHEMA,
        created_at=now,
        updated_at=now,
        workspace_root=str(root_path),
        manifest_path=str(
            manifest_file.relative_to(root_path)
            if manifest_file.is_relative_to(root_path)
            else manifest_file
        ),
        manifest_id=manifest_raw.get("manifest_id"),
        baseline_refs=baseline_refs,
        lead_refs=[Path(p).name for p in lead_files],
        pins=pins,
        links=links,
        leads=leads,
        occurrences=occurrences,
    )

    save_case(directory, case)
    write_case_baseline(case, directory / BASELINE_DIR / CASE_BASELINE_NAME)
    append_journal(
        directory,
        {
            "event": "case_created",
            "case_id": case_id,
            "manifest_id": case.manifest_id,
            "occurrences": len(occurrences),
            "links": len(links),
            "leads": len(leads),
            "pins": len(pins),
        },
    )
    return case


def add_supplement(
    case_dir_path: str | Path,
    *,
    target_type: str,
    target_id: str,
    kind: str,
    title: str,
    material_path: str,
    provided_by: str,
    note: str = "",
    attests_chain: bool = False,
    sha256_override: Optional[str] = None,
    root_override: Optional[str | Path] = None,
) -> Supplement:
    """登记一份补录可追溯材料。

    材料文件存在时计算 SHA-256 并钉住；若调用方只提供外部材料引用，
    必须显式给出 sha256_override。记录中不保存材料内容。
    """
    directory = Path(case_dir_path)
    case = load_case(directory)
    root_path = Path(root_override or case.workspace_root)
    material = Path(material_path)
    if not material.is_absolute():
        material = root_path / material

    if material.is_file():
        digest = sha256_file(material)
        size: Optional[int] = material.stat().st_size
        try:
            stored_path = material.resolve().relative_to(root_path.resolve()).as_posix()
        except ValueError:
            stored_path = material.resolve().as_posix()
    elif sha256_override:
        digest = sha256_override
        size = None
        stored_path = material_path
    else:
        raise CaseStoreError(
            f"补录材料不存在且未提供 sha256 摘要: {material}"
        )

    now = utc_now()
    supplement = Supplement(
        supplement_id=f"SUP-{len(case.supplements) + 1:03d}-{abs(hash((target_id, material_path, now))) % 10**6:06d}",
        target_type=target_type,
        target_id=target_id,
        kind=kind,
        title=title,
        material_path=stored_path,
        sha256=digest,
        size=size,
        provided_by=provided_by,
        provided_at=now,
        note=note,
        attests_chain=attests_chain,
        created_at=now,
        material_present=material.is_file(),
        digest_matches=True if material.is_file() else None,
    )
    case.supplements.append(supplement)
    save_case(directory, case)
    append_journal(
        directory,
        {
            "event": "supplement_added",
            "supplement_id": supplement.supplement_id,
            "target_type": target_type,
            "target_id": target_id,
            "material_path": supplement.material_path,
            "sha256": supplement.sha256,
            "attests_chain": attests_chain,
            "provided_by": provided_by,
        },
    )
    return supplement


def reset_case_store(case_store_root: str | Path, case_id: str) -> Path:
    """删除并重建某个案件目录（演示/测试用，保证可重复运行）。"""
    directory = case_dir(case_store_root, case_id)
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True, exist_ok=True)
    return directory
