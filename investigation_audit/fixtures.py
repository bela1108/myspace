# -*- coding: utf-8 -*-
"""Build the offline investigation demo workspace.

Generates a fresh ephemeral Ed25519 test key and three case directories:

* ``case_01_consistent_pair`` -- two carrier variants of the SAME signed proof
  (different indentation, key order, ASCII escaping and different
  ``unsigned`` fields);
* ``case_02_approval_changed`` -- a genuine approval proof plus a copy in
  which only the protected ``approval.status`` leaf changed while the original
  ``signatures`` block was carried over;
* ``case_03_materials_incomplete`` -- two carrier variants of a proof that
  declares three supporting materials but whose bundle delivers only two.

Key generation is random per run ("temporary test keys"); all evidence
content is fixed and clearly labelled as test material.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, List

from signedjson.key import (
    encode_signing_key_base64,
    encode_verify_key_base64,
    generate_signing_key,
    get_verify_key,
)
from signedjson.sign import sign_json

from investigation_audit.core import sha256_hex

TASK_ID = "ds20261203-myspace-py130-066"
ENTITY = "evidence-issuer"
KEY_VERSION = "temp-test-066"

# Deliberately fake "hidden" value. The audit report must only reference this
# field by JSON path and digest; tests assert the literal never appears in
# report outputs.
SEALED_VALUE = "SEALED-TEMP-TEST-9f3a2c7e4b"

UNSIGNED_STAGE_1: Dict[str, Any] = {
    "stage": "preservation_stage_1",
    "stage_name": "环节一·原始归档导出",
    "copied_at": "2026-12-04T09:40:00+08:00",
    "operator": "archive-bot",
    "carrier_note": "按导出工具默认 2 空格缩进、原始 UTF-8 写出",
}

UNSIGNED_STAGE_2: Dict[str, Any] = {
    "stage": "preservation_stage_2",
    "stage_name": "环节二·调查复核抄录",
    "copied_at": "2026-12-04T10:05:00+08:00",
    "operator": "review-clerk",
    "transcription_note": "复核工具按 4 空格缩进、键名字典序与 ASCII 转义重排",
    "extra_carrier_tag": "re-transcribed",
}

MATERIAL_CONTENTS: Dict[str, str] = {
    "MAT-001_handover_list.txt": (
        "保存环节交接清单（临时测试材料）\n"
        "任务: ds20261203-myspace-py130-066\n"
        "交接路径: 环节一原始归档 -> 环节二调查复核\n"
        "交接时间: 2026-12-04 09:40 +08:00\n"
        "交接内容: signed JSON 证明副本与 materials 材料目录\n"
        "说明: 本文件由离线一致性校对演示生成，不对应真实案件。\n"
    ),
    "MAT-002_copy_checksums.txt": (
        "副本校验记录（临时测试材料）\n"
        "记录对象: 两个保存环节导出的 signed JSON 副本\n"
        "校验方式: 先比较原始字节摘要，再按 signedjson 规范对象重算摘要\n"
        "结论占位: 载体差异不改变签名覆盖的规范对象（由校对工具实测）\n"
        "说明: 本文件由离线一致性校对演示生成，不对应真实案件。\n"
    ),
    "MAT-003_approval_trace.txt": (
        "批准流转记录（临时测试材料，本应随案送达）\n"
        "批准字段: approval.status\n"
        "流转: 拟稿 -> 值班负责人批准 -> 归档\n"
        "说明: 该材料在第三个场景中被声明但未进入接收 bundle，用于演示声明材料不全。\n"
    ),
}


def write_json_file(path: Path, obj: Dict[str, Any], *,
                    indent: int, ensure_ascii: bool,
                    sort_keys: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, ensure_ascii=ensure_ascii, indent=indent,
                   sort_keys=sort_keys) + "\n",
        encoding="utf-8",
    )


def material_declaration(material_id: str, file_name: str,
                         title: str) -> Dict[str, Any]:
    content = MATERIAL_CONTENTS[file_name].encode("utf-8")
    return {
        "material_id": material_id,
        "title": title,
        # Paths are relative to the materials bundle directory (manifest
        # "materials_dir"), matching how check_materials resolves them.
        "path": file_name,
        "sha256": sha256_hex(content),
        "bytes": len(content),
    }


def write_material_files(materials_dir: Path, file_names: List[str]) -> None:
    materials_dir.mkdir(parents=True, exist_ok=True)
    for file_name in file_names:
        (materials_dir / file_name).write_text(
            MATERIAL_CONTENTS[file_name], encoding="utf-8")


def build_payload(*, case_id: str, title: str, approval_status: str,
                  materials: List[Dict[str, Any]],
                  unsigned: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "proof_type": "approval_attestation",
        "schema_version": "1.0",
        "task_id": TASK_ID,
        "case_ref": "CASE-20261204-066",
        "case_id": case_id,
        "title": title,
        "issued_by": "调查组签发端（离线演示）",
        "issued_at": "2026-12-04T09:00:00+08:00",
        "approval": {
            "status": approval_status,
            "approver_id": "INV-LEAD-013",
            "approved_at": "2026-12-04T09:15:00+08:00",
            "decision_summary": "同意材料归档并提交离线一致性校对",
        },
        "materials": materials,
        "sealed": {
            "notice": "隐藏/敏感字段：报告仅记录路径与摘要，不复述原值",
            "internal_sealed_value": SEALED_VALUE,
        },
        "unsigned": copy.deepcopy(unsigned),
    }


def write_manifest(case_dir: Path, manifest: Dict[str, Any]) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "case.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def build_key_files(keys_dir: Path) -> Tuple[Dict[str, Any], Any]:
    keys_dir.mkdir(parents=True, exist_ok=True)
    signing_key = generate_signing_key(KEY_VERSION)
    verify_key = get_verify_key(signing_key)
    signing_b64 = encode_signing_key_base64(signing_key)
    verify_b64 = encode_verify_key_base64(verify_key)
    fingerprint = sha256_hex(bytes(verify_key))

    (keys_dir / ("verify_key.ed25519-%s.b64" % KEY_VERSION)).write_text(
        verify_b64 + "\n", encoding="utf-8")
    signing_path = keys_dir / ("signing_key.ed25519-%s.b64" % KEY_VERSION)
    signing_path.write_text(signing_b64 + "\n", encoding="utf-8")
    os.chmod(signing_path, 0o600)

    meta = {
        "task_id": TASK_ID,
        "entity": ENTITY,
        "alg": "ed25519",
        "version": KEY_VERSION,
        "key_id": "ed25519:%s" % KEY_VERSION,
        "verify_key_b64": verify_b64,
        "signing_key_b64": signing_b64,
        "public_fingerprint_sha256": fingerprint,
        "key_note": (
            "临时测试密钥（ephemeral test key），由 fixtures 每次重建时随机生成；"
            "仅用于本次离线一致性演示，不得用于任何真实材料。"
        ),
    }
    meta_path = keys_dir / "key_meta.json"
    meta_path.write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(meta_path, 0o600)
    (keys_dir / "README.md").write_text(
        "# 临时测试密钥目录\n\n"
        "- `key_meta.json`：本演示使用的 Ed25519 临时密钥元数据（含公钥与测试私钥，权限 600）。\n"
        "- `verify_key.ed25519-%s.b64`：公钥（unpadded base64，原始 32 字节），离线验签信任锚。\n"
        "- `signing_key.ed25519-%s.b64`：测试私钥，仅用于生成演示证明。\n\n"
        "这些密钥每次运行 `python -m investigation_audit demo --rebuild` 都会重新生成，\n"
        "不对应任何真实身份或生产系统。\n" % (KEY_VERSION, KEY_VERSION),
        encoding="utf-8")
    return meta, signing_key


def build_case_consistent_pair(root: Path, signing_key: Any) -> Path:
    case_dir = root / "cases" / "case_01_consistent_pair"
    materials_dir = case_dir / "materials"
    write_material_files(materials_dir, [
        "MAT-001_handover_list.txt", "MAT-002_copy_checksums.txt"])
    materials = [
        material_declaration("MAT-001", "MAT-001_handover_list.txt", "保存环节交接清单"),
        material_declaration("MAT-002", "MAT-002_copy_checksums.txt", "副本校验记录"),
    ]
    payload = build_payload(
        case_id="case_01_consistent_pair",
        title="两份相同证明：两个保存环节的不同载体副本",
        approval_status="approved",
        materials=materials,
        unsigned=UNSIGNED_STAGE_1,
    )
    signed = sign_json(payload, ENTITY, signing_key)

    write_json_file(case_dir / "stage_1_archive.json", signed,
                    indent=2, ensure_ascii=False)
    stage_two = copy.deepcopy(signed)
    stage_two["unsigned"] = copy.deepcopy(UNSIGNED_STAGE_2)
    write_json_file(case_dir / "stage_2_review.json", stage_two,
                    indent=4, ensure_ascii=True, sort_keys=True)

    write_manifest(case_dir, {
        "case_id": "case_01_consistent_pair",
        "title": "两份相同证明（载体/unsigned 差异）",
        "copies": ["stage_1_archive.json", "stage_2_review.json"],
        "entity": ENTITY,
        "trust": {"key_meta": "../../keys/key_meta.json"},
        "materials_dir": "materials",
        "redact_patterns": [r"(?i)(sealed|secret|hidden|private|token|password|credential)"],
        "expected_verdict": "VERDICT_SAME_PROOF_CONSISTENT",
    })
    return case_dir


def build_case_approval_changed(root: Path, signing_key: Any) -> Path:
    case_dir = root / "cases" / "case_02_approval_changed"
    materials_dir = case_dir / "materials"
    write_material_files(materials_dir, [
        "MAT-001_handover_list.txt", "MAT-002_copy_checksums.txt"])
    materials = [
        material_declaration("MAT-001", "MAT-001_handover_list.txt", "保存环节交接清单"),
        material_declaration("MAT-002", "MAT-002_copy_checksums.txt", "副本校验记录"),
    ]
    payload = build_payload(
        case_id="case_02_approval_changed",
        title="仅批准字段被改的材料（原签名被沿用）",
        approval_status="approved",
        materials=materials,
        unsigned=UNSIGNED_STAGE_1,
    )
    genuine = sign_json(payload, ENTITY, signing_key)
    write_json_file(case_dir / "genuine_approval.json", genuine,
                    indent=2, ensure_ascii=False)

    modified = copy.deepcopy(genuine)
    modified["approval"]["status"] = "rejected"
    write_json_file(case_dir / "approval_modified.json", modified,
                    indent=2, ensure_ascii=False)

    write_manifest(case_dir, {
        "case_id": "case_02_approval_changed",
        "title": "批准字段篡改对照（签名不可沿用）",
        "copies": ["genuine_approval.json", "approval_modified.json"],
        "entity": ENTITY,
        "trust": {"key_meta": "../../keys/key_meta.json"},
        "materials_dir": "materials",
        "redact_patterns": [r"(?i)(sealed|secret|hidden|private|token|password|credential)"],
        "expected_verdict": (
            "VERDICT_CANONICAL_DIVERGENCE_SIGNATURE_NOT_REUSABLE"),
    })
    return case_dir


def build_case_materials_incomplete(root: Path, signing_key: Any) -> Path:
    case_dir = root / "cases" / "case_03_materials_incomplete"
    materials_dir = case_dir / "materials"
    # MAT-003 is declared (with a real digest of its content) but never
    # placed into the received bundle, simulating loss during preservation.
    write_material_files(materials_dir, [
        "MAT-001_handover_list.txt", "MAT-002_copy_checksums.txt"])
    materials = [
        material_declaration("MAT-001", "MAT-001_handover_list.txt", "保存环节交接清单"),
        material_declaration("MAT-002", "MAT-002_copy_checksums.txt", "副本校验记录"),
        material_declaration("MAT-003", "MAT-003_approval_trace.txt", "批准流转记录"),
    ]
    payload = build_payload(
        case_id="case_03_materials_incomplete",
        title="声明材料不全：两副本同源但 MAT-003 缺失",
        approval_status="approved",
        materials=materials,
        unsigned=UNSIGNED_STAGE_1,
    )
    signed = sign_json(payload, ENTITY, signing_key)
    write_json_file(case_dir / "stage_1_archive.json", signed,
                    indent=2, ensure_ascii=False)
    stage_two = copy.deepcopy(signed)
    stage_two["unsigned"] = copy.deepcopy(UNSIGNED_STAGE_2)
    write_json_file(case_dir / "stage_2_review.json", stage_two,
                    indent=4, ensure_ascii=True, sort_keys=True)

    write_manifest(case_dir, {
        "case_id": "case_03_materials_incomplete",
        "title": "声明材料不全（MAT-003 未送达）",
        "copies": ["stage_1_archive.json", "stage_2_review.json"],
        "entity": ENTITY,
        "trust": {"key_meta": "../../keys/key_meta.json"},
        "materials_dir": "materials",
        "redact_patterns": [r"(?i)(sealed|secret|hidden|private|token|password|credential)"],
        "expected_verdict": "VERDICT_DECLARED_MATERIALS_INCOMPLETE",
    })
    return case_dir


def write_workspace_readme(root: Path, key_meta: Dict[str, Any]) -> None:
    content = (
        "# 离线 Signed JSON 一致性校对工作区\n\n"
        "任务 `%s` 的演示证据与校对产物，全部由 `investigation_audit` 生成，\n"
        "使用一次性临时 Ed25519 测试密钥（公钥指纹 `sha256:%s…`）。\n\n"
        "## 目录结构\n\n"
        "- `keys/`：临时测试密钥元数据与公钥/私钥（仅演示用）。\n"
        "- `cases/case_01_consistent_pair/`：两份相同证明的两个载体副本。\n"
        "- `cases/case_02_approval_changed/`：原件与仅改 `approval.status` 的材料。\n"
        "- `cases/case_03_materials_incomplete/`：声明 3 份材料但 bundle 仅 2 份。\n"
        "- `reports/consistency_report.md`：中文校对报告（脱敏，不复述隐藏字段）。\n"
        "- `reports/audit_result.json`：结构化校对结果。\n\n"
        "## 一键复现\n\n"
        "```bash\n"
        ".venv/bin/python -m investigation_audit demo --rebuild\n"
        "```\n\n"
        "只校对已有产物：\n\n"
        "```bash\n"
        ".venv/bin/python -m investigation_audit audit-all --root audit_work\n"
        "```\n"
    ) % (TASK_ID, key_meta["public_fingerprint_sha256"][:16])
    (root / "README.md").write_text(content, encoding="utf-8")


def build_demo_workspace(root: Path | str = "audit_work") -> Dict[str, Any]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    key_meta, signing_key = build_key_files(root / "keys")
    case_dirs = [
        build_case_consistent_pair(root, signing_key),
        build_case_approval_changed(root, signing_key),
        build_case_materials_incomplete(root, signing_key),
    ]
    (root / "reports").mkdir(parents=True, exist_ok=True)
    write_workspace_readme(root, key_meta)
    return {"root": str(root), "key_meta": key_meta,
            "case_dirs": [str(path) for path in case_dirs]}
