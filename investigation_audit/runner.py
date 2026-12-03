# -*- coding: utf-8 -*-
"""Manifest-driven auditing and report writing for a demo workspace."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from signedjson.key import decode_verify_key_base64

from investigation_audit.core import (
    DEFAULT_REDACT_PATTERNS,
    audit_pair,
    build_bundle,
    render_markdown_report,
)

TASK_ID = "ds20261203-myspace-py130-066"


def load_key_meta(key_meta_path: Path) -> Tuple[Dict[str, Any], Any]:
    meta = json.loads(Path(key_meta_path).read_text(encoding="utf-8"))
    verify_key = decode_verify_key_base64(
        meta["alg"], meta["version"], str(meta["verify_key_b64"]).strip())
    return meta, verify_key


def audit_root(root: Path | str = "audit_work") -> Dict[str, Any]:
    root = Path(root)
    default_key_meta = root / "keys" / "key_meta.json"
    default_meta, default_verify_key = load_key_meta(default_key_meta)
    trust = {
        "entity": default_meta["entity"],
        "key_id": default_meta["key_id"],
        "public_fingerprint_sha256": default_meta["public_fingerprint_sha256"],
        "key_note": default_meta.get("key_note", "临时测试密钥，仅用于离线演示"),
        "key_meta_path": str(default_key_meta),
    }

    cases: List[Dict[str, Any]] = []
    for manifest_path in sorted((root / "cases").glob("*/case.json")):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        case_dir = manifest_path.parent
        copy_names = manifest["copies"]
        if len(copy_names) != 2:
            raise ValueError(
                "%s: expected exactly two copies, got %d"
                % (manifest_path, len(copy_names)))
        path_a = case_dir / copy_names[0]
        path_b = case_dir / copy_names[1]

        key_meta_ref = manifest.get("trust", {}).get("key_meta")
        if key_meta_ref:
            key_meta_path = (case_dir / key_meta_ref)
            _meta, verify_key = load_key_meta(key_meta_path)
        else:
            verify_key = default_verify_key

        materials_dir = None
        if manifest.get("materials_dir"):
            materials_dir = case_dir / manifest["materials_dir"]

        case_result = audit_pair(
            case_id=manifest["case_id"],
            title=manifest.get("title", manifest["case_id"]),
            path_a=path_a,
            path_b=path_b,
            entity=manifest["entity"],
            verify_key=verify_key,
            materials_dir=materials_dir,
            redact_patterns=manifest.get("redact_patterns", DEFAULT_REDACT_PATTERNS),
            expected_verdict=manifest.get("expected_verdict"),
        )
        cases.append(case_result)

    return build_bundle(cases, trust, task_id=TASK_ID)


def write_reports(root: Path | str, bundle: Dict[str, Any]
                  ) -> Tuple[Path, Path]:
    reports_dir = Path(root) / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / "audit_result.json"
    markdown_path = reports_dir / "consistency_report.md"
    json_path.write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    markdown_path.write_text(render_markdown_report(bundle), encoding="utf-8")
    return json_path, markdown_path


def expectation_failures(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"case_id": case["case_id"],
         "expected": case.get("expected_verdict"),
         "actual": case["verdict"]["code"]}
        for case in bundle["cases"]
        if case.get("expected_verdict") and not case["expectation_met"]
    ]
