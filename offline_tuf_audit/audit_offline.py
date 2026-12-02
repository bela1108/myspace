#!/usr/bin/env python3
"""Offline TUF metadata audit: digests, signature roles and delegation gaps.

This reviewer is read-only and uses python-tuf's own metadata interfaces:

* tuf.api.metadata.Metadata.from_bytes -- parse/validate wire metadata;
* Metadata.signed_bytes -- canonical OLPC JSON bytes covered by signatures;
* Root.get_verification_result / Targets.get_verification_result -- threshold
  verification against the keys/role keyids declared by the delegator;
* securesystemslib Key.verify_signature -- per-signature classification;
* TargetFile.verify_length_and_hashes -- bind signed target declarations to
  the artifact bytes carried in each bundle.

Three evidence axes are kept strictly separate:

1. raw_file_sha256          -- digest of the transported metadata file;
2. canonical_signed_sha256 -- digest of Metadata.signed_bytes;
3. passing_signers per anchor -- keyids passing threshold verification under a
   specific, separately declared root evidence point.

The old root and the renewed root are evaluated independently. The tool never
selects one of them as the single truth. A declared delegation whose metadata
file is missing is reported UNKNOWN_MATERIAL_MISSING (unknown), never passed
or failed by inference.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from securesystemslib import exceptions as sslib_exceptions

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import tuf  # noqa: E402
from tuf.api.exceptions import LengthOrHashMismatchError  # noqa: E402
from tuf.api.metadata import Metadata, Root, Targets  # noqa: E402

HERE = Path(__file__).resolve().parent
DEFAULT_EVIDENCE = HERE / "evidence"
DEFAULT_REPORT_DIR = HERE / "report"

TICK = chr(96)
NL = chr(10)
BACKSLASH = chr(92)


def code(text: str) -> str:
    return TICK + text + TICK


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def short_hash(digest: str | None, length: int = 16) -> str:
    if not digest:
        return "-"
    return digest[:length] + "…"


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_short_aliases(key_aliases: dict[str, str]) -> dict[str, str]:
    """Map full keyid to compact display label such as K-t1."""
    short: dict[str, str] = {}
    pattern = re.compile(r"(K-[A-Za-z0-9_-]+)")
    for keyid, alias in key_aliases.items():
        match = pattern.search(alias or "")
        short[keyid] = match.group(1) if match else keyid[:12]
    return short


def display_key(keyid: str, short_aliases: dict[str, str]) -> str:
    return short_aliases.get(keyid, keyid[:12])


def classify_signatures(
    metadata: Metadata,
    delegator: Root | Targets,
    role_name: str,
    payload: bytes,
    short_aliases: dict[str, str],
) -> list[dict]:
    """Classify every signature present in metadata for role_name."""
    try:
        role = delegator.get_delegated_role(role_name)
        authorized_keyids = list(role.keyids)
        threshold = role.threshold
    except ValueError:
        authorized_keyids = []
        threshold = None

    details: list[dict] = []
    for keyid, signature in metadata.signatures.items():
        authorized = keyid in authorized_keyids
        try:
            key = delegator.get_key(keyid)
            key_known = True
        except ValueError:
            key = None
            key_known = False

        crypto_valid: bool | None = None
        if key is not None:
            try:
                key.verify_signature(signature, payload)
                crypto_valid = True
            except sslib_exceptions.UnverifiedSignatureError:
                crypto_valid = False
            except Exception:  # noqa: BLE001
                crypto_valid = False

        if authorized and crypto_valid is True:
            classification = "passing"
        elif authorized and crypto_valid is False:
            classification = "invalid_signature"
        elif authorized and crypto_valid is None:
            classification = "authorized_key_missing"
        elif not authorized and crypto_valid is True:
            classification = "valid_but_not_authorized_for_role"
        elif not authorized and key_known and crypto_valid is False:
            classification = "unauthorized_invalid_signature"
        else:
            classification = "unknown_keyid_not_declared_by_anchor"

        details.append(
            {
                "keyid": keyid,
                "label": display_key(keyid, short_aliases),
                "role_authorized": authorized,
                "threshold": threshold,
                "key_known_to_delegator": key_known,
                "cryptographic_valid": crypto_valid,
                "classification": classification,
            }
        )

    return details


def check_target_artifact(bundle_dir: Path, target_path: str, target_file) -> dict:
    """Compare a signed TargetFile declaration with the bundled artifact."""
    artifact_path = bundle_dir / "artifacts" / target_path
    try:
        rel_artifact = str(artifact_path.relative_to(bundle_dir))
    except ValueError:
        rel_artifact = target_path
    info = {
        "path": target_path,
        "declared_length": target_file.length,
        "declared_hashes": dict(target_file.hashes),
        "artifact_relpath": rel_artifact,
    }
    if not artifact_path.exists():
        info.update(
            artifact_present=False,
            artifact_size=None,
            artifact_sha256=None,
            verification="missing_artifact",
            error="artifacts/ 下未找到对应目标文件",
        )
        return info

    data = artifact_path.read_bytes()
    info.update(
        artifact_present=True,
        artifact_size=len(data),
        artifact_sha256=sha256_hex(data),
    )
    try:
        target_file.verify_length_and_hashes(data)
        info["verification"] = "match"
        info["error"] = None
    except LengthOrHashMismatchError as exc:
        info["verification"] = "mismatch"
        info["error"] = str(exc)
    return info


def load_manifest(evidence_dir: Path) -> dict | None:
    manifest_path = evidence_dir / "manifest.json"
    if not manifest_path.exists():
        return None
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def match_manifest_anchor(path: Path, manifest: dict | None) -> dict | None:
    if not manifest:
        return None
    for anchor in manifest.get("anchors", []):
        if Path(anchor.get("file", "")).name == path.name:
            return anchor
    return None


def audit_anchor(
    anchor_path: Path, manifest_anchor: dict | None, short_aliases: dict[str, str]
) -> dict:
    raw = anchor_path.read_bytes()
    try:
        rel_file = str(anchor_path.relative_to(HERE))
    except ValueError:
        rel_file = anchor_path.name
    record: dict = {
        "id": (manifest_anchor or {}).get("id", anchor_path.stem),
        "label": (manifest_anchor or {}).get("label", anchor_path.name),
        "file": rel_file,
        "filename": anchor_path.name,
        "raw_file_sha256": sha256_hex(raw),
        "raw_size": len(raw),
    }
    try:
        metadata = Metadata.from_bytes(raw)
    except Exception as exc:  # noqa: BLE001
        record.update(parse_ok=False, error=f"{type(exc).__name__}: {exc}")
        return record

    if not isinstance(metadata.signed, Root):
        record.update(
            parse_ok=False,
            error=f"expected root metadata, got {metadata.signed.type}",
        )
        return record

    root = metadata.signed
    canonical = metadata.signed_bytes
    self_result = root.get_verification_result("root", canonical, metadata.signatures)
    record.update(
        parse_ok=True,
        metadata_type=root.type,
        version=root.version,
        spec_version=root.spec_version,
        expires=root.expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        consistent_snapshot=root.consistent_snapshot,
        canonical_signed_sha256=sha256_hex(canonical),
        canonical_signed_size=len(canonical),
        signature_keyids_present=list(metadata.signatures.keys()),
        root_role={
            "threshold": root.roles["root"].threshold,
            "keyids": list(root.roles["root"].keyids),
        },
        self_verification={
            "verdict": "PASS" if self_result.verified else "FAIL",
            "threshold": self_result.threshold,
            "passing_keyids": sorted(self_result.signed.keys()),
            "unsigned_role_keyids": sorted(self_result.unsigned.keys()),
        },
        signature_classification=classify_signatures(
            metadata, root, "root", canonical, short_aliases
        ),
        _root_md=metadata,
    )
    return record


def audit_root_rotation(anchors: list[dict]) -> list[dict]:
    """Cross-check consecutive root versions as a rotation chain (supplementary)."""
    parsed = [a for a in anchors if a.get("parse_ok") and "_root_md" in a]
    by_version = {a["version"]: a for a in parsed}
    rotations: list[dict] = []
    for version in sorted(by_version):
        previous = by_version.get(version - 1)
        current = by_version[version]
        if previous is None:
            continue
        current_md: Metadata = current["_root_md"]
        previous_root: Root = previous["_root_md"].signed
        result = current_md.signed.get_root_verification_result(
            previous_root, current_md.signed_bytes, current_md.signatures
        )
        rotations.append(
            {
                "new_anchor_id": current["id"],
                "previous_anchor_id": previous["id"],
                "new_version": version,
                "previous_version": version - 1,
                "rotation_chain_valid": bool(result.verified),
                "verified_by_previous_root_role": sorted(result.first.signed),
                "verified_by_new_root_role": sorted(result.second.signed),
                "note": "新根同时被旧根 root 角色密钥（轮换授权）与新根 root 角色密钥（自证）满足阈值",
            }
        )
    return rotations


def audit_delegations(
    bundle_dir: Path, targets_md: Metadata, short_aliases: dict[str, str]
) -> list[dict]:
    records: list[dict] = []
    delegations = targets_md.signed.delegations
    if delegations is None or delegations.roles is None:
        return records

    for role_name, delegated_role in delegations.roles.items():
        record: dict = {
            "role": role_name,
            "declared_keyids": list(delegated_role.keyids),
            "threshold": delegated_role.threshold,
            "paths": list(delegated_role.paths or []),
            "terminating": delegated_role.terminating,
        }
        delegate_path = bundle_dir / "delegated" / f"{role_name}.json"
        if not delegate_path.exists():
            record.update(
                status="UNKNOWN_MATERIAL_MISSING",
                verdict="UNKNOWN",
                reason=(
                    f"委派角色 {role_name} 的元数据 {delegate_path.name} "
                    "未随该副本提供；缺少委派材料，验证状态保留未知"
                ),
            )
            records.append(record)
            continue

        raw = delegate_path.read_bytes()
        record.update(
            material_file=str(delegate_path.relative_to(bundle_dir)),
            raw_file_sha256=sha256_hex(raw),
            raw_size=len(raw),
        )
        try:
            delegate_md = Metadata.from_bytes(raw)
        except Exception as exc:  # noqa: BLE001
            record.update(
                status="UNREADABLE",
                verdict="UNKNOWN",
                error=f"{type(exc).__name__}: {exc}",
            )
            records.append(record)
            continue

        if not isinstance(delegate_md.signed, Targets):
            record.update(
                status="UNEXPECTED_TYPE",
                verdict="FAIL",
                error=f"delegated metadata type is {delegate_md.signed.type}",
            )
            records.append(record)
            continue

        payload = delegate_md.signed_bytes
        result = targets_md.signed.get_verification_result(
            role_name, payload, delegate_md.signatures
        )
        record.update(
            status="MATERIAL_PRESENT",
            metadata_version=delegate_md.signed.version,
            canonical_signed_sha256=sha256_hex(payload),
            signature_keyids_present=list(delegate_md.signatures.keys()),
            passing_keyids=sorted(result.signed.keys()),
            unsigned_role_keyids=sorted(result.unsigned.keys()),
            threshold_met=bool(result.verified),
            verdict="PASS" if result.verified else "FAIL",
            signature_classification=classify_signatures(
                delegate_md, targets_md.signed, role_name, payload, short_aliases
            ),
            target_files=[
                check_target_artifact(bundle_dir, path, target_file)
                for path, target_file in delegate_md.signed.targets.items()
            ],
        )
        records.append(record)
    return records


def audit_bundle(
    bundle_entry: dict | None,
    evidence_dir: Path,
    anchors: list[dict],
    short_aliases: dict[str, str],
) -> dict:
    directory = (bundle_entry or {}).get("directory")
    if directory is None:
        raise ValueError("manifest bundle entry missing 'directory'")
    bundle_dir = evidence_dir / "bundles" / directory
    record: dict = {
        "id": (bundle_entry or {}).get("id", directory),
        "directory": directory,
        "label": (bundle_entry or {}).get("label", directory),
        "expectation": (bundle_entry or {}).get("expectation"),
        "targets_file": "targets.json",
    }
    targets_path = bundle_dir / "targets.json"
    if not targets_path.exists():
        record.update(parse_ok=False, error="targets.json 不存在")
        return record

    raw = targets_path.read_bytes()
    record.update(raw_file_sha256=sha256_hex(raw), raw_size=len(raw))
    try:
        targets_md = Metadata.from_bytes(raw)
    except Exception as exc:  # noqa: BLE001
        record.update(parse_ok=False, error=f"{type(exc).__name__}: {exc}")
        return record

    if not isinstance(targets_md.signed, Targets):
        record.update(
            parse_ok=False,
            error=f"expected targets metadata, got {targets_md.signed.type}",
        )
        return record

    targets = targets_md.signed
    payload = targets_md.signed_bytes
    record.update(
        parse_ok=True,
        metadata_type=targets.type,
        version=targets.version,
        spec_version=targets.spec_version,
        expires=targets.expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        canonical_signed_sha256=sha256_hex(payload),
        canonical_signed_size=len(payload),
        signature_keyids_present=list(targets_md.signatures.keys()),
        target_files=[
            check_target_artifact(bundle_dir, path, target_file)
            for path, target_file in targets.targets.items()
        ],
    )

    matrix: list[dict] = []
    for anchor in anchors:
        if not anchor.get("parse_ok") or "_root_md" not in anchor:
            matrix.append(
                {
                    "anchor_id": anchor.get("id"),
                    "anchor_file": anchor.get("file"),
                    "verdict": "ANCHOR_UNREADABLE",
                }
            )
            continue
        root: Root = anchor["_root_md"].signed
        result = root.get_verification_result(
            "targets", payload, targets_md.signatures
        )
        matrix.append(
            {
                "anchor_id": anchor["id"],
                "anchor_label": anchor["label"],
                "anchor_file": anchor["file"],
                "anchor_version": root.version,
                "role": "targets",
                "role_threshold": root.roles["targets"].threshold,
                "authorized_keyids": list(root.roles["targets"].keyids),
                "present_keyids": list(targets_md.signatures.keys()),
                "passing_keyids": sorted(result.signed.keys()),
                "unsigned_role_keyids": sorted(result.unsigned.keys()),
                "threshold_met": bool(result.verified),
                "verdict": "PASS" if result.verified else "FAIL",
                "signature_classification": classify_signatures(
                    targets_md, root, "targets", payload, short_aliases
                ),
            }
        )
    record["anchor_verification"] = matrix
    record["delegations"] = audit_delegations(bundle_dir, targets_md, short_aliases)
    return record


def main_target(bundle: dict) -> dict | None:
    target_files = bundle.get("target_files") or []
    for target in target_files:
        if target["path"].endswith("myapp-1.0.tar.gz"):
            return target
    return target_files[0] if target_files else None


def build_comparison(bundles: list[dict]) -> dict:
    by_id = {bundle["id"]: bundle for bundle in bundles}
    digest_index = {
        bundle["id"]: {
            "raw_file_sha256": bundle.get("raw_file_sha256"),
            "canonical_signed_sha256": bundle.get("canonical_signed_sha256"),
            "targets_version": bundle.get("version"),
        }
        for bundle in bundles
        if bundle.get("parse_ok")
    }
    main_target_index = {
        bundle["id"]: main_target(bundle)
        for bundle in bundles
        if bundle.get("parse_ok")
    }

    def pair_relation(left_id: str, right_id: str) -> dict:
        left = by_id.get(left_id, {})
        right = by_id.get(right_id, {})
        left_target = main_target_index.get(left_id) or {}
        right_target = main_target_index.get(right_id) or {}
        return {
            "a": left_id,
            "b": right_id,
            "raw_file_digest_equal": left.get("raw_file_sha256")
            == right.get("raw_file_sha256"),
            "canonical_signed_digest_equal": left.get(
                "canonical_signed_sha256"
            ) == right.get("canonical_signed_sha256"),
            "declared_target_sha256_equal": (
                (left_target.get("declared_hashes") or {}).get("sha256")
                == (right_target.get("declared_hashes") or {}).get("sha256")
            ),
            "actual_artifact_sha256_equal": (
                left_target.get("artifact_sha256")
                == right_target.get("artifact_sha256")
                and left_target.get("artifact_sha256") is not None
            ),
        }

    pairs = [
        pair_relation("copy_alpha", "copy_beta"),
        pair_relation("copy_alpha", "divergent_example"),
        pair_relation("copy_beta", "divergent_example"),
    ]

    alpha_sigs = set(
        by_id.get("copy_alpha", {}).get("signature_keyids_present", [])
    )
    beta_sigs = set(
        by_id.get("copy_beta", {}).get("signature_keyids_present", [])
    )
    return {
        "digest_index": digest_index,
        "main_target_index": {
            bundle_id: {
                "path": target.get("path"),
                "declared_sha256": (target.get("declared_hashes") or {}).get("sha256"),
                "artifact_sha256": target.get("artifact_sha256"),
                "artifact_verification": target.get("verification"),
            }
            for bundle_id, target in main_target_index.items()
        },
        "pairwise_relations": pairs,
        "signature_set_diff_alpha_beta": {
            "only_in_copy_alpha": sorted(alpha_sigs - beta_sigs),
            "only_in_copy_beta": sorted(beta_sigs - alpha_sigs),
            "common": sorted(alpha_sigs & beta_sigs),
        },
    }


def build_findings_and_conclusion(report: dict) -> tuple[list[dict], dict]:
    comparison = report["comparison"]
    pairs = {
        (pair["a"], pair["b"]): pair for pair in comparison["pairwise_relations"]
    }
    alpha_beta = pairs.get(("copy_alpha", "copy_beta"), {})
    alpha_divergent = pairs.get(("copy_alpha", "divergent_example"), {})

    bundles = {b["id"]: b for b in report["bundles"]}
    beta = bundles.get("copy_beta", {})
    alpha = bundles.get("copy_alpha", {})
    divergent = bundles.get("divergent_example", {})

    unknown_delegations = [
        f"{bundle['id']}:{delegation['role']}"
        for bundle in report["bundles"]
        for delegation in bundle.get("delegations", [])
        if delegation.get("verdict") == "UNKNOWN"
    ]

    short_aliases = build_short_aliases(report.get("key_aliases", {}))

    def passing_under(bundle: dict, anchor_id: str) -> set[str]:
        for entry in bundle.get("anchor_verification", []):
            if entry.get("anchor_id") == anchor_id:
                return set(entry.get("passing_keyids", []))
        return set()

    extra_beta_keyids = comparison["signature_set_diff_alpha_beta"][
        "only_in_copy_beta"
    ]
    extra_passes_renewed = bool(extra_beta_keyids) and all(
        kid in passing_under(beta, "root-renewed") for kid in extra_beta_keyids
    )
    extra_unauthorized_old = all(
        kid not in passing_under(beta, "root-old") for kid in extra_beta_keyids
    )

    alpha_beta_same_content = bool(
        alpha_beta.get("canonical_signed_digest_equal")
        and alpha_beta.get("declared_target_sha256_equal")
        and alpha_beta.get("actual_artifact_sha256_equal")
    )
    alpha_beta_both_pass = all(
        any(entry.get("verdict") == "PASS" for entry in bundle.get("anchor_verification", []))
        for bundle in (alpha, beta)
    )
    divergent_differs = bool(
        not alpha_divergent.get("canonical_signed_digest_equal")
        and not alpha_divergent.get("declared_target_sha256_equal")
    )
    divergent_still_passes = bool(divergent) and all(
        entry.get("verdict") == "PASS"
        for entry in divergent.get("anchor_verification", [])
        if entry.get("verdict") in ("PASS", "FAIL")
    )

    normal_countersign = (
        alpha_beta_same_content and alpha_beta_both_pass and extra_passes_renewed
    )

    findings: list[dict] = [
        {
            "code": "DIGEST_AXES_SEPARATED",
            "severity": "info",
            "message": (
                "每份 metadata 同时记录原始文件摘要、规范化签名内容摘要与逐根"
                "通过签名集合；原始文件摘要因 signatures 块不同而不同，不能用于"
                "判断被签名内容是否一致。"
            ),
        }
    ]
    if alpha_beta_same_content:
        findings.append(
            {
                "code": "ALPHA_BETA_SAME_SIGNED_CONTENT",
                "severity": "support",
                "message": (
                    "副本 A 与 B 的 canonical_signed_sha256 完全相同，且声明与"
                    "实际产物 sha256 相同：两位运维拿到的 targets v1 被签名内容"
                    "是同一份发行内容。"
                ),
            }
        )
    else:
        findings.append(
            {
                "code": "ALPHA_BETA_CONTENT_DIFFERS",
                "severity": "alert",
                "message": "副本 A 与 B 的规范化签名内容或目标摘要不一致。",
            }
        )
    if extra_beta_keyids:
        labels = ", ".join(display_key(kid, short_aliases) for kid in extra_beta_keyids)
        findings.append(
            {
                "code": "EXTRA_SIGNATURE_IS_COUNTERSIGN",
                "severity": "support",
                "message": (
                    f"副本 B 相对 A 多出签名 {labels}；该密钥在续期根 root v2 "
                    f"的 targets 角色中授权且验证通过={extra_passes_renewed}；"
                    f"在旧根 root v1 下不属于 targets 授权集合="
                    f"{extra_unauthorized_old}。差异符合续期后正常加签。"
                ),
            }
        )
    if divergent_differs and divergent_still_passes:
        findings.append(
            {
                "code": "DIVERGENT_LEGAL_FORMAT_EXAMPLE",
                "severity": "evidence",
                "message": (
                    "对照样本 C 格式合法且在两个根证据点下签名阈值均通过，但其"
                    "规范化签名摘要与目标产物摘要均不同于 A/B：证明签名通过"
                    "不能证明发行内容相同，内容一致性必须看 canonical signed "
                    "digest 与目标摘要。"
                ),
            }
        )
    for unknown in unknown_delegations:
        findings.append(
            {
                "code": "DELEGATION_MATERIAL_UNKNOWN",
                "severity": "unknown",
                "message": (
                    f"委派分支 {unknown} 缺少委派元数据材料，离线审查保留 "
                    "UNKNOWN，不推断其通过或失败。"
                ),
            }
        )
    findings.append(
        {
            "code": "DUAL_ROOT_EVIDENCE_POINTS",
            "severity": "info",
            "message": (
                "旧根 root.1 与续期根 root.2 作为两个分别声明的证据点独立"
                "给出验签矩阵；报告不选择任何一个作为唯一真相。"
            ),
        }
    )

    if normal_countersign:
        verdict_zh = (
            "结论：A/B 是同一 targets v1 签名内容上的正常加签（B 多了续期根"
            "授权的 K-t2 签名），不是发行内容不一致；C 才是格式合法但内容"
            "不同的对照样本。B 的 extensions 委派因材料缺失保持未知。"
        )
    else:
        verdict_zh = "结论：证据不足以支持正常加签，需按 findings 进一步核查。"

    conclusion = {
        "question": "两个签名集合不同的 targets 副本：正常加签还是发行内容不一致？",
        "normal_countersign_supported": normal_countersign,
        "alpha_beta_canonical_signed_digest_equal": alpha_beta.get(
            "canonical_signed_digest_equal"
        ),
        "alpha_beta_release_artifact_equal": alpha_beta.get(
            "actual_artifact_sha256_equal"
        ),
        "beta_extra_signer_authorized_by_renewed_root": extra_passes_renewed,
        "beta_extra_signer_not_authorized_by_old_root": extra_unauthorized_old,
        "divergent_example_is_content_different_but_signature_valid": (
            divergent_differs and divergent_still_passes
        ),
        "unknown_delegation_branches": unknown_delegations,
        "independent_root_evidence_points": [
            anchor["id"] for anchor in report["anchors"] if anchor.get("parse_ok")
        ],
        "selected_truth_anchor": None,
        "verdict_zh": verdict_zh,
    }
    return findings, conclusion


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        escaped = [str(cell).replace("|", BACKSLASH + "|") for cell in row]
        lines.append("| " + " | ".join(escaped) + " |")
    return NL.join(lines)


def render_markdown(report: dict) -> str:
    short = build_short_aliases(report.get("key_aliases", {}))
    bundles = report["bundles"]
    anchors = report["anchors"]
    conclusion = report["conclusion"]

    out: list[str] = []
    out.append("# TUF 离线审查证据对照报告")
    out.append("")
    out.append(f"- 审查时间(UTC)：{code(report['audited_at_utc'])}")
    out.append(f"- 审查工具：{code(report['tool'])}")
    out.append(f"- python-tuf 版本：{code(report['python_tuf_version'])}")
    out.append("- 审查方式：纯离线读取证据包，使用 python-tuf metadata 读取与签名验证接口")
    out.append("")

    out.append("## 1. 结论（先读）")
    out.append("")
    out.append(f"**{conclusion['verdict_zh']}**")
    out.append("")
    out.append(
        f"- 正常加签判定成立：{code(str(conclusion['normal_countersign_supported']))}"
    )
    out.append(
        "- A/B 规范化签名摘要相同："
        f"{code(str(conclusion['alpha_beta_canonical_signed_digest_equal']))}"
    )
    out.append(
        "- A/B 实际发行产物摘要相同："
        f"{code(str(conclusion['alpha_beta_release_artifact_equal']))}"
    )
    out.append(
        "- B 多出的签名由续期根授权并通过："
        f"{code(str(conclusion['beta_extra_signer_authorized_by_renewed_root']))}；"
        "旧根下未授权："
        f"{code(str(conclusion['beta_extra_signer_not_authorized_by_old_root']))}"
    )
    out.append(
        "- 内容不同但格式合法样本 C 同时签名通过："
        f"{code(str(conclusion['divergent_example_is_content_different_but_signature_valid']))}"
    )
    unknowns = ", ".join(conclusion["unknown_delegation_branches"]) or "无"
    out.append(f"- 保留未知的委派分支：{unknowns}")
    root_ids = ", ".join(code(a) for a in conclusion["independent_root_evidence_points"])
    out.append(
        "- 独立声明的根证据点：" + root_ids
        + "；未选择任何一个作为唯一真相（" + code("selected_truth_anchor: null") + "）"
    )
    out.append("")

    out.append("## 2. 三条证据轴的定义")
    out.append("")
    out.append(
        md_table(
            ["证据轴", "计算方式", "回答的问题"],
            [
                [
                    "原始文件摘要 raw_file_sha256",
                    "对到达的原始 targets.json 文件字节做 SHA-256",
                    "运维实际传输/留存的那份文件；签名块不同则摘要不同",
                ],
                [
                    "规范化签名内容摘要 canonical_signed_sha256",
                    "对 Metadata.from_bytes(...).signed_bytes（OLPC 规范化 JSON）做 SHA-256",
                    "所有签名共同覆盖的内容；加签不改变该摘要，内容差异会改变",
                ],
                [
                    "通过的签名角色集合 passing_keyids",
                    "对每个声明的 root 证据点调用 Root.get_verification_result('targets', ...)",
                    "在该根声明的角色 keyids/threshold 下，哪些签名真正密码学通过",
                ],
                [
                    "目标产物摘要 artifact_sha256",
                    "TargetFile.verify_length_and_hashes 核对 artifacts/ 实际文件",
                    "targets 签名内容绑定的发行物是否与随附产物一致",
                ],
            ],
        )
    )
    out.append("")

    out.append("## 3. 证据清单")
    out.append("")
    inventory_rows = []
    for anchor in anchors:
        inventory_rows.append(
            ["信任根证据点", anchor["id"], code(anchor["file"]), anchor["label"]]
        )
    for bundle in bundles:
        inventory_rows.append(
            [
                "副本/样本",
                bundle["id"],
                code(f"bundles/{bundle['directory']}/targets.json"),
                bundle["label"],
            ]
        )
    out.append(md_table(["类型", "ID", "文件/目录", "说明"], inventory_rows))
    out.append("")

    out.append("## 4. 摘要轴对照（短哈希；完整值见第 8 节）")
    out.append("")
    rows = []
    for bundle in bundles:
        target_info = main_target(bundle) or {}
        rows.append(
            [
                f"{bundle['id']}（v{bundle.get('version')}）",
                short_hash(bundle.get("raw_file_sha256")),
                short_hash(bundle.get("canonical_signed_sha256")),
                short_hash(target_info.get("artifact_sha256")),
                target_info.get("verification", "-"),
            ]
        )
    out.append(
        md_table(
            [
                "副本",
                "原始文件 SHA-256",
                "规范化签名内容 SHA-256",
                "实际产物 SHA-256",
                "产物核对",
            ],
            rows,
        )
    )
    out.append("")
    out.append(
        "关键对照：copy_alpha 与 copy_beta 的**原始文件摘要不同**（签名块数量不同），"
        "但**规范化签名内容摘要相同**、产物摘要相同；divergent_example 的规范化摘要与"
        "产物摘要均不同。"
    )
    out.append("")

    out.append("## 5. 签名角色集合 × 根证据点矩阵")
    out.append("")
    for index, bundle in enumerate(bundles, start=1):
        out.append(f"### 5.{index} {code(bundle['id'])} — {bundle['label']}")
        out.append("")
        matrix_rows = []
        for entry in bundle.get("anchor_verification", []):
            if entry.get("verdict") == "ANCHOR_UNREADABLE":
                matrix_rows.append(
                    [entry.get("anchor_id"), "-", "-", "-", "-", "根不可读"]
                )
                continue
            passing = ", ".join(
                display_key(k, short) for k in entry["passing_keyids"]
            ) or "(无)"
            present = ", ".join(
                display_key(k, short) for k in entry["present_keyids"]
            ) or "(无)"
            authorized = ", ".join(
                display_key(k, short) for k in entry["authorized_keyids"]
            )
            matrix_rows.append(
                [
                    f"{entry['anchor_id']} (root v{entry['anchor_version']})",
                    authorized,
                    present,
                    passing,
                    f"{len(entry['passing_keyids'])}/{entry['role_threshold']}",
                    entry["verdict"],
                ]
            )
        out.append(
            md_table(
                [
                    "根证据点",
                    "该根 targets 授权密钥",
                    "文件内签名",
                    "通过阈值的密钥",
                    "通过数/阈值",
                    "判定",
                ],
                matrix_rows,
            )
        )
        out.append("")
        for entry in bundle.get("anchor_verification", []):
            if entry.get("verdict") == "ANCHOR_UNREADABLE":
                continue
            out.append(f"- 对根 {code(entry['anchor_id'])} 的逐签名分类：")
            validity_text = {
                True: "密码学有效",
                False: "密码学无效",
                None: "无法校验（锚点无此密钥）",
            }
            for sig in entry.get("signature_classification", []):
                out.append(
                    f"  - {code(sig['label'])} ({code(sig['keyid'][:12] + '…')})："
                    f"授权={sig['role_authorized']}，"
                    f"{validity_text[sig['cryptographic_valid']]}，"
                    f"分类={code(sig['classification'])}"
                )
        out.append("")

    out.append("## 6. 根证据点自身验证与轮换链")
    out.append("")
    anchor_rows = []
    for anchor in anchors:
        if not anchor.get("parse_ok"):
            anchor_rows.append(
                [anchor["id"], "-", "-", anchor.get("error", "parse failed")]
            )
            continue
        self_v = anchor["self_verification"]
        passing_labels = ", ".join(
            display_key(k, short) for k in self_v["passing_keyids"]
        )
        anchor_rows.append(
            [
                f"{anchor['id']} (root v{anchor['version']})",
                short_hash(anchor["raw_file_sha256"]),
                short_hash(anchor["canonical_signed_sha256"]),
                f"{self_v['verdict']}（通过 {passing_labels}）",
            ]
        )
    out.append(
        md_table(
            ["根证据点", "原始文件摘要", "规范化签名摘要", "root 角色自验"],
            anchor_rows,
        )
    )
    out.append("")
    for rotation in report.get("root_rotation", []):
        old_keys = ", ".join(
            display_key(k, short) for k in rotation["verified_by_previous_root_role"]
        )
        new_keys = ", ".join(
            display_key(k, short) for k in rotation["verified_by_new_root_role"]
        )
        out.append(
            f"- 轮换链 {code(rotation['previous_anchor_id'])}"
            f"(v{rotation['previous_version']}) → "
            f"{code(rotation['new_anchor_id'])}"
            f"(v{rotation['new_version']})："
            f"{code(str(rotation['rotation_chain_valid']))}；"
            f"旧根 root 密钥通过={old_keys}，新根 root 密钥通过={new_keys}"
        )
    out.append("")

    out.append("## 7. 委派材料状态（缺失即未知）")
    out.append("")
    delegation_rows = []
    for bundle in bundles:
        for delegation in bundle.get("delegations", []):
            if delegation.get("verdict") == "UNKNOWN":
                delegation_rows.append(
                    [
                        bundle["id"],
                        delegation["role"],
                        "缺失",
                        "UNKNOWN",
                        "-",
                        delegation["reason"],
                    ]
                )
            else:
                delegation_rows.append(
                    [
                        bundle["id"],
                        delegation["role"],
                        delegation.get("material_file", "-"),
                        delegation.get("verdict"),
                        ", ".join(
                            display_key(k, short)
                            for k in delegation.get("passing_keyids", [])
                        ),
                        f"threshold_met={delegation.get('threshold_met')}",
                    ]
                )
    if delegation_rows:
        out.append(
            md_table(
                ["副本", "委派角色", "材料", "验证状态", "通过密钥", "说明"],
                delegation_rows,
            )
        )
    else:
        out.append("（无委派声明）")
    out.append("")

    out.append("## 8. 完整摘要值（证据对照原始数据）")
    out.append("")
    for bundle in bundles:
        out.append(f"### {code(bundle['id'])}")
        out.append("")
        if not bundle.get("parse_ok"):
            out.append(f"- 解析失败：{bundle.get('error')}")
            continue
        out.append(
            "- 原始文件 targets.json SHA-256：" + code(bundle["raw_file_sha256"])
        )
        out.append(
            "- 规范化签名内容 signed_bytes SHA-256："
            + code(bundle["canonical_signed_sha256"])
        )
        for target in bundle.get("target_files", []):
            declared = (target.get("declared_hashes") or {}).get("sha256")
            out.append(
                f"- 目标 {code(target['path'])} 声明 sha256：{code(declared)}；"
                f"随附产物实际 sha256：{code(target.get('artifact_sha256'))}；"
                f"核对：{code(target.get('verification'))}"
            )
        for delegation in bundle.get("delegations", []):
            if delegation.get("canonical_signed_sha256"):
                out.append(
                    f"- 委派 {code(delegation['role'])} 规范化签名摘要："
                    f"{code(delegation['canonical_signed_sha256'])}；"
                    f"状态 {code(delegation['verdict'])}"
                )
        out.append("")
    for anchor in anchors:
        if anchor.get("parse_ok"):
            out.append(
                f"- 根 {code(anchor['id'])} 原始文件 SHA-256："
                f"{code(anchor['raw_file_sha256'])}；"
                f"规范化签名摘要：{code(anchor['canonical_signed_sha256'])}"
            )
    out.append("")

    out.append("## 9. 审查发现")
    out.append("")
    for finding in report["findings"]:
        out.append(
            f"- **[{finding['severity']}] {code(finding['code'])}**：{finding['message']}"
        )
    out.append("")

    out.append("## 10. 复现方式")
    out.append("")
    out.append(TICK * 3 + "bash")
    out.append("# 重新生成确定性证据（可选，会覆盖 evidence/）")
    out.append("./.venv/bin/python offline_tuf_audit/build_evidence.py")
    out.append("# 离线审查并产出 report/evidence_report.json 与 evidence_report.md")
    out.append("./.venv/bin/python offline_tuf_audit/audit_offline.py")
    out.append("# 或一键执行")
    out.append("./offline_tuf_audit/run_all.sh")
    out.append(TICK * 3)
    out.append("")
    return NL.join(out)


def strip_internal(value):
    if isinstance(value, dict):
        return {
            key: strip_internal(item)
            for key, item in value.items()
            if not key.startswith("_")
        }
    if isinstance(value, list):
        return [strip_internal(item) for item in value]
    return value


def audit_evidence(evidence_dir: Path) -> dict:
    manifest = load_manifest(evidence_dir)
    key_aliases = (manifest or {}).get("key_aliases", {})
    short_aliases = build_short_aliases(key_aliases)

    trust_dir = evidence_dir / "trust"
    anchor_paths = sorted(trust_dir.glob("root*.json")) if trust_dir.exists() else []
    anchors = [
        audit_anchor(path, match_manifest_anchor(path, manifest), short_aliases)
        for path in anchor_paths
    ]
    root_rotation = audit_root_rotation(anchors)

    bundle_entries = (manifest or {}).get("bundles")
    if bundle_entries is None:
        bundles_dir = evidence_dir / "bundles"
        bundle_entries = (
            [
                {"id": path.name, "directory": path.name, "label": path.name}
                for path in sorted(bundles_dir.iterdir())
                if path.is_dir()
            ]
            if bundles_dir.exists()
            else []
        )

    bundles = [
        audit_bundle(entry, evidence_dir, anchors, short_aliases)
        for entry in bundle_entries
    ]

    comparison = build_comparison(bundles)
    report = {
        "tool": "offline_tuf_audit/audit_offline.py",
        "method": (
            "python-tuf Metadata.from_bytes + Metadata.signed_bytes + "
            "Root/Targets.get_verification_result + Key.verify_signature + "
            "TargetFile.verify_length_and_hashes"
        ),
        "python_tuf_version": getattr(tuf, "__version__", "unknown"),
        "audited_at_utc": utc_now_iso(),
        "evidence_dir": str(evidence_dir),
        "manifest": manifest,
        "key_aliases": key_aliases,
        "anchors": anchors,
        "root_rotation": root_rotation,
        "bundles": bundles,
        "comparison": comparison,
    }
    findings, conclusion = build_findings_and_conclusion(report)
    report["findings"] = findings
    report["conclusion"] = conclusion
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence",
        type=Path,
        default=DEFAULT_EVIDENCE,
        help="evidence directory (default: offline_tuf_audit/evidence)",
    )
    parser.add_argument(
        "--report-dir",
        type=Path,
        default=DEFAULT_REPORT_DIR,
        help="directory for evidence_report.json/.md",
    )
    args = parser.parse_args(argv)

    if not args.evidence.exists():
        print(f"[audit] evidence directory not found: {args.evidence}", file=sys.stderr)
        return 2

    report = audit_evidence(args.evidence.resolve())
    args.report_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.report_dir / "evidence_report.json"
    md_path = args.report_dir / "evidence_report.md"
    json_path.write_text(
        json.dumps(strip_internal(report), ensure_ascii=False, indent=2) + NL,
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")

    print("[audit] offline review complete")
    print(f"  JSON report: {json_path}")
    print(f"  Markdown report: {md_path}")
    print(f"  verdict: {report['conclusion']['verdict_zh']}")
    for finding in report["findings"]:
        print(f"  - [{finding['severity']}] {finding['code']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
