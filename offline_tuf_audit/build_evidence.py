#!/usr/bin/env python3
"""Build deterministic offline TUF evidence packages for the audit scenario.

Scenario (two operators received the same targets version 1 but different
signature sets):

* ``copy_alpha_ops_a`` -- valid copy A: ``targets.json`` v1 signed only by the
  primary targets key ``K_t1`` (the key authorized by the old root), and the
  ``extensions`` delegated-role material is present.
* ``copy_beta_ops_b`` -- valid copy B: the *same canonical signed payload* as
  A, additionally countersigned by ``K_t2`` (the second targets key introduced
  by the renewed root). The ``extensions`` delegated metadata is intentionally
  absent from this handoff.
* ``divergent_format_valid`` -- one format-legal example: ``targets.json`` v1
  parses and carries a valid ``K_t1`` signature under both roots, but its signed
  content commits to a different target-file digest (real content divergence).

Two trust anchors are emitted as *separately declared evidence points*:

* ``trust/root.1.old-root.json`` -- old root v1: targets role authorizes only
  ``K_t1``.
* ``trust/root.2.renewed-root.json`` -- renewed root v2: targets role authorizes
  ``K_t1`` and ``K_t2``; the new root is signed by both the old root key (root
  rotation authorization) and the new root key (self-certification).

All keys are derived from fixed Ed25519 seeds and all expiry timestamps are
fixed, so re-running this script regenerates byte-identical evidence.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, SSlibKey

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tuf.api.metadata import (  # noqa: E402
    DelegatedRole,
    Delegations,
    Metadata,
    Role,
    Root,
    TargetFile,
    Targets,
)
from tuf.api.serialization.json import JSONSerializer  # noqa: E402

HERE = Path(__file__).resolve().parent
EVIDENCE_DIR = HERE / "evidence"
TRUST_DIR = EVIDENCE_DIR / "trust"
BUNDLES_DIR = EVIDENCE_DIR / "bundles"

EXPIRY = datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC)
METADATA_SERIALIZER = JSONSerializer()

TARGET_PATH = "release/myapp-1.0.tar.gz"
EXT_ROLE = "extensions"
EXT_TARGET_PATH = "extensions/plugin.bin"

# Fixed 32-byte Ed25519 seeds (one per role key) for reproducible fixtures.
SEEDS: dict[str, bytes] = {
    "root_old": bytes.fromhex("a1" * 32),
    "root_new": bytes.fromhex("a2" * 32),
    "targets_primary": bytes.fromhex("a3" * 32),
    "targets_countersign": bytes.fromhex("a4" * 32),
    "delegated_extensions": bytes.fromhex("a5" * 32),
    "snapshot": bytes.fromhex("a6" * 32),
    "timestamp": bytes.fromhex("a7" * 32),
}

KEY_ALIASES: dict[str, str] = {
    "root_old": "K-root-old (旧根 root 角色)",
    "root_new": "K-root-new (续期根 root 角色)",
    "targets_primary": "K-t1 (targets 主签名密钥，两版根均授权)",
    "targets_countersign": "K-t2 (targets 加签密钥，仅续期根授权)",
    "delegated_extensions": "K-ext (extensions 委派角色密钥)",
    "snapshot": "K-snapshot",
    "timestamp": "K-timestamp",
}


class KeyMaterial:
    """Deterministic Ed25519 key pair plus its python-tuf/sslib signer."""

    def __init__(self, name: str, seed: bytes) -> None:
        self.name = name
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        self.public = SSlibKey.from_crypto(private_key.public_key())
        self.signer = CryptoSigner(private_key, self.public)
        self.keyid = self.public.keyid


KEYS = {name: KeyMaterial(name, seed) for name, seed in SEEDS.items()}
KEYID_ALIASES = {KEYS[name].keyid: alias for name, alias in KEY_ALIASES.items()}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_metadata(metadata: Metadata, path: Path) -> bytes:
    """Serialize TUF metadata with python-tuf's JSON serializer and write it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = metadata.to_bytes(METADATA_SERIALIZER)
    path.write_bytes(raw)
    return raw


def write_artifact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def release_artifact(*, divergent: bool) -> bytes:
    """Return the deterministic release payload (a gzip-compressed blob)."""
    if divergent:
        body = (
            b"myapp release 1.0.0\n"
            b"label: same targets version 1 / same path\n"
            b"build-id: 20261203-divergent-candidate\n"
            b"note: format-legal example with a swapped payload\n"
        )
    else:
        body = (
            b"myapp release 1.0.0\n"
            b"channel: stable\n"
            b"build-id: 20261203-official\n"
            b"note: digest of this file is recorded in targets v1\n"
        )
    return gzip.compress(body, compresslevel=9, mtime=0)


EXT_ARTIFACT = (
    b"extensions plugin payload\n"
    b"role: extensions\n"
    b"version: 1\n"
)


def build_root_anchors() -> dict[str, Path]:
    """Create the old root v1 and the renewed root v2 evidence anchors."""
    key = KEYS

    old_roles = {
        "root": Role([key["root_old"].keyid], threshold=1),
        "targets": Role([key["targets_primary"].keyid], threshold=1),
        "snapshot": Role([key["snapshot"].keyid], threshold=1),
        "timestamp": Role([key["timestamp"].keyid], threshold=1),
    }
    old_keys = {
        key["root_old"].keyid: key["root_old"].public,
        key["targets_primary"].keyid: key["targets_primary"].public,
        key["snapshot"].keyid: key["snapshot"].public,
        key["timestamp"].keyid: key["timestamp"].public,
    }
    root_old = Metadata(
        Root(version=1, expires=EXPIRY, keys=old_keys, roles=old_roles)
    )
    root_old.sign(key["root_old"].signer)
    old_path = TRUST_DIR / "root.1.old-root.json"
    write_metadata(root_old, old_path)

    # Renewed root: root signing key rotates to K-root-new; the targets role
    # gains the countersigning key K-t2 (threshold stays 1).
    new_roles = {
        "root": Role([key["root_new"].keyid], threshold=1),
        "targets": Role(
            [key["targets_primary"].keyid, key["targets_countersign"].keyid],
            threshold=1,
        ),
        "snapshot": Role([key["snapshot"].keyid], threshold=1),
        "timestamp": Role([key["timestamp"].keyid], threshold=1),
    }
    new_keys = {
        key["root_new"].keyid: key["root_new"].public,
        key["targets_primary"].keyid: key["targets_primary"].public,
        key["targets_countersign"].keyid: key["targets_countersign"].public,
        key["snapshot"].keyid: key["snapshot"].public,
        key["timestamp"].keyid: key["timestamp"].public,
    }
    root_new = Metadata(
        Root(version=2, expires=EXPIRY, keys=new_keys, roles=new_roles)
    )
    # TUF root rotation: the new root is authorized by the previous root key
    # and self-certified by the new root key.
    root_new.sign(key["root_old"].signer, append=True)
    root_new.sign(key["root_new"].signer, append=True)
    new_path = TRUST_DIR / "root.2.renewed-root.json"
    write_metadata(root_new, new_path)

    return {"root-old": old_path, "root-renewed": new_path}


def build_targets_v1(
    release_bytes: bytes, *, with_delegation: bool = True
) -> Targets:
    """Build the targets v1 signed payload (same version/path in all copies)."""
    release_target = TargetFile(
        length=len(release_bytes),
        hashes={"sha256": sha256_hex(release_bytes)},
        path=TARGET_PATH,
    )
    delegations = None
    if with_delegation:
        ext_key = KEYS["delegated_extensions"]
        delegations = Delegations(
            keys={ext_key.keyid: ext_key.public},
            roles={
                EXT_ROLE: DelegatedRole(
                    name=EXT_ROLE,
                    keyids=[ext_key.keyid],
                    threshold=1,
                    terminating=False,
                    paths=["extensions/*"],
                )
            },
        )
    return Targets(
        version=1,
        expires=EXPIRY,
        targets={TARGET_PATH: release_target},
        delegations=delegations,
    )


def build_extensions_metadata() -> Metadata:
    """Build the delegated ``extensions`` targets metadata signed by K-ext."""
    ext_target = TargetFile(
        length=len(EXT_ARTIFACT),
        hashes={"sha256": sha256_hex(EXT_ARTIFACT)},
        path=EXT_TARGET_PATH,
    )
    metadata = Metadata(
        Targets(version=1, expires=EXPIRY, targets={EXT_TARGET_PATH: ext_target})
    )
    metadata.sign(KEYS["delegated_extensions"].signer)
    return metadata


def build_bundles() -> list[dict[str, str]]:
    """Populate the three evidence bundles and return manifest bundle records."""
    canonical_release = release_artifact(divergent=False)
    divergent_release = release_artifact(divergent=True)

    alpha_dir = BUNDLES_DIR / "copy_alpha_ops_a"
    beta_dir = BUNDLES_DIR / "copy_beta_ops_b"
    divergent_dir = BUNDLES_DIR / "divergent_format_valid"

    for bundle_dir in (alpha_dir, beta_dir, divergent_dir):
        if bundle_dir.exists():
            shutil.rmtree(bundle_dir)

    # Copy A (operator A): one K-t1 signature, delegation material complete.
    alpha_targets = Metadata(build_targets_v1(canonical_release))
    alpha_targets.sign(KEYS["targets_primary"].signer)
    write_metadata(alpha_targets, alpha_dir / "targets.json")
    write_artifact(alpha_dir / "artifacts" / TARGET_PATH, canonical_release)
    write_metadata(
        build_extensions_metadata(), alpha_dir / "delegated" / f"{EXT_ROLE}.json"
    )
    write_artifact(alpha_dir / "artifacts" / EXT_TARGET_PATH, EXT_ARTIFACT)

    # Copy B (operator B): identical signed payload, K-t1 + K-t2 countersig;
    # the delegated extensions metadata was not carried in this handoff.
    beta_targets = Metadata(build_targets_v1(canonical_release))
    beta_targets.sign(KEYS["targets_primary"].signer)
    beta_targets.sign(KEYS["targets_countersign"].signer, append=True)
    write_metadata(beta_targets, beta_dir / "targets.json")
    write_artifact(beta_dir / "artifacts" / TARGET_PATH, canonical_release)

    # Divergent example: legal metadata + valid K-t1 signature, but a
    # different target digest inside the canonical signed payload.
    divergent_targets = Metadata(
        build_targets_v1(divergent_release, with_delegation=False)
    )
    divergent_targets.sign(KEYS["targets_primary"].signer)
    write_metadata(divergent_targets, divergent_dir / "targets.json")
    write_artifact(divergent_dir / "artifacts" / TARGET_PATH, divergent_release)

    return [
        {
            "id": "copy_alpha",
            "directory": alpha_dir.name,
            "label": "运维甲带回的有效副本 A（K-t1 单签，委派材料齐全）",
            "expectation": "valid_same_signed_content",
        },
        {
            "id": "copy_beta",
            "directory": beta_dir.name,
            "label": "运维乙带回的有效副本 B（同一签名内容上 K-t1+K-t2 加签，缺委派材料）",
            "expectation": "valid_countersign_same_signed_content",
        },
        {
            "id": "divergent_example",
            "directory": divergent_dir.name,
            "label": "内容不同但格式合法的对照样本 C（K-t1 有效签名，目标摘要不同）",
            "expectation": "format_valid_but_content_divergent",
        },
    ]


def write_manifest(root_paths: dict[str, Path], bundles: list[dict[str, str]]) -> None:
    manifest = {
        "title": "TUF 离线审查证据包：同 targets 版本的不同签名集合",
        "scenario": (
            "两位运维收到同一个 targets 版本(v1)，但带回的 signatures 集合不同。"
            "需要离线判定：差异来自正常加签（同一规范化签名内容）还是发行内容不一致"
            "（规范化签名内容/目标文件摘要不同）。"
        ),
        "generated_by": "offline_tuf_audit/build_evidence.py (python-tuf metadata API)",
        "fixed_expires": EXPIRY.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "digest_axes": {
            "raw_file_sha256": "运输到达的原始 metadata 文件字节的 SHA-256（签名块不同即不同）",
            "canonical_signed_sha256": "python-tuf Metadata.signed_bytes 的 SHA-256，即签名实际覆盖的 OLPC 规范化 JSON",
            "passing_signers": "在指定 root 证据点的角色 keyids/threshold 下，密码学验证通过的 keyid 集合",
            "artifact_sha256": "targets.signed.targets 声明的目标产物摘要与 artifacts/ 下实际文件摘要",
        },
        "key_aliases": KEYID_ALIASES,
        "anchors": [
            {
                "id": "root-old",
                "file": str(root_paths["root-old"].relative_to(EVIDENCE_DIR)),
                "label": "旧根 root v1（分别声明的信任证据点之一）",
            },
            {
                "id": "root-renewed",
                "file": str(root_paths["root-renewed"].relative_to(EVIDENCE_DIR)),
                "label": "续期根 root v2（分别声明的信任证据点之二，不取代旧根）",
            },
        ],
        "bundles": bundles,
        "unknown_policy": (
            "缺少委派元数据材料的角色一律标记 UNKNOWN_MATERIAL_MISSING，"
            "不判定 pass/fail，也不在两个 root 证据点之间择一为真相。"
        ),
    }
    (EVIDENCE_DIR / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=False)
        + "\n",
        encoding="utf-8",
    )


def main() -> int:
    if EVIDENCE_DIR.exists():
        shutil.rmtree(EVIDENCE_DIR)
    TRUST_DIR.mkdir(parents=True, exist_ok=True)
    BUNDLES_DIR.mkdir(parents=True, exist_ok=True)

    root_paths = build_root_anchors()
    bundles = build_bundles()
    write_manifest(root_paths, bundles)

    print(f"[build_evidence] evidence written to {EVIDENCE_DIR}")
    for anchor_id, path in root_paths.items():
        print(f"  anchor {anchor_id}: {path.relative_to(HERE)} ({path.stat().st_size} bytes)")
    for bundle in bundles:
        bundle_dir = BUNDLES_DIR / bundle["directory"]
        files = sorted(p.relative_to(bundle_dir) for p in bundle_dir.rglob("*") if p.is_file())
        print(f"  bundle {bundle['id']}: {bundle['directory']}/")
        for file_path in files:
            print(f"      {file_path}")
    print("[build_evidence] done. Next: python audit_offline.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
