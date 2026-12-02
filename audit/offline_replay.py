#!/usr/bin/env python3
"""Build an offline TUF update-audit replay from bundled local metadata."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import traceback
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import Metadata
from tuf.ngclient._internal.trusted_metadata_set import TrustedMetadataSet
from tuf.ngclient.config import EnvelopeType
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater

EVIDENCE_METADATA = REPO_ROOT / "tests/repository_data/repository/metadata"
EVIDENCE_TARGETS = REPO_ROOT / "tests/repository_data/repository/targets"
OUTPUT_DIR = REPO_ROOT / "audit/generated"
TOP_LEVEL_ROLES = ("root", "timestamp", "snapshot", "targets")


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest_file(path: Path) -> str:
    return sha256_hex(path.read_bytes())


def signed_payload_digest(path: Path) -> tuple[str, Metadata]:
    metadata = Metadata.from_file(str(path))
    return sha256_hex(metadata.signed_bytes), metadata


def metadata_summary(path: Path) -> dict[str, object]:
    raw = path.read_bytes()
    document = json.loads(raw)
    payload_digest, metadata = signed_payload_digest(path)
    signed = document["signed"]

    summary: dict[str, object] = {
        "path": str(path.relative_to(REPO_ROOT)),
        "size_bytes": len(raw),
        "raw_sha256": sha256_hex(raw),
        "canonical_signed_payload_sha256": payload_digest,
        "role": signed["_type"],
        "version": signed["version"],
        "expires": signed.get("expires"),
        "signature_keyids": [item["keyid"] for item in document.get("signatures", [])],
    }

    if signed["_type"] == "root":
        summary["roles"] = {
            role: {
                "keyids": role_info["keyids"],
                "threshold": role_info["threshold"],
            }
            for role, role_info in signed["roles"].items()
        }
    elif signed["_type"] == "timestamp":
        summary["snapshot_meta"] = signed["meta"]
    elif signed["_type"] == "snapshot":
        summary["meta"] = signed["meta"]
    elif signed["_type"] == "targets":
        summary["targets"] = signed.get("targets", {})
        summary["delegation_roles"] = [
            role.get("name")
            for role in signed.get("delegations", {}).get("roles", [])
        ]

    return summary


def evidence_manifest() -> dict[str, object]:
    metadata_files = [
        EVIDENCE_METADATA / f"{role}.json" for role in TOP_LEVEL_ROLES
    ]
    target_files = sorted(EVIDENCE_TARGETS.glob("*.txt"))
    return {
        "generated_at": utc_now(),
        "source_root": str(REPO_ROOT),
        "metadata": [metadata_summary(path) for path in metadata_files],
        "targets": [
            {
                "path": str(path.relative_to(REPO_ROOT)),
                "size_bytes": path.stat().st_size,
                "sha256": digest_file(path),
            }
            for path in target_files
        ],
    }


class OfflineEvidenceFetcher(FetcherInterface):
    def __init__(
        self,
        metadata_dir: Path,
        targets_dir: Path,
        missing_names: set[str] | None = None,
    ) -> None:
        self.metadata_dir = metadata_dir
        self.targets_dir = targets_dir
        self.missing_names = missing_names or set()
        self.events: list[dict[str, object]] = []
        self._sequence = 0

    def _fetch(self, url: str) -> Iterator[bytes]:
        name = Path(urlparse(url).path).name
        self._sequence += 1
        event: dict[str, object] = {
            "seq": self._sequence,
            "transport": "offline-local-evidence",
            "method": "GET",
            "url": url,
            "name": name,
        }

        try:
            if name in self.missing_names:
                raise DownloadHTTPError(
                    f"injected offline termination: {name} is absent", 404
                )
            if re.fullmatch(r"[0-9]+\.root\.json", name):
                raise DownloadHTTPError(
                    f"no rotated root evidence for versioned probe {name}", 404
                )

            source_path = self.metadata_dir / name
            source_kind = "metadata"
            if not source_path.is_file():
                source_path = self.targets_dir / name
                source_kind = "target"
            if not source_path.is_file():
                raise DownloadHTTPError(
                    f"no offline evidence for {name}", 404
                )

            data = source_path.read_bytes()
            event.update(
                {
                    "status_code": 200,
                    "source_kind": source_kind,
                    "source_path": str(source_path),
                    "size_bytes": len(data),
                    "raw_sha256": sha256_hex(data),
                }
            )
            self.events.append(event)
            yield data
        except DownloadHTTPError as error:
            event.update(
                {
                    "status_code": error.status_code,
                    "error_type": type(error).__name__,
                    "error": str(error),
                }
            )
            self.events.append(event)
            raise


def trusted_state(trusted_set: object) -> dict[str, object]:
    state: dict[str, object] = {"loaded_roles": [], "versions": {}}
    for role in TOP_LEVEL_ROLES:
        signed = trusted_set.get(role)
        if signed is None:
            continue
        state["loaded_roles"].append(role)
        state["versions"][role] = signed.version
        expires = getattr(signed, "expires", None)
        if expires is not None:
            state.setdefault("expires", {})[role] = (
                expires.isoformat() if hasattr(expires, "isoformat") else str(expires)
            )
    return state


def client_cache_manifest(metadata_dir: Path) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for path in sorted(metadata_dir.rglob("*")):
        relative = str(path.relative_to(metadata_dir))
        if path.is_symlink():
            target = os.readlink(path)
            resolved = (path.parent / target).resolve()
            entry: dict[str, object] = {
                "path": relative,
                "type": "symlink",
                "link_target": target,
                "target_exists": resolved.exists(),
            }
            if resolved.is_file():
                entry["size_bytes"] = resolved.stat().st_size
                entry["sha256"] = digest_file(resolved)
            entries.append(entry)
        elif path.is_file():
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "size_bytes": path.stat().st_size,
                    "sha256": digest_file(path),
                }
            )
        elif path.is_dir():
            entries.append({"path": relative, "type": "directory"})
    return entries


def exception_receipt(error: BaseException) -> dict[str, object]:
    return {
        "type": f"{type(error).__module__}.{type(error).__name__}",
        "message": str(error),
        "status_code": getattr(error, "status_code", None),
        "traceback_tail": traceback.format_exc(limit=10).splitlines()[-10:],
    }


def verify_reference_prefix() -> dict[str, object]:
    root_bytes = (EVIDENCE_METADATA / "root.json").read_bytes()
    trusted_set = TrustedMetadataSet(root_bytes, EnvelopeType.METADATA)
    checks = [
        {
            "step": 1,
            "role": "root",
            "operation": "TrustedMetadataSet bootstrap self-signature verification",
            "version": trusted_set.root.version,
            "raw_sha256": sha256_hex(root_bytes),
            "result": "verified",
        }
    ]

    timestamp_bytes = (EVIDENCE_METADATA / "timestamp.json").read_bytes()
    timestamp = trusted_set.update_timestamp(timestamp_bytes)
    checks.append(
        {
            "step": 2,
            "role": "timestamp",
            "operation": "verify signature with trusted root and check final expiry",
            "version": timestamp.version,
            "raw_sha256": sha256_hex(timestamp_bytes),
            "result": "verified_final",
            "snapshot_meta": timestamp.snapshot_meta.to_dict(),
        }
    )

    snapshot_bytes = (EVIDENCE_METADATA / "snapshot.json").read_bytes()
    snapshot = trusted_set.update_snapshot(snapshot_bytes)
    checks.append(
        {
            "step": 3,
            "role": "snapshot",
            "operation": "verify timestamp length/hash binding, root signature, version and expiry",
            "version": snapshot.version,
            "raw_sha256": sha256_hex(snapshot_bytes),
            "result": "verified_final",
        }
    )

    targets_bytes = (EVIDENCE_METADATA / "targets.json").read_bytes()
    targets = trusted_set.update_targets(targets_bytes)
    checks.append(
        {
            "step": 4,
            "role": "targets",
            "operation": "verify snapshot MetaFile binding, root signature, version and expiry",
            "version": targets.version,
            "raw_sha256": sha256_hex(targets_bytes),
            "result": "verified_final",
        }
    )

    target_info = targets.targets["file1.txt"]
    with (EVIDENCE_TARGETS / "file1.txt").open("rb") as target_file:
        target_info.verify_length_and_hashes(target_file)

    return {
        "validation_order": ["root", "timestamp", "snapshot", "targets"],
        "checks": checks,
        "trusted_state": trusted_state(trusted_set),
        "verified_target": {
            "path": target_info.path,
            "length": target_info.length,
            "hashes": target_info.hashes,
            "actual_sha256": digest_file(EVIDENCE_TARGETS / "file1.txt"),
            "result": "length_and_hashes_verified",
        },
    }


def run_success_lifecycle() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="tuf-audit-success-") as temporary:
        runtime = Path(temporary)
        metadata_dir = runtime / "metadata"
        target_dir = runtime / "targets"
        metadata_dir.mkdir()
        target_dir.mkdir()

        fetcher = OfflineEvidenceFetcher(EVIDENCE_METADATA, EVIDENCE_TARGETS)
        root_bytes = (EVIDENCE_METADATA / "root.json").read_bytes()
        updater = Updater(
            str(metadata_dir),
            "offline://tuf/metadata/",
            target_dir=str(target_dir),
            target_base_url="offline://tuf/targets/",
            fetcher=fetcher,
            bootstrap=root_bytes,
        )
        updater.refresh()
        target_info = updater.get_targetinfo("file1.txt")
        if target_info is None:
            raise RuntimeError("file1.txt was not found in verified targets")

        verified_target_path = target_dir / "file1.verified"
        downloaded_path = updater.download_target(
            target_info, filepath=str(verified_target_path)
        )
        downloaded_bytes = Path(downloaded_path).read_bytes()
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(verified_target_path, OUTPUT_DIR / "verified-file1.txt")

        return {
            "scenario": "successful_prefix_through_verified_target",
            "generated_at": utc_now(),
            "result": "success",
            "fetcher_events": fetcher.events,
            "trusted_state": trusted_state(updater._trusted_set),
            "client_cache_manifest": client_cache_manifest(metadata_dir),
            "target_download": {
                "requested_path": target_info.path,
                "expected_length": target_info.length,
                "expected_hashes": target_info.hashes,
                "downloaded_length": len(downloaded_bytes),
                "downloaded_sha256": sha256_hex(downloaded_bytes),
                "persisted_copy": str((OUTPUT_DIR / "verified-file1.txt").relative_to(REPO_ROOT)),
                "verification": "TargetFile.verify_length_and_hashes passed",
            },
        }


def run_termination_receipt() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="tuf-audit-termination-") as temporary:
        runtime = Path(temporary)
        metadata_dir = runtime / "metadata"
        target_dir = runtime / "targets"
        metadata_dir.mkdir()
        target_dir.mkdir()

        fetcher = OfflineEvidenceFetcher(
            EVIDENCE_METADATA, EVIDENCE_TARGETS, missing_names={"targets.json"}
        )
        root_bytes = (EVIDENCE_METADATA / "root.json").read_bytes()
        updater = Updater(
            str(metadata_dir),
            "offline://tuf/metadata/",
            target_dir=str(target_dir),
            target_base_url="offline://tuf/targets/",
            fetcher=fetcher,
            bootstrap=root_bytes,
        )

        termination_error: dict[str, object] | None = None
        try:
            updater.refresh()
        except Exception as error:
            termination_error = exception_receipt(error)

        if termination_error is None:
            raise RuntimeError("termination scenario did not terminate")
        if termination_error["status_code"] != 404:
            raise RuntimeError(f"unexpected termination status: {termination_error}")

        trusted = trusted_state(updater._trusted_set)
        cache_manifest = client_cache_manifest(metadata_dir)
        receipt_core = {
            "scenario": "targets_missing_after_independent_top_level_confirmations",
            "termination": termination_error,
            "events": fetcher.events,
            "trusted_state_before_abort": trusted,
            "persisted_cache_manifest": cache_manifest,
        }
        receipt_id = "TUF-AUDIT-RCPT-" + sha256_hex(canonical_json(receipt_core))[:24]

        return {
            "receipt_id": receipt_id,
            "receipt_type": "offline_update_termination",
            "generated_at": utc_now(),
            **receipt_core,
            "stage_interpretation": {
                "abort_stage": "Updater._load_targets -> remote targets.json fetch",
                "last_fully_confirmed_role": "snapshot",
                "roles_confirmed_in_terminated_process": trusted["loaded_roles"],
                "roles_not_confirmed_in_terminated_process": ["targets"],
                "persistence_effect": "root history and non-versioned root link, timestamp.json and snapshot.json were atomically persisted; targets.json was not persisted",
                "precedent_confirmations_remain_valid": True,
            },
        }


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    evidence = evidence_manifest()
    reference_prefix = verify_reference_prefix()
    success = run_success_lifecycle()
    termination = run_termination_receipt()

    success_document = {
        "record_type": "successful_offline_prefix",
        "generated_at": utc_now(),
        "evidence": evidence,
        "reference_validation": reference_prefix,
        "lifecycle_replay": success,
    }
    termination_document = {
        "record_type": "termination_receipt",
        "generated_at": utc_now(),
        "evidence": evidence,
        "termination_receipt": termination,
    }
    master_record = {
        "record_type": "offline_tuf_audit_replay",
        "generated_at": utc_now(),
        "evidence_scope": "Bundled python-tuf test metadata is a reproducible reference corpus, not incident-specific uploaded logs.",
        "validation_order": ["root", "timestamp", "snapshot", "targets", "target_file"],
        "evidence": evidence,
        "reference_validation": reference_prefix,
        "success_prefix": success,
        "termination_receipt": termination,
    }

    write_json(OUTPUT_DIR / "success-prefix.json", success_document)
    write_json(OUTPUT_DIR / "termination-receipt.json", termination_document)
    write_json(OUTPUT_DIR / "replay-record.json", master_record)

    with (OUTPUT_DIR / "event-ledger.jsonl").open("w", encoding="utf-8") as ledger:
        for check in reference_prefix["checks"]:
            ledger.write(
                json.dumps(
                    {"ledger": "reference_validation", **check}, ensure_ascii=False
                )
                + "\n"
            )
        for event in success["fetcher_events"]:
            ledger.write(
                json.dumps({"ledger": "success_lifecycle", **event}, ensure_ascii=False)
                + "\n"
            )
        for event in termination["events"]:
            ledger.write(
                json.dumps(
                    {"ledger": "termination_receipt", **event}, ensure_ascii=False
                )
                + "\n"
            )

    checksum_lines = []
    for artifact in sorted(OUTPUT_DIR.iterdir()):
        if artifact.is_file() and artifact.name != "SHA256SUMS":
            checksum_lines.append(
                f"{sha256_hex(artifact.read_bytes())}  "
                f"{artifact.relative_to(REPO_ROOT)}\n"
            )
    (OUTPUT_DIR / "SHA256SUMS").write_text(
        "".join(checksum_lines), encoding="utf-8"
    )

    print(f"wrote {OUTPUT_DIR / 'replay-record.json'}")
    print(f"wrote {OUTPUT_DIR / 'success-prefix.json'}")
    print(f"wrote {OUTPUT_DIR / 'termination-receipt.json'}")
    print(f"wrote {OUTPUT_DIR / 'event-ledger.jsonl'}")
    print(f"wrote {OUTPUT_DIR / 'SHA256SUMS'}")
    print(f"termination receipt: {termination['receipt_id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
