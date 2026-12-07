#!/usr/bin/env python3
# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the canonical offline approval image used by the demo and tests.

The image is a real, self-contained TUF repository mirror with four signed
top-level metadata roles and two test firmwares that share the same version
number (``1.0.0``) but have different contents and therefore different
digests.  One local extension record binds the primary firmware digest to a
node, an observation deadline and the exact verified trust snapshot.  The
secondary digest has no record and must remain ``pending_re_review``.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from securesystemslib.signer import CryptoSigner

from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

NODE_ID = "isolated-node-067"
FIRMWARE_VERSION = "1.0.0"
PRIMARY_TARGET_PATH = "firmware/primary/firmware-1.0.0.bin"
SECONDARY_TARGET_PATH = "firmware/secondary/firmware-1.0.0.bin"

PRIMARY_CONTENT = (
    b"ISOLATED-NODE FIRMWARE IMAGE\n"
    b"product=node-firmware version=1.0.0 variant=primary\n"
    b"build=2026-12-07T18:00Z channels=offline-observation\n"
    b"this digest is the one approved by the observation group\n"
)
SECONDARY_CONTENT = (
    b"ISOLATED-NODE FIRMWARE IMAGE\n"
    b"product=node-firmware version=1.0.0 variant=secondary\n"
    b"build=2026-12-07T18:05Z channels=offline-observation\n"
    b"same version label, different bytes; no extension record binds it\n"
)

# Far enough in the future that the scenario clock and ordinary review runs
# stay inside the observation window.
DEFAULT_DEADLINE = datetime(
    2029, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=8))
)
RECORD_ID = "EXT-OBS-20261208-PRIMARY-001"
APPROVER_GROUP = "firmware-observation-approval-group"
RECORDS_FILENAME = "extension-records.json"

PRETTY = JSONSerializer(compact=False)


def sha256_hex(data: bytes) -> str:
    """Return the sha256 hex digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def digest_id(data: bytes) -> str:
    """Return the canonical ``sha256:<hex>`` identifier of bytes."""
    return f"sha256:{sha256_hex(data)}"


@dataclass(frozen=True)
class BuiltImage:
    """Paths and binding identifiers for a built approval image."""

    root_dir: Path
    node_id: str
    primary_path: str
    secondary_path: str
    primary_digest: str
    secondary_digest: str
    snapshot_digest: str
    record_id: str
    deadline: datetime

    def write_records(self, records: list[dict[str, Any]]) -> Path:
        """Overwrite the local extension records document with ``records``."""
        approvals_dir = self.root_dir / "approvals"
        approvals_dir.mkdir(parents=True, exist_ok=True)
        records_path = approvals_dir / RECORDS_FILENAME
        records_path.write_text(
            json.dumps(
                {
                    "schema": "tuf-offline-observation-extension/v1",
                    "records": records,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return records_path


def _firmware_target(path: str, data: bytes, variant: str) -> TargetFile:
    return TargetFile(
        length=len(data),
        hashes={"sha256": sha256_hex(data)},
        path=path,
        unrecognized_fields={
            "custom": {
                "firmware_version": FIRMWARE_VERSION,
                "product": "isolated-node-firmware",
                "variant": variant,
            }
        },
    )


def build_approval_image(
    output_dir: str | Path,
    *,
    node_id: str = NODE_ID,
    deadline: datetime | None = None,
    now: datetime | None = None,
    metadata_ttl_days: float = 3650.0,
    clean: bool = True,
) -> BuiltImage:
    """Create the canonical two-firmware offline approval image.

    The output directory receives ``metadata/`` (signed root, timestamp,
    snapshot and targets), ``targets/`` (the two firmware artifacts) and
    ``approvals/extension-records.json`` (one approved extension for the
    primary digest).  Existing output is replaced when ``clean`` is true.
    """
    root_dir = Path(output_dir)
    if clean and root_dir.exists():
        shutil.rmtree(root_dir)
    metadata_dir = root_dir / "metadata"
    targets_dir = root_dir / "targets"
    approvals_dir = root_dir / "approvals"
    metadata_dir.mkdir(parents=True, exist_ok=True)
    targets_dir.mkdir(parents=True, exist_ok=True)
    approvals_dir.mkdir(parents=True, exist_ok=True)

    primary_artifact = targets_dir / PRIMARY_TARGET_PATH
    secondary_artifact = targets_dir / SECONDARY_TARGET_PATH
    primary_artifact.parent.mkdir(parents=True, exist_ok=True)
    secondary_artifact.parent.mkdir(parents=True, exist_ok=True)
    primary_artifact.write_bytes(PRIMARY_CONTENT)
    secondary_artifact.write_bytes(SECONDARY_CONTENT)

    reference_now = now or datetime.now(UTC)
    expires = reference_now.replace(microsecond=0) + timedelta(
        days=metadata_ttl_days
    )

    signers = {
        role: CryptoSigner.generate_ed25519()
        for role in (
            "root",
            "timestamp",
            "snapshot",
            "targets",
        )
    }

    root_metadata = Metadata(Root(expires=expires))
    for role, signer in signers.items():
        root_metadata.signed.add_key(signer.public_key, role)
    root_metadata.sign(signers["root"])
    root_bytes = root_metadata.to_bytes(PRETTY)

    targets_metadata = Metadata(
        Targets(
            expires=expires,
            targets={
                PRIMARY_TARGET_PATH: _firmware_target(
                    PRIMARY_TARGET_PATH, PRIMARY_CONTENT, "primary"
                ),
                SECONDARY_TARGET_PATH: _firmware_target(
                    SECONDARY_TARGET_PATH, SECONDARY_CONTENT, "secondary"
                ),
            },
        )
    )
    targets_metadata.sign(signers["targets"])
    targets_bytes = targets_metadata.to_bytes(PRETTY)

    snapshot_metadata = Metadata(
        Snapshot(
            expires=expires,
            meta={
                "targets.json": MetaFile(
                    version=targets_metadata.signed.version,
                    length=len(targets_bytes),
                    hashes={"sha256": sha256_hex(targets_bytes)},
                )
            },
        )
    )
    snapshot_metadata.sign(signers["snapshot"])
    snapshot_bytes = snapshot_metadata.to_bytes(PRETTY)

    timestamp_metadata = Metadata(Timestamp(expires=expires))
    timestamp_metadata.signed.snapshot_meta = MetaFile(
        version=snapshot_metadata.signed.version,
        length=len(snapshot_bytes),
        hashes={"sha256": sha256_hex(snapshot_bytes)},
    )
    timestamp_metadata.sign(signers["timestamp"])
    timestamp_bytes = timestamp_metadata.to_bytes(PRETTY)

    (metadata_dir / "root.json").write_bytes(root_bytes)
    (metadata_dir / "targets.json").write_bytes(targets_bytes)
    (metadata_dir / "snapshot.json").write_bytes(snapshot_bytes)
    (metadata_dir / "timestamp.json").write_bytes(timestamp_bytes)

    deadline_value = deadline or DEFAULT_DEADLINE
    primary_digest = digest_id(PRIMARY_CONTENT)
    secondary_digest = digest_id(SECONDARY_CONTENT)
    snapshot_digest = digest_id(snapshot_bytes)

    record = {
        "schema": "tuf-offline-observation-extension/v1",
        "record_id": RECORD_ID,
        "decision": "approved",
        "node_id": node_id,
        "target": {
            "path": PRIMARY_TARGET_PATH,
            "firmware_version": FIRMWARE_VERSION,
            "digest": primary_digest,
        },
        "observation_deadline": deadline_value.isoformat(),
        "issued_at": datetime(
            2026, 12, 8, 1, 0, 0, tzinfo=timezone(timedelta(hours=8))
        ).isoformat(),
        "approver_group": APPROVER_GROUP,
        "rationale": (
            "Approval group extends the installation observation window for "
            "the primary 1.0.0 firmware digest bound to this isolated node "
            "and trust snapshot. The same-version secondary artifact is not "
            "covered."
        ),
        "trust_snapshot": {
            "root_version": root_metadata.signed.version,
            "snapshot_version": snapshot_metadata.signed.version,
            "targets_version": targets_metadata.signed.version,
            "snapshot_digest": snapshot_digest,
        },
    }
    (approvals_dir / RECORDS_FILENAME).write_text(
        json.dumps(
            {"schema": record["schema"], "records": [record]},
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    return BuiltImage(
        root_dir=root_dir,
        node_id=node_id,
        primary_path=PRIMARY_TARGET_PATH,
        secondary_path=SECONDARY_TARGET_PATH,
        primary_digest=primary_digest,
        secondary_digest=secondary_digest,
        snapshot_digest=snapshot_digest,
        record_id=RECORD_ID,
        deadline=deadline_value,
    )


def main() -> int:
    """Build a sample image under ``./sample_image`` and print its digests."""
    output = Path(__file__).resolve().parent / "sample_image"
    built = build_approval_image(output)
    print(f"Built offline approval image at {built.root_dir}")
    print(f"  approved digest  ({built.primary_path}): {built.primary_digest}")
    print(
        f"  pending digest   ({built.secondary_path}): {built.secondary_digest}"
    )
    print(f"  trust snapshot digest: {built.snapshot_digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
