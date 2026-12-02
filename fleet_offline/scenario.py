"""Deterministic vehicle-fleet scenario: TUF repository state and temp cache.

The fixture simulates the repository side of an automotive OTA program and
then seeds a *temporary* metadata cache with exactly the bytes an updater
would have verified and cached before the shift. One required delegated
role (``vx300-release``) is deliberately absent from the cache to exercise
the missing-role impact path.

All timestamps are logical clock values in Asia/Shanghai so that the two
reports are reproducible without depending on the real wall clock.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from securesystemslib.signer import CryptoSigner

from fleet_offline.model import Device, FleetScope
from tuf.api.metadata import (
    TOP_LEVEL_ROLE_NAMES,
    DelegatedRole,
    Delegations,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

CST = timezone(timedelta(hours=8), name="Asia/Shanghai")

# --- Logical timeline (all times are the scenario's logical clock) ---------
PLAN_AT = datetime(2026, 12, 3, 18, 0, tzinfo=CST)
HANDOVER_AT = datetime(2026, 12, 3, 18, 30, tzinfo=CST)
CONFIRM_AT = datetime(2026, 12, 4, 8, 20, tzinfo=CST)
PLAN_TTL = timedelta(hours=15)
PLAN_VALID_UNTIL = PLAN_AT + PLAN_TTL  # 2026-12-04 09:00 +08:00
LATE_REPLAY_AT = datetime(2026, 12, 4, 9, 40, tzinfo=CST)
METADATA_EXPIRES_AT = datetime(2026, 12, 17, 23, 59, tzinfo=CST)
METADATA_EXPIRED_PROBE_AT = datetime(2026, 12, 18, 9, 0, tzinfo=CST)

#: TUF metadata expiry is stored as UTC by the metadata API; this is the
#: same logical deadline as ``METADATA_EXPIRES_AT`` expressed in UTC.
METADATA_EXPIRES_UTC = METADATA_EXPIRES_AT.astimezone(UTC)

PLAN_ID = "FLEET-PLAN-20261203-EVENING"

#: Delegated role whose metadata file is not present in the offline cache.
MISSING_CACHE_ROLES: tuple[str, ...] = ("vx300-release",)


@dataclass(frozen=True)
class FirmwareSpec:
    """One firmware target and its business applicability/approval data."""

    path: str
    role: str
    firmware_version: str
    models: tuple[str, ...]
    batches: tuple[str, ...]
    approval_status: str
    approval_id: str | None
    approved_by: str | None
    approved_at: str | None
    payload_seed: str


DEVICES: list[Device] = [
    Device("VX100-B09-01", "VX-100", "MB-2026-09", "华东-杭州车场"),
    Device("VX100-B09-02", "VX-100", "MB-2026-09", "华东-杭州车场"),
    Device("VX100-B10-01", "VX-100", "MB-2026-10", "华东-宁波车场"),
    Device("VX100-B10-02", "VX-100", "MB-2026-10", "华东-宁波车场"),
    Device("VX100-B11-01", "VX-100", "MB-2026-11", "华南-深圳车场"),
    Device("VX200-B09-01", "VX-200", "MB-2026-09", "华北-北京车场"),
    Device("VX200-B10-01", "VX-200", "MB-2026-10", "华北-天津车场"),
    Device("VX200-B11-01", "VX-200", "MB-2026-11", "华北-北京车场"),
    Device("VX200-B11-02", "VX-200", "MB-2026-11", "华北-石家庄车场"),
    Device("VX200-B12-01", "VX-200", "MB-2026-12", "西南-成都车场"),
    Device("VX300-B11-01", "VX-300", "MB-2026-11", "华南-广州车场"),
    Device("VX300-B11-02", "VX-300", "MB-2026-11", "华南-广州车场"),
    Device("VX400-B12-01", "VX-400", "MB-2026-12", "西南-重庆车场"),
]

FIRMWARE_SPECS: list[FirmwareSpec] = [
    FirmwareSpec(
        path="firmware/vx100/b2026-09/fw-2.4.1.bin",
        role="vx100-release",
        firmware_version="2.4.1",
        models=("VX-100",),
        batches=("MB-2026-09", "MB-2026-10"),
        approval_status="approved",
        approval_id="APV-2026-118",
        approved_by="车辆版本批准委员会",
        approved_at="2026-12-01T10:15:00+08:00",
        payload_seed="vx100-firmware-2.4.1",
    ),
    FirmwareSpec(
        path="firmware/vx200/b2026-09/fw-3.1.2.bin",
        role="vx200-release",
        firmware_version="3.1.2",
        models=("VX-200",),
        batches=(
            "MB-2026-09",
            "MB-2026-10",
            "MB-2026-11",
        ),
        approval_status="approved",
        approval_id="APV-2026-119",
        approved_by="车辆版本批准委员会",
        approved_at="2026-12-01T11:05:00+08:00",
        payload_seed="vx200-firmware-3.1.2",
    ),
    FirmwareSpec(
        path="firmware/vx200/b2026-12/fw-3.1.3-rc.bin",
        role="vx200-release",
        firmware_version="3.1.3-rc",
        models=("VX-200",),
        batches=("MB-2026-12",),
        approval_status="pending",
        approval_id=None,
        approved_by=None,
        approved_at=None,
        payload_seed="vx200-firmware-3.1.3-rc",
    ),
    FirmwareSpec(
        path="firmware/vx300/b2026-11/fw-1.0.5.bin",
        role="vx300-release",
        firmware_version="1.0.5",
        models=("VX-300",),
        batches=("MB-2026-11",),
        approval_status="approved",
        approval_id="APV-2026-120",
        approved_by="车辆版本批准委员会",
        approved_at="2026-12-02T15:40:00+08:00",
        payload_seed="vx300-firmware-1.0.5",
    ),
]

DELEGATED_ROLE_NAMES: tuple[str, ...] = (
    "vx100-release",
    "vx200-release",
    "vx300-release",
)


@dataclass
class ScenarioBundle:
    """Paths and trust material for one reproducible scenario run."""

    workdir: Path
    cache_dir: Path
    target_dir: Path
    root_bytes: bytes
    devices: list[Device]
    specs: list[FirmwareSpec]
    times: dict[str, datetime]
    plan_id: str
    plan_valid_until: datetime
    missing_roles: tuple[str, ...]
    cache_manifest: dict[str, Any]
    keyids: dict[str, str] = field(default_factory=dict)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def firmware_payload(spec: FirmwareSpec) -> bytes:
    """Deterministic fake firmware content for a target specification."""
    return (
        f"automotive-firmware\n"
        f"path={spec.path}\n"
        f"version={spec.firmware_version}\n"
        f"seed={spec.payload_seed}\n"
    ).encode()


def target_custom(spec: FirmwareSpec) -> dict[str, Any]:
    """Build the TUF ``custom`` block carrying scope and approval attributes."""
    return {
        "firmware_version": spec.firmware_version,
        "fleet_scope": {
            "models": list(spec.models),
            "batches": list(spec.batches),
        },
        "approval": {
            "status": spec.approval_status,
            "approval_id": spec.approval_id,
            "approved_by": spec.approved_by,
            "approved_at": spec.approved_at,
            "required_role": spec.role,
        },
    }


def scope_from_path(path: str) -> FleetScope:
    """Derive model/batch hints from the fleet target path convention.

    The convention is ``firmware/<model-token>/<batch-token>/<file>`` where
    ``<model-token>`` looks like ``vx300`` and ``<batch-token>`` like
    ``b2026-11``. This is only used to describe impact for a delegated role
    whose signed metadata is missing from the cache: authoritative scope
    checks always use the verified ``custom.fleet_scope`` payload.
    """
    models: list[str] = []
    batches: list[str] = []
    for part in path.split("/"):
        if any(glob_char in part for glob_char in "*?["):
            continue
        letters = ""
        digits = ""
        for char in part:
            if char.isalpha():
                letters += char
            elif char.isdigit() and letters:
                digits += char
        if letters and digits and len(digits) >= 2 and not part.startswith("b"):
            models.append(f"{letters.upper()}-{digits}")
        if part.startswith("b") and len(part) == 8 and part[1:5].isdigit():
            batches.append(f"MB-{part[1:5]}-{part[6:8]}")
    return FleetScope(tuple(models), tuple(batches))


def _signed_metadata(signed: Any, signer: CryptoSigner) -> Metadata[Any]:
    metadata = Metadata(signed)
    metadata.sign(signer, append=True)
    return metadata


def build_scenario(workdir: Path | None = None) -> ScenarioBundle:
    """Build the repository state and seed a temporary TUF metadata cache.

    Args:
        workdir: Directory for the temporary scenario tree. A new ``mkdtemp``
            directory under ``$TMPDIR`` is created when omitted.

    Returns:
        A :class:`ScenarioBundle` with cache path, trusted root bytes and
        the deterministic fleet data.
    """
    if workdir is None:
        workdir = Path(tempfile.mkdtemp(prefix="fleet-offline-shift-"))
    workdir.mkdir(parents=True, exist_ok=True)
    cache_dir = workdir / "metadata-cache"
    target_dir = workdir / "targets"
    cache_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    role_names = (*TOP_LEVEL_ROLE_NAMES, *DELEGATED_ROLE_NAMES)
    signers = {role: CryptoSigner.generate_ed25519() for role in role_names}
    keyids = {role: signers[role].public_key.keyid for role in role_names}

    # --- Root: trust anchor for the four top-level roles ------------------
    root_signed = Root(expires=METADATA_EXPIRES_UTC, consistent_snapshot=False)
    for role in TOP_LEVEL_ROLE_NAMES:
        root_signed.add_key(signers[role].public_key, role)
    root_bytes = _signed_metadata(root_signed, signers["root"]).to_bytes(
        JSONSerializer()
    )
    (cache_dir / "root.json").write_bytes(root_bytes)

    # --- Delegated release roles: each signs its firmware targets ---------
    role_metadata_bytes: dict[str, bytes] = {}
    for role in DELEGATED_ROLE_NAMES:
        role_targets: dict[str, TargetFile] = {}
        for spec in FIRMWARE_SPECS:
            if spec.role != role:
                continue
            payload = firmware_payload(spec)
            target_path = target_dir / spec.path
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(payload)
            role_targets[spec.path] = TargetFile(
                length=len(payload),
                hashes={"sha256": sha256_hex(payload)},
                path=spec.path,
                unrecognized_fields={"custom": target_custom(spec)},
            )
        role_signed = Targets(
            version=1,
            expires=METADATA_EXPIRES_UTC,
            targets=role_targets,
        )
        role_md = _signed_metadata(role_signed, signers[role])
        role_metadata_bytes[role] = role_md.to_bytes(JSONSerializer())

    # --- Top-level targets: delegation graph with path-scoped roles -------
    delegation_keys: dict[str, Any] = {}
    delegated_roles: dict[str, DelegatedRole] = {}
    for role in DELEGATED_ROLE_NAMES:
        public_key = signers[role].public_key
        delegation_keys[public_key.keyid] = public_key
        paths = [spec.path for spec in FIRMWARE_SPECS if spec.role == role]
        delegated_roles[role] = DelegatedRole(
            name=role,
            keyids=[public_key.keyid],
            threshold=1,
            terminating=False,
            paths=paths,
        )
    targets_signed = Targets(
        version=1,
        expires=METADATA_EXPIRES_UTC,
        targets={},
        delegations=Delegations(keys=delegation_keys, roles=delegated_roles),
    )
    targets_bytes = _signed_metadata(
        targets_signed, signers["targets"]
    ).to_bytes(JSONSerializer())
    (cache_dir / "targets.json").write_bytes(targets_bytes)

    # --- Snapshot: version/hash/length for targets and delegated roles ---
    snapshot_meta: dict[str, Any] = {
        "targets.json": _meta_for_bytes(targets_bytes, version=1)
    }
    for role, blob in role_metadata_bytes.items():
        snapshot_meta[f"{role}.json"] = _meta_for_bytes(blob, version=1)
    snapshot_signed = Snapshot(
        version=1,
        expires=METADATA_EXPIRES_UTC,
        meta=snapshot_meta,
    )
    snapshot_bytes = _signed_metadata(
        snapshot_signed, signers["snapshot"]
    ).to_bytes(JSONSerializer())
    (cache_dir / "snapshot.json").write_bytes(snapshot_bytes)

    # --- Timestamp: pins snapshot version and hashes ----------------------
    timestamp_signed = Timestamp(
        version=1,
        expires=METADATA_EXPIRES_UTC,
        snapshot_meta=_meta_for_bytes(snapshot_bytes, version=1),
    )
    timestamp_bytes = _signed_metadata(
        timestamp_signed, signers["timestamp"]
    ).to_bytes(JSONSerializer())
    (cache_dir / "timestamp.json").write_bytes(timestamp_bytes)

    # --- Seed cached delegated metadata, omitting the required role -------
    cached_role_files: dict[str, str] = {}
    for role, blob in role_metadata_bytes.items():
        if role in MISSING_CACHE_ROLES:
            continue
        cache_file = f"{role}.json"
        (cache_dir / cache_file).write_bytes(blob)
        cached_role_files[role] = cache_file

    roster = [
        {
            "device_id": device.device_id,
            "model": device.model,
            "batch": device.batch,
            "site": device.site,
        }
        for device in DEVICES
    ]
    (workdir / "fleet_roster.json").write_text(
        json.dumps(
            {
                "roster_version": "2026-12-03-shift",
                "source": "车载设备管理平台离线导出",
                "devices": roster,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    cache_files = [
        {
            "file": name,
            "sha256": sha256_hex((cache_dir / name).read_bytes()),
            "length": (cache_dir / name).stat().st_size,
        }
        for name in (
            "root.json",
            "timestamp.json",
            "snapshot.json",
            "targets.json",
            *cached_role_files.values(),
        )
    ]
    manifest = {
        "cache_kind": "python-tuf verified metadata cache (offline scenario)",
        "plan_id": PLAN_ID,
        "logical_build_time": PLAN_AT.isoformat(),
        "cache_dir": str(cache_dir),
        "trust_anchor": "root.json (embedded as bootstrap root bytes)",
        "files": cache_files,
        "delegated_roles": [
            {
                "role": role,
                "cache_file": cached_role_files.get(role),
                "cached": role in cached_role_files,
                "keyid": keyids[role],
                "paths": [
                    spec.path for spec in FIRMWARE_SPECS if spec.role == role
                ],
            }
            for role in DELEGATED_ROLE_NAMES
        ],
        "missing_roles": list(MISSING_CACHE_ROLES),
        "note": (
            "vx300-release.json is intentionally not cached: operations "
            "must still plan all verifiable devices and report the devices "
            "affected by the missing required role."
        ),
    }
    (cache_dir / "cache_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    times = {
        "plan_at": PLAN_AT.isoformat(),
        "handover_at": HANDOVER_AT.isoformat(),
        "confirm_at": CONFIRM_AT.isoformat(),
        "plan_valid_until": PLAN_VALID_UNTIL.isoformat(),
        "late_replay_at": LATE_REPLAY_AT.isoformat(),
        "metadata_expires_at": METADATA_EXPIRES_AT.isoformat(),
        "metadata_expired_probe_at": METADATA_EXPIRED_PROBE_AT.isoformat(),
    }

    return ScenarioBundle(
        workdir=workdir,
        cache_dir=cache_dir,
        target_dir=target_dir,
        root_bytes=root_bytes,
        devices=list(DEVICES),
        specs=list(FIRMWARE_SPECS),
        times=times,
        plan_id=PLAN_ID,
        plan_valid_until=PLAN_VALID_UNTIL,
        missing_roles=MISSING_CACHE_ROLES,
        cache_manifest=manifest,
        keyids=keyids,
    )


def _meta_for_bytes(data: bytes, version: int) -> MetaFile:
    """Build a snapshot/timestamp MetaFile pinning version, length and hash."""
    return MetaFile(
        version=version,
        length=len(data),
        hashes={"sha256": sha256_hex(data)},
    )
