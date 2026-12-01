# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline media release switch with sign-off evidence and crash recovery.

Edge sites receive a complete release on physical media (a "media bundle").
A bundle contains a complete TUF repository (``metadata/`` and ``targets/``)
plus a signed sign-off receipt (``receipt.json``) that binds every file to a
sha256 manifest and the release identity.

The site exposes exactly one release to clients through a single atomic
pointer (the ``current`` symlink).  Imported media is first copied into a
private ``staging/`` area and verified (receipt signature, manifest hashes,
TUF metadata signatures and target hashes).  The verified tree is then moved
into an immutable ``releases/<release_id>/`` directory and the pointer is
swapped with one ``rename(2)``.  Because metadata and targets of a release
live in one versioned directory, clients can never observe old metadata next
to new targets.

Every transition is recorded in a per-switch JSON record that is written
atomically and fsynced.  ``recover()`` reconciles the record with the actual
pointer after a process abort at the switch point: a complete switch can be
resumed and confirmed, or the incomplete switch can be cleaned up and the
previous confirmed release restored and re-checked.

The module also provides a small command line interface used by the fault
injection tests::

    python -m tuf.offline_switch switch --site SITE --media BUNDLE \
        --receipt-key KEYS.json --fault-at before_pointer_swap
    python -m tuf.offline_switch recover --site SITE --receipt-key KEYS.json

This module is not part of the stable python-tuf API.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import tarfile
import tempfile
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from securesystemslib.exceptions import (
    UnverifiedSignatureError as SslibUnverifiedSignatureError,
)
from securesystemslib.signer import Key, Signature, Signer

from tuf.api.metadata import Metadata, Root, Snapshot, Targets, Timestamp

try:  # pragma: no cover - platform specific import
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

LOGGER = logging.getLogger(__name__)

POINTER_NAME = "current"
RELEASES_DIRNAME = "releases"
STAGING_DIRNAME = "staging"
STATE_DIRNAME = "state"
HISTORY_DIRNAME = "history"
SIGNOFF_LOG_NAME = "signoff-log.jsonl"
LOCK_NAME = "switch.lock"
METADATA_DIRNAME = "metadata"
TARGETS_DIRNAME = "targets"
RECEIPT_NAME = "receipt.json"
RECORD_NAME = "switch.json"

RECEIPT_FORMAT_VERSION = 1
HASH_ALGORITHM = "sha256"
RELEASE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

FAULT_BEFORE_SWAP = "before_pointer_swap"
FAULT_AFTER_SWAP = "after_pointer_swap"
FAULT_POINTS = (FAULT_BEFORE_SWAP, FAULT_AFTER_SWAP)


class SwitchPhase:
    """Lifecycle phases of a single media switch record."""

    STAGED = "STAGED"
    VERIFIED = "VERIFIED"
    SWITCHING = "SWITCHING"
    SWITCHED = "SWITCHED"
    CONFIRMED = "CONFIRMED"
    ROLLED_BACK = "ROLLED_BACK"
    CLEANED = "CLEANED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


TERMINAL_PHASES = frozenset(
    {
        SwitchPhase.CONFIRMED,
        SwitchPhase.ROLLED_BACK,
        SwitchPhase.CLEANED,
        SwitchPhase.REJECTED,
        SwitchPhase.FAILED,
    }
)


class OfflineSwitchError(Exception):
    """Base class for all offline release switch failures."""


class SignOffError(OfflineSwitchError):
    """The sign-off receipt is missing, malformed or not trusted."""


class BundleIntegrityError(OfflineSwitchError):
    """The media bundle manifest does not match its contents."""


class RepositoryVerificationError(OfflineSwitchError):
    """The bundled TUF repository fails signature or content checks."""


class SwitchStateError(OfflineSwitchError):
    """A switch record or pointer is in an unexpected state."""


class RecoveryError(OfflineSwitchError):
    """Crash recovery could not reconcile the site into a consistent state."""


class RollbackError(OfflineSwitchError):
    """Rollback is not possible from the current site state."""


@dataclasses.dataclass(frozen=True)
class ReceiptFile:
    """One file covered by a sign-off receipt manifest."""

    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation."""
        return {"path": self.path, "sha256": self.sha256, "size": self.size}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptFile:
        """Create a receipt file entry from its dictionary representation."""
        return cls(
            path=str(data["path"]),
            sha256=str(data["sha256"]),
            size=int(data["size"]),
        )


@dataclasses.dataclass(frozen=True)
class SignOffReceipt:
    """Signed evidence that a release bundle was approved for import.

    The receipt is the "sign-off evidence" (签收证据): it names the release,
    the physical media batch, a monotonic sequence number and the complete
    file manifest.  Its canonical JSON encoding is signed by the release
    authority key.
    """

    release_id: str
    media_id: str
    sequence: int
    issued_at: str
    issuer_keyid: str
    files: tuple[ReceiptFile, ...]
    tuf_root_version: int = 1
    receipt_version: int = RECEIPT_FORMAT_VERSION
    note: str | None = None

    def __post_init__(self) -> None:
        _validate_release_id(self.release_id)
        if self.sequence < 1:
            raise SignOffError("receipt sequence must be a positive integer")
        if self.tuf_root_version < 1:
            raise SignOffError("tuf_root_version must be a positive integer")

    def to_dict(self) -> dict[str, Any]:
        """Return the canonical JSON-serializable signed payload."""
        return {
            "receipt_version": self.receipt_version,
            "release_id": self.release_id,
            "media_id": self.media_id,
            "sequence": self.sequence,
            "issued_at": self.issued_at,
            "issuer_keyid": self.issuer_keyid,
            "tuf_root_version": self.tuf_root_version,
            "note": self.note,
            "files": [entry.to_dict() for entry in self.files],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignOffReceipt:
        """Create a receipt from its signed dictionary representation."""
        files = tuple(ReceiptFile.from_dict(entry) for entry in data["files"])
        return cls(
            release_id=str(data["release_id"]),
            media_id=str(data["media_id"]),
            sequence=int(data["sequence"]),
            issued_at=str(data["issued_at"]),
            issuer_keyid=str(data["issuer_keyid"]),
            files=files,
            tuf_root_version=int(data.get("tuf_root_version", 1)),
            receipt_version=int(
                data.get("receipt_version", RECEIPT_FORMAT_VERSION)
            ),
            note=data.get("note"),
        )


@dataclasses.dataclass(frozen=True)
class SwitchEvent:
    """Observation handed to a switch hook at a cutover point."""

    point: str
    switch_id: str
    release_id: str
    pointer_path: Path
    target: str


SwitchHook = Callable[[SwitchEvent], None]


@dataclasses.dataclass
class SwitchRecord:
    """Persistent write-ahead record for one staging/switch attempt."""

    switch_id: str
    release_id: str
    phase: str
    created_at: str
    updated_at: str
    staging_dir: str
    bundle_dir: str
    record_path: str
    media_id: str = ""
    issuer_keyid: str = ""
    receipt_sequence: int = 0
    previous_release_id: str | None = None
    pointer_before: str | None = None
    pointer_after: str | None = None
    release_dir: str | None = None
    operator: str | None = None
    note: str | None = None
    reason: str | None = None
    confirmed_at: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable record."""
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SwitchRecord:
        """Create a record from a dictionary, ignoring unknown fields."""
        known = {field.name for field in dataclasses.fields(cls)}
        return cls(
            **{key: value for key, value in data.items() if key in known}
        )

    def save(self) -> None:
        """Atomically persist the record to its JSON file."""
        _atomic_write_json(Path(self.record_path), self.to_dict())

    @classmethod
    def load(cls, path: Path) -> SwitchRecord:
        """Load a record from its JSON file."""
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


@dataclasses.dataclass(frozen=True)
class RecoveryAction:
    """One reconciliation action performed by ``recover()``."""

    kind: str
    switch_id: str | None
    release_id: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable action."""
        return dataclasses.asdict(self)


@dataclasses.dataclass
class RecoveryReport:
    """Result of a crash-recovery reconciliation run."""

    healthy: bool
    pointer_release: str | None
    actions: list[RecoveryAction]

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable report."""
        return {
            "healthy": self.healthy,
            "pointer_release": self.pointer_release,
            "actions": [action.to_dict() for action in self.actions],
        }


@dataclasses.dataclass(frozen=True)
class RepositoryVerification:
    """Result of validating a complete TUF repository tree."""

    root_version: int
    target_count: int
    target_paths: tuple[str, ...]
    metadata_files: tuple[str, ...]


def _utcnow_iso() -> str:
    """Return a timezone-aware UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def _validate_release_id(release_id: str) -> str:
    """Validate that a release id is a safe single path component."""
    if not isinstance(release_id, str) or not RELEASE_ID_PATTERN.match(
        release_id
    ):
        raise SignOffError(
            f"invalid release_id {release_id!r}: "
            f"must match {RELEASE_ID_PATTERN.pattern}"
        )
    return release_id


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping to the deterministic canonical JSON encoding."""
    return json.dumps(
        dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha256_file(path: Path) -> str:
    """Return the hex sha256 digest of a file, streamed in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_directory(path: Path) -> None:
    """Best-effort fsync of a directory so renames/links are durable."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:  # pragma: no cover - filesystem dependent
        LOGGER.debug("cannot open directory %s for fsync: %s", path, exc)
        return
    try:
        os.fsync(descriptor)
    except OSError as exc:  # pragma: no cover - filesystem dependent
        LOGGER.debug("fsync of directory %s failed: %s", path, exc)
    finally:
        os.close(descriptor)


def _atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    """Write JSON atomically via a temp file, fsync and ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(dict(data), handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except BaseException:
        with suppress(FileNotFoundError):
            temporary.unlink()
        raise


def build_manifest(bundle_dir: Path) -> tuple[ReceiptFile, ...]:
    """Build the signed manifest of every bundle file except the receipt."""
    entries: list[ReceiptFile] = []
    files = sorted(
        (
            path
            for path in bundle_dir.rglob("*")
            if path.is_file() and path.name != RECEIPT_NAME
        ),
        key=lambda path: path.relative_to(bundle_dir).as_posix(),
    )
    for path in files:
        relative = path.relative_to(bundle_dir).as_posix()
        entries.append(
            ReceiptFile(
                path=relative,
                sha256=_sha256_file(path),
                size=path.stat().st_size,
            )
        )
    return tuple(entries)


def read_receipt_file(receipt_path: Path) -> SignOffReceipt:
    """Parse a receipt envelope without verifying its signature."""
    envelope = json.loads(receipt_path.read_text(encoding="utf-8"))
    return SignOffReceipt.from_dict(envelope["signed"])


def build_receipt_envelope(
    receipt: SignOffReceipt, signer: Signer
) -> dict[str, Any]:
    """Sign a receipt and return the ``{signed, signatures}`` envelope.

    The envelope uses the signed-plus-signatures layout used by TUF
    metadata.
    """
    payload = canonical_json_bytes(receipt.to_dict())
    signature = signer.sign(payload)
    return {
        "signed": receipt.to_dict(),
        "signatures": {
            signature.keyid: {
                "keyid": signature.keyid,
                "signature": signature.signature,
            }
        },
    }


def verify_receipt_envelope(
    envelope: Mapping[str, Any], trusted_keys: Mapping[str, Key]
) -> SignOffReceipt:
    """Verify a receipt envelope against the trusted sign-off keys.

    Returns the parsed receipt when at least one signature from a trusted
    key verifies over the canonical signed payload.
    """
    try:
        signed_dict = envelope["signed"]
        signature_dicts = envelope["signatures"]
    except (KeyError, TypeError) as exc:
        raise SignOffError(f"malformed receipt envelope: {exc}") from exc

    receipt = SignOffReceipt.from_dict(signed_dict)
    payload = canonical_json_bytes(signed_dict)
    verified_keyid: str | None = None

    for keyid, signature_dict in signature_dicts.items():
        key = trusted_keys.get(keyid)
        if key is None:
            LOGGER.debug("receipt signature uses untrusted keyid %s", keyid)
            continue
        try:
            signature = Signature(
                keyid=keyid, sig=str(signature_dict["signature"])
            )
            key.verify_signature(signature, payload)
        except SslibUnverifiedSignatureError:
            LOGGER.debug("receipt signature from %s failed verification", keyid)
            continue
        except (KeyError, TypeError, ValueError) as exc:
            LOGGER.debug("malformed receipt signature from %s: %s", keyid, exc)
            continue
        verified_keyid = keyid
        break

    if verified_keyid is None:
        raise SignOffError(
            "receipt has no valid signature from a trusted sign-off key"
        )
    if receipt.issuer_keyid and receipt.issuer_keyid != verified_keyid:
        raise SignOffError(
            f"receipt issuer {receipt.issuer_keyid!r} does not match "
            f"verifying key {verified_keyid!r}"
        )
    return receipt


def verify_receipt_file(
    receipt_path: Path, trusted_keys: Mapping[str, Key]
) -> SignOffReceipt:
    """Load and verify a receipt file."""
    envelope = json.loads(receipt_path.read_text(encoding="utf-8"))
    return verify_receipt_envelope(envelope, trusted_keys)


def verify_manifest(bundle_dir: Path, receipt: SignOffReceipt) -> None:
    """Check that every manifest entry matches the bundle contents exactly."""
    expected = {entry.path: entry for entry in receipt.files}
    for relative in expected:
        parts = Path(relative).parts
        if Path(relative).is_absolute() or ".." in parts:
            raise BundleIntegrityError(f"unsafe manifest path: {relative}")

    actual = {entry.path: entry for entry in build_manifest(bundle_dir)}
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    if missing or extra:
        raise BundleIntegrityError(
            f"manifest mismatch for {bundle_dir}: "
            f"missing={missing} extra={extra}"
        )
    for relative, expected_entry in expected.items():
        actual_entry = actual[relative]
        if (
            actual_entry.sha256 != expected_entry.sha256
            or actual_entry.size != expected_entry.size
        ):
            raise BundleIntegrityError(
                f"manifest hash/size mismatch for {relative}"
            )


def verify_tuf_repository(
    repo_dir: str | os.PathLike[str],
) -> RepositoryVerification:
    """Validate a complete TUF repository tree using its own metadata.

    Checks root self-signature threshold, verifies timestamp/snapshot/
    targets signatures against root delegations, cross-checks snapshot and
    timestamp meta hashes and verifies every target file length and hash.
    """
    root = Path(repo_dir)
    metadata_dir = root / METADATA_DIRNAME
    targets_dir = root / TARGETS_DIRNAME
    try:
        root_metadata = Metadata.from_bytes(
            (metadata_dir / "root.json").read_bytes()
        )
        root_signed = root_metadata.signed
        if not isinstance(root_signed, Root):
            raise RepositoryVerificationError("root.json does not contain Root")

        root_result = root_signed.get_root_verification_result(
            None, root_metadata.signed_bytes, root_metadata.signatures
        )
        if not root_result.verified:
            raise RepositoryVerificationError(
                "root metadata signature threshold is not satisfied"
            )

        role_metadata: dict[str, Metadata[Any]] = {}
        for role, filename, expected_type in (
            (Timestamp.type, "timestamp.json", Timestamp),
            (Snapshot.type, "snapshot.json", Snapshot),
            (Targets.type, "targets.json", Targets),
        ):
            metadata = Metadata.from_bytes(
                (metadata_dir / filename).read_bytes()
            )
            if not isinstance(metadata.signed, expected_type):
                raise RepositoryVerificationError(
                    f"{filename} does not contain {expected_type.type}"
                )
            root_signed.verify_delegate(
                role, metadata.signed_bytes, metadata.signatures
            )
            role_metadata[role] = metadata

        timestamp = role_metadata[Timestamp.type].signed
        snapshot = role_metadata[Snapshot.type].signed
        targets = role_metadata[Targets.type].signed

        targets_bytes = (metadata_dir / "targets.json").read_bytes()
        snapshot_bytes = (metadata_dir / "snapshot.json").read_bytes()
        if "targets.json" not in snapshot.meta:
            raise RepositoryVerificationError(
                "snapshot metadata does not reference targets.json"
            )
        snapshot.meta["targets.json"].verify_length_and_hashes(targets_bytes)
        timestamp.snapshot_meta.verify_length_and_hashes(snapshot_bytes)

        target_paths: list[str] = []
        for target_path, target_file in targets.targets.items():
            target_paths.append(target_path)
            target_location = targets_dir / target_path
            if not target_location.is_file():
                raise RepositoryVerificationError(
                    f"target content is missing: {target_path}"
                )
            target_file.verify_length_and_hashes(target_location.read_bytes())

        return RepositoryVerification(
            root_version=root_signed.version,
            target_count=len(targets.targets),
            target_paths=tuple(sorted(target_paths)),
            metadata_files=(
                "root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json",
            ),
        )
    except RepositoryVerificationError:
        raise
    except Exception as exc:
        raise RepositoryVerificationError(
            f"TUF repository verification failed for {root}: {exc}"
        ) from exc


def create_media_bundle(
    repository_dir: str | os.PathLike[str],
    media_dir: str | os.PathLike[str],
    *,
    release_id: str,
    signer: Signer,
    media_id: str,
    sequence: int = 1,
    issued_at: str | None = None,
    note: str | None = None,
) -> Path:
    """Copy a built TUF repository onto media and write a signed receipt.

    This is the release-side counterpart of
    ``OfflineSwitchManager.stage_media``: the returned directory is the
    bundle root (``receipt.json`` plus the ``metadata/`` and ``targets/``
    trees) that would be carried on physical media.
    """
    repository = Path(repository_dir)
    media = Path(media_dir)
    if media.exists() and any(media.iterdir()):
        raise OfflineSwitchError(
            f"media directory must not exist or must be empty: {media}"
        )
    media.mkdir(parents=True, exist_ok=True)

    for dirname in (METADATA_DIRNAME, TARGETS_DIRNAME):
        source = repository / dirname
        if not source.is_dir():
            raise OfflineSwitchError(
                "source repository is missing "
                f"{dirname}/ directory: {repository}"
            )
        shutil.copytree(source, media / dirname, copy_function=shutil.copy2)

    verification = verify_tuf_repository(media)
    receipt = SignOffReceipt(
        release_id=_validate_release_id(release_id),
        media_id=media_id,
        sequence=sequence,
        issued_at=issued_at or _utcnow_iso(),
        issuer_keyid=signer.public_key.keyid,
        files=build_manifest(media),
        tuf_root_version=verification.root_version,
        note=note,
    )
    envelope = build_receipt_envelope(receipt, signer)
    _atomic_write_json(media / RECEIPT_NAME, envelope)
    verify_receipt_file(
        media / RECEIPT_NAME, {signer.public_key.keyid: signer.public_key}
    )
    return media


def pack_media_bundle(
    media_dir: str | os.PathLike[str], archive_path: str | os.PathLike[str]
) -> Path:
    """Pack a media bundle directory into a gzip-compressed tar archive."""
    media = Path(media_dir)
    archive = Path(archive_path)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(media, arcname=media.name, recursive=True)
    return archive


def write_receipt_key_file(
    public_key: Key, path: str | os.PathLike[str]
) -> Path:
    """Write a ``{keyid: key_dict}`` trust file consumable by the CLI."""
    destination = Path(path)
    _atomic_write_json(destination, {public_key.keyid: public_key.to_dict()})
    return destination


def load_receipt_keys(path: str | os.PathLike[str] | None) -> dict[str, Key]:
    """Load trusted receipt public keys from a ``{keyid: key_dict}`` file."""
    if path is None:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {
        keyid: Key.from_dict(keyid, key_dict)
        for keyid, key_dict in data.items()
    }


class OfflineSwitchManager:
    """Manage staging, atomic switch, confirmation and recovery at one site.

    The site layout is::

        <site_root>/
            current -> releases/<release_id>   # atomic client-visible pointer
            releases/<release_id>/            # immutable complete releases
            staging/<switch_id>/bundle/       # imported media being processed
            state/switch.lock
            state/signoff-log.jsonl           # append-only sign-off history
            state/history/<switch_id>.json    # archived terminal records
    """

    def __init__(
        self,
        site_root: str | os.PathLike[str],
        trusted_receipt_keys: Iterable[Key] | Mapping[str, Key] | None = None,
    ) -> None:
        self.root = Path(site_root)
        self.releases_dir = self.root / RELEASES_DIRNAME
        self.staging_dir = self.root / STAGING_DIRNAME
        self.state_dir = self.root / STATE_DIRNAME
        self.history_dir = self.state_dir / HISTORY_DIRNAME
        self.log_path = self.state_dir / SIGNOFF_LOG_NAME
        self.active_path = self.root / POINTER_NAME
        self._trusted_keys = self._normalize_keys(trusted_receipt_keys)

        self.releases_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _normalize_keys(
        keys: Iterable[Key] | Mapping[str, Key] | None,
    ) -> dict[str, Key]:
        if keys is None:
            return {}
        if isinstance(keys, Mapping):
            return dict(keys)
        return {key.keyid: key for key in keys}

    @contextmanager
    def _lock(self) -> Iterator[None]:
        """Acquire the site-wide switch lock (released on process exit)."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_handle = (self.state_dir / LOCK_NAME).open("a+", encoding="utf-8")
        try:
            if fcntl is not None:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            lock_handle.close()

    # ------------------------------------------------------------------
    # Pointer and record helpers
    # ------------------------------------------------------------------

    def _read_pointer(self) -> str | None:
        if self.active_path.is_symlink():
            return os.readlink(self.active_path)
        if self.active_path.exists():
            raise SwitchStateError(
                f"{self.active_path} exists but is not a symlink; "
                "refusing to manage a non-atomic pointer"
            )
        return None

    def _pointer_release_id(self) -> str | None:
        target = self._read_pointer()
        if target is None:
            return None
        parts = Path(target).parts
        if len(parts) == 2 and parts[0] == RELEASES_DIRNAME:
            return parts[1]
        return None

    def _release_dir(self, release_id: str) -> Path:
        return self.releases_dir / _validate_release_id(release_id)

    def _swap_pointer(
        self,
        target: str,
        *,
        hook: SwitchHook | None = None,
        switch_id: str = "",
        release_id: str = "",
    ) -> None:
        """Atomically repoint ``current`` at ``target`` via rename(2)."""
        temporary_link = self.root / (
            f".{POINTER_NAME}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        if temporary_link.is_symlink() or temporary_link.exists():
            temporary_link.unlink()
        os.symlink(target, temporary_link)
        _fsync_directory(self.root)

        if hook is not None:
            hook(
                SwitchEvent(
                    FAULT_BEFORE_SWAP,
                    switch_id,
                    release_id,
                    self.active_path,
                    target,
                )
            )

        os.replace(temporary_link, self.active_path)
        _fsync_directory(self.root)

        if hook is not None:
            hook(
                SwitchEvent(
                    FAULT_AFTER_SWAP,
                    switch_id,
                    release_id,
                    self.active_path,
                    target,
                )
            )

    def _append_log(
        self, event: str, record: SwitchRecord, **extra: object
    ) -> None:
        entry: dict[str, Any] = {
            "timestamp": _utcnow_iso(),
            "event": event,
            "switch_id": record.switch_id,
            "release_id": record.release_id,
            "previous_release_id": record.previous_release_id,
            "issuer_keyid": record.issuer_keyid,
            "media_id": record.media_id,
            "operator": record.operator,
            "note": record.note,
            "reason": record.reason,
        }
        entry.update(extra)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        _fsync_directory(self.state_dir)

    def _archive_record(self, record: SwitchRecord) -> Path:
        destination = self.history_dir / f"{record.switch_id}.json"
        _atomic_write_json(destination, record.to_dict())
        return destination

    def _record_path(self, switch_id: str) -> Path:
        return self.staging_dir / switch_id / RECORD_NAME

    def get_record(self, switch_id: str) -> SwitchRecord:
        """Load a staged switch record by id."""
        path = self._record_path(switch_id)
        if not path.is_file():
            raise SwitchStateError(f"no staged switch record: {switch_id}")
        return SwitchRecord.load(path)

    def list_staging(self) -> list[SwitchRecord]:
        """Return all non-archived staging records, oldest first."""
        records = [
            SwitchRecord.load(path)
            for path in self.staging_dir.glob(f"*/{RECORD_NAME}")
        ]
        return sorted(records, key=lambda record: record.created_at)

    def list_history(self) -> list[SwitchRecord]:
        """Return all archived switch records, oldest first."""
        records = [
            SwitchRecord.load(path) for path in self.history_dir.glob("*.json")
        ]
        return sorted(
            records,
            key=lambda record: record.confirmed_at or record.updated_at,
        )

    def _resolve_staged_record(self, switch_id: str | None) -> SwitchRecord:
        if switch_id is not None:
            return self.get_record(switch_id)
        records = self.list_staging()
        if not records:
            raise SwitchStateError("no staged switch to commit")
        return records[-1]

    def _latest_confirmed_history(
        self, *, exclude_release: str | None = None
    ) -> SwitchRecord | None:
        confirmed = [
            record
            for record in self.list_history()
            if record.phase == SwitchPhase.CONFIRMED
            and record.release_id != exclude_release
        ]
        return confirmed[-1] if confirmed else None

    def _verify_release_dir(
        self, release_path: Path
    ) -> tuple[SignOffReceipt, RepositoryVerification]:
        receipt_path = release_path / RECEIPT_NAME
        if self._trusted_keys:
            receipt = verify_receipt_file(receipt_path, self._trusted_keys)
        else:
            LOGGER.warning(
                "no trusted sign-off keys configured; skipping receipt "
                "signature verification for %s",
                release_path,
            )
            receipt = read_receipt_file(receipt_path)
        verify_manifest(release_path, receipt)
        verification = verify_tuf_repository(release_path)
        return receipt, verification

    # ------------------------------------------------------------------
    # Stage
    # ------------------------------------------------------------------

    def stage_media(self, media: str | os.PathLike[str]) -> SwitchRecord:
        """Copy media into staging and verify its sign-off evidence.

        The media may be a bundle directory or a gzip tar archive produced
        by :func:`pack_media_bundle`.  On success the returned record is in
        phase ``VERIFIED`` and ready for :meth:`commit`.  Invalid evidence
        leaves a ``REJECTED`` record in staging for inspection.
        """
        with self._lock():
            return self._stage_locked(Path(media))

    def _stage_locked(self, media: Path) -> SwitchRecord:
        now = _utcnow_iso()
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        switch_id = f"sw_{timestamp}_{uuid.uuid4().hex[:10]}"
        staging_switch = self.staging_dir / switch_id
        staging_switch.mkdir(parents=True, exist_ok=True)
        bundle_root = staging_switch / "bundle"

        if media.is_dir():
            shutil.copytree(media, bundle_root, copy_function=shutil.copy2)
        elif media.is_file() and tarfile.is_tarfile(media):
            bundle_root.mkdir()
            self._safe_extract_tar(media, bundle_root)
        else:
            raise OfflineSwitchError(
                f"media path is neither a directory nor a tar archive: {media}"
            )

        if not (bundle_root / RECEIPT_NAME).is_file():
            wrappers = [
                child
                for child in bundle_root.iterdir()
                if child.is_dir() and (child / RECEIPT_NAME).is_file()
            ]
            if len(wrappers) == 1:
                bundle_root = wrappers[0]
            else:
                raise SignOffError(
                    f"media bundle at {media} does not contain {RECEIPT_NAME}"
                )

        record = SwitchRecord(
            switch_id=switch_id,
            release_id="",
            phase=SwitchPhase.STAGED,
            created_at=now,
            updated_at=now,
            staging_dir=str(staging_switch),
            bundle_dir=str(bundle_root),
            record_path=str(staging_switch / RECORD_NAME),
        )

        try:
            envelope = json.loads(
                (bundle_root / RECEIPT_NAME).read_text("utf-8")
            )
            receipt = verify_receipt_envelope(envelope, self._trusted_keys)
            verify_manifest(bundle_root, receipt)
            verification = verify_tuf_repository(bundle_root)
        except OfflineSwitchError as exc:
            record.phase = SwitchPhase.REJECTED
            record.error = f"{type(exc).__name__}: {exc}"
            record.updated_at = _utcnow_iso()
            record.save()
            LOGGER.error("staging rejected switch %s: %s", switch_id, exc)
            raise

        record.release_id = receipt.release_id
        record.media_id = receipt.media_id
        record.issuer_keyid = receipt.issuer_keyid
        record.receipt_sequence = receipt.sequence
        record.phase = SwitchPhase.VERIFIED
        record.updated_at = _utcnow_iso()
        record.note = receipt.note
        record.save()
        LOGGER.info(
            "staged release %s (%d targets, root v%d) as %s",
            receipt.release_id,
            verification.target_count,
            verification.root_version,
            switch_id,
        )
        return record

    @staticmethod
    def _safe_extract_tar(archive: Path, destination: Path) -> None:
        """Extract a tar archive while rejecting path traversal members."""
        destination_resolved = destination.resolve()
        with tarfile.open(archive, "r:*") as tar:
            for member in tar.getmembers():
                member_target = (destination / member.name).resolve()
                try:
                    member_target.relative_to(destination_resolved)
                except ValueError as exc:
                    raise BundleIntegrityError(
                        f"refusing unsafe tar member: {member.name}"
                    ) from exc
            try:
                tar.extractall(destination, filter="data")
            except TypeError:
                # Python < 3.12 has no filter argument; members were already
                # validated for path traversal above.
                tar.extractall(destination)  # noqa: S202

    # ------------------------------------------------------------------
    # Switch (atomic cutover)
    # ------------------------------------------------------------------

    def commit(
        self,
        switch_id: str | None = None,
        *,
        hook: SwitchHook | None = None,
    ) -> SwitchRecord:
        """Materialize the verified release and atomically swap the pointer.

        The optional hook is invoked at the two cutover points and can be
        used by fault injection to abort the process mid-switch.
        """
        with self._lock():
            return self._commit_locked(switch_id, hook=hook)

    def _commit_locked(
        self,
        switch_id: str | None,
        *,
        hook: SwitchHook | None,
    ) -> SwitchRecord:
        record = self._resolve_staged_record(switch_id)
        if record.phase not in {
            SwitchPhase.VERIFIED,
            SwitchPhase.SWITCHING,
            SwitchPhase.SWITCHED,
        }:
            raise SwitchStateError(
                f"switch {record.switch_id} is phase {record.phase}; "
                "commit requires VERIFIED/SWITCHING/SWITCHED"
            )

        record.previous_release_id = self._pointer_release_id()
        record.pointer_before = self._read_pointer()
        record.phase = SwitchPhase.SWITCHING
        record.error = None
        record.updated_at = _utcnow_iso()
        record.save()

        self._materialize_release(record)
        record.release_dir = str(self._release_dir(record.release_id))
        record.updated_at = _utcnow_iso()
        record.save()

        self._swap_pointer(
            f"{RELEASES_DIRNAME}/{record.release_id}",
            hook=hook,
            switch_id=record.switch_id,
            release_id=record.release_id,
        )

        record.pointer_after = self._read_pointer()
        record.phase = SwitchPhase.SWITCHED
        record.updated_at = _utcnow_iso()
        record.save()
        LOGGER.info(
            "switch %s now points at %s (was %s)",
            record.switch_id,
            record.release_id,
            record.previous_release_id,
        )
        return record

    def _materialize_release(self, record: SwitchRecord) -> None:
        """Move the verified bundle into the immutable releases directory."""
        release_dir = self._release_dir(record.release_id)
        temporary_dir = self.releases_dir / f".tmp-{record.switch_id}"

        if release_dir.is_symlink() or release_dir.exists():
            # Retry after a crash that completed the materialization.
            verify_tuf_repository(release_dir)
            return

        if temporary_dir.exists():
            os.rename(temporary_dir, release_dir)
            _fsync_directory(self.releases_dir)
            return

        bundle = Path(record.bundle_dir)
        if not bundle.is_dir():
            raise SwitchStateError(
                f"staged bundle {bundle} is gone; release "
                f"{record.release_id} was not materialized"
            )

        os.rename(bundle, temporary_dir)
        _fsync_directory(Path(record.staging_dir))
        os.rename(temporary_dir, release_dir)
        _fsync_directory(self.releases_dir)

    # ------------------------------------------------------------------
    # Confirmation and rollback
    # ------------------------------------------------------------------

    def confirm(
        self,
        switch_id: str | None = None,
        *,
        operator: str | None = None,
        note: str | None = None,
    ) -> SwitchRecord:
        """Re-verify the live tree and record operator/sign-off confirmation."""
        with self._lock():
            return self._confirm_locked(switch_id, operator=operator, note=note)

    def _confirm_locked(
        self,
        switch_id: str | None,
        *,
        operator: str | None = None,
        note: str | None = None,
    ) -> SwitchRecord:
        record = self._resolve_staged_record(switch_id)
        if record.phase not in {SwitchPhase.SWITCHED, SwitchPhase.SWITCHING}:
            raise SwitchStateError(
                f"switch {record.switch_id} is phase {record.phase}; "
                "confirm requires SWITCHED (or an interrupted SWITCHING record)"
            )

        pointer_release = self._pointer_release_id()
        if pointer_release != record.release_id:
            raise SwitchStateError(
                f"active pointer is {pointer_release!r}, expected "
                f"{record.release_id!r}; refusing to confirm"
            )

        receipt, verification = self._verify_release_dir(self.active_path)

        now = _utcnow_iso()
        record.phase = SwitchPhase.CONFIRMED
        record.confirmed_at = now
        record.operator = operator
        if note is not None:
            record.note = note
        record.updated_at = now
        record.error = None
        record.save()
        self._append_log(
            "CONFIRMED",
            record,
            target_count=verification.target_count,
            root_version=verification.root_version,
            receipt_issuer=receipt.issuer_keyid,
        )
        self._archive_record(record)
        shutil.rmtree(record.staging_dir, ignore_errors=True)
        LOGGER.info(
            "confirmed release %s via switch %s",
            record.release_id,
            record.switch_id,
        )
        return record

    def rollback(
        self,
        *,
        reason: str,
        switch_id: str | None = None,
        operator: str | None = None,
    ) -> SwitchRecord:
        """Restore the previous confirmed release and re-check it."""
        with self._lock():
            return self._rollback_locked(
                reason=reason, switch_id=switch_id, operator=operator
            )

    def _rollback_locked(
        self, *, reason: str, switch_id: str | None, operator: str | None
    ) -> SwitchRecord:
        if switch_id is not None:
            record_path = self.history_dir / f"{switch_id}.json"
            if not record_path.is_file():
                raise RollbackError(f"no archived switch record: {switch_id}")
            record = SwitchRecord.load(record_path)
        else:
            record = self._latest_confirmed_history()
            if record is None:
                raise RollbackError(
                    "no confirmed release available for rollback"
                )

        if record.phase != SwitchPhase.CONFIRMED:
            raise RollbackError(
                f"switch {record.switch_id} is phase "
                f"{record.phase}, not CONFIRMED"
            )
        previous_id = record.previous_release_id
        if not previous_id:
            raise RollbackError(
                f"release {record.release_id} has no previous release recorded"
            )
        previous_dir = self._release_dir(previous_id)
        if not previous_dir.is_dir():
            raise RollbackError(
                f"previous release directory missing: {previous_dir}"
            )

        self._verify_release_dir(previous_dir)
        self._swap_pointer(
            f"{RELEASES_DIRNAME}/{previous_id}",
            switch_id=record.switch_id,
            release_id=previous_id,
        )
        self._verify_release_dir(self.active_path)

        record.phase = SwitchPhase.ROLLED_BACK
        record.reason = reason
        record.operator = operator
        record.updated_at = _utcnow_iso()
        self._append_log("ROLLBACK", record)
        self._archive_record(record)
        shutil.rmtree(record.staging_dir, ignore_errors=True)
        LOGGER.warning(
            "rolled back %s -> %s: %s", record.release_id, previous_id, reason
        )
        return record

    # ------------------------------------------------------------------
    # Recovery
    # ------------------------------------------------------------------

    def recover(
        self,
        *,
        policy: str = "resume",
        clean_orphans: bool = True,
    ) -> RecoveryReport:
        """Reconcile staged switches and the pointer after an abort.

        ``policy="resume"`` finishes a verified/switching switch when the
        evidence and repository still validate.  ``policy="cleanup"``
        discards incomplete switches and restores the previous confirmed
        release.  Orphan staging directories and temp links are removed
        when ``clean_orphans`` is true.
        """
        if policy not in ("resume", "cleanup"):
            raise ValueError(f"unknown recovery policy: {policy!r}")

        report = RecoveryReport(
            healthy=False,
            pointer_release=self._pointer_release_id(),
            actions=[],
        )
        with self._lock():
            self._remove_stray_pointer_links(report.actions)
            self._reconcile_staging_records(
                policy, clean_orphans, report.actions
            )
            if clean_orphans:
                self._remove_orphan_artifacts(report.actions)
            self._repair_missing_pointer(report.actions)

            try:
                self._verify_release_dir(self.active_path)
            except OfflineSwitchError as exc:
                raise RecoveryError(
                    f"site is not consistent after recovery: {exc}"
                ) from exc

            report.healthy = True
            report.pointer_release = self._pointer_release_id()
            if not report.actions:
                report.actions.append(
                    RecoveryAction(
                        "healthy",
                        None,
                        report.pointer_release,
                        "no recovery action needed",
                    )
                )
            return report

    def _remove_stray_pointer_links(
        self, actions: list[RecoveryAction]
    ) -> None:
        """Remove ``current`` temp symlinks left by an aborted swap."""
        for temporary_link in self.root.glob(f".{POINTER_NAME}.tmp-*"):
            if temporary_link.is_symlink() or temporary_link.exists():
                temporary_link.unlink()
                actions.append(
                    RecoveryAction(
                        "removed_temp_pointer", None, None, temporary_link.name
                    )
                )

    def _reconcile_staging_records(
        self,
        policy: str,
        clean_orphans: bool,
        actions: list[RecoveryAction],
    ) -> None:
        """Reconcile every per-switch record currently in staging."""
        for record_path in sorted(self.staging_dir.glob(f"*/{RECORD_NAME}")):
            record = SwitchRecord.load(record_path)
            if record.phase in {SwitchPhase.CONFIRMED, SwitchPhase.ROLLED_BACK}:
                shutil.rmtree(record.staging_dir, ignore_errors=True)
                continue
            if record.phase in {
                SwitchPhase.REJECTED,
                SwitchPhase.FAILED,
                SwitchPhase.CLEANED,
            }:
                if clean_orphans:
                    self._archive_record(record)
                    shutil.rmtree(record.staging_dir, ignore_errors=True)
                    actions.append(
                        RecoveryAction(
                            "removed_terminal_staging",
                            record.switch_id,
                            record.release_id or None,
                            record.phase,
                        )
                    )
                continue
            self._reconcile_record(record, policy, actions)

    def _remove_orphan_artifacts(self, actions: list[RecoveryAction]) -> None:
        """Remove record-less staging dirs and materialization temp dirs."""
        for child in sorted(self.staging_dir.iterdir()):
            if child.is_dir() and not (child / RECORD_NAME).exists():
                shutil.rmtree(child)
                actions.append(
                    RecoveryAction(
                        "removed_orphan_staging", None, None, child.name
                    )
                )
        for temporary_dir in self.releases_dir.glob(".tmp-*"):
            if temporary_dir.is_dir():
                shutil.rmtree(temporary_dir)
                actions.append(
                    RecoveryAction(
                        "removed_materialization_temp",
                        None,
                        None,
                        temporary_dir.name,
                    )
                )

    def _repair_missing_pointer(self, actions: list[RecoveryAction]) -> None:
        """Recreate the pointer from the latest confirmed release if absent."""
        if self.active_path.is_symlink() or self.active_path.exists():
            return
        latest = self._latest_confirmed_history()
        if latest is None or not self._release_dir(latest.release_id).is_dir():
            return
        self._swap_pointer(f"{RELEASES_DIRNAME}/{latest.release_id}")
        actions.append(
            RecoveryAction(
                "repaired_missing_pointer",
                latest.switch_id,
                latest.release_id,
                "restored latest confirmed release",
            )
        )

    def _reconcile_record(
        self,
        record: SwitchRecord,
        policy: str,
        actions: list[RecoveryAction],
    ) -> None:
        pointer_release = self._pointer_release_id()

        if pointer_release == record.release_id:
            # The atomic pointer swap already happened before the abort.
            try:
                self._verify_release_dir(self.active_path)
                verification_ok = True
                verification_error = ""
            except OfflineSwitchError as exc:
                verification_ok = False
                verification_error = str(exc)

            if policy == "resume" and verification_ok:
                record.phase = SwitchPhase.SWITCHED
                record.pointer_after = self._read_pointer()
                record.updated_at = _utcnow_iso()
                record.save()
                self._confirm_locked(record.switch_id)
                actions.append(
                    RecoveryAction(
                        "recovered_confirmed_after_crash",
                        record.switch_id,
                        record.release_id,
                        "pointer was already cut; post-switch re-check passed",
                    )
                )
                return

            previous_id = record.previous_release_id
            if previous_id is None:
                previous = self._latest_confirmed_history(
                    exclude_release=record.release_id
                )
                previous_id = (
                    previous.release_id if previous is not None else None
                )
            self._restore_previous_after_crash(
                record,
                previous_id,
                reason=(
                    "recovery cleanup after abort at switch point"
                    if policy == "cleanup"
                    else f"post-switch re-check failed: {verification_error}"
                ),
            )
            actions.append(
                RecoveryAction(
                    "restored_previous_after_crash",
                    record.switch_id,
                    previous_id,
                    "pointer crossed but release failed recovery policy",
                )
            )
            return

        # The pointer still references the previous release: the cutover did
        # not happen.
        if policy == "resume":
            completed = self._commit_locked(record.switch_id, hook=None)
            self._confirm_locked(completed.switch_id)
            actions.append(
                RecoveryAction(
                    "resumed_switch_after_crash",
                    record.switch_id,
                    record.release_id,
                    "staged evidence valid; completed atomic switch",
                )
            )
            return

        previous_id = record.previous_release_id or pointer_release
        if previous_id is not None:
            self._verify_release_dir(self._release_dir(previous_id))
            if self._read_pointer() != f"{RELEASES_DIRNAME}/{previous_id}":
                self._swap_pointer(f"{RELEASES_DIRNAME}/{previous_id}")
        self._discard_switch_artifacts(record)
        record.phase = SwitchPhase.CLEANED
        record.reason = "recovery cleanup: incomplete switch discarded"
        record.updated_at = _utcnow_iso()
        record.save()
        self._archive_record(record)
        shutil.rmtree(record.staging_dir, ignore_errors=True)
        actions.append(
            RecoveryAction(
                "cleaned_incomplete_switch",
                record.switch_id,
                record.release_id,
                f"pointer retained at {previous_id}",
            )
        )

    def _restore_previous_after_crash(
        self, record: SwitchRecord, previous_id: str | None, *, reason: str
    ) -> None:
        if previous_id is None:
            raise RecoveryError(
                f"switch {record.switch_id} crossed to {record.release_id} "
                "but no previous release is known for rollback"
            )
        previous_dir = self._release_dir(previous_id)
        self._verify_release_dir(previous_dir)
        self._swap_pointer(
            f"{RELEASES_DIRNAME}/{previous_id}", switch_id=record.switch_id
        )
        self._verify_release_dir(self.active_path)

        record.phase = SwitchPhase.ROLLED_BACK
        record.reason = reason
        record.updated_at = _utcnow_iso()
        record.save()
        self._append_log("RECOVERY_ROLLBACK", record)
        self._archive_record(record)
        self._discard_switch_artifacts(record)
        shutil.rmtree(record.staging_dir, ignore_errors=True)

    def _discard_switch_artifacts(self, record: SwitchRecord) -> None:
        release_dir = self._release_dir(record.release_id)
        shutil.rmtree(release_dir, ignore_errors=True)
        temporary_dir = self.releases_dir / f".tmp-{record.switch_id}"
        shutil.rmtree(temporary_dir, ignore_errors=True)
        shutil.rmtree(record.staging_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operational helpers
    # ------------------------------------------------------------------

    def deploy(
        self,
        media: str | os.PathLike[str],
        *,
        operator: str | None = None,
        note: str | None = None,
        hook: SwitchHook | None = None,
    ) -> SwitchRecord:
        """Stage, switch and confirm a media bundle in one happy-path call."""
        record = self.stage_media(media)
        record = self.commit(record.switch_id, hook=hook)
        return self.confirm(record.switch_id, operator=operator, note=note)

    def purge_switch(self, switch_id: str) -> None:
        """Remove a rejected/terminal staging attempt and its temp release."""
        with self._lock():
            record = self.get_record(switch_id)
            pointer_release = self._pointer_release_id()
            if pointer_release == record.release_id:
                raise SwitchStateError(
                    f"refusing to purge active release {record.release_id}"
                )
            self._discard_switch_artifacts(record)

    def status(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of site state."""
        pointer = self._read_pointer()
        pointer_release = self._pointer_release_id()
        active_valid = False
        active_error: str | None = None
        if self.active_path.is_symlink() or self.active_path.exists():
            try:
                self._verify_release_dir(self.active_path)
                active_valid = True
            except OfflineSwitchError as exc:
                active_error = f"{type(exc).__name__}: {exc}"
        return {
            "site_root": str(self.root),
            "pointer": pointer,
            "active_release": pointer_release,
            "active_valid": active_valid,
            "active_error": active_error,
            "releases": sorted(
                path.name
                for path in self.releases_dir.iterdir()
                if path.is_dir() and not path.name.startswith(".")
            ),
            "staging": [record.to_dict() for record in self.list_staging()],
            "history": [record.switch_id for record in self.list_history()],
        }


def _fault_hook(point: str) -> SwitchHook:
    """Build a hook that kills the process with SIGKILL at ``point``."""

    def hook(event: SwitchEvent) -> None:
        if event.point == point:
            LOGGER.error(
                "FAULT_INJECTION: aborting process at switch point %s", point
            )
            sys.stderr.flush()
            os.kill(os.getpid(), signal.SIGKILL)

    return hook


def _emit_json(payload: object) -> None:
    """Write one JSON result line to stdout (the CLI output contract)."""
    sys.stdout.write(json.dumps(payload, sort_keys=True, default=str) + "\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tuf.offline_switch",
        description="Offline media release switch and crash recovery",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    deploy = subparsers.add_parser(
        "deploy", help="stage, switch and confirm a bundle"
    )
    deploy.add_argument("--site", required=True, type=Path)
    deploy.add_argument("--media", required=True, type=Path)
    deploy.add_argument("--receipt-key", type=Path, default=None)
    deploy.add_argument("--operator", default=None)
    deploy.add_argument("--note", default=None)

    switch = subparsers.add_parser(
        "switch", help="stage and switch a bundle (optionally inject a fault)"
    )
    switch.add_argument("--site", required=True, type=Path)
    switch.add_argument("--media", required=True, type=Path)
    switch.add_argument("--receipt-key", type=Path, default=None)
    switch.add_argument("--operator", default=None)
    switch.add_argument("--note", default=None)
    switch.add_argument(
        "--fault-at",
        choices=FAULT_POINTS,
        default=None,
        help="abort the process with SIGKILL at the named cutover point",
    )

    recover = subparsers.add_parser("recover", help="reconcile after an abort")
    recover.add_argument("--site", required=True, type=Path)
    recover.add_argument("--receipt-key", type=Path, default=None)
    recover.add_argument(
        "--policy", choices=("resume", "cleanup"), default="resume"
    )
    recover.add_argument(
        "--no-clean-orphans",
        action="store_false",
        dest="clean_orphans",
        help="do not remove orphan staging/temp directories",
    )

    status = subparsers.add_parser("status", help="print site status as JSON")
    status.add_argument("--site", required=True, type=Path)
    status.add_argument("--receipt-key", type=Path, default=None)

    rollback = subparsers.add_parser(
        "rollback", help="restore the previous release"
    )
    rollback.add_argument("--site", required=True, type=Path)
    rollback.add_argument("--receipt-key", type=Path, default=None)
    rollback.add_argument("--reason", required=True)
    rollback.add_argument("--switch-id", default=None)
    rollback.add_argument("--operator", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Command line entry point. Returns a process exit code."""
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(name)s: %(message)s"
    )
    parser = _build_parser()
    args = parser.parse_args(argv)
    trusted_keys = load_receipt_keys(args.receipt_key)
    manager = OfflineSwitchManager(args.site, trusted_keys)

    if args.command == "deploy":
        record = manager.deploy(
            args.media, operator=args.operator, note=args.note
        )
        _emit_json({"event": "deployed", **record.to_dict()})
    elif args.command == "switch":
        record = manager.stage_media(args.media)
        hook = _fault_hook(args.fault_at) if args.fault_at is not None else None
        record = manager.commit(record.switch_id, hook=hook)
        if args.fault_at is None:
            record = manager.confirm(
                record.switch_id, operator=args.operator, note=args.note
            )
        _emit_json(
            {
                "event": "switched",
                "switch_id": record.switch_id,
                "release_id": record.release_id,
                "phase": record.phase,
                "pointer": manager._read_pointer(),  # noqa: SLF001
            }
        )
    elif args.command == "recover":
        report = manager.recover(
            policy=args.policy, clean_orphans=args.clean_orphans
        )
        _emit_json(report.to_dict())
    elif args.command == "status":
        _emit_json(manager.status())
    elif args.command == "rollback":
        record = manager.rollback(
            reason=args.reason,
            switch_id=args.switch_id,
            operator=args.operator,
        )
        _emit_json({"event": "rolled_back", **record.to_dict()})
    else:  # pragma: no cover - argparse guarantees a known command
        parser.error(f"unknown command: {args.command}")

    return 0


if __name__ == "__main__":  # pragma: no cover
    try:
        sys.exit(main())
    except OfflineSwitchError as exc:
        LOGGER.error("%s", exc)
        sys.exit(1)
