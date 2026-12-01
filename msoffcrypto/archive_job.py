"""Resumable conversion of selected files into standard encrypted archives.

This module implements the archive requisition workflow described by the
operator scenario:

* ConversionApplication (the 申请单) binds a non-secret ArchivePolicy
  (转换策略) to a list of selected source files.
* Each source is identified by a SourceIdentity (源标识: name, size and
  SHA-256 content digest).
* The converter produces an ECMA-376 (Agile) standard encrypted archive with
  the bundled msoffcrypto crypto stack.
* Every produced archive is verified by a password check and a full decrypt
  round-trip (including the Agile payload integrity HMAC) before the item is
  booked (入账).
* Booking issues a key-free ArchiveReceipt (收据) that binds the policy
  fingerprint, the source identity, the archive result integrity and a unique,
  non-replayable confirmation_id (归档确认).
* ReceiptLedger persists an atomic state snapshot plus an append-only,
  hash-chained receipt journal, so an interrupted operator task can be resumed:
  already booked items keep their original confirmation and are never converted
  or re-confirmed twice.

The encryption password is only ever passed in memory to the converter.  It is
never stored in the ledger, the journal or a receipt.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import hmac
import io
import json
import os
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import zipfile

from msoffcrypto.format.ooxml import OOXMLFile, _is_ooxml
from msoffcrypto.method.ecma376_agile import ECMA376Agile

try:  # POSIX file locking is optional for the cross-platform package.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]


FORMAT_ID = "msoffcrypto.archive-job/1"
POLICY_VERSION = "1.0"

STATUS_REGISTERED = "registered"
STATUS_CONVERTING = "converting"
STATUS_PRODUCED = "produced"
STATUS_VERIFYING = "verifying"
STATUS_BOOKED = "booked"
STATUS_FAILED = "failed"

OUTCOME_BOOKED = "booked"
OUTCOME_ALREADY_BOOKED = "already_booked"
OUTCOME_FAILED = "failed"

# Receipt fields that must never appear: the receipt interface is key-free.
FORBIDDEN_RECEIPT_KEYS = {
    "password",
    "passphrase",
    "secret",
    "secret_key",
    "key",
    "encryption_key",
    "derived_key",
    "private_key",
    "hmac_key",
}


class ArchiveJobError(RuntimeError):
    """Base class for the archive requisition workflow."""


class PolicyError(ArchiveJobError):
    """The conversion policy is unsupported or inconsistent."""


class SourceIdentityError(ArchiveJobError):
    """A source file cannot be identified."""


class ConversionError(ArchiveJobError):
    """Standard archive conversion failed."""


class ArchiveVerificationError(ArchiveJobError):
    """An archive failed password/integrity/round-trip verification."""


class LedgerError(ArchiveJobError):
    """The receipt ledger cannot be read or written."""


class DuplicateConfirmationError(LedgerError):
    """A confirmation would replay an already bound archive confirmation."""


class LedgerTamperedError(LedgerError):
    """The hash-chained receipt journal fails verification."""


class ArchiveIntegrityError(ArchiveJobError):
    """A booked archive is missing or its digest no longer matches the receipt."""


class TaskInterrupted(ArchiveJobError):
    """Raised by fault injection to simulate an operator-task interruption."""


def utc_now_iso() -> str:
    """Return a UTC timestamp with millisecond precision and a Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str], chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    """Return (sha256_hex, size_bytes) for a file."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding used for fingerprints and hash chains."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonical_hash(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def _scan_for_secret_keys(value: Any, path: str = "") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in FORBIDDEN_RECEIPT_KEYS:
                raise LedgerError(f"Receipt must not retain key material at {path or key}")
            _scan_for_secret_keys(child, f"{path}.{key}" if path else str(key))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _scan_for_secret_keys(child, f"{path}[{index}]")


@dataclasses.dataclass(frozen=True)
class ArchivePolicy:
    """Non-secret conversion strategy bound into every receipt.

    The bundled msoffcrypto encryption path produces the ECMA-376 Agile
    profile (AES-256-CBC, SHA-512, 16-byte salts) and exposes the password
    iteration count.  The fields therefore describe exactly the bytes that the
    converter is configured to produce.
    """

    policy_id: str = "ecma376-agile-aes256-sha512-spin100000"
    version: str = POLICY_VERSION
    standard: str = "ECMA-376"
    scheme: str = "agile"
    cipher: str = "AES"
    cipher_mode: str = "CBC"
    key_bits: int = 256
    hash_algorithm: str = "SHA-512"
    salt_size: int = 16
    spin_count: int = 100_000

    def __post_init__(self) -> None:
        if self.scheme != "agile":
            raise PolicyError(f"Unsupported encryption scheme: {self.scheme!r} (only 'agile')")
        if (self.cipher, self.cipher_mode, self.key_bits) != ("AES", "CBC", 256):
            raise PolicyError("The bundled converter only supports AES-256-CBC")
        if self.hash_algorithm != "SHA-512" or self.salt_size != 16:
            raise PolicyError("The bundled converter only supports SHA-512 with 16-byte salts")
        if not isinstance(self.spin_count, int) or not (1 <= self.spin_count <= 10_000_000):
            raise PolicyError("spin_count must be an integer in [1, 10_000_000]")
        if not self.policy_id or not self.version:
            raise PolicyError("policy_id and version are required")

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArchivePolicy":
        fields = {field.name for field in dataclasses.fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in fields})

    def fingerprint(self) -> str:
        """Stable SHA-256 commitment to the full strategy parameters."""
        return canonical_hash(self.to_dict())


DEFAULT_ARCHIVE_POLICY = ArchivePolicy()


@dataclasses.dataclass(frozen=True)
class SourceIdentity:
    """Content identity of a selected source file."""

    name: str
    size: int
    sha256: str

    @classmethod
    def from_path(cls, path: str | os.PathLike[str]) -> "SourceIdentity":
        source = Path(path)
        if not source.is_file():
            raise SourceIdentityError(f"Source file does not exist: {source}")
        digest, size = sha256_file(source)
        return cls(name=source.name, size=size, sha256=digest)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceIdentity":
        return cls(name=data["name"], size=int(data["size"]), sha256=data["sha256"])


@dataclasses.dataclass(frozen=True)
class ArchiveIdentity:
    """Integrity identity of a produced encrypted archive."""

    name: str
    size: int
    sha256: str

    @classmethod
    def from_path(cls, path: str | os.PathLike[str]) -> "ArchiveIdentity":
        archive = Path(path)
        if not archive.is_file():
            raise ArchiveJobError(f"Archive file does not exist: {archive}")
        digest, size = sha256_file(archive)
        return cls(name=archive.name, size=size, sha256=digest)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArchiveIdentity":
        return cls(name=data["name"], size=int(data["size"]), sha256=data["sha256"])


@dataclasses.dataclass(frozen=True)
class VerificationReport:
    """Result of verifying an archive before booking it."""

    verified: bool
    method: str = "ecma376-agile-password-and-roundtrip"
    password_verified: bool = True
    payload_integrity_verified: bool = True
    roundtrip_sha256: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VerificationReport":
        fields = {field.name for field in dataclasses.fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in fields})


@dataclasses.dataclass(frozen=True)
class ArchiveReceipt:
    """Key-free receipt for one confirmed archive conversion.

    The receipt binds four commitments: policy_fingerprint (the conversion
    strategy), source (the source identity: name/size/SHA-256), archive (the
    result integrity: name/size/SHA-256), and confirmation_id/receipt_id/seq
    (the unique, non-replayable archive confirmation in the ledger sequence).
    """

    receipt_id: str
    confirmation_id: str
    application_id: str
    item_id: str
    seq: int
    issued_at: str
    policy: dict[str, Any]
    policy_fingerprint: str
    source: dict[str, Any]
    archive: dict[str, Any]
    verification: dict[str, Any]
    binding_hash: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArchiveReceipt":
        return cls(**{field.name: data[field.name] for field in dataclasses.fields(cls)})

    def binding_payload(self) -> dict[str, Any]:
        """Canonical content binding committed by binding_hash.

        It commits the three content bindings required by the scenario: the
        conversion policy fingerprint, the source identity and the archive
        result integrity.  The unique confirmation_id is the non-replayable
        token and the hash-chained journal entry commits the whole receipt
        (including application/item routing fields).
        """
        return {
            "policy_fingerprint": self.policy_fingerprint,
            "source": self.source,
            "archive": self.archive,
        }

    def compute_binding_hash(self) -> str:
        return canonical_hash(self.binding_payload())

    def assert_key_free(self) -> None:
        _scan_for_secret_keys(self.to_dict())

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=True)


@dataclasses.dataclass(frozen=True)
class ApplicationItem:
    """One selected file line on a ConversionApplication."""

    item_id: str
    source_path: Path
    source: SourceIdentity

    @classmethod
    def from_source(cls, source: str | os.PathLike[str], item_id: str | None = None) -> "ApplicationItem":
        path = Path(source).expanduser().resolve()
        identity = SourceIdentity.from_path(path)
        if item_id is None:
            item_id = "itm_" + canonical_hash(identity.to_dict())[:16]
        return cls(item_id=item_id, source_path=path, source=identity)

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "source_path": str(self.source_path),
            "source": self.source.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApplicationItem":
        return cls(
            item_id=data["item_id"],
            source_path=Path(data["source_path"]),
            source=SourceIdentity.from_dict(data["source"]),
        )


class ConversionApplication:
    """The requisition (申请单) for a batch of selected-file conversions."""

    def __init__(
        self,
        application_id: str,
        policy: ArchivePolicy,
        items: list[ApplicationItem],
        created_at: str | None = None,
    ) -> None:
        self.application_id = application_id
        self.policy = policy
        self.items = items
        self.created_at = created_at or utc_now_iso()

    @classmethod
    def create(
        cls,
        sources: Iterable[str | os.PathLike[str]],
        *,
        policy: ArchivePolicy | None = None,
        application_id: str | None = None,
        created_at: str | None = None,
    ) -> "ConversionApplication":
        selected = list(sources)
        if not selected:
            raise ArchiveJobError("A conversion application requires at least one selected file")
        resolved_policy = policy or DEFAULT_ARCHIVE_POLICY
        items = [ApplicationItem.from_source(source) for source in selected]
        return cls(
            application_id=application_id or new_id("app"),
            policy=resolved_policy,
            items=items,
            created_at=created_at,
        )

    def item(self, item_id: str) -> ApplicationItem:
        for candidate in self.items:
            if candidate.item_id == item_id:
                return candidate
        raise ArchiveJobError(f"Unknown item_id on application {self.application_id}: {item_id}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": FORMAT_ID,
            "application_id": self.application_id,
            "created_at": self.created_at,
            "policy": self.policy.to_dict(),
            "policy_fingerprint": self.policy.fingerprint(),
            "items": [item.to_dict() for item in self.items],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConversionApplication":
        return cls(
            application_id=data["application_id"],
            policy=ArchivePolicy.from_dict(data.get("policy", {})),
            items=[ApplicationItem.from_dict(item) for item in data.get("items", [])],
            created_at=data.get("created_at"),
        )


class MsoffcryptoArchiveConverter:
    """Convert plain OOXML files to standard ECMA-376 encrypted archives.

    Conversion uses the same Agile encryption implementation as the
    msoffcrypto-tool -e path, with the policy iteration count.  Verification
    re-opens the archive, checks the password (verifier) and decrypts with the
    Agile payload integrity check enabled, then compares the recovered bytes
    against the source SHA-256 identity.
    """

    def convert(
        self,
        source_path: str | os.PathLike[str],
        password: str,
        out_path: str | os.PathLike[str],
        policy: ArchivePolicy,
    ) -> None:
        source = Path(source_path)
        destination = Path(out_path)
        if not isinstance(password, str) or not password:
            raise ConversionError("A non-empty password is required; the receipt never stores it")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(source, "rb") as handle:
            if not _is_ooxml(handle):
                raise ConversionError(
                    f"Source is not a plain OOXML package (docx/xlsx/pptx): {source.name}"
                )
            handle.seek(0)
            try:
                archive_bytes = ECMA376Agile.encrypt(password, handle, spin_count=policy.spin_count)
            except Exception as exc:  # crypto/format failure is a conversion failure
                raise ConversionError(f"Standard encryption failed for {source.name}: {exc}") from exc
        with open(destination, "wb") as output:
            output.write(archive_bytes)
            output.flush()
            os.fsync(output.fileno())

    def verify(
        self,
        archive_path: str | os.PathLike[str],
        password: str,
        expected_source_sha256: str,
    ) -> VerificationReport:
        archive = Path(archive_path)
        try:
            with open(archive, "rb") as handle:
                office = OOXMLFile(handle)
                if office.type != "agile":
                    raise ArchiveVerificationError(
                        f"Expected an ECMA-376 Agile archive, found type {office.type!r}"
                    )
                office.load_key(password=password, verify_password=True)
                decrypted = io.BytesIO()
                office.decrypt(decrypted, verify_integrity=True)
            payload = decrypted.getvalue()
        except ArchiveVerificationError:
            raise
        except Exception as exc:
            raise ArchiveVerificationError(
                f"Archive verification failed for {archive.name}: {exc}"
            ) from exc

        actual_digest = sha256_bytes(payload)
        if not hmac.compare_digest(actual_digest, expected_source_sha256):
            raise ArchiveVerificationError(
                "Decrypted payload integrity does not match the source identity"
            )
        if not zipfile.is_zipfile(io.BytesIO(payload)):
            raise ArchiveVerificationError("Decrypted payload is not a valid OOXML package")
        return VerificationReport(
            verified=True,
            roundtrip_sha256=actual_digest,
            detail="password verifier, Agile HMAC integrity and source digest all matched",
        )


class ReceiptLedger:
    """Persistent, tamper-evident receipt book (入账台账).

    State lives in workdir/ledger/state.json (atomic snapshot) and
    workdir/ledger/receipts.journal.jsonl (append-only hash chain).  The journal
    is the booking source of truth and is replayed on open.
    """

    STATE_FILENAME = "state.json"
    JOURNAL_FILENAME = "receipts.journal.jsonl"
    LOCK_FILENAME = "ledger.lock"

    def __init__(self, workdir: str | os.PathLike[str]) -> None:
        self.workdir = Path(workdir)
        self.dir = self.workdir / "ledger"
        self.state_path = self.dir / self.STATE_FILENAME
        self.journal_path = self.dir / self.JOURNAL_FILENAME
        self.lock_path = self.dir / self.LOCK_FILENAME
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._state: dict[str, Any] = self._read_state_file() or self._fresh_state()
        self._journal: list[dict[str, Any]] = []
        self._load_journal_and_reconcile()

    @staticmethod
    def _fresh_state() -> dict[str, Any]:
        return {
            "format": FORMAT_ID,
            "application": None,
            "items": {},
            "receipts": {},
            "binding_index": {},
            "item_confirmation": {},
            "seq": 0,
            "chain_tail": None,
            "updated_at": utc_now_iso(),
        }

    def _read_state_file(self) -> dict[str, Any] | None:
        if not self.state_path.exists():
            return None
        try:
            with open(self.state_path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise LedgerError(f"Cannot read ledger state {self.state_path}: {exc}") from exc
        for key, default in self._fresh_state().items():
            state.setdefault(key, default)
        return state

    def _write_state(self) -> None:
        self._state["updated_at"] = utc_now_iso()
        temporary = self.state_path.with_name(f".state-{os.getpid()}-{uuid.uuid4().hex}.tmp")
        try:
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(self._state, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.state_path)
            self._fsync_directory(self.dir)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise LedgerError(f"Cannot persist ledger state: {exc}") from exc

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        if not hasattr(os, "O_DIRECTORY"):
            return
        try:
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def _read_journal_lines(self) -> list[dict[str, Any]]:
        if not self.journal_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        with open(self.journal_path, "r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise LedgerTamperedError(f"Journal line {line_number} is not valid JSON") from exc
                entries.append(entry)
        return entries

    @staticmethod
    def _entry_hash(entry: dict[str, Any]) -> str:
        return canonical_hash(
            {"seq": entry["seq"], "prev_hash": entry.get("prev_hash"), "receipt": entry["receipt"]}
        )

    def _load_journal_and_reconcile(self) -> None:
        entries = self._read_journal_lines()
        previous_hash: str | None = None
        expected_seq = 1
        reconciled = False
        for entry in entries:
            stored_hash = entry.get("entry_hash")
            computed_hash = self._entry_hash(entry)
            if stored_hash != computed_hash:
                raise LedgerTamperedError(
                    f"Journal entry seq={entry.get('seq')} hash mismatch; ledger may have been tampered with"
                )
            if entry.get("prev_hash") != previous_hash:
                raise LedgerTamperedError(f"Journal chain broken at seq={entry.get('seq')}")
            if int(entry.get("seq", 0)) != expected_seq:
                raise LedgerTamperedError(f"Journal sequence gap at seq={entry.get('seq')}")
            receipt = ArchiveReceipt.from_dict(entry["receipt"])
            receipt.assert_key_free()
            self._journal.append({**entry, "entry_hash": computed_hash})
            self._state["receipts"][receipt.confirmation_id] = receipt.to_dict()
            self._state["binding_index"][receipt.binding_hash] = receipt.confirmation_id
            self._state["item_confirmation"][receipt.item_id] = receipt.confirmation_id
            item_state = self._state["items"].setdefault(receipt.item_id, {})
            if item_state.get("status") != STATUS_BOOKED:
                item_state["status"] = STATUS_BOOKED
                item_state["confirmation_id"] = receipt.confirmation_id
                reconciled = True
            previous_hash = computed_hash
            expected_seq += 1
        if entries:
            self._state["seq"] = max(int(self._state.get("seq", 0)), expected_seq - 1)
            self._state["chain_tail"] = previous_hash
        if reconciled or not self.state_path.exists():
            self._write_state()

    def verify_journal(self) -> list[dict[str, Any]]:
        """Re-validate the hash chain and return compact entry summaries."""
        with self._lock:
            entries = self._read_journal_lines()
            previous_hash: str | None = None
            for expected_seq, entry in enumerate(entries, start=1):
                if int(entry.get("seq", 0)) != expected_seq:
                    raise LedgerTamperedError(f"Journal sequence gap at seq={entry.get('seq')}")
                if entry.get("prev_hash") != previous_hash:
                    raise LedgerTamperedError(f"Journal chain broken at seq={entry.get('seq')}")
                computed = self._entry_hash(entry)
                if entry.get("entry_hash") != computed:
                    raise LedgerTamperedError(f"Journal entry seq={expected_seq} hash mismatch")
                previous_hash = computed
            return [
                {
                    "seq": entry["seq"],
                    "entry_hash": entry.get("entry_hash"),
                    "confirmation_id": entry["receipt"]["confirmation_id"],
                }
                for entry in entries
            ]

    def register_application(self, application: ConversionApplication) -> None:
        with self._lock:
            self._state["application"] = application.to_dict()
            for item in application.items:
                existing = self._state["items"].get(item.item_id)
                if existing is None:
                    self._state["items"][item.item_id] = {
                        "item_id": item.item_id,
                        "request": item.to_dict(),
                        "status": STATUS_REGISTERED,
                        "attempts": 0,
                        "archive": None,
                        "archive_path": None,
                        "verification": None,
                        "confirmation_id": None,
                        "last_error": None,
                        "updated_at": utc_now_iso(),
                    }
                else:
                    existing["request"] = item.to_dict()
            self._write_state()

    def load_application(self) -> ConversionApplication | None:
        data = self._state.get("application")
        return ConversionApplication.from_dict(data) if data else None

    def get_item_state(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            state = self._state["items"].get(item_id)
            return dict(state) if state else None

    def update_item(self, item_id: str, **changes: Any) -> None:
        with self._lock:
            item_state = self._state["items"].setdefault(item_id, {"item_id": item_id})
            item_state.update(changes)
            item_state["updated_at"] = utc_now_iso()
            self._write_state()

    def record_booking(self, receipt: ArchiveReceipt) -> ArchiveReceipt:
        """Append and persist a unique confirmation; enforce non-replayability."""
        with self._lock:
            receipt.assert_key_free()
            if receipt.confirmation_id in self._state["receipts"]:
                raise DuplicateConfirmationError(f"Confirmation {receipt.confirmation_id} already exists")
            existing_for_item = self._state["item_confirmation"].get(receipt.item_id)
            if existing_for_item is not None:
                raise DuplicateConfirmationError(
                    f"Item {receipt.item_id} is already confirmed as {existing_for_item}"
                )
            binding_hash = receipt.compute_binding_hash()
            existing_binding = self._state["binding_index"].get(binding_hash)
            if existing_binding is not None:
                raise DuplicateConfirmationError(
                    f"Archive binding {binding_hash[:12]} is already confirmed as {existing_binding}"
                )

            seq = int(self._state["seq"]) + 1
            finalized = dataclasses.replace(receipt, seq=seq, binding_hash=binding_hash)
            finalized.assert_key_free()
            prev_hash = self._state.get("chain_tail")
            entry: dict[str, Any] = {
                "seq": seq,
                "prev_hash": prev_hash,
                "entry_hash": None,
                "receipt": finalized.to_dict(),
            }
            entry_hash = self._entry_hash(entry)
            entry["entry_hash"] = entry_hash
            with open(self.journal_path, "a", encoding="utf-8") as handle:
                handle.write(canonical_json(entry) + "\n")
                handle.flush()
                os.fsync(handle.fileno())

            self._state["seq"] = seq
            self._state["chain_tail"] = entry_hash
            self._state["receipts"][finalized.confirmation_id] = finalized.to_dict()
            self._state["binding_index"][binding_hash] = finalized.confirmation_id
            self._state["item_confirmation"][finalized.item_id] = finalized.confirmation_id
            item_state = self._state["items"].setdefault(finalized.item_id, {"item_id": finalized.item_id})
            item_state["status"] = STATUS_BOOKED
            item_state["confirmation_id"] = finalized.confirmation_id
            self._write_state()
            self._journal.append(entry)
            return finalized

    def get_receipt(self, confirmation_id: str) -> ArchiveReceipt | None:
        data = self._state["receipts"].get(confirmation_id)
        return ArchiveReceipt.from_dict(data) if data else None

    def receipt_for_item(self, item_id: str) -> ArchiveReceipt | None:
        confirmation_id = self._state["item_confirmation"].get(item_id)
        return self.get_receipt(confirmation_id) if confirmation_id else None

    def all_receipts(self) -> list[ArchiveReceipt]:
        return [
            ArchiveReceipt.from_dict(self._state["receipts"][confirmation_id])
            for confirmation_id in sorted(
                self._state["receipts"], key=lambda cid: self._state["receipts"][cid]["seq"]
            )
        ]

    def booked_item_states(self) -> list[dict[str, Any]]:
        return [
            dict(state)
            for state in self._state["items"].values()
            if state.get("status") == STATUS_BOOKED
        ]


class ReceiptService:
    """Operator-facing, key-free receipt interface.

    It reads receipts and verifies their bindings and chain.  It never accepts
    or returns encryption key material.
    """

    def __init__(self, workdir: str | os.PathLike[str]) -> None:
        self.ledger = ReceiptLedger(workdir)

    def list_receipts(self) -> list[ArchiveReceipt]:
        return self.ledger.all_receipts()

    def get(self, confirmation_id: str) -> ArchiveReceipt | None:
        return self.ledger.get_receipt(confirmation_id)

    def for_item(self, item_id: str) -> ArchiveReceipt | None:
        return self.ledger.receipt_for_item(item_id)

    def verify_chain(self) -> list[dict[str, Any]]:
        return self.ledger.verify_journal()

    @staticmethod
    def verify_receipt(receipt: ArchiveReceipt) -> bool:
        receipt.assert_key_free()
        return hmac.compare_digest(receipt.compute_binding_hash(), receipt.binding_hash)

    def export_json(self) -> str:
        return json.dumps(
            [receipt.to_dict() for receipt in self.list_receipts()],
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )


@dataclasses.dataclass
class ItemOutcome:
    item_id: str
    name: str
    status: str
    confirmation_id: str | None
    receipt: ArchiveReceipt | None
    verified: bool
    attempts: int
    error: str | None = None
    interrupted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class RunReport:
    application_id: str
    started_at: str
    finished_at: str
    outcomes: list[ItemOutcome]
    interrupted: bool = False

    @property
    def booked(self) -> list[ItemOutcome]:
        return [o for o in self.outcomes if o.status in (OUTCOME_BOOKED, OUTCOME_ALREADY_BOOKED)]

    @property
    def failed(self) -> list[ItemOutcome]:
        return [o for o in self.outcomes if o.status == OUTCOME_FAILED]

    def all_booked(self) -> bool:
        return bool(self.outcomes) and all(
            o.status in (OUTCOME_BOOKED, OUTCOME_ALREADY_BOOKED) for o in self.outcomes
        )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class ArchiveJobRunner:
    """Drive an application through conversion, verification and booking.

    The runner is resumable: open the same workdir again (a new operator
    process or a retry) and call run().  Booked items are returned from the
    ledger with their original confirmation; unfinished items are retried.
    """

    def __init__(
        self,
        workdir: str | os.PathLike[str],
        *,
        converter: Any | None = None,
        clock: Callable[[], str] = utc_now_iso,
    ) -> None:
        self.workdir = Path(workdir)
        self.archives_dir = self.workdir / "archives"
        self.archives_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = ReceiptLedger(self.workdir)
        self.converter = converter or MsoffcryptoArchiveConverter()
        self._clock = clock

    @contextlib.contextmanager
    def _ledger_lock(self):
        if fcntl is None:
            yield
            return
        descriptor = os.open(self.ledger.lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise LedgerError(f"Ledger {self.ledger.dir} is locked by another operator task") from exc
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def submit(
        self,
        sources: Iterable[str | os.PathLike[str]],
        *,
        policy: ArchivePolicy | None = None,
        application_id: str | None = None,
    ) -> ConversionApplication:
        application = ConversionApplication.create(
            sources, policy=policy or DEFAULT_ARCHIVE_POLICY, application_id=application_id
        )
        self.ledger.register_application(application)
        return application

    @staticmethod
    def _resolve_password(
        item: ApplicationItem,
        password: str | None,
        password_provider: Callable[[ApplicationItem], str] | None,
    ) -> str:
        if password is not None:
            if not isinstance(password, str) or not password:
                raise ArchiveJobError("A non-empty password is required to run the conversion")
            return password
        if password_provider is not None:
            resolved = password_provider(item)
            if not isinstance(resolved, str) or not resolved:
                raise ArchiveJobError(
                    f"Password provider returned an empty password for {item.item_id}"
                )
            return resolved
        raise ArchiveJobError(
            "Provide password=... or password_provider=...; the password is never persisted"
        )

    def check_booked_archives(self) -> None:
        """Ensure every booked archive still matches its receipt integrity."""
        for item_state in self.ledger.booked_item_states():
            archive_data = item_state.get("archive")
            archive_path = item_state.get("archive_path")
            if not archive_data or not archive_path:
                raise ArchiveIntegrityError(f"Booked item {item_state.get('item_id')} lacks archive identity")
            path = Path(archive_path)
            if not path.is_file():
                raise ArchiveIntegrityError(f"Booked archive is missing: {path}")
            digest, size = sha256_file(path)
            if digest != archive_data["sha256"] or size != archive_data["size"]:
                raise ArchiveIntegrityError(
                    f"Booked archive integrity mismatch for {path.name}"
                )

    @staticmethod
    def _reusable_archive(
        item_state: dict[str, Any] | None,
    ) -> tuple[ArchiveIdentity | None, Path | None]:
        if not item_state:
            return None, None
        if item_state.get("status") not in (STATUS_PRODUCED, STATUS_VERIFYING):
            return None, None
        archive_data = item_state.get("archive")
        archive_path = item_state.get("archive_path")
        if not archive_data or not archive_path:
            return None, None
        path = Path(archive_path)
        if not path.is_file():
            return None, None
        try:
            identity = ArchiveIdentity.from_path(path)
            recorded = ArchiveIdentity.from_dict(archive_data)
        except ArchiveJobError:
            return None, None
        if identity.sha256 != recorded.sha256 or identity.size != recorded.size:
            return None, None
        return recorded, path

    def _process_item(
        self,
        application: ConversionApplication,
        item: ApplicationItem,
        password: str,
    ) -> ItemOutcome:
        state = self.ledger.get_item_state(item.item_id)
        attempts = int((state or {}).get("attempts", 0))

        if state is not None and state.get("status") == STATUS_BOOKED:
            receipt = self.ledger.receipt_for_item(item.item_id)
            if receipt is None:
                raise LedgerError(f"Booked item {item.item_id} has no receipt")
            self.check_booked_archives()
            return ItemOutcome(
                item_id=item.item_id,
                name=item.source.name,
                status=OUTCOME_ALREADY_BOOKED,
                confirmation_id=receipt.confirmation_id,
                receipt=receipt,
                verified=bool(receipt.verification.get("verified", True)),
                attempts=attempts,
            )

        archive_identity, archive_path = self._reusable_archive(state)

        if archive_identity is None:
            attempts += 1
            self.ledger.update_item(
                item.item_id,
                status=STATUS_CONVERTING,
                attempts=attempts,
                last_error=None,
            )
            item_directory = self.archives_dir / item.item_id
            item_directory.mkdir(parents=True, exist_ok=True)
            final_path = item_directory / item.source.name
            staging_path = item_directory / f".staging-{uuid.uuid4().hex}.tmp"
            try:
                self.converter.convert(
                    Path(item.source_path), password, staging_path, application.policy
                )
                os.replace(staging_path, final_path)
            except Exception as exc:  # recorded as a failed, retryable item
                with contextlib.suppress(OSError):
                    staging_path.unlink()
                error = f"{type(exc).__name__}: {exc}"
                self.ledger.update_item(
                    item.item_id,
                    status=STATUS_FAILED,
                    attempts=attempts,
                    last_error=error,
                )
                return ItemOutcome(
                    item_id=item.item_id,
                    name=item.source.name,
                    status=OUTCOME_FAILED,
                    confirmation_id=None,
                    receipt=None,
                    verified=False,
                    attempts=attempts,
                    error=error,
                    interrupted=isinstance(exc, TaskInterrupted),
                )
            archive_identity = ArchiveIdentity.from_path(final_path)
            archive_path = final_path
            self.ledger.update_item(
                item.item_id,
                status=STATUS_PRODUCED,
                archive=archive_identity.to_dict(),
                archive_path=str(final_path),
                attempts=attempts,
                last_error=None,
            )

        assert archive_path is not None
        self.ledger.update_item(item.item_id, status=STATUS_VERIFYING)
        try:
            verification = self.converter.verify(archive_path, password, item.source.sha256)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            self.ledger.update_item(
                item.item_id,
                status=STATUS_FAILED,
                last_error=f"verification failed: {error}",
            )
            return ItemOutcome(
                item_id=item.item_id,
                name=item.source.name,
                status=OUTCOME_FAILED,
                confirmation_id=None,
                receipt=None,
                verified=False,
                attempts=attempts,
                error=error,
            )

        receipt = ArchiveReceipt(
            receipt_id=new_id("rcp"),
            confirmation_id=new_id("cfm"),
            application_id=application.application_id,
            item_id=item.item_id,
            seq=0,
            issued_at=self._clock(),
            policy=application.policy.to_dict(),
            policy_fingerprint=application.policy.fingerprint(),
            source=item.source.to_dict(),
            archive=archive_identity.to_dict(),
            verification=verification.to_dict(),
            binding_hash="",
        )
        finalized = self.ledger.record_booking(receipt)
        self.ledger.update_item(
            item.item_id,
            status=STATUS_BOOKED,
            confirmation_id=finalized.confirmation_id,
            verification=verification.to_dict(),
            last_error=None,
        )
        return ItemOutcome(
            item_id=item.item_id,
            name=item.source.name,
            status=OUTCOME_BOOKED,
            confirmation_id=finalized.confirmation_id,
            receipt=finalized,
            verified=True,
            attempts=attempts,
        )

    def run(
        self,
        application: ConversionApplication | None = None,
        *,
        password: str | None = None,
        password_provider: Callable[[ApplicationItem], str] | None = None,
        fail_fast: bool = False,
    ) -> RunReport:
        """Process every non-booked item; resume booked items from the ledger."""
        app = application or self.ledger.load_application()
        if app is None:
            raise ArchiveJobError("No application in this workdir; call submit() first")
        started_at = self._clock()
        outcomes: list[ItemOutcome] = []
        interrupted = False
        with self._ledger_lock():
            self.check_booked_archives()
            for item in app.items:
                item_password = self._resolve_password(item, password, password_provider)
                outcome = self._process_item(app, item, item_password)
                outcomes.append(outcome)
                if outcome.status == OUTCOME_FAILED and (fail_fast or outcome.interrupted):
                    interrupted = True
                    break
        return RunReport(
            application_id=app.application_id,
            started_at=started_at,
            finished_at=self._clock(),
            outcomes=outcomes,
            interrupted=interrupted,
        )


def load_receipt_service(workdir: str | os.PathLike[str]) -> ReceiptService:
    """Open the key-free receipt interface for an existing task workdir."""
    return ReceiptService(workdir)


def verify_workdir(workdir: str | os.PathLike[str]) -> dict[str, Any]:
    """Validate the journal chain and every booked archive digest."""
    service = ReceiptService(workdir)
    entries = service.verify_chain()
    runner = ArchiveJobRunner(workdir)
    runner.check_booked_archives()
    return {
        "ok": True,
        "journal_entries": len(entries),
        "receipts": len(service.list_receipts()),
        "chain_tail": service.ledger._state.get("chain_tail"),
    }


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m msoffcrypto.archive_job",
        description="Resumable standard-encrypted-archive requisition and key-free receipts",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="submit/run an application in a workdir")
    run_parser.add_argument("--workdir", required=True, help="task directory for state and archives")
    run_parser.add_argument("--source", action="append", required=True, help="source file (repeatable)")
    run_parser.add_argument("--application-id")
    run_parser.add_argument("--password", help="conversion password (prefer --password-env or prompt)")
    run_parser.add_argument(
        "--password-env", default="ARCHIVE_JOB_PASSWORD", help="environment variable holding the password"
    )
    run_parser.add_argument("--fail-fast", action="store_true")

    receipts_parser = subparsers.add_parser("receipts", help="list key-free receipts")
    receipts_parser.add_argument("--workdir", required=True)
    receipts_parser.add_argument("--json", action="store_true")

    verify_parser = subparsers.add_parser("verify", help="verify journal chain and booked archives")
    verify_parser.add_argument("--workdir", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        password = args.password or os.environ.get(args.password_env)
        if password is None:
            import getpass

            password = getpass.getpass("Archive password: ")
        runner = ArchiveJobRunner(args.workdir)
        application = runner.submit(args.source, application_id=args.application_id)
        report = runner.run(application, password=password, fail_fast=args.fail_fast)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, default=str))
        return 0 if report.all_booked() else 1

    if args.command == "receipts":
        service = ReceiptService(args.workdir)
        receipts = service.list_receipts()
        if args.json:
            print(service.export_json())
        else:
            for receipt in receipts:
                print(
                    f"{receipt.seq:02d} {receipt.confirmation_id} "
                    f"{receipt.item_id} {receipt.archive['name']} "
                    f"sha256={receipt.archive['sha256'][:16]}..."
                )
        return 0

    if args.command == "verify":
        result = verify_workdir(args.workdir)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
