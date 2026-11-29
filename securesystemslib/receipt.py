"""Offline verification and reconciliation of signed file batches.

The module intentionally sits *after* the normal securesystemslib verification
path: a manifest signature is verified with ``Key.verify_signature()`` before
any local file is considered.  The verified digest entries are then bound to
the files that are actually present on disk.

This is useful when signed material passes through an untrusted intermediate
store.  Such a store may rename a file, keep multiple copies with the same
name, or replace the bytes behind a name.  Reconciliation is therefore based
on verified content digests, not on filenames alone, while filenames still
remain part of the approval decision.

Example manifest::

    {
      "version": 1,
      "entries": [
        {"name": "alpha.txt", "digest": "sha256:...", "size": 12}
      ],
      "signatures": [{"keyid": "...", "sig": "..."}]
    }

``ReceiptManifest.payload_bytes()`` is the exact byte sequence which is signed
and verified.  It is canonical JSON, so the result is stable across platforms.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path, PurePath
from typing import Any

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import Key, Signature, Signer

DEFAULT_ALGORITHM = "sha256"
_HEX_DIGITS = frozenset("0123456789abcdef")
_PAIR_LENGTH = 2
_MIN_DUPLICATES = 2

__all__ = [
    "ApprovedScope",
    "Duplicate",
    "ManifestEntry",
    "Mismatch",
    "Observation",
    "ObservedFile",
    "Receipt",
    "ReceiptJournal",
    "ReceiptManifest",
    "ReceiptReport",
    "Status",
    "UnknownFile",
    "digest_bytes",
    "digest_file",
    "hash_bytes",
    "hash_file",
    "normalize_digest",
    "observe",
    "observe_file",
    "reconcile",
    "reconcile_batch",
    "reconcile_receipts",
    "scan_directory",
    "verify_and_reconcile",
    "verify_batch",
    "verify_manifest",
    "verify_offline_receipts",
    "verify_receipts",
]


class Status(StrEnum):
    """Outcome of binding one observed file to the signed material."""

    ACCEPTED = "accepted"
    RENAMED = "renamed"
    UNKNOWN = "unknown"
    DUPLICATE = "duplicate"
    MISMATCH = "mismatch"
    MISSING = "missing"
    STALE = "stale"


def digest_bytes(data: bytes, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Return a normalized digest string for ``data``.

    Args:
        data: Bytes to hash.
        algorithm: Any algorithm understood by :mod:`hashlib`.

    Returns:
        ``"<algorithm>:<lowercase hex>"``.

    Raises:
        UnsupportedAlgorithmError: The algorithm is unknown.
    """

    try:
        digest = hashlib.new(algorithm)
    except (ValueError, TypeError) as e:
        raise exceptions.UnsupportedAlgorithmError(algorithm) from e
    digest.update(data)
    return f"{algorithm.lower()}:{digest.hexdigest()}"


def digest_file(path: str | os.PathLike, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Return a normalized digest for a regular file on disk.

    Symlinks are deliberately not followed: the caller is asked to approve
    ordinary attachments, not whatever a link happens to point at.

    Raises:
        FileNotFoundError: The file does not exist.
        ValueError: The path is not a regular file (for example a symlink).
    """

    path = os.fspath(path)
    info = os.lstat(path)
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(f"not an ordinary file: {path}")
    if info.st_size < 0:  # pragma: no cover - defensive only
        raise ValueError(f"invalid file size: {path}")

    hasher = _new_hasher(algorithm)
    with open(path, "rb") as fileobj:
        while chunk := fileobj.read(1024 * 1024):
            hasher.update(chunk)
    return f"{algorithm.lower()}:{hasher.hexdigest()}"


def _new_hasher(algorithm: str) -> Any:
    try:
        return hashlib.new(algorithm)
    except (ValueError, TypeError) as e:
        raise exceptions.UnsupportedAlgorithmError(algorithm) from e


def normalize_digest(value: str | Mapping[str, Any] | Sequence[Any]) -> str:
    """Normalize common digest representations to ``"sha256:<hex>"``.

    Accepted forms are ``"sha256:<hex>"``, a bare hex digest (assumed SHA-256),
    ``{"sha256": "<hex>"}``, and ``{"algorithm": "sha256", "value": "<hex>"}``.
    """

    if isinstance(value, str):
        algorithm, sep, hexdigest = value.partition(":")
        if not sep:
            algorithm, hexdigest = DEFAULT_ALGORITHM, value
        algorithm = algorithm.lower()
        if algorithm == "blake2b-256":
            algorithm = "blake2b"
        hexdigest = hexdigest.lower()
        if not hexdigest or any(char not in _HEX_DIGITS for char in hexdigest):
            raise ValueError(f"invalid digest: {value!r}")
        if len(hexdigest) % 2:
            raise ValueError(f"invalid digest length: {value!r}")
        return f"{algorithm}:{hexdigest}"

    if isinstance(value, Mapping):
        if "algorithm" in value and "value" in value:
            algorithm = str(value["algorithm"])
            hexdigest = str(value["value"])
            return normalize_digest(f"{algorithm}:{hexdigest}")
        if len(value) == 1:
            algorithm, hexdigest = next(iter(value.items()))
            return normalize_digest(f"{algorithm}:{hexdigest}")

    if isinstance(value, (tuple, list)) and len(value) == _PAIR_LENGTH:
        return normalize_digest(f"{value[0]}:{value[1]}")

    raise ValueError(f"invalid digest: {value!r}")


@dataclass(frozen=True)
class ManifestEntry:
    """One approved name and the digest that was signed for it."""

    name: str
    digest: str
    size: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("manifest entry name must be a non-empty string")
        if PurePath(self.name).is_absolute() or ".." in PurePath(self.name).parts:
            raise ValueError(f"manifest entry name is not relative: {self.name!r}")
        if self.size is not None and (not isinstance(self.size, int) or self.size < 0):
            raise ValueError("manifest entry size must be a non-negative integer")
        object.__setattr__(self, "digest", normalize_digest(self.digest))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ManifestEntry:
        entry = dict(data)
        name = entry.get("name", entry.get("path", entry.get("filename")))
        if not isinstance(name, str) or not name:
            raise ValueError("manifest entry has no name")
        if "digest" not in entry:
            candidates = {
                key: value
                for key, value in entry.items()
                if key not in {"name", "path", "filename", "size"}
            }
            if len(candidates) != 1:
                raise ValueError(f"manifest entry {name!r} has no digest")
            algorithm, hexdigest = next(iter(candidates.items()))
            entry["digest"] = f"{algorithm}:{hexdigest}"
        return cls(
            name=name,
            digest=entry["digest"],
            size=entry.get("size"),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"name": self.name, "digest": self.digest}
        if self.size is not None:
            result["size"] = self.size
        return result


class ReceiptManifest:
    """A signed list of names and verified content digests.

    The signature covers canonical JSON containing ``version``, ``batch_id``
    (when set), and sorted ``entries``.  ``signatures`` is deliberately outside
    the signed payload.
    """

    def __init__(  # noqa: PLR0912
        self,
        entries: Mapping[str, ManifestEntry | Mapping[str, Any]]
        | Iterable[ManifestEntry | Mapping[str, Any]],
        signatures: Mapping[str, Signature | Mapping[str, Any]]
        | Iterable[Signature | Mapping[str, Any]]
        | None = None,
        version: int = 1,
        batch_id: str | None = None,
    ):
        entry_iter: Iterable[ManifestEntry | Mapping[str, Any]]
        if isinstance(entries, Mapping):
            mapped_entries: list[ManifestEntry | Mapping[str, Any]] = []
            for name, raw_entry in entries.items():
                if isinstance(raw_entry, str):
                    mapped_entries.append(ManifestEntry(name, raw_entry))
                elif isinstance(raw_entry, ManifestEntry):
                    mapped_entries.append(raw_entry)
                elif isinstance(raw_entry, Mapping):
                    entry = dict(raw_entry)
                    entry.setdefault("name", name)
                    mapped_entries.append(entry)
                else:
                    raise ValueError(f"invalid manifest entry for {name!r}")
            entry_iter = mapped_entries
        else:
            entry_iter = entries

        self.entries: dict[str, ManifestEntry] = {}
        for raw_entry in entry_iter:
            entry = (
                raw_entry
                if isinstance(raw_entry, ManifestEntry)
                else ManifestEntry.from_dict(raw_entry)
            )
            if entry.name in self.entries:
                raise ValueError(f"duplicate manifest name: {entry.name!r}")
            self.entries[entry.name] = entry

        if signatures is None:
            self.signatures: dict[str, Signature] = {}
        elif isinstance(signatures, Mapping):
            self.signatures = {
                keyid: (
                    signature
                    if isinstance(signature, Signature)
                    else Signature.from_dict(dict(signature))
                )
                for keyid, signature in signatures.items()
            }
        else:
            self.signatures = {}
            for raw_signature in signatures:
                signature = (
                    raw_signature
                    if isinstance(raw_signature, Signature)
                    else Signature.from_dict(dict(raw_signature))
                )
                self.signatures[signature.keyid] = signature

        self.version = version
        self.batch_id = batch_id

    def __eq__(self, other: Any) -> bool:
        return (
            isinstance(other, ReceiptManifest)
            and self.entries == other.entries
            and self.signatures == other.signatures
            and self.version == other.version
            and self.batch_id == other.batch_id
        )

    def __hash__(self) -> int:
        return hash((self.payload_bytes(), frozenset(self.signatures.items())))

    def payload_dict(self) -> dict[str, Any]:
        """Return the deterministic, unsigned manifest payload."""

        payload: dict[str, Any] = {
            "version": self.version,
            "entries": [
                entry.to_dict()
                for entry in sorted(self.entries.values(), key=lambda item: item.name)
            ],
        }
        if self.batch_id is not None:
            payload["batch_id"] = self.batch_id
        return payload

    def payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by manifest signatures."""

        encoded = encode_canonical(self.payload_dict())
        if encoded is None:  # pragma: no cover - output_function not provided
            raise ValueError("could not encode manifest payload")
        return encoded.encode("utf-8")

    def sign(self, signer: Signer) -> Signature:
        """Sign the manifest payload and remember the signature."""

        signature = signer.sign(self.payload_bytes())
        self.signatures[signature.keyid] = signature
        return signature

    def verify(
        self,
        keys: Key | Iterable[Key] | None = None,
        threshold: int = 1,
        *,
        key: Key | None = None,
        public_key: Key | None = None,
    ) -> dict[str, Key]:
        """Verify signatures using securesystemslib's key verification path.

        Raises:
            ValueError: Invalid threshold or too few candidate keys.
            VerificationError: The manifest did not reach ``threshold``.

        Returns:
            Mapping of accepted keyids to keys.
        """

        if keys is None:
            keys = key if key is not None else public_key
        if keys is None:
            raise ValueError("a verification key is required")
        if threshold <= 0:
            raise ValueError("threshold must be greater than 0")

        key_list = [keys] if isinstance(keys, Key) else list(keys)
        if len(key_list) < threshold:
            raise ValueError("number of keys can't be less than threshold")

        accepted: dict[str, Key] = {}
        payload = self.payload_bytes()
        for signature in self.signatures.values():
            for candidate_key in key_list:
                if (
                    signature.keyid != candidate_key.keyid
                    or candidate_key.keyid in accepted
                ):
                    continue
                try:
                    candidate_key.verify_signature(signature, payload)
                except exceptions.UnverifiedSignatureError:
                    continue
                accepted[candidate_key.keyid] = candidate_key
                break
            if len(accepted) >= threshold:
                break

        if len(accepted) < threshold:
            raise exceptions.VerificationError(
                "manifest signature verification failed: "
                f"found {len(accepted)} accepted signature(s), expected {threshold}"
            )
        return accepted

    @classmethod
    def from_dict(  # noqa: PLR0912, PLR0915
        cls, data: Mapping[str, Any]
    ) -> ReceiptManifest:
        """Parse and structurally validate a serialized manifest.

        This does not verify signatures; call :meth:`verify` afterwards.
        """

        raw_entries = data.get("entries")
        if raw_entries is None:
            raise ValueError("manifest has no entries")
        entry_iter: Iterable[ManifestEntry | Mapping[str, Any]]
        if isinstance(raw_entries, Mapping):
            mapped_entries: list[ManifestEntry | Mapping[str, Any]] = []
            for name, raw_entry in raw_entries.items():
                if isinstance(raw_entry, str):
                    mapped_entries.append({"name": name, "digest": raw_entry})
                elif isinstance(raw_entry, Mapping):
                    entry = dict(raw_entry)
                    entry.setdefault("name", name)
                    if "digest" not in entry:
                        digest_candidates = {
                            key: value
                            for key, value in entry.items()
                            if key not in {"name", "size"}
                        }
                        if len(digest_candidates) == 1:
                            algorithm, hexdigest = next(iter(digest_candidates.items()))
                            entry["digest"] = f"{algorithm}:{hexdigest}"
                    mapped_entries.append(entry)
                else:
                    raise ValueError(f"invalid manifest entry for {name!r}")
            entry_iter = mapped_entries
        elif isinstance(raw_entries, Sequence) and not isinstance(
            raw_entries, (str, bytes)
        ):
            entry_iter = raw_entries
        else:
            raise ValueError("manifest entries must be a list or mapping")

        entries = []
        for raw_entry in entry_iter:
            entry_dict = dict(raw_entry)
            if "digest" not in entry_dict:
                candidates = {
                    key: value
                    for key, value in entry_dict.items()
                    if key not in {"name", "size"}
                }
                if len(candidates) == 1:
                    algorithm, hexdigest = next(iter(candidates.items()))
                    entry_dict["digest"] = f"{algorithm}:{hexdigest}"
            entries.append(ManifestEntry.from_dict(entry_dict))

        raw_signatures = data.get("signatures", [])
        sig_iter: Iterable[Signature | Mapping[str, Any]]
        if isinstance(raw_signatures, Mapping):
            mapped_signatures: list[Signature | Mapping[str, Any]] = []
            for keyid, raw_signature in raw_signatures.items():
                signature = dict(raw_signature)
                signature.setdefault("keyid", keyid)
                mapped_signatures.append(signature)
            sig_iter = mapped_signatures
        elif isinstance(raw_signatures, Sequence) and not isinstance(
            raw_signatures, (str, bytes)
        ):
            sig_iter = raw_signatures
        else:
            raise ValueError("manifest signatures must be a list or mapping")

        signatures = []
        for raw_signature in sig_iter:
            signature_dict = dict(raw_signature)
            if "keyid" not in signature_dict and isinstance(raw_signature, Mapping):
                raise ValueError("manifest signature has no keyid")
            signatures.append(Signature.from_dict(signature_dict))

        version = data.get("version", 1)
        if not isinstance(version, int):
            raise ValueError("manifest version must be an integer")
        batch_id = data.get("batch_id")
        if batch_id is not None and not isinstance(batch_id, str):
            raise ValueError("manifest batch_id must be a string")

        return cls(
            entries,
            signatures,
            version=version,
            batch_id=batch_id,
        )

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_dict()
        data["signatures"] = [
            signature.to_dict()
            for signature in sorted(
                self.signatures.values(), key=lambda item: item.keyid
            )
        ]
        return data


@dataclass(frozen=True)
class Observation:
    """A regular file as actually found in the batch directory."""

    path: str
    digest: str
    name: str = ""
    size: int | None = None

    def __post_init__(self) -> None:
        if not self.path:
            raise ValueError("observation path must not be empty")
        name = self.name or os.path.basename(self.path.replace("\\", "/"))
        if not name:
            raise ValueError(f"cannot derive a file name from {self.path!r}")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "digest", normalize_digest(self.digest))
        if self.size is not None and (not isinstance(self.size, int) or self.size < 0):
            raise ValueError("observation size must be a non-negative integer")

    @property
    def status(self) -> Status:
        return Status.ACCEPTED

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Observation:
        return cls(
            path=data.get("path", data.get("name", data.get("filename", ""))),
            digest=data["digest"],
            name=data.get("name", data.get("filename", "")),
            size=data.get("size"),
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "path": self.path,
            "name": self.name,
            "digest": self.digest,
        }
        if self.size is not None:
            data["size"] = self.size
        return data


#: Backwards-friendly alias for callers that prefer the DSC term.
ObservedFile = Observation


@dataclass(frozen=True)
class Receipt:
    """A confirmed binding of one manifest entry to one observed file."""

    name: str
    digest: str
    path: str
    size: int | None = None
    stale_reason: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.path:
            raise ValueError("receipt name and path must not be empty")
        object.__setattr__(self, "digest", normalize_digest(self.digest))
        if self.size is not None and (not isinstance(self.size, int) or self.size < 0):
            raise ValueError("receipt size must be a non-negative integer")

    @property
    def observed_name(self) -> str:
        return os.path.basename(self.path.replace("\\", "/"))

    @property
    def renamed(self) -> bool:
        return self.observed_name != self.name

    @property
    def valid(self) -> bool:
        return self.stale_reason is None

    @property
    def status(self) -> Status:
        if not self.valid:
            return Status.STALE
        return Status.RENAMED if self.renamed else Status.ACCEPTED

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Receipt:
        return cls(
            name=data["name"],
            digest=data["digest"],
            path=data["path"],
            size=data.get("size"),
            stale_reason=data.get("stale_reason"),
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "digest": self.digest,
            "path": self.path,
        }
        if self.size is not None:
            data["size"] = self.size
        if self.stale_reason is not None:
            data["stale_reason"] = self.stale_reason
        return data


@dataclass(frozen=True)
class UnknownFile:
    """An observed file that could not be bound to approved signed material."""

    path: str
    name: str
    digest: str
    reason: str

    @property
    def status(self) -> Status:
        return Status.UNKNOWN

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "digest": self.digest,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Duplicate:
    """A repeated name or repeated content among observed files."""

    kind: str
    digest: str | None
    paths: tuple[str, ...]
    name: str | None = None
    equivalent: bool = False

    @property
    def status(self) -> Status:
        return Status.DUPLICATE

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "kind": self.kind,
            "paths": list(self.paths),
            "equivalent": self.equivalent,
        }
        if self.name is not None:
            data["name"] = self.name
        if self.digest is not None:
            data["digest"] = self.digest
        return data


@dataclass(frozen=True)
class Mismatch:
    """An approved name observed with bytes that do not match its digest."""

    name: str
    path: str
    expected_digest: str
    observed_digest: str

    @property
    def status(self) -> Status:
        return Status.MISMATCH

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "expected_digest": self.expected_digest,
            "observed_digest": self.observed_digest,
        }


@dataclass(frozen=True)
class ApprovedScope:
    """Caller-approved names, optionally with caller-pinned digests."""

    names: frozenset[str] | None = None
    digests: Mapping[str, str] | None = None
    allow_renames: bool = True

    def __post_init__(self) -> None:
        if self.digests is not None:
            normalized = {
                name: normalize_digest(digest) for name, digest in self.digests.items()
            }
            combined = set(normalized)
            if self.names is not None:
                combined.update(self.names)
            object.__setattr__(self, "digests", normalized)
            object.__setattr__(self, "names", frozenset(combined))

    @classmethod
    def from_value(  # noqa: PLR0912
        cls, value: ApprovedScope | Any | None, allow_renames: bool = True
    ) -> ApprovedScope:
        if isinstance(value, ApprovedScope):
            if value.allow_renames == allow_renames:
                return value
            return replace(value, allow_renames=allow_renames)
        if value is None:
            return cls(allow_renames=allow_renames)
        if isinstance(value, str):
            return cls(frozenset([value]), allow_renames=allow_renames)
        if isinstance(value, Mapping):
            names: set[str] = set()
            digests: dict[str, str] = {}
            for name, digest in value.items():
                if not isinstance(name, str):
                    raise ValueError("approved scope names must be strings")
                names.add(name)
                if digest is not None:
                    digests[name] = normalize_digest(digest)
            return cls(frozenset(names), digests, allow_renames)
        if isinstance(value, Iterable):
            names = set()
            digests = {}
            for item in value:
                if isinstance(item, ManifestEntry):
                    names.add(item.name)
                    digests[item.name] = item.digest
                elif isinstance(item, Mapping):
                    entry = ManifestEntry.from_dict(item)
                    names.add(entry.name)
                    digests[entry.name] = entry.digest
                elif (
                    isinstance(item, tuple)
                    and len(item) == _PAIR_LENGTH
                    and isinstance(item[0], str)
                ):
                    names.add(item[0])
                    if item[1] is not None:
                        digests[item[0]] = normalize_digest(item[1])
                elif isinstance(item, str):
                    names.add(item)
                else:
                    raise ValueError(f"invalid approved scope item: {item!r}")
            return cls(frozenset(names), digests, allow_renames)
        raise ValueError(f"invalid approved scope: {value!r}")

    def includes(self, name: str) -> bool:
        return self.names is None or name in self.names


class ReceiptJournal:
    """Durable, atomically written record of confirmed receipts.

    The journal keeps receipts for a batch.  A receipt which was confirmed in
    an earlier, interrupted run is not discarded.  On resume its file is read
    again; if the bytes are gone, are no longer a regular file, or no longer
    match the confirmed digest, the receipt is retained with a
    ``stale_reason`` and excluded from ``accepted``.

    If ``path`` is ``None`` the journal is in-memory only.  Otherwise each
    change is written to a temporary file, fsynced, and atomically renamed over
    the journal, so a process interruption cannot leave a half-written receipt.
    """

    def __init__(
        self,
        path: str | os.PathLike | None = None,
        batch_id: str | None = None,
        root: str | os.PathLike | None = None,
    ):
        self.path = Path(path) if path is not None else None
        self.batch_id = batch_id
        self.root = Path(root).resolve() if root is not None else None
        self._receipts: dict[str, Receipt] = {}
        if self.path is not None and self.path.exists():
            self._load()

    def __len__(self) -> int:
        return len(self._receipts)

    def __contains__(self, name: str) -> bool:
        return name in self._receipts

    @property
    def receipts(self) -> list[Receipt]:
        """All receipts, including stale ones, ordered by manifest name."""

        return [self._receipts[name] for name in sorted(self._receipts)]

    @property
    def confirmed(self) -> list[Receipt]:
        """Only receipts whose bytes were valid at the last check."""

        return [receipt for receipt in self.receipts if receipt.valid]

    @property
    def by_name(self) -> dict[str, Receipt]:
        """Receipts keyed by manifest name, including stale receipts."""

        return dict(self._receipts)

    def get(self, name: str) -> Receipt | None:
        return self._receipts.get(name)

    def record(self, receipt: Receipt) -> Receipt:
        """Add or refresh a receipt and persist the journal."""

        current = self._receipts.get(receipt.name)
        if current is not None and current.digest != receipt.digest:
            raise ValueError(
                f"receipt for {receipt.name!r} changed digest "
                f"from {current.digest} to {receipt.digest}"
            )

        # Keep the first valid physical binding: it is the receipt that was
        # actually confirmed.  A stale binding may be replaced by fresh bytes.
        if current is not None and current.valid:
            stored = current
        else:
            stored = receipt
            self._receipts[receipt.name] = receipt
            self._write()
        return stored

    def mark_stale(self, name: str, reason: str) -> Receipt | None:
        """Retain a receipt but mark its bytes as no longer confirmed."""

        current = self._receipts.get(name)
        if current is None:
            return None
        if current.stale_reason != reason:
            self._receipts[name] = replace(current, stale_reason=reason)
            self._write()
        return self._receipts[name]

    def clear(self) -> None:
        self._receipts.clear()
        self._write()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": 1,
            "receipts": [receipt.to_dict() for receipt in self.receipts],
        }
        if self.batch_id is not None:
            data["batch_id"] = self.batch_id
        if self.root is not None:
            data["root"] = str(self.root)
        return data

    def _load(self) -> None:
        if self.path is None:  # pragma: no cover - guarded by caller
            raise ValueError("cannot load an in-memory journal")
        try:
            with open(self.path, encoding="utf-8") as fileobj:
                data = json.load(fileobj)
        except (OSError, json.JSONDecodeError) as e:
            raise exceptions.FormatError(f"cannot load receipt journal: {e}") from e

        if not isinstance(data, Mapping) or data.get("version") != 1:
            raise exceptions.FormatError("unsupported receipt journal format")
        stored_batch = data.get("batch_id")
        if (
            self.batch_id is not None
            and stored_batch is not None
            and self.batch_id != stored_batch
        ):
            raise ValueError(
                f"receipt journal batch is {stored_batch!r}, expected {self.batch_id!r}"
            )
        if self.batch_id is None and stored_batch is not None:
            self.batch_id = stored_batch
        stored_root = data.get("root")
        if self.root is None and stored_root is not None:
            self.root = Path(stored_root)

        raw_receipts = data.get("receipts", [])
        if not isinstance(raw_receipts, list):
            raise exceptions.FormatError("receipt journal receipts must be a list")
        for raw_receipt in raw_receipts:
            receipt = Receipt.from_dict(raw_receipt)
            self._receipts[receipt.name] = receipt

    def _write(self) -> None:
        if self.path is None:
            return

        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        payload = (
            json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=False)
            + "\n"
        )

        fd, temporary = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=parent
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fileobj:
                fileobj.write(payload)
                fileobj.flush()
                os.fsync(fileobj.fileno())
            os.replace(temporary, self.path)
            _fsync_directory(parent)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, flags)
    except OSError:  # pragma: no cover - platform dependent
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass
class ReceiptReport:
    """Result of binding one observed batch to one verified manifest."""

    accepted: dict[str, Receipt]
    renamed: dict[str, Receipt]
    unknown: list[UnknownFile]
    duplicates: list[Duplicate]
    mismatches: list[Mismatch]
    missing: list[str]
    stale: list[Receipt]
    scope_conflicts: list[tuple[str, str, str]]
    signature_verified: bool = True

    @property
    def ok(self) -> bool:
        """True when every approved entry is confirmed without anomalies."""

        return (
            not self.unknown
            and not self.mismatches
            and not self.missing
            and not self.stale
            and not self.scope_conflicts
        )

    @property
    def confirmed(self) -> dict[str, Receipt]:
        return self.accepted

    @property
    def accepted_list(self) -> list[Receipt]:
        return [self.accepted[name] for name in sorted(self.accepted)]

    @property
    def confirmed_list(self) -> list[Receipt]:
        return self.accepted_list

    @property
    def stale_receipts(self) -> list[Receipt]:
        return self.stale

    @property
    def unknown_files(self) -> list[UnknownFile]:
        return self.unknown

    @property
    def duplicate_names(self) -> list[Duplicate]:
        return self.duplicates

    @property
    def mismatched(self) -> list[Mismatch]:
        return self.mismatches

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "signature_verified": self.signature_verified,
            "accepted": [
                receipt.to_dict()
                for receipt in sorted(
                    self.accepted.values(), key=lambda item: item.name
                )
            ],
            "renamed": [
                receipt.to_dict()
                for receipt in sorted(self.renamed.values(), key=lambda item: item.name)
            ],
            "unknown": [item.to_dict() for item in self.unknown],
            "duplicates": [item.to_dict() for item in self.duplicates],
            "mismatches": [item.to_dict() for item in self.mismatches],
            "missing": list(self.missing),
            "stale": [item.to_dict() for item in self.stale],
            "scope_conflicts": [
                {"name": name, "approved": digest, "signed": signed}
                for name, digest, signed in self.scope_conflicts
            ],
        }


def scan_directory(
    root: str | os.PathLike, algorithm: str = DEFAULT_ALGORITHM
) -> list[Observation]:
    """Hash every ordinary file below ``root``, skipping links and folders."""

    root_path = Path(root)
    observations: list[Observation] = []
    for directory, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames if not Path(directory, name).is_symlink()
        )
        for filename in sorted(filenames):
            absolute = Path(directory, filename)
            if absolute.is_symlink() or not absolute.is_file():
                continue
            relative = absolute.relative_to(root_path).as_posix()
            observations.append(
                Observation(
                    path=relative,
                    name=filename,
                    digest=digest_file(absolute, algorithm),
                    size=absolute.stat().st_size,
                )
            )
    return observations


def observe_file(
    path: str | os.PathLike,
    name: str | None = None,
    algorithm: str = DEFAULT_ALGORITHM,
) -> Observation:
    """Hash one ordinary file and return its observation."""

    path_string = os.fspath(path)
    size = os.lstat(path_string).st_size
    if os.path.islink(path_string) or not os.path.isfile(path_string):
        raise ValueError(f"not an ordinary file: {path_string}")
    return Observation(
        path=path_string,
        name=name or os.path.basename(path_string),
        digest=digest_file(path_string, algorithm),
        size=size,
    )


def _coerce_manifest(manifest: ReceiptManifest | Mapping[str, Any]) -> ReceiptManifest:
    if isinstance(manifest, ReceiptManifest):
        return manifest
    if isinstance(manifest, Mapping):
        return ReceiptManifest.from_dict(manifest)
    raise TypeError("manifest must be a ReceiptManifest or mapping")


def _manifest_from_envelope_payload(payload: bytes) -> ReceiptManifest:
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"envelope payload is not a JSON manifest: {e}") from e

    if isinstance(data, list):
        data = {"version": 1, "entries": data}
    if not isinstance(data, Mapping):
        raise ValueError("envelope payload must contain a manifest object")

    manifest_data = dict(data)
    # The DSSE envelope already authenticates this payload; any inner
    # signature container is not a separate trust boundary here.
    manifest_data.pop("signatures", None)
    if "entries" not in manifest_data:
        for alias in ("files", "artifacts"):
            if alias in manifest_data:
                manifest_data["entries"] = manifest_data[alias]
                break
    return ReceiptManifest.from_dict(manifest_data)


def _coerce_observations(  # noqa: PLR0912
    observed: Any, root: Path | None = None
) -> list[Observation]:
    if isinstance(observed, (str, os.PathLike)):
        path = Path(observed)
        if path.is_dir():
            return scan_directory(path)
        return [observe_file(path)]

    if isinstance(observed, Mapping):
        observations: list[Observation] = []
        for item_path, value in observed.items():
            if isinstance(value, bytes):
                digest = digest_bytes(value)
                size = len(value)
            elif isinstance(value, Observation):
                observations.append(value)
                continue
            else:
                digest = normalize_digest(value)
                try:
                    size = os.stat(os.fspath(item_path)).st_size
                except OSError:
                    size = None
            path_string = os.fspath(item_path)
            observations.append(
                Observation(
                    path=path_string,
                    digest=digest,
                    size=size,
                )
            )
        return observations

    observations = []
    for item in observed:
        if isinstance(item, Observation):
            observations.append(item)
        elif isinstance(item, Mapping):
            observations.append(Observation.from_dict(item))
        elif isinstance(item, tuple) and len(item) == _PAIR_LENGTH:
            value = item[1]
            observations.append(
                Observation(
                    path=os.fspath(item[0]),
                    digest=(
                        digest_bytes(value)
                        if isinstance(value, bytes)
                        else normalize_digest(value)
                    ),
                    size=len(value) if isinstance(value, bytes) else None,
                )
            )
        elif isinstance(item, (str, os.PathLike)):
            observations.append(observe_file(item))
        else:
            raise ValueError(f"invalid observation: {item!r}")

    if root is not None:
        normalized: list[Observation] = []
        for observation in observations:
            path = Path(observation.path)
            if path.is_absolute():
                try:
                    relative = path.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    relative = observation.path
            else:
                relative = observation.path.replace("\\", "/")
            normalized.append(replace(observation, path=relative))
        observations = normalized

    if root is not None:
        observations = [
            observation
            if observation.size is not None
            or not os.path.isfile(_resolve_path(root, observation.path))
            else replace(
                observation,
                size=_resolve_path(root, observation.path).stat().st_size,
            )
            for observation in observations
        ]

    return observations


def _resolve_path(root: Path, stored_path: str) -> Path:
    path = Path(stored_path)
    if path.is_absolute():
        return path
    candidate = (root / path).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as e:
        raise ValueError(f"path escapes batch root: {stored_path!r}") from e
    return candidate


def _validate_receipt(  # noqa: PLR0911
    receipt: Receipt, entry: ManifestEntry, root: Path
) -> str | None:
    """Return a stale reason, or ``None`` if the bytes are still present."""

    if receipt.digest != entry.digest:
        return "manifest_digest_changed"
    try:
        path = _resolve_path(root, receipt.path)
    except ValueError:
        return "outside_batch_root"
    try:
        if path.is_symlink() or not path.is_file():
            return "missing"
        if receipt.size is not None and path.stat().st_size != receipt.size:
            return "bytes_changed"
        observed_digest = digest_file(path)
    except ValueError:
        return "bytes_changed"
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "bytes_changed"
    if observed_digest != receipt.digest:
        return "bytes_changed"
    return None


def _find_duplicates(observations: Sequence[Observation]) -> list[Duplicate]:
    by_name: dict[str, list[Observation]] = defaultdict(list)
    by_digest: dict[str, list[Observation]] = defaultdict(list)
    seen_paths = set()
    for observation in observations:
        if observation.path in seen_paths:
            continue
        seen_paths.add(observation.path)
        by_name[observation.name].append(observation)
        by_digest[observation.digest].append(observation)

    duplicates: dict[tuple[Any, ...], Duplicate] = {}
    for name, group in by_name.items():
        if len(group) < _MIN_DUPLICATES:
            continue
        by_digest_within_name: dict[str, list[Observation]] = defaultdict(list)
        for observation in group:
            by_digest_within_name[observation.digest].append(observation)
        equivalent = len(by_digest_within_name) == 1
        duplicates[("name", name)] = Duplicate(
            kind="equivalent_name" if equivalent else "name_collision",
            name=name,
            digest=group[0].digest if equivalent else None,
            paths=tuple(sorted(item.path for item in group)),
            equivalent=equivalent,
        )
        if not equivalent:
            for digest, subgroup in by_digest_within_name.items():
                if len(subgroup) < _MIN_DUPLICATES:
                    continue
                duplicates[("name_digest", name, digest)] = Duplicate(
                    kind="equivalent_name",
                    name=name,
                    digest=digest,
                    paths=tuple(sorted(item.path for item in subgroup)),
                    equivalent=True,
                )

    for digest, group in by_digest.items():
        names = {item.name for item in group}
        if len(group) < _MIN_DUPLICATES or len(names) < _MIN_DUPLICATES:
            continue
        duplicates[("digest", digest)] = Duplicate(
            kind="equivalent_content",
            digest=digest,
            paths=tuple(sorted(item.path for item in group)),
            equivalent=True,
        )

    return sorted(
        duplicates.values(),
        key=lambda item: (item.kind, item.name or "", item.paths),
    )


def reconcile(  # noqa: PLR0912, PLR0913, PLR0915
    manifest: ReceiptManifest | Mapping[str, Any] | Envelope,
    keys: Key | Iterable[Key] | None = None,
    observed: Any = None,
    approved_scope: ApprovedScope | Mapping[str, Any] | Iterable[Any] | None = None,
    *,
    key: Key | None = None,
    public_key: Key | None = None,
    scope: ApprovedScope | Mapping[str, Any] | Iterable[Any] | None = None,
    approved: ApprovedScope | Mapping[str, Any] | Iterable[Any] | None = None,
    observations: Any = None,
    journal: ReceiptJournal | str | os.PathLike | None = None,
    root: str | os.PathLike | None = None,
    allow_renames: bool = True,
    threshold: int = 1,
) -> ReceiptReport:
    """Verify a signed manifest, then bind its digests to observed files.

    The manifest signature is always checked first.  Reconciliation only uses
    entries which are both signed and approved by the caller.  An observation
    whose basename is approved is accepted only if its digest (and size, when
    signed) matches.  An observation with an unapproved basename may be bound
    by digest as a rename, unless ``allow_renames`` is false.

    Prior receipts in ``journal`` are read again on every call.  Valid prior
    receipts are retained even if the current observation set is incomplete;
    receipts whose bytes disappeared or changed are retained but marked stale
    and excluded from ``accepted``.

    Args:
        manifest: Signed manifest, or its serialized mapping.
        keys: One public key or an iterable of public keys.
        observed: A directory, a single path, an observation mapping/iterable.
        approved_scope: Caller-approved names, or a mapping of names to
            caller-pinned digests.  ``None`` approves every signed entry.
        journal: Optional durable receipt journal for interrupted batches.
        root: Directory against which relative observed and receipt paths are
            resolved.  Falls back to the journal root.
        allow_renames: Whether content matching under a different basename is
            accepted as a renamed attachment.
        threshold: Number of manifest signatures that must verify.

    Raises:
        VerificationError: The manifest signature did not verify.
        ValueError: Invalid inputs (for example conflicting approval digests).
    """

    if journal is not None and not isinstance(journal, ReceiptJournal):
        journal = ReceiptJournal(journal)

    envelope: Envelope | None = None
    if isinstance(manifest, Envelope):
        envelope = manifest
        signed_manifest = _manifest_from_envelope_payload(envelope.payload)
    elif (
        isinstance(manifest, Mapping)
        and "payload" in manifest
        and "payloadType" in manifest
        and "entries" not in manifest
    ):
        envelope = Envelope.from_dict(dict(manifest))
        signed_manifest = _manifest_from_envelope_payload(envelope.payload)
    else:
        signed_manifest = _coerce_manifest(manifest)
    if keys is None:
        keys = key if key is not None else public_key
    if keys is None:
        raise ValueError("a verification key is required")
    if approved_scope is None:
        approved_scope = scope if scope is not None else approved
    if observations is not None:
        if observed is not None:
            raise ValueError("pass either observed or observations, not both")
        observed = observations
    if observed is None:
        fallback_root = (
            root
            if root is not None
            else (journal.root if journal is not None else None)
        )
        if fallback_root is None:
            raise ValueError("observed files or a root directory are required")
        observed = fallback_root
    key_list = [keys] if isinstance(keys, Key) else list(keys)
    if envelope is not None:
        envelope.verify(key_list, threshold)
    else:
        signed_manifest.verify(key_list, threshold)

    if root is not None:
        root_path = Path(root).resolve()
    elif journal is not None and journal.root is not None:
        root_path = journal.root
    else:
        root_path = Path.cwd()

    if journal is not None:
        journal.root = root_path

    if journal is not None and signed_manifest.batch_id is not None:
        if journal.batch_id is None:
            journal.batch_id = signed_manifest.batch_id
        elif journal.batch_id != signed_manifest.batch_id:
            raise ValueError(
                f"journal batch is {journal.batch_id!r}, "
                f"manifest batch is {signed_manifest.batch_id!r}"
            )

    scope = ApprovedScope.from_value(approved_scope, allow_renames=allow_renames)
    observations = _coerce_observations(observed, root_path)

    approved: dict[str, ManifestEntry] = {}
    scope_conflicts: list[tuple[str, str, str]] = []
    for name, entry in signed_manifest.entries.items():
        if not scope.includes(name):
            continue
        pinned = scope.digests.get(name) if scope.digests else None
        if pinned is not None and pinned != entry.digest:
            scope_conflicts.append((name, pinned, entry.digest))
            continue
        approved[name] = entry

    accepted: dict[str, Receipt] = {}
    stale: list[Receipt] = []

    if journal is not None:
        for previous in journal.receipts:
            entry = signed_manifest.entries.get(previous.name)
            if entry is None:
                updated = journal.mark_stale(previous.name, "not_in_current_manifest")
            elif previous.name not in approved:
                updated = journal.mark_stale(previous.name, "outside_approved_scope")
            else:
                reason = _validate_receipt(previous, approved[previous.name], root_path)
                if reason is None:
                    if previous.stale_reason is not None:
                        journal.record(replace(previous, stale_reason=None))
                    accepted[previous.name] = replace(previous, stale_reason=None)
                    updated = None
                else:
                    updated = journal.mark_stale(previous.name, reason)

            if updated is not None:
                stale.append(updated)

    by_digest: dict[str, list[ManifestEntry]] = defaultdict(list)
    for entry in approved.values():
        by_digest[entry.digest].append(entry)
    for entries in by_digest.values():
        entries.sort(key=lambda item: item.name)

    unknown: list[UnknownFile] = []
    mismatches: list[Mismatch] = []
    seen_paths = set()

    for observation in sorted(observations, key=lambda item: item.path):
        if observation.path in seen_paths:
            continue
        seen_paths.add(observation.path)

        named_entry = approved.get(observation.name)
        if named_entry is not None and _matches(named_entry, observation):
            receipt = _accept(named_entry, observation, accepted, journal)
            if receipt is not None:
                accepted[named_entry.name] = receipt
            continue

        if named_entry is not None:
            mismatches.append(
                Mismatch(
                    name=named_entry.name,
                    path=observation.path,
                    expected_digest=named_entry.digest,
                    observed_digest=observation.digest,
                )
            )

        if observation.digest in by_digest:
            if not scope.allow_renames:
                if named_entry is None:
                    unknown.append(_unknown(observation, "renamed_not_allowed"))
                continue
            for candidate in by_digest[observation.digest]:
                if candidate.name not in accepted:
                    receipt = _accept(candidate, observation, accepted, journal)
                    if receipt is not None:
                        accepted[candidate.name] = receipt
                    break
            continue

        if named_entry is not None:
            continue

        if any(name == observation.name for name, _, _ in scope_conflicts):
            reason = "approval_digest_mismatch"
        elif observation.name in signed_manifest.entries:
            reason = "outside_approved_scope"
        elif any(
            entry.digest == observation.digest
            for entry in signed_manifest.entries.values()
        ):
            reason = "outside_approved_scope"
        else:
            reason = "not_in_manifest"
        unknown.append(_unknown(observation, reason))

    missing = sorted(name for name in approved if name not in accepted)
    stale = [receipt for receipt in stale if receipt.name not in accepted]

    return ReceiptReport(
        accepted=accepted,
        renamed={
            name: receipt for name, receipt in accepted.items() if receipt.renamed
        },
        unknown=unknown,
        duplicates=_find_duplicates(observations),
        mismatches=mismatches,
        missing=missing,
        stale=stale,
        scope_conflicts=scope_conflicts,
    )


def _matches(entry: ManifestEntry, observation: Observation) -> bool:
    if entry.digest != observation.digest:
        return False
    if entry.size is None or observation.size is None:
        return True
    return entry.size == observation.size


def _accept(
    entry: ManifestEntry,
    observation: Observation,
    accepted: Mapping[str, Receipt],
    journal: ReceiptJournal | None,
) -> Receipt | None:
    current = accepted.get(entry.name)
    if current is not None:
        return None
    receipt = Receipt(
        name=entry.name,
        digest=entry.digest,
        path=observation.path,
        size=observation.size,
    )
    if journal is not None:
        return journal.record(receipt)
    return receipt


def _unknown(observation: Observation, reason: str) -> UnknownFile:
    return UnknownFile(
        path=observation.path,
        name=observation.name,
        digest=observation.digest,
        reason=reason,
    )


# Convenient names for callers describing the operation rather than the module.
hash_bytes = digest_bytes
hash_file = digest_file
observe = observe_file
reconcile_receipts = reconcile
verify_and_reconcile = reconcile
verify_batch = reconcile
verify_receipts = reconcile
verify_manifest = ReceiptManifest.verify
reconcile_batch = reconcile
verify_offline_receipts = reconcile
