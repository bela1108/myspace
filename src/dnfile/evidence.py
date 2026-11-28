# -*- coding: utf-8 -*-
"""Static evidence reconciliation for managed assemblies.

This module answers a narrow question that is easy to get wrong when a
directory of .NET files is reviewed only by name and version::

    several receipts claim the same managed assembly; were they really
    independent observations, or did every receipt point at one static
    observation of one carrier?

The model deliberately separates three things:

* a :class:`Handover` is a claim (normally one ``AssemblyRef`` row);
* an :class:`Observation` is one manifest entry made by one source;
* a :class:`Carrier` is the concrete bytes, identified by a digest.

A carrier may be observed twice by two different sources.  That still counts
as one carrier, but the observations are independent.  Conversely, two
handovers that point at the same observation share that observation even when
the observation is perfectly valid for both of them.  Cumulative counts in a
:class:`EvidenceReport` therefore use carriers, never handover rows or
observation rows.

Everything here is read-only.  Parsing a ``dnPE`` object does not load or run
the assembly; only metadata tables and resource bytes already parsed by
dnfile are inspected.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable as ABCIterable
from collections.abc import Mapping as ABCMapping
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union


MATCH_IDENTITY = "identity"
MATCH_IDENTITY_WEAK = "identity_weak"
MATCH_NAME = "name"

STATUS_VERIFIED = "verified"
STATUS_NAME_ONLY = "name_only"
STATUS_AMBIGUOUS = "ambiguous"
STATUS_UNVERIFIED = "unverified"
STATUS_RETRACTED = "retracted"

_NEUTRAL_CULTURES = ("", "neutral", "none")
_ASSEMBLY_FLAG_PUBLIC_KEY = 0x0001
_HASH_ALGORITHMS = {
    0x8003: "md5",
    0x8004: "sha1",
    0x800C: "sha256",
    0x800D: "sha384",
    0x800E: "sha512",
}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_VERSION_RE = re.compile(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?\s*$")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _normalize_name(value: Any) -> str:
    return _as_text(value).strip().casefold()


def _simple_name(value: Any) -> str:
    """Return a comparison key for a managed name or a file name."""
    text = _as_text(value).strip().replace("\\", "/")
    text = text.rsplit("/", 1)[-1]
    lowered = text.casefold()
    for suffix in (".dll", ".exe", ".netmodule"):
        if lowered.endswith(suffix):
            return lowered[: -len(suffix)]
    return lowered


def _file_stem(value: Any) -> str:
    text = _as_text(value).strip().replace("\\", "/")
    text = text.rsplit("/", 1)[-1]
    lowered = text.casefold()
    for suffix in (".dll", ".exe", ".netmodule"):
        if lowered.endswith(suffix):
            return text[: -len(suffix)]
    return text


def _normalize_culture(value: Any) -> str:
    text = _as_text(value).strip().casefold()
    if text in _NEUTRAL_CULTURES:
        return ""
    return text


def _normalize_version(value: Any) -> Optional[Tuple[int, int, int, int]]:
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return (value, 0, 0, 0)
    if isinstance(value, (tuple, list)):
        parts = list(value)
        if not 1 <= len(parts) <= 4:
            return None
        try:
            parts = [int(p) for p in parts]
        except (TypeError, ValueError):
            return None
        return tuple((parts + [0, 0, 0, 0])[:4])  # type: ignore[return-value]
    match = _VERSION_RE.match(_as_text(value))
    if not match:
        return None
    return tuple(int(p or 0) for p in match.groups())  # type: ignore[return-value]


def _as_bytes(value: Any) -> bytes:
    if value is None or value == "":
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    text = _as_text(value).strip()
    compact = text.replace("0x", "").replace(" ", "").replace(":", "").replace("-", "")
    if compact and len(compact) % 2 == 0 and _HEX_RE.match(compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            pass
    return text.encode("utf-8")


def _public_key_token(public_key: bytes) -> bytes:
    """Return the ECMA-335 strong-name token for a full public key."""
    if not public_key:
        return b""
    return hashlib.sha1(public_key).digest()[-8:][::-1]


def _split_digest(value: Any, algorithm: Optional[str]) -> Tuple[str, str]:
    text = _as_text(value).strip()
    if not text:
        return "", ""
    chosen = (algorithm or "").strip().casefold()
    if ":" in text:
        prefix, rest = text.split(":", 1)
        if prefix and "/" not in prefix and re.match(r"^[A-Za-z0-9_-]+$", prefix):
            chosen = chosen or prefix.casefold()
            text = rest.strip()
    if not chosen:
        chosen = "sha256"
    if text and _HEX_RE.match(text):
        text = text.casefold()
    return chosen.casefold(), text


def _digest_bytes(data: bytes, algorithm: str = "sha256") -> str:
    try:
        digest = hashlib.new(algorithm)
    except ValueError as e:
        raise ValueError("unsupported digest algorithm: {}".format(algorithm)) from e
    digest.update(data)
    return digest.hexdigest()


@dataclass(frozen=True)
class Carrier:
    """A concrete byte carrier, identified by an algorithm and digest."""

    digest: str
    algorithm: str = "sha256"
    size: Optional[int] = None
    kind: str = "file"

    @classmethod
    def from_bytes(cls, data: bytes, algorithm: str = "sha256", kind: str = "file") -> "Carrier":
        algorithm = algorithm.casefold()
        return cls(digest=_digest_bytes(data, algorithm), algorithm=algorithm, size=len(data), kind=kind)

    @classmethod
    def from_digest(
        cls,
        value: Any,
        size: Optional[int] = None,
        algorithm: Optional[str] = None,
        kind: str = "file",
    ) -> "Carrier":
        if isinstance(value, (bytes, bytearray)):
            return cls(digest=bytes(value).hex(), algorithm=(algorithm or "sha256").casefold(), size=size, kind=kind)
        algorithm, digest = _split_digest(value, algorithm)
        if not digest:
            return cls.unknown(size=size, kind=kind)
        return cls(digest=digest, algorithm=algorithm, size=size, kind=kind)

    @classmethod
    def unknown(cls, size: Optional[int] = None, kind: str = "file") -> "Carrier":
        return cls(digest="", algorithm="", size=size, kind=kind)

    @property
    def verifiable(self) -> bool:
        """Whether this carrier has enough information to be re-checked."""
        return bool(self.digest)

    @property
    def key(self) -> str:
        if not self.digest:
            return ""
        return "{}:{}".format(self.algorithm or "unknown", self.digest)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "digest": self.digest,
            "algorithm": self.algorithm,
            "size": self.size,
            "kind": self.kind,
            "verifiable": self.verifiable,
            "key": self.key,
        }


@dataclass(frozen=True)
class AssemblyIdentity:
    """The parts of an assembly identity that survive static inspection."""

    name: str
    version: Optional[Tuple[int, int, int, int]] = None
    culture: str = ""
    public_key_token: bytes = b""
    public_key: bytes = b""
    flags: int = 0

    @classmethod
    def from_row(cls, row: Any) -> "AssemblyIdentity":
        """Build an identity from a dnfile ``AssemblyRefRow``/``AssemblyRow``."""
        version = None
        version_parts = [getattr(row, part, None) for part in ("MajorVersion", "MinorVersion", "BuildNumber", "RevisionNumber")]
        if all(part is not None for part in version_parts):
            version = tuple(int(part) for part in version_parts)  # type: ignore[assignment]

        flags = int(getattr(row, "Flags", 0) or 0)
        raw_key = _as_bytes(getattr(row, "PublicKey", b""))
        public_key = b""
        token = b""
        if raw_key:
            if flags & _ASSEMBLY_FLAG_PUBLIC_KEY:
                public_key = raw_key
                token = _public_key_token(raw_key)
            else:
                token = raw_key

        return cls(
            name=_as_text(getattr(row, "Name", "")),
            version=version,
            culture=_normalize_culture(getattr(row, "Culture", "")),
            public_key_token=token,
            public_key=public_key,
            flags=flags,
        )

    @classmethod
    def from_value(cls, value: Any) -> "AssemblyIdentity":
        if isinstance(value, AssemblyIdentity):
            return value
        if isinstance(value, str):
            return cls(name=value)
        if isinstance(value, ABCMapping):
            data: Dict[str, Any] = dict(value)
            nested = data.get("assembly")
            if isinstance(nested, ABCMapping):
                data.update(nested)
            for key in ("identity", "assembly_identity"):
                nested = data.get(key)
                if isinstance(nested, ABCMapping):
                    data.update(nested)
            name = data.get("assembly_name") or data.get("name") or ""
            token = _as_bytes(data.get("public_key_token") or data.get("public_key_or_token"))
            public_key = _as_bytes(data.get("public_key"))
            flags = int(data.get("flags") or 0)
            if public_key and not token:
                token = _public_key_token(public_key)
            elif token and flags & _ASSEMBLY_FLAG_PUBLIC_KEY and not public_key:
                public_key = token
                token = _public_key_token(public_key)
            return cls(
                name=_as_text(name),
                version=_normalize_version(data.get("version")),
                culture=_normalize_culture(data.get("culture")),
                public_key_token=token,
                public_key=public_key,
                flags=flags,
            )
        if value is None:
            return cls(name="")
        return cls(name=_as_text(getattr(value, "Name", value)))

    @property
    def normalized_name(self) -> str:
        return _normalize_name(self.name)

    @property
    def display(self) -> str:
        parts = [self.name or "<unnamed>"]
        if self.version:
            parts.append(".".join(str(p) for p in self.version))
        if self.culture:
            parts.append(self.culture)
        if self.public_key_token:
            parts.append(self.public_key_token.hex())
        return "/".join(parts)

    @property
    def key(self) -> Tuple[str, Optional[Tuple[int, int, int, int]], str, bytes]:
        return (self.normalized_name, self.version, self.culture, self.public_key_token)

    def match(self, other: "AssemblyIdentity") -> Optional[str]:
        """Return the strength of an identity match, or ``None``.

        A version/token/culture conflict is never downgraded to a name match;
        that keeps same-name, different-version assemblies separate.
        """
        if not self.normalized_name or self.normalized_name != other.normalized_name:
            return None
        if self.public_key_token and other.public_key_token and self.public_key_token != other.public_key_token:
            return None
        if self.culture and other.culture and self.culture != other.culture:
            return None
        if self.version and other.version:
            if self.version != other.version:
                return None
            return MATCH_IDENTITY
        return MATCH_IDENTITY_WEAK

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": list(self.version) if self.version else None,
            "culture": self.culture,
            "public_key_token": self.public_key_token.hex() if self.public_key_token else "",
            "public_key": self.public_key.hex() if self.public_key else "",
            "flags": self.flags,
            "display": self.display,
        }


@dataclass(frozen=True)
class Observation:
    """One source's static observation of one carrier."""

    observation_id: str
    manifest_id: str
    carrier: Carrier
    identity: Optional[AssemblyIdentity] = None
    name: str = ""
    locator: str = ""
    source: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def simple_name(self) -> str:
        if self.name:
            return _simple_name(self.name)
        if self.identity is not None:
            return _simple_name(self.identity.name)
        return ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "manifest_id": self.manifest_id,
            "locator": self.locator,
            "source": self.source,
            "name": self.name,
            "identity": self.identity.to_dict() if self.identity else None,
            "carrier": self.carrier.to_dict(),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class Handover:
    """A receipt-like claim that a managed assembly is present."""

    handover_id: str
    identity: AssemblyIdentity
    source: str = ""
    observations: Tuple[str, ...] = ()
    claim: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_row(cls, row: Any, index: int = 0, source: str = "dnfile:AssemblyRef") -> "Handover":
        return cls(
            handover_id="AssemblyRef#{}".format(index + 1),
            identity=AssemblyIdentity.from_row(row),
            source=source,
            claim={"table": "AssemblyRef", "row": index + 1},
        )

    @classmethod
    def from_value(cls, value: Any) -> "Handover":
        if isinstance(value, Handover):
            return value
        if isinstance(value, ABCMapping):
            data = dict(value)
            identity_value = data.get("identity")
            if identity_value is None:
                identity_value = data.get("assembly") or data
            observations = data.get("observations") or data.get("observation_ids") or data.get("evidence") or ()
            if isinstance(observations, str):
                observations = (observations,)
            return cls(
                handover_id=_as_text(data.get("handover_id") or data.get("id") or "handover"),
                identity=AssemblyIdentity.from_value(identity_value),
                source=_as_text(data.get("source", "")),
                observations=tuple(_as_text(item) for item in observations),
                claim=data.get("claim", {}),
            )
        return cls(handover_id="handover", identity=AssemblyIdentity.from_value(value))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "handover_id": self.handover_id,
            "identity": self.identity.to_dict(),
            "source": self.source,
            "declared_observations": list(self.observations),
            "claim": dict(self.claim),
        }


@dataclass(frozen=True)
class PlainManifest:
    """A plain, unsigned inventory of observations from one source."""

    manifest_id: str
    observations: Tuple[Observation, ...]
    source: str = ""

    @classmethod
    def from_records(cls, manifest_id: str, records: Iterable[Any], source: str = "") -> "PlainManifest":
        observations: List[Observation] = []
        for index, record in enumerate(records):
            if isinstance(record, Observation):
                observations.append(record)
            else:
                observations.append(_observation_from_record(manifest_id, index, record, source))
        return cls(manifest_id=manifest_id, observations=tuple(observations), source=source or manifest_id)

    @classmethod
    def from_pe_files(cls, pe: Any, manifest_id: str = "File") -> "PlainManifest":
        return cls(
            manifest_id=manifest_id,
            observations=tuple(observations_from_pe_files(pe, manifest_id=manifest_id)),
            source="dnfile:File",
        )

    @classmethod
    def from_pe_resources(cls, pe: Any, manifest_id: str = "ManifestResource") -> "PlainManifest":
        return cls(
            manifest_id=manifest_id,
            observations=tuple(observations_from_pe_resources(pe, manifest_id=manifest_id)),
            source="dnfile:ManifestResource",
        )

    @classmethod
    def from_files(cls, manifest_id: str, paths: Iterable[Any], parse_identity: bool = True) -> "PlainManifest":
        records: List[Dict[str, Any]] = []
        for path_value in paths:
            path = os.fspath(path_value)
            with open(path, "rb") as handle:
                data = handle.read()
            identity: Optional[AssemblyIdentity] = None
            if parse_identity:
                try:
                    import dnfile

                    parsed = dnfile.dnPE(path)
                    net = getattr(parsed, "net", None)
                    tables = getattr(net, "mdtables", None)
                    assembly = getattr(tables, "Assembly", None)
                    rows = list(getattr(assembly, "rows", ()) or ())
                    if rows:
                        identity = AssemblyIdentity.from_row(rows[0])
                except Exception:
                    identity = None
            record: Dict[str, Any] = {
                "name": os.path.basename(path),
                "path": path,
                "sha256": _digest_bytes(data, "sha256"),
                "size": len(data),
            }
            if identity is not None:
                record["identity"] = identity.to_dict()
            records.append(record)
        return cls.from_records(manifest_id, records, source="filesystem")

    def by_id(self) -> Dict[str, Observation]:
        return {observation.observation_id: observation for observation in self.observations}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "source": self.source,
            "observation_count": len(self.observations),
            "observations": [observation.to_dict() for observation in self.observations],
        }


def _observation_from_record(manifest_id: str, index: int, record: Any, source: str) -> Observation:
    if isinstance(record, str):
        return Observation(
            observation_id="{}#{}".format(manifest_id, index),
            manifest_id=manifest_id,
            carrier=Carrier.unknown(),
            name=record,
            locator="{}[{}]".format(manifest_id, index),
            source=source or manifest_id,
        )
    if not isinstance(record, ABCMapping):
        raise TypeError("manifest record must be a mapping or Observation, got {}".format(type(record).__name__))

    data = dict(record)
    name = _as_text(data.get("name") or data.get("file_name") or data.get("path") or "")
    observation_id = _as_text(data.get("observation_id") or data.get("id") or "{}#{}".format(manifest_id, index))
    locator = _as_text(data.get("locator") or data.get("source_ref") or data.get("path") or "{}[{}]".format(manifest_id, index))

    carrier: Carrier
    if "data" in data or "bytes" in data:
        raw = data.get("data", data.get("bytes"))
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        carrier = Carrier.from_bytes(bytes(raw), _as_text(data.get("algorithm") or "sha256") or "sha256", kind="file")
    elif data.get("digest") is not None:
        carrier = Carrier.from_digest(data.get("digest"), size=data.get("size"), algorithm=data.get("algorithm"), kind="file")
    elif data.get("sha256") is not None:
        carrier = Carrier.from_digest(data.get("sha256"), size=data.get("size"), algorithm="sha256", kind="file")
    elif data.get("sha1") is not None:
        carrier = Carrier.from_digest(data.get("sha1"), size=data.get("size"), algorithm="sha1", kind="file")
    elif data.get("hash") is not None:
        carrier = Carrier.from_digest(data.get("hash"), size=data.get("size"), algorithm=data.get("algorithm"), kind="file")
    else:
        carrier = Carrier.unknown(size=data.get("size"), kind="file")

    identity: Optional[AssemblyIdentity] = None
    identity_value = data.get("identity") or data.get("assembly")
    if identity_value is not None:
        identity = AssemblyIdentity.from_value(identity_value)
    elif any(key in data for key in ("assembly_name", "version", "public_key_token", "public_key")):
        identity_data = dict(data)
        identity_data["name"] = data.get("assembly_name") or _file_stem(name)
        identity = AssemblyIdentity.from_value(identity_data)

    metadata = data.get("metadata")
    if not isinstance(metadata, ABCMapping):
        known = {
            "observation_id", "id", "name", "file_name", "path", "locator", "source_ref", "source",
            "digest", "sha256", "sha1", "hash", "algorithm", "size", "data", "bytes", "identity",
            "assembly", "assembly_name", "version", "culture", "public_key_token", "public_key", "flags",
            "metadata",
        }
        metadata = {key: value for key, value in data.items() if key not in known}

    return Observation(
        observation_id=observation_id,
        manifest_id=manifest_id,
        carrier=carrier,
        identity=identity,
        name=name,
        locator=locator,
        source=_as_text(data.get("source") or source or manifest_id),
        metadata=dict(metadata),
    )


def _table_rows(pe: Any, table_name: str) -> List[Any]:
    net = getattr(pe, "net", None)
    tables = getattr(net, "mdtables", None)
    table = getattr(tables, table_name, None)
    rows = getattr(table, "rows", None)
    return list(rows) if rows is not None else []


def handovers_from_pe(pe: Any, include_module_refs: bool = False) -> List[Handover]:
    """Build handover claims from a parsed ``dnPE`` object."""
    handovers = [Handover.from_row(row, index) for index, row in enumerate(_table_rows(pe, "AssemblyRef"))]
    if include_module_refs:
        for index, row in enumerate(_table_rows(pe, "ModuleRef")):
            handovers.append(
                Handover(
                    handover_id="ModuleRef#{}".format(index + 1),
                    identity=AssemblyIdentity(name=_as_text(getattr(row, "Name", ""))),
                    source="dnfile:ModuleRef",
                    claim={"table": "ModuleRef", "row": index + 1},
                )
            )
    return handovers


def _hash_algorithm_for_pe(pe: Any) -> str:
    rows = _table_rows(pe, "Assembly")
    if rows:
        try:
            value = int(getattr(rows[0], "HashAlgId", 0) or 0)
        except (TypeError, ValueError):
            value = 0
        if value in _HASH_ALGORITHMS:
            return _HASH_ALGORITHMS[value]
    return "sha1"


def observations_from_pe_files(pe: Any, manifest_id: str = "File") -> List[Observation]:
    """Treat the metadata ``File`` table as one plain carrier inventory."""
    algorithm = _hash_algorithm_for_pe(pe)
    observations: List[Observation] = []
    for index, row in enumerate(_table_rows(pe, "File")):
        raw_hash = _as_bytes(getattr(row, "HashValue", b""))
        carrier = Carrier.from_digest(raw_hash, algorithm=algorithm, kind="file") if raw_hash else Carrier.unknown(kind="file")
        flags = int(getattr(row, "Flags", 0) or 0)
        file_name = _as_text(getattr(row, "Name", ""))
        identity = AssemblyIdentity(name=_file_stem(file_name)) if flags & 0x0001 else None
        observations.append(
            Observation(
                observation_id="{}#{}".format(manifest_id, index + 1),
                manifest_id=manifest_id,
                carrier=carrier,
                identity=identity,
                name=file_name,
                locator="{}[{}]".format(manifest_id, index),
                source="dnfile:File",
                metadata={"table": "File", "row": index + 1, "flags": flags, "contains_metadata": bool(flags & 0x0001)},
            )
        )
    return observations


def observations_from_pe_resources(pe: Any, manifest_id: str = "ManifestResource") -> List[Observation]:
    """Treat parsed manifest resources as a second plain carrier inventory."""
    net = getattr(pe, "net", None)
    try:
        resources = list(getattr(net, "resources", ()) or ())
    except Exception:
        resources = []

    observations: List[Observation] = []
    for index, resource in enumerate(resources):
        name = _as_text(getattr(resource, "name", ""))
        data = getattr(resource, "data", None)
        rva = getattr(resource, "rva", None)
        size = getattr(resource, "size", None)
        if not isinstance(data, (bytes, bytearray)) and rva is not None and size is not None:
            try:
                data = pe.get_data(rva, size)
            except Exception:
                data = None
        if isinstance(data, (bytes, bytearray)):
            carrier = Carrier.from_bytes(bytes(data), "sha256", kind="resource")
        else:
            carrier = Carrier.unknown(size=size, kind="resource")
        observations.append(
            Observation(
                observation_id="{}#{}".format(manifest_id, index + 1),
                manifest_id=manifest_id,
                carrier=carrier,
                name=name,
                locator="{}[{}]".format(manifest_id, index),
                source="dnfile:ManifestResource",
                metadata={
                    "table": "ManifestResource",
                    "row": index + 1,
                    "rva": rva,
                    "size": size,
                    "public": bool(getattr(resource, "public", False)),
                    "private": bool(getattr(resource, "private", False)),
                },
            )
        )
    return observations


@dataclass(frozen=True)
class HandoverVerdict:
    """The conclusion for one handover under one set of live observations."""

    handover_id: str
    status: str
    relation: str
    supporting_observations: Tuple[str, ...]
    retracted_observations: Tuple[str, ...]
    carrier_ids: Tuple[str, ...]
    shared_observations: Tuple[str, ...] = ()
    shared_with: Mapping[str, Tuple[str, ...]] = field(default_factory=dict, compare=False, repr=False)
    reasons: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "handover_id": self.handover_id,
            "status": self.status,
            "relation": self.relation,
            "supporting_observations": list(self.supporting_observations),
            "retracted_observations": list(self.retracted_observations),
            "carrier_ids": list(self.carrier_ids),
            "shared_observations": list(self.shared_observations),
            "shared_with": {key: list(value) for key, value in self.shared_with.items()},
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class HandoverChange:
    """A handover whose conclusion changed after a retraction."""

    handover_id: str
    before_status: str
    after_status: str
    before_support: Tuple[str, ...]
    after_support: Tuple[str, ...]
    before_carriers: Tuple[str, ...]
    after_carriers: Tuple[str, ...]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "handover_id": self.handover_id,
            "before_status": self.before_status,
            "after_status": self.after_status,
            "before_support": list(self.before_support),
            "after_support": list(self.after_support),
            "before_carriers": list(self.before_carriers),
            "after_carriers": list(self.after_carriers),
            "reason": self.reason,
        }


class EvidenceReport:
    """A read-only reconciliation of handovers against plain manifests."""

    def __init__(
        self,
        handovers: Iterable[Union[Handover, Mapping[str, Any]]],
        manifests: Iterable[PlainManifest],
        retracted_observations: Iterable[str] = (),
        retracted_sources: Iterable[str] = (),
    ):
        self.handovers: Tuple[Handover, ...] = tuple(Handover.from_value(item) for item in handovers)
        self.manifests: Tuple[PlainManifest, ...] = tuple(manifests)
        self.manifest_order: Tuple[str, ...] = tuple(manifest.manifest_id for manifest in self.manifests)
        if len(set(self.manifest_order)) != len(self.manifest_order):
            raise ValueError("manifest ids must be unique")
        handover_ids = [handover.handover_id for handover in self.handovers]
        if len(set(handover_ids)) != len(handover_ids):
            raise ValueError("handover ids must be unique")
        self.retracted_observations = frozenset(str(item) for item in retracted_observations)
        self.retracted_sources = frozenset(str(item) for item in retracted_sources)

        self._observations: Dict[str, Observation] = {}
        for manifest in self.manifests:
            for observation in manifest.observations:
                if observation.observation_id in self._observations:
                    raise ValueError(
                        "duplicate observation id {!r} in manifests {!r} and {!r}".format(
                            observation.observation_id,
                            self._observations[observation.observation_id].manifest_id,
                            observation.manifest_id,
                        )
                    )
                self._observations[observation.observation_id] = observation

        self.live_observations: Dict[str, Observation] = {
            key: value for key, value in self._observations.items() if self._is_live(value)
        }
        self.verdicts: Tuple[HandoverVerdict, ...] = tuple(self._evaluate_all())

    def _is_live(self, observation: Observation) -> bool:
        return (
            observation.observation_id not in self.retracted_observations
            and observation.manifest_id not in self.retracted_sources
        )

    def _candidate_observations(self, handover: Handover) -> Tuple[Tuple[Observation, ...], str, List[str]]:
        reasons: List[str] = []
        if handover.observations:
            selected: List[Observation] = []
            for observation_id in handover.observations:
                observation = self._observations.get(observation_id)
                if observation is None:
                    reasons.append("declared observation {!r} is not present in any manifest".format(observation_id))
                    continue
                if observation not in selected:
                    selected.append(observation)
                if observation.identity is not None and handover.identity.match(observation.identity) is None:
                    reasons.append(
                        "declared observation {!r} has a different assembly identity".format(observation_id)
                    )
            return tuple(selected), "declared", reasons

        identity_hits: List[Tuple[Observation, str]] = []
        name_hits: List[Observation] = []
        for observation in self._observations.values():
            if observation.identity is not None:
                match = handover.identity.match(observation.identity)
                if match is not None:
                    identity_hits.append((observation, match))
                    continue
                if handover.identity.normalized_name and handover.identity.normalized_name == observation.identity.normalized_name:
                    # Same name but a real version/token/culture conflict.  Do
                    # not silently turn that into a name-only match.
                    reasons.append(
                        "observation {!r} has the same name but an incompatible identity".format(
                            observation.observation_id,
                        )
                    )
                    continue
            if _simple_name(handover.identity.name) and _simple_name(handover.identity.name) == observation.simple_name:
                name_hits.append(observation)
                if observation.identity is not None and handover.identity.match(observation.identity) is None:
                    reasons.append(
                        "observation {!r} matched by file name but its assembly identity differs".format(
                            observation.observation_id,
                        )
                    )

        if identity_hits:
            relation = MATCH_IDENTITY if all(match == MATCH_IDENTITY for _, match in identity_hits) else MATCH_IDENTITY_WEAK
            return tuple(observation for observation, _ in identity_hits), relation, reasons
        if name_hits:
            return tuple(name_hits), "name", reasons
        return (), "none", reasons

    def _evaluate_all(self) -> List[HandoverVerdict]:
        candidates: Dict[str, Tuple[Tuple[Observation, ...], str, List[str]]] = {
            handover.handover_id: self._candidate_observations(handover) for handover in self.handovers
        }

        live_support: Dict[str, Tuple[str, ...]] = {}
        for handover in self.handovers:
            live_support[handover.handover_id] = tuple(
                observation.observation_id
                for observation in candidates[handover.handover_id][0]
                if self._is_live(observation)
            )

        users: Dict[str, List[str]] = {}
        for handover in self.handovers:
            for observation_id in live_support[handover.handover_id]:
                users.setdefault(observation_id, []).append(handover.handover_id)
        shared_ids = {key for key, value in users.items() if len(value) > 1}

        verdicts: List[HandoverVerdict] = []
        for handover in self.handovers:
            observations, relation, reasons = candidates[handover.handover_id]
            live = [observation for observation in observations if self._is_live(observation)]
            withdrawn = [observation for observation in observations if not self._is_live(observation)]
            carriers = sorted({observation.carrier.key for observation in live if observation.carrier.verifiable})
            shared = tuple(sorted({observation.observation_id for observation in live} & shared_ids))

            if carriers:
                if len(carriers) > 1:
                    status = STATUS_AMBIGUOUS
                    reasons.append("multiple distinct carriers match this handover")
                elif relation == "name":
                    status = STATUS_NAME_ONLY
                elif relation == "declared" and any("different assembly identity" in reason for reason in reasons):
                    status = STATUS_AMBIGUOUS
                else:
                    status = STATUS_VERIFIED
            elif live:
                status = STATUS_UNVERIFIED
                reasons.append("matching observations have no verifiable digest")
            elif withdrawn:
                status = STATUS_RETRACTED
                reasons.append("all matching observations were retracted")
            else:
                status = STATUS_UNVERIFIED
                reasons.append("no matching observation in the supplied manifests")

            shared_with = {
                observation_id: tuple(value for value in users.get(observation_id, ()) if value != handover.handover_id)
                for observation_id in shared
            }
            verdicts.append(
                HandoverVerdict(
                    handover_id=handover.handover_id,
                    status=status,
                    relation=relation,
                    supporting_observations=tuple(observation.observation_id for observation in live),
                    retracted_observations=tuple(observation.observation_id for observation in withdrawn),
                    carrier_ids=tuple(carriers),
                    shared_observations=shared,
                    shared_with=shared_with,
                    reasons=tuple(dict.fromkeys(reasons)),
                )
            )
        return verdicts

    @property
    def verdict_by_id(self) -> Dict[str, HandoverVerdict]:
        return {verdict.handover_id: verdict for verdict in self.verdicts}

    @property
    def carrier_to_handovers(self) -> Dict[str, Tuple[str, ...]]:
        result: Dict[str, List[str]] = {}
        for verdict in self.verdicts:
            for carrier_id in verdict.carrier_ids:
                result.setdefault(carrier_id, []).append(verdict.handover_id)
        return {key: tuple(value) for key, value in sorted(result.items())}

    @property
    def shared_observation_groups(self) -> Dict[str, Tuple[str, ...]]:
        groups: Dict[str, List[str]] = {}
        for verdict in self.verdicts:
            for observation_id in verdict.supporting_observations:
                groups.setdefault(observation_id, []).append(verdict.handover_id)
        return {key: tuple(value) for key, value in sorted(groups.items()) if len(value) > 1}

    @property
    def unique_carrier_count(self) -> int:
        """Cumulative count: distinct verifiable carriers, not claims."""
        return len(self.carrier_to_handovers)

    @property
    def shared_carrier_groups(self) -> Dict[str, Tuple[str, ...]]:
        return {key: value for key, value in self.carrier_to_handovers.items() if len(value) > 1}

    @property
    def manifest_carrier_keys(self) -> Dict[str, Tuple[str, ...]]:
        result: Dict[str, Tuple[str, ...]] = {}
        for manifest in self.manifests:
            result[manifest.manifest_id] = tuple(
                sorted({
                    observation.carrier.key
                    for observation in manifest.observations
                    if self._is_live(observation) and observation.carrier.verifiable
                })
            )
        return result

    @property
    def inventory_carrier_keys(self) -> Tuple[str, ...]:
        return tuple(
            sorted({
                observation.carrier.key
                for observation in self.live_observations.values()
                if observation.carrier.verifiable
            })
        )

    @property
    def inventory_carrier_count(self) -> int:
        return len(self.inventory_carrier_keys)

    @property
    def manifest_overlap(self) -> Tuple[str, ...]:
        keys = list(self.manifest_carrier_keys.values())
        if len(keys) < 2:
            return ()
        overlap = set(keys[0])
        for other in keys[1:]:
            overlap &= set(other)
        return tuple(sorted(overlap))

    @property
    def status_counts(self) -> Dict[str, int]:
        counts = {
            STATUS_VERIFIED: 0,
            STATUS_NAME_ONLY: 0,
            STATUS_AMBIGUOUS: 0,
            STATUS_UNVERIFIED: 0,
            STATUS_RETRACTED: 0,
        }
        for verdict in self.verdicts:
            counts[verdict.status] += 1
        return counts

    def summary(self) -> Dict[str, Any]:
        counts = self.status_counts
        linked = sum(1 for verdict in self.verdicts if verdict.carrier_ids)
        linked_observations = {observation_id for verdict in self.verdicts for observation_id in verdict.supporting_observations}
        return {
            "handover_count": len(self.handovers),
            "linked_handover_count": linked,
            "cumulative_carrier_count": self.unique_carrier_count,
            "inventory_carrier_count": self.inventory_carrier_count,
            "unlinked_observation_count": len(self.live_observations) - len(linked_observations),
            "verified_count": counts[STATUS_VERIFIED],
            "weak_identity_count": sum(1 for verdict in self.verdicts if verdict.relation == MATCH_IDENTITY_WEAK),
            "name_only_count": counts[STATUS_NAME_ONLY],
            "ambiguous_count": counts[STATUS_AMBIGUOUS],
            "unverified_count": counts[STATUS_UNVERIFIED],
            "retracted_count": counts[STATUS_RETRACTED],
            "shared_observation_count": len(self.shared_observation_groups),
            "duplicate_claim_count": max(0, linked - self.unique_carrier_count),
            "manifest_ids": list(self.manifest_order),
            "manifest_overlap": list(self.manifest_overlap),
            "retracted_observations": sorted(self.retracted_observations),
            "retracted_sources": sorted(self.retracted_sources),
        }

    def retract(self, observations: Iterable[str] = (), sources: Iterable[str] = ()) -> "RetractionResult":
        """Return a new report with observations/sources withdrawn.

        Only handovers whose conclusion actually changes are listed in
        ``changed_handovers``.  A handover that merely loses one of two
        redundant observations remains verified and is reported separately in
        ``support_changed_handovers`` if its evidence trace changed.
        """
        next_report = EvidenceReport(
            handovers=self.handovers,
            manifests=self.manifests,
            retracted_observations=set(self.retracted_observations) | {str(item) for item in observations},
            retracted_sources=set(self.retracted_sources) | {str(item) for item in sources},
        )
        before = self.verdict_by_id
        after = next_report.verdict_by_id
        changes: List[HandoverChange] = []
        support_changes: List[HandoverChange] = []
        unchanged: List[str] = []
        for handover in self.handovers:
            old = before[handover.handover_id]
            new = after[handover.handover_id]
            if old.status != new.status:
                changes.append(_change(old, new))
            elif old.supporting_observations != new.supporting_observations or old.carrier_ids != new.carrier_ids:
                support_changes.append(_change(old, new))
            else:
                unchanged.append(handover.handover_id)
        return RetractionResult(
            before=self,
            after=next_report,
            changed_handovers=tuple(changes),
            support_changed_handovers=tuple(support_changes),
            unchanged_handovers=tuple(unchanged),
        )

    def retract_first_source(self) -> "RetractionResult":
        """Withdraw the first plain manifest (the first source witness)."""
        if not self.manifest_order:
            raise ValueError("report has no source manifest to retract")
        return self.retract(sources=(self.manifest_order[0],))

    def retract_first_observation(self) -> "RetractionResult":
        """Withdraw the first live observation in manifest order."""
        for manifest in self.manifests:
            for observation in manifest.observations:
                if self._is_live(observation):
                    return self.retract(observations=(observation.observation_id,))
        raise ValueError("report has no live observation to retract")

    def to_dict(self) -> Dict[str, Any]:
        shared_observations = []
        for observation_id, handover_ids in self.shared_observation_groups.items():
            observation = self._observations[observation_id]
            shared_observations.append(
                {
                    "observation_id": observation_id,
                    "manifest_id": observation.manifest_id,
                    "carrier": observation.carrier.to_dict(),
                    "handover_ids": list(handover_ids),
                }
            )
        return {
            "summary": self.summary(),
            "manifests": [manifest.to_dict() for manifest in self.manifests],
            "handovers": [verdict.to_dict() for verdict in self.verdicts],
            "shared_observations": shared_observations,
            "shared_carriers": [
                {"carrier": carrier, "handover_ids": list(handover_ids)}
                for carrier, handover_ids in self.shared_carrier_groups.items()
            ],
            "carrier_groups": [
                {"carrier": carrier, "handover_ids": list(handover_ids)}
                for carrier, handover_ids in self.carrier_to_handovers.items()
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, default=str)


@dataclass(frozen=True)
class RetractionResult:
    """The before/after view of withdrawing source evidence."""

    before: EvidenceReport
    after: EvidenceReport
    changed_handovers: Tuple[HandoverChange, ...]
    support_changed_handovers: Tuple[HandoverChange, ...]
    unchanged_handovers: Tuple[str, ...]

    @property
    def carrier_count_before(self) -> int:
        return self.before.unique_carrier_count

    @property
    def carrier_count_after(self) -> int:
        return self.after.unique_carrier_count

    def summary(self) -> Dict[str, Any]:
        return {
            "carrier_count_before": self.carrier_count_before,
            "carrier_count_after": self.carrier_count_after,
            "changed_handover_count": len(self.changed_handovers),
            "support_changed_handover_count": len(self.support_changed_handovers),
            "unchanged_handover_count": len(self.unchanged_handovers),
            "retracted_observations": sorted(self.after.retracted_observations - self.before.retracted_observations),
            "retracted_sources": sorted(self.after.retracted_sources - self.before.retracted_sources),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "changed_handovers": [change.to_dict() for change in self.changed_handovers],
            "support_changed_handovers": [change.to_dict() for change in self.support_changed_handovers],
            "unchanged_handovers": list(self.unchanged_handovers),
            "after": self.after.to_dict(),
        }


def _change(before: HandoverVerdict, after: HandoverVerdict) -> HandoverChange:
    if before.status != after.status:
        reason = "status changed from {} to {}".format(before.status, after.status)
    else:
        reason = "evidence trace changed; conclusion remains {}".format(after.status)
    return HandoverChange(
        handover_id=before.handover_id,
        before_status=before.status,
        after_status=after.status,
        before_support=before.supporting_observations,
        after_support=after.supporting_observations,
        before_carriers=before.carrier_ids,
        after_carriers=after.carrier_ids,
        reason=reason,
    )


def _coerce_manifest(value: Any, index: int) -> PlainManifest:
    if isinstance(value, PlainManifest):
        return value
    if isinstance(value, ABCMapping):
        manifest_id = _as_text(value.get("manifest_id") or value.get("id") or "manifest-{}".format(index + 1))
        records = value.get("observations") or value.get("entries") or value.get("records") or ()
        return PlainManifest.from_records(manifest_id, records, source=_as_text(value.get("source", "")))
    if isinstance(value, ABCIterable) and not isinstance(value, (str, bytes, bytearray)):
        return PlainManifest.from_records("manifest-{}".format(index + 1), value)
    raise TypeError("manifest must be a PlainManifest, mapping or iterable of records")


def reconcile(
    handovers: Iterable[Union[Handover, Mapping[str, Any]]],
    manifests: Iterable[Any],
    retract_observations: Iterable[str] = (),
    retract_sources: Iterable[str] = (),
) -> EvidenceReport:
    """Reconcile handover claims against plain manifest observations."""
    return EvidenceReport(
        handovers=handovers,
        manifests=tuple(_coerce_manifest(value, index) for index, value in enumerate(manifests)),
        retracted_observations=retract_observations,
        retracted_sources=retract_sources,
    )


def reconcile_pe(pe: Any, manifests: Optional[Iterable[Any]] = None) -> EvidenceReport:
    """Reconcile a parsed ``dnPE`` object.

    If ``manifests`` is omitted, the metadata ``File`` and
    ``ManifestResource`` tables are used as the two plain inventories.  This
    is the shortest path for a file whose references, file hashes and embedded
    resources are all already present in one managed assembly.
    """
    if manifests is None:
        manifests = (
            PlainManifest.from_pe_files(pe),
            PlainManifest.from_pe_resources(pe),
        )
    return reconcile(handovers=handovers_from_pe(pe), manifests=manifests)


audit_pe = reconcile_pe

__all__ = [
    "AssemblyIdentity",
    "Carrier",
    "EvidenceReport",
    "Handover",
    "HandoverChange",
    "HandoverVerdict",
    "Observation",
    "PlainManifest",
    "RetractionResult",
    "audit_pe",
    "handovers_from_pe",
    "observations_from_pe_files",
    "observations_from_pe_resources",
    "reconcile",
    "reconcile_pe",
]
