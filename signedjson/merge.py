# -*- coding: utf-8 -*-

"""Explicit merge checks for archive-station signature blocks.

Two archive stations may each add an independent witness signature to the
same material, and the handoff procedure merges their ``signatures`` objects.
Merging by labels alone is not safe once an organisation is renamed:

* the same organisation may sign under a historical name and under its current
  name; an explicit organisation identity map resolves the aliases;
* two unrelated organisations may happen to use the same key identifier (for
  example ``ed25519:demo``); the key id is a local label, not a global
  identity, so the distinct signatures must both be retained;
* the same material id may arrive in different document versions, whose
  signatures protect different canonical bytes.

Every ``signatures[entity][key_id]`` entry is extracted as a
:class:`Testimony`; :func:`check_signature_merge` returns an auditable
:class:`MergeCheckReport` covering organisation identity mapping, same-id /
different-source collisions and document version differences.
:func:`merge_signatures` builds the merged ``signatures`` mapping while
preserving every distinct testimony.

``signedjson.sign.sign_json`` is intentionally untouched and keeps its
original call semantics.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from canonicaljson import encode_canonical_json

from signedjson.key import NACL_ED25519, get_verify_key
from signedjson.sign import SignatureVerifyException, verify_signed_json

JsonDict = Dict[str, Any]

INFO = "info"
WARNING = "warning"
CONFLICT = "conflict"
ERROR = "error"

CODE_ORG_IDENTITY_RESOLVED = "org_identity_resolved"
CODE_ORG_IDENTITY_UNMAPPED = "org_identity_unmapped"
CODE_DUPLICATE_TESTIMONY = "duplicate_testimony"
CODE_SAME_KEY_ID_DIFFERENT_IDENTITY = "same_key_id_different_identity"
CODE_DOCUMENT_VERSION_MISMATCH = "document_version_mismatch"
CODE_DOCUMENT_CONTENT_MISMATCH = "document_content_mismatch"
CODE_SIGNATURE_INVALID = "signature_invalid"
CODE_LEAF_SIGNATURE_CONFLICT = "leaf_signature_conflict"

DEFAULT_VERSION_FIELDS: Tuple[str, ...] = (
    "version",
    "doc_version",
    "document_version",
)
DEFAULT_MATERIAL_ID_FIELDS: Tuple[str, ...] = (
    "material_id",
    "document_id",
    "doc_id",
    "id",
)

_FINDING_ORDER: Dict[str, int] = {
    CODE_ORG_IDENTITY_RESOLVED: 0,
    CODE_ORG_IDENTITY_UNMAPPED: 1,
    CODE_DUPLICATE_TESTIMONY: 2,
    CODE_SAME_KEY_ID_DIFFERENT_IDENTITY: 3,
    CODE_DOCUMENT_VERSION_MISMATCH: 4,
    CODE_DOCUMENT_CONTENT_MISMATCH: 5,
    CODE_SIGNATURE_INVALID: 6,
    CODE_LEAF_SIGNATURE_CONFLICT: 7,
}

IdentityMapLike = Union[
    "IdentityMap",
    Mapping[str, str],
    Iterable[Tuple[str, str]],
    Callable[[str], Optional[str]],
    None,
]
KeyRegistryLike = Union[
    "KeyRegistry", Mapping[Any, Any], Iterable[Any], Callable[..., Any], None
]
MaterialInputLike = Union[
    "MaterialInput", Mapping[str, Any], Tuple[str, Mapping[str, Any]]
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signed_content_bytes(document: JsonDict) -> bytes:
    """Return the canonical bytes that ``sign_json`` signs for ``document``.

    This mirrors ``signedjson.sign.sign_json`` and
    ``signedjson.sign.verify_signed_json``: the top-level ``signatures`` and
    ``unsigned`` keys are unprotected and are excluded from the signed
    payload.
    """
    protected = {
        key: value
        for key, value in document.items()
        if key not in ("signatures", "unsigned")
    }
    return encode_canonical_json(protected)


def content_fingerprint(document: JsonDict) -> str:
    """Stable hash of the protected content of a signed document."""
    return sha256_hex(signed_content_bytes(document))


def key_fingerprint(verify_key: Any) -> str:
    """Stable fingerprint of the raw public key bytes."""
    if hasattr(verify_key, "encode"):
        raw = verify_key.encode()
    else:
        raw = bytes(verify_key)
    return sha256_hex(raw)


def _as_verify_key(key: Any, key_id: Optional[str] = None) -> Any:
    """Normalise a signing/verify key to an attributed verify key."""
    if hasattr(key, "sign") and hasattr(key, "verify_key"):
        try:
            verify_key = get_verify_key(key)
        except Exception:
            verify_key = key.verify_key
    else:
        verify_key = key

    if not getattr(verify_key, "alg", ""):
        try:
            verify_key.alg = NACL_ED25519
        except Exception:
            pass
    if not getattr(verify_key, "version", "") and key_id and ":" in key_id:
        try:
            verify_key.version = key_id.split(":", 1)[1]
        except Exception:
            pass
    return verify_key


@dataclass
class ResolvedOrganization:
    """The result of resolving one signer name through the identity map."""

    name: str
    canonical: str
    mapped: bool
    rule: Optional[str] = None

    def to_dict(self) -> JsonDict:
        return {
            "name": self.name,
            "canonical": self.canonical,
            "mapped": self.mapped,
            "rule": self.rule,
        }


class IdentityMap:
    """Explicit organisation identity mapping.

    Maps historical/alias signer names to a canonical organisation name or
    id.  Chains (``old -> middle -> current``) are followed.  Names absent
    from the map resolve to themselves.
    """

    def __init__(
        self,
        mapping: Optional[Mapping[str, str]] = None,
        resolver: Optional[Callable[[str], Optional[str]]] = None,
    ) -> None:
        self._mapping: Dict[str, str] = dict(mapping or {})
        self._resolver = resolver

    @classmethod
    def from_pairs(cls, pairs: Iterable[Tuple[str, str]]) -> "IdentityMap":
        return cls(dict(pairs))

    def add(self, alias: str, canonical: str) -> None:
        self._mapping[alias] = canonical

    def resolve(self, name: str) -> ResolvedOrganization:
        chain: List[str] = [name]
        current = name
        visited = set()
        while current not in visited:
            visited.add(current)
            nxt = self._mapping.get(current)
            if nxt is None and self._resolver is not None:
                nxt = self._resolver(current)
            if not nxt or nxt == current:
                break
            current = nxt
            chain.append(current)
        mapped = len(chain) > 1
        return ResolvedOrganization(
            name=name,
            canonical=current,
            mapped=mapped,
            rule=" -> ".join(chain) if mapped else None,
        )

    def as_dict(self) -> Dict[str, str]:
        return dict(self._mapping)


def coerce_identity_map(value: IdentityMapLike) -> IdentityMap:
    if value is None:
        return IdentityMap()
    if isinstance(value, IdentityMap):
        return value
    if callable(value):
        return IdentityMap(resolver=value)  # type: ignore[arg-type]
    if isinstance(value, Mapping):
        return IdentityMap({str(key): str(target) for key, target in value.items()})
    if isinstance(value, Iterable):
        return IdentityMap(
            {str(key): str(target) for key, target in value}  # type: ignore[arg-type]
        )
    raise TypeError("identity_map must be a mapping, iterable of pairs, or callable")


class KeyRegistry:
    """Resolves verify keys for extracted testimonies.

    Keys can be registered under ``(signer_name, key_id)``, under
    ``(canonical_org, key_id)`` (via :meth:`add`), globally by ``key_id``
    (via :meth:`register`), or through a custom resolver callable.
    Name-scoped entries take precedence over the global ``key_id`` entry,
    which is what keeps two organisations sharing the label ``ed25519:demo"
    but owning different keys from being conflated.
    """

    def __init__(self, resolver: Optional[Callable[..., Any]] = None) -> None:
        self._name_key: Dict[Tuple[str, str], Any] = {}
        self._key_id: Dict[str, Any] = {}
        self._fingerprints: Dict[str, Any] = {}
        self._resolver = resolver

    def add(self, entity_name: str, key_id: str, key: Any) -> "KeyRegistry":
        verify_key = _as_verify_key(key, key_id)
        self._name_key[(entity_name, key_id)] = verify_key
        self._key_id.setdefault(key_id, verify_key)
        self._fingerprints[key_fingerprint(verify_key)] = verify_key
        return self

    def register(self, key: Any, entity_names: Sequence[str] = ()) -> "KeyRegistry":
        verify_key = _as_verify_key(key)
        key_id = "%s:%s" % (
            getattr(verify_key, "alg", NACL_ED25519),
            getattr(verify_key, "version", ""),
        )
        self._key_id[key_id] = verify_key
        self._fingerprints[key_fingerprint(verify_key)] = verify_key
        for entity_name in entity_names:
            self._name_key[(entity_name, key_id)] = verify_key
        return self

    def lookup(
        self,
        signer_name: str,
        key_id: str,
        canonical_org: Optional[str] = None,
    ) -> Any:
        for entity in (signer_name, canonical_org):
            if entity:
                verify_key = self._name_key.get((entity, key_id))
                if verify_key is not None:
                    return verify_key
        verify_key = self._key_id.get(key_id)
        if verify_key is not None:
            return verify_key
        if self._resolver is not None:
            resolved = self._resolver(signer_name, key_id, canonical_org)
            if resolved is not None:
                return _as_verify_key(resolved, key_id)
        return None

    def fingerprint(self, key: Any) -> str:
        return key_fingerprint(_as_verify_key(key))


def coerce_key_registry(value: KeyRegistryLike) -> KeyRegistry:
    if value is None:
        return KeyRegistry()
    if isinstance(value, KeyRegistry):
        return value
    if callable(value):
        return KeyRegistry(resolver=value)  # type: ignore[arg-type]
    registry = KeyRegistry()
    if isinstance(value, Mapping):
        for key, entry in value.items():
            if isinstance(key, tuple) and len(key) == 2:
                registry.add(str(key[0]), str(key[1]), entry)
            elif isinstance(entry, Mapping):
                for key_id, sub_key in entry.items():
                    registry.add(str(key), str(key_id), sub_key)
            elif isinstance(key, str) and ":" in key:
                registry._key_id[key] = _as_verify_key(entry, key)
            else:
                registry.register(entry, entity_names=[str(key)])
        return registry
    if isinstance(value, Iterable):
        for key in value:
            registry.register(key)
        return registry
    raise TypeError(
        "key_registry must be a KeyRegistry, mapping, iterable of keys, or callable"
    )


@dataclass
class MaterialInput:
    """One archive-station package: provenance label plus signed document."""

    source: str
    document: JsonDict


@dataclass
class Testimony:
    """One extracted ``signatures[entity][key_id]`` entry with check evidence."""

    record_id: str
    source: str
    material_id: Optional[str]
    doc_version: Optional[str]
    content_hash: str
    signer_name: str
    canonical_org: str
    org_mapped: bool
    key_id: str
    signature_b64: str
    key_fingerprint: Optional[str] = None
    key_resolved: bool = False
    signature_valid: Optional[bool] = None
    signature_error: Optional[str] = None

    def to_dict(self) -> JsonDict:
        return dict(self.__dict__)


@dataclass
class MergeFinding:
    """One auditable check result."""

    code: str
    severity: str
    message: str
    evidence: JsonDict = field(default_factory=dict)

    def to_dict(self) -> JsonDict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass
class MergeCheckReport:
    """The explicit, verifiable result of a signature merge check."""

    testimonies: List[Testimony]
    organizations: List[JsonDict]
    findings: List[MergeFinding]
    duplicate_groups: List[JsonDict]
    same_key_id_groups: List[JsonDict]
    version_groups: List[JsonDict]
    identity_map: JsonDict = field(default_factory=dict)

    @property
    def codes(self) -> List[str]:
        return [finding.code for finding in self.findings]

    def findings_with_code(self, code: str) -> List[MergeFinding]:
        return [finding for finding in self.findings if finding.code == code]

    @property
    def has_duplicates(self) -> bool:
        return bool(self.duplicate_groups)

    @property
    def has_identity_collisions(self) -> bool:
        return any(
            finding.code == CODE_SAME_KEY_ID_DIFFERENT_IDENTITY
            for finding in self.findings
        )

    @property
    def has_version_mismatches(self) -> bool:
        return any(
            finding.code == CODE_DOCUMENT_VERSION_MISMATCH for finding in self.findings
        )

    @property
    def has_invalid_signatures(self) -> bool:
        return any(finding.code == CODE_SIGNATURE_INVALID for finding in self.findings)

    @property
    def status(self) -> str:
        if any(finding.severity == ERROR for finding in self.findings):
            return "error"
        if any(finding.severity == CONFLICT for finding in self.findings):
            return "conflict"
        if any(finding.severity == WARNING for finding in self.findings):
            return "warning"
        return "ok"

    def to_dict(self) -> JsonDict:
        return {
            "status": self.status,
            "identity_map": dict(self.identity_map),
            "summary": {
                "sources": len({t.source for t in self.testimonies}),
                "testimonies": len(self.testimonies),
                "organizations": len(self.organizations),
                "duplicate_groups": len(self.duplicate_groups),
                "same_key_id_groups": len(self.same_key_id_groups),
                "version_groups": len(self.version_groups),
                "invalid_signatures": sum(
                    1 for t in self.testimonies if t.signature_valid is False
                ),
            },
            "organizations": list(self.organizations),
            "testimonies": [t.to_dict() for t in self.testimonies],
            "findings": [finding.to_dict() for finding in self.findings],
            "duplicate_groups": list(self.duplicate_groups),
            "same_key_id_groups": list(self.same_key_id_groups),
            "version_groups": list(self.version_groups),
        }

    def render_text(self) -> str:
        lines = [
            "Signature merge check: status=%s testimonies=%d duplicates=%d "
            "key_id_collisions=%d version_groups=%d"
            % (
                self.status,
                len(self.testimonies),
                len(self.duplicate_groups),
                sum(
                    1
                    for group in self.same_key_id_groups
                    if group["distinct_identity_count"] > 1
                ),
                len(self.version_groups),
            ),
        ]
        for finding in self.findings:
            lines.append(
                "[%s/%s] %s" % (finding.severity.upper(), finding.code, finding.message)
            )
        return "\n".join(lines)


@dataclass
class MergeResult:
    """A merged signature block together with its explicit check report."""

    report: MergeCheckReport
    signatures: JsonDict
    canonical_signatures: JsonDict

    def __getitem__(self, key: str) -> Any:
        if key == "report":
            return self.report
        if key == "check":
            return self.report.to_dict()
        if key in ("signatures", "canonical_signatures"):
            return getattr(self, key)
        return self.to_dict()[key]

    def to_dict(self) -> JsonDict:
        return {
            "signatures": self.signatures,
            "canonical_signatures": self.canonical_signatures,
            "check": self.report.to_dict(),
        }


def _first_field(document: JsonDict, fields: Sequence[str]) -> Optional[str]:
    for field_name in fields:
        if field_name in document and document[field_name] is not None:
            return str(document[field_name])
    return None


def _coerce_material(
    item: MaterialInputLike, index: int, source_override: Optional[str]
) -> MaterialInput:
    if isinstance(item, MaterialInput):
        return MaterialInput(source_override or item.source, dict(item.document))
    if isinstance(item, Mapping):
        if "document" in item and isinstance(item["document"], Mapping):
            document = item["document"]
            source = (
                source_override or item.get("source") or "station-%02d" % (index + 1)
            )
            return MaterialInput(str(source), dict(document))
        if "signatures" in item:
            source = source_override or "station-%02d" % (index + 1)
            return MaterialInput(source, dict(item))
        raise TypeError(
            "Material mapping must be a signed JSON document containing "
            "'signatures', or a {'source': ..., 'document': ...} bundle"
        )
    if isinstance(item, (tuple, list)) and len(item) == 2:
        source, document = item
        if isinstance(source, str) and isinstance(document, Mapping):
            return MaterialInput(source_override or source, dict(document))
    raise TypeError("Unsupported material input of type %r" % (type(item),))


def _coerce_materials(
    materials: Iterable[MaterialInputLike],
    sources: Optional[Sequence[str]],
) -> List[MaterialInput]:
    if isinstance(materials, MaterialInput) or isinstance(materials, Mapping):
        items: List[Any] = [materials]
    elif (
        isinstance(materials, tuple)
        and len(materials) == 2
        and isinstance(materials[0], str)
        and isinstance(materials[1], Mapping)
    ):
        items = [materials]
    else:
        try:
            items = list(materials)
        except TypeError as exc:
            raise TypeError(
                "materials must be an iterable of signed documents or "
                "MaterialInput bundles"
            ) from exc

    if sources is not None and len(sources) != len(items):
        raise ValueError("sources must have the same length as materials")

    bundles: List[MaterialInput] = []
    for index, item in enumerate(items):
        override = sources[index] if sources is not None else None
        bundles.append(_coerce_material(item, index, override))
    return bundles


def _sort_findings(findings: List[MergeFinding]) -> List[MergeFinding]:
    return sorted(
        findings,
        key=lambda finding: (_FINDING_ORDER.get(finding.code, 99), finding.code),
    )


def check_signature_merge(
    materials: Iterable[MaterialInputLike],
    identity_map: IdentityMapLike = None,
    key_registry: KeyRegistryLike = None,
    *,
    sources: Optional[Sequence[str]] = None,
    version_fields: Sequence[str] = DEFAULT_VERSION_FIELDS,
    material_id_fields: Sequence[str] = DEFAULT_MATERIAL_ID_FIELDS,
    verify_signatures: bool = True,
) -> MergeCheckReport:
    """Run the explicit merge check over archive-station materials.

    Args:
        materials: Signed JSON documents (each containing a ``signatures``
            block), :class:`MaterialInput` bundles, ``{'source', 'document'}``
            mappings, or ``(source, document)`` pairs.  A single document or
            bundle may also be passed directly.
        identity_map: Explicit historical-name/current-name to canonical
            organisation mapping (a :class:`IdentityMap`, plain mapping,
            iterable of pairs, or resolver callable).
        key_registry: Optional key directory used to fingerprint and verify
            signatures.  Without it the check still works from labels and
            signature values, but key fingerprints are unavailable.
        sources: Optional provenance labels parallel to ``materials`` when
            raw documents are passed.
        version_fields: Document fields carrying the document version.
        material_id_fields: Document fields carrying the stable material id.
        verify_signatures: Verify every signature when a key is resolvable.

    Returns:
        A :class:`MergeCheckReport` with verifiable evidence for the
        organisation mapping, duplicate testimonies, same-key-id collisions
        and document version differences.
    """
    identity = coerce_identity_map(identity_map)
    registry = coerce_key_registry(key_registry)
    bundles = _coerce_materials(materials, sources)

    testimonies: List[Testimony] = []
    findings: List[MergeFinding] = []
    organization_info: Dict[str, JsonDict] = {}

    for bundle in bundles:
        document = bundle.document
        source = bundle.source
        content_hash = content_fingerprint(document)
        material_id = _first_field(document, material_id_fields)
        doc_version = _first_field(document, version_fields)

        signatures = document.get("signatures")
        if not isinstance(signatures, Mapping):
            continue

        for signer_name_raw, key_block in signatures.items():
            if not isinstance(key_block, Mapping):
                continue
            signer_name = str(signer_name_raw)
            resolved = identity.resolve(signer_name)

            org_info = organization_info.setdefault(
                signer_name,
                {
                    "name": signer_name,
                    "canonical": resolved.canonical,
                    "mapped": resolved.mapped,
                    "rule": resolved.rule,
                    "sources": [],
                    "key_ids": [],
                    "record_ids": [],
                    "fingerprints": [],
                },
            )
            if source not in org_info["sources"]:
                org_info["sources"].append(source)

            for key_id_raw, signature_b64 in key_block.items():
                key_id = str(key_id_raw)
                record = Testimony(
                    record_id="sig-%03d" % (len(testimonies) + 1),
                    source=source,
                    material_id=material_id,
                    doc_version=doc_version,
                    content_hash=content_hash,
                    signer_name=signer_name,
                    canonical_org=resolved.canonical,
                    org_mapped=resolved.mapped,
                    key_id=key_id,
                    signature_b64=str(signature_b64),
                )

                verify_key = registry.lookup(signer_name, key_id, resolved.canonical)
                if verify_key is not None:
                    record.key_resolved = True
                    record.key_fingerprint = key_fingerprint(verify_key)
                    if record.key_fingerprint not in org_info["fingerprints"]:
                        org_info["fingerprints"].append(record.key_fingerprint)
                    if verify_signatures:
                        try:
                            verify_signed_json(document, signer_name, verify_key)
                            record.signature_valid = True
                        except SignatureVerifyException as exc:
                            record.signature_valid = False
                            record.signature_error = str(exc)
                            findings.append(
                                MergeFinding(
                                    CODE_SIGNATURE_INVALID,
                                    ERROR,
                                    "Signature failed verification for %s / %s "
                                    "from source %s" % (signer_name, key_id, source),
                                    {
                                        "record_id": record.record_id,
                                        "source": source,
                                        "signer_name": signer_name,
                                        "canonical_org": resolved.canonical,
                                        "key_id": key_id,
                                        "error": record.signature_error,
                                    },
                                )
                            )

                if key_id not in org_info["key_ids"]:
                    org_info["key_ids"].append(key_id)
                org_info["record_ids"].append(record.record_id)
                testimonies.append(record)

    organizations: List[JsonDict] = []
    for name, info in organization_info.items():
        organizations.append(
            {
                "name": info["name"],
                "canonical": info["canonical"],
                "mapped": info["mapped"],
                "rule": info["rule"],
                "sources": list(info["sources"]),
                "key_ids": list(info["key_ids"]),
                "record_ids": list(info["record_ids"]),
                "key_fingerprints": list(info["fingerprints"]),
            }
        )
        if info["mapped"]:
            findings.append(
                MergeFinding(
                    CODE_ORG_IDENTITY_RESOLVED,
                    INFO,
                    "Historical/alias name %r is mapped to canonical "
                    "organisation %r" % (name, info["canonical"]),
                    {
                        "name": name,
                        "canonical": info["canonical"],
                        "rule": info["rule"],
                        "sources": list(info["sources"]),
                        "key_ids": list(info["key_ids"]),
                    },
                )
            )
        else:
            findings.append(
                MergeFinding(
                    CODE_ORG_IDENTITY_UNMAPPED,
                    INFO,
                    "No identity alias for %r; the name is used as the "
                    "canonical organisation identity" % name,
                    {
                        "name": name,
                        "canonical": info["canonical"],
                        "sources": list(info["sources"]),
                        "key_ids": list(info["key_ids"]),
                    },
                )
            )

    duplicate_groups = _build_duplicate_groups(testimonies, findings)
    same_key_id_groups = _build_same_key_id_groups(testimonies, findings)
    version_groups = _build_version_groups(testimonies, findings)

    findings = _sort_findings(findings)

    return MergeCheckReport(
        testimonies=testimonies,
        organizations=organizations,
        findings=findings,
        duplicate_groups=duplicate_groups,
        same_key_id_groups=same_key_id_groups,
        version_groups=version_groups,
        identity_map=identity.as_dict(),
    )


def _build_duplicate_groups(
    testimonies: List[Testimony], findings: List[MergeFinding]
) -> List[JsonDict]:
    buckets: Dict[Tuple[Any, ...], List[Testimony]] = {}
    for record in testimonies:
        if record.key_fingerprint is not None:
            bucket_key: Tuple[Any, ...] = (
                "fingerprint",
                record.content_hash,
                record.canonical_org,
                record.key_fingerprint,
            )
        else:
            bucket_key = (
                "signature",
                record.content_hash,
                record.canonical_org,
                record.key_id,
                record.signature_b64,
            )
        buckets.setdefault(bucket_key, []).append(record)

    groups: List[JsonDict] = []
    for members in buckets.values():
        if len(members) < 2:
            continue
        group = {
            "record_ids": [record.record_id for record in members],
            "material_id": members[0].material_id,
            "doc_version": members[0].doc_version,
            "content_hash": members[0].content_hash,
            "canonical_org": members[0].canonical_org,
            "signer_names": sorted({record.signer_name for record in members}),
            "sources": sorted({record.source for record in members}),
            "key_id": members[0].key_id,
            "key_fingerprint": members[0].key_fingerprint,
            "signature_values_equal": len({record.signature_b64 for record in members})
            == 1,
        }
        groups.append(group)
        findings.append(
            MergeFinding(
                CODE_DUPLICATE_TESTIMONY,
                INFO,
                "Same organisation, key and document version produce a "
                "duplicate testimony: %s" % group["record_ids"],
                {"group": group},
            )
        )
    groups.sort(key=lambda group: group["record_ids"][0])
    return groups


def _build_same_key_id_groups(
    testimonies: List[Testimony], findings: List[MergeFinding]
) -> List[JsonDict]:
    buckets: Dict[str, List[Testimony]] = {}
    for record in testimonies:
        buckets.setdefault(record.key_id, []).append(record)

    groups: List[JsonDict] = []
    for key_id in sorted(buckets):
        members = buckets[key_id]
        identities: Dict[str, JsonDict] = {}
        for record in members:
            identity_key = (
                record.key_fingerprint
                if record.key_fingerprint is not None
                else "signature:" + record.signature_b64
            )
            identity = identities.setdefault(
                identity_key,
                {
                    "canonical_org": record.canonical_org,
                    "key_fingerprint": record.key_fingerprint,
                    "signer_names": [],
                    "sources": [],
                    "record_ids": [],
                },
            )
            identity["record_ids"].append(record.record_id)
            if record.signer_name not in identity["signer_names"]:
                identity["signer_names"].append(record.signer_name)
            if record.source not in identity["sources"]:
                identity["sources"].append(record.source)

        identity_list = list(identities.values())
        group = {
            "key_id": key_id,
            "record_ids": [record.record_id for record in members],
            "distinct_identity_count": len(identity_list),
            "identities": identity_list,
        }
        groups.append(group)
        if len(identity_list) > 1:
            findings.append(
                MergeFinding(
                    CODE_SAME_KEY_ID_DIFFERENT_IDENTITY,
                    CONFLICT,
                    "Key id %r is shared by %d distinct organisation/key "
                    "identities; the entries are independent testimonies and "
                    "must all be retained" % (key_id, len(identity_list)),
                    {
                        "key_id": key_id,
                        "distinct_identity_count": len(identity_list),
                        "record_ids": group["record_ids"],
                        "identities": identity_list,
                    },
                )
            )
    return groups


def _build_version_groups(
    testimonies: List[Testimony], findings: List[MergeFinding]
) -> List[JsonDict]:
    buckets: Dict[str, List[Testimony]] = {}
    for record in testimonies:
        if record.material_id is not None:
            buckets.setdefault(record.material_id, []).append(record)

    groups: List[JsonDict] = []
    for material_id in sorted(buckets):
        members = buckets[material_id]
        versions: Dict[str, JsonDict] = {}
        for record in members:
            version_key = (
                record.doc_version
                if record.doc_version is not None
                else "<unversioned>"
            )
            entry = versions.setdefault(
                version_key,
                {
                    "version": record.doc_version,
                    "content_hashes": [],
                    "record_ids": [],
                    "sources": [],
                },
            )
            if record.content_hash not in entry["content_hashes"]:
                entry["content_hashes"].append(record.content_hash)
            entry["record_ids"].append(record.record_id)
            if record.source not in entry["sources"]:
                entry["sources"].append(record.source)

        version_list: List[JsonDict] = []
        content_conflict = False
        for entry in versions.values():
            hashes = list(entry["content_hashes"])
            if len(hashes) > 1:
                content_conflict = True
            version_list.append(
                {
                    "version": entry["version"],
                    "content_hash": hashes[0] if len(hashes) == 1 else hashes,
                    "content_hashes": hashes,
                    "record_ids": list(entry["record_ids"]),
                    "sources": list(entry["sources"]),
                }
            )

        group = {
            "material_id": material_id,
            "version_count": len(versions),
            "same_version_content_conflict": content_conflict,
            "versions": version_list,
        }
        groups.append(group)

        if len(versions) > 1:
            findings.append(
                MergeFinding(
                    CODE_DOCUMENT_VERSION_MISMATCH,
                    WARNING,
                    "Material %r is present in %d document versions; "
                    "signatures protect different content and must not be "
                    "deduplicated across versions" % (material_id, len(versions)),
                    {"material_id": material_id, "versions": version_list},
                )
            )
        if content_conflict:
            findings.append(
                MergeFinding(
                    CODE_DOCUMENT_CONTENT_MISMATCH,
                    CONFLICT,
                    "Material %r reuses a version label with different "
                    "protected content" % material_id,
                    {"material_id": material_id, "versions": version_list},
                )
            )
    return groups


def _build_merged_signatures(
    testimonies: Sequence[Testimony], canonical: bool
) -> Tuple[JsonDict, List[MergeFinding]]:
    merged: JsonDict = {}
    conflicts: List[MergeFinding] = []
    for record in testimonies:
        entity = record.canonical_org if canonical else record.signer_name
        key_block = merged.setdefault(entity, {})
        if record.key_id not in key_block:
            key_block[record.key_id] = record.signature_b64
            continue

        existing = key_block[record.key_id]
        if existing == record.signature_b64:
            continue

        fingerprint = record.key_fingerprint or sha256_hex(
            record.signature_b64.encode("utf-8")
        )
        suffix = fingerprint[:8]
        disambiguated = "%s#%s" % (record.key_id, suffix)
        counter = 2
        while (
            disambiguated in key_block
            and key_block[disambiguated] != record.signature_b64
        ):
            disambiguated = "%s#%s-%d" % (record.key_id, suffix, counter)
            counter += 1
        key_block[disambiguated] = record.signature_b64
        conflicts.append(
            MergeFinding(
                CODE_LEAF_SIGNATURE_CONFLICT,
                CONFLICT,
                "Conflicting signatures at %s/%s; the distinct value is "
                "preserved under %s" % (entity, record.key_id, disambiguated),
                {
                    "entity": entity,
                    "key_id": record.key_id,
                    "primary_signature_b64": existing,
                    "preserved_key_id": disambiguated,
                    "record_id": record.record_id,
                    "source": record.source,
                    "signer_name": record.signer_name,
                    "canonical_org": record.canonical_org,
                },
            )
        )
    return merged, conflicts


def merge_signatures(
    materials: Iterable[MaterialInputLike],
    identity_map: IdentityMapLike = None,
    key_registry: KeyRegistryLike = None,
    *,
    sources: Optional[Sequence[str]] = None,
    version_fields: Sequence[str] = DEFAULT_VERSION_FIELDS,
    material_id_fields: Sequence[str] = DEFAULT_MATERIAL_ID_FIELDS,
    verify_signatures: bool = True,
) -> MergeResult:
    """Run the merge check and build the merged signature blocks.

    Returns a :class:`MergeResult` with:

    * ``report``: the full :class:`MergeCheckReport`;
    * ``signatures``: the standard nested ``signatures`` mapping merged by
      original signer name (lossless: identical leaves collapse, conflicting
      leaves are preserved under a disambiguated key and reported);
    * ``canonical_signatures``: the same merge with top-level names replaced by
      the resolved canonical organisation identity, so a rename does not
      split one organisation's block.
    """
    report = check_signature_merge(
        materials,
        identity_map=identity_map,
        key_registry=key_registry,
        sources=sources,
        version_fields=version_fields,
        material_id_fields=material_id_fields,
        verify_signatures=verify_signatures,
    )
    signatures, raw_conflicts = _build_merged_signatures(
        report.testimonies, canonical=False
    )
    canonical_signatures, _canonical_conflicts = _build_merged_signatures(
        report.testimonies, canonical=True
    )
    report.findings.extend(raw_conflicts)
    report.findings = _sort_findings(report.findings)
    return MergeResult(
        report=report,
        signatures=signatures,
        canonical_signatures=canonical_signatures,
    )


# Descriptive aliases for callers that prefer the check-oriented name.
merge_check = check_signature_merge
check_merge = check_signature_merge


__all__ = [
    "IdentityMap",
    "KeyRegistry",
    "MaterialInput",
    "MergeCheckReport",
    "MergeFinding",
    "MergeResult",
    "ResolvedOrganization",
    "Testimony",
    "check_signature_merge",
    "check_merge",
    "merge_check",
    "merge_signatures",
    "content_fingerprint",
    "key_fingerprint",
    "signed_content_bytes",
    "coerce_identity_map",
    "coerce_key_registry",
    "CODE_DUPLICATE_TESTIMONY",
    "CODE_DOCUMENT_CONTENT_MISMATCH",
    "CODE_DOCUMENT_VERSION_MISMATCH",
    "CODE_LEAF_SIGNATURE_CONFLICT",
    "CODE_ORG_IDENTITY_RESOLVED",
    "CODE_ORG_IDENTITY_UNMAPPED",
    "CODE_SAME_KEY_ID_DIFFERENT_IDENTITY",
    "CODE_SIGNATURE_INVALID",
]
