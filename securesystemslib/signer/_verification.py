"""Assess whether historical signature records can be replayed.

The verifier adapter must not treat a key type and a signing scheme as proof
that a historical signature can be checked again.  A record is replayable only
when the algorithm pair is explicitly enabled, the required device/library
capability is present, and public key material is available.  Otherwise the
record either needs public material or must keep its historical conclusion.

External annotations on records (for example a ``note`` attached to one of
several records with the same scheme) are testimony: they are preserved and
reported, never used to upgrade a replay status.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from securesystemslib.signer._constants import (
    ECDSA_SHA2_NISTP256,
    ECDSA_SHA2_NISTP384,
    ECDSA_SHA2_NISTP521,
    ED25519,
    KEY_TYPE_ECDSA,
    KEY_TYPE_ED25519,
    KEY_TYPE_MLDSA,
    KEY_TYPE_RSA,
    MLDSA_44_1,
    MLDSA_65_1,
    MLDSA_87_1,
    RSA_PKCS1V15_SHA224,
    RSASSA_PSS_SHA224,
)
from securesystemslib.signer._key import (
    CRYPTO_IMPORT_ERROR,
    KEY_FOR_TYPE_AND_SCHEME,
    MLDSA_IMPORT_ERROR,
    Key,
    SSlibKey,
)
from securesystemslib.signer._signature import Signature

_LEGACY_ECDSA_KEYTYPES = frozenset(
    {ECDSA_SHA2_NISTP256, ECDSA_SHA2_NISTP384, ECDSA_SHA2_NISTP521}
)
_MLDSA_SCHEMES = frozenset({MLDSA_44_1, MLDSA_65_1, MLDSA_87_1})
_SHA224_SCHEMES = frozenset({RSASSA_PSS_SHA224, RSA_PKCS1V15_SHA224})
_RECORD_ONLY_FIELDS = frozenset(
    {
        "annotation",
        "keyid",
        "note",
        "public",
        "public_file",
        "requires_mldsa",
        "signature",
        "testimony",
    }
)
_TESTIMONY_FIELDS = ("note", "testimony", "annotation")


class ReplayStatus(StrEnum):
    """Replay scope of a historical signature record."""

    REPLAYABLE = "replayable"
    NEEDS_PUBLIC_MATERIAL = "needs_public_material"
    HISTORICAL_ONLY = "historical_only"


class Capability(StrEnum):
    """Capabilities that can gate signature verification."""

    ED25519 = "ed25519"
    CRYPTOGRAPHY = "cryptography"
    MLDSA = "mldsa"


@dataclass(frozen=True)
class VerificationCapabilities:
    """Explicit verifier capabilities.

    ``capabilities`` describes what the local verifier can actually do.
    ``supported_pairs`` is the policy allowlist of key type/scheme pairs.  Both
    are explicit so that an algorithm name alone cannot make a record
    replayable.  Use :meth:`detect` to snapshot the current environment.
    """

    capabilities: frozenset[Capability] = field(default_factory=frozenset)
    supported_pairs: frozenset[tuple[str, str]] = field(default_factory=frozenset)

    @classmethod
    def detect(
        cls, supported_pairs: Iterable[tuple[str, str]] | None = None
    ) -> VerificationCapabilities:
        """Return the capabilities of the current interpreter.

        Ed25519 verification is always available through the vendored pure
        Python implementation.  RSA/ECDSA need ``cryptography`` and ML-DSA
        needs a ``cryptography`` build that includes the ML-DSA classes.
        """
        capabilities = {Capability.ED25519}
        if CRYPTO_IMPORT_ERROR is None:
            capabilities.add(Capability.CRYPTOGRAPHY)
        if MLDSA_IMPORT_ERROR is None:
            capabilities.add(Capability.MLDSA)

        pairs = (
            KEY_FOR_TYPE_AND_SCHEME.keys()
            if supported_pairs is None
            else supported_pairs
        )
        return cls(frozenset(capabilities), frozenset(pairs))

    def has(self, capability: Capability) -> bool:
        """Return whether ``capability`` is available."""
        return capability in self.capabilities

    def supports(self, keytype: str, scheme: str) -> bool:
        """Return whether the pair is on the policy allowlist."""
        return (keytype, scheme) in self.supported_pairs


@dataclass(frozen=True)
class ReplayAssessment:
    """Replay assessment for one signature record."""

    keytype: str
    scheme: str
    status: ReplayStatus
    code: str
    detail: str
    required_capabilities: tuple[Capability, ...] = ()
    public_material: str = "missing"
    sample: str = "not_provided"
    testimony: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    record_index: int | None = None

    @property
    def replayable(self) -> bool:
        """Return whether the record can be verified again."""
        return self.status is ReplayStatus.REPLAYABLE

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "keytype": self.keytype,
            "scheme": self.scheme,
            "status": self.status.value,
            "code": self.code,
            "detail": self.detail,
            "required_capabilities": [
                capability.value for capability in self.required_capabilities
            ],
            "public_material": self.public_material,
            "sample": self.sample,
            "testimony": list(self.testimony),
            "notes": list(self.notes),
            "record_index": self.record_index,
        }


@dataclass(frozen=True)
class ReplayScopeRow:
    """One aggregated row of a replay scope matrix."""

    keytype: str
    scheme: str
    status: ReplayStatus
    records: int
    required_capabilities: tuple[Capability, ...] = ()
    public_material: tuple[str, ...] = ()
    samples: tuple[str, ...] = ()
    testimony: tuple[str, ...] = ()
    codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "keytype": self.keytype,
            "scheme": self.scheme,
            "status": self.status.value,
            "records": self.records,
            "required_capabilities": [
                capability.value for capability in self.required_capabilities
            ],
            "public_material": list(self.public_material),
            "samples": list(self.samples),
            "testimony": list(self.testimony),
            "codes": list(self.codes),
        }


@dataclass(frozen=True)
class ReplayScopeMatrix:
    """Aggregated replay scope for a set of signature records."""

    rows: tuple[ReplayScopeRow, ...]

    def counts(self) -> dict[str, int]:
        """Return record counts per replay status."""
        counts = {status.value: 0 for status in ReplayStatus}
        for row in self.rows:
            counts[row.status.value] += row.records
        return counts

    def testimony_by_scheme(self) -> dict[str, tuple[str, ...]]:
        """Return all external testimony, grouped by scheme name."""
        testimony: dict[str, list[str]] = {}
        for row in self.rows:
            values = testimony.setdefault(row.scheme, [])
            for value in row.testimony:
                if value not in values:
                    values.append(value)
        return {scheme: tuple(values) for scheme, values in testimony.items()}

    def to_dict(self) -> list[dict[str, Any]]:
        """Return a JSON-serializable representation."""
        return [row.to_dict() for row in self.rows]

    def to_markdown(self) -> str:
        """Return a Markdown table of the matrix."""
        header = (
            "| keytype | scheme | replay scope | records | capabilities | "
            "public material | samples | testimony | details |"
        )
        separator = "|---|---|---|---|---|---|---|---|---|"
        lines = [header, separator]
        for row in self.rows:
            lines.append(
                "| "
                + " | ".join(
                    (
                        _cell(row.keytype),
                        _cell(row.scheme),
                        _cell(row.status.value),
                        _cell(str(row.records)),
                        _cell(
                            ", ".join(
                                capability.value
                                for capability in row.required_capabilities
                            )
                        ),
                        _cell(", ".join(row.public_material)),
                        _cell(", ".join(row.samples)),
                        _cell(" / ".join(row.testimony)),
                        _cell(", ".join(row.codes)),
                    )
                )
                + " |"
            )
        return "\n".join(lines)


class VerificationAdapter:
    """Classify historical signature records before verification.

    Args:
        capabilities: Explicit capability and policy allowlist.  If omitted the
            current environment is detected.
    """

    def __init__(self, capabilities: VerificationCapabilities | None = None) -> None:
        self.capabilities = capabilities or VerificationCapabilities.detect()

    def assess(  # noqa: PLR0911
        self,
        record: Mapping[str, Any],
        *,
        data: bytes = b"DATA",
        base_dir: str | Path | None = None,
        verify_sample: bool = True,
        record_index: int | None = None,
    ) -> ReplayAssessment:
        """Assess one record without modifying it.

        Args:
            record: Mapping with at least ``keytype`` and ``scheme``.  Public
                material can be in ``keyval.public``, top-level ``public`` or a
                ``public_file`` reference.  ``signature`` is checked against
                ``data`` when possible.
            data: Payload used for the sample signature check.
            base_dir: Base directory for relative ``public_file`` references.
            verify_sample: Whether to verify an available sample signature.
            record_index: Optional input index, copied to the assessment.

        Returns:
            Assessment with one of the :class:`ReplayStatus` values.
        """
        keytype = record.get("keytype")
        scheme = record.get("scheme")
        testimony = _collect_testimony(record)

        if not isinstance(keytype, str) or not isinstance(scheme, str):
            return ReplayAssessment(
                keytype=str(keytype),
                scheme=str(scheme),
                status=ReplayStatus.HISTORICAL_ONLY,
                code="incomplete_algorithm_record",
                detail="record does not identify both key type and scheme",
                testimony=testimony,
                record_index=record_index,
            )

        required = _required_capabilities(keytype, scheme, record)
        policy_notes = _policy_notes(keytype, scheme)
        material = _resolve_material(record, base_dir)

        if not self.capabilities.supports(keytype, scheme):
            return ReplayAssessment(
                keytype=keytype,
                scheme=scheme,
                status=ReplayStatus.HISTORICAL_ONLY,
                code="unsupported_pair",
                detail=(
                    f"key type/scheme pair {keytype}/{scheme} is not enabled for replay"
                ),
                required_capabilities=required,
                public_material=material.source,
                testimony=testimony,
                notes=policy_notes,
                record_index=record_index,
            )

        missing = tuple(
            capability
            for capability in required
            if not self.capabilities.has(capability)
        )
        if missing:
            return ReplayAssessment(
                keytype=keytype,
                scheme=scheme,
                status=ReplayStatus.HISTORICAL_ONLY,
                code="missing_capability",
                detail=(
                    "missing device capability: "
                    + ", ".join(capability.value for capability in missing)
                ),
                required_capabilities=required,
                public_material=material.source,
                testimony=testimony,
                notes=policy_notes,
                record_index=record_index,
            )

        if not material.available:
            return ReplayAssessment(
                keytype=keytype,
                scheme=scheme,
                status=ReplayStatus.NEEDS_PUBLIC_MATERIAL,
                code="missing_public_material",
                detail="public key material is not available",
                required_capabilities=required,
                public_material=material.source,
                testimony=testimony,
                notes=policy_notes,
                record_index=record_index,
            )

        key, error = _load_key(record, keytype, scheme, material)
        if key is None:
            return ReplayAssessment(
                keytype=keytype,
                scheme=scheme,
                status=ReplayStatus.NEEDS_PUBLIC_MATERIAL,
                code="unusable_public_material",
                detail=f"public key material could not be loaded: {error}",
                required_capabilities=required,
                public_material=material.source,
                testimony=testimony,
                notes=policy_notes,
                record_index=record_index,
            )

        signature = record.get("signature")
        sample = "not_provided"
        if isinstance(signature, str) and signature:
            if not verify_sample:
                sample = "not_checked"
            else:
                sample, error = _verify_sample(key, record, signature, data)
                if sample == "failed":
                    return ReplayAssessment(
                        keytype=keytype,
                        scheme=scheme,
                        status=ReplayStatus.HISTORICAL_ONLY,
                        code="sample_verification_failed",
                        detail=f"sample signature did not verify: {error}",
                        required_capabilities=required,
                        public_material=material.source,
                        sample=sample,
                        testimony=testimony,
                        notes=policy_notes,
                        record_index=record_index,
                    )

        return ReplayAssessment(
            keytype=keytype,
            scheme=scheme,
            status=ReplayStatus.REPLAYABLE,
            code="replayable",
            detail=("supported with available public material and device capabilities"),
            required_capabilities=required,
            public_material=material.source,
            sample=sample,
            testimony=testimony,
            notes=policy_notes,
            record_index=record_index,
        )

    def assess_many(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        data: bytes = b"DATA",
        base_dir: str | Path | None = None,
        verify_samples: bool = True,
    ) -> list[ReplayAssessment]:
        """Assess records, preserving their input order."""
        return [
            self.assess(
                record,
                data=data,
                base_dir=base_dir,
                verify_sample=verify_samples,
                record_index=index,
            )
            for index, record in enumerate(records)
        ]

    def matrix(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        data: bytes = b"DATA",
        base_dir: str | Path | None = None,
        verify_samples: bool = True,
    ) -> ReplayScopeMatrix:
        """Return an aggregated replay scope matrix."""
        assessments = self.assess_many(
            records,
            data=data,
            base_dir=base_dir,
            verify_samples=verify_samples,
        )
        return build_replay_scope_matrix(assessments)

    def verify(
        self,
        record: Mapping[str, Any],
        data: bytes,
        *,
        base_dir: str | Path | None = None,
    ) -> None:
        """Verify a record, raising if it is not replayable.

        Raises:
            ValueError: The record is not replayable.
            UnverifiedSignatureError: The signature does not verify.
        """
        assessment = self.assess(
            record,
            data=data,
            base_dir=base_dir,
            verify_sample=False,
        )
        if not assessment.replayable:
            raise ValueError(
                f"signature record is not replayable: "
                f"{assessment.status.value} ({assessment.code})"
            )

        material = _resolve_material(record, base_dir)
        keytype = assessment.keytype
        scheme = assessment.scheme
        key, error = _load_key(record, keytype, scheme, material)
        if key is None:
            raise ValueError(f"public key material could not be loaded: {error}")

        signature = record.get("signature")
        if not isinstance(signature, str) or not signature:
            raise ValueError("signature record has no signature")
        sig = Signature(str(record.get("keyid", "")), signature)
        key.verify_signature(sig, data)


def build_replay_scope_matrix(
    assessments: Iterable[ReplayAssessment],
) -> ReplayScopeMatrix:
    """Aggregate assessments into a replay scope matrix."""
    grouped: dict[tuple[str, str, ReplayStatus], list[ReplayAssessment]] = {}
    for assessment in assessments:
        key = (assessment.keytype, assessment.scheme, assessment.status)
        grouped.setdefault(key, []).append(assessment)

    rows = []
    for (keytype, scheme, status), items in sorted(
        grouped.items(),
        key=lambda item: (item[0][0], item[0][1], item[0][2].value),
    ):
        rows.append(
            ReplayScopeRow(
                keytype=keytype,
                scheme=scheme,
                status=status,
                records=len(items),
                required_capabilities=_unique_capabilities(items),
                public_material=_unique_text(item.public_material for item in items),
                samples=_unique_text(item.sample for item in items),
                testimony=_unique_text(
                    testimony for item in items for testimony in item.testimony
                ),
                codes=_unique_text(item.code for item in items),
            )
        )

    return ReplayScopeMatrix(tuple(rows))


@dataclass(frozen=True)
class _PublicMaterial:
    source: str
    value: str | None
    has_keyval: bool

    @property
    def available(self) -> bool:
        return self.value is not None or self.has_keyval


def _resolve_material(
    record: Mapping[str, Any], base_dir: str | Path | None
) -> _PublicMaterial:
    keyval = record.get("keyval")
    has_keyval = isinstance(keyval, Mapping) and bool(keyval)

    if isinstance(keyval, Mapping):
        value = keyval.get("public")
        if isinstance(value, str) and value:
            return _PublicMaterial("embedded", value, has_keyval)

    value = record.get("public")
    if isinstance(value, str) and value:
        return _PublicMaterial("embedded", value, has_keyval)

    filename = record.get("public_file")
    if isinstance(filename, str) and filename:
        path = Path(filename)
        if not path.is_absolute() and base_dir is not None:
            path = Path(base_dir) / path
        try:
            return _PublicMaterial(
                f"file:{_display_path(path)}",
                path.read_text(encoding="utf-8"),
                has_keyval,
            )
        except OSError:
            return _PublicMaterial(
                f"file:{_display_path(path)} (unreadable)", None, has_keyval
            )

    if has_keyval:
        return _PublicMaterial("keyval", None, True)

    return _PublicMaterial("missing", None, False)


def _load_key(
    record: Mapping[str, Any],
    keytype: str,
    scheme: str,
    material: _PublicMaterial,
) -> tuple[Key | None, str]:
    keyid = record.get("keyid")
    if not isinstance(keyid, str):
        keyid = ""

    keyval = record.get("keyval")
    if isinstance(keyval, Mapping):
        keyval = dict(keyval)
    else:
        keyval = {}
    if material.value is not None:
        keyval["public"] = material.value

    key_dict = {
        name: value
        for name, value in record.items()
        if name not in _RECORD_ONLY_FIELDS and name != "keyval"
    }
    key_dict["keytype"] = keytype
    key_dict["scheme"] = scheme
    key_dict["keyval"] = keyval

    key_impl: type[Key] = KEY_FOR_TYPE_AND_SCHEME.get(  # type: ignore[assignment]
        (keytype, scheme), SSlibKey
    )
    try:
        return key_impl.from_dict(keyid, key_dict), ""
    except Exception as error:
        return None, str(error)


def _verify_sample(
    key: Key,
    record: Mapping[str, Any],
    signature: str,
    data: bytes,
) -> tuple[str, str]:
    keyid = record.get("keyid")
    if not isinstance(keyid, str):
        keyid = ""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            key.verify_signature(Signature(keyid, signature), data)
    except Exception as error:
        return "failed", str(error)
    return "verified", ""


def _required_capabilities(
    keytype: str, scheme: str, record: Mapping[str, Any]
) -> tuple[Capability, ...]:
    required = set()
    if keytype == KEY_TYPE_MLDSA or scheme in _MLDSA_SCHEMES:
        required.add(Capability.MLDSA)
    elif keytype == KEY_TYPE_ED25519 or scheme == ED25519:
        required.add(Capability.ED25519)
    elif keytype in _LEGACY_ECDSA_KEYTYPES or keytype in (
        KEY_TYPE_ECDSA,
        KEY_TYPE_RSA,
    ):
        required.add(Capability.CRYPTOGRAPHY)

    if record.get("requires_mldsa") is True:
        required.add(Capability.MLDSA)

    return tuple(sorted(required, key=lambda capability: capability.value))


def _policy_notes(keytype: str, scheme: str) -> tuple[str, ...]:
    notes = []
    if keytype in _LEGACY_ECDSA_KEYTYPES:
        notes.append(
            f"legacy key type '{keytype}' is deprecated; use '{KEY_TYPE_ECDSA}'"
        )
    if scheme in _SHA224_SCHEMES:
        notes.append(f"scheme '{scheme}' is not in the default verification registry")
    return tuple(notes)


def _collect_testimony(record: Mapping[str, Any]) -> tuple[str, ...]:
    testimony = []
    for field_name in _TESTIMONY_FIELDS:
        value = record.get(field_name)
        values = value if isinstance(value, (list, tuple)) else (value,)
        for item in values:
            if isinstance(item, str) and item and item not in testimony:
                testimony.append(item)
    return tuple(testimony)


def _unique_capabilities(
    assessments: Iterable[ReplayAssessment],
) -> tuple[Capability, ...]:
    capabilities = []
    for assessment in assessments:
        for capability in assessment.required_capabilities:
            if capability not in capabilities:
                capabilities.append(capability)
    return tuple(capabilities)


def _unique_text(values: Iterable[str]) -> tuple[str, ...]:
    unique = []
    for value in values:
        if value and value not in unique:
            unique.append(value)
    return tuple(unique)


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def _display_path(path: Path) -> Path:
    try:
        return path.relative_to(Path.cwd())
    except ValueError:
        return path
