"""Offline COSE intake with an explicit triage strategy.

The module sits on top of pycose.messages and implements the routing policy
used by a receiving archive (the "inbox repository"):

* Formal catalog lane (formal_catalog): current, standard COSE envelopes
  whose security header columns are bound to the key that verifies them --
  the protected alg matches the key algorithm and the key declares the
  required key_ops -- and whose additional authenticated data (AAD,
  external_aad) carries a recorded, versioned provenance. These records enter
  the constrained formal directory.
* Historical read-only lane (legacy_readonly): context-free old records that
  pre-date the binding contract (no current AAD provenance and/or a key
  without explicit key_ops). They can still prove byte integrity because
  verification reuses the exact protected-header bytes carried in the original
  CBOR envelope and the original AAD convention (empty by default). The
  decision records the source class and the missing binding columns, and the
  record is preserved in a read-only historical archive; it never enters the
  formal catalog.
* Rejected lane (rejected): bytes that cannot be decoded, cannot be matched to
  a key, or fail cryptographic verification / binding.

New, real-time publication always goes through StandardPublisher, which
constructs the current standard contract (explicit algorithm, explicit SIGN
key usage and current AAD provenance). There is deliberately no legacy
encode/compatibility branch on the publishing path.

Public entry points: IntakeRepository (receiving repository with ledgers),
TriageEngine (stateless evaluation), triage_record and historical_verify.
The strategy table is available as STRATEGY_GUIDE.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type

from pycose.exceptions import CoseException, CoseIllegalAlgorithm, CoseIllegalKeyOps
from pycose.headers import Algorithm, KID
from pycose.keys.cosekey import CoseKey
from pycose.keys.keyops import KeyOps, SignOp, VerifyOp
from pycose.messages.cosemessage import CoseMessage
from pycose.messages.sign1message import Sign1Message
from pycose.messages.signmessage import SignMessage


LANE_FORMAL = "formal_catalog"
LANE_LEGACY_READONLY = "legacy_readonly"
LANE_REJECTED = "rejected"

SOURCE_STANDARD = "standard-bound"
SOURCE_LEGACY = "legacy-context-free"
SOURCE_UNKNOWN = "unknown"

POLICY_AUTO = "auto-triage"
POLICY_STRICT = "strict-catalog"
POLICY_HISTORICAL = "historical-readonly"

#: Current AAD binding contract: the caller records the AAD version and source.
AAD_VERSION_CURRENT = "cose-aad/2"
#: Legacy contract for context-free records: AAD context was not preserved.
AAD_VERSION_LEGACY = "cose-aad/0-legacy"

AAD_SOURCE_EXPLICIT_EMPTY = "explicit-empty"
AAD_SOURCE_CALLER = "caller"
AAD_SOURCE_CONTEXT = "trusted-context"
AAD_SOURCE_RECORD = "archive-record"
AAD_SOURCE_LEGACY_DEFAULT = "legacy-default-empty"

# Stable machine-readable reason codes; rely on these instead of parsing text.
REASON_OK = "ok"
REASON_MALFORMED = "malformed_message"
REASON_UNSUPPORTED_TYPE = "unsupported_message_type"
REASON_KEY_NOT_FOUND = "key_not_found"
REASON_MISSING_ALGORITHM = "missing_algorithm"
REASON_ALGORITHM_BINDING_MISMATCH = "algorithm_binding_mismatch"
REASON_KEY_USAGE_NOT_DECLARED = "key_usage_not_declared"
REASON_KEY_USAGE_NOT_PERMITTED = "key_usage_not_permitted"
REASON_SIGNATURE_INVALID = "signature_invalid"
REASON_VERIFICATION_ERROR = "verification_error"
REASON_AAD_PROVENANCE_LEGACY = "aad_provenance_legacy"
REASON_LEGACY_ROUTED_READONLY = "legacy_routed_readonly"
REASON_PUBLISH_KEY_INVALID = "publish_key_invalid"
REASON_PUBLISH_KEY_USAGE_NOT_DECLARED = "publish_key_usage_not_declared"
REASON_PUBLISH_SIGN_USAGE_NOT_PERMITTED = "publish_sign_usage_not_permitted"
REASON_PUBLISH_ALGORITHM_REQUIRED = "publish_algorithm_required"
REASON_PAYLOAD_BYTES_REQUIRED = "payload_bytes_required"


def sha256_hex(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def _attribute_name(attribute: Any) -> Optional[str]:
    """Best-effort stable name for a COSE attribute/algorithm/key-op class."""
    if attribute is None:
        return None
    fullname = getattr(attribute, "fullname", None)
    if isinstance(fullname, str) and fullname:
        return fullname.upper()
    if isinstance(attribute, int):
        return str(attribute)
    return type(attribute).__name__


def _attribute_id(attribute: Any) -> Optional[int]:
    identifier = getattr(attribute, "identifier", None)
    return identifier if isinstance(identifier, int) and not isinstance(identifier, bool) else None


def _normalize_key_op(op: Any) -> Tuple[Optional[str], Optional[int]]:
    """Normalize a key_ops entry (class, int or string) to (name, id)."""
    if isinstance(op, type) and issubclass(op, KeyOps):
        return _attribute_name(op), _attribute_id(op)
    if hasattr(op, "identifier"):
        return _attribute_name(op), _attribute_id(op)
    if isinstance(op, int):
        try:
            resolved = KeyOps.from_id(op)
            return _attribute_name(resolved), _attribute_id(resolved)
        except Exception:
            return str(op), op
    if isinstance(op, str):
        try:
            resolved = KeyOps.from_id(op)
            return _attribute_name(resolved), _attribute_id(resolved)
        except Exception:
            return op.upper(), None
    return str(op), None


def key_fingerprint(key: Optional[CoseKey]) -> Optional[str]:
    """Stable fingerprint over the public material of a COSE key.

    Secret coordinates (d, p, q, k and friends) are never included, so the
    fingerprint is safe to store in audit ledgers.
    """
    if key is None:
        return None
    material: Dict[str, Any] = {}
    kty = getattr(key, "kty", None)
    kty_id = _attribute_id(kty)
    material["kty"] = kty_id if kty_id is not None else type(key).__name__
    alg = getattr(key, "alg", None)
    if alg is not None:
        material["alg"] = _attribute_id(alg) or _attribute_name(alg)
    try:
        ops = []
        for op in key.key_ops:
            name, op_id = _normalize_key_op(op)
            ops.append(op_id if op_id is not None else name)
        material["key_ops"] = sorted(ops, key=lambda item: str(item))
    except Exception:
        material["key_ops"] = []
    curve = getattr(key, "crv", None)
    if curve is not None:
        material["curve"] = _attribute_id(curve) or _attribute_name(curve)
    for coordinate in ("x", "y", "n", "e"):
        value = getattr(key, coordinate, None)
        if isinstance(value, (bytes, bytearray)):
            material[coordinate] = bytes(value).hex()
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "fp-" + sha256_hex(canonical.encode("utf-8"))[:32]


@dataclass(frozen=True)
class AadProvenance:
    """Versioned provenance of the additional authenticated data (AAD).

    COSE does not transport external_aad inside the message: it is supplied by
    the ingestion context. Recording its contract version and source lets the
    receiving repository distinguish a current, bound AAD context from the
    implicit empty AAD convention of context-free legacy records.
    """

    version: str
    source: str
    length: int
    digest: str
    note: Optional[str] = None

    @classmethod
    def for_aad(
        cls,
        aad: bytes,
        *,
        version: str = AAD_VERSION_CURRENT,
        source: str = AAD_SOURCE_CALLER,
        note: Optional[str] = None,
    ) -> "AadProvenance":
        if not isinstance(aad, (bytes, bytearray)):
            raise TypeError("external_aad must be bytes")
        raw = bytes(aad)
        return cls(
            version=version,
            source=source,
            length=len(raw),
            digest=sha256_hex(raw),
            note=note,
        )

    @classmethod
    def legacy_default(cls) -> "AadProvenance":
        """Provenance recorded for a context-free legacy record (empty AAD)."""
        return cls.for_aad(
            b"",
            version=AAD_VERSION_LEGACY,
            source=AAD_SOURCE_LEGACY_DEFAULT,
            note="legacy record arrived without an AAD context; pycose defaults to empty AAD",
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class KeyUsageProfile:
    """Binding view of a COSE key against the operation an intake entry needs."""

    key_type: Optional[str]
    kid_hex: Optional[str]
    fingerprint: Optional[str]
    declared_ops: List[str]
    declared_op_ids: List[Any]
    required_op: str
    required_op_id: Optional[int]
    header_alg: Optional[str]
    key_alg: Optional[str]
    alg_match: Optional[bool]
    usage_declared: bool
    usage_satisfied: bool
    binding_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def profile_key_usage(
    key: CoseKey,
    *,
    required_op: Type[KeyOps] = VerifyOp,
    header_alg: Any = None,
) -> KeyUsageProfile:
    """Inspect a key's declared key_ops and algorithm binding.

    The profile is declarative: it never performs a cryptographic operation.
    """

    required_name = _attribute_name(required_op) or str(required_op)
    required_id = _attribute_id(required_op)

    declared_names: List[str] = []
    declared_ids: List[Any] = []
    try:
        raw_ops = list(getattr(key, "key_ops", []) or [])
    except Exception:
        raw_ops = []
    for op in raw_ops:
        name, op_id = _normalize_key_op(op)
        if name is not None and name not in declared_names:
            declared_names.append(name)
        if op_id is not None and op_id not in declared_ids:
            declared_ids.append(op_id)

    usage_declared = bool(declared_names or declared_ids)
    usage_satisfied = (required_id is not None and required_id in declared_ids) or (
        required_name in declared_names
    )

    header_alg_name = _attribute_name(header_alg)
    header_alg_id = _attribute_id(header_alg)
    key_alg = getattr(key, "alg", None)
    key_alg_name = _attribute_name(key_alg)
    key_alg_id = _attribute_id(key_alg)

    if header_alg_id is not None and key_alg_id is not None:
        alg_match: Optional[bool] = header_alg_id == key_alg_id
    elif header_alg_name is not None and key_alg_name is not None:
        alg_match = header_alg_name == key_alg_name
    else:
        alg_match = None

    kid = getattr(key, "kid", b"")
    kid_hex = kid.hex() if isinstance(kid, (bytes, bytearray)) and len(kid) else None
    key_type = type(key).__name__

    errors: List[str] = []
    if not usage_declared:
        errors.append(REASON_KEY_USAGE_NOT_DECLARED)
    elif not usage_satisfied:
        errors.append(REASON_KEY_USAGE_NOT_PERMITTED)
    if alg_match is False:
        errors.append(REASON_ALGORITHM_BINDING_MISMATCH)

    return KeyUsageProfile(
        key_type=key_type,
        kid_hex=kid_hex,
        fingerprint=key_fingerprint(key),
        declared_ops=declared_names,
        declared_op_ids=declared_ids,
        required_op=required_name,
        required_op_id=required_id,
        header_alg=header_alg_name,
        key_alg=key_alg_name,
        alg_match=alg_match,
        usage_declared=usage_declared,
        usage_satisfied=usage_satisfied,
        binding_errors=errors,
    )


@dataclass
class TriageDecision:
    """The routable result of evaluating one encoded COSE record."""

    record_id: str
    envelope_sha256: str
    lane: str
    source_class: str
    accepted: bool
    formal_eligible: bool
    verifiable: bool
    byte_integrity: Optional[bool]
    message_type: Optional[str] = None
    cbor_tag: Optional[int] = None
    payload_sha256: Optional[str] = None
    aad: Optional[AadProvenance] = None
    key_usage: Optional[KeyUsageProfile] = None
    reasons: List[str] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    signer_reports: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    evaluated_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)

    def summary(self) -> str:
        integrity = "unknown" if self.byte_integrity is None else str(self.byte_integrity)
        reason_text = ",".join(self.reasons) or "-"
        return (
            f"{self.record_id} lane={self.lane} source={self.source_class} "
            f"accepted={self.accepted} byte_integrity={integrity} reasons={reason_text}"
        )


@dataclass(frozen=True)
class IntakePolicy:
    """Routing policy for the receiving repository.

    Use strict_catalog for the new constrained repository, historical_readonly
    for source-distinguishing read-only checks and auto for a stateless triage
    call.
    """

    name: str = POLICY_AUTO
    require_algorithm: bool = True
    require_explicit_key_ops: bool = True
    require_alg_binding: bool = True
    require_current_aad: bool = True

    @classmethod
    def strict_catalog(cls) -> "IntakePolicy":
        return cls(name=POLICY_STRICT)

    @classmethod
    def historical_readonly(cls) -> "IntakePolicy":
        # Historical verification records binding gaps but never gates the
        # cryptographic integrity check on the modern contract.
        return cls(
            name=POLICY_HISTORICAL,
            require_algorithm=False,
            require_explicit_key_ops=False,
            require_alg_binding=False,
            require_current_aad=False,
        )

    @classmethod
    def auto(cls) -> "IntakePolicy":
        return cls(name=POLICY_AUTO)


@dataclass
class KeyDirectoryEntry:
    kid: bytes
    key: CoseKey
    label: Optional[str] = None


class IntakeKeyDirectory:
    """Lookup of trusted verification keys by COSE kid.

    A single kid may resolve to several entries (for example legacy records
    that shared a key-identifier convention). The engine resolves the candidate
    for the record and the caller may supply an explicit key to bypass the
    directory.
    """

    def __init__(self, entries: Optional[Sequence[KeyDirectoryEntry]] = None):
        self._by_kid: Dict[bytes, List[KeyDirectoryEntry]] = {}
        for entry in entries or ():
            self.add(entry)

    def add(self, entry: KeyDirectoryEntry) -> KeyDirectoryEntry:
        if not isinstance(entry.kid, (bytes, bytearray)):
            raise TypeError("kid must be bytes")
        entry.kid = bytes(entry.kid)
        self._by_kid.setdefault(entry.kid, []).append(entry)
        return entry

    def register(self, kid: bytes, key: CoseKey, *, label: Optional[str] = None) -> KeyDirectoryEntry:
        return self.add(KeyDirectoryEntry(kid=bytes(kid), key=key, label=label))

    def resolve(self, kid: Optional[bytes]) -> List[KeyDirectoryEntry]:
        if kid is None:
            return []
        return list(self._by_kid.get(bytes(kid), ()))

    def __len__(self) -> int:
        return sum(len(entries) for entries in self._by_kid.values())


class PublishContractError(CoseException):
    """Raised when real-time publication cannot satisfy the current contract."""

    def __init__(self, code: str, message: Optional[str] = None, details: Optional[Dict[str, Any]] = None):
        self.code = code
        self.details = details or {}
        super().__init__(message or code)


@dataclass
class PublishedEnvelope:
    """The result of the strict, current publication path."""

    record_id: str
    envelope: bytes
    algorithm: Optional[str]
    aad: AadProvenance
    key_usage: KeyUsageProfile
    published_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "envelope_hex": self.envelope.hex(),
            "envelope_sha256": sha256_hex(self.envelope),
            "algorithm": self.algorithm,
            "aad": self.aad.to_dict(),
            "key_usage": self.key_usage.to_dict(),
            "published_at": self.published_at,
        }


class StandardPublisher:
    """Publish new COSE_Sign1 envelopes under the strict current contract.

    This class has no legacy compatibility branch: the signing key must
    explicitly declare SIGN usage, the algorithm must be known and bound to
    the key, and every envelope records a current AAD provenance. Envelopes
    produced here are accepted by IntakeRepository under
    IntakePolicy.strict_catalog.
    """

    def __init__(self, key: CoseKey, *, kid: Optional[bytes] = None, clock: Optional[Callable[[], float]] = None):
        if not isinstance(key, CoseKey):
            raise PublishContractError(
                REASON_PUBLISH_KEY_INVALID,
                "publisher requires a pycose CoseKey instance",
                {"got": type(key).__name__},
            )
        self.key = key
        key_kid = getattr(key, "kid", b"")
        if kid is not None:
            self.kid = bytes(kid)
        elif isinstance(key_kid, (bytes, bytearray)) and len(key_kid):
            self.kid = bytes(key_kid)
        else:
            self.kid = None
        self._clock = clock or time.time
        self._usage = profile_key_usage(key, required_op=SignOp)
        if not self._usage.usage_declared:
            raise PublishContractError(
                REASON_PUBLISH_KEY_USAGE_NOT_DECLARED,
                "publishing key must explicitly declare key_ops including SIGN",
                {"key_usage": self._usage.to_dict()},
            )
        if not self._usage.usage_satisfied:
            raise PublishContractError(
                REASON_PUBLISH_SIGN_USAGE_NOT_PERMITTED,
                "publishing key key_ops do not include SIGN",
                {"key_usage": self._usage.to_dict()},
            )

    def publish(
        self,
        payload: bytes,
        *,
        algorithm: Any = None,
        external_aad: bytes = b"",
        aad_source: str = AAD_SOURCE_CALLER,
        uhdr: Optional[Dict[Any, Any]] = None,
        phdr_extra: Optional[Dict[Any, Any]] = None,
        tag: bool = True,
    ) -> PublishedEnvelope:
        if not isinstance(payload, (bytes, bytearray)):
            raise PublishContractError(REASON_PAYLOAD_BYTES_REQUIRED, "payload must be bytes")
        aad = bytes(external_aad)

        alg = algorithm or getattr(self.key, "alg", None)
        if alg is None:
            raise PublishContractError(
                REASON_PUBLISH_ALGORITHM_REQUIRED,
                "provide algorithm= or configure the key with KpAlg",
            )

        header_alg_id = _attribute_id(alg)
        key_alg = getattr(self.key, "alg", None)
        key_alg_id = _attribute_id(key_alg)
        if header_alg_id is not None and key_alg_id is not None and header_alg_id != key_alg_id:
            raise PublishContractError(
                REASON_ALGORITHM_BINDING_MISMATCH,
                "requested algorithm conflicts with the key algorithm",
                {"header_alg": _attribute_name(alg), "key_alg": _attribute_name(key_alg)},
            )

        usage = profile_key_usage(self.key, required_op=SignOp, header_alg=alg)
        if not usage.usage_satisfied:
            raise PublishContractError(
                REASON_PUBLISH_SIGN_USAGE_NOT_PERMITTED,
                "key is not authorised for SIGN under the requested algorithm",
                {"key_usage": usage.to_dict()},
            )

        phdr: Dict[Any, Any] = {Algorithm: alg}
        if phdr_extra:
            phdr.update(phdr_extra)
        unprotected: Dict[Any, Any] = dict(uhdr or {})
        if self.kid is not None and KID not in phdr and KID not in unprotected:
            unprotected[KID] = self.kid

        message = Sign1Message(
            phdr=phdr,
            uhdr=unprotected,
            payload=bytes(payload),
            external_aad=aad,
            key=self.key,
        )
        envelope = message.encode(tag=tag)
        provenance = AadProvenance.for_aad(
            aad, version=AAD_VERSION_CURRENT, source=aad_source,
            note="produced by the strict StandardPublisher path",
        )
        record_id = "PUB-" + sha256_hex(envelope)[:16]
        return PublishedEnvelope(
            record_id=record_id,
            envelope=envelope,
            algorithm=usage.header_alg or _attribute_name(alg),
            aad=provenance,
            key_usage=usage,
            published_at=self._clock(),
        )


class TriageEngine:
    """Stateless evaluation of encoded COSE records against an IntakePolicy."""

    def evaluate(
        self,
        received: bytes,
        *,
        key: Optional[CoseKey] = None,
        directory: Optional[IntakeKeyDirectory] = None,
        external_aad: bytes = b"",
        aad_provenance: Optional[AadProvenance] = None,
        aad_version: Optional[str] = None,
        aad_source: Optional[str] = None,
        policy: Optional[IntakePolicy] = None,
        now: Optional[float] = None,
    ) -> TriageDecision:
        if not isinstance(received, (bytes, bytearray)):
            raise TypeError("received COSE record must be bytes")
        raw = bytes(received)
        policy = policy or IntakePolicy.auto()
        evaluated_at = time.time() if now is None else now
        envelope_digest = sha256_hex(raw)
        record_id = "REC-" + envelope_digest[:16]
        aad = bytes(external_aad)

        if aad_provenance is not None:
            aad_record = AadProvenance.for_aad(
                aad,
                version=aad_provenance.version,
                source=aad_provenance.source,
                note=aad_provenance.note,
            )
        else:
            aad_record = AadProvenance.for_aad(
                aad,
                version=aad_version or AAD_VERSION_LEGACY,
                source=aad_source or AAD_SOURCE_LEGACY_DEFAULT,
            )

        try:
            message = CoseMessage.decode(raw, allow_unknown_attributes=True)
        except Exception as exc:  # cbor2 / pycose raise a variety of decode errors
            return TriageDecision(
                record_id=record_id,
                envelope_sha256=envelope_digest,
                lane=LANE_REJECTED,
                source_class=SOURCE_UNKNOWN,
                accepted=False,
                formal_eligible=False,
                verifiable=False,
                byte_integrity=None,
                message_type=None,
                cbor_tag=None,
                payload_sha256=None,
                aad=aad_record,
                key_usage=None,
                reasons=[REASON_MALFORMED],
                findings=["input is not a decodable tagged COSE message"],
                error=f"{type(exc).__name__}: {exc}",
                evaluated_at=evaluated_at,
            )

        message_type = type(message).__name__
        cbor_tag = getattr(message, "cbor_tag", None)
        payload = getattr(message, "payload", None)
        payload_digest = sha256_hex(payload) if isinstance(payload, (bytes, bytearray)) else None
        tag_value = cbor_tag if isinstance(cbor_tag, int) else None

        if isinstance(message, Sign1Message):
            return self._evaluate_sign1(
                message,
                record_id=record_id,
                envelope_digest=envelope_digest,
                evaluated_at=evaluated_at,
                aad_record=aad_record,
                policy=policy,
                key=key,
                directory=directory,
                aad=aad,
                payload_digest=payload_digest,
                message_type=message_type,
                cbor_tag=tag_value,
            )

        if isinstance(message, SignMessage):
            return self._evaluate_sign(
                message,
                record_id=record_id,
                envelope_digest=envelope_digest,
                evaluated_at=evaluated_at,
                aad_record=aad_record,
                policy=policy,
                key=key,
                directory=directory,
                aad=aad,
                payload_digest=payload_digest,
                message_type=message_type,
                cbor_tag=tag_value,
            )

        return TriageDecision(
            record_id=record_id,
            envelope_sha256=envelope_digest,
            lane=LANE_REJECTED,
            source_class=SOURCE_UNKNOWN,
            accepted=False,
            formal_eligible=False,
            verifiable=False,
            byte_integrity=None,
            message_type=message_type,
            cbor_tag=tag_value,
            payload_sha256=payload_digest,
            aad=aad_record,
            key_usage=None,
            reasons=[REASON_UNSUPPORTED_TYPE],
            findings=[
                "intake triage verifies signed COSE envelopes (Sign1/Sign); "
                "Enc/Mac records should use their dedicated verify/decrypt entry points"
            ],
            evaluated_at=evaluated_at,
        )

    @staticmethod
    def _header_alg(unit: Any) -> Any:
        try:
            return unit.get_attr(Algorithm)
        except Exception:
            return None

    @staticmethod
    def _header_kid(unit: Any) -> Optional[bytes]:
        try:
            kid = unit.get_attr(KID)
        except Exception:
            return None
        return bytes(kid) if isinstance(kid, (bytes, bytearray)) else None

    def _resolve_key(
        self,
        unit: Any,
        key: Optional[CoseKey],
        directory: Optional[IntakeKeyDirectory],
    ) -> Optional[CoseKey]:
        if key is not None:
            return key
        if directory is not None:
            candidates = directory.resolve(self._header_kid(unit))
            if candidates:
                return candidates[0].key
        return None

    def _verify_unit(self, unit: Any, aad: bytes) -> Tuple[bool, Optional[str]]:
        """Run pycose's byte-faithful signature verification.

        pycose reconstructs the Sig_structure from the preserved encoded
        protected header, so a valid signature proves the original bytes even
        for context-free records.
        """
        unit.external_aad = aad
        try:
            result = unit.verify_signature()
        except CoseIllegalKeyOps as exc:
            reason = REASON_KEY_USAGE_NOT_PERMITTED if "key operations" in str(exc) else REASON_VERIFICATION_ERROR
            return False, reason
        except CoseIllegalAlgorithm:
            return False, REASON_ALGORITHM_BINDING_MISMATCH
        except CoseException as exc:
            if "Key cannot be None" in str(exc):
                return False, REASON_KEY_NOT_FOUND
            return False, REASON_VERIFICATION_ERROR
        except Exception:
            return False, REASON_VERIFICATION_ERROR
        return bool(result), None if result else REASON_SIGNATURE_INVALID

    def _route(
        self,
        *,
        decision_kwargs: Dict[str, Any],
        policy: IntakePolicy,
        aad_record: AadProvenance,
        usage: Optional[KeyUsageProfile],
        integrity: Optional[bool],
        verification_reasons: List[str],
        signer_reports: List[Dict[str, Any]],
    ) -> TriageDecision:
        binding_reasons: List[str] = []
        if usage is not None:
            if policy.require_algorithm and not usage.header_alg:
                binding_reasons.append(REASON_MISSING_ALGORITHM)
            if policy.require_explicit_key_ops and not usage.usage_declared:
                binding_reasons.append(REASON_KEY_USAGE_NOT_DECLARED)
            for code in usage.binding_errors:
                if code not in binding_reasons:
                    binding_reasons.append(code)
        if policy.require_current_aad and aad_record.version != AAD_VERSION_CURRENT:
            binding_reasons.append(REASON_AAD_PROVENANCE_LEGACY)

        if integrity is not True:
            reasons = verification_reasons or [REASON_SIGNATURE_INVALID]
            return TriageDecision(
                **decision_kwargs,
                lane=LANE_REJECTED,
                source_class=SOURCE_UNKNOWN,
                accepted=False,
                formal_eligible=False,
                verifiable=False,
                byte_integrity=integrity,
                aad=aad_record,
                key_usage=usage,
                reasons=reasons,
                signer_reports=signer_reports,
            )

        binding_complete = not binding_reasons
        if policy.name == POLICY_HISTORICAL:
            lane = LANE_LEGACY_READONLY
            source_class = SOURCE_STANDARD if binding_complete else SOURCE_LEGACY
            accepted = False
            reasons = list(binding_reasons)
            if not binding_complete:
                reasons.append(REASON_LEGACY_ROUTED_READONLY)
            elif not reasons:
                reasons.append(REASON_OK)
        elif binding_complete:
            lane = LANE_FORMAL
            source_class = SOURCE_STANDARD
            accepted = True
            reasons = [REASON_OK]
        else:
            lane = LANE_LEGACY_READONLY
            source_class = SOURCE_LEGACY
            accepted = False
            reasons = list(binding_reasons) + [REASON_LEGACY_ROUTED_READONLY]

        return TriageDecision(
            **decision_kwargs,
            lane=lane,
            source_class=source_class,
            accepted=accepted,
            formal_eligible=binding_complete,
            verifiable=True,
            byte_integrity=True,
            aad=aad_record,
            key_usage=usage,
            reasons=reasons,
            signer_reports=signer_reports,
        )

    def _evaluate_sign1(
        self,
        message: Sign1Message,
        *,
        record_id: str,
        envelope_digest: str,
        evaluated_at: float,
        aad_record: AadProvenance,
        policy: IntakePolicy,
        key: Optional[CoseKey],
        directory: Optional[IntakeKeyDirectory],
        aad: bytes,
        payload_digest: Optional[str],
        message_type: str,
        cbor_tag: Optional[int],
    ) -> TriageDecision:
        header_alg = self._header_alg(message)
        resolved_key = self._resolve_key(message, key, directory)
        if resolved_key is None:
            return TriageDecision(
                record_id=record_id,
                envelope_sha256=envelope_digest,
                lane=LANE_REJECTED,
                source_class=SOURCE_UNKNOWN,
                accepted=False,
                formal_eligible=False,
                verifiable=False,
                byte_integrity=None,
                message_type=message_type,
                cbor_tag=cbor_tag,
                payload_sha256=payload_digest,
                aad=aad_record,
                key_usage=None,
                reasons=[REASON_KEY_NOT_FOUND],
                evaluated_at=evaluated_at,
            )

        usage = profile_key_usage(resolved_key, required_op=VerifyOp, header_alg=header_alg)
        message.key = resolved_key
        integrity, error_code = self._verify_unit(message, aad)
        report = {
            "signer_index": 0,
            "kid_hex": usage.kid_hex,
            "key_fingerprint": usage.fingerprint,
            "key_usage": usage.to_dict(),
            "verified": integrity,
            "error": error_code,
        }
        return self._route(
            decision_kwargs={
                "record_id": record_id,
                "envelope_sha256": envelope_digest,
                "message_type": message_type,
                "cbor_tag": cbor_tag,
                "payload_sha256": payload_digest,
                "evaluated_at": evaluated_at,
                "error": error_code if integrity is not True else None,
            },
            policy=policy,
            aad_record=aad_record,
            usage=usage,
            integrity=integrity,
            verification_reasons=[error_code] if error_code else [],
            signer_reports=[report],
        )

    def _evaluate_sign(
        self,
        message: SignMessage,
        *,
        record_id: str,
        envelope_digest: str,
        evaluated_at: float,
        aad_record: AadProvenance,
        policy: IntakePolicy,
        key: Optional[CoseKey],
        directory: Optional[IntakeKeyDirectory],
        aad: bytes,
        payload_digest: Optional[str],
        message_type: str,
        cbor_tag: Optional[int],
    ) -> TriageDecision:
        reports: List[Dict[str, Any]] = []
        primary_usage: Optional[KeyUsageProfile] = None
        integrity_values: List[bool] = []
        error_codes: List[str] = []

        signers = list(getattr(message, "signers", []) or [])
        if not signers:
            return TriageDecision(
                record_id=record_id,
                envelope_sha256=envelope_digest,
                lane=LANE_REJECTED,
                source_class=SOURCE_UNKNOWN,
                accepted=False,
                formal_eligible=False,
                verifiable=False,
                byte_integrity=False,
                message_type=message_type,
                cbor_tag=cbor_tag,
                payload_sha256=payload_digest,
                aad=aad_record,
                reasons=[REASON_UNSUPPORTED_TYPE],
                findings=["COSE_Sign message carries no signer structures"],
                evaluated_at=evaluated_at,
            )

        for index, signer in enumerate(signers):
            header_alg = self._header_alg(signer)
            resolved_key = self._resolve_key(signer, key, directory)
            if resolved_key is None:
                kid = self._header_kid(signer)
                reports.append({
                    "signer_index": index,
                    "kid_hex": kid.hex() if kid else None,
                    "verified": False,
                    "error": REASON_KEY_NOT_FOUND,
                })
                integrity_values.append(False)
                error_codes.append(REASON_KEY_NOT_FOUND)
                continue

            usage = profile_key_usage(resolved_key, required_op=VerifyOp, header_alg=header_alg)
            if primary_usage is None:
                primary_usage = usage
            signer.key = resolved_key
            integrity, error_code = self._verify_unit(signer, aad)
            integrity_values.append(bool(integrity))
            if error_code:
                error_codes.append(error_code)
            reports.append({
                "signer_index": index,
                "kid_hex": usage.kid_hex,
                "key_fingerprint": usage.fingerprint,
                "key_usage": usage.to_dict(),
                "verified": integrity,
                "error": error_code,
            })

        integrity: Optional[bool] = all(integrity_values) if integrity_values else False
        return self._route(
            decision_kwargs={
                "record_id": record_id,
                "envelope_sha256": envelope_digest,
                "message_type": message_type,
                "cbor_tag": cbor_tag,
                "payload_sha256": payload_digest,
                "evaluated_at": evaluated_at,
                "error": ";".join(error_codes) if error_codes else None,
            },
            policy=policy,
            aad_record=aad_record,
            usage=primary_usage,
            integrity=integrity,
            verification_reasons=error_codes,
            signer_reports=reports,
        )


class IntakeRepository:
    """The new receiving repository with a formal catalog and a legacy archive.

    Every ingest call returns a TriageDecision and appends the record to the
    matching ledger. The formal catalog only receives records routed to
    formal_catalog; context-free legacy records are kept in the separate,
    read-only legacy_archive together with their provenance.
    """

    def __init__(
        self,
        *,
        policy: Optional[IntakePolicy] = None,
        directory: Optional[IntakeKeyDirectory] = None,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.policy = policy or IntakePolicy.strict_catalog()
        self.directory = directory or IntakeKeyDirectory()
        self._clock = clock or time.time
        self.decisions: List[TriageDecision] = []
        self.formal_catalog: List[Dict[str, Any]] = []
        self.legacy_archive: List[Dict[str, Any]] = []
        self._raw_envelopes: Dict[str, bytes] = {}

    def ingest(
        self,
        received: bytes,
        *,
        key: Optional[CoseKey] = None,
        external_aad: bytes = b"",
        aad_provenance: Optional[AadProvenance] = None,
        aad_version: Optional[str] = None,
        aad_source: Optional[str] = None,
        policy: Optional[IntakePolicy] = None,
    ) -> TriageDecision:
        decision = TriageEngine().evaluate(
            received,
            key=key,
            directory=self.directory,
            external_aad=external_aad,
            aad_provenance=aad_provenance,
            aad_version=aad_version,
            aad_source=aad_source,
            policy=policy or self.policy,
            now=self._clock(),
        )
        self.decisions.append(decision)
        self._raw_envelopes[decision.record_id] = bytes(received)
        entry = {
            "record_id": decision.record_id,
            "ingested_at": decision.evaluated_at,
            "lane": decision.lane,
            "source_class": decision.source_class,
            "envelope_sha256": decision.envelope_sha256,
            "byte_integrity": decision.byte_integrity,
            "aad": decision.aad.to_dict() if decision.aad else None,
            "key_usage": decision.key_usage.to_dict() if decision.key_usage else None,
            "reasons": list(decision.reasons),
            "decision": decision.to_dict(),
        }
        if decision.lane == LANE_FORMAL:
            self.formal_catalog.append(entry)
        elif decision.lane == LANE_LEGACY_READONLY:
            self.legacy_archive.append(entry)
        return decision

    def get(self, record_id: str) -> Optional[TriageDecision]:
        for decision in self.decisions:
            if decision.record_id == record_id:
                return decision
        return None

    def read_envelope(self, record_id: str) -> bytes:
        """Return the preserved original bytes of an archived record."""
        return self._raw_envelopes[record_id]

    @property
    def rejected(self) -> List[TriageDecision]:
        return [decision for decision in self.decisions if decision.lane == LANE_REJECTED]

    def counts(self) -> Dict[str, int]:
        return {
            LANE_FORMAL: len(self.formal_catalog),
            LANE_LEGACY_READONLY: len(self.legacy_archive),
            LANE_REJECTED: len(self.rejected),
            "total": len(self.decisions),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy": self.policy.name,
            "counts": self.counts(),
            "formal_catalog": list(self.formal_catalog),
            "legacy_archive": list(self.legacy_archive),
            "rejections": [decision.to_dict() for decision in self.rejected],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)


def triage_record(received: bytes, **kwargs: Any) -> TriageDecision:
    """Stateless auto-triage of one encoded COSE record.

    See TriageEngine.evaluate for the full keyword set.
    """
    policy = kwargs.pop("policy", None) or IntakePolicy.auto()
    return TriageEngine().evaluate(received, policy=policy, **kwargs)


def historical_verify(received: bytes, **kwargs: Any) -> TriageDecision:
    """Read-only historical check that keeps source provenance distinguishable.

    Uses IntakePolicy.historical_readonly and performs no ledger writes. Valid
    context-free records are reported with lane=legacy_readonly and
    source_class=legacy-context-free while their byte integrity is proven by
    the original-bytes signature check.
    """
    kwargs["policy"] = IntakePolicy.historical_readonly()
    return TriageEngine().evaluate(received, **kwargs)


#: Human-readable strategy table shared by the documentation and the demo.
STRATEGY_GUIDE: List[Dict[str, str]] = [
    {
        "lane": LANE_FORMAL,
        "source": SOURCE_STANDARD,
        "when": "Current standard envelope: protected alg is bound to the key "
        "algorithm, the key explicitly declares the required VERIFY key_ops, "
        "and the AAD has a current versioned provenance (cose-aad/2).",
        "action": "Admit to the constrained formal catalog; persist the AAD "
        "version/source and the key-usage profile in the ledger.",
        "result": "accepted=True",
    },
    {
        "lane": LANE_LEGACY_READONLY,
        "source": SOURCE_LEGACY,
        "when": "Context-free old record: no current AAD contract and/or a key "
        "without explicit key_ops, but the signature verifies over the original "
        "encoded protected header and payload bytes.",
        "action": "Prove byte integrity in read-only mode, record the source "
        "class and missing binding columns, and preserve the record in the "
        "legacy archive. It cannot enter the formal catalog; re-enroll and "
        "re-sign with StandardPublisher for new publication.",
        "result": "accepted=False, byte_integrity=True",
    },
    {
        "lane": LANE_REJECTED,
        "source": SOURCE_UNKNOWN,
        "when": "Bytes are not a decodable COSE message, no trusted key is "
        "available, or cryptographic verification / binding fails.",
        "action": "Reject with stable reason codes and retain the decision for audit.",
        "result": "accepted=False, byte_integrity=False",
    },
]


__all__ = [
    "LANE_FORMAL",
    "LANE_LEGACY_READONLY",
    "LANE_REJECTED",
    "SOURCE_STANDARD",
    "SOURCE_LEGACY",
    "SOURCE_UNKNOWN",
    "POLICY_AUTO",
    "POLICY_STRICT",
    "POLICY_HISTORICAL",
    "AAD_VERSION_CURRENT",
    "AAD_VERSION_LEGACY",
    "AAD_SOURCE_EXPLICIT_EMPTY",
    "AAD_SOURCE_CALLER",
    "AAD_SOURCE_CONTEXT",
    "AAD_SOURCE_RECORD",
    "AAD_SOURCE_LEGACY_DEFAULT",
    "REASON_OK",
    "REASON_MALFORMED",
    "REASON_UNSUPPORTED_TYPE",
    "REASON_KEY_NOT_FOUND",
    "REASON_MISSING_ALGORITHM",
    "REASON_ALGORITHM_BINDING_MISMATCH",
    "REASON_KEY_USAGE_NOT_DECLARED",
    "REASON_KEY_USAGE_NOT_PERMITTED",
    "REASON_SIGNATURE_INVALID",
    "REASON_VERIFICATION_ERROR",
    "REASON_AAD_PROVENANCE_LEGACY",
    "REASON_LEGACY_ROUTED_READONLY",
    "REASON_PUBLISH_KEY_INVALID",
    "REASON_PUBLISH_KEY_USAGE_NOT_DECLARED",
    "REASON_PUBLISH_SIGN_USAGE_NOT_PERMITTED",
    "REASON_PUBLISH_ALGORITHM_REQUIRED",
    "REASON_PAYLOAD_BYTES_REQUIRED",
    "sha256_hex",
    "key_fingerprint",
    "AadProvenance",
    "KeyUsageProfile",
    "profile_key_usage",
    "TriageDecision",
    "IntakePolicy",
    "KeyDirectoryEntry",
    "IntakeKeyDirectory",
    "PublishContractError",
    "PublishedEnvelope",
    "StandardPublisher",
    "TriageEngine",
    "IntakeRepository",
    "triage_record",
    "historical_verify",
    "STRATEGY_GUIDE",
]
