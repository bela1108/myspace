"""Offline responsibility verification for device maintenance/observation COSE claims."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import defaultdict
from collections.abc import Iterable as IterableABC
from collections.abc import Mapping as MappingABC
from collections.abc import Sequence as SequenceABC
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import cbor2

from pycose.exceptions import CoseException
from pycose.headers import KID
from pycose.keys import CoseKey
from pycose.messages.signmessage import SignMessage

SCHEMA_VERSION = "pycose-device-claims/1"

MAINTENANCE = "maintenance"
OBSERVATION = "observation"
ROLES = (OBSERVATION, MAINTENANCE)

PURPOSE_ALIASES = frozenset({
    "claim_purpose", "claim-purpose", "device_claim_purpose", "device-claim-purpose",
    "device_purpose", "device-purpose", "purpose", "claim_role", "claim-role",
    "declaration_purpose",
})

DEVICE_ALIASES = frozenset({
    "device_id", "device-id", "device_no", "device-no", "device_number",
    "device-number", "device", "device_serial", "device-serial", "serial_number",
})

ROUTE_HINT_ALIASES = frozenset({
    "route_hint", "route-hint", "routing_hint", "routing-hint", "route",
    "router_hint", "router-hint", "forward_hint",
})

SIGNER_ID_ALIASES = frozenset({
    "signer_id", "signer-id", "signer_identity", "signer-identity", "claimer_id",
    "claimer-id", "claimant_id", "subject", "principal_id",
})

_ROLE_ALIASES = {
    "maintenance": MAINTENANCE, "maint": MAINTENANCE, "maintain": MAINTENANCE,
    "maintenance_claim": MAINTENANCE, "maintenance_package": MAINTENANCE,
    "maintenance_declaration": MAINTENANCE, "repair": MAINTENANCE,
    "repair_package": MAINTENANCE, "repair_claim": MAINTENANCE, "service": MAINTENANCE,
    "observation": OBSERVATION, "observations": OBSERVATION, "observe": OBSERVATION,
    "observation_claim": OBSERVATION, "observation_package": OBSERVATION,
    "observation_declaration": OBSERVATION, "obs": OBSERVATION,
    "monitoring": OBSERVATION, "telemetry": OBSERVATION,
}


class DeviceClaimError(CoseException):
    """Base class for device claim policy and routing errors."""


class DeviceClaimPolicyError(DeviceClaimError):
    """The local signer policy is incomplete or inconsistent."""


class MaintenanceAuthorizationError(DeviceClaimError):
    """A maintenance action was requested without a valid maintenance claim."""


MaintenanceNotAuthorized = MaintenanceAuthorizationError


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()
    if isinstance(value, str):
        return value
    return str(value)


def _json_default(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    return str(value)


def normalize_role(value: Any) -> Optional[str]:
    """Normalize a purpose or route value to maintenance or observation."""
    text = _as_text(value)
    if not text:
        return None
    compact = text.strip().lower().replace("-", "_").replace(" ", "_")
    if compact in _ROLE_ALIASES:
        return _ROLE_ALIASES[compact]
    if "维护" in text or "维修" in text:
        return MAINTENANCE
    if "观察" in text or "观测" in text:
        return OBSERVATION
    return None

def _header_name(key: Any) -> str:
    if isinstance(key, str):
        return key.strip().lower().replace("-", "_").replace(" ", "_")
    fullname = getattr(key, "fullname", None)
    if isinstance(fullname, str):
        return fullname.strip().lower().replace("-", "_").replace(" ", "_")
    identifier = getattr(key, "identifier", None)
    if identifier is not None:
        return f"cose_{identifier}"
    return str(key).strip().lower()


def _find_header(headers: Optional[MappingABC[Any, Any]], aliases: frozenset) -> Tuple[Any, Optional[str]]:
    if not headers:
        return None, None
    for key, value in headers.items():
        name = _header_name(key)
        if name in aliases:
            return value, name
    return None, None


def _find_mapping_value(mapping: MappingABC[Any, Any], aliases: frozenset) -> Tuple[Any, Optional[str]]:
    for key, value in mapping.items():
        if isinstance(key, bytes):
            name = key.decode("utf-8", errors="ignore")
        elif isinstance(key, str):
            name = key
        else:
            name = str(key)
        name = name.strip().lower().replace("-", "_").replace(" ", "_")
        if name in aliases:
            return value, name
    return None, None


def _signer_kid(signer: Any) -> bytes:
    try:
        kid = signer.get_attr(KID)
    except CoseException:
        kid = None
    if isinstance(kid, bytes) and kid:
        return kid
    for headers in (getattr(signer, "phdr", {}), getattr(signer, "uhdr", {})):
        value, _ = _find_header(headers, frozenset({"kid"}))
        if isinstance(value, bytes) and value:
            return value
        if isinstance(value, str) and value:
            return value.encode("utf-8")
    return b""


@dataclass(frozen=True)
class PayloadFacts:
    """Facts extracted from the signed COSE payload."""

    sha256: str
    value: Any = None
    device_id: Optional[str] = None
    purpose: Optional[str] = None

    @classmethod
    def from_payload(cls, payload: Optional[bytes]) -> "PayloadFacts":
        if payload is None:
            return cls(sha256="")
        digest = hashlib.sha256(payload).hexdigest()
        value: Any = None
        try:
            value = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            try:
                value = cbor2.loads(payload)
            except Exception:
                value = None
        device_id = None
        purpose = None
        if isinstance(value, MappingABC):
            device_value, _ = _find_mapping_value(value, DEVICE_ALIASES)
            device_id = _as_text(device_value)
            purpose_value, _ = _find_mapping_value(value, PURPOSE_ALIASES)
            purpose = normalize_role(purpose_value)
        return cls(sha256=digest, value=value, device_id=device_id, purpose=purpose)

@dataclass(frozen=True)
class SignerPolicy:
    """Local trust policy for one COSE signer key."""

    key: CoseKey
    allowed_purposes: frozenset = field(default_factory=lambda: frozenset(ROLES))
    device_ids: Optional[frozenset] = None
    principal_id: Optional[str] = None
    label: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.key, CoseKey):
            raise DeviceClaimPolicyError("SignerPolicy.key must be a pycose CoseKey")
        purposes = frozenset(
            normalize_role(purpose) or str(purpose).strip().lower()
            for purpose in self.allowed_purposes
        )
        object.__setattr__(self, "allowed_purposes", purposes)
        if self.device_ids is not None:
            object.__setattr__(
                self, "device_ids", frozenset(str(device_id) for device_id in self.device_ids)
            )

    @property
    def kid(self) -> bytes:
        return self.key.kid or b""

    def permits(self, role: Optional[str], device_id: Optional[str] = None) -> bool:
        if role not in self.allowed_purposes:
            return False
        if self.device_ids is not None and device_id is not None:
            if device_id not in self.device_ids:
                return False
        return True


class DeviceClaimPolicy:
    """Local KID-to-policy registry used while verifying received messages."""

    def __init__(
        self,
        policies: Optional[IterableABC[SignerPolicy]] = None,
        *,
        by_kid: Optional[MappingABC[bytes, SignerPolicy]] = None,
    ) -> None:
        self._by_kid: Dict[bytes, SignerPolicy] = {}
        for kid, policy in (by_kid or {}).items():
            if not isinstance(policy, SignerPolicy):
                raise DeviceClaimPolicyError("by_kid values must be SignerPolicy objects")
            self.add(policy, registry_kid=kid)
        for policy in policies or []:
            self.add(policy)

    def add(self, policy: SignerPolicy, *, registry_kid: Optional[bytes] = None) -> None:
        kid = registry_kid or policy.kid
        if not kid:
            raise DeviceClaimPolicyError("A signer policy requires a COSE KID or registry key")
        self._by_kid[kid] = policy

    def resolve(self, signer: Any) -> Tuple[Optional[SignerPolicy], bytes]:
        kid = _signer_kid(signer)
        policy = self._by_kid.get(kid) if kid else None
        if policy is None and not kid and len(self._by_kid) == 1:
            policy = next(iter(self._by_kid.values()))
            kid = policy.kid
        if policy is None and getattr(signer, "key", None) is not None:
            key_kid = getattr(signer.key, "kid", b"") or b""
            policy = self._by_kid.get(key_kid)
            if policy is not None and not kid:
                kid = key_kid
        return policy, kid

    def __len__(self) -> int:
        return len(self._by_kid)


def _coerce_policy(policy: Any) -> DeviceClaimPolicy:
    if isinstance(policy, DeviceClaimPolicy):
        return policy
    if isinstance(policy, SignerPolicy):
        return DeviceClaimPolicy([policy])
    if isinstance(policy, MappingABC):
        return DeviceClaimPolicy(by_kid=policy)
    if isinstance(policy, IterableABC):
        return DeviceClaimPolicy(list(policy))
    raise TypeError("policy must be a DeviceClaimPolicy, SignerPolicy, mapping, or iterable")

@dataclass
class SignerResponsibility:
    """One independently verified signer and the responsibility assigned to it."""

    index: int
    signer_ref: str
    kid: Optional[str]
    principal_id: Optional[str]
    signer_id: Optional[str]
    purpose_value: Optional[str]
    assigned_role: Optional[str]
    purpose_source: str
    purpose_protected: bool
    device_id: Optional[str]
    device_source: str
    route_hint: Optional[str]
    hint_route: Optional[str]
    route_hint_source: str
    signature_valid: bool
    policy_matched: bool
    policy_allowed: bool
    authorized: bool
    route: Optional[str]
    responsibility: str
    reason_codes: List[str] = field(default_factory=list)
    error: Optional[str] = None
    external_aad_sha256: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceClaimReport:
    """Per-signer verification, policy decision, and routing evidence."""

    message_sha256: str
    signers: List[SignerResponsibility]
    common_device_id: Optional[str]
    device_conflicts: List[str]
    outer_route_hint: Optional[str]
    schema: str = SCHEMA_VERSION
    payload_sha256: Optional[str] = None
    payload_value: Any = None
    payload_facts: Optional[PayloadFacts] = None

    @property
    def accepted_signers(self) -> List[SignerResponsibility]:
        return [signer for signer in self.signers if signer.authorized]

    @property
    def maintenance_signers(self) -> List[SignerResponsibility]:
        return [
            signer for signer in self.signers
            if signer.authorized and signer.assigned_role == MAINTENANCE
        ]

    @property
    def observation_signers(self) -> List[SignerResponsibility]:
        return [
            signer for signer in self.signers
            if signer.authorized and signer.assigned_role == OBSERVATION
        ]

    @property
    def maintenance_authorized(self) -> bool:
        return bool(self.maintenance_signers)

    @property
    def observation_authorized(self) -> bool:
        return bool(self.observation_signers)

    def responsibility_matrix(self) -> List[Dict[str, Any]]:
        return [
            {
                "signer_ref": signer.signer_ref,
                "kid": signer.kid,
                "principal_id": signer.principal_id,
                "signer_id": signer.signer_id,
                "protected_purpose": signer.purpose_value if signer.purpose_protected else None,
                "assigned_role": signer.assigned_role,
                "responsibility": signer.responsibility,
                "device_id": signer.device_id,
                "signature_valid": signer.signature_valid,
                "policy_matched": signer.policy_matched,
                "policy_allowed": signer.policy_allowed,
                "authorized": signer.authorized,
                "route": signer.route,
                "reason_codes": list(signer.reason_codes),
            }
            for signer in self.signers
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "message_sha256": self.message_sha256,
            "common_device_id": self.common_device_id,
            "device_conflicts": list(self.device_conflicts),
            "outer_route_hint": self.outer_route_hint,
            "payload_sha256": self.payload_sha256,
            "counts": {
                "signers": len(self.signers),
                "authorized": len(self.accepted_signers),
                "maintenance": len(self.maintenance_signers),
                "observation": len(self.observation_signers),
                "quarantined": sum(signer.route == "quarantine" for signer in self.signers),
            },
            "responsibility_matrix": self.responsibility_matrix(),
            "signers": [signer.to_dict() for signer in self.signers],
        }

def _message_fingerprint(message: SignMessage, raw_message: Optional[bytes]) -> str:
    if raw_message is not None:
        return hashlib.sha256(raw_message).hexdigest()
    digest = hashlib.sha256()
    digest.update(message.phdr_encoded or b"")
    digest.update(b"\x00")
    digest.update(message.payload or b"")
    for signer in message.signers:
        digest.update(signer.phdr_encoded or b"")
        digest.update(b"\x01")
        digest.update(signer.signature or b"")
    return digest.hexdigest()


def _resolve_aad(
    index: int,
    kid: bytes,
    signer: Any,
    external_aad: Optional[bytes],
    aad_by_signer: Any,
) -> bytes:
    if aad_by_signer is not None:
        if isinstance(aad_by_signer, MappingABC):
            if index in aad_by_signer:
                return bytes(aad_by_signer[index])
            if kid and kid in aad_by_signer:
                return bytes(aad_by_signer[kid])
            if kid:
                kid_hex = kid.hex()
                if kid_hex in aad_by_signer:
                    return bytes(aad_by_signer[kid_hex])
                kid_text = _as_text(kid)
                if kid_text is not None and kid_text in aad_by_signer:
                    return bytes(aad_by_signer[kid_text])
        elif isinstance(aad_by_signer, SequenceABC) and not isinstance(
            aad_by_signer, (bytes, bytearray, str)
        ):
            if index < len(aad_by_signer):
                return bytes(aad_by_signer[index])
    if external_aad is not None:
        return bytes(external_aad)
    return bytes(getattr(signer, "external_aad", b"") or b"")

def verify_device_message(
    message: Union[bytes, bytearray, SignMessage],
    policy: Any,
    *,
    external_aad: Optional[bytes] = None,
    aad_by_signer: Any = None,
    expected_device_id: Optional[str] = None,
    raw_message: Optional[bytes] = None,
) -> DeviceClaimReport:
    """Verify all signers and apply the local device claim policy."""
    if isinstance(message, (bytes, bytearray)):
        raw = bytes(message)
        decoded = SignMessage.decode(raw)
    elif isinstance(message, SignMessage):
        decoded = message
        raw = raw_message
    else:
        raise TypeError("message must be COSE_Sign bytes or a SignMessage instance")

    registry = _coerce_policy(policy)
    payload_facts = PayloadFacts.from_payload(decoded.payload)
    message_sha256 = _message_fingerprint(decoded, raw)

    outer_hint_raw, outer_hint_key = _find_header(decoded.uhdr, ROUTE_HINT_ALIASES)
    outer_route_hint = _as_text(outer_hint_raw)
    outer_hint_route = normalize_role(outer_hint_raw)

    responsibilities: List[SignerResponsibility] = []
    for index, signer in enumerate(decoded.signers):
        reason_codes: List[str] = []

        purpose_raw, purpose_key = _find_header(signer.phdr, PURPOSE_ALIASES)
        purpose_source = f"signer-protected-header:{purpose_key}" if purpose_raw is not None else ""
        purpose_protected = purpose_raw is not None

        if purpose_raw is None:
            purpose_raw, purpose_key = _find_header(decoded.phdr, PURPOSE_ALIASES)
            if purpose_raw is not None:
                purpose_source = f"message-protected-header:{purpose_key}"
                purpose_protected = True

        if purpose_raw is None and payload_facts.purpose is not None:
            purpose_raw = payload_facts.purpose
            purpose_source = "signed-payload"

        purpose_value = _as_text(purpose_raw)
        canonical_role = normalize_role(purpose_raw)
        purpose_valid = purpose_protected and canonical_role in ROLES
        reason_codes.append(
            "PROTECTED_PURPOSE_VALID" if purpose_valid else "PROTECTED_PURPOSE_MISSING_OR_INVALID"
        )

        device_raw, device_key = _find_header(signer.phdr, DEVICE_ALIASES)
        device_source = f"signer-protected-header:{device_key}" if device_raw is not None else ""
        protected_device_text = _as_text(device_raw)

        if device_raw is None:
            device_raw, device_key = _find_header(decoded.phdr, DEVICE_ALIASES)
            if device_raw is not None:
                device_source = f"message-protected-header:{device_key}"
                protected_device_text = _as_text(device_raw)

        if device_raw is None and payload_facts.device_id is not None:
            device_raw = payload_facts.device_id
            device_source = "signed-payload"

        device_id = _as_text(device_raw)
        if protected_device_text and payload_facts.device_id and (
            protected_device_text != payload_facts.device_id
        ):
            reason_codes.append("DEVICE_EVIDENCE_CONFLICT")
        reason_codes.append("DEVICE_ID_PRESENT" if device_id else "DEVICE_ID_MISSING")

        signer_id_raw, _ = _find_header(signer.phdr, SIGNER_ID_ALIASES)
        if signer_id_raw is None:
            signer_id_raw, _ = _find_header(signer.uhdr, SIGNER_ID_ALIASES)
        if signer_id_raw is None:
            signer_id_raw, _ = _find_header(decoded.phdr, SIGNER_ID_ALIASES)
        if signer_id_raw is None:
            signer_id_raw, _ = _find_header(decoded.uhdr, SIGNER_ID_ALIASES)
        signer_id = _as_text(signer_id_raw)

        hint_raw, hint_key = _find_header(signer.uhdr, ROUTE_HINT_ALIASES)
        hint_source = f"signer-unprotected-header:{hint_key}" if hint_raw is not None else ""
        if hint_raw is None and outer_hint_raw is not None:
            hint_raw = outer_hint_raw
            hint_route = outer_hint_route
            hint_source = f"message-unprotected-header:{outer_hint_key}"
        else:
            hint_route = normalize_role(hint_raw)

        route_hint = _as_text(hint_raw)
        if route_hint is not None and hint_route is None:
            reason_codes.append("ROUTE_HINT_UNKNOWN")
        if hint_route is not None and canonical_role in ROLES and hint_route != canonical_role:
            reason_codes.append("ROUTE_HINT_MISMATCH")

        policy, kid_bytes = registry.resolve(signer)
        kid_text = _as_text(kid_bytes) if kid_bytes else None
        kid_hex = kid_bytes.hex() if kid_bytes else None
        principal_id = policy.principal_id if policy is not None else kid_text

        aad = _resolve_aad(index, kid_bytes, signer, external_aad, aad_by_signer)
        signer.external_aad = aad
        aad_digest = hashlib.sha256(aad).hexdigest()

        signature_valid = False
        verification_error: Optional[str] = None
        if policy is None:
            reason_codes.append("POLICY_KID_UNKNOWN")
            verification_error = "No trusted SignerPolicy matches the signer KID"
        else:
            reason_codes.append("POLICY_MATCHED")
            signer.key = policy.key
            try:
                signature_valid = bool(signer.verify_signature())
                if signature_valid:
                    reason_codes.append("SIGNATURE_VERIFIED")
                else:
                    reason_codes.append("SIGNATURE_INVALID")
                    verification_error = "COSE signature verification returned False"
            except Exception as exc:
                reason_codes.append("SIGNATURE_INVALID")
                verification_error = f"{type(exc).__name__}: {exc}"

        policy_matched = policy is not None
        device_scope_ok = True
        if policy is not None and policy.device_ids is not None and device_id is not None:
            if device_id not in policy.device_ids:
                device_scope_ok = False
                reason_codes.append("POLICY_DEVICE_SCOPE_DENIED")

        policy_allowed = bool(
            policy is not None
            and purpose_valid
            and policy.permits(canonical_role, device_id)
            and device_scope_ok
        )
        if policy is not None:
            reason_codes.append(
                "POLICY_PURPOSE_AUTHORIZED" if policy_allowed else "POLICY_PURPOSE_DENIED"
            )

        expected_device_ok = True
        if expected_device_id is not None and device_id != expected_device_id:
            expected_device_ok = False
            reason_codes.append("EXPECTED_DEVICE_MISMATCH")

        authorized = bool(
            signature_valid
            and policy_matched
            and purpose_valid
            and policy_allowed
            and bool(device_id)
            and device_scope_ok
            and expected_device_ok
        )

        signer_ref = f"signer[{index}]"
        if kid_hex:
            signer_ref += f"/kid:{kid_hex}"
        if signer_id:
            signer_ref += f"/id:{signer_id}"

        if authorized:
            assigned_role = canonical_role
            route = assigned_role
            responsibility = f"{assigned_role}-responsible-signer"
            reason_codes.append("RESPONSIBILITY_ASSIGNED")
        elif not policy_matched:
            assigned_role = canonical_role if purpose_valid else None
            route = "quarantine"
            responsibility = "unregistered-signer"
        elif not signature_valid:
            assigned_role = canonical_role if purpose_valid else None
            route = "quarantine"
            responsibility = "invalid-signature"
        elif not purpose_valid:
            assigned_role = None
            route = "quarantine"
            responsibility = "protected-purpose-unstated"
        elif not policy_allowed:
            assigned_role = canonical_role if purpose_valid else None
            route = "quarantine"
            responsibility = f"policy-rejected:{canonical_role or 'unknown-purpose'}"
        else:
            assigned_role = canonical_role if purpose_valid else None
            route = "quarantine"
            responsibility = "not-authorized"

        responsibilities.append(SignerResponsibility(
            index=index,
            signer_ref=signer_ref,
            kid=kid_hex,
            principal_id=principal_id,
            signer_id=signer_id,
            purpose_value=purpose_value,
            assigned_role=assigned_role,
            purpose_source=purpose_source or "none",
            purpose_protected=purpose_protected,
            device_id=device_id,
            device_source=device_source or "none",
            route_hint=route_hint,
            hint_route=hint_route,
            route_hint_source=hint_source or "none",
            signature_valid=signature_valid,
            policy_matched=policy_matched,
            policy_allowed=policy_allowed,
            authorized=authorized,
            route=route,
            responsibility=responsibility,
            reason_codes=reason_codes,
            error=verification_error,
            external_aad_sha256=aad_digest,
        ))

    device_ids = [item.device_id for item in responsibilities if item.device_id]
    common_device_id = (
        device_ids[0]
        if device_ids and all(device_id == device_ids[0] for device_id in device_ids)
        else None
    )
    device_conflicts = (
        sorted(set(device_ids) - {common_device_id})
        if common_device_id
        else sorted(set(device_ids))
    )

    return DeviceClaimReport(
        message_sha256=message_sha256,
        signers=responsibilities,
        common_device_id=common_device_id,
        device_conflicts=device_conflicts,
        outer_route_hint=outer_route_hint,
        payload_sha256=payload_facts.sha256 or None,
        payload_value=payload_facts.value,
        payload_facts=payload_facts,
    )


verify_device_claims = verify_device_message

@dataclass
class ClaimRecord:
    """A routed claim attributable to one signer."""

    record_id: str
    schema: str
    device_id: str
    role: str
    destination: str
    signer_index: int
    signer_ref: str
    kid: Optional[str]
    principal_id: Optional[str]
    signer_id: Optional[str]
    message_sha256: str
    payload_sha256: Optional[str]
    payload: Any = None
    route_hint: Optional[str] = None
    reason_codes: List[str] = field(default_factory=list)
    received_at: Optional[str] = None

    @classmethod
    def from_responsibility(
        cls,
        report: DeviceClaimReport,
        item: SignerResponsibility,
        received_at: Optional[str] = None,
    ) -> "ClaimRecord":
        identity_material = (
            f"{report.message_sha256}:{item.index}:{item.kid or ''}:"
            f"{item.assigned_role or item.responsibility}"
        )
        record_id = hashlib.sha256(identity_material.encode("utf-8")).hexdigest()[:16]
        if item.authorized and item.assigned_role == OBSERVATION:
            destination = OBSERVATION
            role = OBSERVATION
        elif item.authorized and item.assigned_role == MAINTENANCE:
            destination = MAINTENANCE
            role = MAINTENANCE
        else:
            destination = "quarantine"
            role = item.assigned_role or "unassigned"
        return cls(
            record_id=record_id,
            schema=SCHEMA_VERSION,
            device_id=item.device_id or "unknown-device",
            role=role,
            destination=destination,
            signer_index=item.index,
            signer_ref=item.signer_ref,
            kid=item.kid,
            principal_id=item.principal_id,
            signer_id=item.signer_id,
            message_sha256=report.message_sha256,
            payload_sha256=report.payload_sha256,
            payload=report.payload_value,
            route_hint=item.route_hint,
            reason_codes=list(item.reason_codes),
            received_at=received_at,
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ClaimDirectory:
    """In-memory observation/maintenance directories with optional JSON persistence."""

    def __init__(self, root: Optional[Union[str, Path]] = None) -> None:
        self.root = Path(root).expanduser() if root is not None else None
        self.observation: Dict[str, List[ClaimRecord]] = defaultdict(list)
        self.maintenance: Dict[str, List[ClaimRecord]] = defaultdict(list)
        self.quarantine: List[ClaimRecord] = []
        self._record_ids = set()
        if self.root is not None:
            for directory_name in (OBSERVATION, MAINTENANCE, "quarantine"):
                (self.root / directory_name).mkdir(parents=True, exist_ok=True)

    def add(self, record: ClaimRecord) -> bool:
        if record.record_id in self._record_ids:
            return False
        self._record_ids.add(record.record_id)
        if record.destination == OBSERVATION:
            self.observation[record.device_id].append(record)
        elif record.destination == MAINTENANCE:
            self.maintenance[record.device_id].append(record)
        else:
            self.quarantine.append(record)
        if self.root is not None:
            path = self.root / record.destination / f"{record.record_id}.json"
            path.write_text(
                json.dumps(
                    record.to_dict(),
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                    default=_json_default,
                )
                + "\n",
                encoding="utf-8",
            )
        return True

    def all_records(self) -> List[ClaimRecord]:
        records: List[ClaimRecord] = []
        for bucket in (self.observation, self.maintenance):
            for device_records in bucket.values():
                records.extend(device_records)
        records.extend(self.quarantine)
        return records

@dataclass
class MaintenanceAction:
    """A maintenance action released only after maintenance claim evidence exists."""

    action_id: str
    device_id: str
    action: str
    authorized_by: List[str]
    claim_record_ids: List[str]
    issued_at: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DeviceClaimService:
    """Route verified claims and gate maintenance action publication by device."""

    def __init__(
        self,
        policy: Any,
        directory: Optional[Union[ClaimDirectory, str, Path]] = None,
        *,
        clock: Optional[Any] = None,
    ) -> None:
        self.policy = _coerce_policy(policy)
        if isinstance(directory, ClaimDirectory):
            self.directory = directory
        else:
            self.directory = ClaimDirectory(directory)
        self.reports: List[DeviceClaimReport] = []
        self.actions: Dict[str, List[MaintenanceAction]] = defaultdict(list)
        self._action_ids = set()
        self._clock = clock or _utc_now

    def verify(self, message: Any, **kwargs: Any) -> DeviceClaimReport:
        return verify_device_message(message, self.policy, **kwargs)

    def ingest(self, message: Any, **kwargs: Any) -> DeviceClaimReport:
        """Verify a COSE message and route every signer's claim independently."""
        report = self.verify(message, **kwargs)
        self.reports.append(report)
        received_at = self._clock()
        for signer in report.signers:
            record = ClaimRecord.from_responsibility(report, signer, received_at)
            self.directory.add(record)
        return report

    def observation_records(self, device_id: str) -> List[ClaimRecord]:
        return list(self.directory.observation.get(device_id, []))

    def maintenance_claims(self, device_id: str) -> List[ClaimRecord]:
        return list(self.directory.maintenance.get(device_id, []))

    def has_maintenance_authorization(self, device_id: str) -> bool:
        return bool(self.directory.maintenance.get(device_id))

    def publish_maintenance_action(
        self,
        device_id: str,
        action: str,
        *,
        details: Optional[MappingABC[str, Any]] = None,
        issued_at: Optional[str] = None,
        action_id: Optional[str] = None,
    ) -> MaintenanceAction:
        """Publish a repair action only when a valid maintenance claim is stored."""
        claims = self.directory.maintenance.get(device_id, [])
        if not claims:
            raise MaintenanceAuthorizationError(
                f"No valid maintenance declaration is available for device {device_id!r}; "
                "observation claims do not authorize repair actions."
            )
        action_id = action_id or uuid.uuid4().hex
        if action_id in self._action_ids:
            raise DeviceClaimError(f"Duplicate maintenance action id: {action_id}")
        maintenance_action = MaintenanceAction(
            action_id=action_id,
            device_id=device_id,
            action=action,
            authorized_by=sorted({claim.signer_ref for claim in claims}),
            claim_record_ids=[claim.record_id for claim in claims],
            issued_at=issued_at or self._clock(),
            details=dict(details or {}),
        )
        self.actions[device_id].append(maintenance_action)
        self._action_ids.add(action_id)
        if self.directory.root is not None:
            action_log = self.directory.root / "maintenance-actions.jsonl"
            with action_log.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        maintenance_action.to_dict(),
                        ensure_ascii=False,
                        sort_keys=True,
                        default=_json_default,
                    )
                    + "\n"
                )
        return maintenance_action

    def maintenance_actions(self, device_id: str) -> List[MaintenanceAction]:
        return list(self.actions.get(device_id, []))

    def snapshot(self) -> Dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "observation_devices": {
                device_id: len(records) for device_id, records in self.directory.observation.items()
            },
            "maintenance_devices": {
                device_id: len(records) for device_id, records in self.directory.maintenance.items()
            },
            "quarantine_count": len(self.directory.quarantine),
            "actions": {
                device_id: [action.to_dict() for action in actions]
                for device_id, actions in self.actions.items()
            },
            "reports": len(self.reports),
        }
