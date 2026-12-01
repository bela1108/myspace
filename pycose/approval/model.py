"""Domain model for offline COSE approval responsibility verification.

The model keeps three questions strictly separated:

1. *Cryptographic validity* - does the COSE signature verify with the
   registered public key over the exact payload bytes it is bound to?
2. *Version binding* - is that payload the current revision of the approval
   package, or an archived predecessor recorded in the ledger?
3. *Role authority* - does the signer hold an unambiguous, active grant for
   the role slot required by the current revision's approval policy?

A signature can pass step 1 while failing step 2 or 3; only a signature that
passes all three is counted toward the current approval.
"""

from __future__ import annotations

import dataclasses
import enum
from typing import Any, Optional


ENGINE_NAME = "pycose-approval-audit"
ENGINE_VERSION = "0.1.0"


class Verdict(str, enum.Enum):
    """Per-signature responsibility verdict codes."""

    COUNTED = "counted_current_approval"
    """Crypto-valid over the current payload, role unambiguous and required."""

    CRYPTO_INVALID = "crypto_invalid"
    """COSE verification failed against every payload on record."""

    CRYPTO_ERROR = "crypto_error"
    """The COSE structure/key/algorithm could not be processed."""

    SUPERSEDED_PAYLOAD = "payload_superseded"
    """Valid only against an archived older revision; it never covers rev."""

    UNKNOWN_KEY = "unknown_key"
    """The signer KID has no registered verification key."""

    ROLE_NOT_GRANTED = "role_not_granted"
    """Key verifies but no active grant matches the required role slot."""

    GRANT_INACTIVE = "grant_inactive"
    """The matching grant is revoked/superseded/out of revision scope."""

    DUPLICATE_ROLE = "duplicate_role_conflict"
    """Multiple active credentials hold the same role slot; fail-closed."""


class RoleStatus(str, enum.Enum):
    UNAMBIGUOUS = "unambiguous"
    DUPLICATE_CONFLICT = "duplicate_conflict"
    NO_ACTIVE_GRANT = "no_active_grant"
    INACTIVE_GRANT = "inactive_grant"
    UNKNOWN_IDENTITY = "unknown_identity"


class SlotResolution(str, enum.Enum):
    SINGLE = "single_assignee"
    DUPLICATE_CONFLICT = "duplicate_role_conflict"
    NONE = "no_active_assignee"


def to_jsonable(value: Any) -> Any:
    """Convert dataclasses/enums/bytes into JSON-serialisable plain data."""
    if isinstance(value, enum.Enum):
        return value.value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: to_jsonable(getattr(value, field.name))
                for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


@dataclasses.dataclass
class SignatureFinding:
    """The audit result for one COSE signer entry (current or archived)."""

    finding_id: str
    source: str
    signer_index: Optional[int]
    signature_ref: str
    signature_hex: str
    kid_hex: Optional[str]
    principal_id: Optional[str]
    team: Optional[str]
    role: Optional[str]

    crypto_valid_current: Optional[bool] = None
    crypto_error: Optional[str] = None
    current_payload_digest: Optional[str] = None

    bound_revision: Optional[int] = None
    bound_payload_digest: Optional[str] = None
    crypto_valid_archived: Optional[bool] = None
    archived_artifact: Optional[str] = None

    receipt_ids: list[str] = dataclasses.field(default_factory=list)
    receipts_valid: Optional[bool] = None

    grant_ids: list[str] = dataclasses.field(default_factory=list)
    role_status: str = RoleStatus.UNKNOWN_IDENTITY.value
    duplicate_role: bool = False
    conflicting_grant_ids: list[str] = dataclasses.field(default_factory=list)

    verdict: str = Verdict.CRYPTO_ERROR.value
    counts_toward_current: bool = False
    reasons: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class ReceiptCheck:
    """Verification result for an old-document receipt (旧件回单)."""

    receipt_id: str
    kind: str
    package_id: str
    revision: int
    payload_digest: str
    signature_ref: str
    signer_kid_hex: Optional[str]
    custodian_kid_hex: Optional[str]
    cose_artifact: Optional[str]
    cose_signature_valid: bool
    claims_consistent: bool
    ledger_linked: bool
    valid: bool
    detail: str = ""


@dataclasses.dataclass
class SlotDecision:
    """Approval decision for one required team/role slot."""

    team: str
    role: str
    quorum: int
    satisfied: bool
    resolution: str
    counted_finding_ids: list[str] = dataclasses.field(default_factory=list)
    candidate_finding_ids: list[str] = dataclasses.field(default_factory=list)
    active_grant_ids: list[str] = dataclasses.field(default_factory=list)
    duplicate_grant_ids: list[str] = dataclasses.field(default_factory=list)
    resolved_kid_hex: Optional[str] = None
    reasons: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class HistoricalRevision:
    """Reconstructed responsibility record for an archived revision."""

    package_id: str
    revision: int
    payload_digest: str
    artifact: str
    signers: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    receipt_ids: list[str] = dataclasses.field(default_factory=list)
    ledger_seq: Optional[int] = None


@dataclasses.dataclass
class LedgerIntegrity:
    ok: bool
    event_count: int
    broken_seq: Optional[int] = None
    error: Optional[str] = None


@dataclasses.dataclass
class ApprovalDecision:
    approved: bool
    required_slots: int
    satisfied_slots: int
    teams_represented: list[str] = dataclasses.field(default_factory=list)
    counted_signature_refs: list[str] = dataclasses.field(default_factory=list)
    reasons: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class AuditReport:
    package_id: str
    current_revision: int
    policy_roster_version: str
    generated_at: str
    current_package_artifact: Optional[str]
    current_payload_digest: str
    expected_payload_digest: Optional[str]
    payload_digest_matches_expected: Optional[bool]
    ledger_integrity: LedgerIntegrity
    findings: list[SignatureFinding]
    receipt_checks: list[ReceiptCheck]
    slot_decisions: list[SlotDecision]
    history: list[HistoricalRevision]
    decision: ApprovalDecision
    summary: dict[str, Any] = dataclasses.field(default_factory=dict)
    engine: str = ENGINE_NAME
    engine_version: str = ENGINE_VERSION

    def to_dict(self) -> dict[str, Any]:
        return to_jsonable(self)

    def to_json(self, indent: int = 2) -> str:
        import json

        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
