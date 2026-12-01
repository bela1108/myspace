"""Role roster and versioned approval policy.

A *role* is not a string carried inside a COSE signature: COSE only carries
the key id (KID).  Responsibility is established by resolving the KID through
the offline roster to a principal, team and grant that is active for the
specific package revision and the roster version governing it.

The roster explicitly models the "duplicate role" failure mode: the same
``(team, role, package)`` slot may carry several active grants to different
credentials.  Under the default ``fail_closed`` policy such a slot cannot be
unambiguously attributed, so cryptographically valid signatures from those
credentials do **not** count toward the approval.
"""

from __future__ import annotations

import dataclasses
from typing import Optional, Union

from .canonical import kid_from_hex
from .model import RoleStatus, SlotResolution

WILDCARD_REVISIONS = "*"


@dataclasses.dataclass(frozen=True)
class Identity:
    principal_id: str
    team: str
    display_name: str
    kid_hex: str

    @property
    def kid(self) -> bytes:
        return kid_from_hex(self.kid_hex) or b""


@dataclasses.dataclass
class RoleGrant:
    grant_id: str
    kid_hex: str
    principal_id: str
    team: str
    role: str
    roster_version: str
    scope_package: str = "*"
    status: str = "active"  # active | superseded | revoked
    covers_revisions: list[Union[int, str]] = dataclasses.field(default_factory=lambda: ["*"])
    superseded_by: Optional[str] = None
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    note: str = ""

    def covers_revision(self, package_id: str, revision: int) -> bool:
        if self.scope_package not in ("*", package_id):
            return False
        if WILDCARD_REVISIONS in self.covers_revisions:
            return True
        return revision in [r for r in self.covers_revisions if isinstance(r, int)]

    def is_active(self) -> bool:
        return self.status == "active"


@dataclasses.dataclass(frozen=True)
class RoleSlot:
    team: str
    role: str
    quorum: int = 1

    @property
    def key(self) -> tuple[str, str]:
        return (self.team, self.role)


@dataclasses.dataclass(frozen=True)
class ApprovalPolicy:
    package_id: str
    revision: int
    roster_version: str
    slots: list[RoleSlot]
    duplicate_policy: str = "fail_closed"  # fail_closed | allow_all
    expected_payload_digest: Optional[str] = None


@dataclasses.dataclass
class SlotRosterResolution:
    slot: RoleSlot
    matching_grants: list[RoleGrant]
    active_grants: list[RoleGrant]
    distinct_active_kids: list[str]
    duplicate: bool
    resolution: str
    resolved_grant: Optional[RoleGrant] = None
    reason: str = ""


class Roster:
    """A versioned snapshot of identities and role grants."""

    def __init__(self, version: str,
                 identities: Optional[list[Identity]] = None,
                 grants: Optional[list[RoleGrant]] = None):
        self.version = version
        self.identities: dict[str, Identity] = {}
        for identity in identities or []:
            self.add_identity(identity)
        self.grants: list[RoleGrant] = list(grants or [])

    def add_identity(self, identity: Identity) -> None:
        self.identities[identity.kid_hex] = identity

    def add_grant(self, grant: RoleGrant) -> None:
        self.grants.append(grant)

    def identity_for_kid(self, kid: Optional[bytes]) -> Optional[Identity]:
        if kid is None:
            return None
        return self.identities.get(kid.hex())

    def grants_for_kid(self, kid_hex: str) -> list[RoleGrant]:
        return [grant for grant in self.grants if grant.kid_hex == kid_hex]

    def grants_for_slot(self, slot: RoleSlot, package_id: str,
                        revision: int) -> list[RoleGrant]:
        return [
            grant for grant in self.grants
            if grant.team == slot.team
            and grant.role == slot.role
            and grant.covers_revision(package_id, revision)
        ]

    def resolve_slot(self, slot: RoleSlot, policy: ApprovalPolicy) -> SlotRosterResolution:
        matching = self.grants_for_slot(slot, policy.package_id, policy.revision)
        active = [grant for grant in matching if grant.is_active()]
        kids = sorted({grant.kid_hex for grant in active})
        duplicate = len(kids) > 1

        if not active:
            return SlotRosterResolution(
                slot=slot, matching_grants=matching, active_grants=[],
                distinct_active_kids=[], duplicate=False,
                resolution=SlotResolution.NONE.value,
                reason="No active grant covers this slot/revision",
            )

        if duplicate and policy.duplicate_policy == "fail_closed":
            return SlotRosterResolution(
                slot=slot, matching_grants=matching, active_grants=active,
                distinct_active_kids=kids, duplicate=True,
                resolution=SlotResolution.DUPLICATE_CONFLICT.value,
                reason=("Multiple active credentials hold the same role slot; "
                        "attribution is ambiguous and the slot fails closed"),
            )

        if duplicate and policy.duplicate_policy == "allow_all":
            return SlotRosterResolution(
                slot=slot, matching_grants=matching, active_grants=active,
                distinct_active_kids=kids, duplicate=True,
                resolution=SlotResolution.SINGLE.value,
                resolved_grant=active[0],
                reason="duplicate_policy=allow_all: first active grant accepted",
            )

        return SlotRosterResolution(
            slot=slot, matching_grants=matching, active_grants=active,
            distinct_active_kids=kids, duplicate=False,
            resolution=SlotResolution.SINGLE.value,
            resolved_grant=active[0],
            reason="Exactly one active credential holds the slot",
        )

    def role_status_for_kid(self, kid_hex: str, slot: RoleSlot,
                            policy: ApprovalPolicy) -> tuple[str, list[RoleGrant], list[RoleGrant]]:
        """Return (status, applicable grants for kid, conflicting grants)."""
        resolution = self.resolve_slot(slot, policy)

        slot_grants = [g for g in self.grants
                       if g.team == slot.team and g.role == slot.role]
        kid_slot_grants = [g for g in slot_grants if g.kid_hex == kid_hex]
        applicable = [g for g in kid_slot_grants
                      if g.covers_revision(policy.package_id, policy.revision)]
        active_applicable = [g for g in applicable if g.is_active()]

        if resolution.resolution == SlotResolution.DUPLICATE_CONFLICT.value:
            conflicting = [g for g in resolution.active_grants if g.kid_hex != kid_hex]
            if active_applicable:
                return (RoleStatus.DUPLICATE_CONFLICT.value, applicable,
                        conflicting)
            if kid_slot_grants:
                return (RoleStatus.INACTIVE_GRANT.value, kid_slot_grants,
                        conflicting)
            return RoleStatus.NO_ACTIVE_GRANT.value, [], conflicting

        if not kid_slot_grants:
            identity = self.identities.get(kid_hex)
            if identity is None:
                return RoleStatus.UNKNOWN_IDENTITY.value, [], []
            return RoleStatus.NO_ACTIVE_GRANT.value, [], []

        if not active_applicable:
            return RoleStatus.INACTIVE_GRANT.value, kid_slot_grants, []

        if resolution.resolution == SlotResolution.SINGLE.value and \
                resolution.resolved_grant is not None and \
                resolution.resolved_grant.kid_hex == kid_hex:

            return RoleStatus.UNAMBIGUOUS.value, active_applicable, []

        return RoleStatus.NO_ACTIVE_GRANT.value, applicable, []

    def to_dict(self) -> dict:
        import dataclasses as dc

        return {
            "version": self.version,
            "identities": [dc.asdict(identity) for identity in self.identities.values()],
            "grants": [dc.asdict(grant) for grant in self.grants],
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "Roster":
        identities = [Identity(**item) for item in raw.get("identities", [])]
        grants = [RoleGrant(**item) for item in raw.get("grants", [])]
        return cls(version=str(raw.get("version", "unknown")),
                   identities=identities, grants=grants)
