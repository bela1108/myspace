# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Bind offline DNS UPDATE changes to sign-off and duty uniqueness records.

This module is a small workflow layer on top of dns.update and dns.zone.  It
does not send DNS messages.  An UpdateMessage is the exact offline
representation of a change, while zone transactions are used to preview and
commit that change.

Sign-off records bind approvals to a canonical fingerprint and to the
individual scope items covered by the approval.  An explicit alias directory
is required before two scheduling names are treated as the same person; name
strings alone are never merged.
"""

from __future__ import annotations

import enum
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdata
import dns.rrset
import dns.transaction
import dns.update
import dns.zone

__all__ = [
    "ApprovalPolicy",
    "ApprovalReport",
    "ApprovalStatus",
    "ChangeDraft",
    "ChangePlan",
    "ChangeSignoffError",
    "ComponentReconciliation",
    "IdentityConflictDetail",
    "IdentityDirectory",
    "Identity",
    "MergeReconciliation",
    "ReconciliationReport",
    "RoleApproval",
    "RoleResignation",
    "ScopeCoverage",
    "ScopeDiff",
    "ScopeItem",
    "Signoff",
    "SignoffLedger",
    "SignoffRole",
    "apply_update",
    "apply_update_to_transaction",
    "canonical_update_fingerprint",
    "diff_scopes",
    "evaluate_draft",
    "extract_scope",
    "merge_and_reconcile",
    "merge_updates",
    "normalize_identity_name",
    "preview_update",
    "record_signoff",
    "reconcile_revision",
    "scope_coverage",
    "zone_fingerprint",
]


class ChangeSignoffError(dns.exception.DNSException):
    """A sign-off, identity, or change-scope record is invalid."""


class IdentityConflict(ChangeSignoffError):
    """An alias is mapped to more than one canonical person."""


class ApprovalStatus(enum.Enum):
    """Workflow status for a change or reconciliation result."""

    APPROVED = "approved"
    PENDING = "pending"
    NEEDS_RESIGN = "needs_resign"


class SignoffRole:
    """Built-in responsibilities in a two-person DNS release workflow."""

    TECHNICAL_REVIEW = "technical_review"
    FIELD_APPROVAL = "field_approval"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_identity_name(name: str) -> str:
    """Normalize whitespace and case for an identity alias.

    This only performs deterministic text normalization.  It does not infer
    that two different display names refer to the same person.
    """

    return " ".join(name.casefold().split())


@dataclass(frozen=True, slots=True)
class Identity:
    """A canonical scheduling identity and its known aliases."""

    person_id: str
    display_name: str | None = None
    verified: bool = True
    aliases: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()


class IdentityDirectory:
    """Explicit alias-to-person registry used by the scheduling system."""

    def __init__(self) -> None:
        self._aliases: dict[str, str] = {}
        self._sources: dict[str, str] = {}
        self._people: dict[str, Identity] = {}

    def register_person(
        self,
        person_id: str,
        *,
        display_name: str | None = None,
        aliases: Iterable[str] = (),
        source: str = "schedule",
    ) -> Identity:
        """Register a person and optionally register their scheduling aliases."""

        if not person_id:
            raise ChangeSignoffError("person_id must not be empty")
        person = self._people.get(person_id)
        if person is None:
            person = Identity(
                person_id=person_id,
                display_name=display_name or person_id,
                verified=True,
                aliases=(),
                sources=(source,),
            )
            self._people[person_id] = person
        elif display_name is not None:
            person = replace(person, display_name=display_name)
            self._people[person_id] = person
        for alias in aliases:
            self.register_alias(alias, person_id, source=source)
        return self._people[person_id]

    def register_alias(
        self, alias: str, person_id: str, *, source: str = "schedule"
    ) -> None:
        """Map one scheduling alias to a canonical person.

        Raises IdentityConflict if the normalized alias is already mapped to a
        different person.
        """

        key = normalize_identity_name(alias)
        if not key:
            raise ChangeSignoffError("identity alias must not be empty")
        owner = self._aliases.get(key)
        if owner is not None and owner != person_id:
            raise IdentityConflict(
                f"alias {alias!r} is mapped to both {owner!r} and {person_id!r}"
            )
        self._aliases[key] = person_id
        self._sources[key] = source
        person = self._people.get(person_id)
        if person is None:
            self._people[person_id] = Identity(
                person_id=person_id,
                display_name=alias,
                verified=True,
                aliases=(alias,),
                sources=(source,),
            )
            return
        aliases = tuple(dict.fromkeys((*person.aliases, alias)))
        sources = tuple(dict.fromkeys((*person.sources, source)))
        self._people[person_id] = replace(
            person,
            display_name=person.display_name or alias,
            aliases=aliases,
            sources=sources,
        )

    def resolve(self, alias: str) -> Identity:
        """Resolve a scheduling name.

        Registered aliases return their canonical person.  Unregistered names
        return an unverified identity whose identifier is derived from the
        normalized alias; distinct unresolved names are not merged.
        """

        key = normalize_identity_name(alias)
        if not key:
            raise ChangeSignoffError("approver alias must not be empty")
        person_id = self._aliases.get(key)
        if person_id is not None:
            person = self._people[person_id]
            return replace(person, display_name=person.display_name or alias)
        return Identity(
            person_id=f"unverified:{key}",
            display_name=alias,
            verified=False,
            aliases=(alias,),
        )


@dataclass(frozen=True, slots=True)
class ScopeItem:
    """One canonical logical operation in an offline UPDATE."""

    owner: str
    rdclass: int
    rdtype: int
    covers: int
    operation: str
    deleting: int | None
    ttl: int
    records: tuple[str, ...]
    record_text: tuple[str, ...]

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "rdclass": self.rdclass,
            "rdtype": self.rdtype,
            "covers": self.covers,
            "operation": self.operation,
            "deleting": self.deleting,
            "ttl": self.ttl,
            "records": self.records,
        }

    @property
    def fingerprint(self) -> str:
        return _sha256_hex(_canonical_json(self.canonical_dict()))

    @property
    def item_id(self) -> str:
        return self.fingerprint[:16]

    @property
    def scope_key(self) -> str:
        deleting = "" if self.deleting is None else str(self.deleting)
        return "|".join(
            (
                self.owner,
                str(self.rdclass),
                str(self.rdtype),
                str(self.covers),
                self.operation,
                deleting,
            )
        )


@dataclass(frozen=True, slots=True)
class ScopeCoverage:
    """A scope item covered by a sign-off at the time of signing."""

    item_id: str
    scope_key: str
    fingerprint: str

    def to_dict(self) -> dict[str, str]:
        return {
            "item_id": self.item_id,
            "scope_key": self.scope_key,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, str]) -> ScopeCoverage:
        return cls(
            item_id=data["item_id"],
            scope_key=data["scope_key"],
            fingerprint=data["fingerprint"],
        )


def _absolute_owner(name: dns.name.Name, origin: dns.name.Name | None) -> dns.name.Name:
    if origin is None:
        return name
    if name.is_absolute():
        if not name.is_subdomain(origin):
            raise ChangeSignoffError(f"owner {name} is outside zone origin {origin}")
        return name
    return name.derelativize(origin)


def _rdata_wire_hex(
    rdata: dns.rdata.Rdata,
    origin: dns.name.Name | None = None,
    *,
    canonicalize: bool = True,
) -> str:
    wire = rdata.to_wire(origin=origin, canonicalize=canonicalize)
    if wire is None:
        raise ChangeSignoffError("rdata could not be rendered in wire format")
    return wire.hex()


def _rrset_canonical_dict(
    rrset: dns.rrset.RRset, origin: dns.name.Name | None
) -> dict[str, Any]:
    owner = _absolute_owner(rrset.name, origin).to_text()
    return {
        "owner": owner,
        "rdclass": int(rrset.rdclass),
        "rdtype": int(rrset.rdtype),
        "covers": int(rrset.covers),
        "deleting": None if rrset.deleting is None else int(rrset.deleting),
        "ttl": int(rrset.ttl),
        "records": sorted(_rdata_wire_hex(rdata, origin) for rdata in rrset),
    }


def extract_scope(update: dns.update.UpdateMessage) -> tuple[ScopeItem, ...]:
    """Extract canonical logical scope items from an UPDATE message."""

    groups: dict[tuple[Any, ...], dict[str, set[str]]] = {}
    order: list[tuple[Any, ...]] = []
    for rrset in update.update:
        owner = _absolute_owner(rrset.name, update.origin).to_text()
        if rrset.deleting == dns.rdataclass.ANY:
            if rrset.rdtype == dns.rdatatype.ANY:
                operation = "delete_name"
            else:
                operation = "delete_rrset"
        elif rrset.deleting == dns.rdataclass.NONE:
            operation = "delete_rdata"
        else:
            operation = "add_rrset"
        group_key = (
            owner,
            int(rrset.rdclass),
            int(rrset.rdtype),
            int(rrset.covers),
            operation,
            None if rrset.deleting is None else int(rrset.deleting),
            int(rrset.ttl),
        )
        group = groups.get(group_key)
        if group is None:
            group = {"records": set(), "record_text": set()}
            groups[group_key] = group
            order.append(group_key)
        for rdata in rrset:
            group["records"].add(_rdata_wire_hex(rdata, update.origin))
            group["record_text"].add(rdata.to_text())
    items: list[ScopeItem] = []
    for key in order:
        owner, rdclass, rdtype, covers, operation, deleting, ttl = key
        group = groups[key]
        items.append(
            ScopeItem(
                owner=owner,
                rdclass=rdclass,
                rdtype=rdtype,
                covers=covers,
                operation=operation,
                deleting=deleting,
                ttl=ttl,
                records=tuple(sorted(group["records"])),
                record_text=tuple(sorted(group["record_text"])),
            )
        )
    return tuple(items)


def canonical_update_fingerprint(update: dns.update.UpdateMessage) -> str:
    """Return a stable SHA-256 fingerprint of an offline UPDATE's content.

    Message id, TSIG, and the order in which equivalent RRsets were appended
    do not affect the fingerprint.  The update and prerequisite sections are
    both canonicalized.
    """

    scope = extract_scope(update)
    prerequisites = [
        _rrset_canonical_dict(rrset, update.origin) for rrset in update.prerequisite
    ]
    zone_name = None
    if update.zone:
        zone_name = update.zone[0].name.to_text()
    elif update.origin is not None:
        zone_name = update.origin.to_text()
    payload = {
        "zone": zone_name,
        "scope": [
            item.canonical_dict()
            for item in sorted(scope, key=lambda item: item.item_id)
        ],
        "prerequisites": sorted(prerequisites, key=_canonical_json),
    }
    return _sha256_hex(_canonical_json(payload))


def zone_fingerprint(zone: dns.zone.Zone) -> str:
    """Return a stable fingerprint of all rdatasets in a zone."""

    if zone.origin is None:
        raise ChangeSignoffError("zone must have an absolute origin")
    records: list[dict[str, Any]] = []
    for name, node in zone.nodes.items():
        owner_name = name
        if zone.relativize:
            owner_name = name.derelativize(zone.origin)
        owner = owner_name.to_text()
        for rdataset in node:
            records.append(
                {
                    "owner": owner,
                    "rdclass": int(rdataset.rdclass),
                    "rdtype": int(rdataset.rdtype),
                    "covers": int(rdataset.covers),
                    "ttl": int(rdataset.ttl),
                    "records": sorted(
                        _rdata_wire_hex(rdata, zone.origin) for rdata in rdataset
                    ),
                }
            )
    payload = sorted(records, key=_canonical_json)
    return _sha256_hex(_canonical_json(payload))


@dataclass(frozen=True, slots=True)
class ChangeDraft:
    """An offline UPDATE bound to a draft identifier and exact fingerprint."""

    draft_id: str
    update: dns.update.UpdateMessage
    base_zone: dns.zone.Zone | None = None
    description: str = ""
    created_at: str | None = None
    fingerprint: str = field(init=False)
    scope: tuple[ScopeItem, ...] = field(init=False)
    base_fingerprint: str | None = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.update, dns.update.UpdateMessage):
            raise TypeError("update must be a dns.update.UpdateMessage")
        object.__setattr__(
            self, "fingerprint", canonical_update_fingerprint(self.update)
        )
        object.__setattr__(self, "scope", extract_scope(self.update))
        object.__setattr__(
            self,
            "base_fingerprint",
            zone_fingerprint(self.base_zone) if self.base_zone is not None else None,
        )


@dataclass(frozen=True, slots=True)
class ChangePlan:
    """The result of applying an offline UPDATE to a transactional scratch zone."""

    update: dns.update.UpdateMessage
    before_fingerprint: str
    after_fingerprint: str
    result_zone: dns.zone.Zone
    scope: tuple[ScopeItem, ...]


def apply_update_to_transaction(
    txn: dns.transaction.Transaction, update: dns.update.UpdateMessage
) -> None:
    """Apply UPDATE-section operations to an open zone transaction.

    RFC 2136 deletion markers are translated into the corresponding
    Transaction delete calls.  Normal RRsets are added through the
    transaction's union semantics.
    """

    for rrset in update.update:
        if rrset.deleting == dns.rdataclass.ANY and rrset.rdtype == dns.rdatatype.ANY:
            txn.delete(rrset.name)
        elif rrset.deleting == dns.rdataclass.ANY:
            txn.delete(rrset.name, rrset.rdtype, rrset.covers)
        elif rrset.deleting == dns.rdataclass.NONE:
            txn.delete(rrset)
        else:
            txn.add(rrset)


def preview_update(zone: dns.zone.Zone, update: dns.update.UpdateMessage) -> ChangePlan:
    """Apply update to a copy-on-write scratch zone without committing zone."""

    if zone.origin is None:
        raise ChangeSignoffError("zone must have an absolute origin")
    before = zone_fingerprint(zone)
    scratch = dns.zone.Zone(zone.origin, zone.rdclass, zone.relativize)
    scratch.nodes.update(zone.nodes)
    with scratch.writer() as txn:
        apply_update_to_transaction(txn, update)
    after = zone_fingerprint(scratch)
    return ChangePlan(
        update=update,
        before_fingerprint=before,
        after_fingerprint=after,
        result_zone=scratch,
        scope=extract_scope(update),
    )


def apply_update(
    zone: dns.zone.Zone, update: dns.update.UpdateMessage
) -> dns.zone.Zone:
    """Apply and commit update to zone in one zone transaction."""

    with zone.writer() as txn:
        apply_update_to_transaction(txn, update)
    return zone


def merge_updates(
    updates: Sequence[dns.update.UpdateMessage],
    zone: dns.name.Name | str | None = None,
    rdclass: dns.rdataclass.RdataClass | str | None = None,
) -> dns.update.UpdateMessage:
    """Merge offline UPDATE messages for one zone into one UPDATE message."""

    update_list = tuple(updates)
    if not update_list:
        raise ChangeSignoffError("at least one UPDATE is required for a merge")
    first = update_list[0]
    if zone is None:
        if first.zone:
            zone_name = first.zone[0].name
        elif first.origin is not None:
            zone_name = first.origin
        else:
            raise ChangeSignoffError("merged UPDATE requires a zone origin")
    elif isinstance(zone, str):
        zone_name = dns.name.from_text(zone)
    else:
        zone_name = zone
    class_value = dns.rdataclass.RdataClass.make(
        rdclass if rdclass is not None else first.zone_rdclass
    )
    merged = dns.update.Update(zone_name, class_value)
    for source in update_list:
        for rrset in source.prerequisite:
            merged.prerequisite.append(rrset._clone())
        for rrset in source.update:
            merged.update.append(rrset._clone())
    return merged


@dataclass(frozen=True, slots=True)
class Signoff:
    """A signed receipt for one responsibility over an exact change scope."""

    signoff_id: str
    draft_id: str
    role: str
    approver_alias: str
    person_id: str
    verified_identity: bool
    change_fingerprint: str
    coverage: tuple[ScopeCoverage, ...]
    signed_at: str
    note: str = ""
    alias_source: str = ""
    carried_from: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "signoff_id": self.signoff_id,
            "draft_id": self.draft_id,
            "role": self.role,
            "approver_alias": self.approver_alias,
            "person_id": self.person_id,
            "verified_identity": self.verified_identity,
            "change_fingerprint": self.change_fingerprint,
            "coverage": [item.to_dict() for item in self.coverage],
            "signed_at": self.signed_at,
            "note": self.note,
            "alias_source": self.alias_source,
            "carried_from": self.carried_from,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Signoff:
        return cls(
            signoff_id=data["signoff_id"],
            draft_id=data["draft_id"],
            role=data["role"],
            approver_alias=data["approver_alias"],
            person_id=data["person_id"],
            verified_identity=bool(data["verified_identity"]),
            change_fingerprint=data["change_fingerprint"],
            coverage=tuple(ScopeCoverage.from_dict(item) for item in data["coverage"]),
            signed_at=data["signed_at"],
            note=data.get("note", ""),
            alias_source=data.get("alias_source", ""),
            carried_from=data.get("carried_from"),
        )


def scope_coverage(
    draft: ChangeDraft, item_ids: Iterable[str] | None = None
) -> tuple[ScopeCoverage, ...]:
    """Build coverage records for all draft items or selected item ids."""

    selected = set(item_ids) if item_ids is not None else None
    return tuple(
        ScopeCoverage(item.item_id, item.scope_key, item.fingerprint)
        for item in draft.scope
        if selected is None or item.item_id in selected
    )


def record_signoff(
    draft: ChangeDraft,
    role: str,
    approver_alias: str,
    directory: IdentityDirectory,
    *,
    signoff_id: str | None = None,
    signed_at: str | None = None,
    coverage: Sequence[ScopeCoverage] | None = None,
    note: str = "",
    alias_source: str | None = None,
) -> Signoff:
    """Resolve the approver and create a sign-off bound to draft."""

    identity = directory.resolve(approver_alias)
    covered = scope_coverage(draft) if coverage is None else tuple(coverage)
    if not covered:
        raise ChangeSignoffError("a sign-off must cover at least one scope item")
    timestamp = signed_at or datetime.now(UTC).isoformat()
    source = alias_source or (identity.sources[-1] if identity.sources else "")
    if signoff_id is None:
        raw_id = "|".join(
            (
                draft.draft_id,
                role,
                identity.person_id,
                draft.fingerprint,
                timestamp,
                normalize_identity_name(approver_alias),
            )
        )
        signoff_id = _sha256_hex(raw_id)[:16]
    return Signoff(
        signoff_id=signoff_id,
        draft_id=draft.draft_id,
        role=role,
        approver_alias=approver_alias,
        person_id=identity.person_id,
        verified_identity=identity.verified,
        change_fingerprint=draft.fingerprint,
        coverage=covered,
        signed_at=timestamp,
        note=note,
        alias_source=source,
    )


class SignoffLedger:
    """An appendable in-memory registry of sign-off records."""

    def __init__(self, signoffs: Iterable[Signoff] = ()) -> None:
        self._signoffs: list[Signoff] = []
        for signoff in signoffs:
            self.add(signoff)

    def add(self, signoff: Signoff) -> None:
        if any(
            existing.signoff_id == signoff.signoff_id for existing in self._signoffs
        ):
            raise ChangeSignoffError(f"duplicate signoff id {signoff.signoff_id!r}")
        self._signoffs.append(signoff)

    def extend(self, signoffs: Iterable[Signoff]) -> None:
        for signoff in signoffs:
            self.add(signoff)

    def all(self) -> tuple[Signoff, ...]:
        return tuple(self._signoffs)

    def for_draft(self, draft_id: str) -> tuple[Signoff, ...]:
        return tuple(item for item in self._signoffs if item.draft_id == draft_id)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            {"signoffs": [item.to_dict() for item in self._signoffs]},
            ensure_ascii=False,
            indent=indent,
        )

    @classmethod
    def from_json(cls, text: str) -> SignoffLedger:
        data = json.loads(text)
        return cls(Signoff.from_dict(item) for item in data["signoffs"])


@dataclass(frozen=True, slots=True)
class ApprovalPolicy:
    """Policy for required responsibilities and independent identities."""

    required_roles: tuple[str, ...] = (
        SignoffRole.TECHNICAL_REVIEW,
        SignoffRole.FIELD_APPROVAL,
    )
    require_verified_identities: bool = True
    require_distinct_persons: bool = True
    minimum_independent_persons: int = 2


DEFAULT_POLICY = ApprovalPolicy()


@dataclass(frozen=True, slots=True)
class RoleApproval:
    role: str
    present: bool
    person_ids: tuple[str, ...]
    aliases: tuple[str, ...]
    signoff_ids: tuple[str, ...]
    verified: bool


@dataclass(frozen=True, slots=True)
class IdentityConflictDetail:
    person_id: str
    kind: str
    roles: tuple[str, ...]
    aliases: tuple[str, ...]
    signoff_ids: tuple[str, ...]
    message: str


@dataclass(frozen=True, slots=True)
class ApprovalReport:
    status: ApprovalStatus
    draft_id: str
    fingerprint: str
    required_roles: tuple[str, ...]
    role_approvals: tuple[RoleApproval, ...]
    satisfied_roles: tuple[str, ...]
    missing_roles: tuple[str, ...]
    independent_person_ids: tuple[str, ...]
    conflicts: tuple[IdentityConflictDetail, ...]
    unbound_signoff_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]

    @property
    def approved(self) -> bool:
        return self.status == ApprovalStatus.APPROVED


def evaluate_draft(
    draft: ChangeDraft,
    signoffs: Iterable[Signoff],
    policy: ApprovalPolicy = DEFAULT_POLICY,
) -> ApprovalReport:
    """Evaluate current-fingerprint sign-offs against an approval policy."""

    records = tuple(signoffs)
    current = tuple(
        signoff
        for signoff in records
        if signoff.draft_id == draft.draft_id
        and signoff.change_fingerprint == draft.fingerprint
    )
    unbound = tuple(
        signoff.signoff_id
        for signoff in records
        if signoff.draft_id == draft.draft_id
        and signoff.change_fingerprint != draft.fingerprint
    )
    by_role: dict[str, list[Signoff]] = {}
    for signoff in current:
        by_role.setdefault(signoff.role, []).append(signoff)

    role_approvals: list[RoleApproval] = []
    person_roles: dict[str, set[str]] = {}
    person_signoffs: dict[str, list[Signoff]] = {}
    reason_codes: list[str] = []

    for role in policy.required_roles:
        role_records = tuple(by_role.get(role, ()))
        verified_records = tuple(
            item
            for item in role_records
            if item.verified_identity or not policy.require_verified_identities
        )
        person_ids = tuple(dict.fromkeys(item.person_id for item in verified_records))
        aliases = tuple(dict.fromkeys(item.approver_alias for item in role_records))
        signoff_ids = tuple(item.signoff_id for item in role_records)
        verified = (
            all(item.verified_identity for item in role_records)
            if role_records
            else False
        )
        role_approvals.append(
            RoleApproval(
                role, bool(role_records), person_ids, aliases, signoff_ids, verified
            )
        )
        for signoff in role_records:
            person_roles.setdefault(signoff.person_id, set()).add(role)
            person_signoffs.setdefault(signoff.person_id, []).append(signoff)
        if not role_records:
            reason_codes.append(f"missing_role:{role}")
        elif policy.require_verified_identities and not verified_records:
            reason_codes.append(f"unverified_identity:{role}")

    conflicts: list[IdentityConflictDetail] = []
    blocked_persons: set[str] = set()
    for person_id, roles in sorted(person_roles.items()):
        person_records = person_signoffs[person_id]
        aliases = tuple(dict.fromkeys(item.approver_alias for item in person_records))
        signoff_ids = tuple(item.signoff_id for item in person_records)
        role_tuple = tuple(sorted(roles))
        if policy.require_distinct_persons and len(roles) > 1:
            blocked_persons.add(person_id)
            kind = "duty_separation_violation"
            message = (
                f"person {person_id!r} holds incompatible roles {', '.join(role_tuple)} "
                f"through aliases {', '.join(aliases)}"
            )
            reason_codes.append(f"same_person_across_roles:{person_id}")
            conflicts.append(
                IdentityConflictDetail(
                    person_id, kind, role_tuple, aliases, signoff_ids, message
                )
            )
        elif len(person_records) > 1 and len(aliases) > 1:
            kind = "duplicate_alias_identity"
            message = (
                f"aliases {', '.join(aliases)} resolve to one person {person_id!r}; "
                "they count as one approver"
            )
            reason_codes.append(f"duplicate_alias:{person_id}")
            conflicts.append(
                IdentityConflictDetail(
                    person_id, kind, role_tuple, aliases, signoff_ids, message
                )
            )

    satisfied_roles: list[str] = []
    for role_approval in role_approvals:
        eligible = tuple(
            person_id
            for person_id in role_approval.person_ids
            if person_id not in blocked_persons
        )
        if (
            role_approval.present
            and eligible
            and (role_approval.verified or not policy.require_verified_identities)
        ):
            satisfied_roles.append(role_approval.role)
        else:
            if f"missing_role:{role_approval.role}" not in reason_codes and not (
                policy.require_verified_identities
                and role_approval.present
                and not role_approval.verified
            ):
                reason_codes.append(
                    f"role_not_independently_satisfied:{role_approval.role}"
                )

    independent_person_ids = tuple(
        dict.fromkeys(
            person_id
            for role in satisfied_roles
            for role_approval in role_approvals
            if role_approval.role == role
            for person_id in role_approval.person_ids
            if person_id not in blocked_persons
        )
    )
    if len(independent_person_ids) < policy.minimum_independent_persons:
        reason_codes.append("insufficient_independent_persons")

    if unbound:
        reason_codes.append("signoff_bound_to_another_change")

    is_approved = (
        not reason_codes
        and len(satisfied_roles) == len(policy.required_roles)
        and len(independent_person_ids) >= policy.minimum_independent_persons
    )
    status = ApprovalStatus.APPROVED if is_approved else ApprovalStatus.PENDING
    return ApprovalReport(
        status=status,
        draft_id=draft.draft_id,
        fingerprint=draft.fingerprint,
        required_roles=policy.required_roles,
        role_approvals=tuple(role_approvals),
        satisfied_roles=tuple(satisfied_roles),
        missing_roles=tuple(
            role for role in policy.required_roles if role not in satisfied_roles
        ),
        independent_person_ids=independent_person_ids,
        conflicts=tuple(conflicts),
        unbound_signoff_ids=unbound,
        reason_codes=tuple(dict.fromkeys(reason_codes)),
    )


@dataclass(frozen=True, slots=True)
class ScopeDiff:
    added: tuple[ScopeItem, ...]
    removed: tuple[ScopeItem, ...]
    changed: tuple[tuple[ScopeItem, ScopeItem], ...]
    unchanged: tuple[ScopeItem, ...]


def diff_scopes(
    old_scope: Sequence[ScopeItem], new_scope: Sequence[ScopeItem]
) -> ScopeDiff:
    """Compare logical scope items by location key and exact content fingerprint."""

    old_by_key: dict[str, list[ScopeItem]] = {}
    new_by_key: dict[str, list[ScopeItem]] = {}
    for item in old_scope:
        old_by_key.setdefault(item.scope_key, []).append(item)
    for item in new_scope:
        new_by_key.setdefault(item.scope_key, []).append(item)

    added: list[ScopeItem] = []
    removed: list[ScopeItem] = []
    changed: list[tuple[ScopeItem, ScopeItem]] = []
    unchanged: list[ScopeItem] = []
    new_ids = {item.item_id for item in new_scope}
    old_ids = {item.item_id for item in old_scope}

    for key, old_items in old_by_key.items():
        new_items = new_by_key.get(key, [])
        if not new_items:
            removed.extend(old_items)
            continue
        for old_item in old_items:
            if old_item.item_id in new_ids:
                unchanged.append(old_item)
            else:
                matching = next(
                    (
                        new_item
                        for new_item in new_items
                        if new_item.fingerprint != old_item.fingerprint
                    ),
                    new_items[0],
                )
                changed.append((old_item, matching))
    for key, new_items in new_by_key.items():
        if key not in old_by_key:
            added.extend(new_items)
        else:
            for new_item in new_items:
                if new_item.item_id not in old_ids:
                    old_matching = next(
                        (
                            old_item
                            for old_item in old_by_key[key]
                            if old_item.fingerprint != new_item.fingerprint
                        ),
                        old_by_key[key][0],
                    )
                    if not any(pair[1].item_id == new_item.item_id for pair in changed):
                        changed.append((old_matching, new_item))
    return ScopeDiff(
        added=tuple(added),
        removed=tuple(removed),
        changed=tuple(changed),
        unchanged=tuple(unchanged),
    )


@dataclass(frozen=True, slots=True)
class RoleResignation:
    role: str
    signoff_ids: tuple[str, ...]
    changed_scope_keys: tuple[str, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    target_id: str
    status: ApprovalStatus
    carried_signoffs: tuple[Signoff, ...]
    stale_signoffs: tuple[Signoff, ...]
    resign_roles: tuple[str, ...]
    role_resignations: tuple[RoleResignation, ...]
    scope_diff: ScopeDiff


def reconcile_revision(
    old_draft: ChangeDraft,
    new_draft: ChangeDraft,
    old_signoffs: Iterable[Signoff],
) -> ReconciliationReport:
    """Find old sign-offs whose exact scope survives a revision.

    Sign-offs covering only unchanged scope items can be carried forward as
    scope evidence.  A role with any covered item that was added, removed, or
    changed is reported as needing a new sign-off.
    """

    signoffs = tuple(old_signoffs)
    scope_diff = diff_scopes(old_draft.scope, new_draft.scope)
    new_item_ids = {item.item_id for item in new_draft.scope}
    carried: list[Signoff] = []
    stale: list[Signoff] = []
    affected_by_role: dict[str, list[Signoff]] = {}

    for signoff in signoffs:
        missing = [
            coverage
            for coverage in signoff.coverage
            if coverage.item_id not in new_item_ids
        ]
        if not missing:
            carried.append(signoff)
        else:
            stale.append(signoff)
            affected_by_role.setdefault(signoff.role, []).append(signoff)

    role_resignations: list[RoleResignation] = []
    for role, role_signoffs in sorted(affected_by_role.items()):
        keys = tuple(
            sorted(
                {
                    coverage.scope_key
                    for signoff in role_signoffs
                    for coverage in signoff.coverage
                    if coverage.item_id not in new_item_ids
                }
            )
        )
        role_resignations.append(
            RoleResignation(
                role=role,
                signoff_ids=tuple(signoff.signoff_id for signoff in role_signoffs),
                changed_scope_keys=keys,
                reason="approved scope changed or was removed in the revised draft",
            )
        )
    resign_roles = tuple(item.role for item in role_resignations)
    status = ApprovalStatus.NEEDS_RESIGN if stale else ApprovalStatus.APPROVED
    return ReconciliationReport(
        target_id=new_draft.draft_id,
        status=status,
        carried_signoffs=tuple(carried),
        stale_signoffs=tuple(stale),
        resign_roles=resign_roles,
        role_resignations=tuple(role_resignations),
        scope_diff=scope_diff,
    )


@dataclass(frozen=True, slots=True)
class ComponentReconciliation:
    draft_id: str
    status: ApprovalStatus
    evaluation: ApprovalReport
    carried_signoffs: tuple[Signoff, ...]
    blocked_signoffs: tuple[Signoff, ...]
    scope_continuous: bool


@dataclass(frozen=True, slots=True)
class MergeReconciliation:
    merged: ChangeDraft
    components: tuple[ComponentReconciliation, ...]
    carried_signoffs: tuple[Signoff, ...]
    pending_draft_ids: tuple[str, ...]
    resign_roles: tuple[str, ...]
    status: ApprovalStatus


def merge_and_reconcile(
    merged_draft_id: str,
    components: Sequence[tuple[ChangeDraft, Sequence[Signoff]]],
    *,
    base_zone: dns.zone.Zone | None = None,
    policy: ApprovalPolicy = DEFAULT_POLICY,
) -> MergeReconciliation:
    """Merge component drafts and identify approvals that can genuinely carry.

    Each component is first evaluated against its own exact draft.  Only
    approved components whose covered scope items are present in the merged
    UPDATE contribute carried sign-offs.  A component with alias-collapsed
    identities remains pending even when its DNS scope is unchanged.
    """

    if not components:
        raise ChangeSignoffError("at least one draft component is required")
    drafts = [draft for draft, _ in components]
    merged_update = merge_updates([draft.update for draft in drafts])
    merged = ChangeDraft(merged_draft_id, merged_update, base_zone)
    merged_item_ids = {item.item_id for item in merged.scope}

    reconciled_components: list[ComponentReconciliation] = []
    carried_all: list[Signoff] = []
    pending_ids: list[str] = []
    resign_roles: set[str] = set()

    for draft, signoffs in components:
        evaluation = evaluate_draft(draft, signoffs, policy)
        scope_continuous = all(item.item_id in merged_item_ids for item in draft.scope)
        carried: list[Signoff] = []
        blocked: list[Signoff] = []
        for signoff in signoffs:
            coverage_continuous = all(
                coverage.item_id in merged_item_ids for coverage in signoff.coverage
            )
            exact_binding = signoff.change_fingerprint == draft.fingerprint
            if (
                evaluation.approved
                and scope_continuous
                and coverage_continuous
                and exact_binding
            ):
                carried.append(signoff)
            else:
                blocked.append(signoff)
        if evaluation.approved and scope_continuous and not blocked:
            status = ApprovalStatus.APPROVED
        elif not scope_continuous:
            status = ApprovalStatus.NEEDS_RESIGN
            resign_roles.update(policy.required_roles)
        else:
            status = ApprovalStatus.PENDING
            resign_roles.update(evaluation.missing_roles)
        if status != ApprovalStatus.APPROVED:
            pending_ids.append(draft.draft_id)
        carried_all.extend(carried)
        reconciled_components.append(
            ComponentReconciliation(
                draft_id=draft.draft_id,
                status=status,
                evaluation=evaluation,
                carried_signoffs=tuple(carried),
                blocked_signoffs=tuple(blocked),
                scope_continuous=scope_continuous,
            )
        )

    overall_status = (
        ApprovalStatus.APPROVED if not pending_ids else ApprovalStatus.PENDING
    )
    return MergeReconciliation(
        merged=merged,
        components=tuple(reconciled_components),
        carried_signoffs=tuple(carried_all),
        pending_draft_ids=tuple(pending_ids),
        resign_roles=tuple(sorted(resign_roles)),
        status=overall_status,
    )
