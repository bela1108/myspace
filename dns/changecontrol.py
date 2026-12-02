# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Change drafts, permission review, and optimistic publication protection.

This module builds on the normal zone transaction API.  A ChangeDraft is
a sequence of logical zone edits.  A ChangeControlService replays the draft
against a fixed committed zone version, computes the actual owner/type/rdata
differences, evaluates owner responsibility and inherited delegations, and
records the reviews required before publication.

At commit time the service compares the reviewed base version with the
current published version.  If another transaction changed the zone first,
commit raises StaleChangeBase and supplies both the external diff and a
fresh review report for the merged draft.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import struct
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import cast

import dns.exception
import dns.name
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rdata
import dns.transaction
import dns.zone

NameLike = dns.name.Name | str
RdataTypeLike = dns.rdatatype.RdataType | str


class ChangeControlError(dns.exception.DNSException):
    """Base class for change draft and review errors."""


class InvalidChangeDraft(ChangeControlError):
    """A change draft is malformed or cannot be applied to a zone."""


class PermissionDenied(ChangeControlError):
    """A principal may not propose or approve a requested change."""


class ReviewRequired(ChangeControlError):
    """A draft has not obtained all required reviews."""

    def __init__(
        self,
        message: str,
        *,
        missing: Sequence[ReviewRequirement] = (),
    ) -> None:
        super().__init__(message)
        self.missing_requirements: tuple[ReviewRequirement, ...] = tuple(missing)


class StaleChangeBase(ChangeControlError):
    """The zone version used for pre-review is no longer current."""

    def __init__(
        self,
        message: str,
        *,
        diff: ChangeDiff,
        review: ReviewReport,
    ) -> None:
        super().__init__(message)
        self.diff = diff
        self.review = review


class OperationKind(enum.StrEnum):
    """The logical kind of a draft operation."""

    ADD = "add"
    REPLACE = "replace"
    DELETE_RDATA = "delete_rdata"
    DELETE_RDATASET = "delete_rdataset"
    DELETE_NODE = "delete_node"


class ReviewStatus(enum.StrEnum):
    """The lifecycle status of a review report or approval."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class RequirementKind(enum.StrEnum):
    """The kind of review required by a change."""

    OWNER = "owner"
    DELEGATION = "delegation"
    OPERATIONS = "operations"


class ChangeKind(enum.StrEnum):
    """The kind of logical rdataset difference."""

    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    TTL_CHANGED = "ttl_changed"


@dataclasses.dataclass(frozen=True)
class Principal:
    """A person or service account and the groups it belongs to."""

    name: str
    groups: frozenset[str] = dataclasses.field(default_factory=frozenset)

    @classmethod
    def coerce(cls, value: Principal | str) -> Principal:
        if isinstance(value, Principal):
            return value
        if isinstance(value, str):
            return cls(value)
        raise TypeError("principal must be a Principal or a string")


@dataclasses.dataclass(frozen=True)
class VersionRef:
    """An identity and content fingerprint for a fixed zone version."""

    version_id: int | None
    serial: int | None
    digest: str
    backend: str

    def matches(self, other: VersionRef) -> bool:
        """Return whether two references identify the same zone content."""
        if self.version_id is not None and other.version_id is not None:
            return self.version_id == other.version_id and self.digest == other.digest
        return self.digest == other.digest


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """An immutable logical view of a zone version."""

    origin: dns.name.Name
    records: Mapping[
        dns.name.Name,
        Mapping[
            tuple[dns.rdatatype.RdataType, dns.rdatatype.RdataType],
            dns.rdataset.Rdataset,
        ],
    ]
    version_id: int | None
    serial: int | None
    digest: str


def _name_sort_key(name: dns.name.Name) -> bytes:
    return cast(bytes, name.to_wire(canonicalize=True))


def _resolve_owner(
    zone: dns.zone.Zone, owner: NameLike
) -> tuple[dns.name.Name, dns.name.Name]:
    """Return the transaction-store name and the absolute policy name."""
    if isinstance(owner, dns.name.Name):
        raw_name = owner
    elif isinstance(owner, str):
        raw_name = dns.name.from_text(owner, None)
    else:
        raise TypeError("owner must be a dns.name.Name or a string")

    if zone.origin is None:
        raise ChangeControlError("a zone origin is required to resolve owner names")
    try:
        validated = zone._validate_name(raw_name)
    except KeyError as exc:
        raise InvalidChangeDraft(str(exc)) from exc
    if validated.is_absolute():
        absolute = validated
    else:
        absolute = validated.derelativize(zone.origin)
    return validated, absolute


def _snapshot_from_version(zone: dns.zone.Zone, version: dns.zone.Version) -> Snapshot:
    origin = version.origin or zone.origin
    if origin is None:
        raise ChangeControlError("a zone origin is required to snapshot a version")

    records: dict[
        dns.name.Name,
        dict[
            tuple[dns.rdatatype.RdataType, dns.rdatatype.RdataType],
            dns.rdataset.Rdataset,
        ],
    ] = {}
    for raw_owner, node in version.items():
        validated_owner = version._validate_name(raw_owner)
        if validated_owner.is_absolute():
            owner = validated_owner
        else:
            owner = validated_owner.derelativize(origin)
        owner_records = records.setdefault(owner, {})
        for rdataset in node:
            key = (rdataset.rdtype, rdataset.covers)
            owner_records[key] = dns.rdataset.ImmutableRdataset(rdataset)

    digest = _digest_snapshot(origin, records)
    soa = records.get(origin, {}).get((dns.rdatatype.SOA, dns.rdatatype.NONE))
    serial = soa[0].serial if soa is not None and len(soa) > 0 else None
    return Snapshot(origin, records, getattr(version, "id", None), serial, digest)


def _digest_snapshot(
    origin: dns.name.Name,
    records: Mapping[
        dns.name.Name,
        Mapping[
            tuple[dns.rdatatype.RdataType, dns.rdatatype.RdataType],
            dns.rdataset.Rdataset,
        ],
    ],
) -> str:
    hasher = hashlib.sha256()
    hasher.update(b"dnspython-changecontrol-snapshot-v1")
    hasher.update(origin.to_digestable())
    for owner in sorted(records, key=_name_sort_key):
        hasher.update(owner.to_digestable())
        for (rdtype, covers), rdataset in sorted(
            records[owner].items(),
            key=lambda item: (int(item[0][0]), int(item[0][1])),
        ):
            hasher.update(
                struct.pack(
                    "!HHHI",
                    int(rdataset.rdclass),
                    int(rdtype),
                    int(covers),
                    rdataset.ttl,
                )
            )
            for rdata in sorted(rdataset, key=lambda item: item.to_digestable(origin)):
                rdata_bytes = rdata.to_digestable(origin)
                hasher.update(len(rdata_bytes).to_bytes(8, "big"))
                hasher.update(rdata_bytes)
    return hasher.hexdigest()


@dataclasses.dataclass(frozen=True)
class RdatasetDiff:
    """The before/after state of one owner/type/covers rdataset."""

    owner: dns.name.Name
    rdtype: dns.rdatatype.RdataType
    covers: dns.rdatatype.RdataType
    kind: ChangeKind
    old: dns.rdataset.Rdataset | None
    new: dns.rdataset.Rdataset | None
    added_rdata: tuple[dns.rdata.Rdata, ...]
    removed_rdata: tuple[dns.rdata.Rdata, ...]


@dataclasses.dataclass(frozen=True)
class ChangeDiff:
    """All logical rdataset differences between two snapshots."""

    old_ref: VersionRef | None
    new_ref: VersionRef | None
    changes: tuple[RdatasetDiff, ...]

    @classmethod
    def between(
        cls,
        old: Snapshot,
        new: Snapshot,
        old_ref: VersionRef | None = None,
        new_ref: VersionRef | None = None,
    ) -> ChangeDiff:
        owners = sorted(set(old.records) | set(new.records), key=_name_sort_key)
        changes: list[RdatasetDiff] = []
        for owner in owners:
            old_sets = old.records.get(owner, {})
            new_sets = new.records.get(owner, {})
            keys = sorted(
                set(old_sets) | set(new_sets),
                key=lambda key: (int(key[0]), int(key[1])),
            )
            for key in keys:
                rdtype, covers = key
                old_rdataset = old_sets.get(key)
                new_rdataset = new_sets.get(key)
                if old_rdataset is None:
                    assert new_rdataset is not None
                    change = RdatasetDiff(
                        owner,
                        rdtype,
                        covers,
                        ChangeKind.ADDED,
                        None,
                        new_rdataset,
                        tuple(new_rdataset),
                        (),
                    )
                elif new_rdataset is None:
                    change = RdatasetDiff(
                        owner,
                        rdtype,
                        covers,
                        ChangeKind.REMOVED,
                        old_rdataset,
                        None,
                        (),
                        tuple(old_rdataset),
                    )
                else:
                    added = tuple(
                        rdata for rdata in new_rdataset if rdata not in old_rdataset
                    )
                    removed = tuple(
                        rdata for rdata in old_rdataset if rdata not in new_rdataset
                    )
                    if added or removed:
                        kind = ChangeKind.MODIFIED
                    elif old_rdataset.ttl != new_rdataset.ttl:
                        kind = ChangeKind.TTL_CHANGED
                    else:
                        continue
                    change = RdatasetDiff(
                        owner,
                        rdtype,
                        covers,
                        kind,
                        old_rdataset,
                        new_rdataset,
                        added,
                        removed,
                    )
                changes.append(change)
        return cls(old_ref, new_ref, tuple(changes))

    @property
    def owners(self) -> tuple[dns.name.Name, ...]:
        """The affected absolute owner names, in canonical order."""
        return tuple(dict.fromkeys(change.owner for change in self.changes))

    @property
    def rdtypes(self) -> tuple[dns.rdatatype.RdataType, ...]:
        """The affected RR types, with duplicates removed."""
        return tuple(dict.fromkeys(change.rdtype for change in self.changes))

    def __bool__(self) -> bool:
        return bool(self.changes)

    def to_text(self, origin: dns.name.Name | None = None) -> str:
        """Render a compact unified-style logical diff."""
        lines: list[str] = []
        for change in self.changes:
            if change.old is None and change.new is not None:
                for rdata in change.new:
                    lines.append(
                        _record_line(change.owner, change.new, rdata, "+", origin)
                    )
            elif change.new is None and change.old is not None:
                for rdata in change.old:
                    lines.append(
                        _record_line(change.owner, change.old, rdata, "-", origin)
                    )
            elif change.old is not None and change.new is not None:
                for rdata in change.removed_rdata:
                    lines.append(
                        _record_line(change.owner, change.old, rdata, "-", origin)
                    )
                for rdata in change.added_rdata:
                    lines.append(
                        _record_line(change.owner, change.new, rdata, "+", origin)
                    )
                if change.kind is ChangeKind.TTL_CHANGED:
                    for rdata in change.old:
                        lines.append(
                            _record_line(change.owner, change.old, rdata, "-", origin)
                        )
                    for rdata in change.new:
                        lines.append(
                            _record_line(change.owner, change.new, rdata, "+", origin)
                        )
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.to_text()


def _record_line(
    owner: dns.name.Name,
    rdataset: dns.rdataset.Rdataset,
    rdata: dns.rdata.Rdata,
    sign: str,
    origin: dns.name.Name | None,
) -> str:
    try:
        rdata_text = rdata.to_text(origin=origin, relativize=False)
    except Exception:  # pragma: no cover - defensive formatting fallback
        rdata_text = str(rdata)
    return (
        f"{sign} {owner.to_text()} {rdataset.ttl} "
        f"{dns.rdataclass.to_text(rdataset.rdclass)} "
        f"{dns.rdatatype.to_text(rdataset.rdtype)} {rdata_text}"
    )


@dataclasses.dataclass(frozen=True)
class DelegationIndex:
    """Closest NS delegation cut applicable to each owner."""

    cuts: tuple[dns.name.Name, ...]

    @classmethod
    def from_snapshot(cls, snapshot: Snapshot) -> DelegationIndex:
        cuts = tuple(
            sorted(
                (
                    owner
                    for owner, rdatasets in snapshot.records.items()
                    if owner != snapshot.origin
                    and (dns.rdatatype.NS, dns.rdatatype.NONE) in rdatasets
                ),
                key=_name_sort_key,
            )
        )
        return cls(cuts)

    def applicable(self, owner: dns.name.Name) -> dns.name.Name | None:
        """Return the closest delegation cut at or above owner."""
        best: dns.name.Name | None = None
        for cut in self.cuts:
            if owner.is_subdomain(cut) and (
                best is None or len(cut.labels) > len(best.labels)
            ):
                best = cut
        return best


@dataclasses.dataclass(frozen=True)
class ChangeOperation:
    """One requested logical mutation in a ChangeDraft."""

    kind: OperationKind
    owner: NameLike
    rdtype: RdataTypeLike | None = None
    covers: RdataTypeLike = dns.rdatatype.NONE
    ttl: int | None = None
    records: tuple[dns.rdata.Rdata | str, ...] = ()
    rdataset: dns.rdataset.Rdataset | None = None


@dataclasses.dataclass
class ChangeDraft:
    """A proposer-owned, ordered collection of zone change operations.

    Names may be relative to the zone origin.  RDATA supplied through
    add_rdata is merged by the normal transaction add path;
    replace_rdataset replaces only the matching rdataset.
    """

    proposer: Principal | str
    operations: list[ChangeOperation] = dataclasses.field(default_factory=list)
    draft_id: str = dataclasses.field(default_factory=lambda: uuid.uuid4().hex)
    description: str = ""

    def __post_init__(self) -> None:
        self.proposer = Principal.coerce(self.proposer)

    @property
    def principal(self) -> Principal:
        return cast(Principal, self.proposer)

    def add_rdataset(
        self, owner: NameLike, rdataset: dns.rdataset.Rdataset
    ) -> ChangeDraft:
        """Merge rdataset into the existing rdataset at owner."""
        self.operations.append(
            ChangeOperation(OperationKind.ADD, owner, rdataset=rdataset)
        )
        return self

    def replace_rdataset(
        self, owner: NameLike, rdataset: dns.rdataset.Rdataset
    ) -> ChangeDraft:
        """Replace the matching rdataset at owner."""
        self.operations.append(
            ChangeOperation(OperationKind.REPLACE, owner, rdataset=rdataset)
        )
        return self

    def add_rdata(
        self,
        owner: NameLike,
        rdtype: RdataTypeLike,
        ttl: int,
        *records: dns.rdata.Rdata | str,
    ) -> ChangeDraft:
        """Add RDATA text or objects, merging it with existing RDATA."""
        self.operations.append(
            ChangeOperation(
                OperationKind.ADD,
                owner,
                rdtype=rdtype,
                ttl=ttl,
                records=tuple(records),
            )
        )
        return self

    def replace_rdata(
        self,
        owner: NameLike,
        rdtype: RdataTypeLike,
        ttl: int,
        *records: dns.rdata.Rdata | str,
    ) -> ChangeDraft:
        """Replace the complete rdataset with the supplied RDATA."""
        self.operations.append(
            ChangeOperation(
                OperationKind.REPLACE,
                owner,
                rdtype=rdtype,
                ttl=ttl,
                records=tuple(records),
            )
        )
        return self

    def delete_rdata(
        self,
        owner: NameLike,
        rdtype: RdataTypeLike,
        *records: dns.rdata.Rdata | str,
    ) -> ChangeDraft:
        """Delete specific RDATA, retaining the set if other RDATA remains."""
        self.operations.append(
            ChangeOperation(
                OperationKind.DELETE_RDATA,
                owner,
                rdtype=rdtype,
                records=tuple(records),
            )
        )
        return self

    def delete_rdataset(
        self,
        owner: NameLike,
        rdtype: RdataTypeLike,
        covers: RdataTypeLike = dns.rdatatype.NONE,
    ) -> ChangeDraft:
        """Delete one rdataset identified by owner, type, and covers."""
        self.operations.append(
            ChangeOperation(
                OperationKind.DELETE_RDATASET,
                owner,
                rdtype=rdtype,
                covers=covers,
            )
        )
        return self

    def delete_node(self, owner: NameLike) -> ChangeDraft:
        """Delete every rdataset at owner, including the whole node."""
        self.operations.append(ChangeOperation(OperationKind.DELETE_NODE, owner))
        return self

    def apply(self, txn: dns.transaction.Transaction, zone: dns.zone.Zone) -> None:
        """Apply this draft to a live zone transaction."""
        _apply_draft(txn, zone, self)


@dataclasses.dataclass(frozen=True)
class ReviewRequirement:
    """A group that must approve a particular class of impact."""

    group: str
    kind: RequirementKind
    reason: str
    owners: tuple[dns.name.Name, ...] = ()
    types: tuple[dns.rdatatype.RdataType, ...] = ()
    independent: bool = False


@dataclasses.dataclass(frozen=True)
class Approval:
    """A recorded review decision bound to one base digest."""

    reviewer: Principal
    group: str
    kind: RequirementKind
    decision: ReviewStatus
    base_digest: str
    comment: str = ""


@dataclasses.dataclass(frozen=True)
class Impact:
    """One actual rdataset change with delegation context."""

    change: RdatasetDiff
    old_delegation: dns.name.Name | None
    new_delegation: dns.name.Name | None
    owner_group: str | None
    reasons: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class PolicyEvaluation:
    """The permission and review result for a draft replay."""

    impacts: tuple[Impact, ...]
    requirements: tuple[ReviewRequirement, ...]
    authorized: bool
    reasons: tuple[str, ...]
    old_delegations: DelegationIndex
    new_delegations: DelegationIndex


OwnerGroupMapping = Mapping[NameLike, str] | Sequence[tuple[NameLike, str]]


class PermissionPolicy:
    """Owner responsibility and protected-record review rules.

    owner_groups maps an absolute or origin-relative owner prefix to the
    business group responsible for that namespace.  The longest matching
    prefix wins.  Changes at or below an NS delegation, and changes to
    delegation types, require delegation_group.  DNS operations types require
    operations_group.
    """

    def __init__(
        self,
        owner_groups: OwnerGroupMapping | None = None,
        *,
        delegation_group: str = "dns-delegation-review",
        operations_group: str = "dns-operations-review",
        delegation_types: Iterable[RdataTypeLike] = (
            dns.rdatatype.NS,
            dns.rdatatype.DS,
        ),
        operations_types: Iterable[RdataTypeLike] = (
            dns.rdatatype.SOA,
            dns.rdatatype.DNSKEY,
            dns.rdatatype.RRSIG,
            dns.rdatatype.NSEC,
            dns.rdatatype.NSEC3,
            dns.rdatatype.NSEC3PARAM,
            dns.rdatatype.CDS,
            dns.rdatatype.CDNSKEY,
        ),
        enforce_owner: bool = True,
    ) -> None:
        if owner_groups is None:
            raw_rules: Sequence[tuple[NameLike, str]] = ()
        elif isinstance(owner_groups, Mapping):
            raw_rules = tuple(owner_groups.items())
        else:
            raw_rules = tuple(owner_groups)

        self._owner_rules = tuple(
            (
                (
                    prefix
                    if isinstance(prefix, dns.name.Name)
                    else dns.name.from_text(str(prefix), None)
                ),
                group,
            )
            for prefix, group in raw_rules
        )
        self.delegation_group = delegation_group
        self.operations_group = operations_group
        self.delegation_types = frozenset(
            dns.rdatatype.RdataType.make(rtype) for rtype in delegation_types
        )
        self.operations_types = frozenset(
            dns.rdatatype.RdataType.make(rtype) for rtype in operations_types
        )
        self.enforce_owner = enforce_owner

    def owner_group(self, owner: dns.name.Name, origin: dns.name.Name) -> str | None:
        """Return the longest responsible group prefix matching owner."""
        best_group: str | None = None
        best_length = -1
        for raw_prefix, group in self._owner_rules:
            prefix = (
                raw_prefix
                if raw_prefix.is_absolute()
                else raw_prefix.derelativize(origin)
            )
            if owner.is_subdomain(prefix) and len(prefix.labels) > best_length:
                best_group = group
                best_length = len(prefix.labels)
        return best_group

    def evaluate(
        self,
        draft: ChangeDraft,
        diff: ChangeDiff,
        old_snapshot: Snapshot,
        new_snapshot: Snapshot,
    ) -> PolicyEvaluation:
        old_delegations = DelegationIndex.from_snapshot(old_snapshot)
        new_delegations = DelegationIndex.from_snapshot(new_snapshot)
        requirements: dict[tuple[str, RequirementKind], ReviewRequirement] = {}
        impacts: list[Impact] = []
        reasons: list[str] = []
        authorized = True

        for change in diff.changes:
            owner = change.owner
            old_cut = old_delegations.applicable(owner)
            new_cut = new_delegations.applicable(owner)
            owner_group = self.owner_group(owner, old_snapshot.origin)
            impact_reasons: list[str] = []

            if self.enforce_owner:
                if owner_group is None:
                    authorized = False
                    impact_reasons.append(
                        f"no responsible owner group matches {owner.to_text()}"
                    )
                elif owner_group not in draft.principal.groups:
                    authorized = False
                    impact_reasons.append(
                        f"principal {draft.principal.name!r} is not a member of "
                        f"owner group {owner_group!r}"
                    )

            delegation_reason: str | None = None
            if old_cut is not None or new_cut is not None:
                cut = new_cut or old_cut
                assert cut is not None
                delegation_reason = (
                    f"{owner.to_text()} is at or below inherited delegation "
                    f"{cut.to_text()}"
                )
            elif (
                change.rdtype in self.delegation_types and owner != old_snapshot.origin
            ):
                delegation_reason = (
                    f"{dns.rdatatype.to_text(change.rdtype)} data at non-apex "
                    f"owner {owner.to_text()} is delegation data"
                )
            if delegation_reason is not None:
                self._add_requirement(
                    requirements,
                    self.delegation_group,
                    RequirementKind.DELEGATION,
                    delegation_reason,
                    owner,
                    change.rdtype,
                    True,
                )

            if change.rdtype in self.operations_types:
                self._add_requirement(
                    requirements,
                    self.operations_group,
                    RequirementKind.OPERATIONS,
                    f"{dns.rdatatype.to_text(change.rdtype)} at "
                    f"{owner.to_text()} is DNS operations data",
                    owner,
                    change.rdtype,
                    True,
                )

            if impact_reasons:
                reasons.extend(impact_reasons)
            impacts.append(
                Impact(
                    change=change,
                    old_delegation=old_cut,
                    new_delegation=new_cut,
                    owner_group=owner_group,
                    reasons=tuple(impact_reasons),
                )
            )

        return PolicyEvaluation(
            impacts=tuple(impacts),
            requirements=tuple(requirements.values()),
            authorized=authorized,
            reasons=tuple(reasons),
            old_delegations=old_delegations,
            new_delegations=new_delegations,
        )

    @staticmethod
    def _add_requirement(
        requirements: dict[tuple[str, RequirementKind], ReviewRequirement],
        group: str,
        kind: RequirementKind,
        reason: str,
        owner: dns.name.Name,
        rdtype: dns.rdatatype.RdataType,
        independent: bool,
    ) -> None:
        key = (group, kind)
        existing = requirements.get(key)
        if existing is None:
            requirements[key] = ReviewRequirement(
                group=group,
                kind=kind,
                reason=reason,
                owners=(owner,),
                types=(rdtype,),
                independent=independent,
            )
            return
        requirements[key] = dataclasses.replace(
            existing,
            reason=f"{existing.reason}; {reason}",
            owners=tuple(dict.fromkeys(existing.owners + (owner,))),
            types=tuple(dict.fromkeys(existing.types + (rdtype,))),
        )


@dataclasses.dataclass
class ReviewReport:
    """The fixed-base pre-review result for a draft."""

    draft_id: str
    proposer: Principal
    base_ref: VersionRef
    base_snapshot: Snapshot
    diff: ChangeDiff
    evaluation: PolicyEvaluation
    status: ReviewStatus = ReviewStatus.PENDING
    approvals: list[Approval] = dataclasses.field(default_factory=list)
    previous_report_id: str | None = None

    def missing_requirements(self) -> tuple[ReviewRequirement, ...]:
        """Return requirements without a valid approval for this base digest."""
        approved_groups = {
            approval.group
            for approval in self.approvals
            if approval.decision is ReviewStatus.APPROVED
            and approval.base_digest == self.base_ref.digest
        }
        return tuple(
            requirement
            for requirement in self.evaluation.requirements
            if requirement.group not in approved_groups
        )

    @property
    def is_approved(self) -> bool:
        """Return whether the report is accepted and all reviews are satisfied."""
        return (
            self.status is not ReviewStatus.REJECTED and not self.missing_requirements()
        )

    def ensure_committable(self) -> None:
        """Raise ReviewRequired if publication is not authorized."""
        if self.status is ReviewStatus.REJECTED:
            raise ReviewRequired(
                f"draft {self.draft_id} was rejected",
                missing=self.evaluation.requirements,
            )
        missing = self.missing_requirements()
        if missing:
            groups = ", ".join(requirement.group for requirement in missing)
            raise ReviewRequired(
                f"draft {self.draft_id} still requires review by: {groups}",
                missing=missing,
            )


@dataclasses.dataclass(frozen=True)
class PublicationResult:
    """The result of a successful protected commit."""

    draft_id: str
    base_ref: VersionRef
    committed_ref: VersionRef
    diff: ChangeDiff
    report: ReviewReport
    committed: bool = True


class ChangeControlService:
    """Review drafts against fixed versions and commit with optimistic checks."""

    def __init__(
        self,
        zone: dns.zone.Zone,
        policy: PermissionPolicy | None = None,
    ) -> None:
        if not isinstance(zone, dns.zone.Zone):
            raise TypeError("zone must be a dns.zone.Zone instance")
        self.zone = zone
        self.policy = policy or PermissionPolicy()

    def read_current_snapshot(
        self,
    ) -> tuple[VersionRef, Snapshot, dns.zone.Version]:
        """Read the current published version and return its snapshot."""
        reader = cast(dns.zone.Transaction, self.zone.reader())
        try:
            version = reader.version
            assert version is not None
            snapshot = _snapshot_from_version(self.zone, version)
            ref = VersionRef(
                version_id=getattr(version, "id", None),
                serial=snapshot.serial,
                digest=snapshot.digest,
                backend=type(self.zone).__name__,
            )
            return ref, snapshot, version
        finally:
            reader.rollback()

    def pre_review(self, draft: ChangeDraft) -> ReviewReport:
        """Replay and evaluate draft against the current fixed version."""
        if not isinstance(draft, ChangeDraft):
            raise TypeError("draft must be a ChangeDraft instance")
        if not draft.operations:
            raise InvalidChangeDraft("draft has no operations")
        base_ref, base_snapshot, base_version = self.read_current_snapshot()
        return self._review_against(draft, base_ref, base_snapshot, base_version)

    def re_review(
        self, draft: ChangeDraft, previous: ReviewReport | None = None
    ) -> ReviewReport:
        """Create a fresh review against the current published version."""
        report = self.pre_review(draft)
        if previous is not None:
            report.previous_report_id = previous.draft_id
        return report

    def approve(
        self,
        report: ReviewReport,
        reviewer: Principal | str,
        *,
        comment: str = "",
    ) -> tuple[Approval, ...]:
        """Record an approval by a principal in a required review group."""
        principal = Principal.coerce(reviewer)
        if report.status is ReviewStatus.REJECTED:
            raise ReviewRequired(
                f"draft {report.draft_id} was rejected",
                missing=report.evaluation.requirements,
            )

        added: list[Approval] = []
        for requirement in report.evaluation.requirements:
            if requirement.group not in principal.groups:
                continue
            if requirement.independent and requirement.group in report.proposer.groups:
                raise PermissionDenied(
                    f"review group {requirement.group!r} must be independent "
                    f"of proposer group {report.proposer.groups!r}"
                )
            already_approved = any(
                approval.group == requirement.group
                and approval.decision is ReviewStatus.APPROVED
                and approval.base_digest == report.base_ref.digest
                for approval in report.approvals
            )
            if already_approved:
                continue
            approval = Approval(
                reviewer=principal,
                group=requirement.group,
                kind=requirement.kind,
                decision=ReviewStatus.APPROVED,
                base_digest=report.base_ref.digest,
                comment=comment,
            )
            report.approvals.append(approval)
            added.append(approval)

        if not added:
            if not report.missing_requirements():
                report.status = ReviewStatus.APPROVED
                return ()
            required_groups = sorted(
                {requirement.group for requirement in report.evaluation.requirements}
            )
            raise PermissionDenied(
                f"principal {principal.name!r} with groups "
                f"{sorted(principal.groups)!r} cannot satisfy required groups "
                f"{required_groups!r}"
            )

        if not report.missing_requirements():
            report.status = ReviewStatus.APPROVED
        return tuple(added)

    def reject(
        self,
        report: ReviewReport,
        reviewer: Principal | str,
        *,
        reason: str = "",
    ) -> Approval:
        """Record a rejection and mark the report rejected."""
        principal = Principal.coerce(reviewer)
        approval = Approval(
            reviewer=principal,
            group="",
            kind=RequirementKind.OWNER,
            decision=ReviewStatus.REJECTED,
            base_digest=report.base_ref.digest,
            comment=reason,
        )
        report.approvals.append(approval)
        report.status = ReviewStatus.REJECTED
        return approval

    def commit(
        self,
        draft: ChangeDraft,
        report: ReviewReport | None = None,
        *,
        reviewer: Principal | str | None = None,
        require_approval: bool = True,
    ) -> PublicationResult:
        """Apply draft in a zone transaction after optimistic version checks.

        If the current zone version differs from report, a StaleChangeBase is
        raised.  The exception carries the external diff and a fresh
        ReviewReport for re-review.
        """
        if not isinstance(draft, ChangeDraft):
            raise TypeError("draft must be a ChangeDraft instance")
        if report is None:
            report = self.pre_review(draft)
        elif report.draft_id != draft.draft_id:
            raise InvalidChangeDraft("review report belongs to a different draft")

        if reviewer is not None:
            self.approve(report, reviewer)
        if require_approval:
            report.ensure_committable()

        txn = cast(dns.zone.Transaction, self.zone.writer())
        with txn:
            assert txn.version is not None
            source_snapshot = _snapshot_from_version(self.zone, txn.version)
            source_ref = self._committed_ref(source_snapshot)
            if not report.base_ref.matches(source_ref):
                external_diff = ChangeDiff.between(
                    report.base_snapshot,
                    source_snapshot,
                    report.base_ref,
                    source_ref,
                )
                re_review = self._review_against(
                    draft,
                    source_ref,
                    source_snapshot,
                    txn.version,
                    previous=report,
                )
                raise StaleChangeBase(
                    "the reviewed zone version is no longer current; "
                    "re-review is required",
                    diff=external_diff,
                    review=re_review,
                )

            _apply_draft(txn, self.zone, draft)

        committed_ref, _, _ = self.read_current_snapshot()
        return PublicationResult(
            draft_id=draft.draft_id,
            base_ref=report.base_ref,
            committed_ref=committed_ref,
            diff=report.diff,
            report=report,
            committed=not report.base_ref.matches(committed_ref),
        )

    def _committed_ref(self, snapshot: Snapshot) -> VersionRef:
        version_id: int | None = None
        versions = getattr(self.zone, "_versions", None)
        lock = getattr(self.zone, "_version_lock", None)
        if versions is not None:
            if lock is not None:
                with lock:
                    if len(versions) > 0:
                        version_id = versions[-1].id
            elif len(versions) > 0:
                version_id = versions[-1].id
        return VersionRef(
            version_id=version_id,
            serial=snapshot.serial,
            digest=snapshot.digest,
            backend=type(self.zone).__name__,
        )

    def _review_against(
        self,
        draft: ChangeDraft,
        base_ref: VersionRef,
        base_snapshot: Snapshot,
        source_version: dns.zone.Version,
        *,
        previous: ReviewReport | None = None,
    ) -> ReviewReport:
        candidate_snapshot = self._candidate_snapshot(source_version, draft)
        candidate_ref = VersionRef(
            version_id=None,
            serial=candidate_snapshot.serial,
            digest=candidate_snapshot.digest,
            backend="change-draft-candidate",
        )
        diff = ChangeDiff.between(
            base_snapshot, candidate_snapshot, base_ref, candidate_ref
        )
        evaluation = self.policy.evaluate(
            draft, diff, base_snapshot, candidate_snapshot
        )
        if not evaluation.authorized:
            raise PermissionDenied(
                "; ".join(evaluation.reasons)
                or "draft is not authorized by the permission policy"
            )
        status = (
            ReviewStatus.APPROVED
            if not evaluation.requirements
            else ReviewStatus.PENDING
        )
        return ReviewReport(
            draft_id=draft.draft_id,
            proposer=draft.principal,
            base_ref=base_ref,
            base_snapshot=base_snapshot,
            diff=diff,
            evaluation=evaluation,
            status=status,
            previous_report_id=previous.draft_id if previous is not None else None,
        )

    def _candidate_snapshot(
        self, source_version: dns.zone.Version, draft: ChangeDraft
    ) -> Snapshot:
        shadow = dns.zone.WritableVersion(self.zone, replacement=True)
        shadow.nodes.update(source_version.nodes)
        shadow.origin = source_version.origin or self.zone.origin
        shadow.changed = set()
        candidate_txn = dns.zone.Transaction(self.zone, False)
        candidate_txn.version = shadow
        _apply_draft(candidate_txn, self.zone, draft)
        return _snapshot_from_version(self.zone, shadow)


def _make_rdataset(
    zone: dns.zone.Zone, operation: ChangeOperation
) -> dns.rdataset.Rdataset:
    if operation.rdataset is not None:
        return operation.rdataset
    if operation.rdtype is None:
        raise InvalidChangeDraft("operation requires an RR type or rdataset")

    rdtype = dns.rdatatype.RdataType.make(operation.rdtype)
    parsed_records: list[dns.rdata.Rdata] = []
    for record in operation.records:
        if isinstance(record, dns.rdata.Rdata):
            parsed_records.append(record)
        elif isinstance(record, str):
            parsed_records.append(
                dns.rdata.from_text(
                    zone.rdclass,
                    rdtype,
                    record,
                    origin=zone.origin,
                    relativize=zone.relativize,
                    relativize_to=zone.origin,
                )
            )
        else:
            raise TypeError("draft records must be Rdata objects or strings")
    if not parsed_records:
        raise InvalidChangeDraft("operation requires at least one RDATA record")
    ttl = operation.ttl if operation.ttl is not None else 0
    return dns.rdataset.from_rdata(ttl, *parsed_records)


def _apply_draft(
    txn: dns.transaction.Transaction,
    zone: dns.zone.Zone,
    draft: ChangeDraft,
) -> None:
    for operation in draft.operations:
        owner, _absolute = _resolve_owner(zone, operation.owner)
        if operation.kind is OperationKind.ADD:
            rdataset = _make_rdataset(zone, operation)
            txn.add(owner, rdataset)
        elif operation.kind is OperationKind.REPLACE:
            rdataset = _make_rdataset(zone, operation)
            txn.replace(owner, rdataset)
        elif operation.kind is OperationKind.DELETE_RDATA:
            rdataset = _make_rdataset(zone, operation)
            txn.delete(owner, rdataset)
        elif operation.kind is OperationKind.DELETE_RDATASET:
            if operation.rdtype is None:
                raise InvalidChangeDraft("delete_rdataset requires an RR type")
            rdtype = dns.rdatatype.RdataType.make(operation.rdtype)
            covers = dns.rdatatype.RdataType.make(operation.covers)
            txn.delete(owner, rdtype, covers)
        elif operation.kind is OperationKind.DELETE_NODE:
            txn.delete(owner)
        else:  # pragma: no cover - enum exhaustiveness
            raise InvalidChangeDraft(f"unknown operation kind: {operation.kind}")


__all__ = [
    "Approval",
    "ChangeControlError",
    "ChangeControlService",
    "ChangeDiff",
    "ChangeDraft",
    "ChangeKind",
    "DelegationIndex",
    "Impact",
    "InvalidChangeDraft",
    "OperationKind",
    "PermissionDenied",
    "PermissionPolicy",
    "PolicyEvaluation",
    "Principal",
    "PublicationResult",
    "RdatasetDiff",
    "RequirementKind",
    "ReviewReport",
    "ReviewRequired",
    "ReviewStatus",
    "Snapshot",
    "StaleChangeBase",
    "VersionRef",
]
