"""Build a DNS record migration preview with disclosure partitioning.

This module implements the preview workflow used when a subset of records is
moved out of a source (for example a test) zone into a destination (for
example a partner review) zone.  It is built on dnspython's dns.name and
dns.zone interfaces and performs four jobs:

1. Relative-name rebinding -- owner names and name-bearing rdata fields
   (CNAME/NS/PTR/MX/SRV/...) that are relative to the source origin are
   rebased onto the destination origin.  Absolute names outside the source
   zone (external aliases) are preserved.
2. Alias target discovery -- CNAME chains and other name-bearing records
   are followed hop by hop.
3. Closure of supplementary records -- every record at a reached in-zone
   target (such as the A/AAAA records behind a CNAME) is collected so the
   migrated records remain resolvable.
4. Disclosure partitioning -- a configurable policy marks protected
   (confidential) zone suffixes.  A migration item whose closure reaches a
   protected name is held out of the public package and turned into an
   internal audit entry that keeps the real dependency names.  Public output
   is scanned with a fail-closed leak guard so internal names can never be
   emitted on the public ticket.

The entry point is build_preview; the returned MigrationPreview renders the
public zone/package and the internal audit manifest data.
"""

from __future__ import annotations

import dataclasses
import enum
import json
from collections.abc import Collection, Iterable, Mapping
from typing import Any

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdataset
import dns.rdata
import dns.zone
from dns.exception import DNSException

__all__ = [
    "AUDIT_ID_PREFIX",
    "AuditEntry",
    "ChainHop",
    "DisclosurePolicy",
    "Disposition",
    "MigrationError",
    "MigrationItem",
    "MigrationPreview",
    "NameRebinding",
    "ReboundRecord",
    "Seed",
    "build_preview",
    "canonical_name",
    "find_sensitive_leaks",
    "rebind_name",
    "redact_text",
]

#: Default prefix for internal audit entry identifiers.
AUDIT_ID_PREFIX = "AUDIT"

#: Rebinding mode for a name stored relative to the source origin.
MODE_RELATIVE = "relative"
#: Rebinding mode for an absolute name inside the source origin.
MODE_IN_ZONE = "in-zone"
#: Rebinding mode for an absolute name outside the source origin (preserved).
MODE_EXTERNAL = "external"
#: A dependency that falls inside a protected/confidential zone.
MODE_PROTECTED = "protected"

#: Name-bearing rdata attributes that may carry a dependency to follow.
_NAME_ATTRIBUTES = ("target", "exchange")


class MigrationError(DNSException):
    """Raised when a migration preview cannot be built or safely rendered."""


class Disposition(enum.Enum):
    """Disclosure disposition of one migration seed record."""

    #: The full dependency closure is disclosable; the record enters the
    #: public package.
    PUBLIC = "public"
    #: The closure reaches a protected dependency; the record is held for
    #: internal audit and excluded from public output.
    AUDIT = "audit"


def _absolute_name(value: dns.name.Name | str, what: str) -> dns.name.Name:
    """Convert value to an absolute dns.name.Name."""
    if isinstance(value, dns.name.Name):
        name = value
    elif isinstance(value, str):
        name = dns.name.from_text(value)
    else:
        raise MigrationError(f"{what} must be a DNS name or string")
    if not name.is_absolute():
        raise MigrationError(f"{what} must be an absolute name: {name.to_text()}")
    return name


def canonical_name(name: dns.name.Name, source_origin: dns.name.Name) -> dns.name.Name:
    """Return the canonical absolute form of a name stored in a zone.

    Names parsed with relativize=True may be relative to source_origin
    (for example the stored name app means app.source-origin.).  Absolute
    names are returned unchanged.
    """
    return name.derelativize(source_origin)


def rebind_name(
    name: dns.name.Name,
    source_origin: dns.name.Name,
    target_origin: dns.name.Name,
) -> dns.name.Name:
    """Rebase a name from the source zone namespace onto the target origin.

    Relative names and absolute names that are subdomains of source_origin
    are rebound onto target_origin.  Absolute names outside the source
    origin (external aliases, including protected-zone names) are preserved
    unchanged because they are not part of the migrated zone.
    """
    if not name.is_absolute():
        return name.derelativize(target_origin)
    if name.is_subdomain(source_origin):
        return name.relativize(source_origin).derelativize(target_origin)
    return name


def redact_text(text: str, replacements: Mapping[str, str]) -> str:
    """Replace sensitive name strings in text with stable tokens.

    Longer needles are replaced first so that a protected apex and a
    subdomain are both handled deterministically.
    """
    for needle in sorted(replacements, key=len, reverse=True):
        token = replacements[needle]
        if needle:
            text = text.replace(needle, token)
    return text


def find_sensitive_leaks(text: str, sensitive_names: Collection[str]) -> list[str]:
    """Return the sensitive name variants found in text (empty if clean).

    Each stored sensitive name is an absolute FQDN (usually with a trailing
    dot); both the FQDN and its form without the root dot are checked.
    """
    leaks: set[str] = set()
    for needle in sensitive_names:
        if not needle:
            continue
        # Compare without the root label dot so the check matches both
        # trailing-dot FQDN rendering and dotless presentation.
        candidate = needle[:-1] if needle.endswith(".") else needle
        if candidate and candidate in text:
            leaks.add(candidate)
    return sorted(leaks)


@dataclasses.dataclass(frozen=True)
class Seed:
    """One migration ticket entry: an owner name and optional record type.

    The owner follows master-file name semantics: a bare label such as
    portal is relative to the source zone origin and is rebound; a
    trailing-dot FQDN is treated as absolute.  When rdtype is None every
    rdataset at the owner is selected.
    """

    owner: dns.name.Name | str
    rdtype: dns.rdatatype.RdataType | str | None = None


SeedLike = Seed | dns.name.Name | str


@dataclasses.dataclass(frozen=True)
class DisclosurePolicy:
    """Policy deciding which dependency names may appear in public output.

    protected_zones lists absolute zone suffixes owned by confidential
    infrastructure (for example the operations zone).  Any closure node
    inside one of these zones makes the enclosing migration item an audit
    item.
    """

    protected_zones: tuple[dns.name.Name, ...] = ()

    @classmethod
    def create(
        cls, protected_zones: Iterable[dns.name.Name | str] = ()
    ) -> DisclosurePolicy:
        zones = tuple(
            _absolute_name(zone, "protected zone") for zone in protected_zones
        )
        return cls(protected_zones=zones)

    def protected_zone_for(self, name: dns.name.Name) -> dns.name.Name | None:
        """Return the protected suffix containing name, or None."""
        for zone in self.protected_zones:
            if name.is_subdomain(zone):
                return zone
        return None


@dataclasses.dataclass(frozen=True)
class NameRebinding:
    """One source-name to target-name rebinding decision."""

    source: dns.name.Name
    rebound: dns.name.Name
    mode: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.to_text(),
            "rebound": self.rebound.to_text(),
            "mode": self.mode,
        }


@dataclasses.dataclass(frozen=True)
class ChainHop:
    """One record visited in the dependency closure.

    owner is the absolute canonical owner of the record, rdata_text is the
    presentation form of the specific rdata, and when the rdata carries a
    name field attribute (e.g. target) referencing referenced.  relation is
    seed for a ticket record or closure for a supplementary record reached
    while expanding the closure.
    """

    owner: dns.name.Name
    rdtype: dns.rdatatype.RdataType
    rdata_text: str
    relation: str
    attribute: str | None = None
    referenced: dns.name.Name | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner.to_text(),
            "rdtype": dns.rdatatype.to_text(self.rdtype),
            "rdata": self.rdata_text,
            "relation": self.relation,
            "attribute": self.attribute,
            "referenced": (
                self.referenced.to_text() if self.referenced is not None else None
            ),
        }


@dataclasses.dataclass(frozen=True)
class ReboundRecord:
    """A source record rewritten into the destination namespace.

    rdata is a rebuilt immutable rdata whose name fields already point at
    the rebound (absolute, target-namespace) names; source_rdata_text
    preserves the original presentation text for traceability.
    """

    source_owner: dns.name.Name
    owner: dns.name.Name
    rdclass: dns.rdataclass.RdataClass
    rdtype: dns.rdatatype.RdataType
    ttl: int
    rdata: dns.rdata.Rdata
    source_rdata_text: str

    def zone_line(self) -> str:
        """Render the record as one absolute-owner master-file line."""
        return (
            f"{self.owner.to_text()} {self.ttl} "
            f"{dns.rdataclass.to_text(self.rdclass)} "
            f"{dns.rdatatype.to_text(self.rdtype)} {self.rdata.to_text()}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner.to_text(),
            "source_owner": self.source_owner.to_text(),
            "ttl": self.ttl,
            "rdclass": dns.rdataclass.to_text(self.rdclass),
            "rdtype": dns.rdatatype.to_text(self.rdtype),
            "rdata": self.rdata.to_text(),
            "source_rdata": self.source_rdata_text,
        }


@dataclasses.dataclass(frozen=True)
class BlockedDependency:
    """A closure dependency that lands in a protected zone."""

    name: dns.name.Name
    zone: dns.name.Name
    via: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name.to_text(),
            "protected_zone": self.zone.to_text(),
            "via": self.via,
        }


@dataclasses.dataclass(frozen=True)
class MigrationItem:
    """The preview result for one seed entry."""

    index: int
    seed_owner: dns.name.Name
    seed_rdtype: dns.rdatatype.RdataType | None
    status: Disposition
    rebound_seed_owner: dns.name.Name
    hops: tuple[ChainHop, ...]
    bindings: tuple[NameRebinding, ...]
    records: tuple[ReboundRecord, ...]
    blocked: tuple[BlockedDependency, ...]
    reasons: tuple[str, ...]
    audit_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "seed_owner": self.seed_owner.to_text(),
            "seed_rdtype": (
                dns.rdatatype.to_text(self.seed_rdtype)
                if self.seed_rdtype is not None
                else None
            ),
            "status": self.status.value,
            "rebound_seed_owner": self.rebound_seed_owner.to_text(),
            "audit_id": self.audit_id,
            "reasons": list(self.reasons),
            "bindings": [binding.to_dict() for binding in self.bindings],
            "chain": [hop.to_dict() for hop in self.hops],
            "records": [record.to_dict() for record in self.records],
            "blocked": [blocked.to_dict() for blocked in self.blocked],
        }


@dataclasses.dataclass(frozen=True)
class AuditEntry:
    """An internal-audit work item for a non-disclosable migration dependency."""

    audit_id: str
    seed_owner: str
    seed_rdtype: str
    reasons: tuple[str, ...]
    protected_zones: tuple[str, ...]
    chain: tuple[ChainHop, ...]
    blocked_names: tuple[str, ...]
    recommended_action: str
    public_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "seed_owner": self.seed_owner,
            "seed_rdtype": self.seed_rdtype,
            "reasons": list(self.reasons),
            "protected_zones": list(self.protected_zones),
            "blocked_names": list(self.blocked_names),
            "recommended_action": self.recommended_action,
            "public_summary": self.public_summary,
            "chain": [hop.to_dict() for hop in self.chain],
        }


@dataclasses.dataclass(frozen=True)
class MigrationPreview:
    """Complete migration preview: public package plus internal audit list."""

    source_origin: dns.name.Name
    target_origin: dns.name.Name
    protected_zones: tuple[dns.name.Name, ...]
    items: tuple[MigrationItem, ...]
    public_records: tuple[ReboundRecord, ...]
    audit_entries: tuple[AuditEntry, ...]
    sensitive_names: frozenset[str]

    @property
    def public_items(self) -> tuple[MigrationItem, ...]:
        return tuple(item for item in self.items if item.status is Disposition.PUBLIC)

    @property
    def audit_items(self) -> tuple[MigrationItem, ...]:
        return tuple(item for item in self.items if item.status is Disposition.AUDIT)

    def render_public_zone(self) -> str:
        """Render the partner-ready zone master file (public closure records)."""
        lines = [
            "; DNS migration preview - public package",
            f"; source origin: {self.source_origin.to_text()} "
            f"-> target origin: {self.target_origin.to_text()}",
            f"$ORIGIN {self.target_origin.to_text()}",
            "$TTL 300",
        ]
        lines.extend(record.zone_line() for record in self.public_records)
        return "\n".join(lines) + "\n"

    def public_manifest(self) -> dict[str, Any]:
        """Build the JSON-serializable public ticket manifest."""
        return {
            "schema": "dnspython.migration-preview/public-package/v1",
            "source_origin": self.source_origin.to_text(),
            "target_origin": self.target_origin.to_text(),
            "counts": {
                "seeds": len(self.items),
                "public_items": len(self.public_items),
                "audit_items_pending_internal_review": len(self.audit_items),
                "public_records": len(self.public_records),
            },
            "items": [item.to_dict() for item in self.public_items],
            "records": [record.to_dict() for record in self.public_records],
        }

    def audit_manifest(self) -> dict[str, Any]:
        """Build the JSON-serializable internal audit manifest."""
        return {
            "schema": "dnspython.migration-preview/audit-list/v1",
            "classification": "internal-audit",
            "source_origin": self.source_origin.to_text(),
            "target_origin": self.target_origin.to_text(),
            "protected_zones": [zone.to_text() for zone in self.protected_zones],
            "entries": [entry.to_dict() for entry in self.audit_entries],
        }

    def render_public_manifest(self) -> str:
        return json.dumps(self.public_manifest(), ensure_ascii=False, indent=2) + "\n"

    def render_audit_manifest(self) -> str:
        return json.dumps(self.audit_manifest(), ensure_ascii=False, indent=2) + "\n"

    def assert_public_clean(self) -> None:
        """Fail closed if any sensitive dependency name reaches public output."""
        public_text = self.render_public_zone() + self.render_public_manifest()
        leaks = find_sensitive_leaks(public_text, self.sensitive_names)
        if leaks:
            raise MigrationError(
                "public migration output contains non-disclosable dependency "
                f"names: {', '.join(leaks)}"
            )


def _iter_name_fields(
    rdata: dns.rdata.Rdata,
) -> Iterable[tuple[str, dns.name.Name]]:
    for attribute in _NAME_ATTRIBUTES:
        value = getattr(rdata, attribute, None)
        if isinstance(value, dns.name.Name):
            yield attribute, value


def _coerce_seed(seed: SeedLike) -> Seed:
    if isinstance(seed, Seed):
        return seed
    return Seed(owner=seed)


class _PreviewBuilder:
    def __init__(
        self,
        zone: dns.zone.Zone,
        target_origin: dns.name.Name,
        policy: DisclosurePolicy,
        audit_id_prefix: str,
    ) -> None:
        if zone.origin is None:
            raise MigrationError("source zone has no origin")
        self.zone = zone
        self.source_origin = zone.origin
        self.target_origin = target_origin
        self.policy = policy
        self.audit_id_prefix = audit_id_prefix
        self._audit_counter = 0

    def build(self, seeds: Iterable[SeedLike]) -> MigrationPreview:
        items: list[MigrationItem] = []
        for index, seed_like in enumerate(seeds, start=1):
            seed = _coerce_seed(seed_like)
            items.append(self._build_item(index, seed))

        public_records = self._aggregate_public_records(items)
        sensitive_names = self._collect_sensitive_names(items)
        token_map = self._build_redaction_map(sensitive_names)
        audit_entries = self._build_audit_entries(items, token_map)

        return MigrationPreview(
            source_origin=self.source_origin,
            target_origin=self.target_origin,
            protected_zones=self.policy.protected_zones,
            items=tuple(items),
            public_records=tuple(public_records),
            audit_entries=tuple(audit_entries),
            sensitive_names=frozenset(sensitive_names),
        )

    def _resolve_seed_owner(self, owner: dns.name.Name | str) -> dns.name.Name:
        if isinstance(owner, dns.name.Name):
            return canonical_name(owner, self.source_origin)
        # Master-file semantics: bare labels are relative to the source
        # origin; a trailing-dot name is absolute.
        return dns.name.from_text(owner, self.source_origin)

    def _binding(
        self, canonical: dns.name.Name, stored: dns.name.Name | None = None
    ) -> NameRebinding:
        source_name = stored if stored is not None else canonical
        rebound = rebind_name(source_name, self.source_origin, self.target_origin)
        if self.policy.protected_zone_for(canonical) is not None:
            mode = MODE_PROTECTED
        elif stored is not None and not stored.is_absolute():
            mode = MODE_RELATIVE
        elif canonical.is_subdomain(self.source_origin):
            mode = MODE_IN_ZONE
        else:
            mode = MODE_EXTERNAL
        return NameRebinding(source=canonical, rebound=rebound, mode=mode)

    def _rebind_rdata(self, rdata: dns.rdata.Rdata) -> dns.rdata.Rdata:
        replacements: dict[str, dns.name.Name] = {}
        for attribute, name in _iter_name_fields(rdata):
            replacements[attribute] = rebind_name(
                name, self.source_origin, self.target_origin
            )
        if replacements:
            return rdata.replace(**replacements)
        return rdata

    def _build_item(self, index: int, seed: Seed) -> MigrationItem:
        seed_owner = self._resolve_seed_owner(seed.owner)
        seed_rdtype: dns.rdatatype.RdataType | None = None
        if seed.rdtype is not None:
            seed_rdtype = dns.rdatatype.RdataType.make(seed.rdtype)

        node = self.zone.get(seed_owner)
        if node is None:
            raise MigrationError(
                f"seed owner {seed_owner.to_text()} is not present in source zone"
            )

        if seed_rdtype is not None:
            rdataset = node.get_rdataset(self.zone.rdclass, seed_rdtype)
            if rdataset is None:
                rdtype_text = dns.rdatatype.to_text(seed_rdtype)
                raise MigrationError(
                    f"seed {seed_owner.to_text()} has no {rdtype_text} rdataset"
                )
            seed_rdatasets = [rdataset]
        else:
            seed_rdatasets = list(node.rdatasets)
        if not seed_rdatasets:
            raise MigrationError(f"seed owner {seed_owner.to_text()} has no rdatasets")

        hops: list[ChainHop] = []
        records: list[ReboundRecord] = []
        blocked: list[BlockedDependency] = []
        bindings: dict[str, NameRebinding] = {}
        seen_nodes: set[str] = {seed_owner.to_text()}
        queue: list[tuple[dns.name.Name, dns.rdataset.Rdataset, str]] = [
            (seed_owner, rdataset, "seed") for rdataset in seed_rdatasets
        ]

        while queue:
            owner_abs, rdataset, relation = queue.pop(0)
            owner_binding = self._binding(owner_abs)
            bindings.setdefault(owner_binding.source.to_text(), owner_binding)

            for rdata in rdataset:
                rebound_rdata = self._rebind_rdata(rdata)
                records.append(
                    ReboundRecord(
                        source_owner=owner_abs,
                        owner=rebind_name(
                            owner_abs, self.source_origin, self.target_origin
                        ),
                        rdclass=rdataset.rdclass,
                        rdtype=rdataset.rdtype,
                        ttl=rdataset.ttl,
                        rdata=rebound_rdata,
                        source_rdata_text=rdata.to_text(),
                    )
                )

                name_refs = list(_iter_name_fields(rdata))
                if not name_refs:
                    hops.append(
                        ChainHop(
                            owner=owner_abs,
                            rdtype=rdataset.rdtype,
                            rdata_text=rdata.to_text(),
                            relation=relation,
                        )
                    )
                    continue

                for attribute, stored_name in name_refs:
                    referenced = canonical_name(stored_name, self.source_origin)
                    binding = self._binding(referenced, stored=stored_name)
                    bindings.setdefault(binding.source.to_text(), binding)

                    protected_zone = self.policy.protected_zone_for(referenced)
                    if protected_zone is not None:
                        blocked.append(
                            BlockedDependency(
                                name=referenced,
                                zone=protected_zone,
                                via=(
                                    f"{dns.rdatatype.to_text(rdataset.rdtype)} "
                                    f"{attribute} at {owner_abs.to_text()}"
                                ),
                            )
                        )
                        hops.append(
                            ChainHop(
                                owner=owner_abs,
                                rdtype=rdataset.rdtype,
                                rdata_text=rdata.to_text(),
                                relation=relation,
                                attribute=attribute,
                                referenced=referenced,
                            )
                        )
                        continue

                    hops.append(
                        ChainHop(
                            owner=owner_abs,
                            rdtype=rdataset.rdtype,
                            rdata_text=rdata.to_text(),
                            relation=relation,
                            attribute=attribute,
                            referenced=referenced,
                        )
                    )

                    if referenced.is_subdomain(self.source_origin):
                        node_key = referenced.to_text()
                        if node_key in seen_nodes:
                            continue
                        target_node = self.zone.get(referenced)
                        if target_node is None:
                            continue
                        seen_nodes.add(node_key)
                        for target_rdataset in target_node.rdatasets:
                            queue.append((referenced, target_rdataset, "closure"))

        blocked_unique = tuple(dict.fromkeys(blocked))
        reasons = tuple(
            dict.fromkeys(
                f"alias closure reaches protected zone {dep.zone.to_text()} "
                f"via {dep.name.to_text()}"
                for dep in blocked_unique
            )
        )

        audit_id: str | None = None
        status = Disposition.PUBLIC
        if blocked_unique:
            status = Disposition.AUDIT
            self._audit_counter += 1
            audit_id = f"{self.audit_id_prefix}-{self._audit_counter:03d}"

        return MigrationItem(
            index=index,
            seed_owner=seed_owner,
            seed_rdtype=seed_rdtype,
            status=status,
            rebound_seed_owner=rebind_name(
                seed_owner, self.source_origin, self.target_origin
            ),
            hops=tuple(hops),
            bindings=tuple(bindings.values()),
            records=tuple(records),
            blocked=blocked_unique,
            reasons=reasons,
            audit_id=audit_id,
        )

    def _aggregate_public_records(
        self, items: Iterable[MigrationItem]
    ) -> list[ReboundRecord]:
        aggregated: list[ReboundRecord] = []
        seen: set[tuple[str, int, int, str]] = set()
        for item in items:
            if item.status is not Disposition.PUBLIC:
                continue
            for record in item.records:
                key = (
                    record.owner.to_text(),
                    record.rdclass,
                    record.rdtype,
                    record.rdata.to_text(),
                )
                if key in seen:
                    continue
                seen.add(key)
                aggregated.append(record)
        return aggregated

    def _collect_sensitive_names(self, items: Iterable[MigrationItem]) -> list[str]:
        sensitive: list[str] = []
        seen: set[str] = set()

        def add(name: dns.name.Name) -> None:
            text = name.to_text()
            if text not in seen:
                seen.add(text)
                sensitive.append(text)

        for item in items:
            if item.status is not Disposition.AUDIT:
                continue
            add(item.seed_owner)
            for hop in item.hops:
                add(hop.owner)
                if hop.referenced is not None:
                    add(hop.referenced)
            for dependency in item.blocked:
                add(dependency.name)
                add(dependency.zone)
        for zone in self.policy.protected_zones:
            add(zone)
        return sensitive

    def _build_redaction_map(self, sensitive_names: list[str]) -> dict[str, str]:
        return {
            name: f"REDACTED_INTERNAL_{index:02d}"
            for index, name in enumerate(sensitive_names, start=1)
        }

    def _build_audit_entries(
        self,
        items: Iterable[MigrationItem],
        token_map: Mapping[str, str],
    ) -> list[AuditEntry]:
        entries: list[AuditEntry] = []
        for item in items:
            if item.status is not Disposition.AUDIT or item.audit_id is None:
                continue
            blocked_names = tuple(
                dict.fromkeys(dep.name.to_text() for dep in item.blocked)
            )
            protected_zones = tuple(
                dict.fromkeys(dep.zone.to_text() for dep in item.blocked)
            )
            seed_rdtype = (
                dns.rdatatype.to_text(item.seed_rdtype)
                if item.seed_rdtype is not None
                else "ANY"
            )
            raw_summary = (
                f"Migration record {item.seed_owner.to_text()} "
                f"({seed_rdtype}) cannot be published because its alias "
                f"closure depends on restricted name(s): "
                f"{', '.join(blocked_names)}."
            )
            entries.append(
                AuditEntry(
                    audit_id=item.audit_id,
                    seed_owner=item.seed_owner.to_text(),
                    seed_rdtype=seed_rdtype,
                    reasons=item.reasons,
                    protected_zones=protected_zones,
                    chain=item.hops,
                    blocked_names=blocked_names,
                    recommended_action=(
                        "Hold the record out of the partner package; route the "
                        "alias to an approved public target or obtain written "
                        "disclosure approval for the protected dependency, "
                        "then re-run the preview."
                    ),
                    public_summary=redact_text(raw_summary, token_map),
                )
            )
        return entries


def build_preview(
    zone: dns.zone.Zone,
    seeds: Iterable[SeedLike],
    target_origin: dns.name.Name | str,
    protected_zones: DisclosurePolicy | Iterable[dns.name.Name | str] = (),
    *,
    audit_id_prefix: str = AUDIT_ID_PREFIX,
) -> MigrationPreview:
    """Build a MigrationPreview for zone.

    :param zone: Source zone parsed with dns.zone.from_text and
        relativize=True (the default).  Its origin is the source origin.
    :param seeds: Migration ticket entries; each is an owner name (str or
        dns.name.Name) or a Seed.  Bare labels are relative to the zone
        origin and are rebound to target_origin.
    :param target_origin: Absolute origin of the destination (partner
        review) zone.
    :param protected_zones: A DisclosurePolicy or an iterable of protected
        zone suffixes whose dependency names are non-disclosable.
    :param audit_id_prefix: Prefix for internal audit identifiers.
    :returns: The completed preview with public records and audit entries.
    :raises MigrationError: if a seed is missing or the inputs are invalid.
    """
    if isinstance(protected_zones, DisclosurePolicy):
        policy = protected_zones
    else:
        policy = DisclosurePolicy.create(protected_zones)
    target = _absolute_name(target_origin, "target origin")
    builder = _PreviewBuilder(zone, target, policy, audit_id_prefix)
    return builder.build(seeds)
