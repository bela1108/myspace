from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from django.http import HttpRequest


# Reasons recorded on each directive-level lease decision.
LEASE_APPLIED = "lease-applied"
LEASE_EXPIRED = "lease-expired"
LEASE_NOT_STARTED = "lease-not-started"
LEASE_TENANT_MISMATCH = "lease-tenant-mismatch"
LEASE_SUPERSEDED = "lease-superseded"

# Reasons recorded when no lease is (or can be) applied to a response.
TENANT_UNMARKED = "tenant-unmarked"
NO_LEASES = "no-leases"
GLOBAL_ONLY = "global-only"


def utc_now() -> datetime:
    """Default clock. Returns a timezone-aware datetime in UTC."""
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    """Normalize datetimes to timezone-aware UTC datetimes.

    Naive datetimes are assumed to already be in UTC, which keeps lease
    evaluation deterministic and independent of the host machine's local
    timezone (for example when a test machine's clock is moved backwards).
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class Lease:
    """A time-boxed approval that relaxes one directive for one tenant.

    ``lease_id`` identifies the temporary approval so it can be joined with
    the entry in the CSP violation report pipeline.
    ``tenant`` is the tenant identifier the approval was granted to.
    ``directive`` is the single resource directive the approval affects,
    e.g. ``"style-src"``.
    ``sources`` are the CSP source values appended to the directive.
    ``valid_from``/``valid_until`` bound the lease's lifetime. Naive
    datetimes are interpreted as UTC.
    ``granted_against_generation`` records which global policy generation
    was active when the lease was granted.
    """

    lease_id: str
    tenant: str
    directive: str
    sources: tuple[str, ...] | list[str]
    valid_from: datetime
    valid_until: datetime
    granted_against_generation: int | None = None

    def __post_init__(self) -> None:
        if not self.lease_id:
            raise ValueError("Lease.lease_id must not be empty.")
        if not self.tenant:
            raise ValueError("Lease.tenant must not be empty.")
        if not self.directive:
            raise ValueError("Lease.directive must not be empty.")
        if not self.sources:
            raise ValueError("Lease.sources must not be empty.")
        if as_utc(self.valid_until) <= as_utc(self.valid_from):
            raise ValueError("Lease.valid_until must be later than valid_from.")

    @property
    def source_tuple(self) -> tuple[str, ...]:
        return tuple(self.sources)


@dataclass(frozen=True)
class DirectiveDecision:
    """The outcome of evaluating one lease against one response."""

    lease_id: str
    tenant: str
    directive: str
    sources: tuple[str, ...]
    reason: str
    applied: bool
    granted_against_generation: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "tenant": self.tenant,
            "directive": self.directive,
            "sources": list(self.sources),
            "reason": self.reason,
            "applied": self.applied,
            "granted_against_generation": self.granted_against_generation,
        }


@dataclass(frozen=True)
class PolicyChannelAudit:
    """Audit information for one policy channel (enforced or report-only)."""

    generation: int
    reason: str
    lease_decisions: tuple[DirectiveDecision, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "reason": self.reason,
            "lease_decisions": [decision.to_dict() for decision in self.lease_decisions],
        }


@dataclass(frozen=True)
class PolicyAudit:
    """The complete, immutable record attached to every adjudicated response.

    The same record covers both the enforced channel (where temporary leases
    may relax a directive) and the report-only channel (which always tracks
    the global template), so reports can correlate which temporary approval
    and which global rule generation acted on the same page.
    """

    evaluated_at: datetime
    tenant: str | None
    enforced: PolicyChannelAudit
    report_only: PolicyChannelAudit

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated_at": self.evaluated_at.isoformat(),
            "tenant": self.tenant,
            "enforced": self.enforced.to_dict(),
            "report_only": self.report_only.to_dict(),
        }


@dataclass(frozen=True)
class LeaseEvaluation:
    """Result of evaluating all candidate leases for one response."""

    update: dict[str, tuple[str, ...]]
    decisions: tuple[DirectiveDecision, ...]
    reason: str


class LeaseProvider(Protocol):
    """Supply the leases that are candidates for a given request/response.

    Implementations typically look up active temporary approvals for the
    request's tenant from a database, cache or configuration store.
    """

    def get_leases(
        self,
        request: HttpRequest,
        tenant: str,
        at: datetime,
    ) -> tuple[Lease, ...] | list[Lease]: ...


def evaluate_leases(
    leases: tuple[Lease, ...] | list[Lease],
    tenant: str | None,
    at: datetime,
) -> LeaseEvaluation:
    """Adjudicate candidate leases for one response.

    A single ``at`` timestamp is used for every decision so that an expiry
    crossing while a response is being generated cannot produce a mixed
    verdict, and moving the test clock backwards cannot rewrite records for
    responses that were already emitted.

    Within one response the first still-valid matching lease for a directive
    wins; later leases for the same directive are recorded as superseded.
    """
    evaluated_at = as_utc(at)

    if not tenant:
        return LeaseEvaluation(update={}, decisions=(), reason=TENANT_UNMARKED)
    if not leases:
        return LeaseEvaluation(update={}, decisions=(), reason=NO_LEASES)

    update: dict[str, tuple[str, ...]] = {}
    decisions: list[DirectiveDecision] = []

    for lease in leases:
        reason: str | None = None
        if lease.tenant != tenant:
            reason = LEASE_TENANT_MISMATCH
        elif as_utc(lease.valid_from) > evaluated_at:
            reason = LEASE_NOT_STARTED
        elif as_utc(lease.valid_until) <= evaluated_at:
            reason = LEASE_EXPIRED

        if reason is None:
            if lease.directive in update:
                reason = LEASE_SUPERSEDED
            else:
                update[lease.directive] = lease.source_tuple
                reason = LEASE_APPLIED

        assert reason is not None
        decisions.append(
            DirectiveDecision(
                lease_id=lease.lease_id,
                tenant=lease.tenant,
                directive=lease.directive,
                sources=lease.source_tuple,
                reason=reason,
                applied=reason == LEASE_APPLIED,
                granted_against_generation=lease.granted_against_generation,
            )
        )

    reason = GLOBAL_ONLY if not update else LEASE_APPLIED
    return LeaseEvaluation(update=update, decisions=tuple(decisions), reason=reason)


class StaticLeaseProvider:
    """A simple in-memory provider, useful for tests and static configuration."""

    def __init__(self, leases: tuple[Lease, ...] | list[Lease] | None = None) -> None:
        self._leases: tuple[Lease, ...] = tuple(leases or ())

    def get_leases(
        self,
        request: HttpRequest,
        tenant: str,
        at: datetime,
    ) -> tuple[Lease, ...]:
        del request, at  # The static provider filters by tenant only.
        return tuple(lease for lease in self._leases if lease.tenant == tenant)
