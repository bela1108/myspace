"""Purpose-granular attestation for generated URIs.

This module lets a link generator (for example, a reporting system that
builds links from a fixed source) prove locally that it only operates
within its approved scope. Permits are granted per *purpose* (such as
"preview" or "export") and record the approved generation
parameters (schemes, hosts, and path prefixes), the approval rule, and
the full approval history. Different purposes may share the same host,
and revoking one purpose's permit never affects another purpose's
ability to reconcile its own generated links.
"""

import dataclasses
import typing as t

from . import uri
from .api import uri_reference
from .builder import URIBuilder

__all__ = (
    "ApprovalRule",
    "PermitError",
    "PermitLedger",
    "PurposePermit",
    "ScopedBuilder",
)


class PermitError(Exception):
    """Raised when generation happens outside the attested scope."""


@dataclasses.dataclass(frozen=True)
class ApprovalRule:
    """Approval rule under which a permit was granted."""

    rule_id: str
    approver: str


def _path_matches(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


@dataclasses.dataclass(frozen=True)
class PurposePermit:
    """Permit describing the attested generation scope of one purpose."""

    purpose: str
    schemes: t.Tuple[str, ...]
    hosts: t.Tuple[str, ...]
    path_prefixes: t.Tuple[str, ...]
    rule: ApprovalRule
    granted_at: str
    revoked_at: t.Optional[str] = None

    @property
    def is_active(self) -> bool:
        """Whether this permit has not been revoked."""
        return self.revoked_at is None

    def allows(self, reference: uri.URIReference) -> bool:
        """Whether the reference falls within this permit's scope."""
        if not self.is_active:
            return False
        scheme = (reference.scheme or "").lower()
        host = (reference.host or "").lower()
        path = reference.path or "/"
        return (
            scheme in self.schemes
            and host in self.hosts
            and any(
                _path_matches(path, prefix) for prefix in self.path_prefixes
            )
        )


class PermitLedger:
    """Append-only local ledger of per-purpose permits and approvals."""

    def __init__(self) -> None:
        """Initialize an empty ledger."""
        self._permits: t.Dict[str, t.List[PurposePermit]] = {}

    def grant(
        self,
        purpose: str,
        *,
        hosts: t.Iterable[str],
        rule: ApprovalRule,
        granted_at: str,
        schemes: t.Iterable[str] = ("https",),
        path_prefixes: t.Iterable[str] = ("/",),
    ) -> PurposePermit:
        """Grant a permit for a purpose, recording its approval rule."""
        if self.active_permit(purpose) is not None:
            raise PermitError(
                "purpose {!r} already has an active permit".format(purpose)
            )
        permit = PurposePermit(
            purpose=purpose,
            schemes=tuple(scheme.lower() for scheme in schemes),
            hosts=tuple(host.lower() for host in hosts),
            path_prefixes=tuple(path_prefixes),
            rule=rule,
            granted_at=granted_at,
        )
        self._permits.setdefault(purpose, []).append(permit)
        return permit

    def revoke(self, purpose: str, *, revoked_at: str) -> PurposePermit:
        """Revoke the active permit for a purpose, keeping its history."""
        permit = self.active_permit(purpose)
        if permit is None:
            raise PermitError(
                "purpose {!r} has no active permit to revoke".format(purpose)
            )
        revoked = dataclasses.replace(permit, revoked_at=revoked_at)
        self._permits[purpose][-1] = revoked
        return revoked

    def active_permit(self, purpose: str) -> t.Optional[PurposePermit]:
        """Return the active permit for a purpose, if any."""
        permits = self._permits.get(purpose)
        if not permits:
            return None
        latest = permits[-1]
        return latest if latest.is_active else None

    def history(self, purpose: str) -> t.List[PurposePermit]:
        """Return the full approval history for a purpose."""
        return list(self._permits.get(purpose, ()))

    def proof(self, purpose: str) -> t.Dict[str, t.Any]:
        """Build the local proof for a single purpose.

        The proof covers the generation parameters, the approval rule,
        and the full approval history of the purpose. It is independent
        of every other purpose, so revoking one purpose's permit leaves
        the proofs of the remaining purposes intact.
        """
        permits = self._permits.get(purpose)
        if not permits:
            raise PermitError(
                "no permits recorded for purpose {!r}".format(purpose)
            )
        latest = permits[-1]
        return {
            "purpose": purpose,
            "active": latest.is_active,
            "parameters": {
                "schemes": list(latest.schemes),
                "hosts": list(latest.hosts),
                "path_prefixes": list(latest.path_prefixes),
            },
            "rule": {
                "rule_id": latest.rule.rule_id,
                "approver": latest.rule.approver,
            },
            "history": [
                {
                    "granted_at": permit.granted_at,
                    "revoked_at": permit.revoked_at,
                    "rule_id": permit.rule.rule_id,
                    "approver": permit.rule.approver,
                }
                for permit in permits
            ],
        }

    def reconcile(
        self,
        purpose: str,
        references: t.Iterable[t.Union[uri.URIReference, str]],
    ) -> t.Dict[str, t.Any]:
        """Reconcile generated URIs against the purpose's active permit."""
        permit = self.active_permit(purpose)
        results = []
        for reference in references:
            if isinstance(reference, str):
                reference = uri_reference(reference)
            allowed = permit is not None and permit.allows(reference)
            results.append({"uri": reference.unsplit(), "allowed": allowed})
        return {
            "purpose": purpose,
            "permit_active": permit is not None,
            "compliant": all(item["allowed"] for item in results),
            "results": results,
        }


class ScopedBuilder:
    """URI builder restricted to the attested scope of a single purpose."""

    def __init__(
        self,
        ledger: PermitLedger,
        purpose: str,
        builder: t.Optional[URIBuilder] = None,
    ) -> None:
        """Initialize the scoped builder for a ledger and purpose."""
        self.ledger = ledger
        self.purpose = purpose
        self.builder = builder if builder is not None else URIBuilder()

    def finalize(self) -> uri.URIReference:
        """Finalize the URI, verifying it against the active permit."""
        reference = self.builder.finalize()
        permit = self.ledger.active_permit(self.purpose)
        if permit is None:
            raise PermitError(
                "no active permit for purpose {!r}".format(self.purpose)
            )
        if not permit.allows(reference):
            raise PermitError(
                "URI {!r} is outside the attested scope of purpose "
                "{!r}".format(reference.unsplit(), self.purpose)
            )
        return reference

    def geturl(self) -> str:
        """Finalize and return the URI as a string."""
        return self.finalize().unsplit()
