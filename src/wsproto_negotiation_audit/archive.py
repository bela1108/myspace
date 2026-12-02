"""
Build, identify and compare reviewable negotiation archives.

An archive is a pair of :class:`~wsproto_negotiation_audit.models.NegotiationRecord`
objects: one for the server side and one for the client side.  Both share a
deterministic ``negotiation_id`` derived from the business-allowed
capabilities and the parsed offers, so an integration team can confirm that
the two sides describe the very same negotiation and reached the same
enabled extensions and parameters.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .models import CapabilityReview, ExtensionOffer, NegotiationRecord

if TYPE_CHECKING:
    from wsproto.extensions import PerMessageDeflate

    from .negotiator import ClientNegotiator, ServerNegotiator


def negotiation_fingerprint(
    allowed_capabilities: tuple[str, ...],
    offers: list[ExtensionOffer],
) -> str:
    """Compute the shared id for one negotiation from non-sensitive inputs."""
    payload = {
        "allowed_capabilities": list(allowed_capabilities),
        "offers": [offer.to_dict() for offer in offers],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def _record(
    side: str,
    peer_version: str,
    allowed_capabilities: tuple[str, ...],
    offers: list[ExtensionOffer],
    reviews: list[CapabilityReview],
) -> NegotiationRecord:
    enabled = tuple(review.extension for review in reviews if review.status.value == "enabled")
    return NegotiationRecord(
        side=side,
        negotiation_id=negotiation_fingerprint(allowed_capabilities, offers),
        peer_version=peer_version,
        allowed_capabilities=allowed_capabilities,
        reviews=tuple(reviews),
        enabled_extensions=enabled,
    )


def build_server_record(
    negotiator: ServerNegotiator,
    offers: list[ExtensionOffer],
    peer_version: str,
) -> NegotiationRecord:
    """Build the server-side record for a parsed set of client offers."""
    reviews = negotiator.review_offers(offers)
    return _record(
        side="server",
        peer_version=peer_version,
        allowed_capabilities=negotiator.allowed_capabilities,
        offers=offers,
        reviews=reviews,
    )


def build_client_record(
    negotiator: ClientNegotiator,
    offers: list[ExtensionOffer],
    accepted: list[PerMessageDeflate],
    peer_version: str,
) -> NegotiationRecord:
    """Build the client-side record from offers and the server's 101 answer."""
    reviews = negotiator.review_outcome(offers, accepted)
    return _record(
        side="client",
        peer_version=peer_version,
        allowed_capabilities=negotiator.allowed_capabilities,
        offers=offers,
        reviews=reviews,
    )


@dataclass(frozen=True)
class NegotiationArchive:
    """The matched pair of records describing one negotiation."""

    server: NegotiationRecord
    client: NegotiationRecord

    def __post_init__(self) -> None:
        if self.server.negotiation_id != self.client.negotiation_id:
            msg = "server and client records do not belong to the same negotiation"
            raise ValueError(msg)

    def conclusions_match(self) -> bool:
        """
        Return whether both sides confirm the same per-capability conclusions.

        The comparison covers the enabled extensions, their negotiated
        parameters and every non-selection reason, so a selection failure can
        never be confused with a legitimate non-enablement when the two teams
        compare archives.
        """
        server_keys = {review.extension: self._review_key(review) for review in self.server.reviews}
        client_keys = {review.extension: self._review_key(review) for review in self.client.reviews}
        return server_keys == client_keys

    @staticmethod
    def _review_key(review: CapabilityReview) -> tuple[Any, ...]:
        negotiated = None if review.negotiated_parameters is None else review.negotiated_parameters.to_dict()
        return (
            review.status.value,
            review.reason.value,
            negotiated,
            review.rejection_explanation,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic, JSON-friendly archive representation."""
        return {
            "negotiation_id": self.server.negotiation_id,
            "conclusions_match": self.conclusions_match(),
            "server": self.server.to_dict(),
            "client": self.client.to_dict(),
        }


def build_server_archive(
    negotiator: ServerNegotiator,
    offers: list[ExtensionOffer],
    peer_version: str,
) -> tuple[NegotiationRecord, list[PerMessageDeflate]]:
    """Review offers and return the record plus wsproto extensions to accept."""
    record = build_server_record(negotiator, offers, peer_version)
    return record, negotiator.select_extensions(offers)


def build_client_archive(
    negotiator: ClientNegotiator,
    offers: list[ExtensionOffer],
    accepted: list[PerMessageDeflate],
    peer_version: str,
) -> NegotiationRecord:
    """Build the client-side record after wsproto finalized the 101 answer."""
    return build_client_record(negotiator, offers, accepted, peer_version)
