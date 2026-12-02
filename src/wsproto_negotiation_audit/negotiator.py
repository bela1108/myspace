"""
Negotiators that drive wsproto handshakes and record every decision.

The two negotiators share one policy vocabulary and one archive shape, so the
server-side and client-side records for the same connection carry matching
enabled extensions and negotiated parameters.  Selection failures are kept
distinct from legitimate cases where an extension simply was not offered.
"""

from __future__ import annotations

from dataclasses import dataclass

from wsproto.extensions import PerMessageDeflate

from .models import (
    CapabilityReview,
    ExtensionOffer,
    NegotiatedParameters,
    SelectionStatus,
)
from .policy import PerMessageDeflatePolicy, Rejection, ReviewResult
from .reasons import Reason


def _review_from_rejection(
    extension_name: str,
    offer: ExtensionOffer,
    rejection: Rejection,
) -> CapabilityReview:
    return CapabilityReview(
        extension=extension_name,
        status=SelectionStatus.NOT_ENABLED,
        reason=rejection.reason,
        offered_parameters=dict(offer.parameters),
        rejection_explanation=rejection.explanation,
    )


def _enabled_review(
    extension_name: str,
    offer: ExtensionOffer,
    negotiated: NegotiatedParameters,
) -> CapabilityReview:
    return CapabilityReview(
        extension=extension_name,
        status=SelectionStatus.ENABLED,
        reason=Reason.ACCEPTED,
        offered_parameters=dict(offer.parameters),
        negotiated_parameters=negotiated,
    )


@dataclass
class ServerNegotiator:
    """
    Apply business policy while answering a server-side wsproto request.

    Only offers approved by the policy are handed to wsproto's
    :func:`~wsproto.handshake.server_extensions_handshake`, so the wire answer
    and the archive can never disagree.  Unapproved offers are omitted from
    the answer (wsproto treats an omitted extension as not negotiated) and
    archived as selection failures.
    """

    policy: PerMessageDeflatePolicy

    @property
    def allowed_capabilities(self) -> tuple[str, ...]:
        """Capability tokens the business currently allows."""
        if self.policy.enabled:
            return (self.policy.name,)
        return ()

    def review_offers(self, offers: list[ExtensionOffer]) -> list[CapabilityReview]:
        """Review each peer offer plus any allowed capability left unoffered."""
        reviews: list[CapabilityReview] = [self._review_offer(offer) for offer in offers]
        seen_names = {offer.name for offer in offers}

        reviews.extend(
            CapabilityReview(
                extension=capability,
                status=SelectionStatus.NOT_ENABLED,
                reason=Reason.NOT_OFFERED,
            )
            for capability in self.allowed_capabilities
            if capability not in seen_names
        )
        return reviews

    def select_extensions(self, offers: list[ExtensionOffer]) -> list[PerMessageDeflate]:
        """Build the wsproto extension instances for an :class:`AcceptConnection`."""
        selected: list[PerMessageDeflate] = []
        for offer in offers:
            if offer.name != self.policy.name:
                continue
            result = self._policy_review(offer)
            if not result.approved or result.negotiated_parameters is None:
                continue
            negotiated = result.negotiated_parameters
            selected.append(
                PerMessageDeflate(
                    client_no_context_takeover=negotiated.client_no_context_takeover,
                    client_max_window_bits=negotiated.client_max_window_bits,
                    server_no_context_takeover=negotiated.server_no_context_takeover,
                    server_max_window_bits=negotiated.server_max_window_bits,
                ),
            )
        return selected

    def _review_offer(self, offer: ExtensionOffer) -> CapabilityReview:
        if offer.name != self.policy.name:
            return _review_from_rejection(
                extension_name=offer.name,
                offer=offer,
                rejection=Rejection(
                    reason=Reason.REJECTED_UNKNOWN_EXTENSION,
                    explanation=(f"extension {offer.name!r} is not an allowed business capability"),
                ),
            )
        result = self._policy_review(offer)
        if result.rejection is not None:
            return _review_from_rejection(offer.name, offer, result.rejection)
        assert result.negotiated_parameters is not None
        return _enabled_review(offer.name, offer, result.negotiated_parameters)

    def _policy_review(self, offer: ExtensionOffer) -> ReviewResult:
        return self.policy.review(offer)


@dataclass
class ClientNegotiator:
    """
    Review the client side of an already completed wsproto handshake.

    The client extension instances returned in wsproto's
    :class:`~wsproto.events.AcceptConnection` are the source of truth for what
    the server enabled; the original offers explain why everything else was
    not enabled.
    """

    policy: PerMessageDeflatePolicy

    @property
    def allowed_capabilities(self) -> tuple[str, ...]:
        """Capability tokens the business currently allows."""
        if self.policy.enabled:
            return (self.policy.name,)
        return ()

    def review_outcome(
        self,
        offers: list[ExtensionOffer],
        accepted: list[PerMessageDeflate],
    ) -> list[CapabilityReview]:
        """Reconstruct per-capability reviews from the offers and final state."""
        enabled = {extension.name: self._parameters_of(extension) for extension in accepted}
        reviews: list[CapabilityReview] = [
            (_enabled_review(offer.name, offer, enabled[offer.name]) if offer.name in enabled else self._review_unaccepted_offer(offer))
            for offer in offers
        ]
        seen_names = {offer.name for offer in offers}

        reviews.extend(
            CapabilityReview(
                extension=capability,
                status=SelectionStatus.NOT_ENABLED,
                reason=Reason.NOT_OFFERED,
            )
            for capability in self.allowed_capabilities
            if capability not in seen_names and capability not in enabled
        )
        return reviews

    def _review_unaccepted_offer(self, offer: ExtensionOffer) -> CapabilityReview:
        if offer.name != self.policy.name:
            return _review_from_rejection(
                extension_name=offer.name,
                offer=offer,
                rejection=Rejection(
                    reason=Reason.REJECTED_UNKNOWN_EXTENSION,
                    explanation=(f"extension {offer.name!r} is not an allowed business capability"),
                ),
            )
        result = self.policy.review(offer)
        if result.rejection is not None:
            return _review_from_rejection(offer.name, offer, result.rejection)
        # Policy would have allowed it, but the server did not include it in
        # the 101 response, so this is a legitimate server-side non-selection.
        return CapabilityReview(
            extension=offer.name,
            status=SelectionStatus.NOT_ENABLED,
            reason=Reason.NOT_REQUESTED_BY_PEER,
            offered_parameters=dict(offer.parameters),
        )

    @staticmethod
    def _parameters_of(extension: PerMessageDeflate) -> NegotiatedParameters:
        return NegotiatedParameters(
            client_max_window_bits=extension.client_max_window_bits,
            server_max_window_bits=extension.server_max_window_bits,
            client_no_context_takeover=extension.client_no_context_takeover,
            server_no_context_takeover=extension.server_no_context_takeover,
        )
