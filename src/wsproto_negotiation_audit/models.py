"""
Structured data model for extension negotiation archives.

Every model is JSON serializable via :meth:`to_dict` and contains only parsed
extension data: raw header values, cookies and other HTTP headers are not part
of the model and therefore cannot be archived by accident.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .reasons import Reason


class SelectionStatus(str, Enum):
    """Outcome of a single capability negotiation."""

    ENABLED = "enabled"
    NOT_ENABLED = "not_enabled"

    @property
    def is_failure(self) -> bool:
        """Whether the status is a selection failure rather than a legal skip."""
        return self is SelectionStatus.NOT_ENABLED


@dataclass(frozen=True)
class ExtensionOffer:
    """
    A parsed ``Sec-WebSocket-Extensions`` offer (one comma-separated item).

    :param name: Extension token, e.g. ``permessage-deflate``.
    :param parameters: Parsed parameter mapping.  Bare parameters map to
        ``True``; valued parameters map to their parsed scalar value.
    :param parse_error: Structural problem detected while parsing, if any.
    """

    name: str
    parameters: dict[str, Any] = field(default_factory=dict)
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation without raw header text."""
        return {
            "name": self.name,
            "parameters": dict(self.parameters),
            "parse_error": self.parse_error,
        }


@dataclass(frozen=True)
class NegotiatedParameters:
    """
    The parameters both sides actually agreed on for an enabled extension.

    Fields are normalized so that a server and client archive describing the
    same connection compare equal regardless of who generated them.
    """

    client_max_window_bits: int
    server_max_window_bits: int
    client_no_context_takeover: bool
    server_no_context_takeover: bool

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "client_max_window_bits": self.client_max_window_bits,
            "client_no_context_takeover": self.client_no_context_takeover,
            "server_max_window_bits": self.server_max_window_bits,
            "server_no_context_takeover": self.server_no_context_takeover,
        }


@dataclass(frozen=True)
class CapabilityReview:
    """
    Per-capability audit entry: what was offered and what was decided.

    A rejection explanation is present only when the peer *deliberately*
    submitted a parameter that business policy does not approve
    (``reason.is_failure`` is true).  Legitimate non-enablement never carries
    one.
    """

    extension: str
    status: SelectionStatus
    reason: Reason
    offered_parameters: dict[str, Any] = field(default_factory=dict)
    negotiated_parameters: NegotiatedParameters | None = None
    rejection_explanation: str | None = None

    def __post_init__(self) -> None:
        if self.reason.is_failure:
            if not self.rejection_explanation:
                msg = "selection failures require a rejection explanation"
                raise ValueError(msg)
        elif self.rejection_explanation is not None:
            msg = "only rejected parameters may carry a rejection explanation"
            raise ValueError(msg)
        if self.status is SelectionStatus.ENABLED:
            if self.negotiated_parameters is None:
                msg = "enabled capabilities require negotiated parameters"
                raise ValueError(msg)
        elif self.negotiated_parameters is not None:
            msg = "non-enabled capabilities cannot carry negotiated parameters"
            raise ValueError(msg)

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "extension": self.extension,
            "negotiated_parameters": (None if self.negotiated_parameters is None else self.negotiated_parameters.to_dict()),
            "offered_parameters": dict(self.offered_parameters),
            "reason": self.reason.value,
            "rejection_explanation": self.rejection_explanation,
            "status": self.status.value,
        }


@dataclass(frozen=True)
class NegotiationRecord:
    """One side's complete, self-contained conclusion for a negotiation."""

    side: str
    negotiation_id: str
    peer_version: str
    allowed_capabilities: tuple[str, ...]
    reviews: tuple[CapabilityReview, ...]
    enabled_extensions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "allowed_capabilities": list(self.allowed_capabilities),
            "enabled_extensions": list(self.enabled_extensions),
            "negotiation_id": self.negotiation_id,
            "peer_version": self.peer_version,
            "reviews": [review.to_dict() for review in self.reviews],
            "side": self.side,
        }
