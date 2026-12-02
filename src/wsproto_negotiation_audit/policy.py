"""
Business policy for which WebSocket extension capabilities are allowed.

A policy describes what the *business* is willing to use, independently of a
specific peer.  Reviewing an offer produces either an approval with concrete
parameters or a :class:`Rejection` whose explanation names the deliberately
submitted, unapproved value.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import ExtensionOffer, NegotiatedParameters
from .parser import PERMESSAGE_DEFLATE_PARAMETERS
from .reasons import Reason


@dataclass(frozen=True)
class ParameterRule:
    """Allowed range for an integer-valued extension parameter."""

    minimum: int
    maximum: int

    def contains(self, value: int) -> bool:
        """Return whether ``value`` is inside the allowed range."""
        return self.minimum <= value <= self.maximum


@dataclass(frozen=True)
class Rejection:
    """A selection failure with the reason code and a human explanation."""

    reason: Reason
    explanation: str


@dataclass(frozen=True)
class ReviewResult:
    """Outcome of reviewing one offered extension against business policy."""

    approved: bool
    negotiated_parameters: NegotiatedParameters | None = None
    rejection: Rejection | None = None

    def __post_init__(self) -> None:
        if self.approved == (self.rejection is not None):
            msg = "an approval and a rejection are mutually exclusive"
            raise ValueError(msg)
        if self.approved and self.negotiated_parameters is None:
            msg = "an approval must carry the negotiated parameters"
            raise ValueError(msg)


@dataclass(frozen=True)
class PerMessageDeflatePolicy:
    """
    Business rules for the ``permessage-deflate`` capability.

    The capability itself can be switched off with :attr:`enabled`; the two
    window rules bound the window bits the peer is allowed to request.  The
    context-takeover toggles are always acceptable because they only reduce
    compression state, never weaken protocol safety.
    """

    enabled: bool = True
    client_window_rule: ParameterRule = ParameterRule(minimum=9, maximum=15)
    server_window_rule: ParameterRule = ParameterRule(minimum=9, maximum=15)

    @property
    def name(self) -> str:
        """The extension token this policy governs."""
        return "permessage-deflate"

    def review(self, offer: ExtensionOffer) -> ReviewResult:
        """Review a parsed permessage-deflate offer against business policy."""
        if offer.parse_error is not None:
            return ReviewResult(
                approved=False,
                rejection=Rejection(
                    reason=Reason.REJECTED_MALFORMED_VALUE,
                    explanation=(f"offered {self.name} parameters are malformed: {offer.parse_error}"),
                ),
            )

        if not self.enabled:
            return ReviewResult(
                approved=False,
                rejection=Rejection(
                    reason=Reason.REJECTED_UNKNOWN_EXTENSION,
                    explanation=(f"extension {self.name!r} is not an allowed business capability"),
                ),
            )

        unknown = sorted(set(offer.parameters) - PERMESSAGE_DEFLATE_PARAMETERS)
        if unknown:
            key = unknown[0]
            return ReviewResult(
                approved=False,
                rejection=Rejection(
                    reason=Reason.REJECTED_UNKNOWN_PARAMETER,
                    explanation=(f"extension {self.name!r} was offered with unapproved parameter {key!r}"),
                ),
            )

        window_values = self._review_windows(offer.parameters)
        if isinstance(window_values, Rejection):
            return ReviewResult(approved=False, rejection=window_values)

        client_bits, server_bits = window_values
        return ReviewResult(
            approved=True,
            negotiated_parameters=NegotiatedParameters(
                client_max_window_bits=client_bits,
                server_max_window_bits=server_bits,
                client_no_context_takeover=bool(
                    offer.parameters.get("client_no_context_takeover", False),
                ),
                server_no_context_takeover=bool(
                    offer.parameters.get("server_no_context_takeover", False),
                ),
            ),
        )

    def _review_windows(
        self,
        parameters: dict[str, Any],
    ) -> tuple[int, int] | Rejection:
        client_bits = self._review_window(
            parameters=parameters,
            key="client_max_window_bits",
            rule=self.client_window_rule,
            default=15,
        )
        if isinstance(client_bits, Rejection):
            return client_bits
        server_bits = self._review_window(
            parameters=parameters,
            key="server_max_window_bits",
            rule=self.server_window_rule,
            default=15,
        )
        if isinstance(server_bits, Rejection):
            return server_bits
        return client_bits, server_bits

    def _review_window(
        self,
        parameters: dict[str, Any],
        key: str,
        rule: ParameterRule,
        default: int,
    ) -> int | Rejection:
        if key not in parameters:
            return default
        value = parameters[key]
        if value is True:
            # A bare client_max_window_bits token means "the server may pick".
            return default
        if not isinstance(value, int) or isinstance(value, bool):
            return Rejection(
                reason=Reason.REJECTED_MALFORMED_VALUE,
                explanation=(f"extension {self.name!r} parameter {key!r} requires an integer value"),
            )
        if not rule.contains(value):
            return Rejection(
                reason=Reason.REJECTED_VALUE_OUT_OF_RANGE,
                explanation=(f"extension {self.name!r} parameter {key!r}={value} is outside the allowed range {rule.minimum}..{rule.maximum}"),
            )
        return value
