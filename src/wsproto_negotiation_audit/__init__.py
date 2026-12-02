"""
wsproto_negotiation_audit
~~~~~~~~~~~~~~~~~~~~~~~~

Reviewable WebSocket extension negotiation archives built on top of
wsproto's handshake and extension modules.

The package deliberately works with *parsed* extension offers only.  Cookie
headers and the raw HTTP request headers never enter the data model, so an
archive cannot leak them when serialized.
"""

from __future__ import annotations

from .archive import NegotiationArchive, build_client_archive, build_server_archive
from .models import (
    CapabilityReview,
    ExtensionOffer,
    NegotiatedParameters,
    NegotiationRecord,
    SelectionStatus,
)
from .negotiator import ClientNegotiator, ServerNegotiator
from .parser import parse_extension_headers, parse_extension_offer
from .policy import (
    ParameterRule,
    PerMessageDeflatePolicy,
    Rejection,
    ReviewResult,
)
from .reasons import Reason

__all__ = (
    "CapabilityReview",
    "ClientNegotiator",
    "ExtensionOffer",
    "NegotiatedParameters",
    "NegotiationArchive",
    "NegotiationRecord",
    "ParameterRule",
    "PerMessageDeflatePolicy",
    "Reason",
    "Rejection",
    "ReviewResult",
    "SelectionStatus",
    "ServerNegotiator",
    "build_client_archive",
    "build_server_archive",
    "parse_extension_headers",
    "parse_extension_offer",
)
