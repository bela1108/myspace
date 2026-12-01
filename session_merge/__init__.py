"""Mapping-event-constrained dual-point TCP session evidence merger.

The package implements an offline evidence service built on top of dpkt.
Two collection points capture traffic on either side of an upgraded gateway
whose address (NAT) mapping changed.  Sessions from the two points are merged
into one evidence segment only when explicit mapping events and session
window constraints prove the translation.  Sequence similarity alone is never
sufficient.

Relationships that the service distinguishes:

* ``retransmission`` -- the same TCP sequence interval is sent again inside
  one observed flow;
* ``duplicate_capture`` -- the exact same wire packet is collected at two
  points with an identical observed five-tuple;
* ``same_five_tuple_continuation`` -- a reused five-tuple carries a new TCP
  incarnation (new SYN/ISN or an idle gap beyond the window policy);
* mapping links are ``proven`` / ``unproven`` / ``rejected`` depending on the
  explicit mapping events and the completeness of the observed endpoints.
"""

from .models import (
    CorrelationDecision,
    Endpoint,
    EvidenceSession,
    MappingEvent,
    PointPacket,
    RelationRecord,
    WindowPolicy,
)
from .service import analyze

__version__ = "1.0.0"

__all__ = [
    "analyze",
    "CorrelationDecision",
    "Endpoint",
    "EvidenceSession",
    "MappingEvent",
    "PointPacket",
    "RelationRecord",
    "WindowPolicy",
]
