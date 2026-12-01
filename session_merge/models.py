"""Data model for the dual-point session evidence service.

All timestamps are Unix seconds (float, as produced by dpkt's pcap reader).
The model is intentionally small and serialisable so the analysis result can
be emitted as JSON evidence and rendered as a Markdown report.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class RelationKind(str, enum.Enum):
    """Kind of packet/session relationship the service can evidence."""

    RETRANSMISSION = "retransmission"
    DUPLICATE_CAPTURE = "duplicate_capture"
    SAME_TUPLE_CONTINUATION = "same_five_tuple_continuation"


class Verdict(str, enum.Enum):
    """Disposition of a cross-point merge candidate."""

    PROVEN = "proven"          # explicit mapping/identity proof + windows satisfied
    UNPROVEN = "unproven"      # mapping suggests a link but an endpoint is missing
    REJECTED = "rejected"      # no valid proof or a window/constraint violation
    STANDALONE = "standalone"  # single-point session, no merge candidate


class MergeBasis(str, enum.Enum):
    MAPPING_EVENT = "mapping_event"          # gateway address mapping proves translation
    PACKET_IDENTITY = "packet_identity"      # identical packets collected at two points
    NONE = "none"                            # one point only / not merged


@dataclass(frozen=True)
class Endpoint:
    """An IP endpoint, optionally without a port (incomplete mapping record)."""

    ip: str
    port: Optional[int] = None

    def key(self) -> Tuple[str, Optional[int]]:
        return (self.ip, self.port)

    def complete(self) -> bool:
        return self.port is not None and 0 < self.port < 65536

    def matches(self, ip: str, port: Optional[int]) -> bool:
        if self.ip != ip:
            return False
        return self.port is None or self.port == port

    def to_dict(self) -> Dict[str, Any]:
        return {"ip": self.ip, "port": self.port}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Endpoint":
        return cls(ip=str(data["ip"]), port=data.get("port"))

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}" if self.port is not None else self.ip


@dataclass(frozen=True)
class MappingEvent:
    """An explicit gateway address-mapping event (the proof substrate).

    ``inside`` is the pre-gateway endpoint observed at the inner collection
    point; ``outside`` is the mapped endpoint observed at the outer point.
    ``valid_from``/``valid_to`` bound the mapping lifetime; ``valid_to=None``
    means the mapping is open-ended.
    """

    event_id: str
    gateway_id: str
    kind: str                     # create | change | delete
    timestamp: float
    valid_from: float
    valid_to: Optional[float]
    inside: Endpoint
    outside: Endpoint
    replaces: Optional[str] = None
    note: str = ""

    def active_at(self, ts: float) -> bool:
        if ts < self.valid_from:
            return False
        if self.valid_to is not None and ts > self.valid_to:
            return False
        return True

    def covers_interval(self, start: float, end: float) -> bool:
        return self.active_at(start) and self.active_at(end)

    def endpoints_complete(self) -> bool:
        return self.inside.complete() and self.outside.complete()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "gateway_id": self.gateway_id,
            "kind": self.kind,
            "timestamp": self.timestamp,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "inside": self.inside.to_dict(),
            "outside": self.outside.to_dict(),
            "replaces": self.replaces,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MappingEvent":
        return cls(
            event_id=str(data["event_id"]),
            gateway_id=str(data.get("gateway_id", "unknown-gateway")),
            kind=str(data.get("kind", "create")),
            timestamp=float(data["timestamp"]),
            valid_from=float(data.get("valid_from", data["timestamp"])),
            valid_to=(None if data.get("valid_to") is None else float(data["valid_to"])),
            inside=Endpoint.from_dict(data["inside"]),
            outside=Endpoint.from_dict(data["outside"]),
            replaces=data.get("replaces"),
            note=str(data.get("note", "")),
        )


@dataclass
class WindowPolicy:
    """Session-window constraints used by the correlation engine."""

    capture_skew: float = 0.5
    """Max |timestamp delta| (s) for the same packet seen at two points."""

    incarnation_idle_gap: float = 5.0
    """Gap (s) that splits a reused five-tuple into new incarnations."""

    session_max_span: float = 600.0
    """Max duration (s) of one merged evidence segment."""

    leg_time_gap: float = 2.0
    """Max separation (s) between the time intervals of two correlated legs."""

    min_similarity_for_review: float = 0.6
    """Seq-signature overlap above which a similarity-only pair is recorded."""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class PointPacket:
    """One parsed packet record from one collection point."""

    record_id: str
    point_id: str
    index: int
    ts: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    flags: int
    seq: int
    ack: int
    payload: bytes = b""
    frame_len: int = 0
    datalink: int = 1

    # Filled in by TCP sessionization:
    direction: str = "unknown"          # c2s | s2c (relative to flow initiator)
    incarnation_id: Optional[str] = None
    segment_role: str = "unknown"       # syn|syn_ack|ack|data|retransmit|fin|rst
    retransmit_of: Optional[str] = None
    duplicate_group: Optional[str] = None

    @property
    def payload_len(self) -> int:
        return len(self.payload)

    @property
    def payload_sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    @property
    def five_tuple(self) -> Tuple[str, str, int, str, int]:
        return ("TCP", self.src_ip, self.src_port, self.dst_ip, self.dst_port)

    def endpoint_src(self) -> Endpoint:
        return Endpoint(self.src_ip, self.src_port)

    def endpoint_dst(self) -> Endpoint:
        return Endpoint(self.dst_ip, self.dst_port)

    def compact_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "point_id": self.point_id,
            "ts": round(self.ts, 6),
            "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "flags": self.flags,
            "seq": self.seq,
            "ack": self.ack,
            "payload_len": self.payload_len,
            "payload_sha256": self.payload_sha256[:16],
            "direction": self.direction,
            "incarnation_id": self.incarnation_id,
            "segment_role": self.segment_role,
            "retransmit_of": self.retransmit_of,
            "duplicate_group": self.duplicate_group,
        }


@dataclass
class RelationRecord:
    """A classified relationship between packets or incarnations."""

    kind: str
    relation_id: str
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"relation_id": self.relation_id, "kind": self.kind, **self.detail}


@dataclass
class CorrelationDecision:
    """Verdict for a candidate merge between incarnations at two points."""

    decision_id: str
    verdict: str
    reason: str
    point_a: str
    incarnation_a: str
    endpoint_a: str
    point_b: Optional[str]
    incarnation_b: Optional[str]
    endpoint_b: Optional[str]
    mapping_event_ids: List[str] = field(default_factory=list)
    similarity: Dict[str, Any] = field(default_factory=dict)
    window: Dict[str, Any] = field(default_factory=dict)
    evidence_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class EvidenceLeg:
    """One collection-point leg of a merged evidence session."""

    point_id: str
    flow_id: str
    incarnation_ids: List[str]
    observed_endpoint: str          # the mapped/client endpoint as seen here
    peer_endpoint: str
    packet_count: int
    time_start: float
    time_end: float
    mapping_event_id: Optional[str] = None
    mapped_endpoint: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class EvidenceSession:
    """One evidence segment: a proven merge, an unproven candidate, or a
    standalone observed session."""

    evidence_id: str
    status: str                     # proven | unproven | standalone
    basis: str                      # mapping_event | packet_identity | none
    title: str
    legs: List[EvidenceLeg] = field(default_factory=list)
    mapping_event_ids: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    alignment: Dict[str, Any] = field(default_factory=dict)
    relation_ids: List[str] = field(default_factory=list)
    packet_record_ids: List[str] = field(default_factory=list)
    time_start: Optional[float] = None
    time_end: Optional[float] = None
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "status": self.status,
            "basis": self.basis,
            "title": self.title,
            "time_start": self.time_start,
            "time_end": self.time_end,
            "mapping_event_ids": self.mapping_event_ids,
            "reasons": self.reasons,
            "alignment": self.alignment,
            "relation_ids": self.relation_ids,
            "packet_record_ids": self.packet_record_ids,
            "notes": self.notes,
            "legs": [leg.to_dict() for leg in self.legs],
        }


@dataclass
class AnalysisReport:
    """Full result of running the offline service over dual-point pcaps."""

    tool: str
    version: str
    policy: WindowPolicy
    points: List[Dict[str, Any]]
    mapping_events: List[MappingEvent]
    packets: List[PointPacket]
    flows: List[Dict[str, Any]]
    sessions: List[EvidenceSession]
    decisions: List[CorrelationDecision]
    relations: List[RelationRecord]
    generated_at: str = ""
    source_paths: Dict[str, str] = field(default_factory=dict)

    def summary(self) -> Dict[str, Any]:
        per_point: Dict[str, int] = {}
        roles: Dict[str, int] = {}
        for pkt in self.packets:
            per_point[pkt.point_id] = per_point.get(pkt.point_id, 0) + 1
            roles[pkt.segment_role] = roles.get(pkt.segment_role, 0) + 1
        status_counts: Dict[str, int] = {}
        basis_counts: Dict[str, int] = {}
        for session in self.sessions:
            status_counts[session.status] = status_counts.get(session.status, 0) + 1
            basis_counts[session.basis] = basis_counts.get(session.basis, 0) + 1
        decision_counts: Dict[str, int] = {}
        relation_counts: Dict[str, int] = {}
        for decision in self.decisions:
            decision_counts[decision.verdict] = decision_counts.get(decision.verdict, 0) + 1
        for relation in self.relations:
            relation_counts[relation.kind] = relation_counts.get(relation.kind, 0) + 1
        return {
            "packets_per_point": per_point,
            "segment_roles": roles,
            "observed_flows": len(self.flows),
            "evidence_sessions": status_counts,
            "merge_basis": basis_counts,
            "correlation_decisions": decision_counts,
            "relations": relation_counts,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "source_paths": self.source_paths,
            "policy": self.policy.to_dict(),
            "points": self.points,
            "summary": self.summary(),
            "mapping_events": [event.to_dict() for event in self.mapping_events],
            "flows": self.flows,
            "evidence_sessions": [session.to_dict() for session in self.sessions],
            "correlation_decisions": [decision.to_dict() for decision in self.decisions],
            "relations": [relation.to_dict() for relation in self.relations],
            "packets": [pkt.compact_dict() for pkt in self.packets],
        }
