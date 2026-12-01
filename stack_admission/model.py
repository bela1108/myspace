"""Domain model for the offline stack-observation admission backend."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


class NodeKind(str, Enum):
    """Graph node kinds."""

    SESSION = "session"
    ARCHIVE = "archive"
    OBSERVATION = "observation"
    RECEIPT = "receipt"


class EdgeKind(str, Enum):
    """Graph edge kinds; forwarding edges are backed by the registry."""

    PRODUCED = "produced"
    FORWARDED = "forwarded"
    RECEIVED = "received"
    ACKNOWLEDGES = "acknowledges"


def canonical_frame_content(frames: Sequence[StackFrame]) -> str:
    """Return the canonical, order-sensitive content of stack frames."""
    ordered = sorted(frames, key=lambda frame: (frame.order, frame.frame_id))
    payload = [[sorted(frame.fields.items())] for frame in ordered]
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def content_digest(frames: Sequence[StackFrame]) -> str:
    """Fingerprint of frame content only.

    The digest supports the coincidentally equal content comparison view.
    It is never the identity of an observation and never a reason to merge
    two provenance chains.
    """
    return hashlib.sha256(canonical_frame_content(frames).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StackFrame:
    """One stack frame and the field values actually captured for it."""

    frame_id: str
    order: int
    fields: dict[str, str] = field(default_factory=dict)

    @classmethod
    def create(cls, frame_id: str, order: int, **fields: Any) -> StackFrame:
        """Build a frame, dropping fields that were not actually captured."""
        return cls(
            frame_id=frame_id,
            order=order,
            fields={str(name): str(value) for name, value in fields.items() if value is not None and str(value) != ""},
        )

    def actual_pairs(self) -> set[tuple[str, str]]:
        """Return the (frame_id, field_name) pairs with real values."""
        return {(self.frame_id, name) for name, value in self.fields.items() if value != ""}


def frame_from_mapping(data: Mapping[str, Any] | StackFrame) -> StackFrame:
    """Normalize a frame given as a mapping (JSONL or demo input)."""
    if isinstance(data, StackFrame):
        return data
    frame_id = str(data["frame_id"])
    order = int(data.get("order", 0))
    raw_fields = data.get("fields")
    if raw_fields is None:
        raw_fields = {
            key: value for key, value in data.items() if key not in ("frame_id", "order") and value is not None
        }
    return StackFrame(
        frame_id=frame_id,
        order=order,
        fields={
            str(key): str(value) for key, value in dict(raw_fields).items() if value is not None and str(value) != ""
        },
    )


def frames_from_mappings(frames: Sequence[Mapping[str, Any] | StackFrame]) -> list[StackFrame]:
    """Normalize a sequence of frame mappings."""
    return [frame_from_mapping(frame) for frame in frames]


@dataclass(frozen=True)
class CoverageSpec:
    """The field coverage required for a complete stack."""

    spec_id: str
    required_frame_ids: list[str]
    required_fields: list[str]
    stack_ref: str | None = None


@dataclass
class CoverageReport:
    """Actual-versus-required field coverage for an observation or lineage."""

    spec_id: str
    required_frame_ids: list[str]
    required_fields: list[str]
    present_frame_ids: list[str]
    field_pairs: list[tuple[str, str]]
    missing_frame_ids: list[str]
    missing_field_pairs: list[tuple[str, str]]
    complete: bool
    frame_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dictionary."""
        return {
            "spec_id": self.spec_id,
            "required_frame_ids": list(self.required_frame_ids),
            "required_fields": list(self.required_fields),
            "present_frame_ids": list(self.present_frame_ids),
            "field_pairs": [list(pair) for pair in self.field_pairs],
            "missing_frame_ids": list(self.missing_frame_ids),
            "missing_field_pairs": [list(pair) for pair in self.missing_field_pairs],
            "complete": self.complete,
            "frame_count": self.frame_count,
        }


@dataclass
class StackObservation:
    """A stack observation node: an original session observation or a copy."""

    observation_id: str
    stack_ref: str
    origin_session_id: str
    frames: list[StackFrame]
    kind: str = "original"
    parent_observation_id: str | None = None
    depth: int = 0
    content_digest: str | None = None
    created_at: str | None = None

    def fingerprint(self) -> str:
        """Return the stored content digest or compute it on demand."""
        return self.content_digest or content_digest(self.frames)


@dataclass(frozen=True)
class SessionRecord:
    """An original session that produced a stack observation."""

    session_id: str
    label: str | None = None
    created_at: str | None = None


@dataclass(frozen=True)
class ArchiveRecord:
    """An archive that receives forwarded stack transcripts."""

    archive_id: str
    name: str | None = None
    created_at: str | None = None


@dataclass(frozen=True)
class ForwardingRecord:
    """One leg of the forwarding registry (a dispatch fan-out or relay)."""

    forward_id: str
    dispatch_id: str
    source_observation_id: str
    target_archive_id: str
    forwarded_at: str | None = None
    target_observation_id: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class ReceiptRecord:
    """The receiving credential issued by an archive for one observation."""

    receipt_id: str
    archive_id: str
    observation_id: str
    credential: str
    received_at: str | None = None
    forward_id: str | None = None
    ingest_batch: str | None = None


@dataclass
class TraceNode:
    """A node in a provenance trace."""

    node_id: str
    kind: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphEdge:
    """A directed edge in the observation graph."""

    source: str
    target: str
    kind: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProvenanceTrace:
    """Ordered provenance chain from an origin session to a receipt."""

    start_receipt_id: str | None
    root_observation_id: str
    origin_session_id: str
    nodes: list[TraceNode]
    edges: list[GraphEdge]
    path: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the trace to a JSON-safe dictionary."""
        return {
            "start_receipt_id": self.start_receipt_id,
            "root_observation_id": self.root_observation_id,
            "origin_session_id": self.origin_session_id,
            "path": list(self.path),
            "nodes": [
                {"id": node.node_id, "kind": node.kind, "label": node.label, "attrs": node.attrs} for node in self.nodes
            ],
            "edges": [
                {"source": edge.source, "target": edge.target, "kind": edge.kind, "attrs": edge.attrs}
                for edge in self.edges
            ],
        }


@dataclass
class ReceiptView:
    """A receipt joined with its observation and coverage assessment."""

    receipt: ReceiptRecord
    archive_name: str | None
    observation_id: str
    observation_kind: str
    frame_count: int
    content_digest: str
    coverage: CoverageReport

    def to_dict(self) -> dict[str, Any]:
        """Serialize the receipt view to a JSON-safe dictionary."""
        return {
            "receipt_id": self.receipt.receipt_id,
            "credential": self.receipt.credential,
            "archive_id": self.receipt.archive_id,
            "archive_name": self.archive_name,
            "received_at": self.receipt.received_at,
            "forward_id": self.receipt.forward_id,
            "observation_id": self.observation_id,
            "observation_kind": self.observation_kind,
            "frame_count": self.frame_count,
            "content_digest": self.content_digest,
            "coverage": self.coverage.to_dict(),
        }


@dataclass
class LineageReport:
    """Admission view for one provenance lineage rooted at one original."""

    root_observation_id: str
    stack_ref: str
    origin_session_id: str
    session_label: str | None
    dispatch_ids: list[str]
    member_observation_ids: list[str]
    forwarding_legs: list[ForwardingRecord]
    receipts: list[ReceiptView]
    independent_witness_count: int
    root_coverage: CoverageReport
    coverage: CoverageReport
    complete: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the lineage report to a JSON-safe dictionary."""
        return {
            "root_observation_id": self.root_observation_id,
            "stack_ref": self.stack_ref,
            "origin_session_id": self.origin_session_id,
            "session_label": self.session_label,
            "dispatch_ids": list(self.dispatch_ids),
            "member_observation_ids": list(self.member_observation_ids),
            "forwarding_legs": [vars(leg) for leg in self.forwarding_legs],
            "receipts": [view.to_dict() for view in self.receipts],
            "independent_witness_count": self.independent_witness_count,
            "root_coverage": self.root_coverage.to_dict(),
            "coverage": self.coverage.to_dict(),
            "complete": self.complete,
        }


@dataclass
class ContentGroup:
    """Observations with identical frame content, kept as separate sources."""

    content_digest: str
    frame_count: int
    observation_ids: list[str]
    lineage_root_ids: list[str]
    origin_session_ids: list[str]
    receipt_ids: list[str]
    complete_lineage_ids: list[str]
    independent_witness_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the content group to a JSON-safe dictionary."""
        return {
            "content_digest": self.content_digest,
            "frame_count": self.frame_count,
            "observation_ids": list(self.observation_ids),
            "lineage_root_ids": list(self.lineage_root_ids),
            "origin_session_ids": list(self.origin_session_ids),
            "receipt_ids": list(self.receipt_ids),
            "complete_lineage_ids": list(self.complete_lineage_ids),
            "independent_witness_count": self.independent_witness_count,
        }


@dataclass
class AdmissionReport:
    """Whole-backend admission report."""

    counts: dict[str, int]
    lineages: list[LineageReport]
    content_groups: list[ContentGroup]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-safe dictionary."""
        return {
            "counts": dict(self.counts),
            "lineages": [lineage.to_dict() for lineage in self.lineages],
            "content_groups": [group.to_dict() for group in self.content_groups],
        }
