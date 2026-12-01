"""Offline stack-observation admission backend with a traceable graph.

Provenance is identity: copies produced by one event dispatch share a single
origin session and one lineage, even when they land in different archives and
each carries its own receipt. Frame content is recorded as an attribute and
may group coincidentally identical observations for comparison, but it never
merges two provenance chains.
"""

from __future__ import annotations

from .model import (
    AdmissionReport,
    ArchiveRecord,
    ContentGroup,
    CoverageReport,
    CoverageSpec,
    EdgeKind,
    ForwardingRecord,
    GraphEdge,
    LineageReport,
    NodeKind,
    ProvenanceTrace,
    ReceiptRecord,
    ReceiptView,
    SessionRecord,
    StackFrame,
    StackObservation,
    TraceNode,
    content_digest,
    frame_from_mapping,
)
from .store import AdmissionStore

__all__ = [
    "AdmissionReport",
    "AdmissionStore",
    "ArchiveRecord",
    "ContentGroup",
    "CoverageReport",
    "CoverageSpec",
    "EdgeKind",
    "ForwardingRecord",
    "GraphEdge",
    "LineageReport",
    "NodeKind",
    "ProvenanceTrace",
    "ReceiptRecord",
    "ReceiptView",
    "SessionRecord",
    "StackFrame",
    "StackObservation",
    "TraceNode",
    "content_digest",
    "frame_from_mapping",
]
