"""Interval-centric facade for evidence-grade time comparison.

This module re-exports the interval and comparison API implemented in
dfdatetime.evidence under names centered on time intervals.
"""

from dfdatetime.evidence import EVIDENCE_SCHEMA_VERSION
from dfdatetime.evidence import EVIDENCE_TYPE
from dfdatetime.evidence import EvidenceSerializer
from dfdatetime.evidence import EvidenceStatus
from dfdatetime.evidence import IntervalComparison
from dfdatetime.evidence import IntervalRelation
from dfdatetime.evidence import OverlapReport
from dfdatetime.evidence import ROUND_DOWN
from dfdatetime.evidence import ROUND_NEAREST
from dfdatetime.evidence import ROUND_UNKNOWN
from dfdatetime.evidence import ROUND_UP
from dfdatetime.evidence import RoundingDirection
from dfdatetime.evidence import STATUS_PENDING_VERIFICATION
from dfdatetime.evidence import STATUS_VERIFIED
from dfdatetime.evidence import TimeEvidence
from dfdatetime.evidence import TimeInterval
from dfdatetime.evidence import build_overlap_report
from dfdatetime.evidence import compare_evidence
from dfdatetime.evidence import compare_intervals
from dfdatetime.evidence import dump_evidence_json
from dfdatetime.evidence import interval_from_date_time_values
from dfdatetime.evidence import load_evidence_json

__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "EVIDENCE_TYPE",
    "EvidenceSerializer",
    "EvidenceStatus",
    "IntervalComparison",
    "IntervalRelation",
    "OverlapReport",
    "ROUND_DOWN",
    "ROUND_NEAREST",
    "ROUND_UNKNOWN",
    "ROUND_UP",
    "RoundingDirection",
    "STATUS_PENDING_VERIFICATION",
    "STATUS_VERIFIED",
    "TimeEvidence",
    "TimeInterval",
    "build_overlap_report",
    "compare_evidence",
    "compare_intervals",
    "dump_evidence_json",
    "interval_from_date_time_values",
    "load_evidence_json",
]
