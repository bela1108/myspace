"""Compatibility facade for offline evidence adjudication.

The implementation lives in :mod:`oletools.adjudicate`; this module gives
callers a name that matches the evidence terminology used by the report.
"""

from oletools.adjudicate import (  # noqa: F401
    Candidate,
    EvidenceCandidate,
    EvidenceReport,
    EvidenceScope,
    adjudicate,
    adjudicate_data,
    adjudicate_file,
    adjudicate_many,
    analyze,
    candidates,
)

__all__ = [
    'Candidate',
    'EvidenceCandidate',
    'EvidenceReport',
    'EvidenceScope',
    'adjudicate',
    'adjudicate_data',
    'adjudicate_file',
    'adjudicate_many',
    'analyze',
    'candidates',
]
