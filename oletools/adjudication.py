"""Backwards/forwards compatible alias for :mod:`oletools.adjudicate`."""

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
    main,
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
    'main',
]
