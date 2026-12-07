"""Multi-source CVSS v4.0 reconciliation utilities.

The package lets several parties (vendor, internal triage, etc.) declare metric
value ranges, applicability environments and validity windows, then computes the
score interval that can actually be produced by complete, spec-valid vectors under
the mutual constraints of those declarations.
"""

from .model import Claim, ReconciliationResult, Source, Witness
from .reconcile import (
    ReconciliationError,
    load_case,
    reconcile,
    recompute,
    verify_witness,
)

__all__ = [
    "Claim",
    "ReconciliationError",
    "ReconciliationResult",
    "Source",
    "Witness",
    "load_case",
    "reconcile",
    "recompute",
    "verify_witness",
]
