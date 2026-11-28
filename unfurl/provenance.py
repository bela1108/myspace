"""Compatibility import for the provenance/correction engine.

The implementation lives in :mod:`unfurl.corrections`; this module gives the
capability its domain name without duplicating the graph code.
"""

from unfurl.corrections import (  # noqa: F401
    Correction,
    CorrectionResult,
    CorrectionStore,
    Dependency,
    Edge,
    Node,
    Observation,
    ObservationGraph,
    load_corrections,
    save_corrections,
)

__all__ = [
    'Correction',
    'CorrectionResult',
    'CorrectionStore',
    'Dependency',
    'Edge',
    'Node',
    'Observation',
    'ObservationGraph',
    'load_corrections',
    'save_corrections',
]
