"""Compatibility import for ``LnkParse3.hypotheses``."""

from LnkParse3.hypotheses import AttributionHypothesis
from LnkParse3.hypotheses import export_hypotheses
from LnkParse3.hypotheses import from_json
from LnkParse3.hypotheses import Hypothesis
from LnkParse3.hypotheses import HypothesisStore
from LnkParse3.hypotheses import import_hypotheses
from LnkParse3.hypotheses import ManualHypothesis
from LnkParse3.hypotheses import to_json


__all__ = [
    "AttributionHypothesis",
    "Hypothesis",
    "HypothesisStore",
    "ManualHypothesis",
    "export_hypotheses",
    "from_json",
    "import_hypotheses",
    "to_json",
]
