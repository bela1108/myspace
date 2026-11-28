"""Compatibility import for the forensic view."""

from LnkParse3.forensic import analyze
from LnkParse3.forensic import build_forensic_view
from LnkParse3.forensic import CONFLICT
from LnkParse3.forensic import CONSISTENT
from LnkParse3.forensic import forensic_view
from LnkParse3.forensic import ForensicView
from LnkParse3.forensic import get_forensic_view
from LnkParse3.forensic import INSUFFICIENT_EVIDENCE
from LnkParse3.forensic import Interpretation
from LnkParse3.forensic import SourceField


__all__ = [
    "CONFLICT",
    "CONSISTENT",
    "INSUFFICIENT_EVIDENCE",
    "ForensicView",
    "Interpretation",
    "SourceField",
    "analyze",
    "build_forensic_view",
    "forensic_view",
    "get_forensic_view",
]
