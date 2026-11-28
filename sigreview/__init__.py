"""Historical re-evaluation of archived signatures against revocation data.

The package distinguishes the revocation data that was available at the
time a signature was originally assessed ("historical view") from the
facts known now ("current view"), including retroactively effective
revocation notices that were published late.
"""

from .models import (
    ArchivedSignature,
    PublicKey,
    RevocationRecord,
    format_instant,
    parse_instant,
)
from .evaluator import EvaluationReport, Perspective, evaluate

__all__ = [
    "ArchivedSignature",
    "PublicKey",
    "RevocationRecord",
    "format_instant",
    "parse_instant",
    "EvaluationReport",
    "Perspective",
    "evaluate",
]
