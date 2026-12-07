"""Data model for multi-source CVSS v4.0 declarations."""

from dataclasses import dataclass
from datetime import date
from typing import List, Mapping, Optional, Tuple


def _parse_date(value):
    if value is None or isinstance(value, date):
        return value
    return date.fromisoformat(value)


@dataclass(frozen=True)
class Source:
    """One party's declaration for a vulnerability.

    ``claims`` maps a CVSS v4.0 metric abbreviation to every value the party is
    willing to accept (the declared value range). ``environments`` lists the
    deployment environment identifiers the declaration applies to; an empty tuple
    means the declaration applies to every environment. ``valid_from`` and
    ``valid_until`` are inclusive ISO dates (or ``date`` objects); ``None`` means
    unbounded on that side.
    """

    name: str
    claims: Mapping[str, Tuple[str, ...]]
    environments: Tuple[str, ...] = ()
    valid_from: Optional[date] = None
    valid_until: Optional[date] = None

    @classmethod
    def from_dict(cls, data):
        claims = {}
        for metric, value in data.get("claims", {}).items():
            if isinstance(value, str):
                value = [value]
            claims[metric] = tuple(value)
        return cls(
            name=data["name"],
            claims=claims,
            environments=tuple(data.get("environments", ())),
            valid_from=_parse_date(data.get("valid_from")),
            valid_until=_parse_date(data.get("valid_until")),
        )

    def is_current(self, as_of):
        if self.valid_from is not None and as_of < self.valid_from:
            return False
        if self.valid_until is not None and as_of > self.valid_until:
            return False
        return True

    def applies_to(self, environment):
        return not self.environments or environment in self.environments


@dataclass(frozen=True)
class Claim:
    metric: str
    values: Tuple[str, ...]


@dataclass(frozen=True)
class Witness:
    """A complete, spec-valid CVSS v4.0 vector that realizes one interval endpoint.

    ``provenance`` maps each metric to the names of the sources that explicitly
    support the chosen value. An empty list means no active source asserted the
    metric and the value comes from the conservative default domain.
    ``branch`` is set when the witness belongs to one source scenario in a
    branched (disjoint-conflict) reconciliation.
    """

    vector: str
    score: float
    severity: str
    provenance: Mapping[str, List[str]]
    branch: Optional[str] = None

    def to_dict(self):
        return {
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity,
            "branch": self.branch,
            "provenance": {metric: list(names) for metric, names in self.provenance.items()},
        }


@dataclass(frozen=True)
class ReconciliationResult:
    decision: str
    mode: str
    approval_threshold: float
    straddles_threshold: bool
    score_min: float
    score_max: float
    witness_min: Witness
    witness_max: Witness
    disputed_metrics: Tuple[str, ...]
    disjoint_metrics: Tuple[str, ...]
    overlap_metrics: Tuple[str, ...]
    missing_base_metrics: Tuple[str, ...]
    missing_optional_metrics: Tuple[str, ...]
    active_sources: Tuple[str, ...]
    excluded_sources: Mapping[str, str]
    branches: Tuple["BranchResult", ...] = ()

    def to_dict(self):
        data = {
            "decision": self.decision,
            "mode": self.mode,
            "approval_threshold": self.approval_threshold,
            "straddles_threshold": self.straddles_threshold,
            "score_min": self.score_min,
            "score_max": self.score_max,
            "witness_min": self.witness_min.to_dict(),
            "witness_max": self.witness_max.to_dict(),
            "disputed_metrics": list(self.disputed_metrics),
            "disjoint_metrics": list(self.disjoint_metrics),
            "overlap_metrics": list(self.overlap_metrics),
            "missing_base_metrics": list(self.missing_base_metrics),
            "missing_optional_metrics": list(self.missing_optional_metrics),
            "active_sources": list(self.active_sources),
            "excluded_sources": dict(self.excluded_sources),
            "branches": [branch.to_dict() for branch in self.branches],
        }
        return data


@dataclass(frozen=True)
class BranchResult:
    """One coherent source scenario when declarations are mutually exclusive."""

    source: str
    score_min: float
    score_max: float
    witness_min: Witness
    witness_max: Witness

    def to_dict(self):
        return {
            "source": self.source,
            "score_min": self.score_min,
            "score_max": self.score_max,
            "witness_min": self.witness_min.to_dict(),
            "witness_max": self.witness_max.to_dict(),
        }
