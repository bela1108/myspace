"""Gate aggregation for multi-configuration Bandit scans.

The gate answers two separate questions:

* did the required release scope receive at least two independent
  observations, and
* are any blocking findings traceable to the observation, configuration and
  file/line that produced them.

Finding counts alone are never treated as proof of coverage.  In particular,
two zero-finding reports can still fail the gate when the caller's approved
scope contains an artifact neither report observed.
"""

from bandit.gate.aggregate import GateAggregator
from bandit.gate.aggregate import aggregate_gate
from bandit.gate.aggregate import evaluate_gate
from bandit.gate.bandit_report import observation_from_bandit_report
from bandit.gate.config import canonical_config
from bandit.gate.config import config_fingerprint
from bandit.gate.models import Finding
from bandit.gate.models import FindingSource
from bandit.gate.models import GatePolicy
from bandit.gate.models import GateResult
from bandit.gate.models import Observation
from bandit.gate.models import ScanError
from bandit.gate.scope import ScopeSpec

__all__ = [
    "Finding",
    "FindingSource",
    "GateAggregator",
    "GatePolicy",
    "GateResult",
    "Observation",
    "ScanError",
    "ScopeSpec",
    "aggregate_gate",
    "canonical_config",
    "config_fingerprint",
    "evaluate_gate",
    "observation_from_bandit_report",
]
