"""Reconcile conflicting CVSS v4.0 declarations into a defensible score interval.

The engine never mixes metric values from different sources to manufacture an
endpoint. Two modes exist:

* ``consensus`` - every active source can accept every metric value that is used.
  Each candidate vector is scored as a whole by the FIRST-aligned calculator.
* ``branched`` - at least one metric has mutually exclusive source ranges. Each
  branch is one coherent source scenario; branch endpoints are real vectors and
  the overall interval is the envelope of the branch intervals.
"""

import json
from datetime import date
from itertools import product
from pathlib import Path

from cvss import CVSS4
from cvss.constants4 import METRICS, METRICS_MANDATORY, METRICS_VALUE_NAMES

from .model import BranchResult, ReconciliationResult, Source, Witness

BASE_METRICS = tuple(METRICS_MANDATORY)
OPTIONAL_METRICS = tuple(metric for metric in METRICS if metric not in BASE_METRICS)

# Conservative ceiling when a base metric is not asserted by any active source.
# 11 base metrics would explode the search space; cases beyond the cap must be
# narrowed by the triage team instead of being silently truncated.
MAX_ENUMERATED_COMBINATIONS = 200_000


class ReconciliationError(ValueError):
    """Raised when declarations cannot be turned into a reconciliation case."""


def load_case(path):
    """Load a fixture/case document from a JSON file."""
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def recompute(vector):
    """Score one vector with the offline CVSS v4.0 calculator."""
    calculator = CVSS4(vector)
    return calculator.base_score, calculator.severity


def verify_witness(witness_vector):
    """Re-score a witness and return the score the vector genuinely produces."""
    score, _ = recompute(witness_vector)
    return score


def _legal_domain(metric):
    values = tuple(METRICS_VALUE_NAMES[metric])
    if metric not in BASE_METRICS:
        # "X" means Not Defined and is handled by omission; the concrete domain
        # only contains values that must appear in the generated vector.
        values = tuple(value for value in values if value != "X")
    return values


def _filter_sources(sources, environment, as_of):
    active = []
    excluded = {}
    for source in sources:
        if not source.is_current(as_of):
            excluded[source.name] = "outside_validity_window"
        elif not source.applies_to(environment):
            excluded[source.name] = "environment_not_applicable"
        elif not source.claims:
            excluded[source.name] = "no_claims"
        else:
            active.append(source)
    return active, excluded


def _validate_claims(sources):
    for source in sources:
        for metric, values in source.claims.items():
            if metric not in METRICS_VALUE_NAMES:
                raise ReconciliationError(
                    "source {0!r} declares unknown metric {1!r}".format(source.name, metric)
                )
            legal = set(METRICS_VALUE_NAMES[metric])
            for value in values:
                if value not in legal:
                    raise ReconciliationError(
                        "source {0!r} declares illegal value {1}:{2}".format(
                            source.name, metric, value
                        )
                    )
            if not values:
                raise ReconciliationError(
                    "source {0!r} declares empty range for {1}".format(source.name, metric)
                )


def _collect_ranges(active_sources):
    ranges = {}
    for source in active_sources:
        for metric, values in source.claims.items():
            ranges.setdefault(metric, {})[source.name] = tuple(values)
    return ranges


def _classify_metrics(ranges):
    consensus_domains = {}
    disputed = []
    disjoint = []
    overlap_only = []
    for metric, per_source in ranges.items():
        accepted_sets = [set(values) for values in per_source.values()]
        intersection = set.intersection(*accepted_sets)
        distinct = {tuple(sorted(values)) for values in per_source.values()}
        if not intersection:
            disjoint.append(metric)
            disputed.append(metric)
        else:
            consensus_domains[metric] = tuple(
                value for value in METRICS_VALUE_NAMES[metric] if value in intersection
            )
            if len(distinct) > 1:
                overlap_only.append(metric)
                disputed.append(metric)
    return (
        consensus_domains,
        tuple(sorted(disputed)),
        tuple(sorted(disjoint)),
        tuple(sorted(overlap_only)),
    )


def _build_vector(assignment):
    fields = [metric + ":" + value for metric, value in assignment.items() if value != "X"]
    return "CVSS:4.0/" + "/".join(fields)


def _provenance(assignment, ranges):
    provenance = {}
    for metric, value in assignment.items():
        if value == "X":
            continue
        names = [
            source_name
            for source_name, values in ranges.get(metric, {}).items()
            if value in values
        ]
        provenance[metric] = sorted(names)
    return provenance


def _enumerate(domains, ranges, branch=None):
    ordered_metrics = [metric for metric in METRICS if metric in domains]
    choices = [domains[metric] for metric in ordered_metrics]
    combination_count = 1
    for choice in choices:
        combination_count *= len(choice)
    if combination_count > MAX_ENUMERATED_COMBINATIONS:
        raise ReconciliationError(
            "conservative search needs {0} vectors (limit {1}); narrow the source claims".format(
                combination_count, MAX_ENUMERATED_COMBINATIONS
            )
        )

    minimum = None
    maximum = None
    for combo in product(*choices):
        assignment = dict(zip(ordered_metrics, combo))
        vector = _build_vector(assignment)
        score, severity = recompute(vector)
        witness = Witness(
            vector=vector,
            score=score,
            severity=severity,
            provenance=_provenance(assignment, ranges),
            branch=branch,
        )
        if minimum is None or (score, vector) < (minimum.score, minimum.vector):
            minimum = witness
        if maximum is None or (score, vector) > (maximum.score, maximum.vector):
            maximum = witness
    return minimum, maximum


def _consensus_domains_with_defaults(consensus_domains, asserted_metrics):
    domains = dict(consensus_domains)
    for metric in BASE_METRICS:
        if metric not in asserted_metrics:
            domains[metric] = _legal_domain(metric)
    for metric in OPTIONAL_METRICS:
        if metric not in asserted_metrics:
            # Unasserted optional metrics stay Not Defined; CVSS4 fills the
            # specification defaults when scoring the witness.
            domains[metric] = ("X",)
    return domains


def _branch_domains(source, consensus_domains, asserted_metrics):
    domains = {}
    for metric in BASE_METRICS:
        if metric in source.claims:
            domains[metric] = tuple(source.claims[metric])
        elif metric in consensus_domains:
            domains[metric] = consensus_domains[metric]
        else:
            domains[metric] = _legal_domain(metric)
    for metric in OPTIONAL_METRICS:
        if metric in source.claims:
            domains[metric] = tuple(source.claims[metric])
        elif metric in consensus_domains:
            domains[metric] = consensus_domains[metric]
        else:
            domains[metric] = ("X",)
    return domains


def _missing_metrics(asserted_metrics):
    missing_base = tuple(metric for metric in BASE_METRICS if metric not in asserted_metrics)
    missing_optional = tuple(
        metric for metric in OPTIONAL_METRICS if metric not in asserted_metrics
    )
    return missing_base, missing_optional


def reconcile(
    case,
    environment=None,
    as_of=None,
    approval_threshold=None,
):
    """Reconcile a case document and return a :class:`ReconciliationResult`.

    ``case`` follows the fixture schema documented in ``fixtures/README.md``.
    ``environment`` and ``as_of`` default to the case-level values.
    """
    environment = environment if environment is not None else case.get("environment")
    as_of = as_of if as_of is not None else date.fromisoformat(case["as_of"])
    if isinstance(as_of, str):
        as_of = date.fromisoformat(as_of)
    threshold = (
        approval_threshold
        if approval_threshold is not None
        else float(case.get("approval_threshold", 7.0))
    )

    sources = [Source.from_dict(data) for data in case.get("sources", [])]
    _validate_claims(sources)
    active_sources, excluded = _filter_sources(sources, environment, as_of)
    if not active_sources:
        raise ReconciliationError("no active sources for environment/date combination")

    ranges = _collect_ranges(active_sources)
    asserted_metrics = set(ranges)
    (
        consensus_domains,
        disputed,
        disjoint,
        overlap_only,
    ) = _classify_metrics(ranges)
    missing_base, missing_optional = _missing_metrics(asserted_metrics)

    branches = ()
    if disjoint:
        mode = "branched"
        branch_results = []
        for source in active_sources:
            if not any(metric in source.claims for metric in disjoint):
                continue
            domains = _branch_domains(source, consensus_domains, asserted_metrics)
            witness_min, witness_max = _enumerate(domains, ranges, branch=source.name)
            branch_results.append(
                BranchResult(
                    source=source.name,
                    score_min=witness_min.score,
                    score_max=witness_max.score,
                    witness_min=witness_min,
                    witness_max=witness_max,
                )
            )
        branches = tuple(branch_results)
        witness_min = min(
            (branch.witness_min for branch in branches),
            key=lambda witness: (witness.score, witness.vector),
        )
        witness_max = max(
            (branch.witness_max for branch in branches),
            key=lambda witness: (witness.score, witness.vector),
        )
    else:
        mode = "consensus"
        domains = _consensus_domains_with_defaults(consensus_domains, asserted_metrics)
        witness_min, witness_max = _enumerate(domains, ranges)

    score_min = witness_min.score
    score_max = witness_max.score
    straddles = score_min < threshold <= score_max
    if mode == "branched":
        decision = "disputed_disjoint"
    elif straddles:
        decision = "disputed_straddle"
    else:
        decision = "signable"

    return ReconciliationResult(
        decision=decision,
        mode=mode,
        approval_threshold=threshold,
        straddles_threshold=straddles,
        score_min=score_min,
        score_max=score_max,
        witness_min=witness_min,
        witness_max=witness_max,
        disputed_metrics=disputed,
        disjoint_metrics=disjoint,
        overlap_metrics=overlap_only,
        missing_base_metrics=missing_base,
        missing_optional_metrics=missing_optional,
        active_sources=tuple(source.name for source in active_sources),
        excluded_sources=excluded,
        branches=branches,
    )
