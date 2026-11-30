"""Aggregate Bandit observations into a coverage-aware release gate."""

import os
from collections.abc import Mapping

from bandit.gate.models import ArtifactCoverage
from bandit.gate.models import CoverageReport
from bandit.gate.models import DuplicateGroup
from bandit.gate.models import ErrorRecord
from bandit.gate.models import FindingSource
from bandit.gate.models import GatePolicy
from bandit.gate.models import GateReason
from bandit.gate.models import GateResult
from bandit.gate.models import LensSummary
from bandit.gate.models import MergedFinding
from bandit.gate.models import Observation
from bandit.gate.scope import ScopeSpec
from bandit.gate.scope import path_covers
from bandit.gate.scope import to_scope_path


_SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNDEFINED": 0}


def _coerce_scope(scope):
    if isinstance(scope, ScopeSpec):
        return scope
    if isinstance(scope, Mapping):
        required = (
            scope.get("required")
            or scope.get("scope")
            or scope.get("paths")
            or scope.get("artifacts")
        )
        if required is None:
            raise ValueError("scope mapping must define 'required'")
        return ScopeSpec(required=required, root=scope.get("root"))
    return ScopeSpec(required=scope)


def _coerce_observation(value):
    if isinstance(value, Observation):
        return value
    if not isinstance(value, Mapping):
        raise TypeError(
            "observations must be Observation instances or mappings, got %r"
            % (type(value).__name__,)
        )

    observation_id = (
        value.get("observation_id")
        or value.get("id")
        or value.get("run_id")
        or value.get("name")
    )
    if not observation_id:
        raise ValueError("observation mapping requires an id")

    report = value.get("report_data") or value.get("bandit_report")
    if report is None and "report" in value:
        report = value["report"]
    if report is not None and (
        "findings" not in value and "covered_paths" not in value
    ):
        from bandit.gate.bandit_report import (
            observation_from_bandit_report,
        )

        return observation_from_bandit_report(
            report,
            observation_id,
            config=value.get("config"),
            lens_id=value.get("lens_id") or value.get("config_id"),
            domain=value.get("domain", "unspecified"),
            source=value.get("source"),
            scanner_version=value.get("scanner_version"),
            covered_paths=value.get("covered_paths"),
            root=value.get("root"),
        )

    return Observation(
        observation_id=observation_id,
        config=value.get("config"),
        lens_id=value.get("lens_id") or value.get("config_id"),
        config_fingerprint=value.get("config_fingerprint"),
        domain=value.get("domain", "unspecified"),
        covered_paths=tuple(value.get("covered_paths") or ()),
        findings=tuple(
            value.get("findings") or value.get("results") or ()
        ),
        errors=tuple(value.get("errors") or ()),
        source=value.get("source"),
        scanner=value.get("scanner", "bandit"),
        scanner_version=value.get("scanner_version"),
    )


def _path_touches(left, right):
    return path_covers(left, right) or path_covers(right, left)


def _covered_by(paths, artifact, excluded=()):
    for path in paths:
        if not _path_touches(path, artifact):
            continue
        if any(_path_touches(error, artifact) for error in excluded):
            continue
        return True
    return False


def _finding_sort_key(item):
    finding = item.finding
    return (
        -_SEVERITY_RANK.get(finding.severity, 0),
        finding.filename,
        finding.line_number or 0,
        finding.test_id,
    )


def evaluate_gate(scope, observations, policy=None):
    """Evaluate a coverage-aware gate for a set of Bandit observations.

    ``scope`` is the caller's scan responsibility scope (a
    :class:`ScopeSpec`, an iterable of paths, or a mapping with ``required``
    and optional ``root``).  ``observations`` are :class:`Observation`
    instances or equivalent mappings.

    Independence is driven by the effective configuration, not by run IDs.
    Several reports produced with one configuration are one lens and are
    reported as duplicates.  Different configurations are distinct lenses;
    their observed paths may cover different parts of the scope
    (complementary coverage).
    """
    scope = _coerce_scope(scope)
    policy = GatePolicy.from_mapping(policy)
    observations = tuple(_coerce_observation(item) for item in observations)

    if not observations:
        raise ValueError("at least one observation is required")
    ids = [observation.observation_id for observation in observations]
    if len(ids) != len(set(ids)):
        raise ValueError("observation IDs must be unique")

    artifacts = scope.resolve_artifacts()
    scoped_paths = {
        observation.observation_id: tuple(
            to_scope_path(path, scope.root)
            for path in observation.covered_paths
        )
        for observation in observations
    }
    scoped_errors = {
        observation.observation_id: tuple(
            to_scope_path(error.filename, scope.root)
            for error in observation.errors
            if error.filename
        )
        for observation in observations
    }

    lens_groups = {}
    for observation in observations:
        lens_groups.setdefault(observation.lens_key, []).append(observation)

    lenses = []
    duplicates = []
    for group in lens_groups.values():
        lens_id = group[0].effective_lens_id
        observed_artifacts = tuple(
            artifact
            for artifact in artifacts
            if any(
                _covered_by(
                    scoped_paths[item.observation_id],
                    artifact,
                    scoped_errors[item.observation_id],
                )
                for item in group
            )
        )
        paths = sorted(
            {
                path
                for item in group
                for path in scoped_paths[item.observation_id]
            }
        )
        lenses.append(
            LensSummary(
                lens_id=lens_id,
                config_fingerprint=group[0].config_fingerprint,
                scanner=group[0].scanner,
                scanner_version=group[0].scanner_version,
                observation_ids=tuple(
                    sorted(item.observation_id for item in group)
                ),
                domains=tuple(sorted({item.domain for item in group})),
                covered_paths=tuple(paths),
                observed_artifacts=observed_artifacts,
            )
        )
        if len(group) > 1:
            duplicates.append(
                DuplicateGroup(
                    lens_id=lens_id,
                    config_fingerprint=group[0].config_fingerprint,
                    observation_ids=tuple(
                        sorted(item.observation_id for item in group)
                    ),
                    observation_sources=tuple(
                        item.source for item in group
                    ),
                )
            )

    lenses.sort(key=lambda item: item.lens_id)
    duplicates.sort(key=lambda item: item.lens_id)

    items = []
    for artifact in artifacts:
        covering_observations = [
            observation
            for observation in observations
            if _covered_by(
                scoped_paths[observation.observation_id],
                artifact,
                scoped_errors[observation.observation_id],
            )
        ]
        lens_labels = sorted(
            {
                observation.effective_lens_id
                for observation in covering_observations
            }
        )
        # A lens may have several duplicate runs; count it once.
        distinct_lenses = {
            observation.lens_key for observation in covering_observations
        }
        items.append(
            ArtifactCoverage(
                path=artifact,
                observers=tuple(lens_labels),
                observation_ids=tuple(
                    sorted(
                        observation.observation_id
                        for observation in covering_observations
                    )
                ),
                covered=len(distinct_lenses)
                >= policy.min_observers_per_artifact,
                required_observers=policy.min_observers_per_artifact,
            )
        )

    union_covers_scope = all(item.observer_count >= 1 for item in items)
    complete = all(item.covered for item in items)
    coverage_mode = _coverage_mode(
        lenses, duplicates, items, complete, observations
    )
    coverage = CoverageReport(
        required=scope.required,
        artifacts=artifacts,
        items=tuple(items),
        complete=complete,
        mode=coverage_mode,
        union_covers_scope=union_covers_scope,
    )

    merged = {}
    for observation in observations:
        source = FindingSource(
            observation_id=observation.observation_id,
            lens_id=observation.effective_lens_id,
            config_fingerprint=observation.config_fingerprint,
            domain=observation.domain,
            source=observation.source,
            scanner=observation.scanner,
            scanner_version=observation.scanner_version,
        )
        for finding in observation.findings:
            entry = merged.setdefault(
                finding.key, {"finding": finding, "sources": []}
            )
            if source not in entry["sources"]:
                entry["sources"].append(source)

    findings = tuple(
        MergedFinding(
            finding=entry["finding"],
            sources=tuple(entry["sources"]),
            in_scope=scope.contains(
                entry["finding"].filename, artifacts=artifacts
            ),
            blocking=entry["finding"].severity
            in policy.blocking_severities,
        )
        for entry in merged.values()
    )
    findings = tuple(sorted(findings, key=_finding_sort_key))

    error_records = tuple(
        ErrorRecord(
            error=error,
            observation_id=observation.observation_id,
            lens_id=observation.effective_lens_id,
            source=observation.source,
        )
        for observation in observations
        for error in observation.errors
    )

    reasons = []
    if len(lenses) < policy.min_independent_observations:
        reasons.append(
            GateReason(
                code="insufficient_independent_observations",
                detail=(
                    "%d independent observation lens(es) found; at least "
                    "%d required"
                    % (
                        len(lenses),
                        policy.min_independent_observations,
                    )
                ),
                data={
                    "found": len(lenses),
                    "required": policy.min_independent_observations,
                    "observation_count": len(observations),
                    "duplicate_groups": [
                        duplicate.to_dict() for duplicate in duplicates
                    ],
                },
            )
        )

    missing = [item.path for item in items if item.observer_count == 0]
    if missing:
        reasons.append(
            GateReason(
                code="scope_not_observed",
                detail=(
                    "%d required artifact(s) were covered by no observation"
                    % len(missing)
                ),
                data={"artifacts": missing},
            )
        )

    under_observed = [
        item.path
        for item in items
        if 0 < item.observer_count < policy.min_observers_per_artifact
    ]
    if under_observed:
        reasons.append(
            GateReason(
                code="artifact_under_observed",
                detail=(
                    "%d artifact(s) have fewer than %d independent "
                    "observers"
                    % (
                        len(under_observed),
                        policy.min_observers_per_artifact,
                    )
                ),
                data={
                    "artifacts": under_observed,
                    "required_observers": (
                        policy.min_observers_per_artifact
                    ),
                },
            )
        )

    blocking = [item for item in findings if item.blocking]
    if blocking:
        reasons.append(
            GateReason(
                code="blocking_findings",
                detail="%d blocking finding(s)" % len(blocking),
                data={
                    "finding_keys": [
                        {
                            "filename": item.finding.filename,
                            "line_number": item.finding.line_number,
                            "test_id": item.finding.test_id,
                            "severity": item.finding.severity,
                            "sources": [
                                source.to_dict()
                                for source in item.sources
                            ],
                        }
                        for item in blocking
                    ]
                },
            )
        )

    if policy.block_on_scan_errors and error_records:
        reasons.append(
            GateReason(
                code="scan_errors",
                detail=(
                    "%d scan error(s) make observation coverage incomplete"
                    % len(error_records)
                ),
                data={
                    "errors": [record.to_dict() for record in error_records]
                },
            )
        )

    return GateResult(
        passed=not reasons,
        reasons=tuple(reasons),
        scope=scope,
        policy=policy,
        observations=observations,
        lenses=tuple(lenses),
        duplicates=tuple(duplicates),
        coverage=coverage,
        findings=findings,
        scan_errors=error_records,
    )


def _coverage_mode(lenses, duplicates, items, complete, observations):
    if len(lenses) <= 1:
        if len(observations) > 1 and duplicates:
            return "duplicate_only"
        return "single"

    scoped_sets = {lens.observed_artifacts for lens in lenses}
    if len(scoped_sets) == 1:
        return "redundant"
    if not complete:
        return "partial"

    full_scope = frozenset(item.path for item in items)
    if any(
        frozenset(lens.observed_artifacts) == full_scope for lens in lenses
    ):
        # A second lens that adds no scope is independent but not
        # complementary to the lens that already covered everything.
        return "overlapping"
    return "complementary"


aggregate = evaluate_gate
aggregate_gate = evaluate_gate


class GateAggregator:
    """Incrementally collect observations and evaluate the gate."""

    def __init__(self, scope, policy=None):
        self.scope = _coerce_scope(scope)
        self.policy = GatePolicy.from_mapping(policy)
        self._observations = []

    def add(self, observation):
        self._observations.append(observation)
        return self

    def extend(self, observations):
        for observation in observations:
            self.add(observation)
        return self

    def evaluate(self):
        return evaluate_gate(
            self.scope, self._observations, policy=self.policy
        )

    def __call__(self):
        return self.evaluate()


def resolve_report_path(value, base_dir=None):
    """Resolve a report path relative to a spec directory."""
    value = os.path.expanduser(str(value))
    if base_dir and not os.path.isabs(value):
        return os.path.join(base_dir, value)
    return value
