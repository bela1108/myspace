"""
Environment-aware remediation checking.

The checker consumes one candidate graph, two declarations (before and after a
plan), a priority order for lock branches, and local advisories. For every
explicit environment it resolves the branch that would actually be used,
matches advisories against the resolved versions, and reports whether the plan
really removes risk or only changes a declaration.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any

from packaging.version import Version

from pip_audit._remediation_matrix.model import (
    Advisory,
    CandidateGraph,
    CandidatePackage,
    Declaration,
    DependencySpec,
    Environment,
    LockBranch,
    RemediationPlan,
    evaluate_marker,
)


@dataclass(frozen=True)
class Scenario:
    """One side of a before/after comparison."""

    name: str
    declaration: Declaration
    branches: tuple[LockBranch, ...] = ()


@dataclass(frozen=True)
class ResolvedPackage:
    """A package selected in one environment."""

    name: str
    version: Version
    chain: tuple[str, ...]
    extras: tuple[str, ...] = ()
    mismatch: bool = False
    marker_undecidable: bool = False


@dataclass(frozen=True)
class Resolution:
    """The resolved view of one environment and one side of the comparison."""

    branch: str | None
    selected: Mapping[str, ResolvedPackage]
    undecidable: tuple[str, ...] = ()
    unresolved: tuple[str, ...] = ()
    mismatches: tuple[str, ...] = ()

    def risks(self, advisories: tuple[Advisory, ...]) -> tuple[Finding, ...]:
        """Return local advisory hits for the resolved package versions."""

        return tuple(
            Finding(
                advisory=advisory,
                package=package.name,
                version=package.version,
                chain=package.chain,
            )
            for package in self.selected.values()
            for advisory in advisories
            if advisory.canonical_name == package.name and advisory.affects(package.version)
        )


@dataclass(frozen=True)
class Finding:
    """One advisory hit in one environment."""

    advisory: Advisory
    package: str
    version: Version
    chain: tuple[str, ...]
    responsible: str | None = None
    responsible_version: Version | None = None

    @property
    def id(self) -> str:
        """The advisory identifier."""

        return self.advisory.id


@dataclass(frozen=True)
class EnvironmentResult:
    """The explainable before/after result for one environment."""

    environment: Environment
    before: Resolution
    after: Resolution
    before_findings: tuple[Finding, ...]
    after_findings: tuple[Finding, ...]
    closed: tuple[Finding, ...]
    still_open: tuple[Finding, ...]
    introduced: tuple[Finding, ...]
    declaration_changed: bool
    risk_reduced: bool
    declaration_only: bool

    @property
    def gaps(self) -> tuple[str, ...]:
        """Evidence gaps that prevent a clean verdict."""

        gaps: list[str] = []
        gaps.extend(f"undecidable marker: {item}" for item in self.after.undecidable)
        gaps.extend(f"unresolved package: {item}" for item in self.after.unresolved)
        return tuple(gaps)

    @property
    def mismatches(self) -> tuple[str, ...]:
        """Declarations whose locked version does not satisfy the new range."""

        return self.after.mismatches

    @property
    def status(self) -> str:
        """A stable human-readable status for this environment."""

        if self.introduced:
            return "regressed"
        if self.risk_reduced:
            return "risk-reduced"
        if self.declaration_only:
            return "declaration-only"
        if self.gaps:
            return "incomplete"
        return "unchanged"

    @property
    def before_ids(self) -> tuple[str, ...]:
        """Advisory IDs present before the plan."""

        return tuple(sorted({finding.id for finding in self.before_findings}))

    @property
    def after_ids(self) -> tuple[str, ...]:
        """Advisory IDs present after the plan."""

        return tuple(sorted({finding.id for finding in self.after_findings}))

    def to_json(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this result."""

        return {
            "environment": self.environment.name,
            "python_version": self.environment.python_version,
            "extras": list(self.environment.extras),
            "before_branch": self.before.branch,
            "after_branch": self.after.branch,
            "before": _resolution_json(self.before, self.before_findings),
            "after": _resolution_json(self.after, self.after_findings),
            "closed_ids": [finding.id for finding in self.closed],
            "still_open_ids": [finding.id for finding in self.still_open],
            "introduced_ids": [finding.id for finding in self.introduced],
            "mismatches": list(self.mismatches),
            "declaration_changed": self.declaration_changed,
            "risk_reduced": self.risk_reduced,
            "declaration_only": self.declaration_only,
            "status": self.status,
            "gaps": list(self.gaps),
        }


def _resolution_json(resolution: Resolution, findings: tuple[Finding, ...]) -> dict[str, Any]:
    """Render a resolution and its findings."""

    return {
        "branch": resolution.branch,
        "packages": {
            name: {
                "version": str(package.version),
                "chain": list(package.chain),
                "extras": list(package.extras),
                "mismatch": package.mismatch,
            }
            for name, package in sorted(resolution.selected.items())
        },
        "findings": [
            {
                "id": finding.id,
                "package": finding.package,
                "version": str(finding.version),
                "chain": list(finding.chain),
                "responsible": finding.responsible,
                "responsible_version": str(finding.responsible_version)
                if finding.responsible_version is not None
                else None,
            }
            for finding in findings
        ],
        "undecidable": list(resolution.undecidable),
        "unresolved": list(resolution.unresolved),
        "mismatches": list(resolution.mismatches),
    }


@dataclass(frozen=True)
class MatrixReport:
    """The complete environment matrix result."""

    results: tuple[EnvironmentResult, ...]
    priority: tuple[str, ...]
    plan: RemediationPlan

    @property
    def risk_reduced_environments(self) -> tuple[str, ...]:
        """Environments where the after risk set is a proper subset of before."""

        return tuple(result.environment.name for result in self.results if result.risk_reduced)

    @property
    def declaration_only_environments(self) -> tuple[str, ...]:
        """Environments where only a declaration moved, not the selected package."""

        return tuple(result.environment.name for result in self.results if result.declaration_only)

    @property
    def regressed_environments(self) -> tuple[str, ...]:
        """Environments where the plan introduced a new advisory."""

        return tuple(result.environment.name for result in self.results if result.introduced)

    @property
    def incomplete_environments(self) -> tuple[str, ...]:
        """Environments whose verdict has an evidence gap."""

        return tuple(result.environment.name for result in self.results if result.gaps)

    @property
    def exit_code(self) -> int:
        """Return 0 for a clean reduction, 1 for outstanding risk, 2 for gaps."""

        if self.regressed_environments or any(result.still_open for result in self.results):
            return 1
        if self.incomplete_environments:
            return 2
        return 0

    def to_json(self) -> dict[str, Any]:
        """Return the full explainable matrix as JSON data."""

        return {
            "priority": list(self.priority),
            "plan": [
                {
                    "package": target.canonical_name,
                    "version": str(target.version),
                    "reason": target.reason,
                }
                for target in self.plan.targets
            ],
            "environments": [result.to_json() for result in self.results],
            "risk_reduced": list(self.risk_reduced_environments),
            "declaration_only": list(self.declaration_only_environments),
            "regressed": list(self.regressed_environments),
            "incomplete": list(self.incomplete_environments),
        }

    def render_json(self) -> str:
        """Render the matrix as stable, indented JSON."""

        return json.dumps(self.to_json(), indent=2, sort_keys=True)

    def render_columns(self) -> str:
        """Render a compact, explainable comparison table."""

        header = (
            f"{'environment':<22} {'python':<8} {'extras':<14} {'branch':<18} "
            f"{'before':<7} {'after':<6} {'closed':<7} status"
        )
        lines = [f"priority: {','.join(self.priority) or '(none)'}", header]
        for result in self.results:
            extras = ",".join(result.environment.extras) or "-"
            branch = result.after.branch or "(unlocked)"
            lines.append(
                f"{result.environment.name:<22} {result.environment.python_short_version:<8} "
                f"{extras:<14} {branch:<18} {len(result.before_findings):<7} "
                f"{len(result.after_findings):<6} {len(result.closed):<7} {result.status}"
            )
        lines.append("")
        lines.append(f"risk-reduced: {', '.join(self.risk_reduced_environments) or '(none)'}")
        lines.append(
            f"declaration-only: {', '.join(self.declaration_only_environments) or '(none)'}"
        )
        if self.regressed_environments:
            lines.append(f"regressed: {', '.join(self.regressed_environments)}")
        if self.incomplete_environments:
            lines.append(f"incomplete: {', '.join(self.incomplete_environments)}")
        return "\n".join(lines)


class MatrixChecker:
    """Compute a before/after remediation matrix from local materials."""

    def __init__(
        self,
        graph: CandidateGraph,
        before: Scenario,
        after: Scenario,
        advisories: tuple[Advisory, ...],
        branch_order: tuple[str, ...] = (),
        plan: RemediationPlan = RemediationPlan(),
    ) -> None:
        """Create a checker from a candidate graph and two scenarios."""

        self._graph = graph
        self._before = before
        self._after = after
        self._advisories = advisories
        self._branch_order = branch_order
        self._plan = plan

    @property
    def branch_order(self) -> tuple[str, ...]:
        """The branch priority currently in force."""

        return self._branch_order

    def with_priority(self, branch_order: tuple[str, ...]) -> MatrixChecker:
        """Return a checker that recomputes the same inputs under a new priority."""

        return MatrixChecker(
            graph=self._graph,
            before=self._before,
            after=self._after,
            advisories=self._advisories,
            branch_order=branch_order,
            plan=self._plan,
        )

    def check(self, environments: tuple[Environment, ...]) -> MatrixReport:
        """Evaluate every explicit environment and return an explainable report."""

        results: list[EnvironmentResult] = []
        for environment in environments:
            before_branch = self._select_branch(self._before, environment)
            after_branch = self._select_branch(self._after, environment)
            before = self._resolve(self._before, environment, before_branch)
            after = self._resolve(self._after, environment, after_branch)
            before_findings = self._with_responsibility(
                before.risks(self._advisories), before, after
            )
            after_findings = after.risks(self._advisories)

            before_ids = {finding.id for finding in before_findings}
            after_ids = {finding.id for finding in after_findings}
            closed = tuple(finding for finding in before_findings if finding.id not in after_ids)
            still_open = tuple(finding for finding in before_findings if finding.id in after_ids)
            introduced = tuple(
                finding for finding in after_findings if finding.id not in before_ids
            )
            declaration_changed = self._before.declaration.fingerprint(
                environment
            ) != self._after.declaration.fingerprint(environment)

            results.append(
                EnvironmentResult(
                    environment=environment,
                    before=before,
                    after=after,
                    before_findings=before_findings,
                    after_findings=after_findings,
                    closed=closed,
                    still_open=still_open,
                    introduced=introduced,
                    declaration_changed=declaration_changed,
                    risk_reduced=after_ids < before_ids,
                    declaration_only=declaration_changed
                    and bool(before_ids)
                    and after_ids == before_ids
                    and not introduced,
                )
            )

        return MatrixReport(
            results=tuple(results),
            priority=self._branch_order,
            plan=self._plan,
        )

    def _select_branch(self, scenario: Scenario, environment: Environment) -> LockBranch | None:
        """Select the first matching branch in priority order."""

        by_name = {branch.name: branch for branch in scenario.branches}
        ordered_names = list(self._branch_order)
        ordered_names.extend(name for name in by_name if name not in ordered_names)
        undecided: LockBranch | None = None
        for name in ordered_names:
            branch = by_name.get(name)
            if branch is None:
                continue
            state = branch.matches(environment)
            if state is True:
                return branch
            if state is None and undecided is None:
                undecided = branch
        return undecided

    def _resolve(
        self, scenario: Scenario, environment: Environment, branch: LockBranch | None
    ) -> Resolution:
        """Resolve the declaration against a branch or the candidate graph."""

        selected: dict[str, ResolvedPackage] = {}
        undecidable: list[str] = []
        unresolved: list[str] = []
        mismatches: list[str] = []
        expanded_extras: set[tuple[str, str]] = set()

        if branch is not None and branch.matches(environment) is None:
            undecidable.append(f"branch {branch.name}: environment markers undecidable")

        queue: deque[tuple[DependencySpec, tuple[str, ...], str | None]] = deque()
        for spec in scenario.declaration.for_environment(environment):
            queue.append((spec, (), None))
        if branch is not None and branch.roots_from_packages:
            for package in branch.packages:
                queue.append(
                    (
                        DependencySpec(
                            name=package.name,
                            specifier=f"=={package.version}",
                            marker=package.marker,
                        ),
                        (),
                        None,
                    )
                )

        while queue:
            spec, chain, extra_context = queue.popleft()
            marker_state = evaluate_marker(
                spec.marker, environment.marker_environment(extra_context)
            )
            if marker_state is False:
                continue
            if marker_state is None:
                undecidable.append(f"{spec.canonical_name}: {spec.marker}")

            package = self._choose(spec, environment, branch)
            if package is None:
                unresolved.append(spec.canonical_name)
                continue

            mismatch = not spec.allows(package.version)
            if mismatch:
                mismatches.append(
                    f"{spec.canonical_name} {package.version} does not satisfy {spec.specifier or 'any'}"
                )

            existing = selected.get(package.canonical_name)
            if existing is not None:
                new_extras = tuple(sorted(set(spec.extras) - set(existing.extras)))
                if new_extras:
                    selected[package.canonical_name] = replace(
                        existing, extras=tuple(sorted(set(existing.extras) | set(spec.extras)))
                    )
                    for extra in new_extras:
                        if (package.canonical_name, extra) in expanded_extras:
                            continue
                        expanded_extras.add((package.canonical_name, extra))
                        for dependency in package.extras.get(extra, ()):
                            queue.append((dependency, chain + (package.canonical_name,), extra))
                continue

            selected[package.canonical_name] = ResolvedPackage(
                name=package.canonical_name,
                version=package.version,
                chain=chain + (package.canonical_name,),
                extras=tuple(sorted(spec.extras)),
                mismatch=mismatch,
                marker_undecidable=marker_state is None,
            )
            for dependency in package.dependencies:
                queue.append((dependency, chain + (package.canonical_name,), None))
            for extra in spec.extras:
                if (package.canonical_name, extra) in expanded_extras:
                    continue
                expanded_extras.add((package.canonical_name, extra))
                for dependency in package.extras.get(extra, ()):
                    queue.append((dependency, chain + (package.canonical_name,), extra))

        return Resolution(
            branch=branch.name if branch is not None else None,
            selected=MappingProxyType(selected),
            undecidable=tuple(sorted(set(undecidable))),
            unresolved=tuple(sorted(set(unresolved))),
            mismatches=tuple(sorted(set(mismatches))),
        )

    def _choose(
        self, spec: DependencySpec, environment: Environment, branch: LockBranch | None
    ) -> CandidatePackage | None:
        """Choose the actual package entry for one dependency edge."""

        if branch is not None:
            package = branch.package_for(spec.canonical_name, environment)
            if package is None:
                return None
            if not package.supports_python(environment.python_full_version):
                return None
            return package
        return self._graph.best_candidate(spec.canonical_name, spec, environment)

    @staticmethod
    def _with_responsibility(
        findings: tuple[Finding, ...], before: Resolution, after: Resolution
    ) -> tuple[Finding, ...]:
        """Attach the dependency whose version actually changed to each finding."""

        attributed: list[Finding] = []
        for finding in findings:
            responsible: str | None = None
            version: Version | None = None
            for name in finding.chain:
                old = before.selected.get(name)
                new = after.selected.get(name)
                if old is not None and new is not None and old.version != new.version:
                    responsible = name
                    version = new.version
                    break
                if old is not None and new is None:
                    responsible = name
                    version = None
                    break
            attributed.append(
                replace(
                    finding,
                    responsible=responsible,
                    responsible_version=version,
                )
            )
        return tuple(attributed)
