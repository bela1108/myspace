"""
Per-combination adjudication for a suite matrix.

The adjudicator runs pip-audit's Auditor once per suite combination against
the shared vulnerability service, attaches the package-use context that is
specific to that combination, applies the signed waiver scope exactly to the
combinations it names, and then merges vulnerability descriptions across
suites. Release eligibility is never merged: every SuiteResult keeps its own
decision and every merged vulnerability keeps a per-suite eligibility map.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone

from packaging.version import Version

from pip_audit._audit import AuditOptions, Auditor
from pip_audit._dependency_source import DependencyFixError, DependencySource
from pip_audit._fix import ResolvedFixVersion
from pip_audit._service.interface import ResolvedDependency, VulnerabilityService

from .model import (
    FindingDisposition,
    GateDecision,
    GateStatus,
    MatrixDefinition,
    MergedVulnerability,
    PackageUse,
    ReviewBoundary,
    StageRef,
    SuiteDecision,
    SuiteFinding,
    SuiteMatrixReport,
    SuiteResult,
    SuiteSpec,
    VulnerabilityOccurrence,
    WaiverDocument,
)


class MatrixSuiteSource(DependencySource):
    """A DependencySource yielding the resolved packages of one suite."""

    def __init__(self, packages: tuple[ResolvedDependency, ...]) -> None:
        self._packages = packages

    def collect(self) -> Iterator[ResolvedDependency]:
        """Yield the resolved packages that make up this suite."""
        yield from self._packages

    def fix(self, fix_version: ResolvedFixVersion) -> None:
        """Suite adjudication is read-only; fixes are not performed here."""
        raise DependencyFixError(
            "suite-matrix adjudication is read-only; use the standard pip-audit "
            "fix workflow for remediation"
        )


def _normalize_description(description: str) -> str:
    return " ".join(description.split())


def merge_descriptions(descriptions: list[str]) -> tuple[str, tuple[str, ...]]:
    """
    Merge descriptions that refer to the same vulnerability.

    Identical/whitespace-equivalent descriptions collapse to one. Distinct
    descriptions are preserved as variants and joined with a blank line so
    that no reviewer-supplied wording is lost.
    """
    variants: list[str] = []
    seen_normalized: set[str] = set()
    for description in descriptions:
        if not description:
            continue
        normalized = _normalize_description(description)
        if normalized in seen_normalized:
            continue
        seen_normalized.add(normalized)
        variants.append(description.strip())
    if len(variants) == 1:
        return variants[0], tuple(variants)
    return "\n\n".join(variants), tuple(variants)


def _vuln_priority(vuln_id: str) -> int:
    if vuln_id.startswith("PYSEC"):
        return 1
    if vuln_id.startswith("CVE"):
        return 2
    return 3


class _UnionFind:
    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, index: int) -> int:
        root = index
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[index] != index:
            parent = self._parent[index]
            self._parent[index] = root
            index = parent
        return root

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self._parent[right_root] = left_root


class SuiteMatrixAdjudicator:
    """Adjudicate every suite combination in a matrix against a service."""

    def __init__(
        self,
        service: VulnerabilityService,
        *,
        allow_unrecognized_environment: bool = False,
        now: datetime | None = None,
    ) -> None:
        self._service = service
        self._allow_unrecognized_env = allow_unrecognized_environment
        self._now = now or datetime.now(timezone.utc)

    def _build_boundary(
        self, matrix: MatrixDefinition, suite: SuiteSpec, waiver: WaiverDocument | None
    ) -> ReviewBoundary:
        extra_requirements = {
            extra: list(matrix.project_extra_requirements.get(extra, ())) for extra in suite.extras
        }
        directory_stage = StageRef(
            stage="directory_dependency",
            kind="pyproject.optional-dependencies",
            reference=(str(suite.project_dir / "pyproject.toml") if suite.project_dir else None),
            detail={
                "project_dir": str(suite.project_dir) if suite.project_dir else None,
                "selected_extras": list(suite.extras),
                "extra_requirements": extra_requirements,
                "declared_extra_names": sorted(matrix.project_extra_requirements),
            },
        )

        environment_stage = StageRef(
            stage="environment_resolution",
            kind="resolved-environment-manifest",
            reference=str(suite.environment_path),
            detail={
                "packages": [
                    {"name": dep.name, "version": str(dep.version)} for dep in suite.packages
                ],
                "build_environment": suite.build_environment.to_dict(),
            },
        )

        if waiver is None:
            approval_stage = StageRef(
                stage="approval",
                kind="no-waiver",
                reference=None,
                detail={"waiver_id": None, "scopes_targeting_suite": []},
            )
        else:
            targeting = [
                {
                    "scope_index": scope.source_index,
                    "suite_id": scope.suite_id,
                    "combination": list(scope.combination) if scope.combination else None,
                    "vuln_ids": list(scope.vuln_ids),
                    "reason": scope.reason,
                    "active": scope.is_active(self._now),
                    "expires_at": scope.expires_at.isoformat() if scope.expires_at else None,
                }
                for scope in waiver.scopes
                if scope.targets_suite(suite)
            ]
            approval_stage = StageRef(
                stage="approval",
                kind="waiver-scope",
                reference=str(waiver.path) if waiver.path else None,
                detail={"waiver_id": waiver.waiver_id, "scopes_targeting_suite": targeting},
            )

        return ReviewBoundary(
            directory_dependency=directory_stage,
            environment_resolution=environment_stage,
            approval=approval_stage,
        )

    def _adjudicate_suite(
        self, matrix: MatrixDefinition, suite: SuiteSpec, waiver: WaiverDocument | None
    ) -> SuiteResult:
        boundary = self._build_boundary(matrix, suite, waiver)
        auditor = Auditor(self._service, options=AuditOptions())
        source = MatrixSuiteSource(suite.packages)

        findings: list[SuiteFinding] = []
        for dependency, vulnerabilities in auditor.audit(source):
            if not isinstance(dependency, ResolvedDependency):
                continue
            use = suite.use_for(dependency.canonical_name)
            for vulnerability in vulnerabilities:
                vulnerability_ids = vulnerability.aliases | {vulnerability.id}
                scope = (
                    waiver.scope_for(suite, vulnerability_ids, self._now)
                    if waiver is not None
                    else None
                )
                if scope is not None and waiver is not None:
                    findings.append(
                        SuiteFinding(
                            suite_id=suite.suite_id,
                            dependency=dependency,
                            use=use,
                            vulnerability=vulnerability,
                            disposition=FindingDisposition.WAIVED,
                            waiver_id=waiver.waiver_id,
                            waiver_reason=scope.reason,
                        )
                    )
                else:
                    findings.append(
                        SuiteFinding(
                            suite_id=suite.suite_id,
                            dependency=dependency,
                            use=use,
                            vulnerability=vulnerability,
                            disposition=FindingDisposition.OPEN,
                        )
                    )

        blockers: list[str] = []
        env = suite.build_environment
        if not env.recognized:
            reasons = "; ".join(env.recognition_reasons) or "descriptor unrecognized"
            if self._allow_unrecognized_env:
                blockers.append(
                    f"{suite.suite_id}: unrecognized build environment presented as warning "
                    f"({reasons}); --allow-unrecognized-environment is set"
                )
            else:
                blockers.append(
                    f"{suite.suite_id}: unrecognized build environment ({reasons}); "
                    "the resolved environment cannot be verified"
                )

        blockers.extend(
            (
                f"{suite.suite_id}: open vulnerability {finding.vulnerability.id} in "
                f"{finding.dependency.canonical_name}=={finding.dependency.version} "
                "is not covered by an active waiver scope"
            )
            for finding in findings
            if finding.disposition is FindingDisposition.OPEN
        )

        # When unrecognized environments are allowed they remain warnings and
        # do not by themselves block eligibility; open findings always block.
        hard_blockers = [
            blocker
            for blocker in blockers
            if not (
                self._allow_unrecognized_env
                and "unrecognized build environment presented as warning" in blocker
            )
        ]
        decision = SuiteDecision.PASS if not hard_blockers else SuiteDecision.FAIL
        return SuiteResult(
            suite=suite,
            boundary=boundary,
            findings=tuple(findings),
            blockers=tuple(blockers),
            decision=decision,
            release_eligible=decision is SuiteDecision.PASS,
        )

    def adjudicate(
        self, matrix: MatrixDefinition, waiver: WaiverDocument | None = None
    ) -> SuiteMatrixReport:
        """Adjudicate every suite and assemble the boundary-preserving report."""
        results = tuple(self._adjudicate_suite(matrix, suite, waiver) for suite in matrix.suites)
        merged = merge_suite_findings(results)

        approved = tuple(result.suite.suite_id for result in results if result.release_eligible)
        blocked = tuple(result.suite.suite_id for result in results if not result.release_eligible)
        reasons: list[str] = []
        for result in results:
            if not result.release_eligible:
                reasons.extend(result.blockers)

        gate = GateDecision(
            status=GateStatus.PASS if not blocked else GateStatus.FAIL,
            approved_suite_ids=approved,
            blocked_suite_ids=blocked,
            reasons=tuple(reasons),
        )

        return SuiteMatrixReport(
            name=matrix.name,
            generated_at=self._now,
            matrix_path=matrix.path,
            project_dir=matrix.project_dir,
            exclusive_groups=matrix.exclusive_groups,
            waiver=waiver,
            suites=results,
            vulnerabilities=merged,
            gate=gate,
            allow_unrecognized_environment=self._allow_unrecognized_env,
        )


def merge_suite_findings(results: tuple[SuiteResult, ...]) -> tuple[MergedVulnerability, ...]:
    """
    Merge findings across suites by vulnerability identity/aliases.

    Descriptions are merged; per-suite disposition/waiver eligibility is
    preserved in each occurrence and in the eligibility mapping.
    """
    all_findings: list[SuiteFinding] = [
        finding for result in results for finding in result.findings
    ]
    if not all_findings:
        return ()

    union_find = _UnionFind(len(all_findings))
    identity_sets = [finding.vulnerability_ids for finding in all_findings]
    for left in range(len(all_findings)):
        for right in range(left + 1, len(all_findings)):
            if identity_sets[left] & identity_sets[right]:
                union_find.union(left, right)

    clusters: dict[int, list[int]] = {}
    for index in range(len(all_findings)):
        root = union_find.find(index)
        clusters.setdefault(root, []).append(index)

    suite_order = [result.suite.suite_id for result in results]
    merged: list[MergedVulnerability] = []

    for indices in clusters.values():
        cluster_findings = [all_findings[index] for index in indices]

        primary = min(
            (finding.vulnerability for finding in cluster_findings),
            key=lambda vuln: (_vuln_priority(vuln.id), vuln.id),
        )
        all_ids: set[str] = set()
        fix_versions: set[Version] = set()
        for finding in cluster_findings:
            all_ids |= finding.vulnerability_ids
            fix_versions.update(finding.vulnerability.fix_versions)

        aliases = tuple(sorted(all_ids - {primary.id}))
        description, variants = merge_descriptions(
            [finding.vulnerability.description for finding in cluster_findings]
        )

        occurrences: list[VulnerabilityOccurrence] = []
        eligibility: dict[str, str] = {}
        for suite_id in suite_order:
            suite_findings = [f for f in cluster_findings if f.suite_id == suite_id]
            if not suite_findings:
                continue
            for finding in suite_findings:
                use: PackageUse | None = finding.use
                occurrences.append(
                    VulnerabilityOccurrence(
                        suite_id=suite_id,
                        package=finding.dependency.canonical_name,
                        version=str(finding.dependency.version),
                        role=use.role if use is not None else None,
                        extra=use.extra if use is not None else None,
                        disposition=finding.disposition,
                        waiver_id=finding.waiver_id,
                    )
                )
            if any(f.disposition is FindingDisposition.OPEN for f in suite_findings):
                eligibility[suite_id] = FindingDisposition.OPEN.value
            else:
                waiver_ids = sorted(
                    {f.waiver_id for f in suite_findings if f.waiver_id is not None}
                )
                eligibility[suite_id] = f"waived:{','.join(waiver_ids)}" if waiver_ids else "open"

        merged.append(
            MergedVulnerability(
                id=primary.id,
                aliases=aliases,
                description=description,
                description_variants=variants,
                fix_versions=tuple(str(version) for version in sorted(fix_versions)),
                occurrences=tuple(occurrences),
                eligibility=eligibility,
            )
        )

    merged.sort(key=lambda item: (_vuln_priority(item.id), item.id))
    return tuple(merged)
