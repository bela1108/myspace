"""
Core data model for suite-matrix adjudication.

Every object in this module is intentionally frozen: a suite combination is
an immutable review unit that flows from the directory dependency input
through environment resolution to the signed approval output.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from packaging.version import Version

from pip_audit._service.interface import ResolvedDependency, VulnerabilityResult

MATRIX_SCHEMA = "pip-audit-suite-matrix/v1"
ENVIRONMENT_SCHEMA = "pip-audit-suite-environment/v1"
WAIVER_SCHEMA = "pip-audit-waiver/v1"
REPORT_SCHEMA = "pip-audit-suite-report/v1"
SIGNOFF_SCHEMA = "pip-audit-suite-signoff/v1"


class EnvironmentStatus(str, enum.Enum):
    """Recognition state of a resolved suite's build environment."""

    RECOGNIZED = "recognized"
    UNRECOGNIZED = "unrecognized"


class SuiteDecision(str, enum.Enum):
    """Per-combination adjudication decision."""

    PASS = "pass"
    FAIL = "fail"


class FindingDisposition(str, enum.Enum):
    """How a single vulnerability finding is treated by the approval."""

    WAIVED = "waived"
    OPEN = "open"


class GateStatus(str, enum.Enum):
    """Aggregate release gate across every declared suite combination."""

    PASS = "pass"
    FAIL = "fail"


@dataclass(frozen=True)
class BuildEnvironment:
    """
    The build/runtime environment a suite was resolved in.

    The recognized flag is False when the descriptor cannot be mapped to a
    known Python build environment; recognition_reasons records why so that
    the condition is presented in reports instead of being silently treated
    as an ordinary environment.
    """

    builder: str | None
    implementation: str | None
    python_version: str | None
    platform: str | None
    resolver: str | None
    recognized: bool
    recognition_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "builder": self.builder,
            "implementation": self.implementation,
            "python_version": self.python_version,
            "platform": self.platform,
            "resolver": self.resolver,
            "status": (
                EnvironmentStatus.RECOGNIZED.value
                if self.recognized
                else EnvironmentStatus.UNRECOGNIZED.value
            ),
            "recognition_reasons": list(self.recognition_reasons),
        }


@dataclass(frozen=True)
class PackageUse:
    """
    The independent purpose a physical package serves inside one suite.

    The same distribution (same canonical name and version) can carry a
    different role/purpose under different extras; uses are scoped to a
    single suite combination.
    """

    canonical_name: str
    name: str
    version: Version
    role: str | None = None
    extra: str | None = None
    purpose: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.canonical_name,
            "version": str(self.version),
            "role": self.role,
            "extra": self.extra,
            "purpose": self.purpose,
        }


@dataclass(frozen=True)
class StageRef:
    """A reviewable reference to one stage of the suite boundary."""

    stage: str
    kind: str
    reference: str | None
    detail: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "kind": self.kind,
            "reference": self.reference,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class ReviewBoundary:
    """
    The three linked stages that define a reviewable suite boundary.

    A reviewer can trace a decision from the directory dependency
    declaration, through the resolved environment, to the waiver scope that
    was applied (or the absence of one).
    """

    directory_dependency: StageRef
    environment_resolution: StageRef
    approval: StageRef

    def to_dict(self) -> dict[str, Any]:
        return {
            "directory_dependency": self.directory_dependency.to_dict(),
            "environment_resolution": self.environment_resolution.to_dict(),
            "approval": self.approval.to_dict(),
        }


@dataclass(frozen=True)
class ExclusiveGroup:
    """A group of extras that are mutually exclusive in the software."""

    name: str
    extras: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "extras": list(self.extras)}


@dataclass(frozen=True)
class SuiteSpec:
    """A single adjudicated combination of mutually exclusive extras."""

    suite_id: str
    label: str
    extras: tuple[str, ...]
    environment_path: Path
    project_dir: Path | None
    packages: tuple[ResolvedDependency, ...]
    uses: tuple[PackageUse, ...]
    build_environment: BuildEnvironment

    def use_for(self, canonical_name: str) -> PackageUse | None:
        for use in self.uses:
            if use.canonical_name == canonical_name:
                return use
        return None

    def package_names(self) -> set[str]:
        return {dep.canonical_name for dep in self.packages}


@dataclass(frozen=True)
class MatrixDefinition:
    """The full suite matrix for one software project."""

    name: str
    path: Path
    project_dir: Path | None
    exclusive_groups: tuple[ExclusiveGroup, ...]
    suites: tuple[SuiteSpec, ...]
    project_extra_requirements: Mapping[str, tuple[str, ...]]

    def suite(self, suite_id: str) -> SuiteSpec:
        for suite in self.suites:
            if suite.suite_id == suite_id:
                return suite
        raise KeyError(suite_id)


@dataclass(frozen=True)
class WaiverScope:
    """
    One signed scope inside a waiver document.

    A scope targets exactly one suite id or one exact extra combination;
    vulnerability matching uses the vulnerability id and aliases. An empty
    vuln_ids tuple means the scope covers every finding in the suite.
    """

    suite_id: str | None
    combination: tuple[str, ...] | None
    vuln_ids: tuple[str, ...]
    reason: str | None
    expires_at: datetime | None
    source_index: int

    def targets_suite(self, suite: SuiteSpec) -> bool:
        if self.suite_id is not None:
            return self.suite_id == suite.suite_id
        if self.combination is not None:
            return tuple(sorted(self.combination)) == tuple(sorted(suite.extras))
        return False

    def covers_vulnerability(self, vulnerability_ids: set[str]) -> bool:
        return not self.vuln_ids or bool(set(self.vuln_ids) & vulnerability_ids)

    def is_active(self, now: datetime) -> bool:
        if self.expires_at is None:
            return True
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=now.tzinfo)
        return expires >= now


@dataclass(frozen=True)
class WaiverDocument:
    """A signed risk-acceptance / exemption document."""

    waiver_id: str
    title: str | None
    signer: str | None
    signed_at: datetime | None
    signature: str | None
    scopes: tuple[WaiverScope, ...]
    path: Path | None = None

    def scope_for(
        self, suite: SuiteSpec, vulnerability_ids: set[str], now: datetime
    ) -> WaiverScope | None:
        """Return the first active scope covering suite and the vulnerability."""
        for scope in self.scopes:
            if not scope.is_active(now):
                continue
            if scope.targets_suite(suite) and scope.covers_vulnerability(vulnerability_ids):
                return scope
        return None


@dataclass(frozen=True)
class SuiteFinding:
    """One vulnerability finding scoped to one suite combination."""

    suite_id: str
    dependency: ResolvedDependency
    use: PackageUse | None
    vulnerability: VulnerabilityResult
    disposition: FindingDisposition
    waiver_id: str | None = None
    waiver_reason: str | None = None

    @property
    def vulnerability_ids(self) -> set[str]:
        return self.vulnerability.aliases | {self.vulnerability.id}


@dataclass(frozen=True)
class SuiteResult:
    """The adjudicated result for a single suite combination."""

    suite: SuiteSpec
    boundary: ReviewBoundary
    findings: tuple[SuiteFinding, ...]
    blockers: tuple[str, ...]
    decision: SuiteDecision
    release_eligible: bool


@dataclass(frozen=True)
class VulnerabilityOccurrence:
    """A single appearance of a merged vulnerability in one suite."""

    suite_id: str
    package: str
    version: str
    role: str | None
    extra: str | None
    disposition: FindingDisposition
    waiver_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "package": self.package,
            "version": self.version,
            "role": self.role,
            "extra": self.extra,
            "disposition": self.disposition.value,
            "waiver_id": self.waiver_id,
        }


@dataclass(frozen=True)
class MergedVulnerability:
    """
    A vulnerability summary merged across suites by identity/aliases.

    Descriptions may be merged here, but per-suite eligibility is retained
    verbatim in the eligibility mapping and never collapsed into a single
    approval.
    """

    id: str
    aliases: tuple[str, ...]
    description: str
    description_variants: tuple[str, ...]
    fix_versions: tuple[str, ...]
    occurrences: tuple[VulnerabilityOccurrence, ...]
    eligibility: Mapping[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "aliases": list(self.aliases),
            "description": self.description,
            "description_variants": list(self.description_variants),
            "fix_versions": list(self.fix_versions),
            "occurrences": [occurrence.to_dict() for occurrence in self.occurrences],
            "eligibility": dict(self.eligibility),
        }


@dataclass(frozen=True)
class GateDecision:
    """The aggregate release gate across all declared combinations."""

    status: GateStatus
    approved_suite_ids: tuple[str, ...]
    blocked_suite_ids: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "approved_suite_ids": list(self.approved_suite_ids),
            "blocked_suite_ids": list(self.blocked_suite_ids),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class SuiteMatrixReport:
    """The complete, reviewable suite-matrix adjudication report."""

    name: str
    generated_at: datetime
    matrix_path: Path
    project_dir: Path | None
    exclusive_groups: tuple[ExclusiveGroup, ...]
    waiver: WaiverDocument | None
    suites: tuple[SuiteResult, ...]
    vulnerabilities: tuple[MergedVulnerability, ...]
    gate: GateDecision
    allow_unrecognized_environment: bool
