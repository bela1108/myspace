# -*- coding: utf-8 -*-
"""
Evaluate package evidence against a policy.

The evaluator never merges the three report buckets:

* violations         - confirmed debug-build evidence, not allowlisted;
* introduction source - attribution of every finding to the packaged
  assemblies whose AssemblyRef declarations pull the component in;
* missing information - assemblies without any build-configuration
  evidence, and dependency declarations retained by a packaging stage
  whose payload is absent from the package.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .evidence import AssemblyEvidence, PackageEvidence
from .policy import AllowRule, Policy

#: Finding kinds, stable for machine consumers.
VIOLATION = "violation"
ALLOWED = "allowed"
MISSING_INFO = "missing-info"
RETAINED_DECLARATION = "retained-declaration"

PACKAGE_ROOT = "<package-root>"

#: References that are provided by the .NET runtime itself and are never
#: expected to ship inside a package.  They are excluded from the
#: retained-declaration analysis.
FRAMEWORK_REF_PREFIXES = ("mscorlib", "netstandard", "system")
FRAMEWORK_REF_NAMES = frozenset(
    {"windowsbase", "presentationcore", "presentationframework"}
)


def _is_framework_reference(name: str) -> bool:
    lowered = name.lower()
    if lowered in FRAMEWORK_REF_NAMES:
        return True
    return any(
        lowered == prefix or lowered.startswith(prefix + ".")
        for prefix in FRAMEWORK_REF_PREFIXES
    )


@dataclass
class Finding:
    """One explainable gate finding."""

    kind: str
    subject: str
    field: str
    evidence: str
    rule: str
    introduced_by: List[str] = field(default_factory=list)
    allow_reason: Optional[str] = None
    notes: List[str] = field(default_factory=list)


@dataclass
class GateReport:
    """The full acceptance result for one package under one policy."""

    profile: str
    package_root: str
    violations: List[Finding] = field(default_factory=list)
    allowed: List[Finding] = field(default_factory=list)
    missing_info: List[Finding] = field(default_factory=list)
    clean: List[str] = field(default_factory=list)
    skipped: List[tuple] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """The gate passes when there are no confirmed violations."""
        return not self.violations

    @property
    def findings(self) -> List[Finding]:
        return self.violations + self.allowed + self.missing_info


def _introduction_map(package: PackageEvidence) -> Dict[str, List[str]]:
    """Map each packaged assembly name to the assemblies referencing it."""
    names = {a.name.lower() for a in package.assemblies}
    introduced: Dict[str, List[str]] = {}
    for assembly in package.assemblies:
        for ref in assembly.declared_refs:
            if ref.name.lower() in names:
                introduced.setdefault(ref.name.lower(), []).append(assembly.name)
    for referrers in introduced.values():
        referrers.sort()
    return introduced


def _introduced_by(
    evidence: AssemblyEvidence, introduced: Dict[str, List[str]]
) -> List[str]:
    referrers = introduced.get(evidence.name.lower())
    if referrers:
        return list(referrers)
    return [PACKAGE_ROOT]


def _classify(
    evidence: AssemblyEvidence, policy: Policy, introduced: Dict[str, List[str]]
) -> Optional[Finding]:
    subject = "{} {}".format(evidence.name, evidence.version)
    introduced_by = _introduced_by(evidence, introduced)
    signals = evidence.debug_signals

    if signals:
        allow_rule: Optional[AllowRule] = policy.find_allow_rule(evidence)
        if allow_rule is not None:
            return Finding(
                kind=ALLOWED,
                subject=subject,
                field="DebuggableAttribute/AssemblyFlags",
                evidence="; ".join(signals),
                rule="explicit allowlist entry",
                introduced_by=introduced_by,
                allow_reason=allow_rule.reason,
                notes=list(evidence.notes),
            )
        if policy.debug_signals_are_violations:
            return Finding(
                kind=VIOLATION,
                subject=subject,
                field="DebuggableAttribute/AssemblyFlags",
                evidence="; ".join(signals),
                rule="{} policy forbids debug-build signals".format(policy.profile),
                introduced_by=introduced_by,
                notes=list(evidence.notes),
            )
        return Finding(
            kind=ALLOWED,
            subject=subject,
            field="DebuggableAttribute/AssemblyFlags",
            evidence="; ".join(signals),
            rule="{} policy expects debug-build signals".format(policy.profile),
            introduced_by=introduced_by,
            notes=list(evidence.notes),
        )

    if not evidence.has_any_build_evidence:
        return Finding(
            kind=MISSING_INFO,
            subject=subject,
            field="DebuggableAttribute/AssemblyFlags",
            evidence="no DebuggableAttribute and no JIT compile flags",
            rule="build configuration cannot be determined offline",
            introduced_by=introduced_by,
            notes=list(evidence.notes),
        )

    return None


def _retained_declarations(
    package: PackageEvidence, introduced: Dict[str, List[str]]
) -> List[Finding]:
    """Dependency declarations whose payload is absent from the package.

    A packaging stage may keep part of the development-dependency
    declarations (AssemblyRef rows) while dropping the referenced
    assemblies themselves.  These cannot be confirmed as violations --
    the payload is not shipped -- so they are reported as missing
    information, attributed to the declaring assembly.
    """
    names = {a.name.lower() for a in package.assemblies}
    findings: List[Finding] = []
    seen = set()
    for assembly in package.assemblies:
        for ref in assembly.declared_refs:
            key = (assembly.name.lower(), ref.name.lower())
            if (
                ref.name.lower() in names
                or key in seen
                or _is_framework_reference(ref.name)
            ):
                continue
            seen.add(key)
            findings.append(
                Finding(
                    kind=RETAINED_DECLARATION,
                    subject="{} {}".format(ref.name, ref.version),
                    field="AssemblyRef declaration",
                    evidence=(
                        "declared by {} but no matching assembly in package"
                    ).format(assembly.name),
                    rule="declaration retained by packaging; payload absent",
                    introduced_by=[assembly.name],
                )
            )
    findings.sort(key=lambda f: (f.subject.lower(), f.introduced_by))
    return findings


def evaluate(package: PackageEvidence, policy: Policy) -> GateReport:
    """Evaluate extracted package evidence under the given policy."""
    report = GateReport(
        profile=policy.profile,
        package_root=package.root,
        skipped=list(package.skipped),
    )
    introduced = _introduction_map(package)

    for evidence in package.assemblies:
        finding = _classify(evidence, policy, introduced)
        if finding is None:
            report.clean.append(
                "{} {}".format(evidence.name, evidence.version)
            )
        elif finding.kind == VIOLATION:
            report.violations.append(finding)
        elif finding.kind == ALLOWED:
            report.allowed.append(finding)
        else:
            report.missing_info.append(finding)

    report.missing_info.extend(_retained_declarations(package, introduced))
    return report
