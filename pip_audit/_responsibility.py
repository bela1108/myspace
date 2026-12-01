"""
Local responsibility-aware audit routing for multiple lock manifests.

Two packaging teams maintain different local lock files:

* the top-manifest team edits the project's top-level manifest
  (pyproject.toml dependency declarations or a pinned requirements file);
* the packaging team owns one or more packaging-target locks (PEP 751
  pylock files for concrete build targets).

A local responsibility map (TOML or JSON) declares the teams, the files each
team owns, and the build registration list for every packaging target.  The
auditor joins those files with vulnerability evidence coming from either a
small local advisory catalog or a legacy pip-audit -f json report, and routes
every result into one of three actionable categories:

* direct_fix (可直接修正): the owning team can resolve the issue by editing
  only their own file;
* coordinated (需要联动): the same package occurs in both responsibility
  domains, so the top-level constraint and the target lock must be changed in
  a linked way.  Each domain receives its own concrete action;
* missing_build_registration (缺失构建登记): a package pinned in a
  packaging-target lock is not registered for that build target.

The module is fully offline and deterministic.  It does not change the existing
pip-audit audit pipeline or its output formats; the legacy JSON format is
accepted as evidence and keeps working unchanged.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomli
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

logger = logging.getLogger(__name__)

CODE_SPAN = chr(96)

CATEGORY_DIRECT_FIX = "direct_fix"
CATEGORY_COORDINATED = "coordinated"
CATEGORY_MISSING_REGISTRATION = "missing_build_registration"

CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_DIRECT_FIX: "可直接修正",
    CATEGORY_COORDINATED: "需要联动",
    CATEGORY_MISSING_REGISTRATION: "缺失构建登记",
}

CATEGORY_ORDER: tuple[str, ...] = (
    CATEGORY_COORDINATED,
    CATEGORY_DIRECT_FIX,
    CATEGORY_MISSING_REGISTRATION,
)

ROLE_TOP_MANIFEST = "top_manifest"
ROLE_TARGET_LOCK = "target_lock"

KIND_PYPROJECT_MANIFEST = "pyproject_manifest"
KIND_REQUIREMENTS = "requirements"
KIND_PYLOCK = "pylock"

MANIFEST_KINDS: frozenset[str] = frozenset({KIND_PYPROJECT_MANIFEST, KIND_REQUIREMENTS})
SUPPORTED_KINDS: frozenset[str] = MANIFEST_KINDS | frozenset({KIND_PYLOCK})


class ResponsibilityError(ValueError):
    """Base class for responsibility-map and lock-audit errors."""


class ResponsibilityMapError(ResponsibilityError):
    """Raised when the local responsibility map is missing or malformed."""


class LockAuditError(ResponsibilityError):
    """Raised when a lock or manifest file cannot be interpreted."""


@dataclass(frozen=True)
class Team:
    """A responsibility domain (team) and the role it plays."""

    id: str
    name: str
    role: str
    contact: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the team for JSON output."""
        return {"id": self.id, "name": self.name, "role": self.role, "contact": self.contact}


@dataclass(frozen=True)
class SourceSpec:
    """A single audited manifest/lock file and its ownership declaration."""

    path: str
    absolute_path: Path
    team_id: str
    kind: str
    label: str | None = None
    target: str | None = None
    registration: tuple[str, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the source declaration for JSON output."""
        return {
            "path": self.path,
            "team": self.team_id,
            "kind": self.kind,
            "label": self.label,
            "target": self.target,
            "registration": list(self.registration) if self.registration is not None else None,
        }


@dataclass(frozen=True)
class ResponsibilityMap:
    """The parsed local responsibility mapping."""

    map_path: Path
    project: str
    teams: dict[str, Team]
    sources: list[SourceSpec]
    advisory_catalog: Path | None

    @property
    def map_dir(self) -> Path:
        """Directory containing the map and all relative inputs."""
        return self.map_path.parent


@dataclass(frozen=True)
class ManifestDependency:
    """A single dependency declaration from a top-level manifest."""

    name: str
    raw: str
    specifier: SpecifierSet
    pinned: Version | None


@dataclass(frozen=True)
class LockPackage:
    """A single resolved package entry from a packaging-target lock."""

    name: str
    version: Version
    dependencies: tuple[str, ...]


@dataclass(frozen=True)
class AdvisoryRule:
    """A local advisory rule matched against concrete locked versions."""

    advisory_id: str
    package: str
    aliases: tuple[str, ...]
    specifiers: SpecifierSet
    fixed_version: Version | None
    summary: str | None


@dataclass(frozen=True)
class EvidenceHit:
    """A single vulnerability observation attached to a package version."""

    package: str
    version: Version
    advisory_id: str
    aliases: tuple[str, ...]
    fixed_versions: tuple[str, ...]
    source: str
    summary: str | None = None


@dataclass
class ResponsibilityReport:
    """The complete classified audit result."""

    project: str
    map_path: str
    evidence_sources: list[str]
    teams: list[dict[str, Any]]
    sources: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    crosswalk: list[dict[str, Any]]
    unmatched_evidence: list[dict[str, Any]]
    summary: dict[str, Any]
    checks: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the report."""
        return {
            "project": self.project,
            "map": self.map_path,
            "evidence_sources": self.evidence_sources,
            "teams": self.teams,
            "sources": self.sources,
            "categories": CATEGORY_LABELS,
            "summary": self.summary,
            "checks": self.checks,
            "findings": self.findings,
            "crosswalk": self.crosswalk,
            "unmatched_evidence": self.unmatched_evidence,
        }


def _optional_str(value: Any) -> str | None:
    """Return value as a stripped string, or None when empty."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _slug(text: str) -> str:
    """Convert an identifier into a stable coordination-id fragment."""
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()


def _read_structured(path: Path) -> dict[str, Any]:
    """Read a TOML or JSON file into a top-level mapping."""
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
        else:
            with path.open("rb") as handle:
                data = tomli.load(handle)
    except FileNotFoundError as exc:
        raise ResponsibilityMapError(f"file not found: {path}") from exc
    except (tomli.TOMLDecodeError, json.JSONDecodeError, OSError) as exc:
        raise ResponsibilityMapError(f"cannot read structured file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ResponsibilityMapError(f"{path}: expected a table/object at the top level")
    return data


def load_responsibility_map(map_path: str | Path) -> ResponsibilityMap:
    """
    Load and validate the local responsibility mapping.

    The map is a TOML (or JSON) document with [[teams]] and [[sources]]
    arrays.  Every source names the team that owns the file; packaging-target
    locks may carry an explicit registration list of canonical package names
    that are registered for that build target.
    """
    path = Path(map_path).expanduser().resolve()
    data = _read_structured(path)

    project = _optional_str(data.get("project")) or path.stem
    teams_raw = data.get("teams")
    sources_raw = data.get("sources")
    if not isinstance(teams_raw, list) or not teams_raw:
        raise ResponsibilityMapError(f"{path}: 'teams' must be a non-empty list")
    if not isinstance(sources_raw, list) or not sources_raw:
        raise ResponsibilityMapError(f"{path}: 'sources' must be a non-empty list")

    teams: dict[str, Team] = {}
    for index, raw_team in enumerate(teams_raw):
        if not isinstance(raw_team, dict):
            raise ResponsibilityMapError(f"{path}: teams[{index}] must be a table")
        team_id = _optional_str(raw_team.get("id"))
        role = _optional_str(raw_team.get("role"))
        if team_id is None or role is None:
            raise ResponsibilityMapError(f"{path}: teams[{index}] require 'id' and 'role'")
        if role not in (ROLE_TOP_MANIFEST, ROLE_TARGET_LOCK):
            raise ResponsibilityMapError(f"{path}: team {team_id} has unsupported role {role!r}")
        teams[team_id] = Team(
            id=team_id,
            name=_optional_str(raw_team.get("name")) or team_id,
            role=role,
            contact=_optional_str(raw_team.get("contact")),
        )

    sources: list[SourceSpec] = []
    seen_paths: set[str] = set()
    for index, raw_source in enumerate(sources_raw):
        if not isinstance(raw_source, dict):
            raise ResponsibilityMapError(f"{path}: sources[{index}] must be a table")
        rel_path = _optional_str(raw_source.get("path"))
        team_id = _optional_str(raw_source.get("team"))
        kind = _optional_str(raw_source.get("kind"))
        if rel_path is None or team_id is None or kind is None:
            raise ResponsibilityMapError(
                f"{path}: sources[{index}] require 'path', 'team' and 'kind'"
            )
        if rel_path in seen_paths:
            raise ResponsibilityMapError(f"{path}: duplicate source path {rel_path}")
        seen_paths.add(rel_path)
        if team_id not in teams:
            raise ResponsibilityMapError(
                f"{path}: source {rel_path} references unknown team {team_id!r}"
            )
        if kind not in SUPPORTED_KINDS:
            raise ResponsibilityMapError(f"{path}: source {rel_path} has unsupported kind {kind!r}")
        team_role = teams[team_id].role
        if kind == KIND_PYLOCK and team_role != ROLE_TARGET_LOCK:
            raise ResponsibilityMapError(
                f"{path}: pylock source {rel_path} must be owned by a target_lock team"
            )
        if kind in MANIFEST_KINDS and team_role != ROLE_TOP_MANIFEST:
            raise ResponsibilityMapError(
                f"{path}: manifest source {rel_path} must be owned by a top_manifest team"
            )

        registration: tuple[str, ...] | None = None
        if "registration" in raw_source and raw_source["registration"] is not None:
            reg = raw_source["registration"]
            if not isinstance(reg, list) or not all(
                isinstance(name, str) and name.strip() for name in reg
            ):
                raise ResponsibilityMapError(
                    f"{path}: source {rel_path} 'registration' must be a list of package names"
                )
            registration = tuple(canonicalize_name(name.strip()) for name in reg)

        catalog_path: Path | None = None
        catalog = _optional_str(data.get("advisory_catalog"))
        if catalog is not None:
            catalog_path = (path.parent / catalog).resolve()

        sources.append(
            SourceSpec(
                path=rel_path,
                absolute_path=(path.parent / rel_path).resolve(),
                team_id=team_id,
                kind=kind,
                label=_optional_str(raw_source.get("label")),
                target=_optional_str(raw_source.get("target")),
                registration=registration,
            )
        )

    return ResponsibilityMap(
        map_path=path,
        project=project,
        teams=teams,
        sources=sources,
        advisory_catalog=catalog_path,
    )


def parse_manifest_dependency(raw_requirement: str) -> ManifestDependency:
    """Parse one requirement string into a canonical manifest dependency."""
    text = raw_requirement.strip()
    try:
        requirement = Requirement(text)
    except Exception as exc:  # packaging raises InvalidRequirement (a ValueError)
        raise LockAuditError(f"cannot parse requirement {raw_requirement!r}: {exc}") from exc

    pinned: Version | None = None
    specifier = requirement.specifier
    if len(specifier) == 1:
        only = next(iter(specifier))
        if only.operator == "==" and not only.version.endswith(".*"):
            try:
                pinned = Version(only.version)
            except InvalidVersion:
                pinned = None
    return ManifestDependency(
        name=canonicalize_name(requirement.name),
        raw=text,
        specifier=specifier,
        pinned=pinned,
    )


def parse_manifest(source: SourceSpec) -> list[ManifestDependency]:
    """Parse a top-level manifest source (pyproject.toml or requirements)."""
    if not source.absolute_path.is_file():
        raise LockAuditError(f"manifest not found: {source.path}")

    if source.kind == KIND_PYPROJECT_MANIFEST:
        data = _read_structured(source.absolute_path)
        project = data.get("project")
        if not isinstance(project, dict):
            raise LockAuditError(f"{source.path}: missing [project] table")
        dependencies = project.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise LockAuditError(f"{source.path}: [project].dependencies must be a list")
        return [parse_manifest_dependency(str(dep)) for dep in dependencies]

    dependencies: list[ManifestDependency] = []
    for line_number, line in enumerate(
        source.absolute_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        try:
            dependencies.append(parse_manifest_dependency(line))
        except LockAuditError as exc:
            raise LockAuditError(f"{source.path}:{line_number}: {exc}") from exc
    return dependencies


def _lock_dependency_name(dependency: Any) -> str | None:
    """Extract a canonical package name from a pylock dependency edge."""
    if isinstance(dependency, str):
        try:
            return canonicalize_name(Requirement(dependency).name)
        except Exception:
            return canonicalize_name(dependency)
    if isinstance(dependency, dict):
        name = dependency.get("name")
        if isinstance(name, str) and name.strip():
            return canonicalize_name(name.strip())
    return None


def parse_lock(source: SourceSpec) -> list[LockPackage]:
    """Parse a PEP 751-style pylock packaging-target lock file."""
    if not source.absolute_path.is_file():
        raise LockAuditError(f"lockfile not found: {source.path}")

    data = _read_structured(source.absolute_path)
    lock_version = data.get("lock-version")
    if not lock_version:
        raise LockAuditError(f"{source.path}: missing lock-version")
    try:
        if Version(str(lock_version)).major != 1:
            raise LockAuditError(f"{source.path}: unsupported lock-version {lock_version!r}")
    except InvalidVersion as exc:
        raise LockAuditError(f"{source.path}: invalid lock-version {lock_version!r}") from exc

    packages = data.get("packages")
    if not isinstance(packages, list) or not packages:
        raise LockAuditError(f"{source.path}: missing packages in lockfile")

    parsed: list[LockPackage] = []
    for index, package in enumerate(packages):
        if not isinstance(package, dict):
            raise LockAuditError(f"{source.path}: packages[{index}] must be a table")
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not name.strip():
            raise LockAuditError(f"{source.path}: packages[{index}] missing name")
        if not version:
            raise LockAuditError(f"{source.path}: packages[{index}] {name} missing version")
        try:
            parsed_version = Version(str(version))
        except InvalidVersion as exc:
            raise LockAuditError(f"{source.path}: {name} has invalid version {version!r}") from exc

        dependency_names = {
            dep_name
            for dep in (package.get("dependencies") or [])
            if (dep_name := _lock_dependency_name(dep)) is not None
        }
        parsed.append(
            LockPackage(
                name=canonicalize_name(name.strip()),
                version=parsed_version,
                dependencies=tuple(sorted(dependency_names)),
            )
        )
    return parsed


def load_advisory_catalog(path: str | Path) -> list[AdvisoryRule]:
    """
    Load a small local advisory catalog.

    Schema: {"advisories": [{"id": "GHSA-...", "package": "name",
    "aliases": ["CVE-..."], "affected": [">=1.4,<1.4.2"], "fixed": "1.4.2",
    "summary": "..."}]}.  When affected is omitted but fixed is present, the
    rule matches every version below the fixed version.
    """
    catalog_path = Path(path)
    data = _read_structured(catalog_path)
    raw_rules = data.get("advisories")
    if not isinstance(raw_rules, list):
        raise ResponsibilityMapError(f"{catalog_path}: 'advisories' must be a list")

    rules: list[AdvisoryRule] = []
    for index, raw in enumerate(raw_rules):
        if not isinstance(raw, dict):
            raise ResponsibilityMapError(f"{catalog_path}: advisories[{index}] must be a table")
        advisory_id = _optional_str(raw.get("id"))
        package = _optional_str(raw.get("package"))
        if advisory_id is None or package is None:
            raise ResponsibilityMapError(
                f"{catalog_path}: advisories[{index}] require 'id' and 'package'"
            )
        aliases = tuple(str(alias) for alias in (raw.get("aliases") or []) if str(alias))
        fixed_version: Version | None = None
        if raw.get("fixed"):
            try:
                fixed_version = Version(str(raw["fixed"]))
            except InvalidVersion as exc:
                raise ResponsibilityMapError(
                    f"{catalog_path}: {advisory_id} has invalid fixed version {raw['fixed']!r}"
                ) from exc

        affected = raw.get("affected")
        if isinstance(affected, list) and affected:
            try:
                specifiers = SpecifierSet(",".join(str(item) for item in affected))
            except Exception as exc:
                raise ResponsibilityMapError(
                    f"{catalog_path}: {advisory_id} has invalid affected range {affected!r}"
                ) from exc
        elif fixed_version is not None:
            specifiers = SpecifierSet(f"<{fixed_version}")
        else:
            raise ResponsibilityMapError(
                f"{catalog_path}: {advisory_id} requires 'affected' or 'fixed'"
            )

        rules.append(
            AdvisoryRule(
                advisory_id=advisory_id,
                package=canonicalize_name(package),
                aliases=aliases,
                specifiers=specifiers,
                fixed_version=fixed_version,
                summary=_optional_str(raw.get("summary")),
            )
        )
    return rules


def load_legacy_audit_report(path: str | Path) -> list[EvidenceHit]:
    """
    Load vulnerability evidence from a legacy pip-audit -f json report.

    The JSON format is an object with a dependencies array; each resolved
    dependency carries name, version and a vulns array with id and
    fix_versions.
    """
    report_path = Path(path)
    data = _read_structured(report_path)
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, list):
        raise ResponsibilityMapError(
            f"{report_path}: expected a pip-audit JSON report with a 'dependencies' array"
        )

    hits: list[EvidenceHit] = []
    for dependency in dependencies:
        if not isinstance(dependency, dict) or "version" not in dependency:
            continue
        try:
            version = Version(str(dependency["version"]))
        except InvalidVersion:
            logger.warning(
                "legacy report %s contains invalid version for %s; skipping",
                report_path,
                dependency.get("name"),
            )
            continue
        package = canonicalize_name(str(dependency.get("name", "")))
        for vulnerability in dependency.get("vulns", []) or []:
            if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
                continue
            hits.append(
                EvidenceHit(
                    package=package,
                    version=version,
                    advisory_id=str(vulnerability["id"]),
                    aliases=tuple(str(alias) for alias in vulnerability.get("aliases", []) or []),
                    fixed_versions=tuple(
                        str(fixed) for fixed in vulnerability.get("fix_versions", []) or []
                    ),
                    source="pip-audit-json",
                    summary=_optional_str(vulnerability.get("description")),
                )
            )
    return hits


def _catalog_hits(
    rules: Sequence[AdvisoryRule],
    by_package: dict[str, list[dict[str, Any]]],
) -> list[EvidenceHit]:
    """Match local advisory rules against every concrete pinned version."""
    hits: list[EvidenceHit] = []
    for rule in rules:
        for occurrence in by_package.get(rule.package, []):
            version = occurrence.get("version_obj")
            if not isinstance(version, Version):
                continue
            if rule.specifiers.contains(version):
                hits.append(
                    EvidenceHit(
                        package=rule.package,
                        version=version,
                        advisory_id=rule.advisory_id,
                        aliases=rule.aliases,
                        fixed_versions=(
                            (str(rule.fixed_version),) if rule.fixed_version is not None else ()
                        ),
                        source="advisory-catalog",
                        summary=rule.summary,
                    )
                )
    return hits


def _first_fixed(hit: EvidenceHit) -> Version | None:
    """Return the first parseable fixed version advertised by an evidence hit."""
    for fixed in hit.fixed_versions:
        parsed = _parse_version(fixed)
        if parsed is not None:
            return parsed
    return None


def _parse_version(value: str) -> Version | None:
    """Parse a version string, returning None when it is invalid."""
    try:
        return Version(value)
    except InvalidVersion:
        return None


def recommend_manifest_specifier(occurrence: dict[str, Any], fixed: Version | None) -> str:
    """
    Recommend the edited manifest requirement string.

    Exact pins are bumped to the fixed version; range declarations keep their
    upper bounds while their lower bound is raised to the fixed version.
    """
    name = occurrence["name"]
    specifier: SpecifierSet = occurrence["spec_obj"]
    target = fixed if fixed is not None else occurrence["version_obj"]
    if target is None:
        return occurrence["label"]

    if occurrence.get("pinned") and len(specifier) == 1:
        only = next(iter(specifier))
        if only.operator == "==":
            return f"{name}=={target}"

    upper_items = [item for item in specifier if item.operator in ("<", "<=")]
    if upper_items:
        tightest = min(upper_items, key=lambda item: Version(item.version))
        operator = "<" if tightest.operator == "<" else "<="
        return f"{name}>={target},{operator}{tightest.version}"
    return f"{name}>={target}"


def _occurrence_summary(occurrence: dict[str, Any]) -> dict[str, Any]:
    """Project an internal occurrence into stable output data."""
    return {
        "domain": occurrence["domain"],
        "team_id": occurrence["team_id"],
        "team_name": occurrence["team_name"],
        "file": occurrence["file"],
        "target": occurrence.get("target"),
        "package": occurrence["name"],
        "declaration": occurrence["label"],
        "version": occurrence.get("version"),
    }


def _advisory_dict(hit: EvidenceHit) -> dict[str, Any]:
    """Project an evidence hit into advisory output data."""
    return {
        "id": hit.advisory_id,
        "aliases": list(hit.aliases),
        "fix_versions": list(hit.fixed_versions),
        "summary": hit.summary,
        "evidence_source": hit.source,
    }


def audit_responsibilities(
    responsibility_map: ResponsibilityMap,
    *,
    catalog_rules: Sequence[AdvisoryRule] = (),
    legacy_hits: Sequence[EvidenceHit] = (),
) -> ResponsibilityReport:
    """
    Audit the mapped lock set and classify every actionable conclusion.

    The result is deterministic: inputs are parsed in map order and findings
    are emitted in a stable order.  The internal checks block fails closed if
    a coordinated finding does not carry actions for both domains.
    """
    teams = responsibility_map.teams

    manifest_dependencies: dict[str, list[ManifestDependency]] = {}
    lock_packages: dict[str, list[LockPackage]] = {}
    for source in responsibility_map.sources:
        if source.kind in MANIFEST_KINDS:
            manifest_dependencies[source.path] = parse_manifest(source)
        else:
            lock_packages[source.path] = parse_lock(source)

    occurrences: list[dict[str, Any]] = []
    by_package: dict[str, list[dict[str, Any]]] = {}

    def add_occurrence(**kwargs: Any) -> dict[str, Any]:
        occurrence = dict(kwargs)
        occurrences.append(occurrence)
        by_package.setdefault(occurrence["name"], []).append(occurrence)
        return occurrence

    for source in responsibility_map.sources:
        team = teams[source.team_id]
        if source.kind in MANIFEST_KINDS:
            for dependency in manifest_dependencies[source.path]:
                add_occurrence(
                    domain=ROLE_TOP_MANIFEST,
                    team_id=team.id,
                    team_name=team.name,
                    file=source.path,
                    kind=source.kind,
                    target=source.target,
                    name=dependency.name,
                    label=dependency.raw,
                    specifier=str(dependency.specifier),
                    spec_obj=dependency.specifier,
                    version=None,
                    version_obj=dependency.pinned,
                    pinned=dependency.pinned is not None,
                )
        else:
            for package in lock_packages[source.path]:
                add_occurrence(
                    domain=ROLE_TARGET_LOCK,
                    team_id=team.id,
                    team_name=team.name,
                    file=source.path,
                    kind=source.kind,
                    target=source.target,
                    name=package.name,
                    label=f"{package.name}=={package.version}",
                    specifier=f"=={package.version}",
                    spec_obj=SpecifierSet(f"=={package.version}"),
                    version=str(package.version),
                    version_obj=package.version,
                    pinned=True,
                    dependencies=package.dependencies,
                )

    # Build the per-target build registration sets.
    registered: dict[str, set[str]] = {}
    registration_mode: dict[str, str] = {}
    for source in responsibility_map.sources:
        if source.kind != KIND_PYLOCK:
            continue
        packages = lock_packages[source.path]
        if source.registration is not None:
            registered[source.path] = set(source.registration)
            registration_mode[source.path] = "explicit"
            continue

        roots = {
            dependency.name
            for dependencies in manifest_dependencies.values()
            for dependency in dependencies
        }
        graph = {package.name: set(package.dependencies) for package in packages}
        registered_set: set[str] = set()
        stack = [root for root in roots if root in graph]
        visited: set[str] = set()
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            registered_set.add(current)
            stack.extend(graph.get(current, set()))
        registered[source.path] = registered_set
        registration_mode[source.path] = "derived"

    # Merge and de-duplicate vulnerability evidence.
    hits_by_key: dict[tuple[str, str, str], EvidenceHit] = {}
    for hit in (*legacy_hits, *_catalog_hits(catalog_rules, by_package)):
        hits_by_key.setdefault((hit.package, str(hit.version), hit.advisory_id), hit)
    hits = sorted(
        hits_by_key.values(),
        key=lambda hit: (hit.package, str(hit.version), hit.advisory_id, hit.source),
    )

    findings: list[dict[str, Any]] = []
    gap_index: dict[tuple[str, str], dict[str, Any]] = {}
    coordinated_pairs: set[tuple[str, str]] = set()

    # Pass 1: missing build registrations (structural findings).
    for source in responsibility_map.sources:
        if source.kind != KIND_PYLOCK:
            continue
        team = teams[source.team_id]
        for package in lock_packages[source.path]:
            if package.name in registered[source.path]:
                continue
            target_label = source.target or source.path
            if registration_mode[source.path] == "explicit":
                reason = (
                    f"锁定文件 {source.path} 为目标 {target_label} 钉住 "
                    f"{package.name}=={package.version}，"
                    "但该目标的本地构建登记（责任映射中的 registration 列表）未包含此包。"
                )
            else:
                reason = (
                    f"锁定文件 {source.path} 为目标 {target_label} 钉住 "
                    f"{package.name}=={package.version}，"
                    "但该包不在由顶层清单依赖沿锁内依赖图推导出的构建登记闭包中。"
                )
            finding = {
                "category": CATEGORY_MISSING_REGISTRATION,
                "package": package.name,
                "title": f"打包目标 {target_label} 缺少 {package.name} 的构建登记",
                "rationale": reason,
                "advisory": None,
                "occurrences": [
                    _occurrence_summary(occ)
                    for occ in by_package[package.name]
                    if occ["file"] == source.path
                ],
                "coordination_id": None,
                "actions": [
                    {
                        "team_id": team.id,
                        "team_name": team.name,
                        "domain": ROLE_TARGET_LOCK,
                        "file": source.path,
                        "package": package.name,
                        "current": f"{package.name}=={package.version}",
                        "recommended": None,
                        "kind": "register_package",
                        "coordination_id": None,
                        "instruction": (
                            f"请 {team.name} 处理：为目标 {target_label} 补充 {package.name} 的构建登记"
                            "（在本地责任映射的 registration 中登记，或由顶层清单团队在顶层清单声明该依赖），"
                            f"随后用打包工具重新生成 {source.path}；若该条目属于误入，则从锁文件移除并重新解析。"
                        ),
                    }
                ],
                "provenance": {
                    "map": str(responsibility_map.map_path),
                    "sources": [source.path],
                    "evidence": [],
                },
            }
            findings.append(finding)
            gap_index[(source.path, package.name)] = finding

    # Pass 2: vulnerability evidence routed by responsibility presence.
    unmatched_evidence: list[dict[str, Any]] = []
    for hit in hits:
        package_occurrences = by_package.get(hit.package, [])
        lock_occurrences = [
            occ
            for occ in package_occurrences
            if occ["domain"] == ROLE_TARGET_LOCK and occ["version_obj"] == hit.version
        ]
        manifest_occurrences = [
            occ for occ in package_occurrences if occ["domain"] == ROLE_TOP_MANIFEST
        ]
        advisory = _advisory_dict(hit)
        fixed = _first_fixed(hit)

        unregistered_locks = [
            occ for occ in lock_occurrences if hit.package not in registered.get(occ["file"], set())
        ]
        if unregistered_locks:
            for occ in unregistered_locks:
                gap = gap_index.get((occ["file"], hit.package))
                if gap is None:
                    continue
                if gap["advisory"] is None:
                    gap["advisory"] = advisory
                evidence_label = f"{hit.source}:{hit.advisory_id}"
                if evidence_label not in gap["provenance"]["evidence"]:
                    gap["provenance"]["evidence"].append(evidence_label)
            continue

        if lock_occurrences and manifest_occurrences:
            for lock_occ in lock_occurrences:
                pair_key = (hit.package, lock_occ["file"])
                if pair_key in coordinated_pairs:
                    continue
                coordinated_pairs.add(pair_key)
                coord_id = (
                    f"COORD-{_slug(hit.package)}-{_slug(hit.advisory_id)}"
                    f"-{_slug(lock_occ.get('target') or lock_occ['file'])}"
                )
                actions: list[dict[str, Any]] = []
                for manifest_occ in manifest_occurrences:
                    recommended = recommend_manifest_specifier(manifest_occ, fixed)
                    actions.append(
                        {
                            "team_id": manifest_occ["team_id"],
                            "team_name": manifest_occ["team_name"],
                            "domain": ROLE_TOP_MANIFEST,
                            "file": manifest_occ["file"],
                            "package": hit.package,
                            "current": manifest_occ["label"],
                            "recommended": recommended,
                            "kind": "update_constraint",
                            "coordination_id": coord_id,
                            "instruction": (
                                f"请 {manifest_occ['team_name']} 修改顶层清单 {manifest_occ['file']}："
                                f"把 {hit.package} 的约束由 {manifest_occ['label']} 调整为 {recommended}，"
                                "保证依赖解析能够落到含修复的版本；这是联动中的清单侧动作。"
                            ),
                        }
                    )
                recommended_lock = f"{hit.package}=={fixed}" if fixed is not None else None
                actions.append(
                    {
                        "team_id": lock_occ["team_id"],
                        "team_name": lock_occ["team_name"],
                        "domain": ROLE_TARGET_LOCK,
                        "file": lock_occ["file"],
                        "package": hit.package,
                        "current": lock_occ["label"],
                        "recommended": recommended_lock,
                        "kind": "refresh_lock",
                        "coordination_id": coord_id,
                        "instruction": (
                            f"请 {lock_occ['team_name']} 针对打包目标 "
                            f"{lock_occ.get('target') or lock_occ['file']} "
                            f"使用本团队的打包/锁文件工具重新解析 {lock_occ['file']}，"
                            f"将 {hit.package} 从 {lock_occ['version']} 升级到修复版本"
                            + (
                                f"（可核对的目标钉版为 {recommended_lock}）"
                                if recommended_lock
                                else ""
                            )
                            + "；锁文件由打包工具管理，评审时以重新生成的结果为准。"
                        ),
                    }
                )
                findings.append(
                    {
                        "category": CATEGORY_COORDINATED,
                        "package": hit.package,
                        "title": (
                            f"{hit.package} 在顶层清单与打包锁中同时出现，"
                            f"{hit.advisory_id} 需两团队联动"
                        ),
                        "rationale": (
                            f"{hit.package} 同时由顶层清单 "
                            f"{', '.join(sorted({o['file'] for o in manifest_occurrences}))} "
                            f"声明并被打包锁 {lock_occ['file']}（目标 "
                            f"{lock_occ.get('target') or '默认'}）钉在 {lock_occ['version']}；"
                            f"公告 {hit.advisory_id} 影响该版本，单侧修改无法闭环。"
                        ),
                        "advisory": advisory,
                        "occurrences": [
                            _occurrence_summary(o) for o in manifest_occurrences + [lock_occ]
                        ],
                        "coordination_id": coord_id,
                        "actions": actions,
                        "provenance": {
                            "map": str(responsibility_map.map_path),
                            "sources": sorted(
                                {o["file"] for o in manifest_occurrences + [lock_occ]}
                            ),
                            "evidence": [f"{hit.source}:{hit.advisory_id}"],
                        },
                    }
                )
            continue

        if lock_occurrences:
            for lock_occ in lock_occurrences:
                recommended_lock = f"{hit.package}=={fixed}" if fixed is not None else None
                findings.append(
                    {
                        "category": CATEGORY_DIRECT_FIX,
                        "package": hit.package,
                        "title": (
                            f"{hit.package} {hit.version} 命中 {hit.advisory_id}，"
                            "打包团队可直接修正"
                        ),
                        "rationale": (
                            f"该包仅出现在打包责任域的 {lock_occ['file']}（目标 "
                            f"{lock_occ.get('target') or '默认'}）中，且已完成构建登记；"
                            "拥有该锁文件的团队可独立通过打包工具升级钉版。"
                        ),
                        "advisory": advisory,
                        "occurrences": [_occurrence_summary(lock_occ)],
                        "coordination_id": None,
                        "actions": [
                            {
                                "team_id": lock_occ["team_id"],
                                "team_name": lock_occ["team_name"],
                                "domain": ROLE_TARGET_LOCK,
                                "file": lock_occ["file"],
                                "package": hit.package,
                                "current": lock_occ["label"],
                                "recommended": recommended_lock,
                                "kind": "refresh_lock",
                                "coordination_id": None,
                                "instruction": (
                                    f"请 {lock_occ['team_name']} 直接处理：用打包工具重新解析 "
                                    f"{lock_occ['file']}，将 {hit.package} 从 {lock_occ['version']} "
                                    "升级到修复版本"
                                    + (
                                        f"（目标钉版 {recommended_lock}）"
                                        if recommended_lock
                                        else ""
                                    )
                                    + "，并提交更新后的锁文件。"
                                ),
                            }
                        ],
                        "provenance": {
                            "map": str(responsibility_map.map_path),
                            "sources": [lock_occ["file"]],
                            "evidence": [f"{hit.source}:{hit.advisory_id}"],
                        },
                    }
                )
            continue

        if manifest_occurrences:
            for manifest_occ in manifest_occurrences:
                recommended = recommend_manifest_specifier(manifest_occ, fixed)
                findings.append(
                    {
                        "category": CATEGORY_DIRECT_FIX,
                        "package": hit.package,
                        "title": (f"{hit.package} 命中 {hit.advisory_id}，顶层清单团队可直接修正"),
                        "rationale": (
                            f"该包仅出现在顶层清单 {manifest_occ['file']} 中（声明 "
                            f"{manifest_occ['label']}），不涉及打包目标锁的跨域钉版，"
                            "清单 owner 可独立调整约束。"
                        ),
                        "advisory": advisory,
                        "occurrences": [_occurrence_summary(manifest_occ)],
                        "coordination_id": None,
                        "actions": [
                            {
                                "team_id": manifest_occ["team_id"],
                                "team_name": manifest_occ["team_name"],
                                "domain": ROLE_TOP_MANIFEST,
                                "file": manifest_occ["file"],
                                "package": hit.package,
                                "current": manifest_occ["label"],
                                "recommended": recommended,
                                "kind": "update_constraint",
                                "coordination_id": None,
                                "instruction": (
                                    f"请 {manifest_occ['team_name']} 直接修改 {manifest_occ['file']}："
                                    f"把 {hit.package} 的约束由 {manifest_occ['label']} 更新为 {recommended}，"
                                    "然后重新运行本地审计确认该公告不再命中。"
                                ),
                            }
                        ],
                        "provenance": {
                            "map": str(responsibility_map.map_path),
                            "sources": [manifest_occ["file"]],
                            "evidence": [f"{hit.source}:{hit.advisory_id}"],
                        },
                    }
                )
            continue

        unmatched_evidence.append(
            {
                "package": hit.package,
                "version": str(hit.version),
                "advisory_id": hit.advisory_id,
                "source": hit.source,
            }
        )

    # Pass 3: cross-domain constraint mismatches without an advisory finding.
    crosswalk: list[dict[str, Any]] = []
    for package in sorted(by_package):
        manifest_occs = [o for o in by_package[package] if o["domain"] == ROLE_TOP_MANIFEST]
        lock_occs = [o for o in by_package[package] if o["domain"] == ROLE_TARGET_LOCK]
        if not manifest_occs or not lock_occs:
            continue

        lock_rows: list[dict[str, Any]] = []
        all_covered = True
        for lock_occ in lock_occs:
            covered_by = [
                manifest_occ
                for manifest_occ in manifest_occs
                if manifest_occ["spec_obj"].contains(lock_occ["version_obj"])
            ]
            covered = bool(covered_by)
            all_covered = all_covered and covered
            is_registered = package in registered.get(lock_occ["file"], set())
            lock_rows.append(
                {
                    "file": lock_occ["file"],
                    "target": lock_occ.get("target"),
                    "version": lock_occ["version"],
                    "registered": is_registered,
                    "manifest_covers_pin": covered,
                    "conclusion": (
                        "顶层清单约束覆盖该钉版，两域版本一致"
                        if covered
                        else "锁内钉版不在顶层清单约束范围内，需要两团队联动对齐"
                    ),
                }
            )
        manifest_rows = [
            {
                "file": manifest_occ["file"],
                "declaration": manifest_occ["label"],
                "conclusion": (
                    "顶层清单已声明该包，且约束覆盖锁内钉版"
                    if all_covered
                    else "顶层清单已声明该包，但约束未覆盖全部锁内钉版，需要调整"
                ),
            }
            for manifest_occ in manifest_occs
        ]
        crosswalk.append(
            {
                "package": package,
                "manifest": manifest_rows,
                "lock": lock_rows,
                "manifest_covers_lock": all_covered,
                "related_finding_ids": [],
            }
        )

        for lock_occ in lock_occs:
            coverage = next(
                row["manifest_covers_pin"]
                for row in lock_rows
                if row["file"] == lock_occ["file"] and row["version"] == lock_occ["version"]
            )
            if coverage or (package, lock_occ["file"]) in coordinated_pairs:
                continue
            coordinated_pairs.add((package, lock_occ["file"]))
            coord_id = (
                f"COORD-{_slug(package)}-align-{_slug(lock_occ.get('target') or lock_occ['file'])}"
            )
            actions: list[dict[str, Any]] = []
            for manifest_occ in manifest_occs:
                recommended = recommend_manifest_specifier(manifest_occ, lock_occ["version_obj"])
                actions.append(
                    {
                        "team_id": manifest_occ["team_id"],
                        "team_name": manifest_occ["team_name"],
                        "domain": ROLE_TOP_MANIFEST,
                        "file": manifest_occ["file"],
                        "package": package,
                        "current": manifest_occ["label"],
                        "recommended": recommended,
                        "kind": "align_constraint",
                        "coordination_id": coord_id,
                        "instruction": (
                            f"请 {manifest_occ['team_name']} 对齐顶层清单 {manifest_occ['file']}："
                            f"当前约束 {manifest_occ['label']} 未覆盖 {lock_occ['file']} 的钉版 "
                            f"{lock_occ['version']}，建议调整为 {recommended}"
                            "（或与打包团队约定目标版本后重新解析）。"
                        ),
                    }
                )
            actions.append(
                {
                    "team_id": lock_occ["team_id"],
                    "team_name": lock_occ["team_name"],
                    "domain": ROLE_TARGET_LOCK,
                    "file": lock_occ["file"],
                    "package": package,
                    "current": lock_occ["label"],
                    "recommended": None,
                    "kind": "align_lock",
                    "coordination_id": coord_id,
                    "instruction": (
                        f"请 {lock_occ['team_name']} 对齐打包目标 "
                        f"{lock_occ.get('target') or lock_occ['file']}：重新解析 {lock_occ['file']}，"
                        f"使 {package} 的钉版与顶层清单约束一致；锁文件由打包工具生成，不要手工回改。"
                    ),
                }
            )
            findings.append(
                {
                    "category": CATEGORY_COORDINATED,
                    "package": package,
                    "title": f"{package} 的顶层清单约束与打包锁钉版不一致，需要联动对齐",
                    "rationale": (
                        f"{lock_occ['file']} 将 {package} 钉在 {lock_occ['version']}，"
                        f"但顶层清单 {', '.join(o['file'] for o in manifest_occs)} 的约束不接受该版本。"
                    ),
                    "advisory": None,
                    "occurrences": [_occurrence_summary(o) for o in manifest_occs + [lock_occ]],
                    "coordination_id": coord_id,
                    "actions": actions,
                    "provenance": {
                        "map": str(responsibility_map.map_path),
                        "sources": sorted({o["file"] for o in manifest_occs + [lock_occ]}),
                        "evidence": [],
                    },
                }
            )

    # Assign stable finding/action identifiers and cross-link coordination actions.
    coordination_members: dict[str, list[str]] = {}
    action_counter = 0
    for finding in findings:
        for action in finding["actions"]:
            action_counter += 1
            action["id"] = f"A{action_counter:03d}"
            coord_id = action.get("coordination_id")
            if coord_id:
                coordination_members.setdefault(coord_id, []).append(action["id"])
    for finding_index, finding in enumerate(findings, start=1):
        finding["id"] = f"F{finding_index:03d}"
        for action in finding["actions"]:
            coord_id = action.get("coordination_id")
            action["linked_action_ids"] = (
                [
                    action_id
                    for action_id in coordination_members.get(coord_id, [])
                    if action_id != action["id"]
                ]
                if coord_id
                else []
            )

    # Link crosswalk rows to the findings that concern them.
    finding_packages: dict[tuple[str, str], list[str]] = {}
    for finding in findings:
        for occurrence in finding["occurrences"]:
            finding_packages.setdefault((finding["package"], occurrence["file"]), []).append(
                finding["id"]
            )
    for row in crosswalk:
        related_ids: list[str] = []
        for lock_row in row["lock"]:
            related_ids.extend(finding_packages.get((row["package"], lock_row["file"]), []))
        row["related_finding_ids"] = sorted(set(related_ids))

    by_category = dict.fromkeys(CATEGORY_LABELS, 0)
    actions_by_team: dict[str, int] = {}
    for finding in findings:
        by_category[finding["category"]] += 1
        for action in finding["actions"]:
            actions_by_team[action["team_id"]] = actions_by_team.get(action["team_id"], 0) + 1

    coordinated_findings = [f for f in findings if f["category"] == CATEGORY_COORDINATED]
    coordinated_domains_ok = all(
        {action["domain"] for action in finding["actions"]} == {ROLE_TOP_MANIFEST, ROLE_TARGET_LOCK}
        for finding in coordinated_findings
    )
    actions_actionable = all(
        action.get("file") and action.get("team_id") and action.get("instruction")
        for finding in findings
        for action in finding["actions"]
    )
    manifest_packages = {occ["name"] for occ in occurrences if occ["domain"] == ROLE_TOP_MANIFEST}
    lock_packages_names = {occ["name"] for occ in occurrences if occ["domain"] == ROLE_TARGET_LOCK}
    checks = {
        "all_actions_have_owner_file_and_instruction": actions_actionable,
        "coordinated_findings_cover_both_domains": coordinated_domains_ok,
        "every_cross_domain_package_has_crosswalk_row": len(crosswalk)
        == len(manifest_packages & lock_packages_names),
        "category_counts_match_findings": sum(by_category.values()) == len(findings),
        "action_count_matches": sum(len(f["actions"]) for f in findings) == action_counter,
        "reconciles": (
            actions_actionable
            and coordinated_domains_ok
            and sum(by_category.values()) == len(findings)
        ),
    }
    if not checks["reconciles"]:
        raise ResponsibilityError("responsibility audit failed its internal reconciliation checks")

    evidence_sources = sorted({hit.source for hit in hits})
    if responsibility_map.advisory_catalog is not None:
        evidence_sources = sorted(set(evidence_sources) | {"advisory-catalog"})

    return ResponsibilityReport(
        project=responsibility_map.project,
        map_path=str(responsibility_map.map_path),
        evidence_sources=evidence_sources,
        teams=[team.to_dict() for team in responsibility_map.teams.values()],
        sources=[source.to_dict() for source in responsibility_map.sources],
        findings=findings,
        crosswalk=crosswalk,
        unmatched_evidence=unmatched_evidence,
        summary={
            "findings_total": len(findings),
            "actions_total": action_counter,
            "by_category": by_category,
            "actions_by_team": actions_by_team,
            "coordination_groups": len({f["coordination_id"] for f in coordinated_findings}),
            "cross_domain_packages": len(crosswalk),
            "missing_registration": by_category[CATEGORY_MISSING_REGISTRATION],
            "evidence_hits": len(hits),
            "unmatched_evidence": len(unmatched_evidence),
        },
        checks=checks,
    )


def report_to_json(report: ResponsibilityReport) -> str:
    """Render the report as deterministic, Chinese-labeled JSON."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"


def _render_action(action: dict[str, Any], indent: str = "  ") -> list[str]:
    """Render one team action as Markdown list lines."""
    target_text = (
        f"，目标 {CODE_SPAN}{action.get('target')}{CODE_SPAN}" if action.get("target") else ""
    )
    lines = [
        f"{indent}- **{action['team_name']}** "
        f"({CODE_SPAN}{action['file']}{CODE_SPAN}){target_text}",
        f"{indent}  - 当前：{CODE_SPAN}{action['current']}{CODE_SPAN}"
        + (
            f" → 建议：{CODE_SPAN}{action['recommended']}{CODE_SPAN}"
            if action.get("recommended")
            else ""
        ),
        f"{indent}  - 行动：{action['instruction']}",
    ]
    if action.get("linked_action_ids"):
        lines.append(f"{indent}  - 联动动作：{', '.join(action['linked_action_ids'])}")
    return lines


def render_markdown(report: ResponsibilityReport) -> str:
    """Render the report as a Chinese, team-actionable Markdown document."""
    lines: list[str] = [
        "# 本地锁定清单责任审核报告",
        "",
        f"- 项目：{CODE_SPAN}{report.project}{CODE_SPAN}",
        f"- 责任映射：{CODE_SPAN}{Path(report.map_path).name}{CODE_SPAN}",
        f"- 证据来源：{', '.join(report.evidence_sources) if report.evidence_sources else '无'}",
        "",
        "## 结论总览",
        "",
        "| 分类 | 含义 | 数量 |",
        "| --- | --- | ---: |",
    ]
    category_meaning = {
        CATEGORY_COORDINATED: "同一包跨两个责任域，需清单与锁联动修改",
        CATEGORY_DIRECT_FIX: "责任团队改自己的文件即可闭环",
        CATEGORY_MISSING_REGISTRATION: "锁内包缺少构建登记",
    }
    lines.extend(
        f"| {CODE_SPAN}{category}{CODE_SPAN} | "
        f"{CATEGORY_LABELS[category]}：{category_meaning[category]} "
        f"| {report.summary['by_category'][category]} |"
        for category in CATEGORY_ORDER
    )
    lines.extend(
        [
            "",
            f"合计 {report.summary['findings_total']} 项结论、"
            f"{report.summary['actions_total']} 个团队动作、"
            f"{report.summary['coordination_groups']} 组联动；"
            f"跨责任域包 {report.summary['cross_domain_packages']} 个。",
            "",
        ]
    )

    sections = [
        (CATEGORY_COORDINATED, "需要联动（同一包出现在两个责任域）"),
        (CATEGORY_DIRECT_FIX, "可直接修正（单一责任域内闭环）"),
        (CATEGORY_MISSING_REGISTRATION, "缺失构建登记"),
    ]
    for category, heading in sections:
        category_findings = [
            finding for finding in report.findings if finding["category"] == category
        ]
        lines.extend([f"## {heading}", ""])
        if not category_findings:
            lines.extend(["无。", ""])
            continue
        for finding in category_findings:
            lines.append(
                f"### {finding['id']} {CODE_SPAN}{finding['package']}{CODE_SPAN} "
                f"— {finding['title']}"
            )
            if finding.get("coordination_id"):
                lines.append(f"- 联动编号：{CODE_SPAN}{finding['coordination_id']}{CODE_SPAN}")
            advisory = finding.get("advisory")
            if advisory:
                alias_text = (
                    f"（别名：{', '.join(advisory['aliases'])}）" if advisory["aliases"] else ""
                )
                fixed_text = (
                    f"；修复版本：{', '.join(advisory['fix_versions'])}"
                    if advisory["fix_versions"]
                    else ""
                )
                lines.append(
                    f"- 公告证据：{CODE_SPAN}{advisory['id']}{CODE_SPAN}{alias_text}"
                    f"{fixed_text}（来源 {advisory['evidence_source']}）"
                )
            lines.append(f"- 判定依据：{finding['rationale']}")
            lines.append("- 各责任域可行动结论：")
            for action in finding["actions"]:
                lines.extend(_render_action(action))
            lines.append("")

    lines.extend(["## 跨责任域包对照", ""])
    if report.crosswalk:
        lines.extend(
            [
                "| 包 | 顶层清单声明 | 打包锁钉版 | 清单覆盖钉版 | 关联结论 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for row in report.crosswalk:
            manifest_text = "; ".join(
                f"{CODE_SPAN}{item['declaration']}{CODE_SPAN}@{CODE_SPAN}{item['file']}{CODE_SPAN}"
                for item in row["manifest"]
            )
            lock_parts = []
            for item in row["lock"]:
                suffix = "" if item["registered"] else "（未登记）"
                lock_parts.append(
                    f"{CODE_SPAN}{item['version']}{CODE_SPAN}@{CODE_SPAN}{item['file']}{CODE_SPAN}{suffix}"
                )
            lock_text = "; ".join(lock_parts)
            covered = "是" if row["manifest_covers_lock"] else "否"
            related = ", ".join(row["related_finding_ids"]) or "—"
            lines.append(
                f"| {CODE_SPAN}{row['package']}{CODE_SPAN} | {manifest_text} | "
                f"{lock_text} | {covered} | {related} |"
            )
        lines.append("")
    else:
        lines.extend(["没有包同时出现在两个责任域。", ""])

    lines.extend(["## 审核自检", ""])
    for check_name, passed in report.checks.items():
        lines.append(f"- {'通过' if passed else '未通过'}：{CODE_SPAN}{check_name}{CODE_SPAN}")
    if report.unmatched_evidence:
        lines.extend(["", "## 无法映射到本地清单的证据", ""])
        lines.extend(
            f"- {CODE_SPAN}{item['package']}=={item['version']}{CODE_SPAN} "
            f"{item['advisory_id']}（{item['source']}）"
            for item in report.unmatched_evidence
        )
    lines.append("")
    return "\n".join(lines)
