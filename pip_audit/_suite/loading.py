"""
Loaders for suite matrices, resolved environment manifests and waivers.

The loaders are the boundary between pip-audit's directory dependency inputs
(pyproject.toml extras), resolved environment artifacts and signed approval
documents. All paths are kept as explicit, reviewable references in the
resulting model objects.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, time
from pathlib import Path
from typing import Any

import tomli
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._service.interface import ResolvedDependency

from .model import (
    BuildEnvironment,
    ExclusiveGroup,
    MatrixDefinition,
    PackageUse,
    SuiteSpec,
    WaiverDocument,
    WaiverScope,
)


class SuiteMatrixError(Exception):
    """Base class for suite-matrix loading and validation failures."""


class MatrixLoadError(SuiteMatrixError):
    """Raised when a matrix or environment manifest is invalid."""


class WaiverError(SuiteMatrixError):
    """Raised when a waiver document is invalid or targets unknown suites."""


_KNOWN_IMPLEMENTATIONS = {"cpython", "pypy", "ironpython", "jython", "graalpy"}
_PLATFORM_PREFIXES = (
    "linux",
    "manylinux",
    "musllinux",
    "macosx",
    "darwin",
    "win",
    "windows",
    "freebsd",
    "openbsd",
    "netbsd",
    "aix",
    "solaris",
)
_PLATFORM_ARCH = re.compile(r"(x86_64|amd64|aarch64|arm64|armv7l|i686|ppc64|ppc64le|s390x|riscv64)")


def load_structured(path: Path | str) -> dict[str, Any]:
    """Load a TOML or JSON document into a mapping."""
    document_path = Path(path)
    suffix = document_path.suffix.lower()
    try:
        raw_bytes = document_path.read_bytes()
    except FileNotFoundError as exc:
        raise MatrixLoadError(f"manifest not found: {document_path}") from exc
    except OSError as exc:
        raise MatrixLoadError(f"cannot read manifest {document_path}: {exc}") from exc

    try:
        if suffix == ".json":
            data = json.loads(raw_bytes.decode("utf-8"))
        elif suffix in {".toml", ".tml"}:
            data = tomli.loads(raw_bytes.decode("utf-8"))
        else:
            raise MatrixLoadError(
                f"unsupported manifest format {suffix or '<none>'}: {document_path}"
            )
    except (json.JSONDecodeError, tomli.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise MatrixLoadError(f"failed to parse manifest {document_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise MatrixLoadError(f"manifest {document_path} must contain a table/object")
    return data


def parse_datetime(value: Any, field: str, source: str) -> datetime | None:
    """Parse a TOML/JSON timestamp, accepting RFC 3339 with a trailing Z."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime.combine(value, time.min)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError as exc:
        raise MatrixLoadError(f"{source}: invalid timestamp for {field!r}: {value!r}") from exc


def platform_is_recognized(platform: str) -> bool:
    """Return whether a platform descriptor looks like a known Python build."""
    normalized = platform.strip().lower().replace(" ", "-")
    if not normalized:
        return False
    if normalized.startswith(_PLATFORM_PREFIXES):
        return True
    return bool(
        _PLATFORM_ARCH.search(normalized)
        and any(p in normalized for p in ("linux", "win", "mac", "darwin", "bsd"))
    )


def recognize_build_environment(raw: dict[str, Any] | None) -> BuildEnvironment:
    """
    Classify a build-environment descriptor.

    Descriptors that cannot be mapped to a known implementation, Python
    version and platform are returned with recognized=False and explicit
    reasons; callers must present them rather than assuming a normal env.
    """
    raw = raw or {}
    reasons: list[str] = []

    implementation = raw.get("implementation")
    implementation_value = str(implementation).strip().lower() if implementation is not None else ""
    if not implementation_value:
        reasons.append("missing Python implementation")
    elif implementation_value not in _KNOWN_IMPLEMENTATIONS:
        reasons.append(f"unknown Python implementation: {implementation!r}")

    python_version = raw.get("python_version")
    python_version_value = str(python_version).strip() if python_version is not None else ""
    if not python_version_value:
        reasons.append("missing Python version")
    else:
        try:
            Version(python_version_value)
        except InvalidVersion:
            reasons.append(f"unparseable Python version: {python_version_value!r}")

    platform_value = str(raw.get("platform") or "").strip()
    if not platform_value:
        reasons.append("missing platform")
    elif not platform_is_recognized(platform_value):
        reasons.append(f"unrecognized platform tag: {platform_value!r}")

    builder = raw.get("builder")
    resolver = raw.get("resolver")
    return BuildEnvironment(
        builder=str(builder) if builder is not None else None,
        implementation=implementation_value or None,
        python_version=python_version_value or None,
        platform=platform_value or None,
        resolver=str(resolver) if resolver is not None else None,
        recognized=not reasons,
        recognition_reasons=tuple(reasons),
    )


def read_project_extras(project_dir: Path) -> dict[str, tuple[str, ...]]:
    """
    Read optional-dependency extras from a project directory's pyproject.toml.

    This is the directory-dependency stage: it preserves the exact extra
    names and requirement specifiers declared by the software.
    """
    pyproject_path = project_dir / "pyproject.toml"
    if not pyproject_path.is_file():
        raise MatrixLoadError(f"project directory has no pyproject.toml: {project_dir}")
    data = load_structured(pyproject_path)
    project = data.get("project")
    if not isinstance(project, dict):
        raise MatrixLoadError(f"{pyproject_path} has no [project] table")
    optional = project.get("optional-dependencies")
    if optional is None:
        return {}
    if not isinstance(optional, dict):
        raise MatrixLoadError(f"{pyproject_path}: project.optional-dependencies must be a table")
    return {
        str(extra): tuple(str(req) for req in requirements)
        for extra, requirements in optional.items()
        if isinstance(requirements, list)
    }


def load_environment_manifest(
    path: Path,
) -> tuple[tuple[ResolvedDependency, ...], tuple[PackageUse, ...], BuildEnvironment]:
    """Load one resolved suite environment manifest."""
    data = load_structured(path)

    env_raw = data.get("build_environment")
    if env_raw is None:
        raise MatrixLoadError(f"environment manifest {path} missing [build_environment]")
    if not isinstance(env_raw, dict):
        raise MatrixLoadError(f"environment manifest {path}: build_environment must be a table")
    build_environment = recognize_build_environment(env_raw)

    packages_raw = data.get("packages")
    if not isinstance(packages_raw, list) or not packages_raw:
        raise MatrixLoadError(f"environment manifest {path} must declare a non-empty packages list")

    packages: list[ResolvedDependency] = []
    uses: list[PackageUse] = []
    for index, entry in enumerate(packages_raw):
        if not isinstance(entry, dict):
            raise MatrixLoadError(f"environment manifest {path}: package {index} must be an object")
        name = entry.get("name")
        version_raw = entry.get("version")
        if not name or version_raw is None:
            raise MatrixLoadError(
                f"environment manifest {path}: package {index} requires name and version"
            )
        try:
            version = Version(str(version_raw))
        except InvalidVersion as exc:
            raise MatrixLoadError(
                f"environment manifest {path}: package {name!r} has invalid version {version_raw!r}"
            ) from exc

        canonical = canonicalize_name(str(name))
        packages.append(ResolvedDependency(name=str(name), version=version))
        role = entry.get("role")
        extra = entry.get("extra")
        purpose = entry.get("purpose")
        uses.append(
            PackageUse(
                canonical_name=canonical,
                name=str(name),
                version=version,
                role=str(role) if role is not None else None,
                extra=str(extra) if extra is not None else None,
                purpose=str(purpose) if purpose is not None else None,
            )
        )

    return tuple(packages), tuple(uses), build_environment


def _load_exclusive_groups(data: dict[str, Any], source: Path) -> tuple[ExclusiveGroup, ...]:
    raw_groups = data.get("exclusive_groups", [])
    if raw_groups is None:
        return ()
    if not isinstance(raw_groups, list):
        raise MatrixLoadError(f"matrix {source}: exclusive_groups must be a list")
    groups: list[ExclusiveGroup] = []
    for index, group in enumerate(raw_groups):
        if not isinstance(group, dict):
            raise MatrixLoadError(f"matrix {source}: exclusive group {index} must be an object")
        extras = group.get("extras")
        if not isinstance(extras, list) or not extras:
            raise MatrixLoadError(
                f"matrix {source}: exclusive group {index} requires a non-empty extras list"
            )
        extra_names = tuple(str(extra) for extra in extras)
        if len(set(extra_names)) != len(extra_names):
            raise MatrixLoadError(f"matrix {source}: exclusive group {index} repeats extras")
        groups.append(
            ExclusiveGroup(name=str(group.get("name") or f"group-{index}"), extras=extra_names)
        )
    return tuple(groups)


def load_matrix(path: Path | str) -> MatrixDefinition:
    """Load and cross-validate a suite matrix document."""
    matrix_path = Path(path)
    data = load_structured(matrix_path)
    base = matrix_path.parent

    name = str(data.get("name") or matrix_path.stem)

    project_dir_raw = data.get("project_dir")
    project_dir = (base / str(project_dir_raw)) if project_dir_raw else None
    project_extra_requirements: dict[str, tuple[str, ...]] = {}
    if project_dir is not None:
        project_extra_requirements = read_project_extras(project_dir)

    exclusive_groups = _load_exclusive_groups(data, matrix_path)
    exclusivity: dict[str, str] = {}
    for group in exclusive_groups:
        for extra in group.extras:
            if extra in exclusivity:
                raise MatrixLoadError(
                    f"matrix {matrix_path}: extra {extra!r} belongs to multiple exclusive groups"
                )
            exclusivity[extra] = group.name

    raw_suites = data.get("suites")
    if not isinstance(raw_suites, list) or not raw_suites:
        raise MatrixLoadError(f"matrix {matrix_path} must declare a non-empty suites list")

    suites: list[SuiteSpec] = []
    seen_ids: set[str] = set()
    for index, raw_suite in enumerate(raw_suites):
        if not isinstance(raw_suite, dict):
            raise MatrixLoadError(f"matrix {matrix_path}: suite {index} must be an object")
        suite_id = raw_suite.get("id") or raw_suite.get("suite_id")
        if not suite_id:
            raise MatrixLoadError(f"matrix {matrix_path}: suite {index} is missing an id")
        suite_id = str(suite_id)
        if suite_id in seen_ids:
            raise MatrixLoadError(f"matrix {matrix_path}: duplicate suite id {suite_id!r}")
        seen_ids.add(suite_id)

        extras_raw = raw_suite.get("extras")
        if not isinstance(extras_raw, list) or not extras_raw:
            raise MatrixLoadError(f"matrix {matrix_path}: suite {suite_id!r} needs extras")
        extras = tuple(str(extra) for extra in extras_raw)
        if len(set(extras)) != len(extras):
            raise MatrixLoadError(f"matrix {matrix_path}: suite {suite_id!r} repeats extras")

        selected_groups = {exclusivity[extra] for extra in extras if extra in exclusivity}
        if len(selected_groups) > 1:
            raise MatrixLoadError(
                f"matrix {matrix_path}: suite {suite_id!r} combines extras from "
                f"different exclusive groups: {extras}"
            )
        for group in exclusive_groups:
            chosen = [extra for extra in extras if extra in group.extras]
            if len(chosen) > 1:
                raise MatrixLoadError(
                    f"matrix {matrix_path}: suite {suite_id!r} combines mutually "
                    f"exclusive extras {chosen} from group {group.name!r}"
                )

        for extra in extras:
            if project_dir is not None and extra not in project_extra_requirements:
                raise MatrixLoadError(
                    f"matrix {matrix_path}: suite {suite_id!r} selects extra {extra!r} "
                    f"not declared in {project_dir / 'pyproject.toml'}"
                )

        environment_raw = raw_suite.get("environment")
        if not environment_raw:
            raise MatrixLoadError(
                f"matrix {matrix_path}: suite {suite_id!r} is missing an environment path"
            )
        environment_path = base / str(environment_raw)
        packages, uses, build_environment = load_environment_manifest(environment_path)

        suites.append(
            SuiteSpec(
                suite_id=suite_id,
                label=str(raw_suite.get("label") or suite_id),
                extras=extras,
                environment_path=environment_path,
                project_dir=project_dir,
                packages=packages,
                uses=uses,
                build_environment=build_environment,
            )
        )

    return MatrixDefinition(
        name=name,
        path=matrix_path,
        project_dir=project_dir,
        exclusive_groups=exclusive_groups,
        suites=tuple(suites),
        project_extra_requirements=project_extra_requirements,
    )


def load_waiver(path: Path | str) -> WaiverDocument:
    """Load a signed waiver / risk-acceptance document."""
    waiver_path = Path(path)
    data = load_structured(waiver_path)

    waiver_id = data.get("waiver_id") or data.get("id")
    if not waiver_id:
        raise WaiverError(f"waiver {waiver_path} is missing waiver_id")

    raw_scopes = data.get("scopes")
    if not isinstance(raw_scopes, list) or not raw_scopes:
        raise WaiverError(f"waiver {waiver_path} must declare a non-empty scopes list")

    scopes: list[WaiverScope] = []
    for index, raw_scope in enumerate(raw_scopes):
        if not isinstance(raw_scope, dict):
            raise WaiverError(f"waiver {waiver_path}: scope {index} must be an object")
        suite_id = raw_scope.get("suite_id")
        combination_raw = raw_scope.get("combination")
        if suite_id is None and combination_raw is None:
            raise WaiverError(
                f"waiver {waiver_path}: scope {index} must target suite_id or combination"
            )
        combination = (
            tuple(str(extra) for extra in combination_raw)
            if isinstance(combination_raw, list) and combination_raw
            else None
        )
        if combination_raw is not None and combination is None:
            raise WaiverError(
                f"waiver {waiver_path}: scope {index} combination must be a non-empty list"
            )
        vuln_ids = tuple(str(vid) for vid in raw_scope.get("vuln_ids", []) or [])
        scopes.append(
            WaiverScope(
                suite_id=str(suite_id) if suite_id is not None else None,
                combination=combination,
                vuln_ids=vuln_ids,
                reason=str(raw_scope["reason"]) if raw_scope.get("reason") is not None else None,
                expires_at=parse_datetime(
                    raw_scope.get("expires_at"), "expires_at", str(waiver_path)
                ),
                source_index=index,
            )
        )

    return WaiverDocument(
        waiver_id=str(waiver_id),
        title=str(data["title"]) if data.get("title") is not None else None,
        signer=str(data["signer"]) if data.get("signer") is not None else None,
        signed_at=parse_datetime(data.get("signed_at"), "signed_at", str(waiver_path)),
        signature=str(data["signature"]) if data.get("signature") is not None else None,
        scopes=tuple(scopes),
        path=waiver_path,
    )


def validate_waiver_against_matrix(waiver: WaiverDocument, matrix: MatrixDefinition) -> None:
    """
    Ensure every waiver scope targets a suite/combination declared by matrix.

    A waiver that names an unknown combination is a governance error: it must
    never silently apply to a different suite that happens to share a package.
    """
    known_ids = {suite.suite_id for suite in matrix.suites}
    known_combinations = {tuple(sorted(suite.extras)) for suite in matrix.suites}
    for scope in waiver.scopes:
        if scope.suite_id is not None and scope.suite_id not in known_ids:
            raise WaiverError(
                f"waiver {waiver.waiver_id!r} scope {scope.source_index} targets unknown "
                f"suite_id {scope.suite_id!r}; known suites: {sorted(known_ids)}"
            )
        if scope.combination is not None:
            key = tuple(sorted(scope.combination))
            if key not in known_combinations:
                raise WaiverError(
                    f"waiver {waiver.waiver_id!r} scope {scope.source_index} targets "
                    f"unknown combination {list(scope.combination)}; known combinations: "
                    f"{[list(c) for c in sorted(known_combinations)]}"
                )
