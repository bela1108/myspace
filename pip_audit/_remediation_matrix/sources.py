"""
Readers for the local materials used by the environment-matrix checker.

The readers accept only files on disk. They do not download metadata, invoke a
package installer, or infer versions that are not explicitly present in the
input material.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import tomli
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from pip_audit._remediation_matrix.model import (
    Advisory,
    CandidateGraph,
    CandidatePackage,
    Declaration,
    DependencySpec,
    Environment,
    LockBranch,
    canonical,
)


class SourceError(Exception):
    """Raised when a local material cannot be parsed."""


def _parse_version(value: object, *, path: Path) -> Version:
    """Parse one explicit version from a local material."""

    try:
        return Version(str(value))
    except InvalidVersion as exc:
        raise SourceError(f"{path}: invalid version {value!r}") from exc


def _spec_from_requirement(text: str) -> DependencySpec:
    """Convert a PEP 508 requirement string into a `DependencySpec`."""

    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        raise SourceError(f"invalid requirement: {text}") from exc

    return DependencySpec(
        name=req.name,
        specifier=str(req.specifier),
        marker=str(req.marker) if req.marker is not None else None,
        extras=tuple(sorted(req.extras)),
        raw=text,
    )


def _spec_from_mapping(raw: dict[str, Any], *, where: str) -> DependencySpec:
    """Convert a JSON dependency object into a `DependencySpec`."""

    name = raw.get("name")
    if not name:
        raise SourceError(f"{where}: dependency is missing a name")
    extras = raw.get("extras", ())
    if not isinstance(extras, (list, tuple)):
        raise SourceError(f"{where}: dependency extras must be a list")
    return DependencySpec(
        name=str(name),
        specifier=str(raw.get("specifier", raw.get("version", ""))),
        marker=str(raw["marker"]) if raw.get("marker") else None,
        extras=tuple(sorted(str(extra) for extra in extras)),
    )


def _package_from_mapping(raw: dict[str, Any], *, where: str) -> CandidatePackage:
    """Convert a JSON candidate package object into a `CandidatePackage`."""

    name = raw.get("name")
    version = raw.get("version")
    if not name or not version:
        raise SourceError(f"{where}: candidate package requires name and version")
    try:
        parsed_version = Version(str(version))
    except InvalidVersion as exc:
        raise SourceError(f"{where}: invalid version {version!r} for {name}") from exc

    dependencies = tuple(
        _spec_from_mapping(dep, where=f"{where}:{name}") for dep in raw.get("dependencies", ())
    )
    raw_extras = raw.get("extras", {})
    if not isinstance(raw_extras, dict):
        raise SourceError(f"{where}: extras must be an object")
    extras = {
        str(extra): tuple(
            _spec_from_mapping(dep, where=f"{where}:{name}[{extra}]") for dep in members
        )
        for extra, members in raw_extras.items()
    }

    return CandidatePackage(
        name=str(name),
        version=parsed_version,
        requires_python=str(raw["requires_python"]) if raw.get("requires_python") else None,
        dependencies=dependencies,
        extras=extras,
        marker=str(raw["marker"]) if raw.get("marker") else None,
        source=where,
    )


def _declaration_from_mapping(raw: dict[str, Any], *, where: str) -> Declaration:
    """Convert the declaration portion of a candidate graph document."""

    roots = tuple(_spec_from_mapping(spec, where=f"{where}:roots") for spec in raw.get("roots", ()))
    raw_extras = raw.get("extras", {})
    if not isinstance(raw_extras, dict):
        raise SourceError(f"{where}: extras must be an object")
    extras = {
        str(extra): tuple(
            _spec_from_mapping(spec, where=f"{where}:extras:{extra}") for spec in members
        )
        for extra, members in raw_extras.items()
    }
    return Declaration(roots=roots, extras=extras, source=where)


def load_candidate_graph(path: Path) -> CandidateGraph:
    """Load a candidate graph from the repository's small JSON schema."""

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: candidate graph not found") from exc
    except json.JSONDecodeError as exc:
        raise SourceError(f"{path}: invalid JSON in candidate graph") from exc
    if not isinstance(raw, dict):
        raise SourceError(f"{path}: candidate graph must be an object")

    packages = tuple(
        _package_from_mapping(package, where=str(path)) for package in raw.get("packages", ())
    )
    if not packages:
        raise SourceError(f"{path}: candidate graph has no packages")

    return CandidateGraph(
        packages=packages,
        declaration=_declaration_from_mapping(raw, where=str(path)),
        source=str(path),
    )


def load_advisories(path: Path) -> tuple[Advisory, ...]:
    """Load local advisory records from JSON."""

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: advisory file not found") from exc
    except json.JSONDecodeError as exc:
        raise SourceError(f"{path}: invalid JSON in advisory file") from exc

    if isinstance(raw, dict):
        raw = raw.get("advisories", ())
    if not isinstance(raw, list):
        raise SourceError(f"{path}: advisories must be a list")

    advisories: list[Advisory] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise SourceError(f"{path}: advisory #{idx} must be an object")
        advisory_id = entry.get("id")
        package = entry.get("package") or entry.get("name")
        affected = entry.get("affected") or entry.get("affected_versions")
        if not advisory_id or not package or not affected:
            raise SourceError(f"{path}: advisory #{idx} requires id, package, and affected")
        advisories.append(
            Advisory(
                id=str(advisory_id),
                package=str(package),
                affected=str(affected),
                fixed=tuple(_parse_version(value, path=path) for value in entry.get("fixed", ())),
                description=str(entry.get("description", "")),
            )
        )
    return tuple(advisories)


def load_environments(path: Path) -> tuple[Environment, ...]:
    """Load the explicit target environment matrix from JSON."""

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: environment file not found") from exc
    except json.JSONDecodeError as exc:
        raise SourceError(f"{path}: invalid JSON in environment file") from exc

    if isinstance(raw, dict):
        raw = raw.get("environments", ())
    if not isinstance(raw, list) or not raw:
        raise SourceError(f"{path}: environments must be a non-empty list")

    environments: list[Environment] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise SourceError(f"{path}: environment #{idx} must be an object")
        name = entry.get("name")
        python_version = entry.get("python_version") or entry.get("python")
        if not name or not python_version:
            raise SourceError(f"{path}: environment #{idx} requires name and python_version")
        extras = entry.get("extras", ())
        markers = entry.get("markers", {})
        if not isinstance(extras, (list, tuple)) or not isinstance(markers, dict):
            raise SourceError(f"{path}: environment #{idx} has invalid extras or markers")
        environments.append(
            Environment(
                name=str(name),
                python_version=str(python_version),
                extras=tuple(sorted(str(extra) for extra in extras)),
                markers={str(key): str(value) for key, value in markers.items()},
            )
        )
    return tuple(environments)


def _parse_dependency_entry(raw: dict[str, Any], *, where: str) -> DependencySpec:
    """Parse one PEP 751 dependency table."""

    name = raw.get("name")
    if not name:
        raise SourceError(f"{where}: dependency is missing a name")
    extras = raw.get("extras", ())
    if not isinstance(extras, (list, tuple)):
        raise SourceError(f"{where}: dependency extras must be a list")
    return DependencySpec(
        name=str(name),
        specifier=str(raw.get("specifier", "")),
        marker=str(raw["marker"]) if raw.get("marker") else None,
        extras=tuple(sorted(str(extra) for extra in extras)),
    )


def load_lock_branch(path: Path, name: str | None = None) -> LockBranch:
    """Load one PEP 751 lock file as a resolved branch."""

    try:
        with path.open("rb") as handle:
            raw = tomli.load(handle)
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: lock branch not found") from exc
    except tomli.TOMLDecodeError as exc:
        raise SourceError(f"{path}: invalid TOML in lock branch") from exc

    lock_version = raw.get("lock-version")
    if not lock_version:
        raise SourceError(f"{path}: missing lock-version in lock branch")
    if not str(lock_version).startswith("1."):
        raise SourceError(f"{path}: unsupported lock-version {lock_version}")

    packages: list[CandidatePackage] = []
    for idx, entry in enumerate(raw.get("packages", ())):
        if not isinstance(entry, dict):
            raise SourceError(f"{path}: package #{idx} must be a table")
        package_name = entry.get("name")
        version = entry.get("version")
        if not package_name or not version:
            raise SourceError(f"{path}: package #{idx} requires name and version")
        try:
            parsed_version = Version(str(version))
        except InvalidVersion as exc:
            raise SourceError(f"{path}: invalid version {version!r} for {package_name}") from exc
        dependencies = tuple(
            _parse_dependency_entry(dep, where=f"{path}:{package_name}")
            for dep in entry.get("dependencies", ())
        )
        raw_extras = entry.get("extras", {})
        extras = (
            {
                str(extra): tuple(
                    _parse_dependency_entry(dep, where=f"{path}:{package_name}[{extra}]")
                    for dep in members
                )
                for extra, members in raw_extras.items()
            }
            if isinstance(raw_extras, dict)
            else {}
        )
        packages.append(
            CandidatePackage(
                name=str(package_name),
                version=parsed_version,
                requires_python=str(entry["requires-python"])
                if entry.get("requires-python")
                else None,
                dependencies=dependencies,
                extras=extras,
                marker=str(entry["marker"]) if entry.get("marker") else None,
                source=str(path),
            )
        )

    if not packages:
        raise SourceError(f"{path}: lock branch has no packages")

    environments = raw.get("environments", ())
    if not isinstance(environments, (list, tuple)):
        raise SourceError(f"{path}: environments must be a list")

    return LockBranch(
        name=name or path.name,
        packages=tuple(packages),
        environments=tuple(str(marker) for marker in environments),
        requires_python=str(raw["requires-python"]) if raw.get("requires-python") else None,
        source=str(path),
    )


def load_pyproject_declaration(path: Path) -> Declaration:
    """Load direct dependencies and optional extras from a pyproject file."""

    try:
        with path.open("rb") as handle:
            raw = tomli.load(handle)
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: pyproject file not found") from exc
    except tomli.TOMLDecodeError as exc:
        raise SourceError(f"{path}: invalid TOML in pyproject file") from exc

    project = raw.get("project")
    if not isinstance(project, dict):
        raise SourceError(f"{path}: missing [project] section")

    roots = tuple(_spec_from_requirement(str(item)) for item in project.get("dependencies", ()))
    extras: dict[str, tuple[DependencySpec, ...]] = {}
    for extra, members in project.get("optional-dependencies", {}).items():
        extras[str(extra)] = tuple(_spec_from_requirement(str(item)) for item in members)

    for group, members in raw.get("dependency-groups", {}).items():
        if not isinstance(members, list):
            continue
        group_name = str(group)
        parsed = tuple(
            _spec_from_requirement(str(item))
            for item in members
            if isinstance(item, str) and not item.startswith("{")
        )
        if parsed:
            extras.setdefault(group_name, parsed)

    return Declaration(roots=roots, extras=extras, source=str(path))


def _read_requirement_lines(path: Path) -> tuple[str, ...]:
    """Read plain requirement lines, skipping comments and options."""

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise SourceError(f"{path}: requirements file not found") from exc

    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        lines.append(line)
    return tuple(lines)


def load_requirements_declaration(path: Path) -> Declaration:
    """Load a requirements file as a direct declaration."""

    specs = tuple(_spec_from_requirement(line) for line in _read_requirement_lines(path))
    return Declaration(roots=specs, source=str(path))


def load_requirements_branch(path: Path, name: str | None = None) -> LockBranch:
    """Load pinned requirements as a resolved branch.

    Requirements files do not carry dependency edges. Every exact pin is
    therefore treated as a lock-level root, which is the standard shape of a
    fully pinned `requirements.txt`.
    """

    packages: list[CandidatePackage] = []
    for spec in load_requirements_declaration(path).roots:
        if spec.specifier.startswith("==") and "*" not in spec.specifier:
            value = spec.specifier[2:].strip()
            try:
                version = Version(value)
            except InvalidVersion:
                continue
            packages.append(
                CandidatePackage(
                    name=spec.name,
                    version=version,
                    marker=spec.marker,
                    source=str(path),
                )
            )
    if not packages:
        raise SourceError(f"{path}: requirements file has no exact pins")
    return LockBranch(
        name=name or path.name,
        packages=tuple(packages),
        roots_from_packages=True,
        source=str(path),
    )


def canonical_name(name: str) -> str:
    """Expose the model's canonicalizer for callers of the source readers."""

    return canonical(name)
