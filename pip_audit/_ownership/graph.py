"""
Dependency graph support for responsibility tracking.

The graph is built from a PEP 751 ``pylock.*.toml`` lockfile, which records
both the resolved packages and the dependency edges between them. Unlike a
flat package list, the graph lets us attribute a vulnerable transitive
dependency back to every direct dependency ("root") that pulls it in.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import tomli
from packaging.utils import canonicalize_name


class DependencyGraphError(Exception):
    """Raised when a lockfile cannot be turned into a dependency graph."""


@dataclass(frozen=True)
class GraphPackage:
    """A resolved package node in the dependency graph."""

    name: str
    version: str | None
    is_root: bool = False
    groups: frozenset[str] = frozenset()

    @property
    def canonical_name(self) -> str:
        """The PEP 503 canonicalized package name."""
        return canonicalize_name(self.name)


@dataclass(frozen=True)
class DependencyPath:
    """
    A single direct-dependency path from a root package to a target.

    ``root`` is the direct (top-level) dependency the caller owns. ``nodes``
    contains the full chain including both the root and the target package.
    """

    root: str
    nodes: tuple[str, ...]

    @property
    def target(self) -> str:
        """The final package on the path."""
        return self.nodes[-1]


@dataclass
class DependencyGraph:
    """A directed, canonicalized package dependency graph."""

    packages: dict[str, GraphPackage]
    edges: dict[str, frozenset[str]] = field(default_factory=dict)

    @classmethod
    def from_pylock(cls, filenames: list[Path]) -> DependencyGraph:
        """
        Build a graph from one or more PEP 751 ``pylock.*.toml`` files.

        A package is treated as a direct dependency (a graph root) when it is
        not required by any other package in the lockfile, or when it is
        listed under a PEP 751 ``[groups]`` / default group member.
        """
        packages: dict[str, GraphPackage] = {}
        raw_edges: dict[str, set[str]] = {}

        for filename in filenames:
            try:
                with filename.open(mode="rb") as io:
                    pylock = tomli.load(io)
            except tomli.TOMLDecodeError as e:
                raise DependencyGraphError(f"{filename}: invalid TOML in lockfile") from e
            except OSError as e:
                raise DependencyGraphError(f"{filename}: cannot read lockfile") from e

            if not pylock.get("lock-version"):
                raise DependencyGraphError(f"{filename}: missing lock-version in lockfile")
            if not pylock.get("packages"):
                raise DependencyGraphError(f"{filename}: missing packages in lockfile")

            group_members = _group_members(pylock)

            for package in pylock["packages"]:
                name = package.get("name")
                if not name:
                    raise DependencyGraphError(f"{filename}: package without a name")
                canonical = canonicalize_name(name)
                graph_package = GraphPackage(
                    name=name,
                    version=package.get("version"),
                    groups=group_members.get(canonical, frozenset()),
                )
                packages[canonical] = graph_package
                raw_edges.setdefault(canonical, set())
                for dependency in package.get("dependencies", []):
                    dependency_name = dependency.get("name")
                    if dependency_name:
                        raw_edges[canonical].add(canonicalize_name(dependency_name))

        edges = {name: frozenset(targets) for name, targets in raw_edges.items()}
        referenced: set[str] = set()
        for targets in edges.values():
            referenced.update(targets)

        roots = frozenset(
            name for name in packages if name not in referenced or packages[name].groups
        )

        resolved_packages = {
            name: GraphPackage(
                name=package.name,
                version=package.version,
                is_root=name in roots,
                groups=package.groups,
            )
            for name, package in packages.items()
        }
        return cls(packages=resolved_packages, edges=edges)

    @property
    def roots(self) -> frozenset[str]:
        """All direct-dependency (root) canonical package names."""
        return frozenset(name for name, package in self.packages.items() if package.is_root)

    def has_package(self, canonical_name: str) -> bool:
        """Whether the graph contains the given canonical package name."""
        return canonical_name in self.packages

    def roots_for(self, canonical_name: str) -> frozenset[str]:
        """Return every direct dependency that can reach the given package."""
        return frozenset(path.root for path in self.paths_to(canonical_name))

    def paths_to(self, target: str) -> list[DependencyPath]:
        """
        Enumerate every simple path from a direct dependency to ``target``.

        A vulnerable package shared by several entry points therefore yields
        one path per entry point. Paths are returned in a deterministic order
        so generated fingerprints stay stable across runs.
        """
        if target not in self.packages:
            raise DependencyGraphError(f"{target} is not present in the dependency graph")

        paths: list[DependencyPath] = []

        def visit(node: str, chain: tuple[str, ...]) -> None:
            if node == target:
                paths.append(DependencyPath(root=chain[0], nodes=chain))
                return
            for dependency in sorted(self.edges.get(node, frozenset())):
                if dependency not in chain:
                    visit(dependency, (*chain, dependency))

        for root in sorted(self.roots):
            visit(root, (root,))

        unique = {path.nodes: path for path in paths}
        return [unique[nodes] for nodes in sorted(unique)]

    def package_versions(self) -> dict[str, str]:
        """Return canonical package names mapped to their resolved version."""
        return {
            name: package.version
            for name, package in self.packages.items()
            if package.version is not None
        }

    def __iter__(self) -> Iterator[GraphPackage]:  # pragma: no cover - trivial
        return iter(self.packages.values())


def _group_members(pylock: dict) -> dict[str, frozenset[str]]:
    """Extract the canonical package members declared as top-level requirements."""
    members: dict[str, frozenset[str]] = {}
    groups = pylock.get("groups", {})
    for group in groups.values():
        for specifier in group.get("dependencies", []):
            name = specifier.get("name") if isinstance(specifier, dict) else specifier
            if name:
                members.setdefault(canonicalize_name(name), frozenset())

    # PEP 751 also records non-group, top-level requirements in some tools.
    for specifier in pylock.get("dependencies", []):
        name = specifier.get("name") if isinstance(specifier, dict) else specifier
        if name:
            members.setdefault(canonicalize_name(name), frozenset())

    return members
