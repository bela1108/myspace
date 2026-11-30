"""
Immutable data model for offline environment-matrix remediation planning.

Every object in this module is a snapshot of caller-supplied data. Nothing in
this module resolves dependencies, evaluates the host environment implicitly,
or mutates the inputs.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from packaging.markers import Marker, UndefinedEnvironmentName
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version


def canonical(name: str) -> str:
    """Return the PEP 503 canonical name for a distribution."""

    return canonicalize_name(name)


def marker_variables(marker: str) -> frozenset[str]:
    """
    Return every environment variable referenced by a PEP 508 marker.

    The marker grammar stores comparisons as ``(Variable, Op, Value)`` tuples,
    nested inside ``and``/``or`` lists. Walking that structure is more reliable
    than tokenizing the original string, which would also see operators and
    literal values.
    """

    parsed = Marker(marker)
    found: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, tuple):
            if len(node) == 3:
                value = getattr(node[0], "value", node[0])
                if isinstance(value, str):
                    found.add(value)
            return
        if isinstance(node, list):
            for item in node:
                walk(item)

    walk(parsed._markers)  # type: ignore[attr-defined]
    return frozenset(found)


def evaluate_marker(marker: str | None, environment: Mapping[str, str]) -> bool | None:
    """
    Evaluate a marker against an explicitly supplied environment.

    ``None`` means the marker is unconditional. ``True`` and ``False`` are
    definite answers. A marker that references a variable the caller did not
    supply returns ``None`` (undecidable) rather than silently falling back to
    the machine running the check.
    """

    if marker is None:
        return True

    try:
        required = marker_variables(marker)
    except Exception:
        return None

    missing = required.difference(environment)
    if missing:
        return None

    try:
        return bool(Marker(marker).evaluate(environment=dict(environment)))
    except UndefinedEnvironmentName:
        return None
    except Exception:
        return None


def _version_key(version: Version) -> tuple[int, Version]:
    """Prefer final releases over pre-releases when both satisfy a range."""

    return (0 if version.is_prerelease else 1, version)


@dataclass(frozen=True)
class DependencySpec:
    """A dependency edge or direct project declaration."""

    name: str
    specifier: str = ""
    marker: str | None = None
    extras: tuple[str, ...] = ()
    raw: str | None = None

    @property
    def canonical_name(self) -> str:
        """The dependency target's canonical distribution name."""

        return canonical(self.name)

    def allows(self, version: Version) -> bool:
        """Return whether ``version`` satisfies this dependency's range."""

        if not self.specifier:
            return True
        try:
            return SpecifierSet(self.specifier).contains(version, prereleases=True)
        except InvalidSpecifier:
            return False

    @property
    def sort_key(self) -> tuple[str, str, str, tuple[str, ...]]:
        """A stable key for comparing declarations."""

        return (self.canonical_name, self.specifier, self.marker or "", self.extras)


@dataclass(frozen=True)
class CandidatePackage:
    """One installable candidate version of a distribution."""

    name: str
    version: Version
    requires_python: str | None = None
    dependencies: tuple[DependencySpec, ...] = ()
    extras: Mapping[str, tuple[DependencySpec, ...]] = field(default_factory=dict)
    marker: str | None = None
    source: str = ""

    def __post_init__(self) -> None:
        """Make the extras mapping immutable without copying it repeatedly."""

        object.__setattr__(self, "extras", MappingProxyType(dict(self.extras)))

    @property
    def canonical_name(self) -> str:
        """The package's canonical distribution name."""

        return canonical(self.name)

    def supports_python(self, full_version: str) -> bool:
        """Return whether the declared Python range accepts ``full_version``."""

        if not self.requires_python:
            return True
        try:
            return SpecifierSet(self.requires_python).contains(full_version, prereleases=True)
        except InvalidSpecifier:
            return False


@dataclass(frozen=True)
class Declaration:
    """Direct project requirements, including named optional extras."""

    roots: tuple[DependencySpec, ...] = ()
    extras: Mapping[str, tuple[DependencySpec, ...]] = field(default_factory=dict)
    source: str = ""

    def __post_init__(self) -> None:
        """Freeze the extras mapping."""

        object.__setattr__(self, "extras", MappingProxyType(dict(self.extras)))

    def for_environment(self, environment: Environment) -> tuple[DependencySpec, ...]:
        """Return the direct requirements active for ``environment``."""

        active = list(self.roots)
        for extra in environment.extras:
            active.extend(self.extras.get(extra, ()))
        return tuple(active)

    def fingerprint(
        self, environment: Environment
    ) -> tuple[tuple[str, str, str, tuple[str, ...]], ...]:
        """Return a stable, explainable snapshot of active declarations."""

        return tuple(sorted(spec.sort_key for spec in self.for_environment(environment)))


@dataclass(frozen=True)
class CandidateGraph:
    """All candidate versions and dependency edges known to the checker."""

    packages: tuple[CandidatePackage, ...]
    declaration: Declaration = field(default_factory=Declaration)
    source: str = ""

    def candidates(self, name: str) -> tuple[CandidatePackage, ...]:
        """Return every candidate version for a canonical package name."""

        wanted = canonical(name)
        return tuple(pkg for pkg in self.packages if pkg.canonical_name == wanted)

    def best_candidate(
        self, name: str, spec: DependencySpec, environment: Environment
    ) -> CandidatePackage | None:
        """Return the highest acceptable candidate version for ``name``."""

        eligible = [
            pkg
            for pkg in self.candidates(name)
            if spec.allows(pkg.version)
            and pkg.supports_python(environment.python_full_version)
            and evaluate_marker(pkg.marker, environment.marker_environment()) is not False
        ]
        if not eligible:
            return None
        return max(eligible, key=lambda pkg: _version_key(pkg.version))

    def with_declaration(self, declaration: Declaration) -> CandidateGraph:
        """Return a copy with a different declaration but the same candidates."""

        return CandidateGraph(packages=self.packages, declaration=declaration, source=self.source)


@dataclass(frozen=True)
class Advisory:
    """A local advisory record for one distribution range."""

    id: str
    package: str
    affected: str
    fixed: tuple[Version, ...] = ()
    description: str = ""

    @property
    def canonical_name(self) -> str:
        """The affected distribution's canonical name."""

        return canonical(self.package)

    def affects(self, version: Version) -> bool:
        """Return whether ``version`` falls inside this advisory's range."""

        try:
            return SpecifierSet(self.affected).contains(version, prereleases=True)
        except InvalidSpecifier:
            return False


@dataclass(frozen=True)
class Environment:
    """One explicit target environment."""

    name: str
    python_version: str
    extras: tuple[str, ...] = ()
    markers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Freeze markers and normalize the Python version fields."""

        object.__setattr__(self, "markers", MappingProxyType(dict(self.markers)))

    @property
    def python_full_version(self) -> str:
        """A full Python version suitable for ``requires-python`` checks."""

        parts = self.python_version.split(".")
        if len(parts) == 1:
            return f"{parts[0]}.0.0"
        if len(parts) == 2:
            return f"{self.python_version}.0"
        return self.python_version

    @property
    def python_short_version(self) -> str:
        """The ``major.minor`` form used by ``python_version`` markers."""

        parts = self.python_version.split(".")
        return ".".join(parts[:2])

    def marker_environment(self, extra: str | None = None) -> dict[str, str]:
        """Return the explicit marker environment for this target."""

        values = dict(self.markers)
        values.setdefault("python_version", self.python_short_version)
        values.setdefault("python_full_version", self.python_full_version)
        values.setdefault("extra", extra or "")
        return values

    def with_extra(self, extra: str) -> Environment:
        """Return a copy carrying an additional requested extra."""

        extras = tuple(sorted(set(self.extras) | {extra}))
        return Environment(self.name, self.python_version, extras, self.markers)


@dataclass(frozen=True)
class LockBranch:
    """A fully resolved lock branch, optionally scoped to environments."""

    name: str
    packages: tuple[CandidatePackage, ...]
    environments: tuple[str, ...] = ()
    requires_python: str | None = None
    roots_from_packages: bool = False
    source: str = ""

    def package_for(self, name: str, environment: Environment) -> CandidatePackage | None:
        """Return the branch's active package entry for ``name``."""

        wanted = canonical(name)
        for package in self.packages:
            if package.canonical_name != wanted:
                continue
            state = evaluate_marker(package.marker, environment.marker_environment())
            if state is not False:
                return package
        return None

    def matches(self, environment: Environment) -> bool | None:
        """
        Return whether this branch describes ``environment``.

        ``None`` means one of the branch's environment markers could not be
        decided from the explicit environment supplied by the caller.
        """

        if self.requires_python:
            try:
                if not SpecifierSet(self.requires_python).contains(
                    environment.python_full_version, prereleases=True
                ):
                    return False
            except InvalidSpecifier:
                return None

        if self.environments:
            states = [
                evaluate_marker(marker, environment.marker_environment())
                for marker in self.environments
            ]
            if any(state is True for state in states):
                return True
            if all(state is False for state in states):
                return False
            return None

        return True


@dataclass(frozen=True)
class FixTarget:
    """The intended replacement version for one package."""

    package: str
    version: Version
    reason: str = ""

    @property
    def canonical_name(self) -> str:
        """The target package's canonical name."""

        return canonical(self.package)


@dataclass(frozen=True)
class RemediationPlan:
    """The caller's declared remediation responsibilities."""

    targets: tuple[FixTarget, ...] = ()

    def target_for(self, name: str) -> FixTarget | None:
        """Return the target for a canonical package name, if declared."""

        wanted = canonical(name)
        for target in self.targets:
            if target.canonical_name == wanted:
                return target
        return None

    def as_mapping(self) -> Mapping[str, Version]:
        """Return a canonical package-to-version mapping."""

        return MappingProxyType({target.canonical_name: target.version for target in self.targets})
