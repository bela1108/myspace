from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from django.conf import settings

if TYPE_CHECKING:
    from django.http import HttpRequest

logger = logging.getLogger("csp.fragments")

#: Attribute used to store the request-scoped :class:`FragmentRegistry`.
REGISTRY_ATTR = "_csp_fragment_registry"
#: Attribute used to store the :class:`FragmentCheckReport` on request/response.
REPORT_ATTR = "_csp_fragment_report"

DIRECTIVE_SCRIPT_SRC = "script-src"
DIRECTIVE_DEFAULT_SRC = "default-src"

#: Disputed sources are removed from the header and reported only.
MODE_DROP = "drop"
#: A :class:`FragmentPermissionDenied` exception is raised before the header is written.
MODE_RAISE = "raise"
VALID_MODES = (MODE_DROP, MODE_RAISE)

# Settings keys accepted inside ``CONTENT_SECURITY_POLICY`` /
# ``CONTENT_SECURITY_POLICY_REPORT_ONLY`` for the administrator-approved sources.
_ALLOWED_SETTING_KEYS = (
    "FRAGMENT_ALLOWLIST",
    "FRAGMENT_ALLOWED_SOURCES",
    "FRAGMENT_APPROVED_SOURCES",
    "ALLOWED_FRAGMENT_SOURCES",
    "FRAGMENT_WHITELIST",
    "FRAGMENT_WHITELISTED_SOURCES",
)
_FRAGMENT_POLICY_KEY = "FRAGMENT_POLICY"
_ALLOWED_POLICY_KEYS = (
    "ALLOWED_SOURCES",
    "ALLOWLIST",
    "APPROVED_SOURCES",
    "WHITELIST",
    "WHITELISTED_SOURCES",
    "SOURCES",
)
_ON_VIOLATION_KEYS = ("ON_VIOLATION", "ON_DISPUTED", "VIOLATION_MODE")

_KEYWORD_SOURCE_RE = re.compile(r"^'[^']*'")


class CSPFragmentError(Exception):
    """Base class for errors raised by the fragment requirement registry."""


class FragmentConfigError(CSPFragmentError):
    """A fragment requirement or fragment policy configuration is invalid."""


class FragmentPermissionDenied(CSPFragmentError):
    """Raised in strict mode when a fragment requires a source that is not approved."""

    def __init__(self, report: FragmentCheckReport) -> None:
        self.report = report
        super().__init__(report.diagnostics())


def normalize_directive(directive: str | None) -> str:
    """Normalise a CSP directive name (lower-case, hyphen separated)."""
    return str(directive or DIRECTIVE_DEFAULT_SRC).strip().lower().replace("_", "-")


def coerce_sources(value: Any) -> tuple[str, ...]:
    """Coerce a source declaration (string, sequence or nested values) to a tuple of strings."""
    if value is None:
        return ()
    if isinstance(value, str):
        # A tag/setting may pass several sources separated by commas or whitespace.
        return tuple(part for part in re.split(r"[,\s]+", value.strip()) if part)
    if isinstance(value, (Sequence, set, frozenset)):
        sources: list[str] = []
        for item in value:
            sources.extend(coerce_sources(item))
        return tuple(sources)
    return (str(value),)


def normalize_allowed_sources(allowed: Any) -> dict[str, tuple[str, ...]]:
    """
    Normalise an allowlist into ``{directive: (sources, ...)}``.

    A plain string/sequence applies to every directive and is stored under the
    special ``"*"`` bucket. A mapping is interpreted as directive -> sources.
    """
    if allowed is None:
        return {}
    if isinstance(allowed, Mapping):
        return {normalize_directive(str(directive)): coerce_sources(sources) for directive, sources in allowed.items()}
    return {"*": coerce_sources(allowed)}


@dataclass(frozen=True)
class FragmentRequirement:
    """An explicit CSP source requirement declared by one page fragment."""

    fragment: str
    sources: tuple[str, ...]
    directive: str = DIRECTIVE_SCRIPT_SRC
    #: True for requirements coming from a Django-cached fragment.
    cached: bool | None = None
    #: Optional provenance (template name/line or caller supplied location).
    location: str | None = None
    #: Where the requirement was registered from (``registry``, ``catalog`` ...).
    channel: str = "registry"

    def __post_init__(self) -> None:
        if not isinstance(self.fragment, str) or not self.fragment.strip():
            raise FragmentConfigError("A fragment requirement needs a non-empty fragment name.")
        object.__setattr__(self, "fragment", self.fragment.strip())
        object.__setattr__(self, "directive", normalize_directive(self.directive))
        sources = tuple(source.strip() for source in self.sources if str(source).strip())
        object.__setattr__(self, "sources", sources)

    @property
    def key(self) -> tuple[str, str, tuple[str, ...], str | None]:
        return (self.fragment, self.directive, self.sources, self.location)


@dataclass(frozen=True)
class DisputedSource:
    """A required source that failed the administrator approval check."""

    fragment: str
    directive: str
    source: str
    reason: str = "not-in-allowlist"
    location: str | None = None

    def diagnostic(self) -> str:
        location = f" (at {self.location})" if self.location else ""
        return f"fragment {self.fragment!r} requires unapproved {self.directive} source {self.source!r}: {self.reason}{location}"


@dataclass
class FragmentCheckReport:
    """Result of running the permission check over a request's fragment requirements."""

    requirements: list[FragmentRequirement] = field(default_factory=list)
    #: Approved sources grouped by directive, in registration order and de-duplicated.
    approved: dict[str, list[str]] = field(default_factory=dict)
    disputed: list[DisputedSource] = field(default_factory=list)
    mode: str = MODE_DROP
    #: Set when the check itself could not run (predictable fallback diagnostics).
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and not self.disputed

    @property
    def has_disputes(self) -> bool:
        return bool(self.disputed)

    def approved_update(self) -> dict[str, list[str]]:
        """Return the mapping suitable for ``build_policy(update=...)``."""
        return {directive: list(sources) for directive, sources in self.approved.items() if sources}

    def findings_for(self, fragment: str) -> list[DisputedSource]:
        return [finding for finding in self.disputed if finding.fragment == fragment]

    def diagnostics(self) -> str:
        lines: list[str] = []
        if self.error:
            lines.append(f"CSP fragment check failed: {self.error}")
        if self.disputed:
            lines.append(f"CSP fragment permission check: {len(self.disputed)} disputed source(s) will be excluded from the header:")
            lines.extend(f"  - {finding.diagnostic()}" for finding in self.disputed)
        if not lines:
            lines.append("CSP fragment permission check: all registered fragment sources are approved.")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "error": self.error,
            "approved": {key: list(value) for key, value in self.approved.items()},
            "disputed": [
                {
                    "fragment": item.fragment,
                    "directive": item.directive,
                    "source": item.source,
                    "reason": item.reason,
                    "location": item.location,
                }
                for item in self.disputed
            ],
        }

    def raise_if_disputed(self) -> None:
        if self.disputed:
            raise FragmentPermissionDenied(self)


@dataclass(frozen=True)
class FragmentPolicyConfig:
    """Resolved fragment permission configuration for one response."""

    allowed: dict[str, tuple[str, ...]]
    on_violation: str = MODE_DROP
    enabled: bool = True


def _parse_host_source(value: str) -> tuple[str | None, str | None, int | None, str]:
    """Parse a CSP host/source expression into ``(scheme, host, port, path)``."""
    source = value.strip()
    if _KEYWORD_SOURCE_RE.match(source):
        return (None, None, None, "")
    # Scheme-only source such as ``https:`` or ``data:``.
    scheme_only = re.fullmatch(r"([a-zA-Z][a-zA-Z0-9+.-]*):", source)
    if scheme_only:
        return (scheme_only.group(1).lower(), None, None, "")
    candidate = source if "://" in source or source.startswith("/") else f"//{source}"
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return (None, None, None, "")
    host = (parts.hostname or "").lower() or None
    try:
        port = parts.port
    except ValueError:
        port = None
    scheme = parts.scheme.lower() or None
    return (scheme, host, port, parts.path or "")


def _host_matches(source_host: str | None, allowed_host: str | None) -> bool:
    if not allowed_host:
        return True
    if not source_host:
        return False
    if allowed_host.startswith("*."):
        base = allowed_host[2:].lstrip(".")
        return source_host == base or source_host.endswith(f".{base}")
    return source_host == allowed_host


def _port_matches(source_port: int | None, source_scheme: str | None, allowed_port: int | None) -> bool:
    if allowed_port is None:
        return True
    default_ports = {"http": 80, "https": 443}
    effective_port = source_port if source_port is not None else default_ports.get(source_scheme or "", None)
    return effective_port == allowed_port


def _path_matches(source_path: str, allowed_path: str) -> bool:
    if not allowed_path:
        return True
    if source_path == allowed_path:
        return True
    if allowed_path.endswith("/"):
        return source_path.startswith(allowed_path)
    # Boundary-aware prefix so ``/static`` does not approve ``/static-evil``.
    return source_path.startswith(f"{allowed_path}/")


def _source_matches_allowed(source: str, allowed_entry: str, request: HttpRequest | None = None) -> bool:
    source = source.strip()
    entry = allowed_entry.strip()
    if not source or not entry:
        return False
    if source == entry:
        return True
    # CSP keywords/hashes/nonces are only approved by an exact entry.
    if _KEYWORD_SOURCE_RE.match(source) or _KEYWORD_SOURCE_RE.match(entry):
        return False

    resolved_source = source
    if source.startswith("/") and request is not None:
        try:
            resolved_source = request.build_absolute_uri(source)
        except Exception:  # pragma: no cover - defensive against malformed requests
            resolved_source = source

    src_scheme, src_host, src_port, src_path = _parse_host_source(resolved_source)
    allow_scheme, allow_host, allow_port, allow_path = _parse_host_source(entry)

    if allow_scheme and src_scheme and allow_scheme != src_scheme:
        return False
    if not _host_matches(src_host, allow_host):
        return False
    if not _port_matches(src_port, src_scheme, allow_port):
        return False
    if not _path_matches(src_path, allow_path):
        return False
    return True


def source_is_approved(
    source: str,
    allowed: Mapping[str, Sequence[str]],
    directive: str = DIRECTIVE_SCRIPT_SRC,
    request: HttpRequest | None = None,
) -> bool:
    """Return whether ``source`` is covered by the administrator allowlist."""
    directive = normalize_directive(directive)
    buckets: list[Sequence[str]] = []
    for bucket in (directive, "*", DIRECTIVE_DEFAULT_SRC):
        if bucket in allowed and allowed[bucket] not in buckets:
            buckets.append(allowed[bucket])
    return any(_source_matches_allowed(source, entry, request=request) for bucket in buckets for entry in bucket)


def evaluate_requirements(
    requirements: Sequence[FragmentRequirement],
    allowed: Mapping[str, Sequence[str]] | None,
    *,
    mode: str = MODE_DROP,
    request: HttpRequest | None = None,
) -> FragmentCheckReport:
    """Run the permission check for a sequence of requirements."""
    allowed_map = normalize_allowed_sources(allowed)
    report = FragmentCheckReport(mode=mode if mode in VALID_MODES else MODE_DROP)
    approved: dict[str, list[str]] = {}

    for requirement in requirements:
        report.requirements.append(requirement)
        for source in requirement.sources:
            if source_is_approved(source, allowed_map, requirement.directive, request=request):
                sources = approved.setdefault(requirement.directive, [])
                if source not in sources:
                    sources.append(source)
                continue
            finding = DisputedSource(
                fragment=requirement.fragment,
                directive=requirement.directive,
                source=source,
                reason="not-in-allowlist",
                location=requirement.location,
            )
            report.disputed.append(finding)
            logger.warning("CSP fragment source denied: %s", finding.diagnostic())

    report.approved = approved
    return report


def load_fragment_policy() -> FragmentPolicyConfig:
    """Resolve fragment permission configuration from Django settings."""
    merged: dict[str, list[str]] = {}
    on_violation: str | None = None
    enabled = True

    def absorb(value: Any) -> None:
        for directive, sources in normalize_allowed_sources(value).items():
            merged.setdefault(directive, []).extend(sources)

    for setting_name in ("CONTENT_SECURITY_POLICY", "CONTENT_SECURITY_POLICY_REPORT_ONLY"):
        config = getattr(settings, setting_name, None)
        if not isinstance(config, Mapping):
            continue
        for key in _ALLOWED_SETTING_KEYS:
            if key in config:
                absorb(config[key])
        fragment_config = config.get(_FRAGMENT_POLICY_KEY)
        if isinstance(fragment_config, Mapping):
            for key in _ALLOWED_POLICY_KEYS:
                if key in fragment_config:
                    absorb(fragment_config[key])
            for key in _ON_VIOLATION_KEYS:
                if fragment_config.get(key):
                    on_violation = str(fragment_config[key]).strip().lower()
            if "ENABLED" in fragment_config:
                enabled = bool(fragment_config["ENABLED"])

    for setting_name in (
        "CSP_FRAGMENT_ALLOWED_SOURCES",
        "CSP_FRAGMENT_ALLOWLIST",
        "CSP_FRAGMENT_APPROVED_SOURCES",
        "CSP_FRAGMENT_WHITELIST",
    ):
        value = getattr(settings, setting_name, None)
        if value is not None:
            absorb(value)

    top_level_mode = getattr(settings, "CSP_FRAGMENT_ON_VIOLATION", None)
    if top_level_mode:
        on_violation = str(top_level_mode).strip().lower()
    top_level_enabled = getattr(settings, "CSP_FRAGMENT_ENABLED", None)
    if top_level_enabled is not None:
        enabled = bool(top_level_enabled)

    if on_violation is not None and on_violation not in VALID_MODES:
        logger.warning(
            "Unknown CSP fragment on_violation=%r; expected one of %s; using %s",
            on_violation,
            VALID_MODES,
            MODE_DROP,
        )
        on_violation = MODE_DROP
    if on_violation is None:
        on_violation = MODE_DROP

    allowed = {directive: tuple(dict.fromkeys(sources)) for directive, sources in merged.items()}
    return FragmentPolicyConfig(allowed=allowed, on_violation=on_violation, enabled=enabled)


class FragmentRegistry:
    """Request-scoped ledger of fragment CSP requirements."""

    def __init__(self, request: HttpRequest | None = None) -> None:
        self.request = request
        self._requirements: list[FragmentRequirement] = []
        self._keys: set[tuple[str, str, tuple[str, ...], str | None]] = set()
        self._report: FragmentCheckReport | None = None

    def register(
        self,
        fragment: str,
        sources: Any = None,
        *,
        directive: str = DIRECTIVE_SCRIPT_SRC,
        cached: bool | None = None,
        location: str | None = None,
        channel: str = "registry",
    ) -> FragmentRequirement:
        requirement = FragmentRequirement(
            fragment=fragment,
            sources=coerce_sources(sources),
            directive=directive,
            cached=cached,
            location=location,
            channel=channel,
        )
        self.add(requirement)
        return requirement

    def add(self, requirement: FragmentRequirement) -> FragmentRequirement:
        if requirement.key not in self._keys:
            self._keys.add(requirement.key)
            self._requirements.append(requirement)
            self._report = None
        return requirement

    def register_many(self, requirements: Sequence[FragmentRequirement]) -> None:
        for requirement in requirements:
            self.add(requirement)

    @property
    def requirements(self) -> tuple[FragmentRequirement, ...]:
        return tuple(self._requirements)

    def for_fragment(self, fragment: str) -> tuple[FragmentRequirement, ...]:
        return tuple(item for item in self._requirements if item.fragment == fragment)

    def clear(self) -> None:
        self._requirements.clear()
        self._keys.clear()
        self._report = None

    def __iter__(self):
        return iter(self._requirements)

    def __len__(self) -> int:
        return len(self._requirements)

    def check(
        self,
        allowed: Mapping[str, Sequence[str]] | Sequence[str] | None = None,
        *,
        mode: str | None = None,
        config: FragmentPolicyConfig | None = None,
    ) -> FragmentCheckReport:
        if config is None and allowed is None:
            config = load_fragment_policy()
        if config is not None:
            allowed = config.allowed
            mode = mode or config.on_violation
        report = evaluate_requirements(
            self._requirements,
            allowed,
            mode=mode or MODE_DROP,
            request=self.request,
        )
        self._report = report
        return report

    @property
    def report(self) -> FragmentCheckReport | None:
        return self._report


# Descriptive alias for the request-scoped requirement ledger.
FragmentRequirementRegistry = FragmentRegistry


def get_fragment_registry(request: HttpRequest | None, *, create: bool = True) -> FragmentRegistry | None:
    """Return the request-scoped registry, creating it when requested."""
    if request is None:
        return None
    registry = getattr(request, REGISTRY_ATTR, None)
    if registry is None and create:
        registry = FragmentRegistry(request)
        setattr(request, REGISTRY_ATTR, registry)
    return registry


#: Short alias used by callers that prefer the generic "registry" naming.
get_registry = get_fragment_registry


def register_fragment_requirement(
    request: HttpRequest | None,
    fragment: str,
    sources: Any = None,
    *,
    directive: str = DIRECTIVE_SCRIPT_SRC,
    cached: bool | None = None,
    location: str | None = None,
) -> FragmentRequirement:
    """Register a fragment requirement on the request's registry."""
    registry = get_fragment_registry(request)
    if registry is None:
        logger.warning(
            "Fragment requirement for %r could not be recorded because no request is available",
            fragment,
        )
        return FragmentRequirement(fragment=fragment, sources=coerce_sources(sources), directive=directive, cached=cached, location=location)
    return registry.register(fragment, sources, directive=directive, cached=cached, location=location)


#: Convenience aliases for the explicit registration entry point.
register_fragment = register_fragment_requirement
add_fragment_requirement = register_fragment_requirement
declare_fragment_requirement = register_fragment_requirement
# Short module-level entry point: csp.fragments.register(request, ...).
register = register_fragment_requirement


def check_request_fragments(
    request: HttpRequest | None,
    *,
    allowed: Mapping[str, Sequence[str]] | Sequence[str] | None = None,
    mode: str | None = None,
) -> FragmentCheckReport:
    """Run the permission check for the registry attached to ``request``."""
    registry = get_fragment_registry(request, create=False)
    if registry is None:
        return FragmentCheckReport(mode=mode or MODE_DROP)
    return registry.check(allowed=allowed, mode=mode)


class FragmentCatalog:
    """
    Process-wide declarative catalog of fragment requirements.

    Cached ``{% cache %}`` fragments are not re-rendered on a cache hit, so a
    registration tag inside the cached body cannot run every request. Fragment
    authors can declare the same requirement in this catalog and include it
    explicitly while assembling the page.
    """

    def __init__(self) -> None:
        self._entries: dict[str, FragmentRequirement] = {}

    def declare(
        self,
        fragment: str,
        sources: Any = None,
        *,
        directive: str = DIRECTIVE_SCRIPT_SRC,
        cached: bool = True,
        location: str | None = None,
    ) -> FragmentRequirement:
        requirement = FragmentRequirement(
            fragment=fragment,
            sources=coerce_sources(sources),
            directive=directive,
            cached=cached,
            location=location,
            channel="catalog",
        )
        self._entries[fragment] = requirement
        return requirement

    def get(self, fragment: str) -> FragmentRequirement | None:
        return self._entries.get(fragment)

    def names(self) -> tuple[str, ...]:
        return tuple(self._entries)

    def include(self, registry: FragmentRegistry, fragment: str) -> FragmentRequirement:
        requirement = self.get(fragment)
        if requirement is None:
            raise FragmentConfigError(f"No fragment declared in the catalog: {fragment!r}")
        return registry.add(requirement)

    def clear(self) -> None:
        self._entries.clear()


#: Shared process-wide catalog for declarative (including cached) fragments.
fragment_catalog = FragmentCatalog()


def declare_cached_fragment(
    fragment: str,
    sources: Any = None,
    *,
    directive: str = DIRECTIVE_SCRIPT_SRC,
    location: str | None = None,
) -> FragmentRequirement:
    """Declare a cached fragment's requirements in the process-wide catalog."""
    return fragment_catalog.declare(fragment, sources, directive=directive, cached=True, location=location)


def format_diagnostics(report: FragmentCheckReport) -> str:
    """Return a stable, human-readable diagnostic string for a check report."""
    return report.diagnostics()
