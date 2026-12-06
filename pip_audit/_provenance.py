"""
Dependency provenance and disclosure-policy helpers.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name

PYPI_SOURCE_NAME = "pypi"
PYPI_INDEX_URL = "https://pypi.org/simple/"
PRIVATE_SOURCE_LABEL = "private-index"
PRIVATE_LOCATION_LABEL = "private-location"


class DisclosurePolicy(Enum):
    """Controls which dependency provenance may be rendered outside the audit."""

    Internal = "internal"
    Public = "public"


@dataclass(frozen=True)
class DependencyProvenanceSource:
    """A package index or direct artifact location that supplied a dependency."""

    name: str
    url: str | None = None
    public: bool = False


@dataclass(frozen=True)
class DependencyProvenance:
    """All known origins for one dependency record."""

    sources: tuple[DependencyProvenanceSource, ...] = ()
    locations: tuple[str, ...] = ()

    def merge(self, other: DependencyProvenance) -> DependencyProvenance:
        return DependencyProvenance(
            sources=_dedupe(self.sources + other.sources),
            locations=_dedupe(self.locations + other.locations),
        )

    def public(self) -> bool:
        return any(source.public for source in self.sources)


def source_from_index_url(
    url: str, *, public: bool | None = None
) -> DependencyProvenanceSource:
    """Build a source from a configured index URL."""

    host = urlsplit(url).hostname or ""
    is_public = public if public is not None else _is_public_index(url)
    name = PYPI_SOURCE_NAME if is_public and _is_pypi_url(url) else host or PRIVATE_SOURCE_LABEL
    return DependencyProvenanceSource(name=name, url=url, public=is_public)


def source_from_download_info(
    download_info: dict[str, Any],
) -> DependencyProvenanceSource | None:
    """Extract the source described by a pip install-report download_info value."""

    url = download_info.get("url")
    if not isinstance(url, str) or not url:
        return None

    info = urlsplit(url)
    public = _is_public_index(url)
    name = (
        PYPI_SOURCE_NAME
        if public and _is_pypi_url(url)
        else (info.hostname or PRIVATE_SOURCE_LABEL)
    )
    return DependencyProvenanceSource(name=name, url=url, public=public)


def provenance_from_index_urls(index_urls: list[str]) -> DependencyProvenance:
    return DependencyProvenance(sources=tuple(source_from_index_url(url) for url in index_urls))


def merge_provenance(
    provenance: DependencyProvenance | None, other: DependencyProvenance | None
) -> DependencyProvenance | None:
    if provenance is None:
        return other
    if other is None:
        return provenance
    return provenance.merge(other)


def redact_provenance(provenance: DependencyProvenance | None) -> dict[str, Any]:
    """Return a provenance payload that does not contain private locations."""

    if provenance is None:
        return {}

    public_sources = tuple(source for source in provenance.sources if source.public)
    public_locations = tuple(
        location for location in provenance.locations if _is_public_index(location)
    )
    private_source_count = len(provenance.sources) - len(public_sources)
    private_location_count = len(provenance.locations) - len(public_locations)

    payload: dict[str, Any] = {
        "sources": [_source_payload(source) for source in public_sources],
        "locations": list(public_locations),
    }
    if private_source_count:
        payload["private_sources"] = private_source_count
    if private_location_count:
        payload["private_locations"] = private_location_count
    return payload


def provenance_payload(
    provenance: DependencyProvenance | None, policy: DisclosurePolicy
) -> dict[str, Any]:
    if provenance is None:
        return {}
    if policy is DisclosurePolicy.Public:
        return redact_provenance(provenance)
    return {
        "sources": [_source_payload(source) for source in provenance.sources],
        "locations": list(provenance.locations),
    }


def dependency_key(dependency: Any) -> tuple[str, str | None]:
    version = str(getattr(dependency, "version", "")) or None
    return canonicalize_name(dependency.name), version


def merge_dependencies(left: Any, right: Any) -> Any:
    from dataclasses import replace

    if not hasattr(left, "provenance"):
        return left
    return replace(
        left,
        provenance=merge_provenance(
            getattr(left, "provenance", None),
            getattr(right, "provenance", None),
        ),
    )


def merge_result(
    result: dict[Any, list[Any]],
) -> dict[Any, list[Any]]:
    merged: dict[Any, list[Any]] = {}
    index: dict[tuple[str, str | None], Any] = {}
    for dependency, vulnerabilities in result.items():
        key = dependency_key(dependency)
        existing = index.get(key)
        if existing is None:
            index[key] = dependency
            merged[dependency] = list(vulnerabilities)
        else:
            merged_dependency = merge_dependencies(existing, dependency)
            index[key] = merged_dependency
            merged_vulnerabilities = _merge_vulnerabilities(
                merged[existing], vulnerabilities
            )
            merged.pop(existing)
            merged[merged_dependency] = merged_vulnerabilities
    return merged


def public_result(
    result: dict[Any, list[Any]],
) -> dict[Any, list[Any]]:
    merged = merge_result(result)
    filtered = {
        dependency: vulnerabilities
        for dependency, vulnerabilities in merged.items()
        if getattr(dependency, "provenance", None) is None
        or dependency.provenance.public()
    }
    return filtered


def private_dependency_count(result: dict[Any, list[Any]]) -> int:
    return sum(_private_source_count(dependency) for dependency in result)


def private_location_count(result: dict[Any, list[Any]]) -> int:
    return sum(
        _private_location_count(dependency)
        for dependency in result
        if getattr(dependency, "provenance", None) is not None
    )


def sanitize_message(message: str, result: dict[Any, list[Any]] | None = None) -> str:
    sanitized = message
    if result is not None:
        for dependency in result:
            provenance = getattr(dependency, "provenance", None)
            if provenance is None:
                continue
            for location in dependency.provenance.locations:
                sanitized = sanitized.replace(location, PRIVATE_LOCATION_LABEL)
            for source in dependency.provenance.sources:
                if not source.public and source.url is not None:
                    sanitized = sanitized.replace(source.url, PRIVATE_SOURCE_LABEL)
                    source_base = _index_base(source.url)
                    if source_base:
                        sanitized = sanitized.replace(source_base, PRIVATE_SOURCE_LABEL)
    return sanitized


def _index_base(url: str) -> str:
    info = urlsplit(url)
    if not info.hostname:
        return ""
    return f"{info.scheme}://{info.hostname}"


def _source_payload(source: DependencyProvenanceSource) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": source.name,
        "public": source.public,
    }
    if source.url is not None:
        payload["url"] = source.url
    return payload


def _dedupe(values: tuple[Any, ...]) -> tuple[Any, ...]:
    return tuple(dict.fromkeys(values))


def _private_source_count(dependency: Any) -> int:
    provenance = getattr(dependency, "provenance", None)
    if provenance is None:
        return 0
    return sum(not source.public for source in provenance.sources)


def _private_location_count(dependency: Any) -> int:
    provenance = getattr(dependency, "provenance", None)
    if provenance is None:
        return 0
    return sum(not _is_public_index(location) for location in provenance.locations)


def _merge_vulnerabilities(
    left: list[Any], right: list[Any]
) -> list[Any]:
    vulnerabilities: list[Any] = []
    seen: set[str] = set()
    for vulnerability in [*left, *right]:
        identity = frozenset((vulnerability.aliases | {vulnerability.id}))
        if seen.intersection(identity):
            index = next(
                i for i, existing in enumerate(vulnerabilities) if existing.alias_of(vulnerability)
            )
            vulnerabilities[index] = vulnerabilities[index].merge_aliases(vulnerability)
        else:
            seen.update(identity)
            vulnerabilities.append(vulnerability)
    return vulnerabilities


def _is_public_index(url: str) -> bool:
    return _is_pypi_url(url) or urlsplit(url).hostname == "files.pythonhosted.org"


def _is_pypi_url(url: str) -> bool:
    return urlsplit(url).hostname == "pypi.org"
