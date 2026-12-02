"""
A vulnerability service backed entirely by caller-provided offline records.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._service.interface import (
    Dependency,
    ResolvedDependency,
    ServiceError,
    SkippedDependency,
    VulnerabilityResult,
    VulnerabilityService,
)


@dataclass(frozen=True)
class OfflineVulnerabilityRecord:
    """A local vulnerability finding keyed by canonical package name and version."""

    name: str
    version: Version
    result: VulnerabilityResult

    @property
    def canonical_name(self) -> str:
        """Return the PEP 503 canonical package name."""
        return canonicalize_name(self.name)


class OfflineVulnerabilityService(VulnerabilityService):
    """Query local vulnerability evidence without performing network requests."""

    def __init__(
        self,
        records: Iterable[OfflineVulnerabilityRecord | Mapping[str, object]] = (),
    ) -> None:
        """Create a service from local vulnerability records."""
        self._records: dict[tuple[str, Version], list[VulnerabilityResult]] = {}
        for record in records:
            self._add_record(record)

    def query(
        self, spec: Dependency
    ) -> tuple[Dependency, list[VulnerabilityResult]]:
        """Return only findings whose local evidence exactly matches the dependency."""
        if spec.is_skipped():
            return spec, []

        resolved = cast(ResolvedDependency, spec)
        findings = self._records.get((resolved.canonical_name, resolved.version))
        if findings is None:
            reason = (
                "no offline vulnerability evidence for "
                f"{resolved.canonical_name} ({resolved.version}); manual review required"
            )
            return SkippedDependency(name=resolved.name, skip_reason=reason), []
        return resolved, [*findings]

    def _add_record(
        self, record: OfflineVulnerabilityRecord | Mapping[str, object]
    ) -> None:
        if isinstance(record, OfflineVulnerabilityRecord):
            parsed = record
        elif isinstance(record, Mapping):
            parsed = self._record_from_mapping(record)
        else:
            raise TypeError(f"unsupported offline vulnerability record: {type(record)!r}")

        key = (parsed.canonical_name, parsed.version)
        self._records.setdefault(key, []).append(parsed.result)

    @staticmethod
    def _record_from_mapping(record: Mapping[str, object]) -> OfflineVulnerabilityRecord:
        name = record.get("name")
        raw_version = record.get("version")
        result = record.get("result")
        if not isinstance(name, str) or not name:
            raise ValueError("offline vulnerability record requires a package name")
        if not isinstance(raw_version, str) or not raw_version:
            raise ValueError("offline vulnerability record requires a package version")
        if not isinstance(result, VulnerabilityResult):
            raise ValueError("offline vulnerability record requires a VulnerabilityResult")
        try:
            version = Version(raw_version)
        except InvalidVersion as invalid_version:
            raise ServiceError(
                f"offline vulnerability record has invalid version: {raw_version}"
            ) from invalid_version
        return OfflineVulnerabilityRecord(name=name, version=version, result=result)
