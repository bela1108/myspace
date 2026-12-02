"""
Interfaces for reconciling dependency evidence without network access.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePosixPath
from typing import cast

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._dependency_source.interface import DependencySource
from pip_audit._service.interface import Dependency, ResolvedDependency, SkippedDependency


class CoverageStatus(str, Enum):
    """The coverage relationship between the actual scan and an external manifest."""

    matched = "matched"
    scan_only = "scan-only"
    manifest_only = "manifest-only"
    missing_version = "missing-version"
    conflicting = "conflicting"
    review_required = "review-required"


@dataclass(frozen=True)
class CoverageEvidence:
    """A package observation from a named dependency source or inventory."""

    name: str
    path: str
    version: Version | None = None
    source: str | None = None
    skipped_reason: str | None = None
    metadata: Mapping[str, str] = field(default_factory=dict)

    @property
    def canonical_name(self) -> str:
        """Return the PEP 503 canonical package name."""
        return canonicalize_name(self.name)

    @property
    def location(self) -> str:
        """Return the normalized installation or inventory location."""
        return _normalize_path(self.path)


@dataclass(frozen=True)
class CoverageRecord:
    """The reconciled evidence for one canonical package and installation path."""

    canonical_name: str
    display_names: frozenset[str]
    path: str
    status: CoverageStatus
    scan_evidence: tuple[CoverageEvidence, ...]
    manifest_evidence: tuple[CoverageEvidence, ...]
    versions: frozenset[Version]
    review_paths: frozenset[str]
    reason: str


class CoverageReconciler:
    """Reconcile observed dependencies against caller-provided asset records."""

    def __init__(
        self,
        *,
        scan_source: str = "dependency-source",
        manifest_source: str = "asset-manifest",
    ) -> None:
        """Create a reconciler with labels used in evidence provenance."""
        self._scan_source = scan_source
        self._manifest_source = manifest_source

    def reconcile(
        self,
        scanned: Iterable[Dependency | CoverageEvidence | Mapping[str, object]],
        manifest: Iterable[Dependency | CoverageEvidence | Mapping[str, object]],
    ) -> tuple[CoverageRecord, ...]:
        """Reconcile two offline evidence collections and return path-scoped records."""
        groups: dict[tuple[str, str], dict[str, list[CoverageEvidence]]] = {}

        for evidence in self._coerce_evidence(scanned, self._scan_source):
            self._add_evidence(groups, evidence, "scan_evidence")
        for evidence in self._coerce_evidence(manifest, self._manifest_source):
            self._add_evidence(groups, evidence, "manifest_evidence")

        return tuple(self._build_record(key, value) for key, value in sorted(groups.items()))

    def reconcile_source(
        self,
        source: DependencySource,
        manifest: Iterable[Dependency | CoverageEvidence | Mapping[str, object]],
    ) -> tuple[CoverageRecord, ...]:
        """Reconcile a pip-audit dependency source against caller-provided records."""
        return self.reconcile(source.collect(), manifest)

    def _coerce_evidence(
        self,
        records: Iterable[Dependency | CoverageEvidence | Mapping[str, object]],
        default_source: str,
    ) -> Iterable[CoverageEvidence]:
        for record in records:
            if isinstance(record, CoverageEvidence):
                yield record
            elif isinstance(record, ResolvedDependency):
                yield CoverageEvidence(
                    name=record.name,
                    path="/",
                    version=record.version,
                    source=default_source,
                )
            elif isinstance(record, SkippedDependency):
                yield CoverageEvidence(
                    name=record.name,
                    path="/",
                    version=None,
                    source=default_source,
                    skipped_reason=record.skip_reason,
                )
            elif isinstance(record, Mapping):
                yield self._evidence_from_mapping(record, default_source)
            else:
                raise TypeError(f"unsupported coverage evidence type: {type(record)!r}")

    def _evidence_from_mapping(
        self, record: Mapping[str, object], default_source: str
    ) -> CoverageEvidence:
        name = record.get("name")
        path = record.get("path", "/")
        if not isinstance(name, str) or not name:
            raise ValueError("coverage evidence requires a non-empty package name")
        if not isinstance(path, str) or not path:
            raise ValueError("coverage evidence requires a non-empty path")

        raw_version = record.get("version")
        version = self._parse_version(raw_version)
        source = record.get("source", default_source)
        skipped_reason = record.get("skipped_reason")
        metadata = record.get("metadata", {})

        if source is not None and not isinstance(source, str):
            raise ValueError("coverage evidence source must be a string")
        if skipped_reason is not None and not isinstance(skipped_reason, str):
            raise ValueError("coverage evidence skipped_reason must be a string")
        if not isinstance(metadata, Mapping):
            raise ValueError("coverage evidence metadata must be a mapping")

        string_metadata = {
            str(key): str(value)
            for key, value in cast(Mapping[object, object], metadata).items()
        }
        return CoverageEvidence(
            name=name,
            path=path,
            version=version,
            source=source,
            skipped_reason=skipped_reason,
            metadata=string_metadata,
        )

    @staticmethod
    def _parse_version(raw_version: object) -> Version | None:
        if raw_version is None:
            return None
        if isinstance(raw_version, Version):
            return raw_version
        if not isinstance(raw_version, str) or not raw_version:
            raise ValueError("coverage evidence version must be a PEP 440 string or null")
        try:
            return Version(raw_version)
        except InvalidVersion as invalid_version:
            raise ValueError(
                f"coverage evidence version is not a valid PEP 440 version: {raw_version}"
            ) from invalid_version

    @staticmethod
    def _add_evidence(
        groups: dict[tuple[str, str], dict[str, list[CoverageEvidence]]],
        evidence: CoverageEvidence,
        bucket: str,
    ) -> None:
        key = (evidence.canonical_name, evidence.location)
        group = groups.setdefault(key, {"scan_evidence": [], "manifest_evidence": []})
        group[bucket].append(evidence)

    @staticmethod
    def _build_record(
        key: tuple[str, str], group: dict[str, Sequence[CoverageEvidence]]
    ) -> CoverageRecord:
        canonical_name, path = key
        scan_evidence = tuple(group["scan_evidence"])
        manifest_evidence = tuple(group["manifest_evidence"])
        all_evidence = scan_evidence + manifest_evidence
        display_names = frozenset(evidence.name for evidence in all_evidence)
        versions = frozenset(
            evidence.version for evidence in all_evidence if evidence.version is not None
        )
        review_paths = frozenset({path})

        if not scan_evidence:
            status = CoverageStatus.manifest_only
            reason = "package is present in asset manifest but absent from this scan"
        elif not manifest_evidence:
            status = CoverageStatus.scan_only
            reason = "package was scanned but has no matching path-scoped manifest evidence"
        elif any(evidence.version is None for evidence in all_evidence):
            status = CoverageStatus.missing_version
            reason = "package version is unavailable, so delivery cannot be proven at this path"
        elif len(versions) > 1:
            status = CoverageStatus.conflicting
            reason = "scanned and manifest versions disagree at this path"
        elif len(scan_evidence) > 1 or len(manifest_evidence) > 1:
            status = CoverageStatus.review_required
            reason = "duplicate package observations require installation-path review"
        else:
            status = CoverageStatus.matched
            reason = "scanned package and manifest record identify the same name, version, and path"
            review_paths = frozenset()

        return CoverageRecord(
            canonical_name=canonical_name,
            display_names=display_names,
            path=path,
            status=status,
            scan_evidence=scan_evidence,
            manifest_evidence=manifest_evidence,
            versions=versions,
            review_paths=review_paths,
            reason=reason,
        )


def _normalize_path(path: str) -> str:
    normalized = PurePosixPath(path)
    if normalized.is_absolute():
        return normalized.as_posix()
    relative = normalized.as_posix()
    while relative.startswith("./"):
        relative = relative[2:]
    return f"/{relative}"
