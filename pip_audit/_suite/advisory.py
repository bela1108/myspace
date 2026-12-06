"""
Offline vulnerability advisory feed for suite-matrix adjudication.

The feed is a small JSON document of advisory records with PEP 440-ish
affected ranges. It implements pip-audit's VulnerabilityService interface so
that the existing Auditor (and its alias uniquing) is reused unchanged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import Version

from pip_audit._service.interface import (
    Dependency,
    ResolvedDependency,
    VulnerabilityID,
    VulnerabilityResult,
    VulnerabilityService,
)


class AdvisoryLoadError(Exception):
    """Raised when an offline advisory document cannot be loaded."""


@dataclass(frozen=True)
class AdvisoryRange:
    """A single affected-version range for one package."""

    introduced: Version
    fixed: Version | None
    last_affected: Version | None

    def affects(self, version: Version) -> bool:
        """Return whether version falls inside this affected range."""
        if version < self.introduced:
            return False
        if self.fixed is not None and version >= self.fixed:
            return False
        if self.last_affected is not None and version > self.last_affected:
            return False
        return True


@dataclass(frozen=True)
class AdvisoryRecord:
    """One advisory record scoped to a canonical package name."""

    canonical_name: str
    result: VulnerabilityResult
    ranges: tuple[AdvisoryRange, ...]


def _parse_version(value: Any, field: str, advisory_id: str) -> Version:
    if value is None:
        raise AdvisoryLoadError(
            f"advisory {advisory_id!r} has an invalid {field} version: {value!r}"
        )
    try:
        return Version(str(value))
    except Exception as exc:
        raise AdvisoryLoadError(
            f"advisory {advisory_id!r} has an invalid {field} version: {value!r}"
        ) from exc


def _parse_range(raw: dict[str, Any], advisory_id: str) -> AdvisoryRange:
    return AdvisoryRange(
        introduced=_parse_version(raw.get("introduced", "0"), "introduced", advisory_id),
        fixed=(
            _parse_version(raw["fixed"], "fixed", advisory_id)
            if raw.get("fixed") is not None
            else None
        ),
        last_affected=(
            _parse_version(raw["last_affected"], "last_affected", advisory_id)
            if raw.get("last_affected") is not None
            else None
        ),
    )


class OfflineAdvisoryService(VulnerabilityService):
    """
    A VulnerabilityService backed by a local JSON advisory document.

    The same document can be queried against every suite environment, which
    makes it possible to place one identical vulnerability record in two
    mutually exclusive environments and compare adjudications.
    """

    def __init__(
        self,
        records: tuple[AdvisoryRecord, ...],
        source: Path | str | None = None,
    ) -> None:
        self._records = records
        self.source = Path(source) if source is not None else None

    @classmethod
    def from_file(cls, path: Path | str) -> OfflineAdvisoryService:
        """Load an advisory feed from a JSON file."""
        advisory_path = Path(path)
        try:
            raw = json.loads(advisory_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise AdvisoryLoadError(f"advisory file not found: {advisory_path}") from exc
        except json.JSONDecodeError as exc:
            raise AdvisoryLoadError(
                f"advisory file {advisory_path} is not valid JSON: {exc}"
            ) from exc
        except OSError as exc:
            raise AdvisoryLoadError(f"cannot read advisory file {advisory_path}: {exc}") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("advisories"), list):
            raise AdvisoryLoadError(
                f"advisory file {advisory_path} must contain an 'advisories' list"
            )

        records: list[AdvisoryRecord] = []
        for index, entry in enumerate(raw["advisories"]):
            if not isinstance(entry, dict):
                raise AdvisoryLoadError(f"advisory {index} must be an object")
            advisory_id = str(entry.get("id") or f"advisory-{index}")
            description = str(entry.get("description") or "")
            aliases = tuple(str(alias) for alias in entry.get("aliases", []) or [])
            fix_versions = [
                _parse_version(v, "fix_versions", advisory_id)
                for v in entry.get("fix_versions", []) or []
            ]
            result = VulnerabilityResult(
                id=VulnerabilityID(advisory_id),
                description=description,
                fix_versions=fix_versions,
                aliases=set(aliases),
            )

            affected = entry.get("affected")
            if not isinstance(affected, list) or not affected:
                raise AdvisoryLoadError(
                    f"advisory {advisory_id!r} must declare a non-empty 'affected' list"
                )
            for target in affected:
                if not isinstance(target, dict) or not target.get("name"):
                    raise AdvisoryLoadError(
                        f"advisory {advisory_id!r} has an affected entry without a name"
                    )
                ranges_raw = target.get("ranges")
                if not isinstance(ranges_raw, list) or not ranges_raw:
                    raise AdvisoryLoadError(
                        f"advisory {advisory_id!r} for {target['name']!r} "
                        "must declare a non-empty 'ranges' list"
                    )
                ranges = tuple(_parse_range(rng, advisory_id) for rng in ranges_raw)
                records.append(
                    AdvisoryRecord(
                        canonical_name=canonicalize_name(str(target["name"])),
                        result=result,
                        ranges=ranges,
                    )
                )

        return cls(tuple(records), source=advisory_path)

    def query(self, spec: Dependency) -> tuple[Dependency, list[VulnerabilityResult]]:
        """Return all advisory records affecting the given resolved package."""
        if not isinstance(spec, ResolvedDependency):
            return spec, []

        matches: list[VulnerabilityResult] = []
        seen: set[str] = set()
        for record in self._records:
            if record.canonical_name != spec.canonical_name:
                continue
            if not any(rng.affects(spec.version) for rng in record.ranges):
                continue
            key = record.result.id
            if key in seen:
                continue
            seen.add(key)
            matches.append(record.result)
        return spec, matches
