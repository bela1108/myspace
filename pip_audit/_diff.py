"""
Reconcile two vulnerability observations into an auditable risk ledger.

The reconciler answers a narrow operational question: when the number of
reported risks changes between two observations, which part of the change is
caused by a dependency being added, and which part is caused by new advisory
evidence for a package that was already present?

Every added or removed risk becomes exactly one ledger item. Each item records
the cause, the package version on both sides, the advisory identifiers, the
affected version interval, and references back to the source observations.
Equivalent aliases are matched before totals are compared, so a result moving
from ``GHSA-...`` to a ``CVE-...`` identifier is not counted as a new risk.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


class SnapshotError(ValueError):
    """Raised when an observation cannot be interpreted as an audit snapshot."""


class ReconciliationError(ValueError):
    """Raised when a ledger cannot be reconciled with the observed totals."""


def _id_rank(identifier: str) -> int:
    """Return the display priority for a vulnerability identifier."""

    if identifier.startswith("PYSEC"):
        return 1
    if identifier.startswith("CVE"):
        return 2
    return 3


def _parse_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""

    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _isoformat(value: datetime | None) -> str | None:
    """Render an optional datetime in the compact UTC form used by the ledger."""

    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _version(value: str | None) -> Version | None:
    """Parse a version string, returning ``None`` for absent or invalid versions."""

    if value is None:
        return None
    try:
        return Version(str(value))
    except InvalidVersion:
        return None


@dataclass(frozen=True)
class ServiceStatus:
    """The coverage state of one vulnerability service in an observation."""

    name: str
    ok: bool
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this service status."""

        status: dict[str, Any] = {"status": "ok" if self.ok else "missing"}
        if self.reason is not None:
            status["reason"] = self.reason
        return status


def _parse_service_status(name: str, raw: Any) -> ServiceStatus:
    """Coerce a service-status value into a `ServiceStatus`."""

    if isinstance(raw, bool):
        return ServiceStatus(name=name, ok=raw)
    if raw is None:
        return ServiceStatus(name=name, ok=False, reason="status not reported")
    if isinstance(raw, Mapping):
        reason = raw.get("reason")
        reason_text = str(reason) if reason is not None else None
        if "ok" in raw:
            return ServiceStatus(name=name, ok=bool(raw["ok"]), reason=reason_text)
        if "available" in raw:
            return ServiceStatus(name=name, ok=bool(raw["available"]), reason=reason_text)
        status_text = str(raw.get("status", "missing")).lower()
        return ServiceStatus(
            name=name,
            ok=status_text in {"ok", "available", "healthy", "success", "on", "true"},
            reason=reason_text,
        )
    status_text = str(raw).lower()
    return ServiceStatus(
        name=name,
        ok=status_text in {"ok", "available", "healthy", "success", "on", "true"},
        reason=None if status_text else "status not reported",
    )


def _parse_services(raw: Any) -> dict[str, ServiceStatus]:
    """Parse a service-status mapping or a list of service names."""

    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        return {str(name): _parse_service_status(str(name), value) for name, value in raw.items()}
    if isinstance(raw, (list, tuple, set)):
        return {str(name): ServiceStatus(name=str(name), ok=True) for name in raw}
    raise SnapshotError(f"services must be an object or list, got {type(raw).__name__}")


@dataclass(frozen=True)
class AffectedRange:
    """One affected-version interval, with inclusive start and exclusive end."""

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None

    def contains(self, version: str | None) -> bool | None:
        """Return whether `version` is inside the interval, or ``None`` if unknown."""

        parsed = _version(version)
        if parsed is None:
            return None
        try:
            if self.introduced is not None and parsed < Version(self.introduced):
                return False
            if self.fixed is not None and parsed >= Version(self.fixed):
                return False
            if self.last_affected is not None and parsed > Version(self.last_affected):
                return False
        except InvalidVersion:
            return None
        return True

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this interval."""

        interval: dict[str, Any] = {}
        if self.introduced is not None:
            interval["introduced"] = self.introduced
        if self.fixed is not None:
            interval["fixed"] = self.fixed
        if self.last_affected is not None:
            interval["last_affected"] = self.last_affected
        return interval


def _parse_range(raw: Any) -> AffectedRange | None:
    """Parse one affected-version interval from a mapping."""

    if not isinstance(raw, Mapping):
        return None
    introduced = raw.get("introduced", raw.get("start"))
    fixed = raw.get("fixed", raw.get("end"))
    last_affected = raw.get("last_affected")
    if introduced is None and fixed is None and last_affected is None:
        return None
    return AffectedRange(
        introduced=str(introduced) if introduced is not None else None,
        fixed=str(fixed) if fixed is not None else None,
        last_affected=str(last_affected) if last_affected is not None else None,
    )


def _ranges_from_events(events: Any) -> list[AffectedRange]:
    """Convert an OSV-style event sequence into affected intervals."""

    if not isinstance(events, list):
        return []
    ranges: list[AffectedRange] = []
    introduced: str | None = None
    for event in events:
        if not isinstance(event, Mapping):
            continue
        if "introduced" in event:
            introduced = str(event["introduced"])
        elif "fixed" in event:
            ranges.append(AffectedRange(introduced=introduced, fixed=str(event["fixed"])))
            introduced = None
        elif "last_affected" in event:
            ranges.append(
                AffectedRange(introduced=introduced, last_affected=str(event["last_affected"]))
            )
            introduced = None
    if introduced is not None:
        ranges.append(AffectedRange(introduced=introduced))
    return ranges


def _parse_affected(raw: Any) -> tuple[AffectedRange, ...]:
    """Parse affected ranges from OSV-style or flat advisory metadata."""

    if raw is None:
        return ()
    entries = raw if isinstance(raw, list) else [raw]
    ranges: list[AffectedRange] = []
    for entry in entries:
        if isinstance(entry, Mapping) and "ranges" in entry:
            for range_entry in entry.get("ranges") or []:
                if isinstance(range_entry, Mapping) and "events" in range_entry:
                    ranges.extend(_ranges_from_events(range_entry["events"]))
                else:
                    parsed = _parse_range(range_entry)
                    if parsed is not None:
                        ranges.append(parsed)
            continue
        parsed = _parse_range(entry)
        if parsed is not None:
            ranges.append(parsed)
    unique: list[AffectedRange] = []
    for interval in ranges:
        if interval not in unique:
            unique.append(interval)
    unique.sort(key=lambda item: (_version(item.introduced) or Version("0"), item.fixed or ""))
    return tuple(unique)


@dataclass(frozen=True)
class Advisory:
    """One advisory affecting one package, normalized for alias-aware matching."""

    id: str
    aliases: frozenset[str]
    fix_versions: tuple[str, ...] = ()
    affected: tuple[AffectedRange, ...] = ()
    published: datetime | None = None
    description: str | None = None

    @property
    def ids(self) -> frozenset[str]:
        """Return every identifier by which this advisory can be recognized."""

        return self.aliases | {self.id}

    def same_as(self, other: Advisory) -> bool:
        """Return whether two advisories share at least one identifier or alias."""

        return bool(self.ids & other.ids)

    def contains(self, version: str | None) -> bool | None:
        """Return whether `version` is covered by any affected interval."""

        if version is None or not self.affected:
            return None
        results = [interval.contains(version) for interval in self.affected]
        if any(result is True for result in results):
            return True
        if all(result is False for result in results):
            return False
        return None

    def target_range(self) -> dict[str, Any]:
        """Return the start and end of the first affected-version interval."""

        if not self.affected:
            return {"start": None, "end": None}
        interval = self.affected[0]
        return {
            "start": interval.introduced,
            "end": interval.last_affected or interval.fixed,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this advisory."""

        output: dict[str, Any] = {
            "id": self.id,
            "aliases": sorted(self.aliases),
            "fix_versions": list(self.fix_versions),
            "affected_ranges": [interval.to_dict() for interval in self.affected],
            "target_range": self.target_range(),
            "published": _isoformat(self.published),
        }
        if self.description is not None:
            output["description"] = self.description
        return output


def _merge_advisories(group: Sequence[Advisory]) -> Advisory:
    """Merge advisories known to share at least one identifier."""

    identifiers: set[str] = set()
    fix_versions: set[str] = set()
    affected: list[AffectedRange] = []
    published: datetime | None = None
    description: str | None = None
    for advisory in group:
        identifiers.update(advisory.ids)
        fix_versions.update(advisory.fix_versions)
        for interval in advisory.affected:
            if interval not in affected:
                affected.append(interval)
        if advisory.published is not None:
            if published is None or advisory.published < published:
                published = advisory.published
        if description is None and advisory.description:
            description = advisory.description
    primary = min(identifiers, key=lambda identifier: (_id_rank(identifier), identifier))
    sorted_fix_versions = sorted(fix_versions, key=lambda item: (_version(item) or Version("0"), item))
    affected.sort(key=lambda item: (_version(item.introduced) or Version("0"), item.fixed or ""))
    return Advisory(
        id=primary,
        aliases=frozenset(identifiers - {primary}),
        fix_versions=tuple(sorted_fix_versions),
        affected=tuple(affected),
        published=published,
        description=description,
    )


def _dedupe_advisories(advisories: Sequence[Advisory]) -> tuple[Advisory, ...]:
    """Collapse alias-equivalent advisories within one package."""

    if not advisories:
        return ()
    parents = list(range(len(advisories)))

    def find(index: int) -> int:
        """Return the representative for one advisory index."""

        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(left: int, right: int) -> None:
        """Join two alias-equivalent advisory groups."""

        left_root = find(left)
        right_root = find(right)
        if left_root != right_root:
            parents[right_root] = left_root

    for left in range(len(advisories)):
        for right in range(left):
            if advisories[left].same_as(advisories[right]):
                union(left, right)

    groups: dict[int, list[Advisory]] = {}
    for index, advisory in enumerate(advisories):
        groups.setdefault(find(index), []).append(advisory)
    merged = [_merge_advisories(group) for group in groups.values()]
    merged.sort(key=lambda advisory: (_id_rank(advisory.id), advisory.id))
    return tuple(merged)


def _parse_advisory(raw: Any) -> Advisory:
    """Parse one advisory entry from an observation."""

    if not isinstance(raw, Mapping):
        raise SnapshotError(f"advisory entry must be an object, got {type(raw).__name__}")
    raw_aliases = raw.get("aliases", raw.get("alias", []))
    if isinstance(raw_aliases, str):
        raw_aliases = [raw_aliases]
    aliases = {str(alias) for alias in raw_aliases or []}
    identifier = raw.get("id", raw.get("advisory_id", raw.get("vuln_id")))
    if identifier is None:
        if not aliases:
            raise SnapshotError("advisory entry has no id or aliases")
        identifier = sorted(aliases)[0]
    identifier = str(identifier)
    aliases.discard(identifier)
    raw_fix_versions = raw.get("fix_versions", raw.get("fixed_in", []))
    if isinstance(raw_fix_versions, str):
        raw_fix_versions = [raw_fix_versions]
    affected_raw = raw.get(
        "affected",
        raw.get("affected_ranges", raw.get("ranges", raw.get("target_range", raw.get("affected_range")))),
    )
    description = raw.get("description")
    published = _parse_datetime(raw.get("published", raw.get("published_at")))
    return Advisory(
        id=identifier,
        aliases=frozenset(aliases),
        fix_versions=tuple(str(item) for item in raw_fix_versions or []),
        affected=_parse_affected(affected_raw),
        published=published,
        description=str(description) if description is not None else None,
    )


def _coerce_direct(raw: Mapping[str, Any]) -> bool | None:
    """Infer whether a dependency is direct, transitive, or of unknown depth."""

    direct = raw.get("direct", raw.get("direct_dependency"))
    if isinstance(direct, bool):
        return direct
    kind = raw.get("dependency_type", raw.get("kind", raw.get("type")))
    if isinstance(kind, str):
        normalized = kind.strip().lower()
        if normalized in {"direct", "primary", "top-level", "top_level"}:
            return True
        if normalized in {"transitive", "indirect", "secondary"}:
            return False
    via = raw.get("via", raw.get("path", raw.get("parents")))
    if isinstance(via, (list, tuple)) and via:
        return False
    return None


@dataclass(frozen=True)
class PackageRecord:
    """One dependency and its advisories in a single observation."""

    name: str
    original_name: str
    version: str | None
    direct: bool | None
    advisories: tuple[Advisory, ...]
    via: tuple[str, ...] = ()
    skipped_reason: str | None = None
    services: dict[str, ServiceStatus] = field(default_factory=dict)
    renamed_from: tuple[str, ...] = ()


def _parse_package(raw: Any) -> PackageRecord:
    """Parse one dependency entry from an observation."""

    if not isinstance(raw, Mapping):
        raise SnapshotError(f"dependency entry must be an object, got {type(raw).__name__}")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise SnapshotError("dependency entry is missing a non-empty name")
    version = raw.get("version")
    version_text = str(version) if version is not None else None
    skipped_reason = raw.get("skip_reason", raw.get("skipped_reason"))
    if skipped_reason is None and raw.get("skipped") is True:
        skipped_reason = "dependency was skipped"
    raw_advisories = raw.get("vulns", raw.get("vulnerabilities", raw.get("advisories", [])))
    if not isinstance(raw_advisories, list):
        raise SnapshotError(f"advisories for {name!r} must be a list")
    advisories = tuple(_parse_advisory(entry) for entry in raw_advisories)
    via_raw = raw.get("via", raw.get("path", raw.get("parents", [])))
    if isinstance(via_raw, str):
        via = (via_raw,)
    elif isinstance(via_raw, (list, tuple)):
        via = tuple(str(item) for item in via_raw)
    else:
        via = ()
    renamed_raw = raw.get("renamed_from", raw.get("previous_name", raw.get("old_name", [])))
    if isinstance(renamed_raw, str):
        renamed_from = (renamed_raw,)
    elif isinstance(renamed_raw, (list, tuple)):
        renamed_from = tuple(str(item) for item in renamed_raw)
    else:
        renamed_from = ()
    return PackageRecord(
        name=canonicalize_name(name),
        original_name=name,
        version=version_text,
        direct=_coerce_direct(raw),
        advisories=_dedupe_advisories(advisories),
        via=via,
        skipped_reason=str(skipped_reason) if skipped_reason is not None else None,
        services=_parse_services(raw.get("services")),
        renamed_from=renamed_from,
    )


@dataclass(frozen=True)
class RenameDeclaration:
    """An explicit package-rename statement carried by an observation."""

    before: str
    after: str
    evidence: tuple[str, ...] = ()


def _parse_renames(raw: Any) -> tuple[RenameDeclaration, ...]:
    """Parse explicit package-rename declarations from an observation."""

    if raw is None:
        return ()
    if isinstance(raw, Mapping):
        entries: list[Any] = []
        for before, after in raw.items():
            if isinstance(after, Mapping):
                entries.append({"from": before, **after})
            else:
                entries.append({"from": before, "to": after})
    elif isinstance(raw, list):
        entries = raw
    else:
        raise SnapshotError("renames must be an object or list")
    declarations: list[RenameDeclaration] = []
    for entry in entries:
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            before_raw, after_raw = entry
            evidence_raw = []
        elif isinstance(entry, Mapping):
            before_raw = entry.get("from", entry.get("old", entry.get("before")))
            after_raw = entry.get("to", entry.get("new", entry.get("after")))
            evidence_raw = entry.get("evidence", entry.get("shared_ids", []))
        else:
            continue
        if before_raw is None or after_raw is None:
            continue
        if isinstance(evidence_raw, str):
            evidence = (evidence_raw,)
        elif isinstance(evidence_raw, (list, tuple)):
            evidence = tuple(str(item) for item in evidence_raw)
        else:
            evidence = ()
        declarations.append(
            RenameDeclaration(
                before=canonicalize_name(str(before_raw)),
                after=canonicalize_name(str(after_raw)),
                evidence=evidence,
            )
        )
    return tuple(declarations)


@dataclass(frozen=True)
class Snapshot:
    """A fixed observation of dependencies, advisories, and service coverage."""

    label: str
    observed_at: datetime | None
    services: dict[str, ServiceStatus]
    packages: dict[str, PackageRecord]
    renames: tuple[RenameDeclaration, ...] = ()
    source: str | None = None

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        label: str | None = None,
        source: str | None = None,
    ) -> Snapshot:
        """Build a snapshot from a decoded JSON object.

        The parser accepts `pip-audit --format=json` output directly and also
        accepts optional annotation fields used by the reconciliation ledger:
        `observed_at`, `services`, `missing_services`, `direct`, `via`,
        `renamed_from`, and advisory `affected` or `target_range` intervals.
        """

        if not isinstance(data, Mapping):
            raise SnapshotError("snapshot must be a JSON object")
        raw_dependencies = data.get("dependencies", data.get("packages"))
        if not isinstance(raw_dependencies, list):
            raise SnapshotError("snapshot is missing a dependencies list")
        raw_direct = data.get("direct", data.get("direct_dependencies"))
        direct_names: set[str] | None = None
        if isinstance(raw_direct, (list, tuple, set)):
            direct_names = {canonicalize_name(str(name)) for name in raw_direct}
        observed_at = _parse_datetime(
            data.get(
                "observed_at",
                data.get("generated_at", data.get("timestamp", data.get("date"))),
            )
        )
        services = _parse_services(data.get("services", data.get("service_status")))
        raw_missing = data.get("missing_services", [])
        if isinstance(raw_missing, str):
            raw_missing = [raw_missing]
        if isinstance(raw_missing, (list, tuple, set)):
            for missing_name in raw_missing:
                name = str(missing_name)
                services[name] = ServiceStatus(name=name, ok=False, reason="reported missing")
        packages: dict[str, PackageRecord] = {}
        for raw_package in raw_dependencies:
            package = _parse_package(raw_package)
            previous = packages.get(package.name)
            if previous is None:
                packages[package.name] = package
                continue
            if (
                previous.version is not None
                and package.version is not None
                and previous.version != package.version
            ):
                raise SnapshotError(
                    f"duplicate dependency {package.original_name!r} with conflicting versions "
                    f"{previous.version!r} and {package.version!r}"
                )
            combined = _dedupe_advisories(previous.advisories + package.advisories)
            packages[package.name] = PackageRecord(
                name=package.name,
                original_name=previous.original_name,
                version=previous.version if previous.version is not None else package.version,
                direct=previous.direct if previous.direct is not None else package.direct,
                advisories=combined,
                via=previous.via or package.via,
                skipped_reason=previous.skipped_reason or package.skipped_reason,
                services={**previous.services, **package.services},
                renamed_from=previous.renamed_from or package.renamed_from,
            )
        if direct_names is not None:
            for name, package in packages.items():
                if package.direct is None:
                    packages[name] = replace(package, direct=name in direct_names)
        rename_entries = list(_parse_renames(data.get("renames", data.get("package_renames"))))
        for package in packages.values():
            for before_name in package.renamed_from:
                rename_entries.append(
                    RenameDeclaration(
                        before=canonicalize_name(before_name),
                        after=package.name,
                    )
                )
        raw_label = data.get("id", data.get("label", data.get("name")))
        snapshot_label = label or (str(raw_label) if raw_label is not None else "snapshot")
        return cls(
            label=snapshot_label,
            observed_at=observed_at,
            services=services,
            packages=packages,
            renames=tuple(rename_entries),
            source=source,
        )

    def effective_services(self, package: PackageRecord | None) -> dict[str, ServiceStatus]:
        """Return global service coverage with package-level overrides applied."""

        if package is None or not package.services:
            return self.services
        merged = dict(self.services)
        merged.update(package.services)
        return merged

    def missing_services(self, package: PackageRecord | None = None) -> list[str]:
        """Return the sorted services that did not cover `package`."""

        services = self.effective_services(package)
        return sorted(name for name, status in services.items() if not status.ok)

    def total_advisories(self) -> int:
        """Return the total number of deduplicated package/advisory pairs."""

        return sum(len(package.advisories) for package in self.packages.values())

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this snapshot."""

        return {
            "id": self.label,
            "source": self.source,
            "observed_at": _isoformat(self.observed_at),
            "services": {name: status.to_dict() for name, status in self.services.items()},
            "packages": len(self.packages),
            "advisories": self.total_advisories(),
        }


def load_snapshot(path: str | Path, *, role: str | None = None) -> Snapshot:
    """Load a snapshot from a JSON file, or from standard input when `path` is ``-``."""

    if str(path) == "-":
        try:
            data = json.load(sys.stdin)
        except json.JSONDecodeError as error:
            raise SnapshotError(f"invalid JSON on standard input: {error}") from error
        return Snapshot.from_dict(data, label=role or "stdin", source="<stdin>")
    file_path = Path(path)
    try:
        with file_path.open(encoding="utf-8") as stream:
            data = json.load(stream)
    except OSError as error:
        raise SnapshotError(f"cannot read {file_path}: {error}") from error
    except json.JSONDecodeError as error:
        raise SnapshotError(f"invalid JSON in {file_path}: {error}") from error
    label = None
    if isinstance(data, Mapping):
        label = data.get("id", data.get("label", data.get("name")))
    return Snapshot.from_dict(
        data,
        label=str(label) if label is not None else file_path.stem,
        source=str(file_path),
    )


def _dependency_kind(package: PackageRecord) -> str:
    """Classify a package as direct, transitive, or unknown depth."""

    if package.direct is True:
        return "direct"
    if package.direct is False:
        return "transitive"
    return "unknown"


def _advisory_overlap(before: PackageRecord, after: PackageRecord) -> list[str]:
    """Return the identifiers shared by any advisory on two package records."""

    shared: set[str] = set()
    for before_advisory in before.advisories:
        for after_advisory in after.advisories:
            if before_advisory.same_as(after_advisory):
                shared.update(before_advisory.ids & after_advisory.ids)
    return sorted(shared)


def _advisory_match_count(before: PackageRecord, after: PackageRecord) -> int:
    """Count the advisories on `before` that have an alias match on `after`."""

    return sum(
        1
        for before_advisory in before.advisories
        if any(before_advisory.same_as(after_advisory) for after_advisory in after.advisories)
    )


def _match_advisories(
    before: PackageRecord | None, after: PackageRecord | None
) -> tuple[list[tuple[Advisory, Advisory]], list[Advisory], list[Advisory]]:
    """Match alias-equivalent advisories and return matched, added, and removed results."""

    before_advisories = list(before.advisories) if before is not None else []
    after_advisories = list(after.advisories) if after is not None else []
    used_before: set[int] = set()
    matched: list[tuple[Advisory, Advisory]] = []
    added: list[Advisory] = []
    for after_advisory in after_advisories:
        match_index = next(
            (
                index
                for index, before_advisory in enumerate(before_advisories)
                if index not in used_before and before_advisory.same_as(after_advisory)
            ),
            None,
        )
        if match_index is None:
            added.append(after_advisory)
        else:
            used_before.add(match_index)
            matched.append((before_advisories[match_index], after_advisory))
    removed = [
        advisory for index, advisory in enumerate(before_advisories) if index not in used_before
    ]
    return matched, added, removed


@dataclass(frozen=True)
class _PackagePair:
    """A before/after package pairing, optionally carrying rename evidence."""

    before: PackageRecord | None
    after: PackageRecord | None
    relation: str
    shared_ids: tuple[str, ...] = ()
    declared_evidence: tuple[str, ...] = ()


def _pair_packages(before: Snapshot, after: Snapshot) -> list[_PackagePair]:
    """Pair packages by canonical name, explicit rename, or shared advisories."""

    pairs: list[_PackagePair] = []
    used_before: set[str] = set()
    used_after: set[str] = set()
    for name in sorted(before.packages.keys() & after.packages.keys()):
        pairs.append(
            _PackagePair(before=before.packages[name], after=after.packages[name], relation="same-name")
        )
        used_before.add(name)
        used_after.add(name)

    for declaration in (*before.renames, *after.renames):
        if declaration.before in used_before or declaration.after in used_after:
            continue
        before_package = before.packages.get(declaration.before)
        after_package = after.packages.get(declaration.after)
        if before_package is None or after_package is None:
            continue
        shared = _advisory_overlap(before_package, after_package)
        pairs.append(
            _PackagePair(
                before=before_package,
                after=after_package,
                relation="explicit-rename",
                shared_ids=tuple(shared),
                declared_evidence=declaration.evidence,
            )
        )
        used_before.add(declaration.before)
        used_after.add(declaration.after)

    candidates: list[tuple[int, int, int, str, str, list[str]]] = []
    for before_name, before_package in before.packages.items():
        if before_name in used_before:
            continue
        for after_name, after_package in after.packages.items():
            if after_name in used_after:
                continue
            shared = _advisory_overlap(before_package, after_package)
            if not shared:
                continue
            matches = _advisory_match_count(before_package, after_package)
            same_version = int(
                before_package.version is not None
                and before_package.version == after_package.version
            )
            candidates.append(
                (matches, len(shared), same_version, before_name, after_name, shared)
            )
    candidates.sort(
        key=lambda candidate: (
            -candidate[0],
            -candidate[1],
            -candidate[2],
            candidate[3],
            candidate[4],
        )
    )
    for _, _, _, before_name, after_name, shared in candidates:
        if before_name in used_before or after_name in used_after:
            continue
        pairs.append(
            _PackagePair(
                before=before.packages[before_name],
                after=after.packages[after_name],
                relation="inferred-rename",
                shared_ids=tuple(shared),
            )
        )
        used_before.add(before_name)
        used_after.add(after_name)

    for name in sorted(before.packages.keys() - used_before):
        pairs.append(_PackagePair(before=before.packages[name], after=None, relation="removed"))
    for name in sorted(after.packages.keys() - used_after):
        pairs.append(_PackagePair(before=None, after=after.packages[name], relation="added"))
    return pairs


def _reference(
    snapshot: Snapshot, package: PackageRecord | None, advisory: Advisory | None
) -> dict[str, Any] | None:
    """Build a provenance reference into one source observation."""

    if package is None:
        return None
    return {
        "snapshot": snapshot.label,
        "source": snapshot.source,
        "package": package.name,
        "advisory": advisory.id if advisory is not None else None,
    }


def _base_evidence(
    pair: _PackagePair, snapshot_before: Snapshot, snapshot_after: Snapshot
) -> dict[str, Any]:
    """Build the common evidence block shared by added and removed items."""

    before_package = pair.before
    after_package = pair.after
    package_for_kind = after_package if after_package is not None else before_package
    return {
        "relation": pair.relation,
        "package_present_before": before_package is not None,
        "package_present_after": after_package is not None,
        "before_version": before_package.version if before_package is not None else None,
        "after_version": after_package.version if after_package is not None else None,
        "dependency_kind": _dependency_kind(package_for_kind)
        if package_for_kind is not None
        else "unknown",
        "shared_advisory_ids": list(pair.shared_ids),
        "missing_services_before": snapshot_before.missing_services(before_package)
        if before_package is not None
        else [],
        "missing_services_after": snapshot_after.missing_services(after_package)
        if after_package is not None
        else [],
        "before_skip_reason": before_package.skipped_reason if before_package is not None else None,
        "after_skip_reason": after_package.skipped_reason if after_package is not None else None,
        "observed_before": _isoformat(snapshot_before.observed_at),
        "observed_after": _isoformat(snapshot_after.observed_at),
    }


def _added_cause(
    pair: _PackagePair,
    advisory: Advisory,
    snapshot_before: Snapshot,
    snapshot_after: Snapshot,
) -> tuple[str, str, str, bool | None]:
    """Attribute one added advisory to a cause, group, confidence, and backfill flag."""

    before_package = pair.before
    after_package = pair.after
    if before_package is None or after_package is None:
        return "new_dependency", "dependency", "high", None
    if before_package.skipped_reason is not None:
        return "service_gap", "coverage", "low", None
    range_before = advisory.contains(before_package.version)
    range_after = advisory.contains(after_package.version)
    version_changed = before_package.version != after_package.version
    if range_before is False and range_after is True:
        return "version_change", "version", "high", False
    if advisory.published is not None and snapshot_before.observed_at is not None:
        if advisory.published > snapshot_before.observed_at:
            return "new_advisory", "advisory", "high", False
        if snapshot_before.missing_services(before_package):
            return "service_gap", "coverage", "low", None
        if version_changed and range_before is None:
            return "version_change", "version", "medium", False
        return "new_advisory", "advisory", "high", True
    if snapshot_before.missing_services(before_package):
        return "service_gap", "coverage", "low", None
    if version_changed and range_after is True and range_before is not True:
        return "version_change", "version", "medium", None
    return "new_advisory", "advisory", "medium", None


def _removed_cause(
    pair: _PackagePair, advisory: Advisory, snapshot_after: Snapshot
) -> tuple[str, str, str]:
    """Attribute one removed advisory to a cause, group, and confidence."""

    if pair.after is None:
        return "removed_dependency", "dependency", "high"
    if pair.after.skipped_reason is not None:
        return "service_gap", "coverage", "low"
    range_before = advisory.contains(pair.before.version) if pair.before is not None else None
    range_after = advisory.contains(pair.after.version)
    if range_before is True and range_after is False:
        return "version_change", "version", "high"
    if snapshot_after.missing_services(pair.after):
        return "service_gap", "coverage", "low"
    return "advisory_removed", "advisory", "high"


def _added_origin(cause: str, backfilled: bool | None) -> str:
    """Return the concrete provenance label for one added-risk cause."""

    if cause == "new_advisory":
        if backfilled is True:
            return "advisory-backfill"
        if backfilled is False:
            return "advisory-publication"
        return "advisory-unknown"
    return {
        "new_dependency": "dependency-set",
        "version_change": "dependency-version",
        "service_gap": "coverage-gap",
    }.get(cause, cause)


def _removed_origin(cause: str) -> str:
    """Return the concrete provenance label for one removed-risk cause."""

    return {
        "removed_dependency": "dependency-set",
        "advisory_removed": "advisory-set",
        "version_change": "dependency-version",
        "service_gap": "coverage-gap",
    }.get(cause, cause)


def _added_item(
    pair: _PackagePair,
    advisory: Advisory,
    snapshot_before: Snapshot,
    snapshot_after: Snapshot,
) -> dict[str, Any]:
    """Build one reconciled added-risk ledger item."""

    cause, group, confidence, backfilled = _added_cause(
        pair, advisory, snapshot_before, snapshot_after
    )
    after_package = pair.after
    before_package = pair.before
    assert after_package is not None
    evidence = _base_evidence(pair, snapshot_before, snapshot_after)
    evidence.update(
        {
            "source": "affected-range"
            if cause == "version_change"
            else "new-package"
            if cause == "new_dependency"
            else "advisory-feed"
            if cause == "new_advisory"
            else "coverage-gap",
            "confidence": confidence,
            "advisory_present_before": False,
            "advisory_present_after": True,
            "range_contains_before": advisory.contains(before_package.version)
            if before_package is not None
            else None,
            "range_contains_after": advisory.contains(after_package.version),
            "backfilled": backfilled,
            "published": _isoformat(advisory.published),
        }
    )
    return {
        "change": "added",
        "cause": cause,
        "cause_group": group,
        "origin": _added_origin(cause, backfilled),
        "package": after_package.name,
        "before_package": before_package.name if before_package is not None else None,
        "after_package": after_package.name,
        "dependency_kind": _dependency_kind(after_package),
        "advisory": advisory.to_dict(),
        "evidence": evidence,
        "provenance": {
            "before": _reference(snapshot_before, before_package, None),
            "after": _reference(snapshot_after, after_package, advisory),
        },
    }


def _removed_item(
    pair: _PackagePair,
    advisory: Advisory,
    snapshot_before: Snapshot,
    snapshot_after: Snapshot,
) -> dict[str, Any]:
    """Build one reconciled removed-risk ledger item."""

    cause, group, confidence = _removed_cause(pair, advisory, snapshot_after)
    before_package = pair.before
    after_package = pair.after
    assert before_package is not None
    evidence = _base_evidence(pair, snapshot_before, snapshot_after)
    evidence.update(
        {
            "source": "package-removed"
            if cause == "removed_dependency"
            else "affected-range"
            if cause == "version_change"
            else "coverage-gap"
            if cause == "service_gap"
            else "advisory-feed",
            "confidence": confidence,
            "advisory_present_before": True,
            "advisory_present_after": False,
            "range_contains_before": advisory.contains(before_package.version),
            "range_contains_after": advisory.contains(after_package.version)
            if after_package is not None
            else None,
            "backfilled": None,
            "published": _isoformat(advisory.published),
        }
    )
    return {
        "change": "removed",
        "cause": cause,
        "cause_group": group,
        "origin": _removed_origin(cause),
        "package": before_package.name,
        "before_package": before_package.name,
        "after_package": after_package.name if after_package is not None else None,
        "dependency_kind": _dependency_kind(before_package),
        "advisory": advisory.to_dict(),
        "evidence": evidence,
        "provenance": {
            "before": _reference(snapshot_before, before_package, advisory),
            "after": _reference(snapshot_after, after_package, None),
        },
    }


def _rename_record(pair: _PackagePair, carried: int) -> dict[str, Any]:
    """Build one package-rename evidence record."""

    assert pair.before is not None and pair.after is not None
    source = "explicit-metadata" if pair.relation == "explicit-rename" else "shared-advisory-ids"
    return {
        "from": pair.before.original_name,
        "to": pair.after.original_name,
        "canonical_from": pair.before.name,
        "canonical_to": pair.after.name,
        "evidence": {
            "source": source,
            "confidence": "high" if source == "explicit-metadata" else "medium",
            "shared_ids": list(pair.shared_ids),
            "declared_ids": list(pair.declared_evidence),
            "before_version": pair.before.version,
            "after_version": pair.after.version,
        },
        "carried_advisories": carried,
    }


@dataclass(frozen=True)
class DiffReport:
    """A fully reconciled audit-risk ledger."""

    before: Snapshot
    after: Snapshot
    items: tuple[dict[str, Any], ...]
    renames: tuple[dict[str, Any], ...]
    summary: dict[str, Any]
    checks: dict[str, Any]
    targets: dict[str, Any]
    services: dict[str, Any]
    observation_window: dict[str, Any]
    sources: dict[str, Any]

    @property
    def added_items(self) -> list[dict[str, Any]]:
        """Return the ledger items for newly reported risks."""

        return [item for item in self.items if item["change"] == "added"]

    @property
    def removed_items(self) -> list[dict[str, Any]]:
        """Return the ledger items for risks that disappeared."""

        return [item for item in self.items if item["change"] == "removed"]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of the complete ledger."""

        return {
            "schema_version": 1,
            "sources": self.sources,
            "observation_window": self.observation_window,
            "services": self.services,
            "targets": self.targets,
            "totals": {
                "before": self.before.total_advisories(),
                "after": self.after.total_advisories(),
                "delta": self.after.total_advisories() - self.before.total_advisories(),
            },
            "summary": self.summary,
            "renames": list(self.renames),
            "items": list(self.items),
            "checks": self.checks,
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize the ledger as JSON."""

        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    def to_markdown(self) -> str:
        """Render the ledger as a human-readable Markdown report."""

        lines: list[str] = ["# Audit risk reconciliation", ""]
        window = self.observation_window
        lines.append(f"Observation window: `{window.get('start')}` -> `{window.get('end')}`")
        totals = self.to_dict()["totals"]
        lines.extend(
            [
                "",
                "| Metric | Value |",
                "| --- | ---: |",
                f"| Risks before | {totals['before']} |",
                f"| Risks after | {totals['after']} |",
                f"| Delta | {totals['delta']} |",
                f"| Added ledger items | {len(self.added_items)} |",
                f"| Removed ledger items | {len(self.removed_items)} |",
                f"| Reconciled | {'yes' if self.checks['reconciles'] else 'no'} |",
            ]
        )
        lines.extend(["", "## Attribution", "", "| Group | Added | Removed | Net |", "| --- | ---: | ---: | ---: |"])
        for group, values in self.summary["net_by_group"].items():
            lines.append(
                f"| {group} | {values['added']} | {values['removed']} | {values['net']} |"
            )
        if self.renames:
            lines.extend(
                [
                    "",
                    "## Package renames",
                    "",
                    "| From | To | Evidence | Carried advisories |",
                    "| --- | --- | --- | ---: |",
                ]
            )
            for rename in self.renames:
                evidence = ", ".join(rename["evidence"]["shared_ids"]) or "declared"
                lines.append(
                    f"| {rename['from']} | {rename['to']} | {evidence} | "
                    f"{rename['carried_advisories']} |"
                )
        missing = self.services["missing_before"] + self.services["missing_after"]
        if missing:
            lines.extend(["", "## Missing services", ""])
            lines.append("Before: " + (", ".join(self.services["missing_before"]) or "none"))
            lines.append("After: " + (", ".join(self.services["missing_after"]) or "none"))
        for change, title in (("added", "Added risks"), ("removed", "Removed risks")):
            selected = [item for item in self.items if item["change"] == change]
            if not selected:
                continue
            lines.extend(
                [
                    "",
                    f"## {title}",
                    "",
                    "| Cause | Origin | Package | Kind | Versions | Advisory | Target range | Confidence |",
                    "| --- | --- | --- | --- | --- | --- | --- | --- |",
                ]
            )
            for item in selected:
                target = item["advisory"]["target_range"]
                before_version = item["evidence"]["before_version"] or "(absent)"
                after_version = item["evidence"]["after_version"] or "(absent)"
                versions = f"{before_version} -> {after_version}"
                lines.append(
                    f"| {item['cause']} | {item['origin']} | {item['package']} | "
                    f"{item['dependency_kind']} | {versions} | {item['advisory']['id']} | "
                    f"{target.get('start')} -> {target.get('end')} | "
                    f"{item['evidence']['confidence']} |"
                )
        lines.extend(
            [
                "",
                "## Reconciliation",
                "",
                f"After - before = {self.checks['delta']}; added - removed = "
                f"{self.checks['attributed_delta']}; reconciled: "
                f"**{'yes' if self.checks['reconciles'] else 'no'}**",
                "",
            ]
        )
        return "\n".join(lines)


def _count_packages(snapshot: Snapshot) -> dict[str, int]:
    """Count packages in a snapshot by dependency depth."""

    kinds = Counter(_dependency_kind(package) for package in snapshot.packages.values())
    return {
        "total": len(snapshot.packages),
        "direct": kinds.get("direct", 0),
        "transitive": kinds.get("transitive", 0),
        "unknown": kinds.get("unknown", 0),
        "skipped": sum(1 for package in snapshot.packages.values() if package.skipped_reason),
    }


def diff_snapshots(before: Snapshot, after: Snapshot) -> DiffReport:
    """Reconcile two fixed observations into an auditable risk ledger.

    Each deduplicated advisory on each package is one risk. Advisories are
    matched across observations by their identifier and alias sets, packages
    are matched by canonical name, then by explicit rename metadata, then by
    shared advisory identifiers. Every unmatched after-advisory becomes one
    added item and every unmatched before-advisory becomes one removed item.
    """

    pairs = _pair_packages(before, after)
    items: list[dict[str, Any]] = []
    renames: list[dict[str, Any]] = []
    matched_total = 0
    for pair in pairs:
        matched, added, removed = _match_advisories(pair.before, pair.after)
        matched_total += len(matched)
        if pair.relation in {"explicit-rename", "inferred-rename"}:
            renames.append(_rename_record(pair, len(matched)))
        for advisory in added:
            items.append(_added_item(pair, advisory, before, after))
        for advisory in removed:
            items.append(_removed_item(pair, advisory, before, after))

    items.sort(
        key=lambda item: (
            item["change"] != "added",
            item["cause"],
            item["package"],
            item["advisory"]["id"],
        )
    )
    renames.sort(key=lambda rename: (rename["canonical_from"], rename["canonical_to"]))

    added_items = [item for item in items if item["change"] == "added"]
    removed_items = [item for item in items if item["change"] == "removed"]
    added_by_cause = Counter(item["cause"] for item in added_items)
    removed_by_cause = Counter(item["cause"] for item in removed_items)
    added_by_group = Counter(item["cause_group"] for item in added_items)
    removed_by_group = Counter(item["cause_group"] for item in removed_items)
    groups = ["dependency", "advisory", "version", "coverage"]
    dependency_kinds = Counter(
        item["dependency_kind"] for item in added_items if item["cause"] == "new_dependency"
    )
    advisory_origins = Counter(
        "backfilled"
        if item["evidence"].get("backfilled") is True
        else "new_publication"
        if item["evidence"].get("backfilled") is False
        else "unknown"
        for item in added_items
        if item["cause"] == "new_advisory"
    )
    added_confidence = Counter(item["evidence"]["confidence"] for item in added_items)
    removed_confidence = Counter(item["evidence"]["confidence"] for item in removed_items)
    added_origins = Counter(item["origin"] for item in added_items)
    removed_origins = Counter(item["origin"] for item in removed_items)
    summary = {
        "added": {
            "total": len(added_items),
            "by_cause": dict(sorted(added_by_cause.items())),
            "by_group": dict(sorted(added_by_group.items())),
            "by_origin": dict(sorted(added_origins.items())),
            "dependency_kinds": {
                "direct": dependency_kinds.get("direct", 0),
                "transitive": dependency_kinds.get("transitive", 0),
                "unknown": dependency_kinds.get("unknown", 0),
            },
            "advisory_origins": {
                "new_publication": advisory_origins.get("new_publication", 0),
                "backfilled": advisory_origins.get("backfilled", 0),
                "unknown": advisory_origins.get("unknown", 0),
            },
            "by_confidence": {
                "high": added_confidence.get("high", 0),
                "medium": added_confidence.get("medium", 0),
                "low": added_confidence.get("low", 0),
            },
            "unattributed": added_confidence.get("low", 0),
        },
        "removed": {
            "total": len(removed_items),
            "by_cause": dict(sorted(removed_by_cause.items())),
            "by_group": dict(sorted(removed_by_group.items())),
            "by_origin": dict(sorted(removed_origins.items())),
            "by_confidence": {
                "high": removed_confidence.get("high", 0),
                "medium": removed_confidence.get("medium", 0),
                "low": removed_confidence.get("low", 0),
            },
            "unattributed": removed_confidence.get("low", 0),
        },
        "net_by_group": {
            group: {
                "added": added_by_group.get(group, 0),
                "removed": removed_by_group.get(group, 0),
                "net": added_by_group.get(group, 0) - removed_by_group.get(group, 0),
            }
            for group in groups
        },
    }

    before_total = before.total_advisories()
    after_total = after.total_advisories()
    delta = after_total - before_total
    attributed_delta = len(added_items) - len(removed_items)
    checks = {
        "before_total": before_total,
        "after_total": after_total,
        "delta": delta,
        "added_total": len(added_items),
        "removed_total": len(removed_items),
        "attributed_delta": attributed_delta,
        "matched_total": matched_total,
        "reconciles": delta == attributed_delta
        and matched_total + len(added_items) == after_total
        and matched_total + len(removed_items) == before_total,
    }
    if not checks["reconciles"]:
        raise ReconciliationError(
            "ledger does not reconcile: "
            f"before={before_total}, after={after_total}, "
            f"added={len(added_items)}, removed={len(removed_items)}, "
            f"matched={matched_total}"
        )

    added_packages = sorted(
        pair.after.name for pair in pairs if pair.before is None and pair.after is not None
    )
    removed_packages = sorted(
        pair.before.name for pair in pairs if pair.before is not None and pair.after is None
    )
    common_packages = sum(1 for pair in pairs if pair.relation == "same-name")
    targets = {
        "before": _count_packages(before),
        "after": _count_packages(after),
        "skipped_before": sorted(
            package.name for package in before.packages.values() if package.skipped_reason
        ),
        "skipped_after": sorted(
            package.name for package in after.packages.values() if package.skipped_reason
        ),
        "common_packages": common_packages,
        "added_packages": added_packages,
        "removed_packages": removed_packages,
        "renamed_packages": [
            {"from": rename["canonical_from"], "to": rename["canonical_to"]}
            for rename in renames
        ],
    }
    services = {
        "before": {name: status.to_dict() for name, status in before.services.items()},
        "after": {name: status.to_dict() for name, status in after.services.items()},
        "missing_before": before.missing_services(),
        "missing_after": after.missing_services(),
    }
    ordered = None
    if before.observed_at is not None and after.observed_at is not None:
        ordered = before.observed_at <= after.observed_at
    observation_window = {
        "start": _isoformat(before.observed_at),
        "end": _isoformat(after.observed_at),
        "ordered": ordered,
    }
    sources = {
        "before": {"id": before.label, "source": before.source},
        "after": {"id": after.label, "source": after.source},
    }
    return DiffReport(
        before=before,
        after=after,
        items=tuple(items),
        renames=tuple(renames),
        summary=summary,
        checks=checks,
        targets=targets,
        services=services,
        observation_window=observation_window,
        sources=sources,
    )


def reconcile(
    before: Snapshot | str | Path | Mapping[str, Any],
    after: Snapshot | str | Path | Mapping[str, Any],
) -> DiffReport:
    """Reconcile snapshots supplied as objects, paths, or decoded JSON objects."""

    def coerce(value: Snapshot | str | Path | Mapping[str, Any], role: str) -> Snapshot:
        """Normalize one snapshot input into a `Snapshot`."""

        if isinstance(value, Snapshot):
            return value
        if isinstance(value, Mapping):
            return Snapshot.from_dict(value, label=role)
        return load_snapshot(value, role=role)

    return diff_snapshots(coerce(before, "before"), coerce(after, "after"))


def _parser() -> argparse.ArgumentParser:
    """Build the command-line parser for `pip-audit-diff`."""

    parser = argparse.ArgumentParser(
        prog="pip-audit-diff",
        description="reconcile two pip-audit observations into an auditable risk ledger",
    )
    parser.add_argument("before", type=Path, help="baseline observation JSON, or - for stdin")
    parser.add_argument("after", type=Path, help="later observation JSON, or - for stdin")
    parser.add_argument(
        "-f",
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="output format (default: json)",
    )
    parser.add_argument("-o", "--output", type=Path, help="write the report to this file")
    parser.add_argument("--indent", type=int, default=2, help="JSON indentation (default: 2)")
    parser.add_argument(
        "--fail-on-new",
        action="store_true",
        help="exit with status 1 when the ledger contains newly added risks",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the `pip-audit-diff` command-line interface."""

    args = _parser().parse_args(argv)
    if str(args.before) == "-" and str(args.after) == "-":
        print("pip-audit-diff: error: only one input may be read from stdin", file=sys.stderr)
        return 2
    try:
        before = load_snapshot(args.before, role="before")
        after = load_snapshot(args.after, role="after")
        report = diff_snapshots(before, after)
    except (SnapshotError, ReconciliationError) as error:
        print(f"pip-audit-diff: error: {error}", file=sys.stderr)
        return 2
    output = report.to_json(indent=args.indent) if args.format == "json" else report.to_markdown()
    if args.output is not None:
        try:
            args.output.write_text(output + ("" if output.endswith("\n") else "\n"), encoding="utf-8")
        except OSError as error:
            print(f"pip-audit-diff: error: cannot write {args.output}: {error}", file=sys.stderr)
            return 2
    else:
        print(output)
    if args.fail_on_new and report.added_items:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
