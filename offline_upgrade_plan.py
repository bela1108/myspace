#!/usr/bin/env python3
"""Offline upgrade capacity planning for real TUF metadata.

The planner is intentionally read-only: it never fetches, writes, or rewrites
repository metadata.  It derives a download bill from the signed role graph
(timestamp -> snapshot -> targets -> delegated targets), the length fields in
timestamp/snapshot metadata, and the target length/hash records in targets
metadata.

Two costs are kept separate:

* Metadata verification is *independent per device group*.  A group cannot
  inherit another group's trust decision, even when both download the same
  bytes.  Those bytes are therefore charged once per group.
* Target payload bytes are *shareable*.  Identical content can be preloaded
  once (or downloaded once) and referenced by every group that needs it.  A
  target path reused with different content is deliberately not shareable.

The window is a single offline link with a byte budget and optional transfer
rate.  A subset of groups is infeasible when the total charged bytes exceed the
window budget or an earlier metadata-expiry deadline is missed.  The planner
finds a cardinality-minimal infeasible subset and emits an auditable conflict
testimony for the requested two-group case.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib import parse

from tuf.api.metadata import (
    SPECIFICATION_VERSION,
    DelegatedRole,
    Metadata,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)


CAPACITY_FAILURES = frozenset({"capacity_exceeded", "deadline_missed"})
TESTIMONY_SCHEMA = "tuf-offline-capacity-conflict/v1"


# ---------------------------------------------------------------------------
# Small serialization helpers


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(f"Cannot serialize {type(value)!r}")


def canonical_json(value: Any) -> str:
    """Return a stable UTF-8 JSON representation used by audit digests."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_json_default,
    )


def digest_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return _as_utc(value)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return _as_utc(datetime.fromisoformat(text))


def _role_filename(role: str) -> str:
    return f"{parse.quote(role, '')}.json"


def _role_from_filename(filename: str) -> str:
    return parse.unquote(filename[: -len(".json")])


def _shorter(text: str, limit: int = 240) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# Repository model


@dataclass(frozen=True)
class RoleRecord:
    """One signed role as seen by an offline planner."""

    name: str
    version: int
    expires: datetime
    length: int
    length_source: str
    actual_length: int
    sha256: str
    parents: tuple[str, ...] = ()
    declared_hashes: Mapping[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "expires": self.expires.isoformat(),
            "length": self.length,
            "length_source": self.length_source,
            "actual_length": self.actual_length,
            "sha256": self.sha256,
            "parents": list(self.parents),
            "declared_hashes": dict(self.declared_hashes),
        }


@dataclass(frozen=True)
class TargetRecord:
    """A target declaration from one role."""

    path: str
    role: str
    length: int
    hashes: Mapping[str, str]
    content_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "role": self.role,
            "length": self.length,
            "hashes": dict(self.hashes),
            "content_key": self.content_key,
        }


@dataclass(frozen=True)
class Delegation:
    child: str
    paths: tuple[str, ...] | None
    path_hash_prefixes: tuple[str, ...] | None
    terminating: bool

    def matches(self, target_path: str) -> bool:
        if self.paths is not None:
            import fnmatch

            return any(fnmatch.fnmatch(target_path, pattern) for pattern in self.paths)
        if self.path_hash_prefixes is not None:
            digest = hashlib.sha256(target_path.encode("utf-8")).hexdigest()
            return any(digest.startswith(prefix) for prefix in self.path_hash_prefixes)
        return False


@dataclass(frozen=True)
class TargetResolution:
    target_path: str
    found: bool
    role: str | None = None
    chain: tuple[str, ...] = ()
    target: TargetRecord | None = None
    error: str | None = None


class RepositorySnapshot:
    """Read-only view of a TUF repository metadata directory.

    The view parses the signed metadata and derives the dependency edges that a
    client follows.  It does not need the target payloads themselves: target
    lengths and hashes come from the signed targets metadata.
    """

    def __init__(
        self,
        roles: Mapping[str, RoleRecord],
        targets_by_role: Mapping[str, Mapping[str, TargetRecord]],
        children: Mapping[str, tuple[Delegation, ...]],
        raw_digests: Mapping[str, str],
        source: str,
        snapshot_roles: frozenset[str],
        warnings: tuple[str, ...] = (),
    ) -> None:
        self.roles = dict(roles)
        self.targets_by_role = {
            role: dict(targets) for role, targets in targets_by_role.items()
        }
        self.children = dict(children)
        self.raw_digests = dict(raw_digests)
        self.source = source
        self.snapshot_roles = snapshot_roles
        self.warnings = warnings

    @property
    def root_version(self) -> int:
        return self.roles[Root.type].version

    @classmethod
    def from_directory(cls, directory: str | os.PathLike[str]) -> RepositorySnapshot:
        directory = os.fspath(directory)
        files: dict[str, bytes] = {}
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            if not entry.is_file() or not entry.name.endswith(".json"):
                continue
            with open(entry.path, "rb") as source_file:
                files[entry.name] = source_file.read()
        return cls.from_files(files, source=directory)

    @classmethod
    def from_files(
        cls, files: Mapping[str, bytes], source: str = "<memory>"
    ) -> RepositorySnapshot:
        """Build a view from filename -> signed metadata bytes."""

        parsed: dict[str, Metadata[Any]] = {}
        raw_digests: dict[str, str] = {}
        warnings: list[str] = []

        # Versioned root files are the only versioned files needed for planning:
        # keep the newest published root.
        root_candidates: list[tuple[int, str]] = []
        for filename, data in files.items():
            if filename == "root.json":
                root_candidates.append((10**12, filename))
            else:
                match = re.fullmatch(r"([0-9]+)\.root\.json", filename)
                if match:
                    root_candidates.append((int(match.group(1)), filename))

        if not root_candidates:
            raise ValueError("repository metadata has no root.json")
        root_filename = max(root_candidates)[1]

        role_files: dict[str, str] = {Root.type: root_filename}
        for name in (Timestamp.type, Snapshot.type, Targets.type):
            filename = f"{name}.json"
            if filename in files:
                role_files[name] = filename

        for name in (Timestamp.type, Snapshot.type, Targets.type):
            if name not in role_files:
                raise ValueError(f"repository metadata has no {name}.json")

        # Delegated role files are not versioned in the repository cache.  A
        # numeric prefix followed by a dot is a root-history artifact, not a
        # role name.
        for filename in files:
            if filename in role_files.values():
                continue
            if re.match(r"[0-9]+\.root\.json$", filename):
                continue
            stem = filename[: -len(".json")]
            if re.match(r"[0-9]+\.", stem):
                continue
            role = _role_from_filename(filename)
            role_files[role] = filename

        for role, filename in role_files.items():
            data = files[filename]
            try:
                metadata = Metadata.from_bytes(data)
            except Exception as error:  # noqa: BLE001
                raise ValueError(f"cannot parse {filename}: {error}") from error
            parsed[role] = metadata
            raw_digests[role] = digest_bytes(data)

        role_expiry = {
            role: _as_utc(metadata.signed.expires)
            for role, metadata in parsed.items()
        }
        role_versions = {
            role: metadata.signed.version for role, metadata in parsed.items()
        }
        actual_lengths = {
            role: len(files[role_files[role]]) for role in role_files
        }

        timestamp = parsed[Timestamp.type].signed
        snapshot = parsed[Snapshot.type].signed
        targets_by_role: dict[str, dict[str, TargetRecord]] = {}
        children: dict[str, tuple[Delegation, ...]] = {}
        parents: dict[str, list[str]] = defaultdict(list)

        for role, metadata in parsed.items():
            if not isinstance(metadata.signed, Targets):
                continue
            signed_targets = metadata.signed
            targets_by_role[role] = {
                path: TargetRecord(
                    path=path,
                    role=role,
                    length=target.length,
                    hashes=dict(target.hashes),
                    content_key=_content_key(path, target),
                )
                for path, target in signed_targets.targets.items()
            }
            delegations = signed_targets.delegations
            if delegations is None or delegations.roles is None:
                children[role] = ()
                continue
            role_children: list[Delegation] = []
            for child, delegated_role in delegations.roles.items():
                parents[child].append(role)
                role_children.append(
                    Delegation(
                        child=child,
                        paths=(
                            tuple(delegated_role.paths)
                            if delegated_role.paths is not None
                            else None
                        ),
                        path_hash_prefixes=(
                            tuple(delegated_role.path_hash_prefixes)
                            if delegated_role.path_hash_prefixes is not None
                            else None
                        ),
                        terminating=delegated_role.terminating,
                    )
                )
            children[role] = tuple(role_children)

        parents[Targets.type].append(Root.type)
        parents[Snapshot.type].append(Timestamp.type)
        parents[Timestamp.type].append(Root.type)

        declarations: dict[str, tuple[int | None, Mapping[str, str]]] = {}
        snapshot_entry = timestamp.snapshot_meta
        declarations[Snapshot.type] = (
            snapshot_entry.length,
            dict(snapshot_entry.hashes or {}),
        )
        for filename, meta in snapshot.meta.items():
            if not filename.endswith(".json"):
                continue
            role = _role_from_filename(filename)
            declarations[role] = (meta.length, dict(meta.hashes or {}))

        roles: dict[str, RoleRecord] = {}
        for role, metadata in parsed.items():
            declared_length, declared_hashes = declarations.get(role, (None, {}))
            actual_length = actual_lengths[role]
            if declared_length is not None:
                length = declared_length
                source = (
                    "timestamp.meta.length"
                    if role == Snapshot.type
                    else "snapshot.meta.length"
                )
                if declared_length != actual_length:
                    warnings.append(
                        f"{role}: declared length {declared_length} != "
                        f"file length {actual_length}; using declared bound"
                    )
            else:
                length = actual_length
                source = "actual-file-size"

            roles[role] = RoleRecord(
                name=role,
                version=role_versions[role],
                expires=role_expiry[role],
                length=length,
                length_source=source,
                actual_length=actual_length,
                sha256=raw_digests[role],
                parents=tuple(sorted(set(parents.get(role, [])))),
                declared_hashes=declared_hashes,
            )

        # Snapshot records every top-level and delegated role; a delegated role
        # absent from this map cannot be downloaded safely even if its file is
        # present on disk.
        missing_from_snapshot = [
            role
            for role in roles
            if role not in {Root.type, Timestamp.type, Snapshot.type}
            and f"{role}.json" not in snapshot.meta
        ]
        for role in missing_from_snapshot:
            warnings.append(f"{role}: absent from snapshot.meta")

        return cls(
            roles=roles,
            targets_by_role=targets_by_role,
            children=children,
            raw_digests=raw_digests,
            source=source,
            snapshot_roles=frozenset(
                _role_from_filename(filename)
                for filename in snapshot.meta
                if filename.endswith(".json")
            ),
            warnings=tuple(warnings),
        )

    def role_order(self) -> tuple[str, ...]:
        """Return roles in dependency order (timestamp first)."""

        order: list[str] = [Root.type, Timestamp.type, Snapshot.type]
        seen = set(order)
        pending = [role for role in self.roles if role not in seen]
        while pending:
            progressed = False
            for role in list(pending):
                if role not in self.roles:
                    pending.remove(role)
                    continue
                if all(parent in seen for parent in self.roles[role].parents):
                    order.append(role)
                    seen.add(role)
                    pending.remove(role)
                    progressed = True
            if not progressed:
                # A malformed cycle: keep the remaining roles in deterministic
                # order so the issue can be reported instead of looping forever.
                for role in sorted(pending):
                    order.append(role)
                    seen.add(role)
                break
        return tuple(order)

    def content_key_for_path(self, target_path: str) -> str | None:
        resolution = self.resolve_target(target_path)
        if resolution.target is None:
            return None
        return resolution.target.content_key

    def resolve_target(self, target_path: str) -> TargetResolution:
        """Resolve a target exactly in pre-order DFS delegation order."""

        stack: list[tuple[str, tuple[str, ...]]] = [(Targets.type, (Targets.type,))]
        visited: set[str] = set()

        while stack:
            role, chain = stack.pop()
            if role in visited:
                continue
            visited.add(role)

            target = self.targets_by_role.get(role, {}).get(target_path)
            if target is not None:
                return TargetResolution(
                    target_path=target_path,
                    found=True,
                    role=role,
                    chain=chain,
                    target=target,
                )

            matching: list[Delegation] = []
            for delegation in self.children.get(role, ()):
                if delegation.matches(target_path):
                    matching.append(delegation)

            terminating = any(delegation.terminating for delegation in matching)
            if terminating:
                stack = []
            for delegation in reversed(matching):
                if delegation.child in self.roles:
                    stack.append((delegation.child, (*chain, delegation.child)))

        return TargetResolution(
            target_path=target_path,
            found=False,
            error="target not found in any reachable role",
        )


def _content_key(path: str, target: TargetFile) -> str:
    """Content identity used for safe payload sharing.

    The path is intentionally not part of the key: two paths with identical
    bytes can share one preloaded payload.  A reused path with different bytes
    produces a different key and is never silently shared.
    """

    hashes = sorted(target.hashes.items())
    if hashes:
        algorithm, value = hashes[0]
        return f"{algorithm}:{value}:len:{target.length}"
    return f"path:{path}:len:{target.length}:no-hash"


# ---------------------------------------------------------------------------
# Planning inputs and outputs


@dataclass(frozen=True)
class DeviceGroup:
    """A group of devices that must independently verify its metadata.

    ``verified_versions`` describes metadata already trusted by the group at
    the start of the window.  ``metadata_expiry`` is the point at which that
    verification no longer counts; it is normally earlier than the end of the
    approved window for at least one group.
    """

    name: str
    target_paths: tuple[str, ...]
    window_start: datetime
    window_end: datetime
    verified_versions: Mapping[str, int] = field(default_factory=dict)
    metadata_expiry: datetime | None = None
    approved_roles: tuple[str, ...] | None = None
    note: str | None = None

    @property
    def deadline(self) -> datetime:
        if self.metadata_expiry is None:
            return _as_utc(self.window_end)
        return min(_as_utc(self.window_end), _as_utc(self.metadata_expiry))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "target_paths": list(self.target_paths),
            "window_start": self.window_start.isoformat(),
            "window_end": self.window_end.isoformat(),
            "verified_versions": dict(self.verified_versions),
            "metadata_expiry": (
                self.metadata_expiry.isoformat()
                if self.metadata_expiry is not None
                else None
            ),
            "approved_roles": (
                list(self.approved_roles)
                if self.approved_roles is not None
                else None
            ),
            "note": self.note,
        }


@dataclass(frozen=True)
class MetadataDownload:
    group: str
    role: str
    version: int
    length: int
    length_source: str
    expires: datetime
    sha256: str
    reason: str
    depends_on: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "role": self.role,
            "version": self.version,
            "length": self.length,
            "length_source": self.length_source,
            "expires": self.expires.isoformat(),
            "sha256": self.sha256,
            "reason": self.reason,
            "depends_on": list(self.depends_on),
        }


@dataclass(frozen=True)
class TargetDownload:
    group: str
    path: str
    role: str
    length: int
    hashes: Mapping[str, str]
    content_key: str
    disposition: str
    charged_bytes: int
    shared_with: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "path": self.path,
            "role": self.role,
            "length": self.length,
            "hashes": dict(self.hashes),
            "content_key": self.content_key,
            "disposition": self.disposition,
            "charged_bytes": self.charged_bytes,
            "shared_with": list(self.shared_with),
        }


@dataclass(frozen=True)
class PlanFailure:
    code: str
    detail: str
    group: str | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_capacity_failure(self) -> bool:
        return self.code in CAPACITY_FAILURES

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "group": self.group,
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class GroupPlan:
    group: str
    order: int
    deadline: datetime
    start_time: datetime
    finish_time: datetime
    metadata_bytes: int
    target_bytes: int
    total_bytes: int
    metadata_downloads: tuple[MetadataDownload, ...]
    target_downloads: tuple[TargetDownload, ...]
    failures: tuple[PlanFailure, ...]

    @property
    def feasible(self) -> bool:
        return not self.failures

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "order": self.order,
            "deadline": self.deadline.isoformat(),
            "start_time": self.start_time.isoformat(),
            "finish_time": self.finish_time.isoformat(),
            "metadata_bytes": self.metadata_bytes,
            "target_bytes": self.target_bytes,
            "total_bytes": self.total_bytes,
            "feasible": self.feasible,
            "metadata_downloads": [
                item.to_dict() for item in self.metadata_downloads
            ],
            "target_downloads": [
                item.to_dict() for item in self.target_downloads
            ],
            "failures": [item.to_dict() for item in self.failures],
        }


@dataclass(frozen=True)
class UpgradePlan:
    groups: tuple[str, ...]
    window_start: datetime
    window_end: datetime
    capacity_bytes: int
    bytes_per_second: float
    total_bytes: int
    metadata_bytes: int
    target_bytes: int
    preloaded_bytes_saved: int
    preloaded_groups: tuple[str, ...]
    shared_target_bytes: int
    independent_target_bytes: int
    group_plans: tuple[GroupPlan, ...]
    failures: tuple[PlanFailure, ...]
    repository_digest: str
    preloaded_content_keys: tuple[str, ...]

    @property
    def feasible(self) -> bool:
        return not self.failures

    @property
    def has_capacity_failure(self) -> bool:
        return any(failure.is_capacity_failure for failure in self.failures)

    @property
    def overage_bytes(self) -> int:
        return max(0, self.total_bytes - self.capacity_bytes)

    @property
    def late_seconds(self) -> float:
        latest = 0.0
        for group_plan in self.group_plans:
            late = (group_plan.finish_time - group_plan.deadline).total_seconds()
            latest = max(latest, late)
        return max(0.0, latest)

    def to_dict(self) -> dict[str, Any]:
        return {
            "groups": list(self.groups),
            "window_start": self.window_start.isoformat(),
            "window_end": self.window_end.isoformat(),
            "capacity_bytes": self.capacity_bytes,
            "bytes_per_second": self.bytes_per_second,
            "total_bytes": self.total_bytes,
            "metadata_bytes": self.metadata_bytes,
            "target_bytes": self.target_bytes,
            "preloaded_bytes_saved": self.preloaded_bytes_saved,
            "preloaded_groups": list(self.preloaded_groups),
            "shared_target_bytes": self.shared_target_bytes,
            "independent_target_bytes": self.independent_target_bytes,
            "group_plans": [group_plan.to_dict() for group_plan in self.group_plans],
            "failures": [failure.to_dict() for failure in self.failures],
            "feasible": self.feasible,
            "repository_digest": self.repository_digest,
            "preloaded_content_keys": list(self.preloaded_content_keys),
        }

    def digest(self) -> str:
        return digest_json(self.to_dict())


@dataclass(frozen=True)
class MinimalConflict:
    groups: tuple[str, ...]
    plan: UpgradePlan
    proper_subset_plans: tuple[UpgradePlan, ...]
    minimal: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "groups": list(self.groups),
            "minimal": self.minimal,
            "reason": self.reason,
            "overage_bytes": self.plan.overage_bytes,
            "late_seconds": self.plan.late_seconds,
            "plan": self.plan.to_dict(),
            "proper_subsets": [
                subset.to_dict() for subset in self.proper_subset_plans
            ],
        }


@dataclass
class _Requirement:
    group: DeviceGroup
    metadata: tuple[MetadataDownload, ...]
    targets: tuple[TargetRecord, ...]
    failures: tuple[PlanFailure, ...]
    chain_roles: tuple[str, ...]


def _preloaded_keys(repository: RepositorySnapshot, preloaded: Iterable[str]) -> set[str]:
    keys: set[str] = set()
    for item in preloaded:
        key = repository.content_key_for_path(item)
        if key is not None:
            keys.add(key)
        else:
            # A caller may pass an already derived content key.  Keep it so the
            # planner can still explain that the preload did not match anything.
            keys.add(item)
    return keys


def _local_role_valid(repository: RepositorySnapshot, group: DeviceGroup, role: str) -> bool:
    local_version = group.verified_versions.get(role)
    if local_version is None:
        return False
    if local_version < repository.roles[role].version:
        return False
    if group.metadata_expiry is not None:
        return _as_utc(group.metadata_expiry) > _as_utc(group.window_start)
    return True


def _role_reason(
    repository: RepositorySnapshot, group: DeviceGroup, role: str
) -> str | None:
    if role == Timestamp.type:
        return "timestamp-refresh"
    local_version = group.verified_versions.get(role)
    if local_version is None:
        return "missing-local-copy"
    if local_version < repository.roles[role].version:
        return "newer-repository-version"
    if group.metadata_expiry is not None and _as_utc(group.metadata_expiry) <= _as_utc(
        group.window_start
    ):
        return "local-metadata-expired"
    return None


def _metadata_depth(repository: RepositorySnapshot) -> dict[str, int]:
    depth: dict[str, int] = {Root.type: 0}
    for role in repository.role_order():
        parents = repository.roles[role].parents
        depth[role] = 1 + max((depth.get(parent, 0) for parent in parents), default=0)
    return depth


def _requirement(
    repository: RepositorySnapshot, group: DeviceGroup
) -> _Requirement:
    failures: list[PlanFailure] = []
    resolutions: list[TargetResolution] = []
    for target_path in group.target_paths:
        resolution = repository.resolve_target(target_path)
        resolutions.append(resolution)
        if not resolution.found:
            failures.append(
                PlanFailure(
                    code="missing_target",
                    detail=f"{target_path}: {resolution.error}",
                    group=group.name,
                    evidence={"target_path": target_path},
                )
            )

    if group.approved_roles is not None:
        for resolution in resolutions:
            if resolution.found and resolution.role not in group.approved_roles:
                failures.append(
                    PlanFailure(
                        code="role_not_approved",
                        detail=(
                            f"{resolution.target_path} resolves in "
                            f"{resolution.role}, outside the approved role set"
                        ),
                        group=group.name,
                        evidence={"role": resolution.role},
                    )
                )

    chain_roles: list[str] = []
    for resolution in resolutions:
        for role in resolution.chain:
            if role not in chain_roles:
                chain_roles.append(role)

    if group.metadata_expiry is not None and _as_utc(group.metadata_expiry) <= _as_utc(
        group.window_start
    ):
        failures.append(
            PlanFailure(
                code="local_metadata_expired",
                detail="group's verified metadata is already expired",
                group=group.name,
                evidence={"metadata_expiry": group.metadata_expiry.isoformat()},
            )
        )

    depth = _metadata_depth(repository)
    wanted: set[str] = {Timestamp.type, Snapshot.type, Targets.type, *chain_roles}
    ordered_wanted = sorted(
        wanted,
        key=lambda role: (depth.get(role, 10**6), repository.role_order().index(role)
        if role in repository.role_order()
        else 10**6,
        ),
    )

    metadata_downloads: list[MetadataDownload] = []
    for role in ordered_wanted:
        if role not in repository.roles:
            failures.append(
                PlanFailure(
                    code="missing_role_metadata",
                    detail=f"role {role} is referenced but has no metadata file",
                    group=group.name,
                    evidence={"role": role},
                )
            )
            continue
        reason = _role_reason(repository, group, role)
        if reason is None:
            continue
        record = repository.roles[role]
        if role not in {Root.type, Timestamp.type, Snapshot.type} and (
            role not in repository.snapshot_roles
        ):
            failures.append(
                PlanFailure(
                    code="missing_snapshot_entry",
                    detail=f"{role}.json is absent from snapshot.meta",
                    group=group.name,
                    evidence={"role": role},
                )
            )
            continue
        depends_on = tuple(
            parent
            for parent in record.parents
            if parent in wanted and parent != role
        )
        metadata_downloads.append(
            MetadataDownload(
                group=group.name,
                role=role,
                version=record.version,
                length=record.length,
                length_source=record.length_source,
                expires=record.expires,
                sha256=record.sha256,
                reason=reason,
                depends_on=depends_on,
            )
        )

    target_records: list[TargetRecord] = []
    seen_targets: set[str] = set()
    for resolution in resolutions:
        if resolution.target is None or resolution.target.path in seen_targets:
            continue
        seen_targets.add(resolution.target.path)
        target_records.append(resolution.target)

    return _Requirement(
        group=group,
        metadata=tuple(metadata_downloads),
        targets=tuple(target_records),
        failures=tuple(failures),
        chain_roles=tuple(chain_roles),
    )


# ---------------------------------------------------------------------------
# Capacity planning


def plan_upgrades(
    repository: RepositorySnapshot,
    groups: Sequence[DeviceGroup],
    *,
    capacity_bytes: int,
    bytes_per_second: float = 1_000_000.0,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    preloaded: Iterable[str] = (),
) -> UpgradePlan:
    """Build one capacity plan for a set of device groups.

    Metadata bytes are always additive per group.  Target bytes are charged
    once for the first group in earliest-deadline order that needs the content;
    later groups reference the same payload.  ``preloaded`` accepts target paths
    or content keys and removes those bytes from the window entirely.
    """

    if capacity_bytes < 0:
        raise ValueError("capacity_bytes must be non-negative")
    if bytes_per_second <= 0:
        raise ValueError("bytes_per_second must be positive")

    group_names = [group.name for group in groups]
    if len(group_names) != len(set(group_names)):
        raise ValueError("group names must be unique")

    if window_start is not None or window_end is not None:
        default_start = min(group.window_start for group in groups)
        default_end = max(group.window_end for group in groups)
        start = _as_utc(window_start) if window_start is not None else default_start
        end = _as_utc(window_end) if window_end is not None else default_end
        groups = tuple(
            replace(
                group,
                window_start=start,
                window_end=end,
                metadata_expiry=(
                    min(group.metadata_expiry, end)
                    if group.metadata_expiry is not None
                    else None
                ),
            )
            for group in groups
        )

    if not groups:
        start = _as_utc(window_start) if window_start is not None else datetime.now(UTC)
        end = _as_utc(window_end) if window_end is not None else start
        return UpgradePlan(
            groups=(),
            window_start=start,
            window_end=end,
            capacity_bytes=capacity_bytes,
            bytes_per_second=float(bytes_per_second),
            total_bytes=0,
            metadata_bytes=0,
            target_bytes=0,
            preloaded_bytes_saved=0,
            preloaded_groups=(),
            shared_target_bytes=0,
            independent_target_bytes=0,
            group_plans=(),
            failures=(),
            repository_digest=digest_json(repository.raw_digests),
            preloaded_content_keys=(),
        )

    preloaded_keys = _preloaded_keys(repository, preloaded)
    requirements = tuple(_requirement(repository, group) for group in groups)
    ordered = tuple(
        sorted(requirements, key=lambda item: (item.group.deadline, item.group.name))
    )
    group_order = tuple(item.group.name for item in ordered)
    window_begin = min(item.group.window_start for item in ordered)
    window_finish = max(item.group.window_end for item in ordered)

    key_groups: dict[str, set[str]] = defaultdict(set)
    key_lengths: dict[str, int] = {}
    for requirement in ordered:
        for target in requirement.targets:
            key_groups[target.content_key].add(requirement.group.name)
            key_lengths[target.content_key] = max(
                key_lengths.get(target.content_key, 0), target.length
            )

    # Earliest-deadline-first attribution determines which group pays for a
    # shared payload.  The payload is still available to every later group.
    first_group_for_key: dict[str, str] = {}
    for requirement in ordered:
        for target in requirement.targets:
            first_group_for_key.setdefault(target.content_key, requirement.group.name)

    group_target_bytes: dict[str, int] = {}
    group_target_downloads: dict[str, list[TargetDownload]] = {}
    for requirement in ordered:
        downloads: list[TargetDownload] = []
        charged = 0
        group_name = requirement.group.name
        for target in requirement.targets:
            groups_needing = tuple(sorted(key_groups[target.content_key]))
            if target.content_key in preloaded_keys:
                disposition = "preloaded"
                charged_bytes = 0
            elif first_group_for_key[target.content_key] == group_name:
                disposition = (
                    "shared" if len(groups_needing) > 1 else "independent"
                )
                charged_bytes = target.length
            else:
                disposition = "shared-reference"
                charged_bytes = 0
            charged += charged_bytes
            downloads.append(
                TargetDownload(
                    group=group_name,
                    path=target.path,
                    role=target.role,
                    length=target.length,
                    hashes=target.hashes,
                    content_key=target.content_key,
                    disposition=disposition,
                    charged_bytes=charged_bytes,
                    shared_with=groups_needing,
                )
            )
        group_target_bytes[group_name] = charged
        group_target_downloads[group_name] = downloads

    group_metadata_bytes = {
        requirement.group.name: sum(
            download.length for download in requirement.metadata
        )
        for requirement in ordered
    }
    group_costs = {
        requirement.group.name: group_metadata_bytes[requirement.group.name]
        + group_target_bytes[requirement.group.name]
        for requirement in ordered
    }
    total_bytes = sum(group_costs.values())
    metadata_bytes = sum(group_metadata_bytes.values())
    target_bytes = sum(group_target_bytes.values())

    failures: list[PlanFailure] = []
    for requirement in ordered:
        failures.extend(requirement.failures)
    if total_bytes > capacity_bytes:
        failures.append(
            PlanFailure(
                code="capacity_exceeded",
                detail=(
                    f"required {total_bytes} bytes exceeds capacity "
                    f"{capacity_bytes} bytes by {total_bytes - capacity_bytes}"
                ),
                evidence={
                    "required_bytes": total_bytes,
                    "capacity_bytes": capacity_bytes,
                    "overage_bytes": total_bytes - capacity_bytes,
                },
            )
        )

    cumulative = 0
    group_plans: list[GroupPlan] = []
    for index, requirement in enumerate(ordered):
        group = requirement.group
        start_time = window_begin + timedelta(
            seconds=cumulative / bytes_per_second
        )
        cumulative += group_costs[group.name]
        finish_time = window_begin + timedelta(
            seconds=cumulative / bytes_per_second
        )
        group_failures = list(requirement.failures)
        if finish_time > group.deadline:
            late = (finish_time - group.deadline).total_seconds()
            group_failures.append(
                PlanFailure(
                    code="deadline_missed",
                    detail=(
                        f"finish {finish_time.isoformat()} is {late:.3f}s after "
                        f"approved deadline {group.deadline.isoformat()}"
                    ),
                    group=group.name,
                    evidence={
                        "finish": finish_time.isoformat(),
                        "deadline": group.deadline.isoformat(),
                        "late_seconds": late,
                    },
                )
            )

        for download in requirement.metadata:
            if download.expires <= finish_time:
                group_failures.append(
                    PlanFailure(
                        code="repository_metadata_expired",
                        detail=(
                            f"{download.role} v{download.version} expires at "
                            f"{download.expires.isoformat()} before download "
                            f"finishes at {finish_time.isoformat()}"
                        ),
                        group=group.name,
                        evidence={
                            "role": download.role,
                            "expires": download.expires.isoformat(),
                        },
                    )
                )

        group_plans.append(
            GroupPlan(
                group=group.name,
                order=index,
                deadline=group.deadline,
                start_time=start_time,
                finish_time=finish_time,
                metadata_bytes=group_metadata_bytes[group.name],
                target_bytes=group_target_bytes[group.name],
                total_bytes=group_costs[group.name],
                metadata_downloads=requirement.metadata,
                target_downloads=tuple(group_target_downloads[group.name]),
                failures=tuple(group_failures),
            )
        )

    preloaded_used = preloaded_keys & set(key_lengths)
    preloaded_bytes_saved = sum(key_lengths[key] for key in preloaded_used)
    shared_target_bytes = sum(
        item.charged_bytes
        for plan in group_plans
        for item in plan.target_downloads
        if item.disposition == "shared"
    )
    independent_target_bytes = sum(
        item.charged_bytes
        for plan in group_plans
        for item in plan.target_downloads
        if item.disposition == "independent"
    )
    preloaded_groups = tuple(
        sorted(
            {
                item.group
                for plan in group_plans
                for item in plan.target_downloads
                if item.disposition == "preloaded"
            }
        )
    )

    return UpgradePlan(
        groups=group_order,
        window_start=window_begin,
        window_end=window_finish,
        capacity_bytes=capacity_bytes,
        bytes_per_second=float(bytes_per_second),
        total_bytes=total_bytes,
        metadata_bytes=metadata_bytes,
        target_bytes=target_bytes,
        preloaded_bytes_saved=preloaded_bytes_saved,
        preloaded_groups=preloaded_groups,
        shared_target_bytes=shared_target_bytes,
        independent_target_bytes=independent_target_bytes,
        group_plans=tuple(group_plans),
        failures=tuple(failures),
        repository_digest=digest_json(repository.raw_digests),
        preloaded_content_keys=tuple(sorted(preloaded_used)),
    )


def find_minimal_infeasible(
    repository: RepositorySnapshot,
    groups: Sequence[DeviceGroup],
    *,
    capacity_bytes: int,
    bytes_per_second: float = 1_000_000.0,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    preloaded: Iterable[str] = (),
) -> MinimalConflict | None:
    """Find the smallest group combination that cannot fit the window.

    Only byte-budget and deadline failures count here: a missing target is a
    missing-evidence problem, not a capacity conflict.  Because subsets are
    examined by ascending cardinality, the first capacity failure is cardinality
    minimal; proper subsets are reconstructed as explicit audit evidence.
    """

    preloaded_set = tuple(preloaded)
    if len({group.name for group in groups}) != len(groups):
        raise ValueError("group names must be unique")

    def plan_for(selection: Sequence[DeviceGroup]) -> UpgradePlan:
        return plan_upgrades(
            repository,
            selection,
            capacity_bytes=capacity_bytes,
            bytes_per_second=bytes_per_second,
            window_start=window_start,
            window_end=window_end,
            preloaded=preloaded_set,
        )

    sorted_groups = sorted(groups, key=lambda item: item.name)
    for size in range(1, len(sorted_groups) + 1):
        candidates: list[tuple[UpgradePlan, tuple[DeviceGroup, ...]]] = []
        for selection in itertools.combinations(sorted_groups, size):
            plan = plan_for(selection)
            if plan.has_capacity_failure:
                candidates.append((plan, selection))
        if not candidates:
            continue

        # Prefer the witness with the largest, clearest arithmetic gap.  This
        # keeps the report stable while still exposing the tightest deadline
        # case when byte overage is equal.
        plan, selection = max(
            candidates,
            key=lambda item: (
                item[0].overage_bytes,
                item[0].late_seconds,
                tuple(group.name for group in item[1]),
            ),
        )
        proper: list[UpgradePlan] = []
        if size > 1:
            for group in selection:
                remainder = tuple(item for item in selection if item is not group)
                proper.append(plan_for(remainder))
        minimal = all(not sub.has_capacity_failure for sub in proper)
        reason_parts: list[str] = []
        if plan.overage_bytes:
            reason_parts.append(
                f"byte budget exceeded by {plan.overage_bytes} bytes"
            )
        if plan.late_seconds:
            reason_parts.append(
                f"earliest deadline missed by {plan.late_seconds:.3f} seconds"
            )
        return MinimalConflict(
            groups=tuple(group.name for group in selection),
            plan=plan,
            proper_subset_plans=tuple(proper),
            minimal=minimal,
            reason="; ".join(reason_parts) or "capacity conflict",
        )
    return None


def find_two_group_conflict(
    repository: RepositorySnapshot,
    first: DeviceGroup,
    second: DeviceGroup,
    *,
    capacity_bytes: int,
    bytes_per_second: float = 1_000_000.0,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    preloaded: Iterable[str] = (),
) -> MinimalConflict | None:
    """Return the pair conflict only when each group is feasible on its own."""

    preloaded_set = tuple(preloaded)
    first_plan = plan_upgrades(
        repository,
        [first],
        capacity_bytes=capacity_bytes,
        bytes_per_second=bytes_per_second,
        window_start=window_start,
        window_end=window_end,
        preloaded=preloaded_set,
    )
    second_plan = plan_upgrades(
        repository,
        [second],
        capacity_bytes=capacity_bytes,
        bytes_per_second=bytes_per_second,
        window_start=window_start,
        window_end=window_end,
        preloaded=preloaded_set,
    )
    if not first_plan.feasible or not second_plan.feasible:
        return None

    joint = plan_upgrades(
        repository,
        [first, second],
        capacity_bytes=capacity_bytes,
        bytes_per_second=bytes_per_second,
        window_start=window_start,
        window_end=window_end,
        preloaded=preloaded_set,
    )
    if not joint.has_capacity_failure:
        return None

    reason_parts: list[str] = []
    if joint.overage_bytes:
        reason_parts.append(f"byte budget exceeded by {joint.overage_bytes} bytes")
    if joint.late_seconds:
        reason_parts.append(
            f"earliest deadline missed by {joint.late_seconds:.3f} seconds"
        )
    return MinimalConflict(
        groups=tuple(sorted((first.name, second.name))),
        plan=joint,
        proper_subset_plans=(first_plan, second_plan),
        minimal=True,
        reason="; ".join(reason_parts) or "capacity conflict",
    )


# ---------------------------------------------------------------------------
# Auditable conflict testimony


def build_conflict_testimony(
    repository: RepositorySnapshot,
    groups: Sequence[DeviceGroup],
    conflict: MinimalConflict,
    *,
    reference_time: datetime | None = None,
) -> dict[str, Any]:
    """Build a reproducible JSON testimony for a minimal capacity conflict.

    The testimony contains two individually valid claims and one jointly
    invalid claim.  Every plan is embedded verbatim and hashed with canonical
    JSON; the repository role bytes are hashed as well.  Nothing in the report
    depends on wall-clock time except ``generated_at`` (pass ``reference_time``
    for a deterministic fixture).
    """

    if not conflict.minimal:
        raise ValueError("conflict testimony requires a minimal witness")
    if len(conflict.groups) != 2:
        raise ValueError("conflict testimony currently expects two groups")

    by_name = {group.name: group for group in groups}
    missing = [name for name in conflict.groups if name not in by_name]
    if missing:
        raise ValueError(f"groups not supplied: {', '.join(missing)}")

    plan_options = {
        "capacity_bytes": conflict.plan.capacity_bytes,
        "bytes_per_second": conflict.plan.bytes_per_second,
        "window_start": conflict.plan.window_start,
        "window_end": conflict.plan.window_end,
        "preloaded": conflict.plan.preloaded_content_keys,
    }
    standalone: list[dict[str, Any]] = []
    for name in conflict.groups:
        plan = plan_upgrades(repository, [by_name[name]], **plan_options)
        standalone.append(
            {
                "group": name,
                "feasible": plan.feasible,
                "statement": (
                    f"{name} alone can complete: {plan.total_bytes} bytes <= "
                    f"{plan.capacity_bytes} bytes and "
                    f"{_latest_finish(plan)} <= deadline"
                ),
                "plan_digest": plan.digest(),
                "plan": plan.to_dict(),
            }
        )

    joint = conflict.plan
    failure_codes = sorted(
        failure.code for failure in joint.failures if failure.is_capacity_failure
    )
    kind = "byte_budget"
    if "deadline_missed" in failure_codes and "capacity_exceeded" in failure_codes:
        kind = "byte_budget+deadline"
    elif "deadline_missed" in failure_codes:
        kind = "deadline"

    equations: list[str] = []
    for failure in joint.failures:
        if failure.code == "capacity_exceeded":
            equations.append(
                f"required={joint.total_bytes} > capacity={joint.capacity_bytes} "
                f"(overage={joint.overage_bytes})"
            )
        elif failure.code == "deadline_missed":
            equations.append(
                f"{failure.group}: {failure.evidence.get('finish')} > "
                f"{failure.evidence.get('deadline')} "
                f"(late={failure.evidence.get('late_seconds')}s)"
            )

    proper_subsets = [
        {
            "groups": list(plan.groups),
            "feasible": plan.feasible,
            "bytes": plan.total_bytes,
            "digest": plan.digest(),
            "plan": plan.to_dict(),
        }
        for plan in conflict.proper_subset_plans
    ]

    role_report = {
        role: repository.roles[role].to_dict() for role in repository.role_order()
    }
    target_report = {
        role: {path: target.to_dict() for path, target in targets.items()}
        for role, targets in repository.targets_by_role.items()
    }
    body: dict[str, Any] = {
        "schema": TESTIMONY_SCHEMA,
        "generated_at": _as_utc(reference_time or datetime.now(UTC)).isoformat(),
        "window": {
            "start": joint.window_start.isoformat(),
            "end": joint.window_end.isoformat(),
            "capacity_bytes": joint.capacity_bytes,
            "bytes_per_second": joint.bytes_per_second,
        },
        "repository": {
            "source": repository.source,
            "root_version": repository.root_version,
            "repository_digest": joint.repository_digest,
            "role_digests": dict(repository.raw_digests),
            "roles": role_report,
            "targets": target_report,
            "warnings": list(repository.warnings),
        },
        "standalone_claims": standalone,
        "joint_claim": {
            "groups": list(conflict.groups),
            "feasible": joint.feasible,
            "conclusion": "cannot complete within the approved window",
            "failure_codes": failure_codes,
            "reason": conflict.reason,
            "plan_digest": joint.digest(),
            "plan": joint.to_dict(),
        },
        "minimality": {
            "groups": list(conflict.groups),
            "minimal": conflict.minimal,
            "proper_subsets": proper_subsets,
            "proof": (
                "every proper subset is feasible while the selected set is "
                "infeasible, so no smaller combination reproduces the conflict"
            ),
        },
        "conflict": {
            "kind": kind,
            "equations": equations,
            "shared_vs_independent_ledger": {
                "metadata_bytes_per_group": {
                    group_plan.group: group_plan.metadata_bytes
                    for group_plan in joint.group_plans
                },
                "shared_target_bytes": joint.shared_target_bytes,
                "independent_target_bytes": joint.independent_target_bytes,
                "preloaded_bytes_saved": joint.preloaded_bytes_saved,
                "preloaded_groups": list(joint.preloaded_groups),
                "preloaded_content_keys": list(joint.preloaded_content_keys),
            },
        },
    }
    body["audit"] = {
        "algorithm": "sha256(canonical-json)",
        "digest": digest_json(body),
        "role_digests": dict(repository.raw_digests),
    }
    return body


def _latest_finish(plan: UpgradePlan) -> str:
    if not plan.group_plans:
        return plan.window_start.isoformat()
    return max(group.finish_time for group in plan.group_plans).isoformat()


def verify_conflict_testimony(testimony: Mapping[str, Any]) -> bool:
    """Recompute the testimony digest and re-check its logical claims."""

    try:
        audit = testimony["audit"]
        body = {key: value for key, value in testimony.items() if key != "audit"}
        if audit["algorithm"] != "sha256(canonical-json)":
            return False
        if audit["digest"] != digest_json(body):
            return False
        claims = testimony["standalone_claims"]
        if not claims or not all(claim["feasible"] for claim in claims):
            return False
        if testimony["joint_claim"]["feasible"]:
            return False
        if not testimony["minimality"]["minimal"]:
            return False
        if not testimony["joint_claim"]["failure_codes"]:
            return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def render_conflict_testimony(testimony: Mapping[str, Any]) -> str:
    """Render the JSON testimony as a compact Markdown audit note."""

    window = testimony["window"]
    joint = testimony["joint_claim"]
    ledger = testimony["conflict"]["shared_vs_independent_ledger"]
    lines = [
        "# Offline upgrade capacity conflict testimony",
        "",
        f"- Repository: `{testimony['repository']['source']}`",
        f"- Window: `{window['start']}` .. `{window['end']}`",
        f"- Byte budget: **{window['capacity_bytes']} bytes**",
        f"- Link rate: **{window['bytes_per_second']} bytes/s**",
        "",
        "## Individual claims (each valid alone)",
        "",
        "| Group | Bytes | Latest finish | Statement |",
        "|---|---:|---|---|",
    ]
    for claim in testimony["standalone_claims"]:
        plan = claim["plan"]
        latest = max(
            (group["finish_time"] for group in plan["group_plans"]),
            default=plan["window_start"],
        )
        lines.append(
            f"| {claim['group']} | {plan['total_bytes']} | {latest} | "
            f"{claim['statement']} |"
        )
    lines.extend(
        [
            "",
            "## Joint claim",
            "",
            f"- Groups: {', '.join(joint['groups'])}",
            f"- Result: **{joint['conclusion']}**",
            f"- Failure codes: {', '.join(joint['failure_codes'])}",
        ]
    )
    for equation in testimony["conflict"]["equations"]:
        lines.append(f"- `{equation}`")
    lines.extend(
        [
            "",
            "## Shared / independent ledger",
            "",
            "| Item | Bytes |",
            "|---|---:|",
            f"| Metadata verified per group | {ledger['metadata_bytes_per_group']} |",
            f"| Shared target payloads | {ledger['shared_target_bytes']} |",
            f"| Independent target payloads | {ledger['independent_target_bytes']} |",
            f"| Preloaded payload bytes saved | {ledger['preloaded_bytes_saved']} |",
            "",
            "## Minimality",
            "",
            testimony["minimality"]["proof"],
            "",
        ]
    )
    for subset in testimony["minimality"]["proper_subsets"]:
        lines.append(
            f"- subset {', '.join(subset['groups'])}: feasible="
            f"{subset['feasible']}, bytes={subset['bytes']}, "
            f"digest=`{subset['digest'][:16]}...`"
        )
    lines.extend(
        [
            "",
            "## Audit",
            "",
            f"- Algorithm: `{testimony['audit']['algorithm']}`",
            f"- Digest: `{testimony['audit']['digest']}`",
            "- Verify with `verify_conflict_testimony()` or the `verify` CLI.",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Demo repository and CLI


def build_demo_repository(
    directory: str | os.PathLike[str], now: datetime | None = None
) -> tuple[RepositorySnapshot, datetime]:
    """Create a signed mini TUF repository with two differently-expiring groups."""

    from tests.repository_simulator import RepositorySimulator

    now = _as_utc(now or datetime.now(UTC)).replace(microsecond=0)
    spec_version = ".".join(SPECIFICATION_VERSION)
    simulator = RepositorySimulator()
    simulator.safe_expiry = now + timedelta(days=2)

    role_a = Targets(
        1, spec_version, now + timedelta(minutes=25), {}, None
    )
    role_b = Targets(
        1, spec_version, now + timedelta(minutes=55), {}, None
    )
    simulator.add_delegation(
        Targets.type,
        DelegatedRole(
            "group-a",
            [],
            1,
            False,
            ["group-a/*", "shared/*"],
            None,
        ),
        role_a,
    )
    simulator.add_delegation(
        Targets.type,
        DelegatedRole(
            "group-b",
            [],
            1,
            False,
            ["group-b/*", "shared/*"],
            None,
        ),
        role_b,
    )

    firmware = b"F" * 4096
    simulator.add_target("group-a", firmware, "shared/firmware.img")
    simulator.add_target("group-b", firmware, "shared/firmware.img")
    simulator.add_target("group-a", b"A" * 1024, "group-a/config.bin")
    simulator.add_target("group-b", b"B" * 2048, "group-b/config.bin")

    simulator.compute_metafile_hashes_length = True
    simulator.update_snapshot()
    simulator.dump_dir = os.fspath(directory)
    simulator.write()
    repository = RepositorySnapshot.from_directory(os.path.join(directory, "1"))
    return repository, now


def _demo_groups(repository: RepositorySnapshot, now: datetime) -> tuple[DeviceGroup, DeviceGroup]:
    del repository
    group_a = DeviceGroup(
        name="group-a",
        target_paths=("shared/firmware.img", "group-a/config.bin"),
        window_start=now,
        window_end=now + timedelta(minutes=60),
        metadata_expiry=now + timedelta(minutes=25),
        note="fleet verified metadata expires first",
    )
    group_b = DeviceGroup(
        name="group-b",
        target_paths=("shared/firmware.img", "group-b/config.bin"),
        window_start=now,
        window_end=now + timedelta(minutes=60),
        metadata_expiry=now + timedelta(minutes=55),
        note="fleet verification remains usable longer",
    )
    return group_a, group_b


def run_demo(
    *,
    out_path: str | os.PathLike[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run the signed mini-repository demonstration."""

    now = _as_utc(now or datetime.now(UTC)).replace(microsecond=0)
    with tempfile.TemporaryDirectory() as temp_dir:
        repository, demo_now = build_demo_repository(temp_dir, now)
        group_a, group_b = _demo_groups(repository, demo_now)
        shared_key = repository.content_key_for_path("shared/firmware.img")
        if shared_key is None:
            raise RuntimeError("demo repository has no shared firmware target")

        huge = 10**12
        solo_a = plan_upgrades(
            repository, [group_a], capacity_bytes=huge, bytes_per_second=500
        )
        solo_b = plan_upgrades(
            repository, [group_b], capacity_bytes=huge, bytes_per_second=500
        )
        pair_without_preload = plan_upgrades(
            repository,
            [group_a, group_b],
            capacity_bytes=huge,
            bytes_per_second=500,
        )
        pair_with_preload = plan_upgrades(
            repository,
            [group_a, group_b],
            capacity_bytes=huge,
            bytes_per_second=500,
            preloaded=[shared_key],
        )

        capacity = max(
            solo_a.total_bytes,
            solo_b.total_bytes,
            pair_with_preload.total_bytes,
        )
        if capacity >= pair_without_preload.total_bytes:
            raise RuntimeError(
                "demo arithmetic cannot make both solo plans feasible while "
                "the shared-window plan is infeasible"
            )

        conflict = find_two_group_conflict(
            repository,
            group_a,
            group_b,
            capacity_bytes=capacity,
            bytes_per_second=500,
        )
        if conflict is None:
            raise RuntimeError("expected a two-group capacity conflict")

        preloaded_joint = plan_upgrades(
            repository,
            [group_a, group_b],
            capacity_bytes=capacity,
            bytes_per_second=500,
            preloaded=[shared_key],
        )
        testimony = build_conflict_testimony(
            repository, [group_a, group_b], conflict, reference_time=now
        )
        if not verify_conflict_testimony(testimony):
            raise RuntimeError("generated testimony does not self-verify")

        result = {
            "repository": {
                "source": repository.source,
                "root_version": repository.root_version,
                "role_digests": repository.raw_digests,
                "warnings": list(repository.warnings),
            },
            "capacity_bytes": capacity,
            "solo_a_bytes": solo_a.total_bytes,
            "solo_b_bytes": solo_b.total_bytes,
            "joint_without_preload_bytes": pair_without_preload.total_bytes,
            "joint_with_preload_bytes": pair_with_preload.total_bytes,
            "preloaded_joint_feasible": preloaded_joint.feasible,
            "conflict": conflict.to_dict(),
            "testimony": testimony,
        }

        if out_path is not None:
            output = Path(out_path)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(
                json.dumps(testimony, indent=2, ensure_ascii=False, default=_json_default)
                + "\n",
                encoding="utf-8",
            )
        return result


def _print_demo(result: Mapping[str, Any]) -> None:
    print("Signed mini-repository demo")
    print(f"  capacity: {result['capacity_bytes']} bytes")
    print(f"  group-a alone: {result['solo_a_bytes']} bytes (feasible)")
    print(f"  group-b alone: {result['solo_b_bytes']} bytes (feasible)")
    print(
        "  together without preload: "
        f"{result['joint_without_preload_bytes']} bytes (infeasible)"
    )
    print(
        "  together with shared preload: "
        f"{result['joint_with_preload_bytes']} bytes "
        f"(feasible={result['preloaded_joint_feasible']})"
    )
    print(f"  minimal conflict: {', '.join(result['conflict']['groups'])}")
    print(render_conflict_testimony(result["testimony"]))


def _load_scenario(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as scenario_file:
        value = json.load(scenario_file)
    if not isinstance(value, dict):
        raise ValueError("scenario must be a JSON object")
    return value


def _groups_from_scenario(scenario: Mapping[str, Any]) -> list[DeviceGroup]:
    start = _parse_time(scenario.get("window_start", datetime.now(UTC)))
    end = _parse_time(scenario.get("window_end", start + timedelta(hours=1)))
    groups: list[DeviceGroup] = []
    for item in scenario.get("groups", []):
        if isinstance(item, str):
            item = {"name": item, "targets": [item]}
        if not isinstance(item, Mapping):
            raise ValueError("group entries must be objects or strings")
        groups.append(
            DeviceGroup(
                name=str(item["name"]),
                target_paths=tuple(item.get("targets", [])),
                window_start=_parse_time(item.get("window_start", start)),
                window_end=_parse_time(item.get("window_end", end)),
                verified_versions={
                    str(role): int(version)
                    for role, version in item.get("verified_versions", {}).items()
                },
                metadata_expiry=(
                    _parse_time(item["metadata_expiry"])
                    if item.get("metadata_expiry") is not None
                    else None
                ),
                approved_roles=(
                    tuple(item["approved_roles"])
                    if item.get("approved_roles") is not None
                    else None
                ),
                note=item.get("note"),
            )
        )
    return groups


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline TUF upgrade capacity planner and conflict auditor"
    )
    subparsers = parser.add_subparsers(dest="command")

    demo_parser = subparsers.add_parser("demo", help="run the signed demo")
    demo_parser.add_argument("--out", help="write the conflict testimony JSON")
    demo_parser.add_argument("--json", action="store_true", help="print JSON")

    plan_parser = subparsers.add_parser("plan", help="plan a repository scenario")
    plan_parser.add_argument("--repo", required=True, help="metadata directory")
    plan_parser.add_argument("--scenario", required=True, help="scenario JSON")
    plan_parser.add_argument("--json", action="store_true")
    plan_parser.add_argument("--testimony", help="write conflict testimony here")

    verify_parser = subparsers.add_parser("verify", help="verify testimony JSON")
    verify_parser.add_argument("testimony", help="testimony JSON file")

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2

    if args.command == "demo":
        result = run_demo(out_path=args.out)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=_json_default))
        else:
            _print_demo(result)
        return 0

    if args.command == "verify":
        with open(args.testimony, "r", encoding="utf-8") as testimony_file:
            testimony = json.load(testimony_file)
        valid = verify_conflict_testimony(testimony)
        print("valid" if valid else "invalid")
        return 0 if valid else 1

    scenario = _load_scenario(args.scenario)
    repository = RepositorySnapshot.from_directory(args.repo)
    groups = _groups_from_scenario(scenario)
    preloaded = scenario.get("preloaded", [])
    capacity = int(scenario["capacity_bytes"])
    rate = float(scenario.get("bytes_per_second", 1_000_000.0))
    conflict = find_minimal_infeasible(
        repository,
        groups,
        capacity_bytes=capacity,
        bytes_per_second=rate,
        preloaded=preloaded,
    )
    plan = plan_upgrades(
        repository,
        groups,
        capacity_bytes=capacity,
        bytes_per_second=rate,
        preloaded=preloaded,
    )
    if args.json:
        output = {
            "plan": plan.to_dict(),
            "minimal_conflict": conflict.to_dict() if conflict else None,
        }
        if args.testimony and conflict is not None and len(conflict.groups) == 2:
            testimony = build_conflict_testimony(repository, groups, conflict)
            output["testimony"] = testimony
        print(json.dumps(output, indent=2, ensure_ascii=False, default=_json_default))
    else:
        print(
            f"groups={','.join(plan.groups)} feasible={plan.feasible} "
            f"bytes={plan.total_bytes}/{plan.capacity_bytes} "
            f"metadata={plan.metadata_bytes} targets={plan.target_bytes}"
        )
        if conflict is None:
            print("no capacity conflict found")
        else:
            print(
                f"minimal conflict: {','.join(conflict.groups)} "
                f"({conflict.reason})"
            )
    if args.testimony and conflict is not None and len(conflict.groups) == 2:
        testimony = build_conflict_testimony(repository, groups, conflict)
        Path(args.testimony).parent.mkdir(parents=True, exist_ok=True)
        Path(args.testimony).write_text(
            json.dumps(testimony, indent=2, ensure_ascii=False, default=_json_default)
            + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
