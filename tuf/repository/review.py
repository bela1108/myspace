# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Local release review for delegated target migrations.

The review tooling is the repository-side counterpart of the client migration
support in :mod:`tuf.ngclient.migration`.  It reads local targets metadata,
evaluates every delegation migration credential and derives a candidate
download set.  Only targets whose old and new publication sides agree are
moved to the new source.

Committing a reviewed download set is transactional: if any credential, side
or conflict check fails, the last trusted download set on disk is left
untouched.  Callers can inspect the produced :class:`ReviewReport` to see why
the review was rejected.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib import parse

from tuf.api.metadata import Metadata, Targets
from tuf.ngclient.migration import (
    MigrationAudit,
    MigrationCredential,
    MigrationCredentialError,
    MigrationCredentialSet,
    MigrationStatus,
    ReleaseEvidence,
    TargetIdentity,
    load_credentials,
)

if TYPE_CHECKING:
    from collections.abc import Iterable


class ReviewError(Exception):
    """A local release review could not be completed."""


@dataclass(frozen=True)
class DownloadSetEntry:
    """One accepted target in a trusted download set."""

    target_path: str
    role: str
    depth: int
    target: TargetIdentity
    evidence: ReleaseEvidence | None = None
    migrated_from: str | None = None

    @classmethod
    def from_dict(
        cls, target_path: str, data: dict[str, Any]
    ) -> DownloadSetEntry:
        """Create an entry from its JSON representation."""
        evidence = data.get("evidence")
        return cls(
            target_path=target_path,
            role=data["role"],
            depth=int(data["depth"]),
            target=TargetIdentity.from_dict(data["target"]),
            evidence=(
                ReleaseEvidence.from_dict(evidence)
                if evidence is not None
                else None
            ),
            migrated_from=data.get("migrated_from"),
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        result: dict[str, Any] = {
            "role": self.role,
            "depth": self.depth,
            "target": self.target.to_dict(),
        }
        if self.evidence is not None:
            result["evidence"] = self.evidence.to_dict()
        if self.migrated_from is not None:
            result["migrated_from"] = self.migrated_from
        return result


@dataclass(frozen=True)
class TrustedDownloadSet:
    """Last accepted mapping of target paths to publishing roles."""

    entries: dict[str, DownloadSetEntry] = field(default_factory=dict)
    version: int = 0

    def source_role(self, target_path: str) -> str | None:
        """Return the accepted source role for ``target_path``."""
        entry = self.entries.get(target_path)
        return entry.role if entry is not None else None

    def targets(self) -> dict[str, TargetIdentity]:
        """Return target paths mapped to their accepted identities."""
        return {path: entry.target for path, entry in self.entries.items()}

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {
            "version": self.version,
            "entries": {
                path: entry.to_dict() for path, entry in self.entries.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrustedDownloadSet:
        """Create a trusted download set from its JSON representation."""
        try:
            entries = {
                path: DownloadSetEntry.from_dict(path, entry)
                for path, entry in data.get("entries", {}).items()
            }
            return cls(entries=entries, version=int(data.get("version", 0)))
        except (KeyError, TypeError, ValueError) as e:
            raise ReviewError("Invalid trusted download set") from e

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> TrustedDownloadSet:
        """Load a trusted download set from ``path``."""
        try:
            with open(path, encoding="utf-8") as file:
                data = json.load(file)
        except (OSError, json.JSONDecodeError) as e:
            raise ReviewError(f"Could not load trusted set from {path}") from e
        return cls.from_dict(data)

    def save(self, path: str | os.PathLike[str]) -> None:
        """Atomically write this set to ``path``.

        A temporary file is fully written before it replaces the destination,
        so a failed write never truncates the previously trusted set.
        """
        directory = os.path.dirname(os.path.abspath(os.fspath(path)))
        os.makedirs(directory, exist_ok=True)
        data = json.dumps(self.to_dict(), indent=2, sort_keys=True).encode()
        temp_name = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=directory, delete=False
            ) as temp_file:
                temp_name = temp_file.name
                temp_file.write(data)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(temp_name, os.fspath(path))
        except BaseException:
            if temp_name is not None:
                with contextlib.suppress(OSError):
                    os.remove(temp_name)
            raise


@dataclass(frozen=True)
class ReviewReport:
    """Outcome of a local release review."""

    success: bool
    committed: bool
    retained_previous: bool
    candidate: TrustedDownloadSet | None
    previous: TrustedDownloadSet | None
    audits: tuple[MigrationAudit, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {
            "success": self.success,
            "committed": self.committed,
            "retained_previous": self.retained_previous,
            "errors": list(self.errors),
            "audits": [audit.to_dict() for audit in self.audits],
            "candidate": (
                self.candidate.to_dict() if self.candidate is not None else None
            ),
            "previous": (
                self.previous.to_dict() if self.previous is not None else None
            ),
        }


def _children(targets: Targets) -> Iterable[str]:
    """Yield delegated role names declared by ``targets``."""
    delegations = targets.delegations
    if delegations is None:
        return ()
    if delegations.roles is not None:
        return tuple(delegations.roles)
    if delegations.succinct_roles is not None:
        return tuple(delegations.succinct_roles.get_roles())
    return ()


def _delegation_depths(
    role_metadata: dict[str, Metadata[Targets]],
) -> dict[str, int]:
    """Return role depths, with top-level targets at depth zero."""
    depths = {Targets.type: 0}
    pending = [Targets.type]
    while pending:
        parent = pending.pop(0)
        metadata = role_metadata.get(parent)
        if metadata is None:
            continue
        for child in _children(metadata.signed):
            if child not in depths:
                depths[child] = depths[parent] + 1
                pending.append(child)
    return depths


def _load_local_targets(metadata_dir: str) -> dict[str, Metadata[Targets]]:
    """Load all targets role metadata from ``metadata_dir``."""
    role_metadata: dict[str, Metadata[Targets]] = {}
    try:
        entries = list(os.scandir(metadata_dir))
    except OSError as e:
        raise ReviewError(f"Cannot read metadata dir {metadata_dir}") from e

    for entry in entries:
        if not entry.is_file() or not entry.name.endswith(".json"):
            continue
        stem = entry.name[: -len(".json")]
        # Skip versioned root metadata such as ``1.root.json``.
        prefix, separator, rest = stem.partition(".")
        if separator and prefix.isdigit():
            stem = rest
        role = parse.unquote(stem)
        try:
            with open(entry.path, "rb") as file:
                raw = file.read()
            parsed = json.loads(raw)
        except Exception as e:
            raise ReviewError(f"Cannot parse metadata file {entry.path}") from e

        # Ignore non-TUF JSON files (for example a credentials file) that may
        # live next to the metadata.
        if not isinstance(parsed, dict) or "signed" not in parsed:
            continue
        try:
            metadata = Metadata.from_bytes(raw)
        except Exception as e:
            raise ReviewError(f"Cannot parse metadata file {entry.path}") from e
        if isinstance(metadata.signed, Targets):
            role_metadata[role] = metadata
    if Targets.type not in role_metadata:
        raise ReviewError(f"No {Targets.type}.json found in {metadata_dir}")
    return role_metadata


class LocalReleaseReview:
    """Review local targets metadata and commit a trusted download set.

    Args:
        metadata_dir: Directory containing local targets role JSON files.
        credentials: Trusted delegation migration credentials.
        trusted_set_path: Optional path of the last trusted download set.  On
            a failed review this file is never modified.
        reference_time: Time used for credential validity checks.
    """

    def __init__(
        self,
        metadata_dir: str,
        credentials: MigrationCredentialSet
        | Iterable[MigrationCredential]
        | None = None,
        trusted_set_path: str | os.PathLike[str] | None = None,
        reference_time: datetime | None = None,
    ) -> None:
        self.metadata_dir = metadata_dir
        self.credentials = load_credentials(credentials)
        self.trusted_set_path = trusted_set_path
        self.reference_time = reference_time or datetime.now(UTC)
        self._trusted_set = TrustedDownloadSet()
        if trusted_set_path is not None and os.path.exists(trusted_set_path):
            self._trusted_set = TrustedDownloadSet.load(trusted_set_path)

    @property
    def trusted_set(self) -> TrustedDownloadSet:
        """Return the last successfully committed download set."""
        return self._trusted_set

    def review(self) -> ReviewReport:
        """Build a candidate download set without committing it."""
        role_metadata = _load_local_targets(self.metadata_dir)
        depths = _delegation_depths(role_metadata)
        previous = self._trusted_set
        errors: list[str] = []
        audits: list[MigrationAudit] = []

        by_path: dict[str, list[DownloadSetEntry]] = {}
        for role, metadata in role_metadata.items():
            for target_path, target in metadata.signed.targets.items():
                try:
                    evidence = ReleaseEvidence.compute(
                        role, metadata.signed, target_path
                    )
                except (
                    MigrationCredentialError,
                    KeyError,
                    TypeError,
                    ValueError,
                ) as e:
                    errors.append(
                        f"{target_path}: cannot compute evidence: {e}"
                    )
                    continue
                entry = DownloadSetEntry(
                    target_path=target_path,
                    role=role,
                    depth=depths.get(role, 0),
                    target=TargetIdentity.from_target(target),
                    evidence=evidence,
                )
                by_path.setdefault(target_path, []).append(entry)

        candidate: dict[str, DownloadSetEntry] = {}
        for target_path, entries in by_path.items():
            identities = {entry.target for entry in entries}
            if len(identities) > 1:
                role_names = sorted(entry.role for entry in entries)
                errors.append(
                    f"{target_path}: split-brain target identity across "
                    f"roles {role_names}"
                )
            default = min(entries, key=lambda e: (e.depth, e.role))
            candidate[target_path] = default

        for credential in self.credentials:
            old_metadata = role_metadata.get(credential.old_role)
            new_metadata = role_metadata.get(credential.new_role)
            audit = credential.evaluate(
                old_metadata.signed if old_metadata is not None else None,
                new_metadata.signed if new_metadata is not None else None,
                self.reference_time,
            )
            audits.append(audit)
            if audit.status is not MigrationStatus.MIGRATED:
                for reason in audit.reasons:
                    errors.append(f"{credential.target_path}: {reason}")
                continue

            new_entry = next(
                (
                    entry
                    for entry in by_path.get(credential.target_path, ())
                    if entry.role == credential.new_role
                ),
                None,
            )
            if new_entry is None:
                errors.append(
                    f"{credential.target_path}: new entry missing from "
                    f"{credential.new_role}"
                )
                continue
            candidate[credential.target_path] = replace(
                new_entry, migrated_from=credential.old_role
            )

        candidate_set = TrustedDownloadSet(
            entries=candidate, version=previous.version + 1
        )
        success = not errors
        return ReviewReport(
            success=success,
            committed=False,
            retained_previous=not success and bool(previous.entries),
            candidate=candidate_set if success else None,
            previous=previous,
            audits=tuple(audits),
            errors=tuple(errors),
        )

    def review_and_commit(self) -> ReviewReport:
        """Review and atomically commit only if every check succeeded.

        If the review fails, the previously trusted download set is retained
        in memory and, when ``trusted_set_path`` is set, on disk as well.
        """
        report = self.review()
        if not report.success or report.candidate is None:
            return report

        candidate = report.candidate
        if self.trusted_set_path is not None:
            candidate.save(self.trusted_set_path)
        self._trusted_set = candidate
        return replace(report, committed=True)


def review_local_release(
    metadata_dir: str,
    credentials: MigrationCredentialSet
    | Iterable[MigrationCredential]
    | None = None,
    trusted_set_path: str | os.PathLike[str] | None = None,
    reference_time: datetime | None = None,
) -> ReviewReport:
    """Review local metadata and atomically commit a successful result."""
    return LocalReleaseReview(
        metadata_dir, credentials, trusted_set_path, reference_time
    ).review_and_commit()


def main(argv: list[str] | None = None) -> int:
    """Run local release review as a command line tool."""
    parser = argparse.ArgumentParser(
        description="Review local TUF targets metadata for delegation "
        "migration consistency"
    )
    parser.add_argument("metadata_dir", help="Directory with targets JSON")
    parser.add_argument(
        "--credentials", required=True, help="Migration credential JSON file"
    )
    parser.add_argument(
        "--trusted-set",
        default=None,
        help="Path of the trusted download set to read and update atomically",
    )
    parser.add_argument(
        "--now", default=None, help="Reference time as ISO-8601 UTC string"
    )
    args = parser.parse_args(argv)

    reference_time = None
    if args.now is not None:
        reference_time = datetime.fromisoformat(args.now)
        if reference_time.tzinfo is None:
            reference_time = reference_time.replace(tzinfo=UTC)

    review = LocalReleaseReview(
        args.metadata_dir,
        MigrationCredentialSet.from_file(args.credentials),
        args.trusted_set,
        reference_time,
    )
    report = review.review_and_commit()
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))  # noqa: T201
    return 0 if report.success else 1


if __name__ == "__main__":
    sys.exit(main())
