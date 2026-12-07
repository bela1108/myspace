# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Delegation migration credentials for delegated targets.

When a repository moves targets from one delegated role to another, old
clients may keep reading the old role for a while.  A delegation migration
credential binds the two publication paths together: it names the target and
records the independently recomputable release evidence for both the old and
the new role.  A client may only accept the new publication path when both
sides describe the same target identity and both evidence records match the
metadata that is actually available.

The credential is deliberately *not* a replacement for TUF signature
verification.  It is local, trusted configuration supplied by the operator
(or by the release-review tooling) on top of already verified metadata.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from tuf.api.metadata import TargetFile, Targets
from tuf.api.serialization.json import CanonicalJSONSerializer

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

MIGRATION_TYPE = "delegation-migration"

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class MigrationError(Exception):
    """Base class for delegation migration errors."""


class MigrationCredentialError(MigrationError, ValueError):
    """A migration credential is malformed or cannot be loaded."""


def _parse_time(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp, accepting a trailing ``Z``."""
    try:
        parsed = datetime.fromisoformat(value)
    except (AttributeError, ValueError) as e:
        raise MigrationCredentialError(f"Invalid timestamp {value!r}") from e

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).replace(microsecond=0)


def _format_time(value: datetime) -> str:
    """Format a timezone aware datetime as TUF metadata time string."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime(_TIME_FORMAT)


def _canonical_digest(targets: Targets) -> str:
    """Return the sha256 of the canonical signed targets payload."""
    payload = CanonicalJSONSerializer().serialize(targets)
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class TargetIdentity:
    """The content identity of a target file.

    Attributes:
        length: Size of the target in bytes.
        hashes: Mapping of hash algorithm name to hex digest.
    """

    length: int
    hashes: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.length < 0:
            raise MigrationCredentialError("Target length must be non-negative")
        if not self.hashes:
            raise MigrationCredentialError("Target identity requires hashes")
        # Keep the dict deterministic for equality and serialization.
        object.__setattr__(self, "hashes", dict(sorted(self.hashes.items())))

    @classmethod
    def from_target(cls, target: TargetFile) -> TargetIdentity:
        """Create a target identity from verified ``TargetFile`` metadata."""
        return cls(target.length, dict(target.hashes))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TargetIdentity:
        """Create a target identity from its JSON representation."""
        try:
            return cls(int(data["length"]), dict(data["hashes"]))
        except (KeyError, TypeError, ValueError) as e:
            raise MigrationCredentialError("Invalid target identity") from e

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {"length": self.length, "hashes": dict(self.hashes)}

    def __hash__(self) -> int:
        return hash((self.length, tuple(sorted(self.hashes.items()))))

    def matches(self, target: TargetFile) -> bool:
        """Return whether ``target`` has the same content identity."""
        return self == TargetIdentity.from_target(target)


@dataclass(frozen=True)
class ReleaseEvidence:
    """Independently recomputable evidence for one published target.

    The evidence binds together the publishing role, the metadata version, the
    signed metadata payload digest and the target identity.  A verifier can
    recompute every field from local ``Targets`` metadata alone, without
    trusting the credential's own copies.

    Attributes:
        role: Name of the targets role that published the target.
        version: Version of the ``Targets`` metadata.
        target_path: Target path the evidence is about.
        target: Target content identity.
        metadata_sha256: Digest of the canonical signed targets payload.
    """

    role: str
    version: int
    target_path: str
    target: TargetIdentity
    metadata_sha256: str

    @classmethod
    def compute(
        cls, role: str, targets: Targets, target_path: str
    ) -> ReleaseEvidence:
        """Compute evidence from verified local targets metadata."""
        try:
            target = targets.targets[target_path]
        except KeyError as e:
            raise MigrationCredentialError(
                f"Target {target_path!r} is not published by {role!r}"
            ) from e

        return cls(
            role=role,
            version=targets.version,
            target_path=target_path,
            target=TargetIdentity.from_target(target),
            metadata_sha256=_canonical_digest(targets),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReleaseEvidence:
        """Create evidence from its JSON representation."""
        try:
            return cls(
                role=data["role"],
                version=int(data["version"]),
                target_path=data["target_path"],
                target=TargetIdentity.from_dict(data["target"]),
                metadata_sha256=data["metadata_sha256"],
            )
        except (KeyError, TypeError, ValueError) as e:
            raise MigrationCredentialError("Invalid release evidence") from e

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {
            "role": self.role,
            "version": self.version,
            "target_path": self.target_path,
            "target": self.target.to_dict(),
            "metadata_sha256": self.metadata_sha256,
        }

    def recompute(self, targets: Targets) -> ReleaseEvidence:
        """Independently recompute this evidence from local metadata."""
        return ReleaseEvidence.compute(self.role, targets, self.target_path)

    def matches(self, targets: Targets | None) -> bool:
        """Return whether ``targets`` reproduces this evidence exactly."""
        if targets is None:
            return False
        try:
            return self.recompute(targets) == self
        except MigrationCredentialError:
            return False


class MigrationStatus(StrEnum):
    """Result of evaluating a migration credential."""

    RETAINED = "retained"
    MIGRATED = "migrated"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class MigrationAudit:
    """Auditable outcome of one credential evaluation.

    Attributes:
        status: Migration decision.
        credential: Credential that was evaluated (if any).
        target_path: Target path this audit is about.
        reasons: Human readable reasons why migration was blocked.
        valid: Credential was inside its validity period.
        target_identities_match: Old and new identities are identical.
        old_evidence_ok: Old evidence recomputes from old metadata.
        new_evidence_ok: New evidence recomputes from new metadata.
    """

    status: MigrationStatus
    credential: MigrationCredential | None
    target_path: str
    reasons: tuple[str, ...] = ()
    valid: bool = False
    target_identities_match: bool = False
    old_evidence_ok: bool = False
    new_evidence_ok: bool = False

    @property
    def source_role(self) -> str | None:
        """Role a client should read after this decision."""
        if self.credential is None:
            return None
        if self.status is MigrationStatus.MIGRATED:
            return self.credential.new_role
        return self.credential.old_role

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {
            "status": self.status.value,
            "target_path": self.target_path,
            "reasons": list(self.reasons),
            "valid": self.valid,
            "target_identities_match": self.target_identities_match,
            "old_evidence_ok": self.old_evidence_ok,
            "new_evidence_ok": self.new_evidence_ok,
        }


@dataclass(frozen=True)
class MigrationCredential:
    """Credential that binds an old and a new delegated publication path.

    Args:
        target_path: Target path being migrated.
        old_role: Delegated role that published the target before migration.
        new_role: Delegated role that publishes the target after migration.
        old_target: Target identity recorded for the old role.
        new_target: Target identity recorded for the new role.
        old_evidence: Release evidence for the old role.
        new_evidence: Release evidence for the new role.
        valid_from: First instant at which the credential is valid.
        valid_until: Last instant at which the credential is valid.
        old_delegator: Role delegating ``old_role`` (default ``targets``).
        new_delegator: Role delegating ``new_role`` (default ``targets``).
        unrecognized_fields: Extra fields preserved on round trip.
    """

    target_path: str
    old_role: str
    new_role: str
    old_target: TargetIdentity
    new_target: TargetIdentity
    old_evidence: ReleaseEvidence
    new_evidence: ReleaseEvidence
    valid_from: datetime
    valid_until: datetime
    old_delegator: str = Targets.type
    new_delegator: str = Targets.type
    unrecognized_fields: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.target_path or not self.old_role or not self.new_role:
            raise MigrationCredentialError("Credential names cannot be empty")
        if self.old_role == self.new_role:
            raise MigrationCredentialError("Old and new roles must differ")
        if not self.old_delegator or not self.new_delegator:
            raise MigrationCredentialError("Delegator names cannot be empty")

        valid_from = self.valid_from
        if valid_from.tzinfo is None:
            valid_from = valid_from.replace(tzinfo=UTC)
        object.__setattr__(
            self,
            "valid_from",
            valid_from.astimezone(UTC).replace(microsecond=0),
        )

        valid_until = self.valid_until
        if valid_until.tzinfo is None:
            valid_until = valid_until.replace(tzinfo=UTC)
        object.__setattr__(
            self,
            "valid_until",
            valid_until.astimezone(UTC).replace(microsecond=0),
        )
        if self.valid_from > self.valid_until:
            raise MigrationCredentialError(
                "Credential validity period is inverted"
            )

    def is_valid_at(self, reference_time: datetime | None = None) -> bool:
        """Return whether the credential is valid at ``reference_time``."""
        if reference_time is None:
            reference_time = datetime.now(UTC)
        if reference_time.tzinfo is None:
            reference_time = reference_time.replace(tzinfo=UTC)
        return self.valid_from <= reference_time <= self.valid_until

    @classmethod
    def create(
        cls,
        target_path: str,
        old_role: str,
        old_targets: Targets,
        new_role: str,
        new_targets: Targets,
        valid_from: datetime,
        valid_until: datetime,
        old_delegator: str = Targets.type,
        new_delegator: str = Targets.type,
    ) -> MigrationCredential:
        """Build a credential from the two local targets metadata objects."""
        return cls(
            target_path=target_path,
            old_role=old_role,
            new_role=new_role,
            old_target=TargetIdentity.from_target(
                old_targets.targets[target_path]
            ),
            new_target=TargetIdentity.from_target(
                new_targets.targets[target_path]
            ),
            old_evidence=ReleaseEvidence.compute(
                old_role, old_targets, target_path
            ),
            new_evidence=ReleaseEvidence.compute(
                new_role, new_targets, target_path
            ),
            valid_from=valid_from,
            valid_until=valid_until,
            old_delegator=old_delegator,
            new_delegator=new_delegator,
        )

    def evaluate(  # noqa: C901, PLR0912
        self,
        old_targets: Targets | None,
        new_targets: Targets | None,
        reference_time: datetime | None = None,
    ) -> MigrationAudit:
        """Evaluate the credential against both publication sides.

        Migration is only allowed when the validity period, target identity
        and both independently recomputable evidence records agree.  Missing
        metadata, tampered evidence or differing target contents all result in
        a blocked migration; callers must then keep using the old path.
        """
        reasons: list[str] = []

        valid = self.is_valid_at(reference_time)
        if not valid:
            reasons.append("credential is outside its validity period")

        identities_match = self.old_target == self.new_target
        if not identities_match:
            reasons.append("old and new target identities differ")

        old_evidence_ok = False
        if old_targets is None:
            reasons.append(f"old role {self.old_role!r} metadata unavailable")
        else:
            old_target = old_targets.targets.get(self.target_path)
            if old_target is None:
                reasons.append(
                    f"target {self.target_path!r} is absent from old role"
                )
            elif TargetIdentity.from_target(old_target) != self.old_target:
                reasons.append("old role target identity does not match")
            elif self.old_evidence.role != self.old_role:
                reasons.append("old evidence names the wrong role")
            else:
                old_evidence_ok = self.old_evidence.matches(old_targets)
                if not old_evidence_ok:
                    reasons.append("old release evidence does not recompute")

        new_evidence_ok = False
        if new_targets is None:
            reasons.append(f"new role {self.new_role!r} metadata unavailable")
        else:
            new_target = new_targets.targets.get(self.target_path)
            if new_target is None:
                reasons.append(
                    f"target {self.target_path!r} is absent from new role"
                )
            elif TargetIdentity.from_target(new_target) != self.new_target:
                reasons.append("new role target identity does not match")
            elif self.new_evidence.role != self.new_role:
                reasons.append("new evidence names the wrong role")
            else:
                new_evidence_ok = self.new_evidence.matches(new_targets)
                if not new_evidence_ok:
                    reasons.append("new release evidence does not recompute")

        status = (
            MigrationStatus.MIGRATED if not reasons else MigrationStatus.BLOCKED
        )
        return MigrationAudit(
            status=status,
            credential=self,
            target_path=self.target_path,
            reasons=tuple(reasons),
            valid=valid,
            target_identities_match=identities_match,
            old_evidence_ok=old_evidence_ok,
            new_evidence_ok=new_evidence_ok,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MigrationCredential:
        """Create a credential from its JSON representation."""
        if not isinstance(data, dict):
            raise MigrationCredentialError("Invalid migration credential")
        try:
            known = {
                "target_path",
                "old_role",
                "new_role",
                "old_target",
                "new_target",
                "old_evidence",
                "new_evidence",
                "valid_from",
                "valid_until",
                "old_delegator",
                "new_delegator",
                "_type",
            }
            extra = {k: v for k, v in data.items() if k not in known}
            return cls(
                target_path=data["target_path"],
                old_role=data["old_role"],
                new_role=data["new_role"],
                old_target=TargetIdentity.from_dict(data["old_target"]),
                new_target=TargetIdentity.from_dict(data["new_target"]),
                old_evidence=ReleaseEvidence.from_dict(data["old_evidence"]),
                new_evidence=ReleaseEvidence.from_dict(data["new_evidence"]),
                valid_from=_parse_time(data["valid_from"]),
                valid_until=_parse_time(data["valid_until"]),
                old_delegator=data.get("old_delegator", Targets.type),
                new_delegator=data.get("new_delegator", Targets.type),
                unrecognized_fields=extra,
            )
        except (KeyError, TypeError, ValueError, MigrationCredentialError) as e:
            if isinstance(e, MigrationCredentialError):
                raise
            raise MigrationCredentialError(
                "Invalid migration credential"
            ) from e

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        result: dict[str, Any] = {
            "_type": MIGRATION_TYPE,
            "target_path": self.target_path,
            "old_role": self.old_role,
            "new_role": self.new_role,
            "old_delegator": self.old_delegator,
            "new_delegator": self.new_delegator,
            "old_target": self.old_target.to_dict(),
            "new_target": self.new_target.to_dict(),
            "old_evidence": self.old_evidence.to_dict(),
            "new_evidence": self.new_evidence.to_dict(),
            "valid_from": _format_time(self.valid_from),
            "valid_until": _format_time(self.valid_until),
        }
        result.update(self.unrecognized_fields)
        return result


@dataclass(frozen=True)
class MigrationCredentialSet:
    """Collection of migration credentials indexed by target path."""

    credentials: tuple[MigrationCredential, ...] = ()

    def __iter__(self) -> Iterator[MigrationCredential]:
        return iter(self.credentials)

    def __len__(self) -> int:
        return len(self.credentials)

    def __bool__(self) -> bool:
        return bool(self.credentials)

    def for_target(self, target_path: str) -> tuple[MigrationCredential, ...]:
        """Return credentials that cover ``target_path``."""
        return tuple(
            c for c in self.credentials if c.target_path == target_path
        )

    def for_role(
        self, role: str, target_path: str | None = None
    ) -> tuple[MigrationCredential, ...]:
        """Return credentials that involve ``role``."""
        matches = []
        for credential in self.credentials:
            if role not in (credential.old_role, credential.new_role):
                continue
            if (
                target_path is not None
                and credential.target_path != target_path
            ):
                continue
            matches.append(credential)
        return tuple(matches)

    @classmethod
    def from_dict(cls, data: Any) -> MigrationCredentialSet:  # noqa: ANN401
        """Create a credential set from JSON data.

        A list of credentials, a single credential or a mapping with a
        ``credentials`` key are accepted.
        """
        if isinstance(data, dict) and "credentials" in data:
            data = data["credentials"]
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise MigrationCredentialError(
                "Expected a credential or a list of credentials"
            )
        try:
            credentials = tuple(
                MigrationCredential.from_dict(item) for item in data
            )
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            raise MigrationCredentialError(
                "Invalid migration credential list"
            ) from e
        seen = set()
        for credential in credentials:
            key = (
                credential.target_path,
                credential.old_role,
                credential.new_role,
            )
            if key in seen:
                raise MigrationCredentialError(
                    f"Duplicate migration credential for {key}"
                )
            seen.add(key)
        return cls(credentials)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> MigrationCredentialSet:
        """Load a credential set from a JSON file."""
        try:
            with open(path, encoding="utf-8") as file:
                data = json.load(file)
        except (OSError, json.JSONDecodeError) as e:
            raise MigrationCredentialError(
                f"Could not load migration credentials from {path}"
            ) from e
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable representation of self."""
        return {"credentials": [c.to_dict() for c in self.credentials]}


def load_credentials(
    source: MigrationCredentialSet
    | MigrationCredential
    | Iterable[MigrationCredential]
    | Mapping[str, Any]
    | str
    | os.PathLike[str]
    | None,
) -> MigrationCredentialSet:
    """Normalize a migration credential source into a credential set.

    ``source`` may be ``None``, an existing ``MigrationCredentialSet``, an
    iterable of credentials, a parsed JSON mapping/list or a path to a JSON
    file.
    """
    if source is None:
        return MigrationCredentialSet()
    if isinstance(source, MigrationCredentialSet):
        return source
    if isinstance(source, MigrationCredential):
        return MigrationCredentialSet((source,))
    if isinstance(source, (str, os.PathLike)):
        return MigrationCredentialSet.from_file(source)
    if isinstance(source, dict):
        return MigrationCredentialSet.from_dict(source)
    try:
        credentials = tuple(source)
    except TypeError as e:
        raise MigrationCredentialError(
            "Invalid migration credential source"
        ) from e
    return MigrationCredentialSet(credentials)


def compute_release_evidence(
    role: str, targets: Targets, target_path: str
) -> ReleaseEvidence:
    """Convenience wrapper for independently recomputing release evidence."""
    return ReleaseEvidence.compute(role, targets, target_path)


def verify_migration_credential(
    credential: MigrationCredential,
    old_targets: Targets | None,
    new_targets: Targets | None,
    reference_time: datetime | None = None,
) -> MigrationAudit:
    """Evaluate a credential against both publication sides.

    This is a module level convenience wrapper around
    ``MigrationCredential.evaluate()``.
    """
    return credential.evaluate(old_targets, new_targets, reference_time)


# Descriptive aliases used by some integrations.
DelegationMigrationCredential = MigrationCredential
DelegationMigrationEvidence = ReleaseEvidence
