"""Audience approval records for deployment groups.

This module contains the data model used by :class:`tuf.ngclient.Updater` to
bind a target to the deployment audience that is allowed to use it. The data
model deliberately does not implement any approval policy: applications can
inspect the request, persist it as audit evidence, and optionally provide an
approver callback to the updater.

The target's ``custom`` metadata is used to declare allowed groups. The
following forms are accepted (``allowed_groups`` is preferred)::

    "custom": {"allowed_groups": ["blue", "green"]}
    "custom": {"groups": ["blue"]}
    "custom": {"audience": ["blue"]}
    "custom": {"audience": {"allowed_groups": ["blue"]}}
    "custom": ["blue", "green"]

An empty or missing list means that no deployment group is allowed. Audience
approval is opt-in: without an audience/group request the normal TUF behaviour
is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from tuf.api.metadata import TargetFile, Targets


_GROUP_KEYS = (
    "allowed_groups",
    "groups",
    "deployment_groups",
    "audiences",
    "audience",
)


def _string_tuple(value: object) -> tuple[str, ...]:
    """Convert a string or iterable of strings into a deduplicated tuple."""
    if isinstance(value, str):
        values: Iterable[object] = (value,)
    elif isinstance(value, (list, tuple, set, frozenset)):
        values = value
    else:
        return ()

    result: list[str] = []
    for item in values:
        if isinstance(item, str) and item and item not in result:
            result.append(item)
    return tuple(result)


def groups_from_custom(custom: object) -> tuple[str, ...]:
    """Extract allowed deployment groups from a metadata ``custom`` value."""
    if isinstance(custom, str):
        return _string_tuple(custom)
    if isinstance(custom, (list, tuple, set, frozenset)):
        return _string_tuple(custom)
    if not isinstance(custom, dict):
        return ()

    for key in _GROUP_KEYS:
        if key not in custom:
            continue
        value = custom[key]
        if key == "audience" and isinstance(value, dict):
            nested = groups_from_custom(value)
            if nested:
                return nested
        else:
            groups = _string_tuple(value)
            if groups:
                return groups
    return ()


def allowed_groups_for(
    target: TargetFile, targets_role: Targets | None = None
) -> tuple[str, ...]:
    """Return groups allowed to use ``target``.

    Groups declared on the target take precedence. If the target does not
    declare groups, an equivalent ``custom`` field on the selected targets role
    is used as a role-wide default.
    """
    groups = groups_from_custom(target.custom)
    if groups or targets_role is None:
        return groups
    return groups_from_custom(targets_role.unrecognized_fields.get("custom"))


@dataclass(frozen=True)
class MetadataEvidence:
    """Trusted metadata identity used while a target was selected."""

    role: str
    version: int
    digest: str
    length: int
    expires: datetime | None = None

    @property
    def sha256(self) -> str:
        """Return the canonical payload digest."""
        return self.digest

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        result: dict[str, Any] = {
            "role": self.role,
            "version": self.version,
            "sha256": self.digest,
            "length": self.length,
        }
        if self.expires is not None:
            result["expires"] = self.expires.strftime("%Y-%m-%dT%H:%M:%SZ")
        return result


@dataclass(frozen=True)
class TrustedMetadataEvidence:
    """Snapshot of the trusted metadata associated with one refresh."""

    root: MetadataEvidence
    timestamp: MetadataEvidence
    snapshot: MetadataEvidence
    targets: MetadataEvidence
    delegated: tuple[MetadataEvidence, ...] = ()
    reference_time: datetime | None = None

    @property
    def roles(self) -> dict[str, MetadataEvidence]:
        """Return all metadata evidence keyed by role name."""
        result = {
            "root": self.root,
            "timestamp": self.timestamp,
            "snapshot": self.snapshot,
            "targets": self.targets,
        }
        for evidence in self.delegated:
            result[evidence.role] = evidence
        return result

    @property
    def metadata_versions(self) -> dict[str, int]:
        """Return trusted metadata versions keyed by role name."""
        return {
            role: evidence.version
            for role, evidence in self.roles.items()
        }

    @property
    def root_version(self) -> int:
        """Return the trusted root version."""
        return self.root.version

    @property
    def timestamp_version(self) -> int:
        """Return the trusted timestamp version."""
        return self.timestamp.version

    @property
    def snapshot_version(self) -> int:
        """Return the trusted snapshot version."""
        return self.snapshot.version

    @property
    def targets_version(self) -> int:
        """Return the trusted top-level targets version."""
        return self.targets.version

    def get(self, role: str) -> MetadataEvidence | None:
        """Return evidence for ``role`` if it participated in the lookup."""
        return self.roles.get(role)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        result: dict[str, Any] = {
            "root": self.root.to_dict(),
            "timestamp": self.timestamp.to_dict(),
            "snapshot": self.snapshot.to_dict(),
            "targets": self.targets.to_dict(),
            "delegated": [item.to_dict() for item in self.delegated],
        }
        if self.reference_time is not None:
            result["reference_time"] = self.reference_time.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        return result

@dataclass(frozen=True)
class AudienceApprovalRequest:
    """All trusted facts needed to approve one selected target."""

    role: str
    target_path: str
    hashes: dict[str, str]
    length: int
    allowed_groups: tuple[str, ...]
    deployment_group: str
    trusted_metadata: TrustedMetadataEvidence
    roles: tuple[str, ...] = ()
    requested_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    target: TargetFile | None = field(default=None, compare=False, repr=False)

    @property
    def digest(self) -> str:
        """Return the primary target digest (sha256 when available)."""
        if "sha256" in self.hashes:
            return self.hashes["sha256"]
        return next(iter(self.hashes.values()), "")

    @property
    def target_digest(self) -> str:
        """Alias for :attr:`digest`."""
        return self.digest

    @property
    def digest_algorithm(self) -> str:
        """Return the algorithm used by :attr:`digest`."""
        if "sha256" in self.hashes:
            return "sha256"
        return next(iter(self.hashes), "")

    @property
    def targetinfo(self) -> TargetFile | None:
        """Return the selected target info, if available."""
        return self.target

    @property
    def target_hashes(self) -> dict[str, str]:
        """Alias for :attr:`hashes`."""
        return self.hashes

    @property
    def role_chain(self) -> tuple[str, ...]:
        """Alias for :attr:`roles`."""
        return self.roles

    @property
    def audience(self) -> str:
        """Alias for :attr:`deployment_group`."""
        return self.deployment_group

    @property
    def groups(self) -> tuple[str, ...]:
        """Alias for :attr:`allowed_groups`."""
        return self.allowed_groups

    @property
    def metadata(self) -> TrustedMetadataEvidence:
        """Alias for :attr:`trusted_metadata`."""
        return self.trusted_metadata

    @property
    def refresh_metadata(self) -> TrustedMetadataEvidence:
        """Alias for :attr:`trusted_metadata`."""
        return self.trusted_metadata

    def is_allowed(self, group: str | None = None) -> bool:
        """Return whether ``group`` (or the requested group) is allowed."""
        return (group or self.deployment_group) in self.allowed_groups

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "role": self.role,
            "roles": list(self.roles),
            "target_path": self.target_path,
            "hashes": dict(self.hashes),
            "length": self.length,
            "digest": self.digest,
            "allowed_groups": list(self.allowed_groups),
            "deployment_group": self.deployment_group,
            "trusted_metadata": self.trusted_metadata.to_dict(),
            "requested_at": self.requested_at.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }


@dataclass(frozen=True)
class AudienceDecision:
    """Approval outcome bound to one :class:`AudienceApprovalRequest`."""

    request: AudienceApprovalRequest
    approved: bool
    reason: str | None = None
    approver: str | None = None
    decided_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __bool__(self) -> bool:
        return self.approved

    @property
    def role(self) -> str:
        """Return the selected role."""
        return self.request.role

    @property
    def target_path(self) -> str:
        """Return the selected target path."""
        return self.request.target_path

    @property
    def digest(self) -> str:
        """Return the selected target digest."""
        return self.request.digest

    @property
    def target_digest(self) -> str:
        """Alias for :attr:`digest`."""
        return self.digest

    @property
    def hashes(self) -> dict[str, str]:
        """Return all selected target digests."""
        return self.request.hashes

    @property
    def target_hashes(self) -> dict[str, str]:
        """Alias for :attr:`hashes`."""
        return self.hashes

    @property
    def roles(self) -> tuple[str, ...]:
        """Return the role chain that selected the target."""
        return self.request.roles

    @property
    def role_chain(self) -> tuple[str, ...]:
        """Alias for :attr:`roles`."""
        return self.roles

    @property
    def allowed_groups(self) -> tuple[str, ...]:
        """Return groups declared in the selected target's custom metadata."""
        return self.request.allowed_groups

    @property
    def deployment_group(self) -> str:
        """Return the requested deployment group."""
        return self.request.deployment_group

    @property
    def audience(self) -> str:
        """Alias for :attr:`deployment_group`."""
        return self.request.deployment_group

    @property
    def trusted_metadata(self) -> TrustedMetadataEvidence:
        """Return the trusted metadata evidence used for this decision."""
        return self.request.trusted_metadata

    @property
    def refresh_metadata(self) -> TrustedMetadataEvidence:
        """Alias for :attr:`trusted_metadata`."""
        return self.trusted_metadata

    @property
    def targetinfo(self) -> TargetFile | None:
        """Return the selected target info, if available."""
        return self.request.targetinfo

    @property
    def evidence(self) -> dict[str, Any]:
        """Return the complete decision as an evidence dictionary."""
        return self.to_dict()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable evidence record."""
        result = self.request.to_dict()
        result.update(
            {
                "approved": self.approved,
                "reason": self.reason,
                "approver": self.approver,
                "decided_at": self.decided_at.strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            }
        )
        return result


class AudienceApprover(Protocol):
    """Callable optional approval entry point.

    The callback may return a boolean or an :class:`AudienceDecision` (or a
    mapping with ``approved`` and optional ``reason``/``approver`` fields).
    Allowing a deployment group that is not declared in the selected target's
    ``custom`` metadata is never possible: the callback can only add a second
    restriction.
    """

    def __call__(
        self, request: AudienceApprovalRequest
    ) -> bool | AudienceDecision | Mapping[str, Any] | None:
        """Return approval for ``request``."""
        ...


AudienceApproval = AudienceApprovalRequest
AudienceRequest = AudienceApprovalRequest
AudienceEvidence = AudienceDecision

__all__ = [
    "AudienceApproval",
    "AudienceApprover",
    "AudienceDecision",
    "AudienceEvidence",
    "AudienceRequest",
    "MetadataEvidence",
    "TrustedMetadataEvidence",
    "allowed_groups_for",
    "groups_from_custom",
]
