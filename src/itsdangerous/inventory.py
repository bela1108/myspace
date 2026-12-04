from __future__ import annotations

import collections.abc as cabc
import dataclasses
import typing as t

from .encoding import want_bytes
from .serializer import Serializer


@dataclasses.dataclass(frozen=True)
class LocalSample:
    """A signed value generated locally for an offline credential audit.

    The sample records the signing instance and custodian role alongside the
    signed value so that a report can distinguish cryptographic acceptance
    from deployment policy.  The signed value itself is produced by a normal
    :class:`~itsdangerous.serializer.Serializer`.
    """

    signed_value: str | bytes
    issuer_instance: str
    custodian_role: str
    retired: bool = False
    device_id: str | None = None

    def __post_init__(self) -> None:
        if not self.issuer_instance:
            raise ValueError("issuer_instance must identify the signing instance")

        if not self.custodian_role:
            raise ValueError("custodian_role must identify the holding role")

    @classmethod
    def from_serializer(
        cls,
        serializer: Serializer[t.Any],
        obj: t.Any,
        *,
        retired: bool = False,
        device_id: str | None = None,
        salt: str | bytes | None = None,
    ) -> LocalSample:
        """Create a sample using the serializer's configured inventory tags."""
        if serializer.issuer_instance is None:
            raise ValueError("serializer.issuer_instance is not configured")

        if serializer.custodian_role is None:
            raise ValueError("serializer.custodian_role is not configured")

        return cls(
            signed_value=serializer.dumps(obj, salt=salt),
            issuer_instance=serializer.issuer_instance,
            custodian_role=serializer.custodian_role,
            retired=retired,
            device_id=device_id,
        )

    @property
    def device_status(self) -> str:
        return "retired" if self.retired else "active"


@dataclasses.dataclass(frozen=True)
class DeploymentConfig:
    """A local deployment and its controlled acceptance policy.

    ``allow_retired_devices`` is a policy decision and is deliberately kept
    separate from whether a sample's signature verifies.  The optional
    ``accepted_*`` sets restrict which inventory tags the deployment accepts;
    ``None`` means no tag restriction.
    """

    name: str
    serializer: Serializer[t.Any]
    allow_retired_devices: bool = False
    accepted_issuer_instances: frozenset[str] | None = None
    accepted_custodian_roles: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("deployment name must not be empty")

        if self.accepted_issuer_instances is not None:
            object.__setattr__(
                self,
                "accepted_issuer_instances",
                frozenset(self.accepted_issuer_instances),
            )

        if self.accepted_custodian_roles is not None:
            object.__setattr__(
                self,
                "accepted_custodian_roles",
                frozenset(self.accepted_custodian_roles),
            )

    @property
    def allows_retired_devices(self) -> bool:
        return self.allow_retired_devices

    def accepts_policy(self, sample: LocalSample) -> bool:
        """Return whether deployment policy accepts the sample's inventory tags.

        This method intentionally does not inspect the signature.
        """
        if sample.retired and not self.allow_retired_devices:
            return False

        if (
            self.accepted_issuer_instances is not None
            and sample.issuer_instance not in self.accepted_issuer_instances
        ):
            return False

        if (
            self.accepted_custodian_roles is not None
            and sample.custodian_role not in self.accepted_custodian_roles
        ):
            return False

        return True


@dataclasses.dataclass(frozen=True)
class DeploymentFinding:
    """The two independent facts for one deployment."""

    deployment: str
    signature_matches: bool
    policy_accepted: bool

    @property
    def signature_match(self) -> bool:
        return self.signature_matches

    @property
    def policy_accepts(self) -> bool:
        return self.policy_accepted

    @property
    def accepted(self) -> bool:
        return self.signature_matches and self.policy_accepted

    def __iter__(self) -> t.Iterator[bool]:
        """Allow unpacking as ``signature_matches, policy_accepted``."""
        yield self.signature_matches
        yield self.policy_accepted

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "deployment": self.deployment,
            "signature_matches": self.signature_matches,
            "policy_accepted": self.policy_accepted,
        }


@dataclasses.dataclass(frozen=True)
class InventoryReport:
    """Offline inventory result with signature and policy facts kept apart."""

    sample: LocalSample
    findings: tuple[DeploymentFinding, ...]

    def __iter__(self) -> t.Iterator[DeploymentFinding]:
        return iter(self.findings)

    @property
    def signature_matches(self) -> tuple[str, ...]:
        return tuple(
            finding.deployment for finding in self.findings if finding.signature_matches
        )

    @property
    def policy_accepted(self) -> tuple[str, ...]:
        return tuple(
            finding.deployment for finding in self.findings if finding.policy_accepted
        )

    @property
    def accepted_by(self) -> tuple[str, ...]:
        return tuple(
            finding.deployment for finding in self.findings if finding.accepted
        )

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "sample": {
                "signed_value": self.sample.signed_value,
                "issuer_instance": self.sample.issuer_instance,
                "custodian_role": self.sample.custodian_role,
                "retired": self.sample.retired,
                "device_id": self.sample.device_id,
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "signature_matches": list(self.signature_matches),
            "policy_accepted": list(self.policy_accepted),
            "accepted": list(self.accepted_by),
        }


def signature_matches(
    serializer: Serializer[t.Any],
    signed_value: str | bytes,
    *,
    salt: str | bytes | None = None,
) -> bool:
    """Verify the signature without deserializing the payload.

    Payload decoding is deliberately excluded so that a valid signature with
    an unreadable payload is still reported as a signature match.
    """
    signed_value = want_bytes(signed_value)

    for signer in serializer.iter_unsigners(salt):
        if signer.sep not in signed_value:
            continue

        value, signature = signed_value.rsplit(signer.sep, 1)

        if signer.verify_signature(value, signature):
            return True

    return False


def verify_sample(
    sample: LocalSample,
    deployment: DeploymentConfig,
    *,
    salt: str | bytes | None = None,
) -> DeploymentFinding:
    """Verify one locally generated sample against one deployment."""
    return DeploymentFinding(
        deployment=deployment.name,
        signature_matches=signature_matches(
            deployment.serializer, sample.signed_value, salt=salt
        ),
        policy_accepted=deployment.accepts_policy(sample),
    )


class OfflineInventory:
    """Run a local sample against controlled deployment configurations."""

    def __init__(
        self,
        deployments: cabc.Iterable[DeploymentConfig] = (),
        *,
        salt: str | bytes | None = None,
    ) -> None:
        self.deployments = tuple(deployments)
        self.salt = salt

    def verify(
        self, sample: LocalSample, deployment: DeploymentConfig
    ) -> DeploymentFinding:
        return verify_sample(sample, deployment, salt=self.salt)

    def inspect(
        self,
        sample: LocalSample,
        deployments: cabc.Iterable[DeploymentConfig] | None = None,
    ) -> InventoryReport:
        if deployments is None:
            deployments = self.deployments

        return InventoryReport(
            sample=sample,
            findings=tuple(
                self.verify(sample, deployment) for deployment in deployments
            ),
        )

    def report(
        self,
        sample: LocalSample,
        deployments: cabc.Iterable[DeploymentConfig] | None = None,
    ) -> dict[str, t.Any]:
        return self.inspect(sample, deployments).to_dict()


def inspect_offline(
    sample: LocalSample,
    deployments: cabc.Iterable[DeploymentConfig],
    *,
    salt: str | bytes | None = None,
) -> InventoryReport:
    """Offline inventory convenience function.  Does no network access."""
    return OfflineInventory(deployments, salt=salt).inspect(sample)


def offline_report(
    sample: LocalSample,
    deployments: cabc.Iterable[DeploymentConfig],
    *,
    salt: str | bytes | None = None,
) -> dict[str, t.Any]:
    """Return the offline inventory report as plain data."""
    return inspect_offline(sample, deployments, salt=salt).to_dict()


#: Short aliases for callers that read as an audit operation.
inventory = inspect_offline
offline_inventory = inspect_offline
inspect = inspect_offline

#: Type aliases that read naturally in inventory reports.
Deployment = DeploymentConfig
Sample = LocalSample
Finding = DeploymentFinding
Report = InventoryReport
