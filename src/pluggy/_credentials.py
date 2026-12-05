"""Optional load credentials for instance-scoped hook field disclosure.

The credential layer sits between plugin registration and hook execution.
It is opt-in: a manager without a bound credential keeps Pluggy's ordinary
call semantics. Once credentials are registered, each dispatch takes a
per-implementation decision and projects protected keyword arguments before
the execution engine binds them to a hook signature.

A LoadCredential separates three identities that must not be confused:

* instance_id identifies one concrete plugin instance;
* business_name is the logical business name shared by competing copies;
* spec_version identifies the hook contract version the instance claims;
* PlatformApproval carries the platform decision and exact field scope.
"""

from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from itertools import count
from types import MappingProxyType
from typing import Any
from typing import Final
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from ._impl import HookImpl


PROTECTED_RECIPIENT_FIELDS: Final[frozenset[str]] = frozenset(
    {"recipient", "recipients", "receiver", "receivers", "addressee"}
)

STATE_ACTIVE: Final = "active"
STATE_PENDING: Final = "pending"
STATE_DISABLED: Final = "disabled"
STATE_FAILED: Final = "failed"
STATE_REVOKED: Final = "revoked"
_VALID_STATES: Final[frozenset[str]] = frozenset(
    {STATE_ACTIVE, STATE_PENDING, STATE_DISABLED, STATE_FAILED, STATE_REVOKED}
)

RULE_APPROVED_FIELD = "credential-approved-field"
RULE_ORDINARY_FIELD = "ordinary-hook-field"
RULE_NO_CREDENTIAL = "credential-not-loaded"
RULE_LOAD_FAILED = "credential-load-failed"
RULE_DISABLED = "credential-disabled"
RULE_FAILED_STATE = "credential-failed"
RULE_REVOKED = "credential-revoked"
RULE_SPEC_VERSION = "spec-version-mismatch"
RULE_PLATFORM_APPROVAL = "platform-approval-missing"
RULE_SIGNED_MASTER = "signed-master-required"
RULE_FIELD_SCOPE = "platform-field-not-approved"

_ACTIVE_DISPATCH: ContextVar[CredentialDispatch | None] = ContextVar(
    "pluggy_credential_dispatch",
    default=None,
)


@dataclass(frozen=True)
class PlatformApproval:
    """The platform-side approval attached to one load credential."""

    approved: bool = False
    fields: frozenset[str] = field(default_factory=frozenset)
    approval_id: str | None = None
    issuer: str | None = None
    issued_at: str | None = None
    expires_at: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.fields, str):
            normalized_fields = frozenset({self.fields})
        else:
            normalized_fields = frozenset(self.fields)
        object.__setattr__(self, "fields", normalized_fields)

    def allows_field(self, field_name: str) -> bool:
        return self.approved and field_name in self.fields

    def as_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "fields": sorted(self.fields),
            "approval_id": self.approval_id,
            "issuer": self.issuer,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class LoadCredential:
    """A load-time credential for one concrete plugin instance.

    business_name is the logical registration/business name. Several concrete
    instances may share it while having distinct instance_id values. Pluggy's
    own registry name remains unique and is mapped to the credential by
    CredentialRegistry.
    """

    instance_id: str
    business_name: str = "approval"
    spec_version: str = "0"
    platform_approved: bool = False
    approved_fields: frozenset[str] = field(default_factory=frozenset)
    signed_master: bool = False
    signed_by: str | None = None
    signature_id: str | None = None
    approval_id: str | None = None
    platform_issuer: str | None = None
    issued_at: str | None = None
    expires_at: str | None = None
    state: str = STATE_ACTIVE
    reason: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    platform_approval: PlatformApproval = field(
        init=False,
        default_factory=PlatformApproval,
    )

    def __post_init__(self) -> None:
        if not isinstance(self.instance_id, str) or not self.instance_id:
            raise ValueError("LoadCredential.instance_id must be non-empty")
        if not isinstance(self.business_name, str) or not self.business_name:
            raise ValueError("LoadCredential.business_name must be non-empty")
        if not isinstance(self.spec_version, str) or not self.spec_version:
            raise ValueError("LoadCredential.spec_version must be non-empty")
        if self.state not in _VALID_STATES:
            raise ValueError(f"unknown credential state: {self.state!r}")
        if isinstance(self.approved_fields, str):
            approved_fields = frozenset({self.approved_fields})
        else:
            approved_fields = frozenset(self.approved_fields)
        object.__setattr__(self, "approved_fields", approved_fields)
        object.__setattr__(
            self,
            "platform_approval",
            PlatformApproval(
                approved=self.platform_approved,
                fields=approved_fields,
                approval_id=self.approval_id,
                issuer=self.platform_issuer,
                issued_at=self.issued_at,
                expires_at=self.expires_at,
            ),
        )
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    @classmethod
    def from_platform_approval(
        cls,
        instance_id: str,
        business_name: str,
        spec_version: str,
        approval: PlatformApproval,
        *,
        signed_master: bool = False,
        signed_by: str | None = None,
        signature_id: str | None = None,
        state: str = STATE_ACTIVE,
        reason: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> LoadCredential:
        """Create a credential from a structured platform approval."""
        return cls(
            instance_id=instance_id,
            business_name=business_name,
            spec_version=spec_version,
            platform_approved=approval.approved,
            approved_fields=approval.fields,
            signed_master=signed_master,
            signed_by=signed_by,
            signature_id=signature_id,
            approval_id=approval.approval_id,
            platform_issuer=approval.issuer,
            issued_at=approval.issued_at,
            expires_at=approval.expires_at,
            state=state,
            reason=reason,
            metadata=metadata or {},
        )

    def allows_field(self, field_name: str) -> bool:
        return self.state == STATE_ACTIVE and self.platform_approval.allows_field(
            field_name
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "business_name": self.business_name,
            "spec_version": self.spec_version,
            "platform_approval": self.platform_approval.as_dict(),
            "signed_master": self.signed_master,
            "signed_by": self.signed_by,
            "signature_id": self.signature_id,
            "state": self.state,
            "reason": self.reason,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class CredentialLoadFailure:
    """A candidate whose credential/startup loading failed."""

    plugin_name: str
    error_type: str
    message: str
    instance_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "plugin_name": self.plugin_name,
            "instance_id": self.instance_id,
            "error_type": self.error_type,
            "message": self.message,
        }


@dataclass(frozen=True)
class CredentialEvent:
    """One append-only credential lifecycle or projection event."""

    seq: int
    kind: str
    message: str
    instance_id: str | None = None
    business_name: str | None = None
    plugin_name: str | None = None
    hook_name: str | None = None
    rule: str | None = None
    allowed: bool | None = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "message": self.message,
            "instance_id": self.instance_id,
            "business_name": self.business_name,
            "plugin_name": self.plugin_name,
            "hook_name": self.hook_name,
            "rule": self.rule,
            "allowed": self.allowed,
            "details": dict(self.details),
        }


class CredentialAuditLog:
    """Append-only audit trail for credential decisions."""

    __slots__ = ("_entries", "_sequence")

    def __init__(self) -> None:
        self._entries: list[CredentialEvent] = []
        self._sequence = count(1)

    @property
    def entries(self) -> tuple[CredentialEvent, ...]:
        return tuple(self._entries)

    def add(
        self,
        kind: str,
        message: str,
        *,
        instance_id: str | None = None,
        business_name: str | None = None,
        plugin_name: str | None = None,
        hook_name: str | None = None,
        rule: str | None = None,
        allowed: bool | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> CredentialEvent:
        event = CredentialEvent(
            seq=next(self._sequence),
            kind=kind,
            message=message,
            instance_id=instance_id,
            business_name=business_name,
            plugin_name=plugin_name,
            hook_name=hook_name,
            rule=rule,
            allowed=allowed,
            details=dict(details or {}),
        )
        self._entries.append(event)
        return event

    def as_dicts(self) -> list[dict[str, Any]]:
        return [event.as_dict() for event in self._entries]


@dataclass(frozen=True)
class CredentialDecision:
    """The field-disclosure decision for one hook implementation."""

    plugin_name: str
    hook_name: str
    allowed: bool
    rule: str
    reason: str
    instance_id: str | None = None
    business_name: str | None = None
    granted_fields: frozenset[str] = field(default_factory=frozenset)
    denied_fields: frozenset[str] = field(default_factory=frozenset)

    def as_dict(self) -> dict[str, Any]:
        return {
            "plugin_name": self.plugin_name,
            "hook_name": self.hook_name,
            "instance_id": self.instance_id,
            "business_name": self.business_name,
            "allowed": self.allowed,
            "rule": self.rule,
            "reason": self.reason,
            "granted_fields": sorted(self.granted_fields),
            "denied_fields": sorted(self.denied_fields),
        }


def _coerce_credential(value: LoadCredential | Mapping[str, Any]) -> LoadCredential:
    if isinstance(value, LoadCredential):
        return value
    if not isinstance(value, Mapping):
        raise TypeError(
            "credential must be a LoadCredential or a mapping, "
            f"got {type(value).__name__}"
        )

    data = dict(value)
    aliases = {
        "instance": "instance_id",
        "id": "instance_id",
        "business": "business_name",
        "service_name": "business_name",
        "version": "spec_version",
        "spec": "spec_version",
        "approved": "platform_approved",
    }
    for alias, target in aliases.items():
        if alias in data and target not in data:
            data[target] = data.pop(alias)

    approval_data = data.pop("platform_approval", None)
    if isinstance(approval_data, PlatformApproval):
        data.setdefault("platform_approved", approval_data.approved)
        data.setdefault("approved_fields", approval_data.fields)
        data.setdefault("approval_id", approval_data.approval_id)
        data.setdefault("platform_issuer", approval_data.issuer)
        data.setdefault("issued_at", approval_data.issued_at)
        data.setdefault("expires_at", approval_data.expires_at)
    elif isinstance(approval_data, Mapping):
        data.setdefault("platform_approved", approval_data.get("approved", False))
        fields = approval_data.get(
            "fields", approval_data.get("approved_fields", frozenset())
        )
        data.setdefault("approved_fields", fields)
        for key in ("approval_id", "issuer", "issued_at", "expires_at", "reason"):
            if key in approval_data:
                target = "platform_issuer" if key == "issuer" else key
                data.setdefault(target, approval_data[key])
    elif isinstance(approval_data, bool):
        data.setdefault("platform_approved", approval_data)

    allowed_fields = {
        "instance_id",
        "business_name",
        "spec_version",
        "platform_approved",
        "approved_fields",
        "signed_master",
        "signed_by",
        "signature_id",
        "approval_id",
        "platform_issuer",
        "issued_at",
        "expires_at",
        "state",
        "reason",
        "metadata",
    }
    unknown = set(data) - allowed_fields
    if unknown:
        raise TypeError(f"unknown LoadCredential field(s): {sorted(unknown)!r}")
    return LoadCredential(**data)


class CredentialRegistry:
    """Registry of instance credentials and per-dispatch disclosure decisions."""

    def __init__(
        self,
        *,
        protected_fields: Iterable[str] | None = None,
        hook_protected_fields: Mapping[str, Iterable[str]] | None = None,
        required_spec_versions: Mapping[str, str] | None = None,
        require_signed_master: bool = True,
        redaction_value: Any = None,
        audit_log: CredentialAuditLog | None = None,
    ) -> None:
        self._protected_fields = frozenset(
            PROTECTED_RECIPIENT_FIELDS if protected_fields is None else protected_fields
        )
        self._hook_protected_fields = {
            hook_name: frozenset(fields)
            for hook_name, fields in (hook_protected_fields or {}).items()
        }
        self._required_spec_versions = dict(required_spec_versions or {})
        self._require_signed_master = require_signed_master
        self._redaction_value = redaction_value
        self.audit_log: Final[CredentialAuditLog] = audit_log or CredentialAuditLog()
        self._credentials: dict[str, LoadCredential] = {}
        self._plugin_instances: dict[str, str] = {}
        self._instance_plugins: dict[str, str] = {}
        self._failures: dict[str, CredentialLoadFailure] = {}
        self._decisions: list[CredentialDecision] = []
        self._version = 0

    @property
    def active(self) -> bool:
        """Whether credential projection is active for this manager."""
        return bool(self._credentials or self._failures)

    @property
    def version(self) -> int:
        return self._version

    @property
    def decisions(self) -> tuple[CredentialDecision, ...]:
        return tuple(self._decisions)

    def protected_fields_for(self, hook_name: str) -> frozenset[str]:
        return self._hook_protected_fields.get(hook_name, self._protected_fields)

    def coerce_credential(
        self, credential: LoadCredential | Mapping[str, Any]
    ) -> LoadCredential:
        return _coerce_credential(credential)

    def register_credential(
        self, credential: LoadCredential | Mapping[str, Any]
    ) -> LoadCredential:
        loaded = self.coerce_credential(credential)
        previous = self._credentials.get(loaded.instance_id)
        self._credentials[loaded.instance_id] = loaded
        self._version += 1
        self.audit_log.add(
            "credential-registered" if previous is None else "credential-updated",
            f"credential {loaded.instance_id!r} for business "
            f"{loaded.business_name!r} at spec {loaded.spec_version!r}",
            instance_id=loaded.instance_id,
            business_name=loaded.business_name,
            allowed=loaded.allows_field(next(iter(loaded.approved_fields), "")),
            details={
                "spec_version": loaded.spec_version,
                "state": loaded.state,
                "platform_approved": loaded.platform_approved,
                "approved_fields": sorted(loaded.approved_fields),
                "signed_master": loaded.signed_master,
            },
        )
        return loaded

    def bind(
        self,
        plugin_name: str,
        credential: LoadCredential | Mapping[str, Any],
    ) -> LoadCredential:
        loaded = self.register_credential(credential)
        existing_plugin = self._instance_plugins.get(loaded.instance_id)
        if existing_plugin is not None and existing_plugin != plugin_name:
            raise ValueError(
                f"credential instance {loaded.instance_id!r} is already bound to "
                f"plugin {existing_plugin!r}; each instance identity must be unique"
            )
        self._plugin_instances[plugin_name] = loaded.instance_id
        self._instance_plugins[loaded.instance_id] = plugin_name
        self._failures.pop(plugin_name, None)
        self.audit_log.add(
            "credential-bound",
            f"plugin {plugin_name!r} is bound to credential {loaded.instance_id!r}",
            instance_id=loaded.instance_id,
            business_name=loaded.business_name,
            plugin_name=plugin_name,
        )
        return loaded

    def record_failure(
        self,
        plugin_name: str,
        error: BaseException,
        *,
        instance_id: str | None = None,
    ) -> CredentialLoadFailure:
        failure = CredentialLoadFailure(
            plugin_name=plugin_name,
            error_type=type(error).__name__,
            message=str(error),
            instance_id=instance_id,
        )
        self._failures[plugin_name] = failure
        self._version += 1
        self.audit_log.add(
            "credential-load-failed",
            f"candidate plugin {plugin_name!r} failed credential loading: "
            f"{failure.error_type}: {failure.message}",
            instance_id=instance_id,
            plugin_name=plugin_name,
            rule=RULE_LOAD_FAILED,
            allowed=False,
            details=failure.as_dict(),
        )
        return failure

    def detach_plugin(self, plugin_name: str) -> None:
        instance_id = self._plugin_instances.pop(plugin_name, None)
        if (
            instance_id is not None
            and self._instance_plugins.get(instance_id) == plugin_name
        ):
            self._instance_plugins.pop(instance_id, None)
        self._failures.pop(plugin_name, None)
        self.audit_log.add(
            "credential-detached",
            f"plugin {plugin_name!r} is no longer registered",
            instance_id=instance_id,
            plugin_name=plugin_name,
        )

    def credential_for_plugin(self, plugin_name: str) -> LoadCredential | None:
        instance_id = self._plugin_instances.get(plugin_name)
        if instance_id is None:
            return None
        return self._credentials.get(instance_id)

    def get(self, instance_id: str) -> LoadCredential | None:
        return self._credentials.get(instance_id)

    def for_business(self, business_name: str) -> tuple[LoadCredential, ...]:
        return tuple(
            credential
            for credential in self._credentials.values()
            if credential.business_name == business_name
        )

    def disable(
        self,
        *,
        instance_id: str | None = None,
        business_name: str | None = None,
        plugin_name: str | None = None,
        reason: str | None = None,
    ) -> LoadCredential | tuple[LoadCredential, ...]:
        targets = self._select_targets(
            instance_id=instance_id,
            business_name=business_name,
            plugin_name=plugin_name,
        )
        updated: list[LoadCredential] = []
        for credential in targets:
            disabled = replace(
                credential,
                state=STATE_DISABLED,
                reason=reason or credential.reason or "credential disabled",
            )
            self._credentials[disabled.instance_id] = disabled
            updated.append(disabled)
            self._version += 1
            self.audit_log.add(
                "credential-disabled",
                f"credential {disabled.instance_id!r} disabled: {disabled.reason}",
                instance_id=disabled.instance_id,
                business_name=disabled.business_name,
                plugin_name=self._instance_plugins.get(disabled.instance_id),
                rule=RULE_DISABLED,
                allowed=False,
                details={"reason": disabled.reason},
            )
        if plugin_name is not None or instance_id is not None:
            return updated[0]
        return tuple(updated)

    def enable(
        self,
        *,
        instance_id: str | None = None,
        business_name: str | None = None,
        plugin_name: str | None = None,
    ) -> LoadCredential | tuple[LoadCredential, ...]:
        targets = self._select_targets(
            instance_id=instance_id,
            business_name=business_name,
            plugin_name=plugin_name,
        )
        updated: list[LoadCredential] = []
        for credential in targets:
            enabled = replace(credential, state=STATE_ACTIVE, reason=None)
            self._credentials[enabled.instance_id] = enabled
            updated.append(enabled)
            self._version += 1
            self.audit_log.add(
                "credential-enabled",
                f"credential {enabled.instance_id!r} enabled",
                instance_id=enabled.instance_id,
                business_name=enabled.business_name,
                plugin_name=self._instance_plugins.get(enabled.instance_id),
                allowed=True,
            )
        if plugin_name is not None or instance_id is not None:
            return updated[0]
        return tuple(updated)

    def _select_targets(
        self,
        *,
        instance_id: str | None,
        business_name: str | None,
        plugin_name: str | None,
    ) -> list[LoadCredential]:
        if plugin_name is not None:
            credential = self.credential_for_plugin(plugin_name)
            if credential is None:
                raise KeyError(f"no credential bound to plugin {plugin_name!r}")
            return [credential]
        if instance_id is not None:
            credential = self.get(instance_id)
            if credential is None:
                raise KeyError(f"unknown credential instance {instance_id!r}")
            return [credential]
        if business_name is not None:
            targets = list(self.for_business(business_name))
            if not targets:
                raise KeyError(f"no credential for business {business_name!r}")
            return targets
        raise ValueError(
            "one of instance_id, business_name, or plugin_name is required"
        )

    def _resolve_rule(
        self, plugin_name: str, hook_name: str
    ) -> tuple[
        LoadCredential | None,
        CredentialLoadFailure | None,
        str,
        str,
    ]:
        failure = self._failures.get(plugin_name)
        credential = self.credential_for_plugin(plugin_name)
        if credential is None:
            if failure is not None:
                return (
                    None,
                    failure,
                    RULE_LOAD_FAILED,
                    f"candidate {plugin_name!r} failed credential loading: "
                    f"{failure.error_type}: {failure.message}",
                )
            return (
                None,
                None,
                RULE_NO_CREDENTIAL,
                f"plugin {plugin_name!r} has no load credential",
            )
        if credential.state == STATE_DISABLED:
            return (
                credential,
                None,
                RULE_DISABLED,
                f"credential {credential.instance_id!r} is disabled",
            )
        if credential.state == STATE_FAILED:
            return (
                credential,
                None,
                RULE_FAILED_STATE,
                f"credential {credential.instance_id!r} is failed",
            )
        if credential.state == STATE_REVOKED:
            return (
                credential,
                None,
                RULE_REVOKED,
                f"credential {credential.instance_id!r} is revoked",
            )
        expected_version = self._required_spec_versions.get(
            hook_name,
            self._required_spec_versions.get(credential.business_name),
        )
        if expected_version is not None and credential.spec_version != expected_version:
            return (
                credential,
                None,
                RULE_SPEC_VERSION,
                f"spec version {credential.spec_version!r} does not match required "
                f"{expected_version!r} for {hook_name!r}",
            )
        if not credential.platform_approved:
            return (
                credential,
                None,
                RULE_PLATFORM_APPROVAL,
                f"platform approval is not granted for instance "
                f"{credential.instance_id!r}",
            )
        if self._require_signed_master and not credential.signed_master:
            return (
                credential,
                None,
                RULE_SIGNED_MASTER,
                f"signed master document is required for instance "
                f"{credential.instance_id!r}",
            )
        return credential, None, RULE_APPROVED_FIELD, "credential checks passed"

    def decision_for(
        self, dispatch: CredentialDispatch, impl: HookImpl
    ) -> CredentialDecision:
        cached = dispatch.cached_decision(impl.plugin_name)
        if cached is not None:
            return cached

        protected = self.protected_fields_for(dispatch.hook_name)
        requested = tuple(
            field_name
            for field_name in (*impl.argnames, *impl.kwargnames)
            if field_name in protected and field_name in dispatch.kwargs
        )
        credential, failure, rule, reason = self._resolve_rule(
            impl.plugin_name, dispatch.hook_name
        )
        granted: set[str] = set()
        denied: set[str] = set()
        for field_name in requested:
            if (
                rule == RULE_APPROVED_FIELD
                and credential is not None
                and credential.allows_field(field_name)
            ):
                granted.add(field_name)
            else:
                denied.add(field_name)
                if rule == RULE_APPROVED_FIELD:
                    rule = RULE_FIELD_SCOPE
                    reason = (
                        f"platform approval does not include field {field_name!r} "
                        f"for instance {credential.instance_id!r}"
                    )

        decision = CredentialDecision(
            plugin_name=impl.plugin_name,
            hook_name=dispatch.hook_name,
            allowed=not denied,
            rule=rule,
            reason=reason,
            instance_id=credential.instance_id if credential is not None else None,
            business_name=credential.business_name if credential is not None else None,
            granted_fields=frozenset(granted),
            denied_fields=frozenset(denied),
        )
        dispatch.remember_decision(impl.plugin_name, decision)
        self._decisions.append(decision)
        self.audit_log.add(
            "credential-decision",
            f"{impl.plugin_name!r} on {dispatch.hook_name!r}: {rule}",
            instance_id=decision.instance_id,
            business_name=decision.business_name,
            plugin_name=impl.plugin_name,
            hook_name=dispatch.hook_name,
            rule=rule,
            allowed=decision.allowed,
            details={
                "granted_fields": sorted(decision.granted_fields),
                "denied_fields": sorted(decision.denied_fields),
                "reason": reason,
                "load_failure": failure.as_dict() if failure is not None else None,
            },
        )
        return decision


class CredentialDispatch:
    """Per-call projection context for one hook execution."""

    __slots__ = ("_decisions", "hook_name", "kwargs", "registry")

    def __init__(
        self,
        registry: CredentialRegistry,
        hook_name: str,
        methods: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> None:
        self.registry: Final = registry
        self.hook_name: Final = hook_name
        self.kwargs: Final[Mapping[str, object]] = MappingProxyType(dict(kwargs))
        self._decisions: dict[str, CredentialDecision] = {}

    def cached_decision(self, plugin_name: str) -> CredentialDecision | None:
        return self._decisions.get(plugin_name)

    def remember_decision(self, plugin_name: str, decision: CredentialDecision) -> None:
        self._decisions[plugin_name] = decision

    def project(self, hook_impl: HookImpl, argname: str, value: object) -> object:
        protected = self.registry.protected_fields_for(self.hook_name)
        if argname not in protected:
            return value
        decision = self.registry.decision_for(self, hook_impl)
        if argname in decision.granted_fields:
            return value
        self.registry.audit_log.add(
            "field-redacted",
            f"protected field {argname!r} withheld from {hook_impl.plugin_name!r}",
            instance_id=decision.instance_id,
            business_name=decision.business_name,
            plugin_name=hook_impl.plugin_name,
            hook_name=self.hook_name,
            rule=decision.rule,
            allowed=False,
            details={"field": argname},
        )
        return self.registry._redaction_value


@contextmanager
def credential_dispatch(
    registry: CredentialRegistry,
    hook_name: str,
    methods: Sequence[HookImpl],
    kwargs: Mapping[str, object],
) -> Any:
    dispatch = CredentialDispatch(registry, hook_name, methods, kwargs)
    token = _ACTIVE_DISPATCH.set(dispatch)
    try:
        yield dispatch
    finally:
        _ACTIVE_DISPATCH.reset(token)


def project_hook_argument(hook_impl: HookImpl, argname: str, value: object) -> object:
    dispatch = _ACTIVE_DISPATCH.get()
    if dispatch is None:
        return value
    return dispatch.project(hook_impl, argname, value)


CredentialManager = CredentialRegistry
CredentialPolicy = CredentialRegistry
LoadedCredential = LoadCredential
