"""Tenant-scoped notification approvals with Bleach provenance.

The classes in this module sit on top of :class:`bleach.sanitizer.Cleaner` and
:class:`bleach.linkifier.Linker`.  They are intended for applications where
several backends share cleaning and template configuration, but each backend
must use its own link callbacks and only publish content approved for its own
tenant.

An approval records the cleaner configuration, callback group, template
fragment, and final content digest that produced it.  The optional
:class:`ReleaseCredential` is an HMAC-authenticated copy of that record.  A
consumer validates the credential and its own tenant scope before sending.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import marshal
import secrets
from functools import partial
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from threading import RLock
from types import MappingProxyType
from typing import Any

from bleach.linkifier import Linker
from bleach.sanitizer import Cleaner


class NotificationAuthorizationError(PermissionError):
    """Base error for an approval that cannot be published by a consumer."""


class TenantMismatch(NotificationAuthorizationError):
    """The approval belongs to a different tenant."""


class ScopeMismatch(NotificationAuthorizationError):
    """The approval uses a callback group or template outside the consumer's scope."""


class CredentialError(NotificationAuthorizationError):
    """A release credential is missing, malformed, or has an invalid signature."""


class ConfigurationChanged(NotificationAuthorizationError):
    """The shared Bleach configuration changed after the approval was issued."""


def _canonical(value: Any) -> Any:
    """Converts configuration values to a stable JSON-compatible representation."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value

    if isinstance(value, Mapping):
        return {str(key): _canonical(val) for key, val in value.items()}

    if isinstance(value, (set, frozenset)):
        return sorted((_canonical(item) for item in value), key=repr)

    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]

    if callable(value):
        return {"callable": _callable_identity(value)}

    if hasattr(value, "__dict__"):
        return {
            "type": type(value).__qualname__,
            "state": _canonical(vars(value)),
        }

    return repr(value)


def _callable_identity(value: Callable[..., Any]) -> dict[str, Any]:
    """Returns a process-independent identity for common callable shapes."""
    module = getattr(value, "__module__", type(value).__module__)
    qualname = getattr(value, "__qualname__", type(value).__qualname__)

    if isinstance(value, partial):
        return {
            "module": module,
            "qualname": qualname,
            "partial": {
                "func": _canonical(value.func),
                "args": _canonical(value.args),
                "keywords": _canonical(value.keywords),
            },
        }

    if inspect.ismethod(value):
        owner = None
        if not inspect.ismodule(value.__self__):
            owner = _canonical(value.__self__)
        return {
            "module": module,
            "qualname": qualname,
            "method": _callable_identity(value.__func__),
            "owner": owner,
        }

    if inspect.isfunction(value):
        code = value.__code__
        closure = []
        for cell in value.__closure__ or ():
            try:
                closure.append(_canonical(cell.cell_contents))
            except ValueError:
                closure.append(None)
        return {
            "module": module,
            "qualname": qualname,
            "code": hashlib.sha256(marshal.dumps(code)).hexdigest(),
            "defaults": _canonical(value.__defaults__),
            "kwdefaults": _canonical(value.__kwdefaults__),
            "closure": closure,
        }

    if inspect.isclass(value) or inspect.isbuiltin(value):
        return {"module": module, "qualname": qualname}

    return {
        "module": module,
        "qualname": qualname,
        "state": _canonical(vars(value)) if hasattr(value, "__dict__") else None,
    }


def _digest(value: Any) -> str:
    encoded = json.dumps(
        _canonical(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _callback_name(callback: Callable[..., Any]) -> str:
    module = getattr(callback, "__module__", type(callback).__module__)
    qualname = getattr(callback, "__qualname__", type(callback).__qualname__)
    return f"{module}.{qualname}"


def _cleaner_digest(cleaner: Cleaner) -> str:
    return _digest(
        {
            "tags": _canonical(cleaner.tags),
            "attributes": _canonical(cleaner.attributes),
            "protocols": _canonical(cleaner.protocols),
            "strip": cleaner.strip,
            "strip_comments": cleaner.strip_comments,
            "filters": [_canonical(filter_class) for filter_class in cleaner.filters],
            "css_sanitizer": _canonical(cleaner.css_sanitizer),
        }
    )


@dataclass(frozen=True)
class TemplateFragment:
    """A named, trusted notification template fragment.

    ``fragment`` must contain exactly one ``placeholder``.  The placeholder is
    replaced with the cleaned and linkified notification body.
    """

    name: str
    fragment: str
    placeholder: str = "{{content}}"

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("template name must not be empty")
        if not self.fragment:
            raise ValueError("template fragment must not be empty")
        if not self.placeholder:
            raise ValueError("template placeholder must not be empty")
        if self.fragment.count(self.placeholder) != 1:
            raise ValueError("template fragment must contain exactly one placeholder")

    @property
    def digest(self) -> str:
        return _digest(
            {
                "name": self.name,
                "fragment": self.fragment,
                "placeholder": self.placeholder,
            }
        )

    def render(self, content: str) -> str:
        return self.fragment.replace(self.placeholder, content)


@dataclass(frozen=True)
class CallbackGroup:
    """An immutable set of link callbacks with a stable name."""

    name: str
    callbacks: tuple[Callable[..., Any], ...]

    def __init__(self, name: str, callbacks: Iterable[Callable[..., Any]]):
        if not name:
            raise ValueError("callback group name must not be empty")

        callbacks = tuple(callbacks)
        if not all(callable(callback) for callback in callbacks):
            raise TypeError("callback group members must be callable")

        object.__setattr__(self, "name", name)
        object.__setattr__(self, "callbacks", callbacks)

    @property
    def callback_names(self) -> tuple[str, ...]:
        return tuple(_callback_name(callback) for callback in self.callbacks)

    @property
    def digest(self) -> str:
        return _digest(
            {
                "name": self.name,
                "callbacks": [_canonical(callback) for callback in self.callbacks],
            }
        )


@dataclass(frozen=True)
class Notification:
    """Content produced by one backend before it is approved for release."""

    tenant_id: str
    backend_id: str
    cleaner_id: str
    cleaner_digest: str
    callback_group: str
    callbacks_digest: str
    callback_names: tuple[str, ...]
    template_name: str
    template_digest: str
    content: str
    content_digest: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "content_digest", _digest(self.content))

    @property
    def config_digest(self) -> str:
        return _digest(
            {
                "cleaner_id": self.cleaner_id,
                "cleaner_digest": self.cleaner_digest,
                "callback_group": self.callback_group,
                "callbacks_digest": self.callbacks_digest,
                "callback_names": self.callback_names,
                "template_name": self.template_name,
                "template_digest": self.template_digest,
            }
        )

    @property
    def provenance(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "backend_id": self.backend_id,
            "cleaner_id": self.cleaner_id,
            "cleaner_digest": self.cleaner_digest,
            "callback_group": self.callback_group,
            "callbacks_digest": self.callbacks_digest,
            "callback_names": self.callback_names,
            "template_name": self.template_name,
            "template_digest": self.template_digest,
            "content_digest": self.content_digest,
            "config_digest": self.config_digest,
        }


@dataclass(frozen=True)
class ReleaseCredential:
    """An HMAC-authenticated record of the configuration used to approve content."""

    schema_version: int
    issuer: str
    approval_id: str
    tenant_id: str
    backend_id: str
    cleaner_id: str
    cleaner_digest: str
    callback_group: str
    callbacks_digest: str
    callback_names: tuple[str, ...]
    template_name: str
    template_digest: str
    content_digest: str
    config_digest: str
    signature: str

    @property
    def signed_fields(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "issuer": self.issuer,
            "approval_id": self.approval_id,
            "tenant_id": self.tenant_id,
            "backend_id": self.backend_id,
            "cleaner_id": self.cleaner_id,
            "cleaner_digest": self.cleaner_digest,
            "callback_group": self.callback_group,
            "callbacks_digest": self.callbacks_digest,
            "callback_names": self.callback_names,
            "template_name": self.template_name,
            "template_digest": self.template_digest,
            "content_digest": self.content_digest,
            "config_digest": self.config_digest,
        }

    @property
    def provenance(self) -> dict[str, Any]:
        return {**self.signed_fields, "signature": self.signature}


@dataclass(frozen=True)
class ApprovedNotification:
    """A notification that may be released by the backend that approved it."""

    notification: Notification
    approval_id: str
    credential: ReleaseCredential | None = None

    @property
    def content(self) -> str:
        return self.notification.content

    @property
    def tenant_id(self) -> str:
        return self.notification.tenant_id

    @property
    def provenance(self) -> dict[str, Any]:
        record = self.notification.provenance
        record["approval_id"] = self.approval_id
        if self.credential is not None:
            record["credential"] = self.credential.provenance
        return record


class NotificationPipeline:
    """Shared Bleach configuration used to compose tenant-scoped notifications.

    The cleaner, callback groups, and templates are snapshotted when the
    pipeline is created.  Callers cannot change the callback or template
    registries afterwards, and a cleaner mutation invalidates existing
    approvals at publish time.

    The cleaner's parser is stateful, so composition is serialized around that
    one shared operation.  Each composition uses a fresh :class:`Linker`.
    """

    credential_schema = 1

    def __init__(
        self,
        cleaner: Cleaner,
        *,
        cleaner_id: str,
        callback_groups: Mapping[str, Iterable[Callable[..., Any]] | CallbackGroup],
        templates: Mapping[str, TemplateFragment],
        signing_key: bytes | None = None,
        issuer: str | None = None,
    ) -> None:
        if not cleaner_id:
            raise ValueError("cleaner_id must not be empty")

        groups = {}
        for name, group in callback_groups.items():
            if isinstance(group, CallbackGroup):
                callback_group = group
            else:
                callback_group = CallbackGroup(name, group)
            if callback_group.name != name:
                raise ValueError("callback group mapping key must match its name")
            groups[name] = callback_group

        if not groups:
            raise ValueError("at least one callback group is required")

        for name, template in templates.items():
            if not isinstance(template, TemplateFragment):
                raise TypeError("templates must contain TemplateFragment values")
            if template.name != name:
                raise ValueError("template mapping key must match its name")

        template_map = dict(templates)
        if not template_map:
            raise ValueError("at least one template is required")

        self._cleaner = cleaner
        self._cleaner_id = cleaner_id
        self._cleaner_digest = _cleaner_digest(cleaner)
        self._callback_groups = MappingProxyType(groups)
        self._templates = MappingProxyType(template_map)
        self._secret = signing_key or secrets.token_bytes(32)
        self._issuer = issuer or secrets.token_urlsafe(16)
        self._clean_lock = RLock()

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def cleaner_id(self) -> str:
        return self._cleaner_id

    @property
    def cleaner_digest(self) -> str:
        return self._cleaner_digest

    def backend(
        self, tenant_id: str, *, callback_group: str, template: str
    ) -> NotificationBackend:
        """Returns a tenant-bound view using one callback group and template."""
        return NotificationBackend(self, tenant_id, callback_group, template)

    def _compose(
        self,
        text: str,
        callback_group: CallbackGroup,
        template: TemplateFragment,
    ) -> str:
        with self._clean_lock:
            cleaned = self._cleaner.clean(text)

        rendered = template.render(cleaned)
        linker = Linker(callbacks=callback_group.callbacks)
        return linker.linkify(rendered)

    def _assert_current(self, notification: Notification) -> None:
        if _cleaner_digest(self._cleaner) != notification.cleaner_digest:
            raise ConfigurationChanged(
                "the cleaner configuration changed after the notification was approved"
            )

        group = self._callback_groups.get(notification.callback_group)
        if group is None or group.digest != notification.callbacks_digest:
            raise ScopeMismatch(
                "the callback group is no longer registered with this pipeline"
            )

        template = self._templates.get(notification.template_name)
        if template is None or template.digest != notification.template_digest:
            raise ScopeMismatch(
                "the template fragment is no longer registered with this pipeline"
            )

    def _sign(self, fields: Mapping[str, Any]) -> str:
        encoded = json.dumps(
            _canonical(fields), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hmac.new(self._secret, encoded, hashlib.sha256).hexdigest()

    def _issue_credential(
        self, notification: Notification, approval_id: str
    ) -> ReleaseCredential:
        fields = {
            "schema_version": self.credential_schema,
            "issuer": self._issuer,
            "approval_id": approval_id,
            "tenant_id": notification.tenant_id,
            "backend_id": notification.backend_id,
            "cleaner_id": notification.cleaner_id,
            "cleaner_digest": notification.cleaner_digest,
            "callback_group": notification.callback_group,
            "callbacks_digest": notification.callbacks_digest,
            "callback_names": notification.callback_names,
            "template_name": notification.template_name,
            "template_digest": notification.template_digest,
            "content_digest": notification.content_digest,
            "config_digest": notification.config_digest,
        }
        return ReleaseCredential(**fields, signature=self._sign(fields))

    def _verify_credential(
        self, credential: ReleaseCredential, approval: ApprovedNotification
    ) -> None:
        expected_signature = self._sign(credential.signed_fields)
        if not hmac.compare_digest(credential.signature, expected_signature):
            raise CredentialError("release credential signature is invalid")

        notification = approval.notification
        bindings = {
            "schema_version": (credential.schema_version, self.credential_schema),
            "issuer": (credential.issuer, self._issuer),
            "approval_id": (credential.approval_id, approval.approval_id),
            "tenant_id": (credential.tenant_id, notification.tenant_id),
            "backend_id": (credential.backend_id, notification.backend_id),
            "cleaner_id": (credential.cleaner_id, notification.cleaner_id),
            "cleaner_digest": (credential.cleaner_digest, notification.cleaner_digest),
            "callback_group": (
                credential.callback_group,
                notification.callback_group,
            ),
            "callbacks_digest": (
                credential.callbacks_digest,
                notification.callbacks_digest,
            ),
            "callback_names": (
                credential.callback_names,
                notification.callback_names,
            ),
            "template_name": (credential.template_name, notification.template_name),
            "template_digest": (
                credential.template_digest,
                notification.template_digest,
            ),
            "content_digest": (credential.content_digest, notification.content_digest),
            "config_digest": (credential.config_digest, notification.config_digest),
        }
        for field_name, (left, right) in bindings.items():
            if not hmac.compare_digest(str(left), str(right)):
                raise CredentialError(
                    f"release credential does not match approved {field_name}"
                )

        self._assert_current(notification)


class NotificationBackend:
    """A tenant's composition and approval entry point."""

    def __init__(
        self,
        pipeline: NotificationPipeline,
        tenant_id: str,
        callback_group: str,
        template: str,
    ) -> None:
        if not tenant_id:
            raise ValueError("tenant_id must not be empty")
        if callback_group not in pipeline._callback_groups:
            raise ValueError(f"unknown callback group: {callback_group!r}")
        if template not in pipeline._templates:
            raise ValueError(f"unknown template: {template!r}")

        self._pipeline = pipeline
        self.tenant_id = tenant_id
        self.callback_group = callback_group
        self.template_name = template
        self._group = pipeline._callback_groups[callback_group]
        self._template = pipeline._templates[template]
        self.backend_id = _digest(
            {
                "issuer": pipeline.issuer,
                "tenant_id": tenant_id,
                "callback_group": callback_group,
                "template": template,
            }
        )[:32]

    @property
    def cleaner_id(self) -> str:
        return self._pipeline.cleaner_id

    def notify(self, text: str) -> Notification:
        """Cleans, templates, and linkifies text under this backend's scope."""
        content = self._pipeline._compose(text, self._group, self._template)
        return Notification(
            tenant_id=self.tenant_id,
            backend_id=self.backend_id,
            cleaner_id=self._pipeline.cleaner_id,
            cleaner_digest=self._pipeline.cleaner_digest,
            callback_group=self.callback_group,
            callbacks_digest=self._group.digest,
            callback_names=self._group.callback_names,
            template_name=self.template_name,
            template_digest=self._template.digest,
            content=content,
        )

    def approve(
        self,
        notification: Notification,
        *,
        issue_credential: bool = True,
        approval_id: str | None = None,
    ) -> ApprovedNotification:
        """Approves content produced by this backend.

        A credential is issued by default.  Set ``issue_credential=False`` when
        an in-process consumer uses the approval object directly and does not
        need portable provenance.
        """
        if not isinstance(notification, Notification):
            raise TypeError("notification must be a Notification")
        if notification.tenant_id != self.tenant_id:
            raise TenantMismatch("cannot approve another tenant's notification")
        if notification.backend_id != self.backend_id:
            raise ScopeMismatch(
                "notification was produced by a different backend scope"
            )

        self._pipeline._assert_current(notification)
        approval_id = approval_id or secrets.token_urlsafe(24)
        credential = None
        if issue_credential:
            credential = self._pipeline._issue_credential(notification, approval_id)

        return ApprovedNotification(
            notification=notification,
            approval_id=approval_id,
            credential=credential,
        )

    def consumer(self, *, require_credential: bool = True) -> NotificationConsumer:
        return NotificationConsumer(self, require_credential=require_credential)


class NotificationConsumer:
    """A tenant-bound asynchronous consumer that validates approvals before sending."""

    def __init__(
        self, backend: NotificationBackend, *, require_credential: bool = True
    ) -> None:
        self._backend = backend
        self._pipeline = backend._pipeline
        self.tenant_id = backend.tenant_id
        self.callback_group = backend.callback_group
        self.template_name = backend.template_name
        self.backend_id = backend.backend_id
        self.require_credential = require_credential
        self.sent: list[dict[str, Any]] = []

    def _authorize(
        self, approval: ApprovedNotification, credential: ReleaseCredential | None
    ) -> None:
        if not isinstance(approval, ApprovedNotification):
            raise TypeError("approval must be an ApprovedNotification")

        notification = approval.notification
        if notification.tenant_id != self.tenant_id:
            raise TenantMismatch(
                f"tenant {notification.tenant_id!r} cannot publish for "
                f"tenant {self.tenant_id!r}"
            )
        if (
            notification.backend_id != self.backend_id
            or notification.callback_group != self.callback_group
            or notification.template_name != self.template_name
        ):
            raise ScopeMismatch("approval is outside this consumer's release scope")

        self._pipeline._assert_current(notification)

        selected = credential
        if selected is None:
            selected = approval.credential
        elif approval.credential is not None and (
            selected.signature != approval.credential.signature
        ):
            raise CredentialError(
                "explicit credential differs from the approval credential"
            )

        if selected is None:
            if self.require_credential:
                raise CredentialError("this consumer requires a release credential")
            return

        self._pipeline._verify_credential(selected, approval)

    async def publish(
        self,
        approval: ApprovedNotification,
        *,
        credential: ReleaseCredential | None = None,
        transport: Callable[[dict[str, Any]], Awaitable[Any] | Any] | None = None,
    ) -> dict[str, Any]:
        """Validates an approval and sends its frozen payload.

        ``transport`` may be sync or async.  If it is omitted, the payload is
        recorded in :attr:`sent` without performing network I/O.
        """
        self._authorize(approval, credential)
        payload = {
            "tenant_id": approval.tenant_id,
            "approval_id": approval.approval_id,
            "content": approval.content,
            "provenance": approval.provenance,
        }

        if transport is not None:
            result = transport(payload)
            if inspect.isawaitable(result):
                await result

        self.sent.append(payload)
        return payload
