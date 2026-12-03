from __future__ import annotations

import base64
import json
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from django.conf import settings
from django.utils.module_loading import import_string

DELEGATION_VERSION = 1
DELEGATION_HEADER_SETTING = "AUDITLOG_DELEGATION_HEADER"
DELEGATION_GETTER_SETTING = "AUDITLOG_DELEGATION_CREDENTIAL_GETTER"

active_delegation_context: ContextVar[DelegationCredential | None] = ContextVar(
    "auditlog_active_delegation", default=None
)
cid_delegation_context: ContextVar[DelegationCredential | None] = ContextVar(
    "auditlog_cid_delegation", default=None
)


class DelegationCredentialError(ValueError):
    """Raised when a delegation credential cannot be decoded or normalized."""


@dataclass(frozen=True)
class UserReference:
    """A database-independent snapshot of a user role in a delegation."""

    id: Any = None
    email: str | None = None
    username: str | None = None
    display_name: str | None = None

    @classmethod
    def coerce(cls, value: Any) -> UserReference | None:
        if value is None or isinstance(value, cls):
            return value

        if isinstance(value, Mapping):
            return cls(
                id=value.get("id", value.get("pk", value.get("user_id"))),
                email=value.get("email", value.get("user_email")),
                username=value.get("username", value.get("user_name")),
                display_name=value.get(
                    "display_name",
                    value.get("full_name", value.get("name")),
                ),
            )

        if hasattr(value, "_meta") and hasattr(value, "pk"):
            username = getattr(value, "username", None)
            if username is None:
                username_field = getattr(value._meta.model, "USERNAME_FIELD", None)
                if username_field:
                    username = getattr(value, username_field, None)

            display_name = None
            for method_name in ("get_full_name", "get_short_name"):
                method = getattr(value, method_name, None)
                if callable(method):
                    display_name = method()
                    if display_name:
                        break
            if not display_name:
                display_name = str(value)

            return cls(
                id=getattr(value, "pk", None),
                email=getattr(value, "email", None),
                username=username,
                display_name=display_name,
            )

        if isinstance(value, (str, int, uuid.UUID)):
            email = value if isinstance(value, str) and "@" in value else None
            return cls(id=None if email else value, email=email)

        if hasattr(value, "id") or hasattr(value, "pk"):
            return cls(
                id=getattr(value, "id", getattr(value, "pk", None)),
                email=getattr(value, "email", None),
                username=getattr(value, "username", None),
                display_name=getattr(value, "display_name", None),
            )

        raise DelegationCredentialError(
            f"Cannot convert {type(value).__name__!r} into a user reference"
        )

    def as_dict(self) -> dict[str, Any]:
        return {key: value for key, value in self.__dict__.items() if value is not None}


class DelegationCredential:
    """Optional evidence for the two human roles in a proxied operation."""

    def __init__(
        self,
        *,
        initiator: Any = None,
        responsible_actor: Any = None,
        credential_id: str | None = None,
        reason: str | None = None,
        scope: Mapping[str, Any] | None = None,
        metadata: Mapping[str, Any] | None = None,
        source: str = "context",
        issued_at: Any = None,
        expires_at: Any = None,
        **aliases: Any,
    ) -> None:
        initiator_value = initiator
        for alias_name in ("delegator", "delegated_by"):
            if initiator_value is None:
                initiator_value = aliases.pop(alias_name, None)
            else:
                aliases.pop(alias_name, None)

        responsible_value = responsible_actor
        for alias_name in (
            "delegated_actor",
            "delegatee",
            "on_behalf_of",
            "delegated_to",
            "actor",
        ):
            if responsible_value is None:
                responsible_value = aliases.pop(alias_name, None)
            else:
                aliases.pop(alias_name, None)

        self.initiator = UserReference.coerce(initiator_value)
        self.responsible_actor = UserReference.coerce(responsible_value)
        self.credential_id = credential_id or f"delegation_{uuid.uuid4().hex}"
        self.reason = reason
        self.scope = dict(scope) if isinstance(scope, Mapping) else scope
        self.metadata = dict(metadata) if isinstance(metadata, Mapping) else {}
        self.source = source or "context"
        self.issued_at = issued_at
        self.expires_at = expires_at
        if aliases:
            self.metadata.update(aliases)

    @property
    def delegator(self) -> UserReference | None:
        return self.initiator

    @property
    def delegated_by(self) -> UserReference | None:
        return self.initiator

    @property
    def delegated_actor(self) -> UserReference | None:
        return self.responsible_actor

    @property
    def delegatee(self) -> UserReference | None:
        return self.responsible_actor

    @property
    def on_behalf_of(self) -> UserReference | None:
        return self.responsible_actor

    def to_dict(self) -> dict[str, Any]:
        initiator = self.initiator.as_dict() if self.initiator else None
        responsible = (
            self.responsible_actor.as_dict() if self.responsible_actor else None
        )
        return {
            "version": DELEGATION_VERSION,
            "credential_id": self.credential_id,
            "source": self.source,
            "issued_at": _json_safe(self.issued_at),
            "expires_at": _json_safe(self.expires_at),
            "initiator": initiator,
            "responsible_actor": responsible,
            "delegator": initiator,
            "delegated_by": initiator,
            "delegated_actor": responsible,
            "delegatee": responsible,
            "on_behalf_of": responsible,
            "reason": self.reason,
            "scope": self.scope,
            "metadata": self.metadata,
        }

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(), ensure_ascii=False, default=str, sort_keys=True
        )

    def encode(self) -> str:
        payload = self.to_json().encode("utf-8")
        return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DelegationCredential:
        if "delegation" in data and isinstance(data["delegation"], Mapping):
            data = data["delegation"]
        known = {
            "initiator",
            "responsible_actor",
            "credential_id",
            "reason",
            "scope",
            "metadata",
            "source",
            "issued_at",
            "expires_at",
            "delegator",
            "delegated_by",
            "delegated_actor",
            "delegatee",
            "on_behalf_of",
            "delegated_to",
            "actor",
        }
        return cls(**{key: value for key, value in data.items() if key in known})

    @classmethod
    def decode(cls, value: Any) -> DelegationCredential | None:
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            return cls.from_dict(value)
        if value is None:
            return None
        if isinstance(value, bytes):
            text = value.decode("utf-8")
        elif isinstance(value, str):
            text = value.strip()
        else:
            raise DelegationCredentialError(
                f"Cannot decode delegation credential of type {type(value).__name__}"
            )
        if not text:
            return None

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            try:
                padded = text + "=" * (-len(text) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
                parsed = json.loads(decoded.decode("utf-8"))
            except (ValueError, json.JSONDecodeError) as exc:
                raise DelegationCredentialError(
                    "Delegation credential is neither JSON nor encoded JSON"
                ) from exc

        if isinstance(parsed, Mapping):
            return cls.from_dict(parsed)
        raise DelegationCredentialError(
            "Decoded delegation credential is not an object"
        )


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def normalize_delegation(
    value: Any = None, **kwargs: Any
) -> DelegationCredential | None:
    effective_kwargs = {key: item for key, item in kwargs.items() if item is not None}
    if value is None:
        if not kwargs:
            return None
        return DelegationCredential(**kwargs)
    if isinstance(value, DelegationCredential):
        if not effective_kwargs:
            return value
        return DelegationCredential.from_dict({**value.to_dict(), **effective_kwargs})
    if isinstance(value, Mapping):
        data = dict(value)
        data.update(effective_kwargs)
        return DelegationCredential.from_dict(data)
    if isinstance(value, (str, bytes)):
        credential = DelegationCredential.decode(value)
        if effective_kwargs and credential is not None:
            credential = DelegationCredential.from_dict(
                {**credential.to_dict(), **effective_kwargs}
            )
        return credential
    if hasattr(value, "to_delegation_credential"):
        return normalize_delegation(value.to_delegation_credential(), **kwargs)
    raise DelegationCredentialError(
        f"Cannot normalize delegation credential of type {type(value).__name__}"
    )


def get_active_delegation() -> DelegationCredential | None:
    return active_delegation_context.get()


def set_active_delegation(credential: Any):
    return active_delegation_context.set(normalize_delegation(credential))


def reset_active_delegation(token: Any) -> None:
    active_delegation_context.reset(token)


def get_cid_delegation() -> DelegationCredential | None:
    return cid_delegation_context.get()


def set_cid_delegation(credential: Any):
    return cid_delegation_context.set(normalize_delegation(credential))


def delegation_field_values(credential: Any) -> dict[str, Any]:
    credential = normalize_delegation(credential)
    if credential is None:
        return {}

    values: dict[str, Any] = {"delegation": credential.to_dict()}
    initiator = credential.initiator
    responsible = credential.responsible_actor

    if initiator is not None and initiator.id is not None:
        values["initiator_id"] = initiator.id
        values["actor_id"] = initiator.id
        if initiator.email:
            values["initiator_email"] = initiator.email
            values["actor_email"] = initiator.email
    elif responsible is not None and responsible.id is not None:
        values["actor_id"] = responsible.id
        if responsible.email:
            values["actor_email"] = responsible.email

    if responsible is not None and responsible.id is not None:
        values["delegated_actor_id"] = responsible.id
        if responsible.email:
            values["delegated_actor_email"] = responsible.email
    return values


def apply_delegation_to_instance(
    instance: Any, credential: Any
) -> DelegationCredential | None:
    credential = normalize_delegation(credential)
    if credential is None:
        return None

    if (
        hasattr(instance, "delegation")
        and getattr(instance, "delegation", None) is None
    ):
        instance.delegation = credential.to_dict()

    initiator = credential.initiator
    responsible = credential.responsible_actor

    if initiator is not None and initiator.id is not None:
        if hasattr(instance, "initiator_id") and not getattr(
            instance, "initiator_id", None
        ):
            instance.initiator_id = initiator.id
        if (
            hasattr(instance, "initiator_email")
            and initiator.email
            and not getattr(instance, "initiator_email", None)
        ):
            instance.initiator_email = initiator.email
        if hasattr(instance, "actor_id") and not getattr(instance, "actor_id", None):
            instance.actor_id = initiator.id
        if (
            hasattr(instance, "actor_email")
            and initiator.email
            and not getattr(instance, "actor_email", None)
        ):
            instance.actor_email = initiator.email

    if responsible is not None and responsible.id is not None:
        if hasattr(instance, "delegated_actor_id") and not getattr(
            instance, "delegated_actor_id", None
        ):
            instance.delegated_actor_id = responsible.id
        if (
            hasattr(instance, "delegated_actor_email")
            and responsible.email
            and not getattr(instance, "delegated_actor_email", None)
        ):
            instance.delegated_actor_email = responsible.email
        if (
            initiator is None
            and hasattr(instance, "actor_id")
            and not getattr(instance, "actor_id", None)
        ):
            instance.actor_id = responsible.id
        if (
            initiator is None
            and hasattr(instance, "actor_email")
            and responsible.email
            and not getattr(instance, "actor_email", None)
        ):
            instance.actor_email = responsible.email

    if (
        hasattr(instance, "initiator_id")
        and not getattr(instance, "initiator_id", None)
        and getattr(instance, "actor_id", None)
    ):
        instance.initiator_id = instance.actor_id
        if hasattr(instance, "initiator_email") and not getattr(
            instance, "initiator_email", None
        ):
            instance.initiator_email = getattr(instance, "actor_email", None)

    return credential


def delegation_from_request(request: Any) -> DelegationCredential | None:
    credential = getattr(request, "auditlog_delegation", None)
    if credential is not None:
        return normalize_delegation(credential)

    getter = getattr(settings, DELEGATION_GETTER_SETTING, None)
    if getter:
        method = import_string(getter) if isinstance(getter, str) else getter
        try:
            credential = method(request)
        except TypeError:
            credential = method()
        if credential is not None:
            return normalize_delegation(credential)

    header_name = getattr(settings, DELEGATION_HEADER_SETTING, None)
    if header_name and request is not None:
        raw_value = None
        headers = getattr(request, "headers", None)
        if headers is not None and header_name in headers:
            raw_value = headers.get(header_name)
        elif header_name in getattr(request, "META", {}):
            raw_value = request.META.get(header_name)
        if raw_value:
            return DelegationCredential.decode(raw_value)

    return None
