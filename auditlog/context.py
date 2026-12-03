import contextlib
import time
import uuid
from contextvars import ContextVar
from functools import partial

from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save

from auditlog import get_logentry_model
from auditlog.delegation import (
    DelegationCredential as DelegationCredential,
    apply_delegation_to_instance,
    get_active_delegation,
    normalize_delegation,
    reset_active_delegation,
    set_active_delegation,
)

auditlog_value = ContextVar("auditlog_value")
auditlog_disabled = ContextVar("auditlog_disabled", default=False)


@contextlib.contextmanager
def set_actor(
    actor, remote_addr=None, remote_port=None, *, delegation=None, **delegation_kwargs
):
    context_data = {
        "actor": actor,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
    }
    credential = normalize_delegation(delegation, **delegation_kwargs)
    if credential is not None:
        context_data["delegation"] = credential
    with call_context_manager(context_data):
        yield


@contextlib.contextmanager
def set_delegation(
    credential=None,
    *,
    initiator=None,
    responsible_actor=None,
    delegated_actor=None,
    delegatee=None,
    actor=None,
    on_behalf_of=None,
    delegator=None,
    reason=None,
    scope=None,
    metadata=None,
    source=None,
    remote_addr=None,
    remote_port=None,
):
    """Bind optional delegation roles to audit log entries."""
    responsible = (
        responsible_actor or delegated_actor or delegatee or on_behalf_of or actor
    )
    credential = normalize_delegation(
        credential,
        initiator=initiator or delegator,
        responsible_actor=responsible,
        reason=reason,
        scope=scope,
        metadata=metadata,
        source=source,
    )
    context_data = {"delegation": credential}
    if remote_addr is not None:
        context_data["remote_addr"] = remote_addr
    if remote_port is not None:
        context_data["remote_port"] = remote_port

    context_token = set_active_delegation(credential)
    try:
        with call_context_manager(context_data):
            yield credential
    finally:
        reset_active_delegation(context_token)


def capture_delegation():
    """Return the delegation credential active in the current context."""
    credential = get_active_delegation()
    if credential is not None:
        return credential
    try:
        context_data = auditlog_value.get()
    except LookupError:
        return None
    return normalize_delegation(context_data.get("delegation"))


def get_delegation():
    """Return the active delegation credential."""
    return capture_delegation()


@contextlib.contextmanager
def bind_delegation(credential, **kwargs):
    """Bind a captured credential in another execution context."""
    with set_delegation(credential, **kwargs) as active_credential:
        yield active_credential


@contextlib.contextmanager
def set_extra_data(context_data):
    with call_context_manager(context_data):
        yield


@contextlib.contextmanager
def call_context_manager(context_data):
    """Connect a signal receiver with current user attached."""
    LogEntry = get_logentry_model()
    # Initialize thread local storage
    context_data["signal_duid"] = ("set_actor", time.time(), uuid.uuid4().hex)
    context_token = auditlog_value.set(context_data)

    # Connect signal for automatic logging
    set_extra_data = partial(
        _set_extra_data,
        signal_duid=context_data["signal_duid"],
    )
    pre_save.connect(
        set_extra_data,
        sender=LogEntry,
        dispatch_uid=context_data["signal_duid"],
        weak=False,
    )

    try:
        yield
    finally:
        pre_save.disconnect(
            sender=LogEntry,
            dispatch_uid=context_data["signal_duid"],
        )
        auditlog_value.reset(context_token)


def _set_actor(auditlog, instance, sender):
    LogEntry = get_logentry_model()
    auth_user_model = get_user_model()
    if "actor" in auditlog:
        actor = auditlog.get("actor")
        if (
            sender == LogEntry
            and isinstance(actor, auth_user_model)
            and getattr(instance, "actor_id", None) is None
        ):
            instance.actor = actor
            instance.actor_email = getattr(actor, "email", None)


def _set_extra_data(sender, instance, signal_duid, **kwargs):
    """Signal receiver with extra 'user' and 'signal_duid' kwargs.

    This function becomes a valid signal receiver when it is curried with the actor and a dispatch id.
    """
    LogEntry = get_logentry_model()
    try:
        auditlog = auditlog_value.get()
    except LookupError:
        pass
    else:
        if signal_duid != auditlog["signal_duid"]:
            return

        apply_delegation_to_instance(instance, auditlog.get("delegation"))
        _set_actor(auditlog, instance, sender)

        for key in auditlog:
            if key in {"actor", "delegation", "signal_duid"}:
                continue
            if hasattr(LogEntry, key):
                if callable(auditlog[key]):
                    setattr(instance, key, auditlog[key]())
                else:
                    setattr(instance, key, auditlog[key])


@contextlib.contextmanager
def disable_auditlog():
    token = auditlog_disabled.set(True)
    try:
        yield
    finally:
        try:
            auditlog_disabled.reset(token)
        except LookupError:
            pass
