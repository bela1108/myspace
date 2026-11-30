import contextlib
import uuid
from contextvars import ContextVar
from functools import partial

from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save

from auditlog import get_logentry_model

auditlog_value = ContextVar("auditlog_value", default=None)
auditlog_disabled = ContextVar("auditlog_disabled", default=False)
_UNSET = object()


@contextlib.contextmanager
def set_actor(actor, remote_addr=_UNSET, remote_port=_UNSET):
    context_data = {"actor": actor}
    if remote_addr is not _UNSET:
        context_data["remote_addr"] = remote_addr
    if remote_port is not _UNSET:
        context_data["remote_port"] = remote_port
    return call_context_manager(context_data)


@contextlib.contextmanager
def set_extra_data(context_data):
    return call_context_manager(context_data)


def call_context_manager(context_data):
    """Connect a signal receiver with current user attached."""
    LogEntry = get_logentry_model()
    # Build on top of the surrounding context so nested context managers can
    # add or override individual values without losing the outer provenance.
    parent_context = auditlog_value.get()
    merged_context = dict(parent_context) if parent_context else {}
    merged_context.update(context_data)
    merged_context["signal_duid"] = ("set_actor", uuid.uuid4().hex)
    token = auditlog_value.set(merged_context)

    # Connect signal for automatic logging
    set_extra_data = partial(
        _set_extra_data,
        signal_duid=merged_context["signal_duid"],
    )
    pre_save.connect(
        set_extra_data,
        sender=LogEntry,
        dispatch_uid=merged_context["signal_duid"],
        weak=False,
    )

    try:
        yield
    finally:
        pre_save.disconnect(
            sender=LogEntry,
            dispatch_uid=merged_context["signal_duid"],
        )
        auditlog_value.reset(token)


def _set_actor(auditlog, instance, sender):
    LogEntry = get_logentry_model()
    auth_user_model = get_user_model()
    if "actor" in auditlog:
        actor = auditlog.get("actor")
        if (
            sender == LogEntry
            and isinstance(actor, auth_user_model)
            and instance.actor is None
        ):
            instance.actor = actor
            instance.actor_email = getattr(actor, "email", None)


def _set_extra_data(sender, instance, signal_duid, **kwargs):
    """Signal receiver with extra 'user' and 'signal_duid' kwargs.

    This function becomes a valid signal receiver when it is curried with the actor and a dispatch id.
    """
    from auditlog.cid import get_cid

    LogEntry = get_logentry_model()
    auditlog = auditlog_value.get()
    if not auditlog or signal_duid != auditlog["signal_duid"]:
        return

    _set_actor(auditlog, instance, sender)

    for key in auditlog:
        if key != "actor" and hasattr(LogEntry, key):
            value = auditlog[key]
            if callable(value):
                value = value()
            if key == "cid" and instance.cid is not None and instance.cid != get_cid():
                # A cid that was set explicitly (or backfilled) is provenance
                # and must not be replaced by the surrounding context.
                continue
            setattr(instance, key, value)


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
