import contextlib
import uuid
from contextvars import ContextVar
from functools import partial

from django.contrib.auth import get_user_model
from django.db import models
from django.db.models.signals import pre_save

from auditlog import get_logentry_model

auditlog_value = ContextVar("auditlog_value")
auditlog_disabled = ContextVar("auditlog_disabled", default=False)

# Parent log entry for records created inside a ``set_parent`` block.  A
# separate ContextVar is used (instead of storing it in ``auditlog_value``) so
# that parent tracking can be nested independently of actor/extra data
# contexts.  ContextVars also give each thread its own value, which is
# important for concurrent background workers.
auditlog_parent = ContextVar("auditlog_parent", default=None)


@contextlib.contextmanager
def set_actor(actor, remote_addr=None, remote_port=None):
    context_data = {
        "actor": actor,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
    }
    return call_context_manager(context_data)


@contextlib.contextmanager
def set_extra_data(context_data):
    return call_context_manager(context_data)


def _resolve_parent(parent):
    """Resolve a parent reference to a LogEntry instance (or ``None``).

    ``set_parent`` accepts a LogEntry directly, an integer primary key, or an
    audited model instance.  For the latter, the object's latest log entry is
    used as the parent event.  ``None`` explicitly marks a record as having no
    parent, which is useful for repair records that must not inherit the
    surrounding context.
    """
    if parent is None:
        return None

    LogEntry = get_logentry_model()
    if isinstance(parent, LogEntry):
        return parent

    if isinstance(parent, models.Model):
        history = getattr(parent, "history", None)
        if history is not None:
            return history.latest()
        raise TypeError(
            "set_parent() requires a LogEntry instance, a model with an "
            "AuditlogHistoryField, a primary key, or None"
        )

    if isinstance(parent, int):
        return LogEntry.objects.get(pk=parent)

    raise TypeError(
        "set_parent() requires a LogEntry instance, a model with an "
        "AuditlogHistoryField, a primary key, or None"
    )


@contextlib.contextmanager
def set_parent(parent=None, **kwargs):
    """Set the parent log entry for audit records created in this context.

    Calls can be nested.  When the inner context exits, the parent from the
    outer context is restored; when the outermost context exits, subsequent
    records have no parent again.
    """
    if parent is None:
        for alias in (
            "parent_log_entry",
            "parent_entry",
            "parent_event",
            "log_entry",
            "entry",
        ):
            if alias in kwargs:
                parent = kwargs.pop(alias)
                break
        for alias in ("parent_log_entry_id", "parent_entry_id", "parent_event_id"):
            if alias in kwargs:
                parent = kwargs.pop(alias)
                break
    if kwargs:
        raise TypeError(
            "set_parent() got unexpected keyword argument(s): "
            + ", ".join(sorted(kwargs))
        )
    resolved_parent = _resolve_parent(parent)
    token = auditlog_parent.set(resolved_parent)
    try:
        yield resolved_parent
    finally:
        auditlog_parent.reset(token)


def get_parent():
    """Return the LogEntry configured as the current parent, if any."""
    return auditlog_parent.get()


# Descriptive alias for callers that prefer to name the referenced object.
set_parent_log_entry = set_parent
set_parent_event = set_parent
parent_context = set_parent


def call_context_manager(context_data):
    """Connect a signal receiver with current user attached."""
    LogEntry = get_logentry_model()
    # Inherit any enclosing context so nested context managers only override
    # the keys they explicitly provide.
    try:
        current_context_data = auditlog_value.get()
    except LookupError:
        current_context_data = {}
    context_data = {**current_context_data, **context_data}

    # Initialize thread local storage
    context_data["signal_duid"] = ("set_actor", uuid.uuid4())
    token = auditlog_value.set(context_data)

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
        try:
            pre_save.disconnect(
                sender=LogEntry, dispatch_uid=context_data["signal_duid"]
            )
        finally:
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
    LogEntry = get_logentry_model()
    try:
        auditlog = auditlog_value.get()
    except LookupError:
        pass
    else:
        if signal_duid != auditlog["signal_duid"]:
            return

        _set_actor(auditlog, instance, sender)

        for key in auditlog:
            if key != "actor" and hasattr(LogEntry, key):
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
