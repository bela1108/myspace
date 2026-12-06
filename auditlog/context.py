import contextlib
import time
import uuid
from contextvars import ContextVar
from functools import partial

from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save

from auditlog import get_logentry_model
from auditlog.attribution import (
    DEFAULT_SEAT_CREDENTIAL_TTL,
    SeatCredential,
    attribution_from_source,
    resolve_context_attribution,
)

auditlog_value = ContextVar("auditlog_value")
auditlog_disabled = ContextVar("auditlog_disabled", default=False)

_INTERNAL_CONTEXT_KEYS = {
    "signal_duid",
    "attribution_source",
    "attribution_clock",
}


@contextlib.contextmanager
def set_actor(actor, remote_addr=None, remote_port=None):
    context_data = {
        "actor": actor,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
    }
    with context_layer(context_data) as layer:
        yield layer


@contextlib.contextmanager
def set_extra_data(context_data):
    with context_layer(dict(context_data)) as layer:
        yield layer


@contextlib.contextmanager
def call_context_manager(context_data):
    """Backward-compatible context manager around one audit context layer."""
    with context_layer(dict(context_data)) as layer:
        yield layer


@contextlib.contextmanager
def context_layer(context_data):
    """Push one attribution layer and connect its scoped receiver."""
    LogEntry = get_logentry_model()
    context_data["signal_duid"] = (
        "auditlog-context",
        time.time_ns(),
        uuid.uuid4().hex,
    )
    token = auditlog_value.set(context_data)
    receiver = partial(_set_extra_data, signal_duid=context_data["signal_duid"])
    pre_save.connect(
        receiver,
        sender=LogEntry,
        dispatch_uid=context_data["signal_duid"],
        weak=False,
    )

    try:
        yield context_data
    finally:
        with contextlib.suppress(Exception):
            pre_save.disconnect(
                sender=LogEntry,
                dispatch_uid=context_data["signal_duid"],
            )
        auditlog_value.reset(token)


@contextlib.contextmanager
def set_seat_context(
    credential=None,
    *,
    actor=None,
    seat_id=None,
    representative=None,
    issued_at=None,
    expires_at=None,
    ttl=DEFAULT_SEAT_CREDENTIAL_TTL,
    clock=None,
):
    """Run a block with a time-boxed duty-seat operator credential."""
    if credential is None:
        if seat_id is None or issued_at is None:
            raise ValueError("Provide a SeatCredential or both seat_id and issued_at.")
        credential = SeatCredential(
            seat_id=seat_id,
            issued_at=issued_at,
            representative=representative,
            expires_at=expires_at,
            ttl=ttl,
        )
    elif not isinstance(credential, SeatCredential):
        credential = attribution_from_source(credential, actor=actor, clock=clock)

    context_data = {"attribution_source": credential}
    if actor is not None:
        context_data["actor"] = actor
    if clock is not None:
        context_data["attribution_clock"] = clock

    with context_layer(context_data):
        yield get_active_attribution()


set_operator_context = set_seat_context
set_operator_attribution = set_seat_context


def get_current_context_data():
    try:
        return auditlog_value.get()
    except LookupError:
        return None


def get_active_attribution(now=None):
    context_data = get_current_context_data()
    if context_data is None:
        return None
    return resolve_context_attribution(context_data, now=now)


def apply_active_attribution_to_kwargs(kwargs, model=None):
    """Add context attribution defaults at the log manager entry point."""
    decision = get_active_attribution()
    if decision is None:
        return kwargs
    for field_name, value in decision.log_kwargs(model).items():
        kwargs.setdefault(field_name, value)
    return kwargs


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

    This receiver applies the current top context layer and its attribution.
    """
    LogEntry = get_logentry_model()
    try:
        auditlog = auditlog_value.get()
    except LookupError:
        return

    if signal_duid != auditlog["signal_duid"]:
        return

    _set_actor(auditlog, instance, sender)
    _apply_attribution(auditlog, instance)

    for key in auditlog:
        if key == "actor" or key in _INTERNAL_CONTEXT_KEYS:
            continue
        if hasattr(LogEntry, key):
            value = auditlog[key]
            if callable(value):
                setattr(instance, key, value())
            else:
                setattr(instance, key, value)


def _apply_attribution(auditlog, instance):
    decision = resolve_context_attribution(auditlog)
    decision.apply_to_instance(
        instance, enforce=bool(auditlog.get("attribution_source"))
    )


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
