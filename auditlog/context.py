import contextlib
import uuid
from contextvars import ContextVar, Token
from functools import partial

from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save

from auditlog import get_logentry_model

auditlog_value = ContextVar("auditlog_value")
auditlog_disabled = ContextVar("auditlog_disabled", default=False)

# Depth of the currently executing automatic audit pipeline (see
# auditlog.receivers.check_disable). It breaks feedback loops in which
# writing a LogEntry triggers another audited save (for example when the
# audit log model itself is registered, or a pre_log / post_log receiver
# writes audited models).
auditlog_recursion_depth = ContextVar("auditlog_recursion_depth", default=0)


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


@contextlib.contextmanager
def _auditlog_state(disabled: bool):
    """Set the audit-logging switch for the wrapped block.

    The previous value of auditlog_disabled is captured in a ContextVar
    Token and restored exactly on exit, including when the block leaves
    with an exception. Because the switch is a ContextVar, the state is
    scoped to the current thread context or asyncio task and never leaks
    into parallel tasks.
    """
    token: Token[bool] = auditlog_disabled.set(disabled)
    try:
        yield
    finally:
        auditlog_disabled.reset(token)


def call_context_manager(context_data):
    """Connect a signal receiver with current user attached."""
    LogEntry = get_logentry_model()

    # A unique dispatch id per context keeps nested set_actor /
    # set_extra_data blocks from colliding on the shared LogEntry pre_save
    # signal.
    signal_duid = ("set_actor", uuid.uuid4().hex)
    context_data["signal_duid"] = signal_duid

    value_token = auditlog_value.set(context_data)

    # Connect signal for automatic logging
    set_extra_data = partial(
        _set_extra_data,
        signal_duid=context_data["signal_duid"],
    )
    try:
        pre_save.connect(
            set_extra_data,
            sender=LogEntry,
            dispatch_uid=signal_duid,
            weak=False,
        )
        try:
            yield
        finally:
            # Disconnect the receiver owned by this context and restore the
            # previous context value, so nested blocks (and exceptional
            # exits) hand the enclosing middleware / set_actor context back
            # intact.
            pre_save.disconnect(sender=LogEntry, dispatch_uid=signal_duid)
    finally:
        auditlog_value.reset(value_token)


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
    """Temporarily disable audit logging for the wrapped block.

    Nested calls stack: the innermost active context decides the effective
    state, and leaving a block restores the state that was active before it
    (for example an enclosing disable_auditlog). The state is restored in
    finally blocks, so an exception raised inside the block does not leave
    auditing disabled for subsequent operations in the same context.

    The flag is stored in a ContextVar, so parallel threads (each thread
    starts with the default state) and asyncio tasks (each task copies the
    context at creation) are isolated from each other.
    """
    with _auditlog_state(True):
        yield


@contextlib.contextmanager
def enable_auditlog():
    """Temporarily enable audit logging for the wrapped block.

    This is the explicit counterpart of disable_auditlog and takes
    precedence over any enclosing disable context: an internal archive job
    can run inside disable_auditlog while a compliance report that triggers
    normal, audited business operations wraps only those operations in
    enable_auditlog. On exit the previous state (often the enclosing
    disabled state) is restored exactly, even when the block raises.

    Precedence, highest first:

    1. the innermost active enable_auditlog / disable_auditlog block;
    2. the default state (audit logging enabled, subject to
       AUDITLOG_DISABLE_ON_RAW_SAVE for raw saves).
    """
    with _auditlog_state(False):
        yield


# Descriptive alias for callers that prefer the auditlog_enabled name.
auditlog_enabled = enable_auditlog


def is_auditlog_enabled() -> bool:
    """Return whether the context switch currently allows audit logging.

    The raw-save / AUDITLOG_DISABLE_ON_RAW_SAVE rule is evaluated by the
    signal receivers for a specific save, so this only reports the switch
    controlled by disable_auditlog and enable_auditlog.
    """
    return not auditlog_disabled.get()
