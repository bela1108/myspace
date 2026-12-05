import contextlib
from contextvars import ContextVar

from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save

from auditlog import get_logentry_model

auditlog_value = ContextVar("auditlog_value")
auditlog_disabled = ContextVar("auditlog_disabled", default=False)
# Holds the active delegation chain independently of the request-level context so
# that nested contexts and asynchronous tasks keep the full attribution chain.
auditlog_delegation = ContextVar("auditlog_delegation", default=None)
# Reference counted so a single signal receiver serves the whole context stack,
# including nested set_actor / set_extra_data / set_delegation blocks.
_receiver_depth = ContextVar("_receiver_depth", default=0)
_SIGNAL_DISPATCH_UID = "auditlog.context._context_receiver"
# Keys that describe the responsibility chain rather than arbitrary extra data.
DELEGATION_KEYS = (
    "delegation",
    "proposer",
    "delegated_by",
    "role_code",
    "delegation_chain",
)


@contextlib.contextmanager
def set_actor(actor, remote_addr=None, remote_port=None):
    context_data = {
        "actor": actor,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
    }
    with nested_context(context_data):
        yield


@contextlib.contextmanager
def set_extra_data(context_data):
    with nested_context(dict(context_data)):
        yield


@contextlib.contextmanager
def set_delegation(delegation, *, actor=None):
    """
    Run a block as a delegated task.

    The HTTP account (the delegate/executor) remains the :attr:`LogEntry.actor`,
    while the proposer and the sign-off approver are captured alongside it so
    that the responsibility chain can be reconstructed later.

    The context can be nested: an inner delegation keeps the outer delegation as
    its parent, which is preserved on every log entry written in the block.
    The block raises :class:`~auditlog.delegation.PermissionDeniedDelegation` if
    the delegation is no longer in force (e.g. revoked or expired).
    """
    from auditlog.delegation import PermissionDeniedDelegation

    if not delegation.is_in_force:
        raise PermissionDeniedDelegation(delegation=delegation)

    executor = actor or delegation.delegate
    parent = auditlog_delegation.get()
    context_data = {
        "actor": executor,
        "delegation": delegation,
        "proposer": delegation.proposer,
        "delegated_by": delegation.approver,
        "role_code": delegation.role_code,
        "delegation_chain": _build_chain(parent, delegation),
    }
    token = auditlog_delegation.set(context_data)
    try:
        with nested_context(context_data):
            yield context_data
    finally:
        auditlog_delegation.reset(token)


def capture_delegation():
    """
    Capture the current delegation context for transfer to an asynchronous task.

    ``contextvars`` already copy into ``asyncio`` tasks and threads started with
    :func:`contextvars.copy_context`; this helper additionally returns a plain,
    database-backed snapshot that survives process boundaries (Celery, etc.).
    """
    current = auditlog_delegation.get()
    if current is None:
        return None
    delegation = current["delegation"]
    return {
        "delegation_id": delegation.pk,
        "actor_id": current["actor"].pk,
        "chain": list(current.get("delegation_chain", ())),
    }


@contextlib.contextmanager
def resume_delegation(snapshot):
    """
    Restore a delegation context inside an asynchronous worker from a snapshot.

    Authorization is re-checked against the database: a delegation that has
    expired or been revoked cannot authorize new restricted changes.
    """
    from auditlog.delegation import Delegation, PermissionDeniedDelegation

    if snapshot is None:
        yield None
        return

    delegation = Delegation.objects.select_related(
        "proposer", "delegate", "approver"
    ).get(pk=snapshot["delegation_id"])
    if not delegation.is_in_force:
        raise PermissionDeniedDelegation(delegation=delegation)

    user_model = get_user_model()
    actor = user_model.objects.get(pk=snapshot["actor_id"])
    context_data = {
        "actor": actor,
        "delegation": delegation,
        "proposer": delegation.proposer,
        "delegated_by": delegation.approver,
        "role_code": delegation.role_code,
        "delegation_chain": tuple(snapshot.get("chain", ())),
    }
    token = auditlog_delegation.set(context_data)
    try:
        with nested_context(context_data):
            yield context_data
    finally:
        auditlog_delegation.reset(token)


def _build_chain(parent, delegation):
    chain = tuple(parent.get("delegation_chain", ())) if parent else ()
    return chain + (delegation.pk,)


@contextlib.contextmanager
def nested_context(context_data):
    """
    Merge ``context_data`` into the surrounding audit context instead of
    replacing it, so nested contexts inherit outer actor/delegation values.
    """
    try:
        outer = auditlog_value.get()
    except LookupError:
        outer = None

    merged = dict(outer) if outer else {}
    merged.update(context_data)
    value_token = auditlog_value.set(merged)
    depth = _receiver_depth.get()
    depth_token = _receiver_depth.set(depth + 1)
    if depth == 0:
        pre_save.connect(
            _context_receiver,
            sender=get_logentry_model(),
            dispatch_uid=_SIGNAL_DISPATCH_UID,
            weak=False,
        )
    try:
        yield
    finally:
        auditlog_value.reset(value_token)
        if depth == 0:
            pre_save.disconnect(
                sender=get_logentry_model(),
                dispatch_uid=_SIGNAL_DISPATCH_UID,
            )
        _receiver_depth.reset(depth_token)


def _context_receiver(sender, instance, **kwargs):
    """Apply the current audit context to a LogEntry just before it is saved."""
    try:
        context_data = auditlog_value.get()
    except LookupError:
        return
    _apply_context(context_data, instance, sender)


# Backwards compatible alias for code importing the helper directly.
call_context_manager = nested_context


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


def _apply_context(auditlog, instance, sender):
    """Copy every supported context value onto the LogEntry instance."""
    LogEntry = get_logentry_model()
    _set_actor(auditlog, instance, sender)

    for key, value in auditlog.items():
        if key == "actor" or not hasattr(LogEntry, key):
            continue
        setattr(instance, key, value() if callable(value) else value)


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
