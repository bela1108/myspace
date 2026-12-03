import uuid
from contextvars import ContextVar

from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ObjectDoesNotExist
from django.db import DEFAULT_DB_ALIAS, router, transaction
from django.utils.encoding import smart_str

from auditlog import get_logentry_model
from auditlog.cid import get_cid
from auditlog.context import auditlog_value
from auditlog.models import (
    AuditCommit,
    AuditlogIdentityError,
    DEFAULT_OBJECT_REPR,
    get_content_type,
)

commit_coordination_enabled = ContextVar(
    "auditlog_commit_coordination_enabled", default=False
)


class commit_coordination:
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.token = None

    def __enter__(self):
        self.token = commit_coordination_enabled.set(self.enabled)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        commit_coordination_enabled.reset(self.token)


def is_commit_coordination_enabled():
    return settings.AUDITLOG_ENABLE_COMMIT_COORDINATION or (
        commit_coordination_enabled.get(False)
    )


def get_log_database_alias():
    log_entry_model = get_logentry_model()
    return router.db_for_write(log_entry_model)


def schedule_log_entry(action, instance, changes, force_log=False, **kwargs):
    if not force_log and not changes:
        return None

    business_alias = instance._state.db or DEFAULT_DB_ALIAS
    log_alias = get_log_database_alias()
    if not is_commit_coordination_enabled() or business_alias == log_alias:
        return None

    (
        actor,
        actor_alias,
        actor_pk,
        actor_email,
        remote_addr,
        remote_port,
    ) = _get_actor_identity(log_alias)
    log_entry_model = get_logentry_model()
    try:
        object_repr = smart_str(instance)
    except ObjectDoesNotExist:
        object_repr = DEFAULT_OBJECT_REPR

    content_type = get_content_type(instance)
    primary_key = instance.pk
    coordination_key = uuid.uuid4()

    return AuditCommit.objects.using(business_alias).create(
        id=coordination_key,
        business_alias=business_alias,
        log_alias=log_alias,
        content_type_app_label=content_type.app_label,
        content_type_model=content_type.model,
        object_pk=str(primary_key),
        object_id=primary_key if isinstance(primary_key, int) else None,
        object_repr=object_repr,
        object_alias=business_alias,
        serialized_data=log_entry_model.objects._get_serialized_data_or_none(
            instance
        ),
        action=action,
        changes_text=changes if isinstance(changes, str) else "",
        changes=changes,
        actor_pk=actor_pk,
        actor_alias=actor_alias,
        actor_email=actor_email,
        cid=get_cid(),
        remote_addr=remote_addr,
        remote_port=remote_port,
        additional_data=_get_additional_data(instance),
    )


def _get_actor_identity(log_alias):
    try:
        context = auditlog_value.get()
    except LookupError:
        return None, None, None, None, None, None

    actor = context.get("actor")
    if actor is None or actor.pk is None:
        return None, None, None, None, context.get("remote_addr"), context.get(
            "remote_port"
        )

    actor_alias = actor._state.db or DEFAULT_DB_ALIAS
    if actor_alias != log_alias:
        raise AuditlogIdentityError(
            "Actor from database alias '%s' cannot identify an audit log in '%s'"
            % (actor_alias, log_alias)
        )

    return (
        actor,
        actor_alias,
        str(actor.pk),
        getattr(actor, "email", None),
        context.get("remote_addr"),
        context.get("remote_port"),
    )


def _get_additional_data(instance):
    get_additional_data = getattr(instance, "get_additional_data", None)
    if callable(get_additional_data):
        return get_additional_data()
    return None


def recover_pending_commits(business_alias=DEFAULT_DB_ALIAS, log_alias=None):
    pending = AuditCommit.objects.using(business_alias).filter(
        status__in=[AuditCommit.PENDING, AuditCommit.FAILED]
    )
    if log_alias is not None:
        pending = pending.filter(log_alias=log_alias)

    confirmed = []
    for commit in pending.order_by("created_at"):
        confirmed.append(commit.confirm())
    return confirmed


def run_after_business_commit(using, callback):
    connection = transaction.get_connection(using)
    if connection.in_atomic_block:
        transaction.on_commit(callback, using=using)
    else:
        callback()
