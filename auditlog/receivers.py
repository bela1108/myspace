from functools import wraps

from django.conf import settings
from django.core.exceptions import FieldDoesNotExist

from auditlog import get_logentry_model
from auditlog.context import auditlog_disabled
from auditlog.diff import model_instance_diff
from auditlog.models import _get_manager_from_settings
from auditlog.signals import post_log, pre_log


_CLEARED_M2M_RELATIONS = {}


def _m2m_through(field):
    return getattr(field.remote_field, "through", None) or getattr(
        field, "through", None
    )


def _m2m_identity_is_hidden(registry, instance, field_name):
    model = instance.__class__
    if not registry.contains(model):
        return False

    model_fields = registry.get_model_fields(model)
    hidden_fields = set(model_fields.get("m2m_identity_hidden_fields", ()))
    model_label = model._meta.label_lower
    for configured_field in settings.AUDITLOG_M2M_IDENTITY_HIDDEN_FIELDS:
        if "." in configured_field:
            configured_model, configured_name = configured_field.rsplit(".", 1)
            if configured_model == model_label and configured_name == field_name:
                hidden_fields.add(field_name)
        elif configured_field == field_name:
            hidden_fields.add(field_name)
    return field_name in hidden_fields


def _signal_matches_m2m_field(registry, owner_model, kwargs, field_name):
    instance = kwargs["instance"]
    try:
        field = instance._meta.get_field(field_name)
    except FieldDoesNotExist:
        return False

    if not registry.contains(owner_model):
        return False
    if field_name not in registry.get_model_fields(owner_model).get(
        "m2m_fields", ()
    ):
        return False

    try:
        owner_field = owner_model._meta.get_field(field_name)
    except FieldDoesNotExist:
        return False
    if _m2m_through(owner_field) is not _m2m_through(field):
        return False

    if not kwargs["reverse"]:
        return (
            owner_model is instance.__class__
            and kwargs["model"] is owner_field.related_model
        )
    return (
        owner_model is kwargs["model"]
        and owner_field.related_model is instance.__class__
    )


def _clear_cache_key(kwargs, field_name):
    instance = kwargs["instance"]
    return (
        instance.__class__._meta.label_lower,
        instance.pk,
        field_name,
        kwargs["using"],
    )


def _get_cleared_relations(kwargs, field_name):
    key = _clear_cache_key(kwargs, field_name)
    cached_pks = _CLEARED_M2M_RELATIONS.pop(key, None)
    if cached_pks is None:
        return kwargs["model"]._base_manager.none()
    return kwargs["model"]._base_manager.filter(pk__in=cached_pks)


def check_disable(signal_handler):
    """
    Decorator that passes along disabled in kwargs if any of the following is true:
    - 'auditlog_disabled' from threadlocal is true
    - raw = True and AUDITLOG_DISABLE_ON_RAW_SAVE is True
    """

    @wraps(signal_handler)
    def wrapper(*args, **kwargs):
        try:
            auditlog_disabled_value = auditlog_disabled.get()
        except LookupError:
            auditlog_disabled_value = False
        if not auditlog_disabled_value and not (
            kwargs.get("raw") and settings.AUDITLOG_DISABLE_ON_RAW_SAVE
        ):
            signal_handler(*args, **kwargs)

    return wrapper


@check_disable
def log_create(sender, instance, created, **kwargs):
    """
    Signal receiver that creates a log entry when a model instance is first saved to the database.

    Direct use is discouraged, connect your model through :py:func:`auditlog.registry.register` instead.
    """
    if created:
        _create_log_entry(
            action=get_logentry_model().Action.CREATE,
            instance=instance,
            sender=sender,
            diff_old=None,
            diff_new=instance,
            use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
        )


@check_disable
def log_update(sender, instance, **kwargs):
    """
    Signal receiver that creates a log entry when a model instance is changed and saved to the database.

    Direct use is discouraged, connect your model through :py:func:`auditlog.registry.register` instead.
    """
    if not instance._state.adding and instance.pk is not None:
        update_fields = kwargs.get("update_fields", None)
        old = _get_manager_from_settings(sender).filter(pk=instance.pk).first()
        _create_log_entry(
            action=get_logentry_model().Action.UPDATE,
            instance=instance,
            sender=sender,
            diff_old=old,
            diff_new=instance,
            fields_to_check=update_fields,
            use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
        )


@check_disable
def log_delete(sender, instance, **kwargs):
    """
    Signal receiver that creates a log entry when a model instance is deleted from the database.

    Direct use is discouraged, connect your model through :py:func:`auditlog.registry.register` instead.
    """
    if instance.pk is not None:
        _create_log_entry(
            action=get_logentry_model().Action.DELETE,
            instance=instance,
            sender=sender,
            diff_old=instance,
            diff_new=None,
            use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
        )


def log_access(sender, instance, **kwargs):
    """
    Signal receiver that creates a log entry when a model instance is accessed in a AccessLogDetailView.

    Direct use is discouraged, connect your model through :py:func:`auditlog.registry.register` instead.
    """
    if instance.pk is not None:
        _create_log_entry(
            action=get_logentry_model().Action.ACCESS,
            instance=instance,
            sender=sender,
            diff_old=None,
            diff_new=None,
            force_log=True,
            use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
        )


def _create_log_entry(
    action,
    instance,
    sender,
    diff_old,
    diff_new,
    fields_to_check=None,
    force_log=False,
    use_json_for_changes=False,
):
    pre_log_results = pre_log.send(
        sender,
        instance=instance,
        action=action,
    )

    if any(item[1] is False for item in pre_log_results):
        return
    LogEntry = get_logentry_model()

    error = None
    log_entry = None
    changes = None
    try:
        changes = model_instance_diff(
            diff_old,
            diff_new,
            fields_to_check=fields_to_check,
            use_json_for_changes=use_json_for_changes,
        )

        if force_log or changes:
            log_entry = LogEntry.objects.log_create(
                instance,
                action=action,
                changes=changes,
                force_log=force_log,
            )
    except BaseException as e:
        error = e
    finally:
        if log_entry or error:
            post_log.send(
                sender,
                instance=instance,
                instance_old=diff_old,
                action=action,
                error=error,
                pre_log_results=pre_log_results,
                changes=changes,
                log_entry=log_entry,
                log_created=log_entry is not None,
                use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
            )
        if error:
            raise error


def make_log_m2m_changes(field_name, registry, owner_model):
    """Return a handler for m2m_changed with field_name enclosed."""

    @check_disable
    def log_m2m_changes(signal, action, **kwargs):
        """Handle m2m_changed and call LogEntry.objects.log_m2m_changes as needed."""
        if action not in (
            "pre_clear",
            "post_add",
            "post_clear",
            "post_remove",
        ):
            return
        if not _signal_matches_m2m_field(
            registry, owner_model, kwargs, field_name
        ):
            return
        LogEntry = get_logentry_model()

        instance = kwargs["instance"]
        if action == "pre_clear":
            relation = getattr(instance, field_name)
            cache_key = _clear_cache_key(kwargs, field_name)
            _CLEARED_M2M_RELATIONS[cache_key] = set(
                relation.values_list("pk", flat=True)
            )
            return

        model_manager = _get_manager_from_settings(kwargs["model"])
        if action == "post_clear":
            changed_queryset = _get_cleared_relations(kwargs, field_name)
        else:
            changed_queryset = model_manager.filter(pk__in=kwargs["pk_set"])

        if action == "post_add":
            LogEntry.objects.log_m2m_changes(
                changed_queryset,
                instance,
                "add",
                field_name,
                hide_identity=_m2m_identity_is_hidden(
                    registry, instance, field_name
                ),
            )
        elif action in ("post_remove", "post_clear"):
            LogEntry.objects.log_m2m_changes(
                changed_queryset,
                instance,
                "delete",
                field_name,
                hide_identity=_m2m_identity_is_hidden(
                    registry, instance, field_name
                ),
            )

    return log_m2m_changes
