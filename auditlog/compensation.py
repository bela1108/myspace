"""Optional, timeline-preserving compensation of audit log entries.

A compensation never rewrites or removes the original audit entry.  Instead it
applies the *old* value of selected changed fields as a new audit event and
links that event back to the original entry via ``LogEntry.compensates``.

Compensations are intentionally conservative: a field that was touched by an
independent edit after the original entry is not overwritten.  This keeps an
independent legitimate change intact even when its value happens to be equal to
the original value.
"""

from __future__ import annotations

import json
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any

from django.conf import settings
from django.core.exceptions import FieldDoesNotExist
from django.db import DEFAULT_DB_ALIAS, models, transaction
from django.db.models import Max
from django.utils.encoding import smart_str

from auditlog import get_logentry_model
from auditlog.context import set_actor
from auditlog.diff import get_field_value


class CompensationError(Exception):
    """Raised when a compensation request cannot be interpreted safely."""


@dataclass(frozen=True)
class CompensationResult:
    """Outcome of a compensation request.

    ``log_entry`` is the audit entry that records the compensation.  A blocked
    request still gets an entry, but ``restored_fields`` is empty and the
    original change stays outstanding.
    """

    entry: Any
    log_entry: Any = None
    status: str = ""
    requested_fields: tuple[str, ...] = ()
    restored_fields: tuple[str, ...] = ()
    blocked_fields: tuple[str, ...] = ()
    blocked_reasons: dict[str, str] = field(default_factory=dict)
    remaining_fields: tuple[str, ...] = ()
    remaining_responsibility: int = 0
    already_applied: bool = False
    reason: str = ""

    @property
    def compensation(self):
        return self.log_entry

    @property
    def compensation_entry(self):
        return self.log_entry

    @property
    def restored(self):
        return self.restored_fields

    @property
    def blocked(self):
        return self.blocked_reasons

    @property
    def remaining(self):
        return self.remaining_responsibility

    @property
    def remaining_changes(self):
        return self.entry.uncompensated_changes

    @property
    def applied(self):
        return self.status == get_logentry_model().CompensationStatus.APPLIED

    @property
    def partial(self):
        return self.status == get_logentry_model().CompensationStatus.PARTIAL

    @property
    def is_blocked(self):
        return self.status == get_logentry_model().CompensationStatus.BLOCKED


def compensate(
    entry,
    fields=None,
    *,
    request_id: str | None = None,
    actor=None,
    reason: str = "",
    using: str | None = None,
    **kwargs,
):
    """Compensate selected fields of ``entry``.

    :param entry: The original ``LogEntry`` whose change should be undone.
    :param fields: One field name or an iterable of field names.  ``None``
        selects every field changed by the original entry.  Selecting a subset
        implements a partial restoration.
    :param request_id: Optional idempotency key.  Repeating a request with the
        same key returns the original compensation without applying it twice.
    :param actor: Optional user to record on the compensation audit entry.
    :param reason: Optional human-readable reason attached to the audit entry.
    :param using: Database alias.  Defaults to the original entry's database.
    :param kwargs: Compatibility aliases (``field_names``,
        ``idempotency_key``, ``key``, ``user``).
    :return: A :class:`CompensationResult`.
    :raises CompensationError: If the request key was already used for a
        different original entry.
    """

    if "field_names" in kwargs:
        if fields is not None:
            raise CompensationError("Use either 'fields' or 'field_names', not both")
        fields = kwargs.pop("field_names")
    if "only_fields" in kwargs:
        if fields is not None:
            raise CompensationError("Use either 'fields' or 'only_fields', not both")
        fields = kwargs.pop("only_fields")
    if "idempotency_key" in kwargs:
        if request_id is not None:
            raise CompensationError(
                "Use either 'request_id' or 'idempotency_key', not both"
            )
        request_id = kwargs.pop("idempotency_key")
    if "key" in kwargs:
        if request_id is not None:
            raise CompensationError("Use either 'request_id' or 'key', not both")
        request_id = kwargs.pop("key")
    if "user" in kwargs:
        if actor is not None:
            raise CompensationError("Use either 'actor' or 'user', not both")
        actor = kwargs.pop("user")
    if kwargs:
        raise TypeError(
            "compensate() got unexpected keyword argument(s): "
            + ", ".join(sorted(kwargs))
        )

    LogEntry = get_logentry_model()
    if not isinstance(entry, LogEntry):
        raise TypeError("entry must be an audit log entry")

    using = using or entry._state.db or DEFAULT_DB_ALIAS
    manager = LogEntry.objects.using(using)

    with transaction.atomic(using=using):
        if request_id:
            existing = manager.filter(
                compensates_id=entry.pk, compensation_key=request_id
            ).first()
            if existing is not None:
                return _result_from_existing(entry, existing)

        changes = entry.changes_dict
        selected, selection_errors = _select_fields(changes, fields)
        already_restored = set(entry._restored_fields())
        fields_to_restore = [
            field_name for field_name in selected if field_name not in already_restored
        ]

        max_pk = manager.aggregate(max_pk=Max("pk"))["max_pk"] or 0
        blocked = dict(selection_errors)
        restored = []
        actor_context = set_actor(actor) if actor is not None else nullcontext()
        with actor_context:
            if fields_to_restore:
                restored, blocked = _restore_fields(
                    entry,
                    fields_to_restore,
                    blocked,
                    using=using,
                    reason=reason,
                )

            if not request_id and not restored and blocked:
                existing = _matching_blocked_attempt(
                    entry, selected=selected, blocked=blocked, using=using
                )
                if existing is not None:
                    return _result_from_existing(entry, existing)

            prepared = _prepare_compensation(
                entry,
                selected=selected,
                restored=restored,
                blocked=blocked,
                max_pk=max_pk,
                request_id=request_id,
                actor=actor,
                reason=reason,
                using=using,
            )

        summary = _refresh_original_status(entry, using=using)

        newly_restored = len(restored)
        already_applied = False
        if prepared is None:
            status = LogEntry.CompensationStatus.NOOP
            already_applied = True
        elif summary["remaining_responsibility"]:
            if newly_restored:
                status = LogEntry.CompensationStatus.PARTIAL
            else:
                status = LogEntry.CompensationStatus.BLOCKED
        else:
            status = LogEntry.CompensationStatus.APPLIED

        if prepared is not None:
            data = prepared.compensation_data or {}
            data["status"] = status
            prepared.compensation_data = data
            prepared.compensation_status = status
            manager.filter(pk=prepared.pk).update(
                compensation_status=status, compensation_data=data
            )

        return CompensationResult(
            entry=entry,
            log_entry=prepared,
            status=status,
            requested_fields=tuple(selected or ()),
            restored_fields=tuple(
                field_name
                for field_name in selected
                if field_name in already_restored or field_name in restored
            ),
            blocked_fields=tuple(blocked),
            blocked_reasons=dict(blocked),
            remaining_fields=tuple(summary["remaining_fields"]),
            remaining_responsibility=summary["remaining_responsibility"],
            already_applied=already_applied,
            reason=reason,
        )


def create_compensation(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def restore(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def apply_compensation(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def compensate_entry(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def remaining_responsibility(entry):
    """Recompute the outstanding responsibility of an original entry."""
    return entry.remaining_responsibility


def remaining_changes(entry):
    """Return the changes that no linked compensation has restored."""
    return entry.uncompensated_changes


def _select_fields(changes, fields):
    if fields is None:
        return list(changes), {}
    if isinstance(fields, str):
        fields = [fields]
    elif isinstance(fields, dict):
        fields = list(fields)
    else:
        fields = list(fields)

    selected = []
    errors = {}
    seen = set()
    for field_name in fields:
        if field_name in seen:
            continue
        seen.add(field_name)
        if field_name in changes:
            selected.append(field_name)
        else:
            errors[field_name] = "field was not changed by the original entry"
    return selected, errors


def _restore_fields(entry, selected, blocked, *, using, reason):
    obj = _get_target_object(entry, using=using)
    if obj is None:
        for field_name in selected:
            blocked[field_name] = "target object no longer exists"
        return [], blocked

    if entry.action != get_logentry_model().Action.UPDATE:
        for field_name in selected:
            blocked[field_name] = "only UPDATE entries can be compensated"
        return [], blocked

    later_entries = _later_entries(entry, using=using)
    touched_later = set()
    for later in later_entries:
        touched_later.update(later.changes_dict)

    restored = []
    updates = []
    m2m_updates = []
    for field_name in selected:
        change = entry.changes_dict[field_name]
        if _is_m2m_change(change):
            if field_name in touched_later:
                blocked[field_name] = _later_reason(entry, field_name)
                continue
            try:
                field = obj._meta.get_field(field_name)
            except FieldDoesNotExist:
                blocked[field_name] = "field no longer exists on the target model"
                continue
            if not field.many_to_many:
                blocked[field_name] = "recorded change is not a many-to-many change"
                continue
            m2m_updates.append((field, change))
            restored.append(field_name)
            continue

        if field_name in touched_later:
            blocked[field_name] = _later_reason(entry, field_name)
            continue

        try:
            field = obj._meta.get_field(field_name)
        except FieldDoesNotExist:
            blocked[field_name] = "field no longer exists on the target model"
            continue

        current = get_field_value(
            obj,
            field,
            use_json_for_changes=settings.AUDITLOG_STORE_JSON_CHANGES,
        )
        expected = change[1]
        if not _values_equal(current, expected):
            blocked[field_name] = "field changed after the original entry"
            continue

        old_value = _coerce_value(field, change[0])
        _assign_value(obj, field, old_value)
        updates.append(field.name)
        restored.append(field_name)

    for field, change in m2m_updates:
        reason_for_field = _apply_m2m_change(obj, field, change, using=using)
        if reason_for_field:
            blocked[field] = reason_for_field
            restored.remove(field.name)

    if updates:
        obj.save(update_fields=updates)

    return restored, blocked


def _prepare_compensation(
    entry,
    *,
    selected,
    restored,
    blocked,
    max_pk,
    request_id,
    actor,
    reason,
    using,
):
    LogEntry = get_logentry_model()
    manager = LogEntry.objects.using(using)
    writer = LogEntry.objects.db_manager(using)

    # Any write above may have produced ordinary audit entries.  They are the
    # compensation events, and get linked back to the original entry here.
    created = list(
        manager.filter(
            pk__gt=max_pk,
            content_type_id=entry.content_type_id,
            object_pk=entry.object_pk,
        ).order_by("pk")
    )

    if not restored:
        if not blocked:
            return None
        created_entry = _create_attempt_entry(
            entry, using=using, actor=actor, reason=reason
        )
        created = [created_entry]
    elif not created:
        # The old value was already current (for example after a previous
        # compensation).  The supervisor's action is still a real event and
        # must remain visible in the timeline.
        obj = _get_target_object(entry, using=using)
        if obj is None:
            created_entry = _create_attempt_entry(
                entry, using=using, actor=actor, reason=reason
            )
        else:
            created_entry = writer.log_create(
                obj,
                force_log=True,
                action=LogEntry.Action.UPDATE,
                changes={},
                actor=actor,
            )
        created = [created_entry]

    data = {
        "original_entry_id": entry.pk,
        "requested_fields": list(selected),
        "restored_fields": list(restored),
        "blocked": dict(blocked),
        "blocked_fields": list(blocked),
        "reason": reason,
        "request_id": request_id,
    }

    primary = None
    for compensation in created:
        data_for_entry = dict(data)
        data_for_entry["restored_fields"] = list(restored)
        if not restored and compensation.changes_dict:
            data_for_entry["restored_fields"] = list(compensation.changes_dict)
        manager.filter(pk=compensation.pk).update(
            compensates_id=entry.pk,
            compensation_key=request_id,
            compensation_status=LogEntry.CompensationStatus.BLOCKED
            if not restored
            else LogEntry.CompensationStatus.APPLIED,
            compensation_data=data_for_entry,
        )
        compensation.refresh_from_db(using=using)
        if primary is None:
            primary = compensation
    return primary


def _refresh_original_status(entry, *, using):
    summary = entry.compensation_summary
    LogEntry = get_logentry_model()
    status = summary["status"]
    if status is not None:
        LogEntry.objects.using(using).filter(pk=entry.pk).update(
            compensation_status=status
        )
    return summary


def _result_from_existing(entry, existing):
    data = existing.compensation_data or {}
    summary = entry.compensation_summary
    blocked_fields = tuple(data.get("blocked_fields", ()))
    blocked_reasons = dict(data.get("blocked", {}))
    for field_name in blocked_fields:
        blocked_reasons.setdefault(field_name, "blocked by a later change")
    return CompensationResult(
        entry=entry,
        log_entry=existing,
        status=data.get("status")
        or existing.compensation_status
        or get_logentry_model().CompensationStatus.NOOP,
        requested_fields=tuple(data.get("requested_fields", ())),
        restored_fields=tuple(data.get("restored_fields", ())),
        blocked_fields=blocked_fields,
        blocked_reasons=blocked_reasons,
        remaining_fields=tuple(summary["remaining_fields"]),
        remaining_responsibility=summary["remaining_responsibility"],
        already_applied=True,
        reason=data.get("reason", ""),
    )


def _matching_blocked_attempt(entry, *, selected, blocked, using):
    """Find an identical prior attempt so unkeyed retries do not duplicate it."""
    for existing in entry.compensations.using(using).all():
        data = existing.compensation_data or {}
        if list(data.get("requested_fields", ())) != list(selected):
            continue
        if list(data.get("blocked_fields", ())) != list(blocked):
            continue
        return existing
    return None


def _get_target_object(entry, *, using):
    model = entry.content_type.model_class()
    if model is None:
        return None
    manager = model._meta.default_manager.using(using)
    if entry.object_id is not None:
        return manager.filter(pk=entry.object_id).first()
    try:
        pk = model._meta.pk.to_python(entry.object_pk)
    except Exception:
        pk = entry.object_pk
    return manager.filter(pk=pk).first()


def _create_attempt_entry(entry, *, using, actor, reason):
    """Record a compensation attempt that could not change the target object."""
    from auditlog.cid import get_cid

    LogEntry = get_logentry_model()
    actor_email = getattr(actor, "email", None) if actor is not None else None
    return LogEntry.objects.using(using).create(
        content_type_id=entry.content_type_id,
        object_pk=entry.object_pk,
        object_id=entry.object_id,
        object_repr=entry.object_repr,
        action=LogEntry.Action.UPDATE,
        changes={},
        changes_text="",
        actor=actor,
        actor_email=actor_email,
        cid=get_cid(),
        additional_data={"compensation_reason": reason} if reason else None,
    )


def _later_entries(entry, *, using):
    LogEntry = get_logentry_model()
    return (
        LogEntry.objects.using(using)
        .filter(
            content_type_id=entry.content_type_id,
            object_pk=entry.object_pk,
            timestamp__gte=entry.timestamp,
        )
        .exclude(pk=entry.pk)
        .exclude(compensates_id=entry.pk)
        .order_by("timestamp", "pk")
    )


def _later_reason(entry, field_name):
    return f"field '{field_name}' was independently modified after entry #{entry.pk}"


def _is_m2m_change(change):
    return isinstance(change, dict) and change.get("type") == "m2m"


def _values_equal(left, right):
    if left == right:
        return True
    return smart_str(left) == smart_str(right)


def _coerce_value(field, value):
    if value is None:
        return None
    if isinstance(value, str):
        if value == "None" and field.null:
            return None
        if isinstance(field, models.JSONField) and not getattr(
            settings, "AUDITLOG_STORE_JSON_CHANGES", False
        ):
            try:
                return json.loads(value)
            except (TypeError, ValueError):
                pass
    try:
        return field.to_python(value)
    except Exception:
        return value


def _assign_value(obj, field, value):
    if field.is_relation and (field.many_to_one or field.one_to_one):
        setattr(obj, field.attname, value)
    else:
        setattr(obj, field.name, value)


def _apply_m2m_change(obj, field, change, *, using):
    operation = change.get("operation")
    recorded = set(change.get("objects", ()))
    if not recorded:
        return "many-to-many change did not record the affected objects"

    related_model = field.related_model
    manager = related_model._meta.default_manager.using(using)
    candidates = [item for item in manager.all() if smart_str(item) in recorded]
    if not candidates:
        return "recorded many-to-many objects no longer exist"

    related_manager = getattr(obj, field.name)
    if operation == "add":
        current = {smart_str(item) for item in related_manager.all()}
        present = [item for item in candidates if smart_str(item) in current]
        if not present:
            return None
        related_manager.remove(*present)
    elif operation in ("delete", "clear", "remove"):
        related_manager.add(*candidates)
    else:
        return f"unsupported many-to-many operation: {operation!r}"
    return None
