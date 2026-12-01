import contextlib
from contextvars import ContextVar

from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.db import models
from django.db.models.signals import post_save

from auditlog import get_logentry_model
from auditlog.cid import set_correlation_id
from auditlog.context import disable_auditlog
from auditlog.context import set_actor

current_batch_operation = ContextVar("auditlog_current_batch_operation", default=None)


class AuditBatchOperationAlreadyRunningError(Exception):
    pass


class AuditBatchOperationManager(models.Manager):
    def for_log_entry(self, log_entry):
        return self.filter(
            log_entries__log_entry_content_type=ContentType.objects.get_for_model(
                log_entry.__class__
            ),
            log_entries__log_entry_object_pk=str(log_entry.pk),
        ).distinct()


class AuditBatchQuerySet(models.QuerySet):
    def for_actor(self, actor):
        return self.filter(actor=actor)

    def with_correlation_id(self, correlation_id):
        return self.filter(correlation_id=correlation_id)


class AuditBatch(models.Model):
    correlation_id = models.CharField(
        max_length=255,
        db_index=True,
        verbose_name="correlation ID",
    )
    actor = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
        verbose_name="actor",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    objects = AuditBatchQuerySet.as_manager()

    class Meta:
        indexes = [
            models.Index(
                fields=["actor", "correlation_id"],
                name="audit_batch_actor_cid_idx",
            )
        ]

    def __str__(self):
        return self.correlation_id


class AuditBatchOperation(models.Model):
    class State(models.TextChoices):
        PENDING = "pending", "pending"
        RUNNING = "running", "running"
        COMPLETED = "completed", "completed"
        FAILED = "failed", "failed"

    batch = models.ForeignKey(
        AuditBatch,
        on_delete=models.PROTECT,
        related_name="operations",
        verbose_name="batch",
    )
    operation_id = models.CharField(
        max_length=255,
        unique=True,
        verbose_name="operation ID",
    )
    state = models.CharField(
        max_length=32,
        choices=State.choices,
        default=State.PENDING,
        db_index=True,
        verbose_name="state",
    )
    approved_by = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
        verbose_name="approved by",
    )
    approved_at = models.DateTimeField(
        auto_now_add=True,
        verbose_name="approved at",
    )
    submitted_by = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        verbose_name="submitted by",
    )
    submitted_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name="submitted at",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = AuditBatchOperationManager()

    class Meta:
        indexes = [
            models.Index(fields=["batch", "operation_id"]),
            models.Index(fields=["approved_by", "submitted_by"]),
        ]

    def __str__(self):
        return self.operation_id

    @property
    def original_batch(self):
        return self.batch

    def mark_running(self, expected_updated_at=None):
        from django.utils import timezone

        eligible_states = [self.State.PENDING, self.State.FAILED]
        if expected_updated_at is not None:
            eligible_states.append(self.State.RUNNING)
        now = timezone.now()
        updated = AuditBatchOperation.objects.filter(
            pk=self.pk,
            state__in=eligible_states,
        )
        if expected_updated_at is not None:
            updated = updated.filter(updated_at=expected_updated_at)
        updated = updated.update(state=self.State.RUNNING, updated_at=now)
        if not updated:
            raise AuditBatchOperationAlreadyRunningError(self.operation_id)
        self.state = self.State.RUNNING
        self.updated_at = now
        return self

    def mark_completed(self, submitted_by=None):
        from django.utils import timezone

        self.state = self.State.COMPLETED
        self.submitted_by = submitted_by or self.approved_by
        self.submitted_at = timezone.now()
        self.save(
            update_fields=[
                "state",
                "submitted_by",
                "submitted_at",
                "updated_at",
            ]
        )
        return self

    def mark_failed(self):
        self.state = self.State.FAILED
        self.save(update_fields=["state", "updated_at"])
        return self


class AuditBatchLogEntryManager(models.Manager):
    def for_log_entry_model(self, log_entry_model):
        return self.filter(
            log_entry_content_type=ContentType.objects.get_for_model(
                log_entry_model
            )
        )

    def for_log_entry(self, log_entry):
        return self.for_log_entry_model(log_entry.__class__).filter(
            log_entry_object_pk=str(log_entry.pk)
        )


class AuditBatchLogEntry(models.Model):
    operation = models.ForeignKey(
        AuditBatchOperation,
        on_delete=models.PROTECT,
        related_name="log_entries",
        verbose_name="operation",
    )
    log_entry_content_type = models.ForeignKey(
        ContentType,
        on_delete=models.CASCADE,
        related_name="+",
        verbose_name="log entry content type",
    )
    log_entry_object_pk = models.CharField(
        max_length=255,
        verbose_name="log entry object pk",
    )
    log_entry = GenericForeignKey(
        ct_field="log_entry_content_type",
        fk_field="log_entry_object_pk",
    )

    objects = AuditBatchLogEntryManager()

    class Meta:
        verbose_name = "batch log entry"
        verbose_name_plural = "batch log entries"
        indexes = [
            models.Index(
                fields=["log_entry_content_type", "log_entry_object_pk"],
                name="audit_batch_log_entry_idx",
            )
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["log_entry_content_type", "log_entry_object_pk"],
                name="audit_batch_log_entry_unique",
            )
        ]


def get_current_batch_operation():
    return current_batch_operation.get()


def get_or_create_batch(correlation_id, actor):
    batch, _ = AuditBatch.objects.get_or_create(
        correlation_id=correlation_id,
        actor=actor,
    )
    return batch


def create_batch_operation(correlation_id, actor, operation_id, approved_by=None):
    approver = actor if approved_by is None else approved_by
    batch = get_or_create_batch(correlation_id=correlation_id, actor=actor)
    return AuditBatchOperation.objects.create(
        batch=batch,
        operation_id=operation_id,
        approved_by=approver,
    )


@contextlib.contextmanager
def create_batch_operation_context(
    correlation_id, actor, operation_id, approved_by=None
):
    operation = create_batch_operation(
        correlation_id=correlation_id,
        actor=actor,
        operation_id=operation_id,
        approved_by=approved_by,
    )
    with set_correlation_id(correlation_id):
        with set_actor(actor):
            with batch_operation(operation):
                yield operation


def resume_batch_operation(operation_id, assume_stale_running=False):
    operation = AuditBatchOperation.objects.select_related("batch").get(
        operation_id=operation_id
    )
    if (
        operation.state == AuditBatchOperation.State.RUNNING
        and not assume_stale_running
    ):
        raise AuditBatchOperationAlreadyRunningError(operation_id)
    operation.mark_running(
        expected_updated_at=operation.updated_at
        if assume_stale_running
        else None
    )
    return operation


@contextlib.contextmanager
def batch_operation(operation):
    token = current_batch_operation.set(operation)
    try:
        if operation.state == AuditBatchOperation.State.PENDING:
            operation.mark_running()
        yield operation
    except Exception:
        operation.mark_failed()
        raise
    finally:
        current_batch_operation.reset(token)


@contextlib.contextmanager
def resume_batch_operation_context(operation_id):
    operation = resume_batch_operation(operation_id)
    with set_correlation_id(operation.batch.correlation_id):
        with set_actor(operation.batch.actor):
            with batch_operation(operation):
                yield operation


def attach_log_entry_to_current_operation(log_entry):
    operation = get_current_batch_operation()
    if operation is None:
        return None

    LogEntry = get_logentry_model()
    if not isinstance(log_entry, LogEntry):
        return None

    with disable_auditlog():
        record, _ = AuditBatchLogEntry.objects.get_or_create(
            log_entry_content_type=ContentType.objects.get_for_model(
                log_entry.__class__
            ),
            log_entry_object_pk=str(log_entry.pk),
            defaults={"operation": operation},
        )
        return record


def get_batch_operation_for_log_entry(log_entry):
    record = (
        AuditBatchLogEntry.objects.for_log_entry(log_entry)
        .select_related(
            "operation",
            "operation__batch",
            "operation__approved_by",
            "operation__submitted_by",
            "operation__batch__actor",
        )
        .first()
    )
    return record.operation if record else None


def get_log_entries_for_batch_operation(operation):
    LogEntry = get_logentry_model()
    records = AuditBatchLogEntry.objects.for_log_entry_model(LogEntry).filter(
        operation=operation
    )
    primary_keys = list(records.values_list("log_entry_object_pk", flat=True))
    if not primary_keys:
        return LogEntry.objects.none()
    return LogEntry.objects.filter(pk__in=primary_keys)


def _attach_saved_log_entry(sender, instance, created, **kwargs):
    if created:
        attach_log_entry_to_current_operation(instance)


def connect_batch_signals():
    post_save.connect(
        _attach_saved_log_entry,
        sender=get_logentry_model(),
        dispatch_uid="auditlog.batch.attach_log_entry",
        weak=False,
    )
