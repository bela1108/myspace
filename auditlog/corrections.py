"""
Append-only correction records for Auditlog label corrections.

This module sits between Auditlog's write path (the LogEntry rows produced by
the model receivers) and the display/query path (the LogEntry admin and the
audit history templates). A correction is scoped by object identity (content
type plus object primary key) and by the original log version (the specific
LogEntry row holding the original operation evidence). Original LogEntry rows
are never mutated.

The workflow is batch oriented: a reviewer submits one batch containing several
corrections. Each record is approved in its own transaction/savepoint, so a
failure or a nested rollback only affects that record. The batch status is
derived from its records and a batch with unresolved records is never reported
as completed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone as django_timezone
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from auditlog import get_logentry_model


class CorrectionStatus(models.TextChoices):
    """Workflow state of a single append-only label correction record."""

    PENDING = "pending", _("Pending completion")
    APPROVED = "approved", _("Approved and effective")


class CorrectionBatchStatus(models.TextChoices):
    """Aggregate state of a batch of correction records."""

    PENDING = "pending", _("Pending")
    PARTIAL = "partial", _("Partially completed")
    COMPLETED = "completed", _("Completed")
    FAILED = "failed", _("Failed")


def generate_correction_batch_code() -> str:
    import uuid

    return f"ACB-{uuid.uuid4().hex[:12].upper()}"


class CorrectionBatch(models.Model):
    """
    A single reviewer submission grouping a batch of label corrections.

    Ten objects can be corrected in one batch, but every record is processed in
    its own nested transaction (savepoint). The batch status is derived from its
    records: as long as one record is still pending or failed, the batch is
    reported as partial (or failed), never as approved and completed.
    """

    code = models.CharField(
        max_length=64,
        unique=True,
        editable=False,
        verbose_name=_("batch code"),
    )
    reviewer = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="audit_correction_batches",
        verbose_name=_("reviewer"),
    )
    note = models.TextField(blank=True, default="", verbose_name=_("batch note"))
    status = models.CharField(
        max_length=20,
        choices=CorrectionBatchStatus.choices,
        default=CorrectionBatchStatus.PENDING,
        db_index=True,
        verbose_name=_("status"),
    )
    total_count = models.PositiveIntegerField(default=0, verbose_name=_("total"))
    approved_count = models.PositiveIntegerField(default=0, verbose_name=_("approved"))
    pending_count = models.PositiveIntegerField(default=0, verbose_name=_("pending"))
    failed_count = models.PositiveIntegerField(
        default=0, verbose_name=_("failed attempts")
    )
    created_at = models.DateTimeField(
        default=django_timezone.now, db_index=True, verbose_name=_("created at")
    )
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("updated at"))
    completed_at = models.DateTimeField(
        blank=True, null=True, verbose_name=_("completed at")
    )

    class Meta:
        app_label = "auditlog"
        ordering = ["-created_at", "-pk"]
        verbose_name = _("correction batch")
        verbose_name_plural = _("correction batches")

    def __str__(self):
        return f"{self.code} ({self.get_status_display()})"

    def save(self, *args, **kwargs):
        if not self.code:
            self.code = generate_correction_batch_code()
        super().save(*args, **kwargs)

    @property
    def is_completed(self) -> bool:
        return self.status == CorrectionBatchStatus.COMPLETED

    def recount(self, save: bool = True) -> str:
        """Recompute aggregate counts and status from the linked records."""
        corrections = list(self.corrections.all())
        total = len(corrections)
        approved = sum(
            correction.status == CorrectionStatus.APPROVED for correction in corrections
        )
        pending = total - approved
        failed = sum(
            correction.status == CorrectionStatus.PENDING
            and bool(correction.last_error)
            for correction in corrections
        )

        self.total_count = total
        self.approved_count = approved
        self.pending_count = pending
        self.failed_count = failed

        if total and approved == total:
            self.status = CorrectionBatchStatus.COMPLETED
            if self.completed_at is None:
                self.completed_at = django_timezone.now()
        elif approved > 0:
            self.status = CorrectionBatchStatus.PARTIAL
        elif failed:
            self.status = CorrectionBatchStatus.FAILED
        else:
            self.status = CorrectionBatchStatus.PENDING

        if save:
            self.save(
                update_fields=[
                    "status",
                    "total_count",
                    "approved_count",
                    "pending_count",
                    "failed_count",
                    "completed_at",
                    "updated_at",
                ]
            )
        return self.status


class LogCorrection(models.Model):
    """
    An append-only correction record for one audited label.

    The scope of a correction is fixed by the object identity (content type plus
    object primary key, with the numeric object id when the primary key is an
    integer) together with the original log version (the original LogEntry row
    that captured the operation evidence). The original LogEntry is never
    modified; the correction snapshots the evidenced label and changes and
    stores the reviewer reason, so evidence and rationale are kept together.

    Records are appended through the workflow functions in this module. The only
    workflow transition is pending to approved and it runs inside a
    transaction; when that transaction or a nested savepoint rolls back, the
    record stays pending, so the audit page keeps showing the original evidence
    with a pending-completion marker instead of an effective correction.
    """

    batch = models.ForeignKey(
        to=CorrectionBatch,
        on_delete=models.CASCADE,
        related_name="corrections",
        blank=True,
        null=True,
        verbose_name=_("correction batch"),
    )
    content_type = models.ForeignKey(
        to="contenttypes.ContentType",
        on_delete=models.CASCADE,
        related_name="+",
        verbose_name=_("content type"),
    )
    object_pk = models.CharField(
        max_length=255, db_index=True, verbose_name=_("object pk")
    )
    object_id = models.BigIntegerField(
        blank=True, null=True, db_index=True, verbose_name=_("object id")
    )
    object_repr = models.TextField(
        blank=True, default="", verbose_name=_("object representation")
    )
    original_log = models.ForeignKey(
        to=getattr(settings, "AUDITLOG_LOGENTRY_MODEL", "auditlog.LogEntry"),
        on_delete=models.CASCADE,
        related_name="corrections",
        verbose_name=_("original log version"),
    )
    field_name = models.CharField(
        max_length=100, default="label", verbose_name=_("corrected field")
    )
    original_label = models.CharField(
        max_length=255, blank=True, default="", verbose_name=_("original label")
    )
    original_changes = models.JSONField(
        blank=True, null=True, verbose_name=_("original change evidence")
    )
    corrected_label = models.CharField(
        max_length=255, verbose_name=_("corrected label")
    )
    reason = models.TextField(verbose_name=_("correction reason"))
    status = models.CharField(
        max_length=20,
        choices=CorrectionStatus.choices,
        default=CorrectionStatus.PENDING,
        db_index=True,
        verbose_name=_("status"),
    )
    reviewer = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="+",
        verbose_name=_("reviewer"),
    )
    approved_at = models.DateTimeField(
        blank=True, null=True, verbose_name=_("approved at")
    )
    attempt_count = models.PositiveIntegerField(default=0, verbose_name=_("attempts"))
    last_error = models.TextField(blank=True, default="", verbose_name=_("last error"))
    created_at = models.DateTimeField(
        default=django_timezone.now, db_index=True, verbose_name=_("created at")
    )
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("updated at"))

    class Meta:
        app_label = "auditlog"
        ordering = ["-created_at", "-pk"]
        verbose_name = _("log correction")
        verbose_name_plural = _("log corrections")
        indexes = [
            models.Index(
                fields=["content_type", "object_pk", "status"],
                name="auditcorr_scope_idx",
            ),
        ]

    def __str__(self):
        return _(
            "Correction %(correction_id)s for %(object_repr)s: "
            "%(original_label)s -> %(corrected_label)s (%(status)s)"
        ) % {
            "correction_id": self.pk,
            "object_repr": self.object_repr or self.object_pk,
            "original_label": self.original_label or "?",
            "corrected_label": self.corrected_label,
            "status": self.get_status_display(),
        }

    @property
    def is_effective(self) -> bool:
        """Whether this correction is approved and visible as effective."""
        return self.status == CorrectionStatus.APPROVED

    @property
    def is_pending(self) -> bool:
        return self.status == CorrectionStatus.PENDING

    @property
    def scope_key(self) -> tuple[Any, str, Any]:
        """Object identity plus the original log version bounding the correction."""
        return (self.content_type_id, self.object_pk, self.original_log_id)


# Aliases for callers that prefer the domain vocabulary.
CorrectionRecord = LogCorrection
AuditCorrection = LogCorrection
LabelCorrection = LogCorrection
AuditCorrectionBatch = CorrectionBatch


class CorrectionWorkflowError(Exception):
    """Base class for correction workflow failures."""


class CorrectionScopeError(CorrectionWorkflowError):
    """Object identity or original log version is outside the correction scope."""


class CorrectionValidationError(CorrectionWorkflowError):
    """A correction request is missing required content."""


class CorrectionStateError(CorrectionWorkflowError):
    """A correction cannot transition from its current status."""


@dataclass
class CorrectionRequest:
    """One correction item as accepted by create_batch."""

    corrected_label: str
    reason: str
    original_log: Any = None
    original_log_pk: Any = None
    field_name: str = "label"


@dataclass
class ItemResult:
    """Outcome of processing a single batch item."""

    correction: LogCorrection
    ok: bool
    status: str
    error: str | None = None


@dataclass
class BatchResult:
    """Aggregated outcome of a batch run, including per-item results."""

    batch: CorrectionBatch | None
    results: list[ItemResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def succeeded(self) -> list[LogCorrection]:
        return [result.correction for result in self.results if result.ok]

    @property
    def failed(self) -> list[ItemResult]:
        return [result for result in self.results if not result.ok]

    @property
    def all_succeeded(self) -> bool:
        return bool(self.results) and all(result.ok for result in self.results)


def resolve_original_log(original_log=None, original_log_pk=None, using=None):
    """Resolve the immutable original LogEntry version for a correction."""
    log_entry_model = get_logentry_model()
    if isinstance(original_log, log_entry_model):
        return original_log
    pk = original_log_pk if original_log_pk is not None else original_log
    if pk is None:
        raise CorrectionScopeError(
            str(_("An original log entry (log version) is required."))
        )
    queryset = log_entry_model.objects
    if using is not None:
        queryset = queryset.using(using)
    try:
        return queryset.get(pk=pk)
    except log_entry_model.DoesNotExist as exc:
        raise CorrectionScopeError(
            str(_("Original log version %(pk)s does not exist.") % {"pk": pk})
        ) from exc


def require_text(value: Any, field_label: str) -> str:
    if value is None or not str(value).strip():
        raise CorrectionValidationError(
            str(_("%(field)s is required.") % {"field": field_label})
        )
    return str(value)


def extract_label_evidence(entry: Any, field_name: str = "label") -> tuple[str, dict]:
    """
    Extract the evidenced label value and raw changes of an original entry.

    For a regular field change the stored value is the [old, new] pair; the
    label evidenced by that log version is the value written by the operation
    (the new value). The raw changes dict is returned as evidence snapshot.
    """
    try:
        changes = entry.changes_dict or {}
    except Exception:  # pragma: no cover - defensive for unusual log models
        changes = getattr(entry, "changes", None) or {}
    if not isinstance(changes, dict):
        changes = {}

    change = changes.get(field_name)
    original_label = ""
    if isinstance(change, (list, tuple)) and change:
        evidenced = change[-1]
        if len(change) == 2 and change[0] is not None and change[1] is None:
            evidenced = change[0]
        original_label = "" if evidenced is None else str(evidenced)
    elif change is not None:
        original_label = str(change)
    return original_label, changes


def assert_scope(correction: LogCorrection, entry: Any) -> None:
    """Raise CorrectionScopeError when identity or log version does not match."""
    if (
        correction.content_type_id != entry.content_type_id
        or str(correction.object_pk) != str(entry.object_pk)
        or correction.original_log_id != entry.pk
        or (
            correction.object_id is not None
            and entry.object_id is not None
            and correction.object_id != entry.object_id
        )
    ):
        raise CorrectionScopeError(
            str(
                _(
                    "Correction scope does not match original log version "
                    "%(log_id)s for object %(object_pk)s."
                )
                % {"log_id": entry.pk, "object_pk": entry.object_pk}
            )
        )


def _check_identity_overrides(entry, content_type, object_pk, object_id) -> None:
    if content_type is not None:
        content_type_id = getattr(content_type, "pk", content_type)
        if int(content_type_id) != entry.content_type_id:
            raise CorrectionScopeError(
                str(_("Content type does not match the original log entry."))
            )
    if object_pk is not None and str(object_pk) != str(entry.object_pk):
        raise CorrectionScopeError(
            str(_("Object primary key does not match the original log entry."))
        )
    if object_id is not None and entry.object_id is not None:
        if int(object_id) != int(entry.object_id):
            raise CorrectionScopeError(
                str(_("Numeric object id does not match the original log entry."))
            )


def _coerce_item(item: Any) -> dict[str, Any]:
    if isinstance(item, CorrectionRequest):
        data = {
            "original_log": item.original_log,
            "original_log_pk": item.original_log_pk,
            "corrected_label": item.corrected_label,
            "reason": item.reason,
            "field_name": item.field_name,
        }
    elif isinstance(item, Mapping):
        data = dict(item)
    else:
        raise CorrectionValidationError(
            str(_("Correction items must be mappings or CorrectionRequest instances."))
        )
    data.setdefault("field_name", "label")
    return data


def create_correction(
    *,
    original_log: Any = None,
    original_log_pk: Any = None,
    corrected_label: str,
    reason: str,
    field_name: str = "label",
    batch: CorrectionBatch | None = None,
    content_type: Any = None,
    object_pk: Any = None,
    object_id: Any = None,
    using: str | None = None,
) -> LogCorrection:
    """
    Append one pending correction record scoped to an original log version.

    The object identity is derived from the original LogEntry; explicit identity
    arguments are only accepted when they agree with that evidence. The reason
    and the corrected label are mandatory.
    """
    entry = resolve_original_log(original_log, original_log_pk, using=using)
    reason_text = require_text(reason, _("correction reason"))
    corrected_text = require_text(corrected_label, _("corrected label"))
    field = field_name or "label"
    _check_identity_overrides(entry, content_type, object_pk, object_id)
    original_label, original_changes = extract_label_evidence(entry, field)

    correction = LogCorrection(
        batch=batch,
        content_type_id=entry.content_type_id,
        object_pk=entry.object_pk,
        object_id=entry.object_id,
        object_repr=entry.object_repr or "",
        original_log=entry,
        field_name=field,
        original_label=original_label,
        original_changes=original_changes,
        corrected_label=corrected_text,
        reason=reason_text,
        status=CorrectionStatus.PENDING,
    )
    correction.save(using=using)
    return correction


def create_batch(
    items: Sequence[Any],
    *,
    reviewer: Any = None,
    note: str = "",
    code: str | None = None,
    using: str | None = None,
) -> CorrectionBatch:
    """Create a batch and one pending correction record per item."""
    batch = CorrectionBatch(code=code or "", reviewer=reviewer, note=note or "")
    batch.save(using=using)
    for item in items:
        create_correction(batch=batch, using=using, **_coerce_item(item))
    batch.recount(save=True)
    return batch


def approve_correction(
    correction: LogCorrection,
    *,
    reviewer: Any = None,
    using: str | None = None,
) -> LogCorrection:
    """
    Approve one pending correction inside a transaction.

    The scope (object identity plus original log version) is re-checked against
    the stored record before the transition. The row is locked when the database
    supports it. If the surrounding transaction or savepoint rolls back after
    the status write, the correction remains pending in the database.
    """
    if correction.pk is not None and correction.status == CorrectionStatus.APPROVED:
        return correction

    with transaction.atomic(using=using):
        locked = (
            LogCorrection.objects.using(using).select_for_update().get(pk=correction.pk)
        )
        if locked.status == CorrectionStatus.APPROVED:
            correction.__dict__.update(locked.__dict__)
            return correction
        if locked.status != CorrectionStatus.PENDING:
            raise CorrectionStateError(
                str(
                    _("Correction %(pk)s cannot be approved from status %(status)s.")
                    % {"pk": locked.pk, "status": locked.status}
                )
            )

        entry = locked.original_log
        assert_scope(locked, entry)
        require_text(locked.reason, _("correction reason"))
        require_text(locked.corrected_label, _("corrected label"))

        locked.status = CorrectionStatus.APPROVED
        if reviewer is not None:
            locked.reviewer = reviewer
        locked.approved_at = django_timezone.now()
        locked.attempt_count += 1
        locked.last_error = ""
        locked.save(
            update_fields=[
                "status",
                "reviewer_id",
                "approved_at",
                "attempt_count",
                "last_error",
                "updated_at",
            ]
        )
        correction.__dict__.update(locked.__dict__)
    return correction


def process_batch(
    batch: CorrectionBatch,
    *,
    reviewer: Any = None,
    processor: Any = None,
    using: str | None = None,
) -> BatchResult:
    """
    Process every record of a batch with per-item transaction isolation.

    The default processor is approve_correction, which opens a nested
    transaction (savepoint) per record. A failing item is captured as an
    ItemResult; its error is recorded on the pending record and the other items
    keep processing. The batch aggregate is recomputed afterwards, so partial
    failure never produces a completed batch.
    """
    process_item = processor or approve_correction
    results: list[ItemResult] = []

    for correction in batch.corrections.order_by("pk"):
        try:
            if process_item is approve_correction:
                processed = process_item(correction, reviewer=reviewer, using=using)
            else:
                processed = process_item(correction)
            results.append(
                ItemResult(
                    correction=processed or correction,
                    ok=True,
                    status=(processed or correction).status,
                )
            )
        except Exception as exc:  # noqa: BLE001 - isolate partial batch failures
            correction.refresh_from_db(using=using)
            error = f"{type(exc).__name__}: {exc}"[:2000]
            LogCorrection.objects.using(using).filter(pk=correction.pk).update(
                last_error=error
            )
            correction.refresh_from_db(using=using)
            results.append(
                ItemResult(
                    correction=correction,
                    ok=False,
                    status=correction.status,
                    error=error,
                )
            )

    batch.recount()
    return BatchResult(batch=batch, results=results)


def submit_batch(
    items: Sequence[Any],
    *,
    reviewer: Any = None,
    note: str = "",
    processor: Any = None,
    using: str | None = None,
) -> BatchResult:
    """Create a batch from items and process it with partial-failure isolation."""
    with transaction.atomic(using=using):
        batch = create_batch(items, reviewer=reviewer, note=note, using=using)
        return process_batch(batch, reviewer=reviewer, processor=processor, using=using)


def resubmit_correction(
    correction: LogCorrection,
    *,
    corrected_label: str | None = None,
    reason: str | None = None,
    reviewer: Any = None,
    using: str | None = None,
) -> LogCorrection:
    """
    Resubmit a pending (possibly rolled-back or failed) correction.

    The request payload may be corrected first; the record then goes through the
    same transactional approval path as a new submission attempt.
    """
    if correction.status == CorrectionStatus.APPROVED:
        raise CorrectionStateError(
            str(_("Correction %(pk)s is already approved.") % {"pk": correction.pk})
        )
    update_fields = ["last_error", "updated_at"]
    correction.last_error = ""
    if corrected_label is not None:
        correction.corrected_label = require_text(corrected_label, _("corrected label"))
        update_fields.append("corrected_label")
    if reason is not None:
        correction.reason = require_text(reason, _("correction reason"))
        update_fields.append("reason")
    correction.save(update_fields=update_fields)
    return approve_correction(correction, reviewer=reviewer, using=using)


def approve_correction_queryset(
    queryset, *, reviewer: Any = None
) -> tuple[int, int, list[tuple[Any, str]]]:
    """Approve a queryset of corrections (e.g. an admin action) item by item."""
    approved = 0
    failed = 0
    errors: list[tuple[Any, str]] = []
    batch_ids: set[Any] = set()

    for correction in queryset.order_by("pk"):
        if correction.batch_id:
            batch_ids.add(correction.batch_id)
        try:
            approve_correction(correction, reviewer=reviewer)
            approved += 1
        except Exception as exc:  # noqa: BLE001 - report per-item action failures
            failed += 1
            message = f"{type(exc).__name__}: {exc}"[:2000]
            errors.append((correction.pk, message))
            LogCorrection.objects.filter(pk=correction.pk).update(last_error=message)

    for batch_id in batch_ids:
        try:
            CorrectionBatch.objects.get(pk=batch_id).recount()
        except CorrectionBatch.DoesNotExist:
            pass
    return approved, failed, errors


def get_corrections_for_entry(entry: Any):
    """All correction records appended against one original LogEntry version."""
    return (
        LogCorrection.objects.filter(original_log=entry)
        .select_related("batch", "reviewer")
        .order_by("-created_at", "-pk")
    )


def get_effective_corrections(entry: Any):
    """Approved corrections for one original log version, newest first."""
    return get_corrections_for_entry(entry).filter(status=CorrectionStatus.APPROVED)


def build_label_view(entry: Any, corrections: Sequence[LogCorrection], field_name: str):
    """Merge immutable original evidence with correction records for display."""
    original_label, original_changes = extract_label_evidence(entry, field_name)
    corrections = list(corrections)
    effective = [
        correction
        for correction in corrections
        if correction.status == CorrectionStatus.APPROVED
    ]
    pending = [
        correction
        for correction in corrections
        if correction.status == CorrectionStatus.PENDING
    ]
    latest_effective = effective[0] if effective else None
    return {
        "entry": entry,
        "field_name": field_name,
        "original_log_id": entry.pk,
        "original_label": original_label,
        "original_changes": original_changes,
        "corrections": corrections,
        "effective_corrections": effective,
        "pending_corrections": pending,
        "latest_effective": latest_effective,
        "current_label": (
            latest_effective.corrected_label
            if latest_effective is not None
            else original_label
        ),
        "has_effective_correction": latest_effective is not None,
    }


def get_label_view(entry: Any, field_name: str = "label") -> dict[str, Any]:
    """Structured audit-page view for one LogEntry: original plus corrections."""
    return build_label_view(
        entry, get_corrections_for_entry(entry), field_name=field_name
    )


def get_label_views(entries: Sequence[Any], field_name: str = "label") -> list[dict]:
    """Bulk version of get_label_view for a page of LogEntry rows."""
    entries = list(entries)
    if not entries:
        return []
    entry_ids = [entry.pk for entry in entries]
    grouped: dict[Any, list[LogCorrection]] = {}
    corrections = (
        LogCorrection.objects.filter(original_log_id__in=entry_ids)
        .select_related("batch", "reviewer")
        .order_by("-created_at", "-pk")
    )
    for correction in corrections:
        grouped.setdefault(correction.original_log_id, []).append(correction)
    return [
        build_label_view(entry, grouped.get(entry.pk, []), field_name=field_name)
        for entry in entries
    ]


def get_object_label_views(obj: Any, field_name: str = "label") -> list[dict]:
    """Label views for every LogEntry version of a tracked model instance."""
    log_entry_model = get_logentry_model()
    entries = log_entry_model.objects.get_for_object(obj).order_by("-timestamp", "-pk")
    return get_label_views(entries, field_name=field_name)


_BADGE_STYLES = {
    CorrectionStatus.APPROVED: (
        "background:#e6f4ea;color:#1e7e34;border:1px solid #b7dfc1;"
    ),
    CorrectionStatus.PENDING: (
        "background:#fff4e5;color:#9a6200;border:1px solid #f0d3a3;"
    ),
}


def render_corrections_html(entry: Any) -> str:
    """Render correction records for a LogEntry as a self-contained HTML table."""
    view = get_label_view(entry)
    corrections = view["corrections"]
    if not corrections:
        return ""

    parts = [
        format_html(
            '<div class="audit-corrections" style="margin:8px 0;">'
            '<div style="font-weight:600;margin-bottom:4px;">{}</div>'
            '<table style="width:100%;border-collapse:collapse;font-size:12px;">'
            "<thead><tr>"
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            '<th style="text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;">{}</th>'
            "</tr></thead><tbody>",
            _("Label corrections"),
            _("Status"),
            _("Original label"),
            _("Corrected label"),
            _("Reason"),
            _("Reviewer"),
            _("Created at"),
        )
    ]

    for correction in corrections:
        badge_style = _BADGE_STYLES.get(correction.status, "")
        status_cell = format_html(
            '<span style="padding:1px 6px;border-radius:3px;{}white-space:nowrap;">'
            "{}</span>",
            badge_style,
            correction.get_status_display(),
        )
        if correction.last_error:
            status_cell += format_html(
                '<div style="color:#b00020;margin-top:2px;max-width:220px;">{}</div>',
                correction.last_error,
            )
        reviewer = (
            str(correction.reviewer) if correction.reviewer_id else str(_("system"))
        )
        created = django_timezone.localtime(correction.created_at).strftime(
            "%Y-%m-%d %H:%M"
        )
        original = correction.original_label or view["original_label"] or "-"
        parts.append(
            format_html(
                "<tr>"
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;">{}</td>'
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;">{}</td>'
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;'
                'font-weight:600;">{}</td>'
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;'
                'max-width:260px;word-wrap:break-word;">{}</td>'
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;">{}</td>'
                '<td style="padding:4px 6px;border-bottom:1px solid #eee;vertical-align:top;'
                'white-space:nowrap;">{}</td>'
                "</tr>",
                status_cell,
                original,
                correction.corrected_label,
                correction.reason,
                reviewer,
                created,
            )
        )

    pending_count = len(view["pending_corrections"])
    effective_count = len(view["effective_corrections"])
    parts.append("</tbody></table>")
    parts.append(
        format_html(
            '<div style="margin-top:4px;font-size:12px;color:#555;">'
            "{}: {} &middot; {}: {}</div></div>",
            _("Effective corrections"),
            effective_count,
            _("Pending completion"),
            pending_count,
        )
    )
    return mark_safe("".join(parts))
