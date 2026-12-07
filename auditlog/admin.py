from functools import cached_property

from django.contrib import admin, messages
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from auditlog import get_logentry_model
from auditlog.corrections import (
    CorrectionBatch,
    LogCorrection,
    approve_correction_queryset,
)
from auditlog.filters import CIDFilter, ResourceTypeFilter
from auditlog.mixins import LogEntryAdminMixin

LogEntry = get_logentry_model()


@admin.register(LogEntry)
class LogEntryAdmin(admin.ModelAdmin, LogEntryAdminMixin):
    date_hierarchy = "timestamp"
    list_select_related = ["content_type", "actor"]
    list_display = [
        "created",
        "resource_url",
        "action",
        "msg_short",
        "user_url",
        "cid_url",
    ]
    search_fields = [
        "timestamp",
        "object_repr",
        "changes",
        "actor__first_name",
        "actor__last_name",
        f"actor__{get_user_model().USERNAME_FIELD}",
    ]
    list_filter = ["action", ResourceTypeFilter, CIDFilter]
    readonly_fields = [
        "created",
        "resource_url",
        "action",
        "user_url",
        "msg",
        "corrections_summary",
    ]
    fieldsets = [
        (None, {"fields": ["created", "user_url", "resource_url", "cid"]}),
        (_("Changes"), {"fields": ["action", "msg"]}),
        (_("Label corrections"), {"fields": ["corrections_summary"]}),
    ]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    @cached_property
    def _own_url_names(self):
        return [pattern.name for pattern in self.urls if pattern.name]

    def has_delete_permission(self, request, obj=None):
        if (
            request.resolver_match
            and request.resolver_match.url_name not in self._own_url_names
        ):
            # only allow cascade delete to satisfy delete_related flag
            return super().has_delete_permission(request, obj)
        return False

    def get_queryset(self, request):
        self.request = request
        return super().get_queryset(request=request)


class LogCorrectionInline(admin.TabularInline):
    """Read-only list of correction records belonging to a batch."""

    model = LogCorrection
    fk_name = "batch"
    extra = 0
    can_delete = False
    show_change_link = True
    readonly_fields = [
        "content_type",
        "object_pk",
        "object_id",
        "object_repr",
        "original_log",
        "field_name",
        "original_label",
        "original_changes",
        "corrected_label",
        "reason",
        "status",
        "reviewer",
        "approved_at",
        "attempt_count",
        "last_error",
        "created_at",
        "updated_at",
    ]
    fields = readonly_fields

    def has_add_permission(self, request, obj=None):
        return False


@admin.register(CorrectionBatch)
class CorrectionBatchAdmin(admin.ModelAdmin):
    list_display = [
        "code",
        "status",
        "total_count",
        "approved_count",
        "pending_count",
        "failed_count",
        "reviewer",
        "created_at",
        "completed_at",
    ]
    list_filter = ["status"]
    search_fields = [
        "code",
        "note",
        "reviewer__username",
        "corrections__code",
        "corrections__corrected_label",
        "corrections__reason",
        "corrections__object_repr",
        "corrections__object_pk",
    ]
    readonly_fields = [
        "code",
        "reviewer",
        "note",
        "status",
        "total_count",
        "approved_count",
        "pending_count",
        "failed_count",
        "created_at",
        "updated_at",
        "completed_at",
    ]
    inlines = [LogCorrectionInline]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(LogCorrection)
class LogCorrectionAdmin(admin.ModelAdmin):
    list_display = [
        "id",
        "batch_link",
        "content_type",
        "object_repr",
        "field_name",
        "original_label",
        "corrected_label",
        "status_badge",
        "reviewer",
        "attempt_count",
        "created_at",
    ]
    list_filter = ["status", "field_name", "content_type"]
    search_fields = [
        "object_repr",
        "object_pk",
        "original_label",
        "corrected_label",
        "reason",
        "last_error",
        "batch__code",
    ]
    readonly_fields = [
        "batch",
        "content_type",
        "object_pk",
        "object_id",
        "object_repr",
        "original_log",
        "field_name",
        "original_label",
        "original_changes",
        "corrected_label",
        "reason",
        "status",
        "reviewer",
        "approved_at",
        "attempt_count",
        "last_error",
        "created_at",
        "updated_at",
    ]
    actions = ["approve_selected_corrections"]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description=_("Batch"))
    def batch_link(self, obj):
        if not obj.batch_id:
            return "-"
        url = reverse("admin:auditlog_correctionbatch_change", args=[obj.batch_id])
        return format_html('<a href="{}">{}</a>', url, obj.batch.code)

    @admin.display(description=_("Status"), ordering="status")
    def status_badge(self, obj):
        styles = {
            "approved": ("background:#e6f4ea;color:#1e7e34;border:1px solid #b7dfc1;"),
            "pending": ("background:#fff4e5;color:#9a6200;border:1px solid #f0d3a3;"),
        }
        return format_html(
            '<span style="padding:1px 6px;border-radius:3px;{}white-space:nowrap;">'
            "{}</span>",
            styles.get(obj.status, ""),
            obj.get_status_display(),
        )

    @admin.action(description=_("Approve selected corrections (isolated per item)"))
    def approve_selected_corrections(self, request, queryset):
        approved, failed, errors = approve_correction_queryset(
            queryset, reviewer=request.user
        )
        if approved:
            self.message_user(
                request,
                _("%(count)d correction(s) approved and became effective.")
                % {"count": approved},
                level=messages.SUCCESS,
            )
        if failed:
            detail = "; ".join(f"#{pk}: {message}" for pk, message in errors[:5])
            self.message_user(
                request,
                _(
                    "%(count)d correction(s) failed and remain pending; "
                    "the batch was not marked completed. %(detail)s"
                )
                % {"count": failed, "detail": detail},
                level=messages.WARNING,
            )
