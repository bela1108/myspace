from functools import cached_property

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.db.models.constants import LOOKUP_SEP
from django.utils.translation import gettext_lazy as _

from auditlog import get_logentry_model
from auditlog.filters import (
    ChangeRangeFilter,
    CIDFilter,
    ExactChangeRangeFilter,
    ResourceTypeFilter,
    build_range_bucket_filters,
)
from auditlog.mixins import LogEntryAdminMixin
from auditlog.ranges import user_can_view_exact_ranges
from auditlog.render import render_logentry_changes_html, render_range_summary

LogEntry = get_logentry_model()

RAW_CHANGE_LOOKUP_ROOTS = {"changes", "changes_text", "serialized_data"}


@admin.register(LogEntry)
class LogEntryAdmin(admin.ModelAdmin, LogEntryAdminMixin):
    date_hierarchy = "timestamp"
    list_select_related = ["content_type", "actor"]
    list_display = [
        "created",
        "resource_url",
        "action",
        "msg_short",
        "range_summary",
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
    list_filter = [
        "action",
        ResourceTypeFilter,
        CIDFilter,
        ChangeRangeFilter,
        *build_range_bucket_filters(),
        ExactChangeRangeFilter,
    ]
    readonly_fields = ["created", "resource_url", "action", "user_url", "msg"]
    fieldsets = [
        (None, {"fields": ["created", "user_url", "resource_url", "cid"]}),
        (_("Changes"), {"fields": ["action", "msg"]}),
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

    def get_search_fields(self, request):
        search_fields = list(super().get_search_fields(request))
        if not user_can_view_exact_ranges(request.user):
            return [field for field in search_fields if field != "changes"]
        return search_fields

    def lookup_allowed(self, lookup, value, request):
        if not user_can_view_exact_ranges(request.user):
            lookup_root = lookup.split(LOOKUP_SEP, 1)[0]
            if lookup_root in RAW_CHANGE_LOOKUP_ROOTS:
                return False
        return super().lookup_allowed(lookup, value, request)

    @admin.display(description=_("Changes"))
    def msg(self, obj):
        user = getattr(getattr(self, "request", None), "user", None)
        return render_logentry_changes_html(obj, user)

    @admin.display(description=_("Change ranges"))
    def range_summary(self, obj):
        user = getattr(getattr(self, "request", None), "user", None)
        return render_range_summary(obj, user)
