from django.contrib.admin import SimpleListFilter
from django.utils.translation import gettext_lazy as _


class ResourceTypeFilter(SimpleListFilter):
    title = _("Resource Type")
    parameter_name = "resource_type"

    def lookups(self, request, model_admin):
        qs = model_admin.get_queryset(request)
        types = qs.values_list("content_type_id", "content_type__model")
        return list(types.order_by("content_type__model").distinct())

    def queryset(self, request, queryset):
        if self.value() is None:
            return queryset
        return queryset.filter(content_type_id=self.value())


class CIDFilter(SimpleListFilter):
    title = _("Correlation ID")
    parameter_name = "cid"

    def lookups(self, request, model_admin):
        return []

    def has_output(self):
        return True

    def queryset(self, request, queryset):
        if self.value() is None:
            return queryset
        return queryset.filter(cid=self.value())


class ActorRedactionKeyFilter(SimpleListFilter):
    title = _("Actor redaction clue")
    parameter_name = "actor_redaction_key"

    def lookups(self, request, model_admin):
        return []

    def has_output(self):
        return True

    def queryset(self, request, queryset):
        if self.value() is None:
            return queryset
        opts = queryset.model._meta
        permission = f"{opts.app_label}.view_actor_redaction_clue"
        if not request.user.has_perm(permission):
            # The clue is a restricted entry point; without the permission the
            # filter must not correlate redacted entries.
            return queryset.none()
        return queryset.filter(actor_redaction_key=self.value())
