from django.apps import apps
from django.contrib.admin import SimpleListFilter
from django.db.models import Q
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from auditlog.ranges import (
    MISSING_BUCKET_KEY,
    filter_by_range_bucket,
    filter_exact_change,
    range_bucket_query,
    user_can_view_exact_ranges,
)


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


class RangeBucketFilter(SimpleListFilter):
    """Filter LogEntry rows through a stored coarse range projection."""

    title = _("Change range")
    parameter_name = "range_bucket"
    range_field: str | None = None
    range_app_label: str | None = None
    range_model_name: str | None = None
    range_config: dict | None = None

    def lookups(self, request, model_admin):
        config = self.range_config or {}
        choices = [(bucket.key, bucket.label) for bucket in config.get("buckets", ())]
        choices.append((MISSING_BUCKET_KEY, _("Legacy / unclassified")))
        return choices

    def queryset(self, request, queryset):
        bucket_key = self.value()
        if not bucket_key:
            return queryset

        config = self.range_config or {}
        valid_keys = {bucket.key for bucket in config.get("buckets", ())}
        if bucket_key != MISSING_BUCKET_KEY and bucket_key not in valid_keys:
            return queryset.none()

        return filter_by_range_bucket(
            queryset,
            self.range_field or "",
            bucket_key,
            app_label=self.range_app_label,
            model_name=self.range_model_name,
        )


class ChangeRangeFilter(RangeBucketFilter):
    """One sidebar filter covering every registered projected numeric field."""

    title = _("Change range")
    parameter_name = "change_range"

    def lookups(self, request, model_admin):
        from auditlog.registry import auditlog

        choices = []
        for model in auditlog.get_models():
            model_configs = auditlog.get_range_fields(model)
            for field_name, config in model_configs.items():
                prefix = (
                    f"{model._meta.app_label}.{model._meta.model_name}.{field_name}"
                )
                field_label = self._field_label(model, field_name)
                for bucket in config["buckets"]:
                    choices.append(
                        (f"{prefix}:{bucket.key}", f"{field_label}: {bucket.label}")
                    )
                choices.append(
                    (
                        f"{prefix}:{MISSING_BUCKET_KEY}",
                        f"{field_label}: {_('Legacy / unclassified')}",
                    )
                )
        return choices

    def queryset(self, request, queryset):
        selection = self.value()
        if not selection:
            return queryset

        from auditlog.registry import auditlog

        if ":" in selection:
            return self._query_encoded_selection(queryset, selection)

        matching_queries = []
        for model in auditlog.get_models():
            app_label = model._meta.app_label
            model_name = model._meta.model_name
            for field_name, config in auditlog.get_range_fields(model).items():
                valid_keys = {bucket.key for bucket in config["buckets"]}
                if selection == MISSING_BUCKET_KEY or selection in valid_keys:
                    matching_queries.append(
                        range_bucket_query(
                            field_name,
                            selection,
                            app_label=app_label,
                            model_name=model_name,
                        )
                    )
        if not matching_queries:
            return queryset.none()
        combined_query = Q()
        for bucket_query in matching_queries:
            combined_query |= bucket_query
        return queryset.filter(combined_query)

    def _query_encoded_selection(self, queryset, selection):
        try:
            prefix, bucket_key = selection.rsplit(":", 1)
            app_label, model_name, field_name = prefix.split(".", 2)
            model = apps.get_model(app_label, model_name)
            from auditlog.registry import auditlog

            config = auditlog.get_range_fields(model).get(field_name)
        except (ValueError, LookupError):
            return queryset.none()

        if config is None:
            return queryset.none()
        valid_keys = {bucket.key for bucket in config["buckets"]}
        if bucket_key != MISSING_BUCKET_KEY and bucket_key not in valid_keys:
            return queryset.none()

        return filter_by_range_bucket(
            queryset,
            field_name,
            bucket_key,
            app_label=app_label,
            model_name=model_name,
        )

    @staticmethod
    def _field_label(model, field_name):
        try:
            return str(model._meta.get_field(field_name).verbose_name)
        except Exception:
            return field_name


def build_range_bucket_filters():
    from auditlog.registry import auditlog

    filters = []
    for model in auditlog.get_models():
        for field_name, config in auditlog.get_range_fields(model).items():
            app_label = model._meta.app_label
            model_name = model._meta.model_name
            filter_parameter_name = (
                f"range_bucket_{app_label}_{model_name}_{field_name}"
            )
            field_label = ChangeRangeFilter._field_label(model, field_name)

            class _ConfiguredRangeBucketFilter(RangeBucketFilter):
                title = _("%(field)s range") % {"field": field_label}
                parameter_name = filter_parameter_name
                range_field = field_name
                range_app_label = app_label
                range_model_name = model_name
                range_config = config

            _ConfiguredRangeBucketFilter.__name__ = (
                f"RangeBucket_{app_label}_{model_name}_{field_name}"
            ).replace(".", "_")
            filters.append(_ConfiguredRangeBucketFilter)
    return filters


def apply_exact_range_parameters(request, queryset):
    if request is None or not user_can_view_exact_ranges(request.user):
        return queryset

    from auditlog.registry import auditlog

    for model in auditlog.get_models():
        app_label = model._meta.app_label
        model_name = model._meta.model_name
        for field_name in auditlog.get_range_fields(model):
            parameter_names = (
                f"exact_change_{app_label}_{model_name}_{field_name}",
                f"exact_change_{field_name}",
            )
            value = next(
                (
                    request.GET.get(name)
                    for name in parameter_names
                    if request.GET.get(name)
                ),
                None,
            )
            if value:
                queryset = filter_exact_change(
                    queryset,
                    field_name,
                    value,
                    app_label=app_label,
                    model_name=model_name,
                )

    raw_exact = request.GET.get("exact_change")
    if raw_exact and "=" in raw_exact:
        target, value = raw_exact.split("=", 1)
        try:
            app_label, model_name, field_name = target.split(".", 2)
            model = apps.get_model(app_label, model_name)
            if auditlog.contains(model) and field_name in auditlog.get_range_fields(
                model
            ):
                queryset = filter_exact_change(
                    queryset,
                    field_name,
                    value,
                    app_label=app_label,
                    model_name=model_name,
                )
        except (ValueError, LookupError):
            return queryset.none()
    return queryset


def render_range_filter_help(user):
    if user_can_view_exact_ranges(user):
        return format_html(
            '<p class="auditlog-range-help">{}</p>',
            _("Exact change queries are available to authorized administrators."),
        )
    return format_html(
        '<p class="auditlog-range-help">{}</p>',
        _("Only authorized interval buckets are available for restricted fields."),
    )


class ExactChangeRangeFilter(SimpleListFilter):
    """Authorized exact-value query for one projected numeric change field."""

    title = _("Exact change")
    parameter_name = "exact_change"
    template = "auditlog/exact_range_filter.html"

    def lookups(self, request, model_admin):
        return []

    def has_output(self):
        request = getattr(self, "request", None)
        return user_can_view_exact_ranges(getattr(request, "user", None))

    @property
    def preserved_parameters(self):
        if not hasattr(self, "request"):
            return []
        return [
            (key, value)
            for key, values in self.request.GET.lists()
            for value in values
            if key not in {self.parameter_name, "p"}
        ]

    def queryset(self, request, queryset):
        if not user_can_view_exact_ranges(request.user):
            return queryset

        selection = self.value()
        if not selection:
            return queryset

        target, separator, value = selection.partition("=")
        if not separator or not value:
            return queryset.none()

        from auditlog.registry import auditlog

        target_parts = target.split(".")
        if len(target_parts) == 3:
            app_label, model_name, field_name = target_parts
            try:
                model = apps.get_model(app_label, model_name)
            except LookupError:
                return queryset.none()
            config = auditlog.get_range_fields(model).get(field_name)
        elif len(target_parts) == 1:
            field_name = target_parts[0]
            matches = [
                (model, config)
                for model in auditlog.get_models()
                for configured_field, config in auditlog.get_range_fields(model).items()
                if configured_field == field_name
            ]
            if len(matches) != 1:
                return queryset.none()
            model, config = matches[0]
            app_label = model._meta.app_label
            model_name = model._meta.model_name
        else:
            return queryset.none()

        if config is None:
            return queryset.none()

        return filter_exact_change(
            queryset,
            field_name,
            value,
            app_label=app_label,
            model_name=model_name,
        )
