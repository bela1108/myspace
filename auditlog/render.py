from django.core.exceptions import FieldDoesNotExist
from django.forms.utils import pretty_name
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from auditlog.ranges import (
    get_range_field_config,
    get_range_view,
    user_can_view_exact_ranges,
)


def render_logentry_changes_html(log_entry, user=None):
    changes = log_entry.changes_dict
    if not changes:
        return ""

    atom_changes = {}
    m2m_changes = {}

    # Separate regular fields from M2M changes
    for field, change in changes.items():
        if isinstance(change, dict) and change.get("type") == "m2m":
            m2m_changes[field] = change
        else:
            atom_changes[field] = change

    html_parts = []

    # Render regular field changes
    if atom_changes:
        html_parts.append(_render_field_changes(log_entry, atom_changes, user))

    # Render M2M relationship changes
    if m2m_changes:
        html_parts.append(_render_m2m_changes(log_entry, m2m_changes))

    return mark_safe("".join(html_parts))


def get_field_verbose_name(log_entry, field_name):
    from auditlog.registry import auditlog

    model = log_entry.content_type.model_class()
    if model is None:
        return field_name

    # Try to get verbose name from auditlog mapping
    try:
        if auditlog.contains(model._meta.model):
            model_fields = auditlog.get_model_fields(model._meta.model)
            mapping_field_name = model_fields["mapping_fields"].get(field_name)
            if mapping_field_name:
                return mapping_field_name
    except KeyError:
        # Model definition in auditlog was probably removed
        pass

    # Fall back to Django field verbose_name
    try:
        field = model._meta.get_field(field_name)
        return pretty_name(getattr(field, "verbose_name", field_name))
    except FieldDoesNotExist:
        return pretty_name(field_name)


def _render_field_changes(log_entry, atom_changes, user=None):
    rows = []
    rows.append(_format_header("#", _("Field"), _("From"), _("To")))

    for i, (field, change) in enumerate(sorted(atom_changes.items()), 1):
        field_name = get_field_verbose_name(log_entry, field)
        range_config = get_range_field_config(log_entry, field)
        if range_config is not None and not user_can_view_exact_ranges(
            user, range_config
        ):
            rows.append(_format_projection_row(i, field_name, log_entry, field, user))
            continue
        values = ["***", "***"] if field == "password" else change
        rows.append(_format_row(i, field_name, *values))

    return f"<table>{''.join(rows)}</table>"


def _format_projection_row(index, field_name, log_entry, field, user):
    view = get_range_view(log_entry, field, user)
    if view.get("access") == "range":
        range_html = format_html(
            '<span class="auditlog-range-label" data-bucket="{}">{}</span>',
            view.get("bucket", ""),
            view.get("label", ""),
        )
    else:
        range_html = format_html(
            '<span class="auditlog-range-unavailable">{}</span>',
            view.get("label", _("Range unavailable")),
        )
    return format_html(
        '<tr><td>{}</td><td>{}</td><td colspan="2">{}</td></tr>',
        index,
        field_name,
        range_html,
    )


def render_range_summary(log_entry, user=None):
    projections = getattr(log_entry, "range_projections", None)
    if not isinstance(projections, dict) or not projections:
        return ""

    changes = log_entry.changes_dict or {}
    parts = []
    for field_name, projection in projections.items():
        verbose_name = get_field_verbose_name(log_entry, field_name)
        config = get_range_field_config(log_entry, field_name)
        if user_can_view_exact_ranges(user, config):
            change = changes.get(field_name)
            if isinstance(change, (list, tuple)) and len(change) == 2:
                content = f"{change[0]} → {change[1]}"
            else:
                content = str(projection.get("label") or projection.get("bucket", ""))
            parts.append(
                format_html(
                    '<span class="auditlog-range-exact">{}</span>',
                    f"{verbose_name}: {content}",
                )
            )
        else:
            label = projection.get("label") or projection.get("bucket") or ""
            parts.append(
                format_html(
                    '<span class="auditlog-range-bucket" data-bucket="{}">{}: {}</span>',
                    projection.get("bucket", ""),
                    verbose_name,
                    label,
                )
            )
    return format_html_join(mark_safe("<br>"), "{}", ((part,) for part in parts))


def _render_m2m_changes(log_entry, m2m_changes):
    rows = []
    rows.append(_format_header("#", _("Relationship"), _("Action"), _("Objects")))

    for i, (field, change) in enumerate(sorted(m2m_changes.items()), 1):
        field_name = get_field_verbose_name(log_entry, field)
        objects_html = format_html_join(
            mark_safe("<br>"),
            "{}",
            [(obj,) for obj in change["objects"]],
        )
        rows.append(_format_row(i, field_name, change["operation"], objects_html))

    return f"<table>{''.join(rows)}</table>"


def _format_header(*labels):
    return format_html("".join(["<tr>", "<th>{}</th>" * len(labels), "</tr>"]), *labels)


def _format_row(*values):
    return format_html("".join(["<tr>", "<td>{}</td>" * len(values), "</tr>"]), *values)
