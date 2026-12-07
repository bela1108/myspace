from django import template

from auditlog.render import render_logentry_changes_html as render_changes

register = template.Library()


@register.filter
def render_logentry_changes_html(log_entry):
    """
    Format LogEntry changes as HTML.

    Usage in template:
    {{ log_entry_object|render_logentry_changes_html|safe }}
    """
    return render_changes(log_entry)


@register.simple_tag
def audit_label_view(log_entry, field_name="label"):
    """
    Return the merged audit-page view for one LogEntry: original evidence plus
    its append-only correction records (effective and pending).

    Usage in template:
    {% audit_label_view entry as label_view %}
    """
    from auditlog.corrections import get_label_view

    return get_label_view(log_entry, field_name=field_name)
