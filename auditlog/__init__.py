from __future__ import annotations

from importlib.metadata import version

from django.apps import apps as django_apps
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

__version__ = version("django-auditlog")


def get_logentry_model():
    model_string = getattr(settings, "AUDITLOG_LOGENTRY_MODEL", "auditlog.LogEntry")
    try:
        return django_apps.get_model(model_string, require_ready=False)
    except ValueError:
        raise ImproperlyConfigured(
            "AUDITLOG_LOGENTRY_MODEL must be of the form 'app_label.model_name'"
        )
    except LookupError:
        raise ImproperlyConfigured(
            "AUDITLOG_LOGENTRY_MODEL refers to model '%s' that has not been installed"
            % model_string
        )


def compensate(entry, *args, **kwargs):
    """Compensate (part of) an earlier log entry.

    Kept as a lazy import so ``auditlog`` can still be imported before Django's
    app registry is ready.
    """
    from auditlog.compensation import compensate as _compensate

    return _compensate(entry, *args, **kwargs)


def create_compensation(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def restore(entry, *args, **kwargs):
    """Alias for :func:`compensate`."""
    return compensate(entry, *args, **kwargs)


def remaining_responsibility(entry):
    """Recompute the outstanding responsibility of an original entry."""
    from auditlog.compensation import remaining_responsibility as _remaining

    return _remaining(entry)
