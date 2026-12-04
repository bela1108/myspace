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


_REHEARSAL_EXPORTS = {
    "rehearsal",
    "rehearse",
    "dry_run",
    "dryrun",
    "audit_rehearsal",
    "RehearsalScope",
    "RehearsalReport",
    "RehearsalReceipt",
    "RehearsalCandidate",
    "RehearsalConfirmation",
    "CandidateJudgement",
    "RehearsalJudgement",
    "Rehearsal",
    "AuditRehearsal",
    "RehearsalContext",
    "AuditExportCursor",
    "get_active_rehearsal",
    "is_rehearsing",
    "export_cursor",
    "iter_exportable",
    "export_entries",
}


def __getattr__(name):
    # Lazy re-export of the explicit rehearsal scope so that importing the
    # auditlog package stays lightweight (and works before Django is set up).
    if name in _REHEARSAL_EXPORTS:
        from importlib import import_module

        rehearsal_module = import_module("auditlog.rehearsal")
        return getattr(rehearsal_module, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
