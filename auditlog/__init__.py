from __future__ import annotations

from importlib.metadata import version

from django.apps import apps as django_apps
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from auditlog.transaction import (
    AuditTransaction,
    AuditTransactionView,
    audit_savepoint,
    audit_transaction,
)

__all__ = [
    "AuditTransaction",
    "AuditTransactionView",
    "__version__",
    "audit_savepoint",
    "audit_transaction",
    "get_logentry_model",
]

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
