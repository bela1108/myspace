from .cpe import CPE


_AUDIT_EXPORTS = (
    "AuditError",
    "AuditResult",
    "Audit",
    "MigrationAudit",
    "MigrationAuditor",
    "MigrationReport",
    "audit",
    "audit_cpe_migration",
    "audit_migration",
    "migration_audit",
    "reconcile",
    "reconcile_migration",
    "replay_audit",
)

__all__ = ["CPE"] + list(_AUDIT_EXPORTS)


def __getattr__(name):
    """Load audit helpers lazily so ``python -m cpe.audit`` stays warning-free."""
    if name in _AUDIT_EXPORTS:
        import importlib
        audit_module = importlib.import_module(".audit", __name__)
        return getattr(audit_module, name)
    raise AttributeError("module {0!r} has no attribute {1!r}".format(__name__, name))


def __dir__():
    return sorted(list(globals()) + list(_AUDIT_EXPORTS))


import sys as _sys
if _sys.version_info < (3, 7):  # pragma: no cover - legacy import fallback
    from .audit import (  # noqa: F401,E402
        AuditError,
        AuditResult,
        Audit,
        MigrationAudit,
        MigrationAuditor,
        MigrationReport,
        audit,
        audit_cpe_migration,
        audit_migration,
        migration_audit,
        reconcile,
        reconcile_migration,
        replay_audit,
    )
