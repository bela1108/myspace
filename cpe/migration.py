#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""Backward/forward-friendly name for :mod:`cpe.audit`.

Older integrations tend to call this a "migration" or "reconciliation"
module.  Keep both import paths so a report can be replayed even if callers
use a different vocabulary.
"""

from __future__ import absolute_import, unicode_literals

from .audit import (  # noqa: F401
    SCHEMA,
    AuditError,
    AuditResult,
    Audit,
    MigrationAudit,
    MigrationAuditor,
    MigrationReport,
    OWNED,
    DOUBLE_CLAIMED,
    LOST,
    UNKNOWN_MODEL,
    OUT_OF_SCOPE,
    GAINED,
    audit,
    audit_cpe_migration,
    audit_migration,
    migration_audit,
    reconcile,
    reconcile_migration,
    replay_audit,
    main,
)


if __name__ == "__main__":
    import sys
    sys.exit(main())
