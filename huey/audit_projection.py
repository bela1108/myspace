"""Compatibility module for the Huey audit projection API.

The implementation lives in huey.audit; this module re-exports the same
public surface under the audit_projection name for callers that prefer
that terminology.
"""

from huey.audit import *  # noqa: F401,F403
from huey.audit import (  # noqa: F401
    DEFAULT_FIELD_CONFIG_VERSION,
    PROJECTION_SCHEMA_VERSION,
    PROJECTION_VERSION,
    AccessDecision,
    AliasResolver,
    AuditAccessDenied,
    AuditError,
    AuditEvidenceLedger,
    AuditPolicy,
    AuditProjector,
    AuditProjection,
    AuditReport,
    FailureProjection,
    FieldConfig,
    audit_queue,
    format_failure,
    main,
    project_bytes,
    project_message,
    project_task,
)
