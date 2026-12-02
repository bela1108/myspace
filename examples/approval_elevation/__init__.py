"""Approval elevation integration example for Werkzeug.

Public reusable building blocks live in approval_kit; the WSGI integration
is ApprovalElevationApp in approval_app; run demo.py for the scripted
end-to-end demonstration (legal elevation plus old-proof replay).
"""

from __future__ import annotations

from .approval_app import ApprovalElevationApp
from .approval_kit import (
    COOKIE_NAME,
    ROLE_ELEVATED,
    ROLE_VISITOR,
    ApprovalCase,
    ApprovalKitError,
    ApprovalResult,
    ApprovalService,
    ApprovalWorkflow,
    AuditEvent,
    AuditLog,
    ConsumeResult,
    ProofRecord,
    ProofRegistry,
    SessionState,
    SessionStore,
    TokenError,
    TokenSigner,
    build_workflow,
    short_id,
)

__all__ = [
    "COOKIE_NAME",
    "ROLE_ELEVATED",
    "ROLE_VISITOR",
    "ApprovalCase",
    "ApprovalElevationApp",
    "ApprovalKitError",
    "ApprovalResult",
    "ApprovalService",
    "ApprovalWorkflow",
    "AuditEvent",
    "AuditLog",
    "ConsumeResult",
    "ProofRecord",
    "ProofRegistry",
    "SessionState",
    "SessionStore",
    "TokenError",
    "TokenSigner",
    "build_workflow",
    "short_id",
]
