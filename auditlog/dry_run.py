"""Compatibility module for the Auditlog rehearsal (dry-run) scope."""

from auditlog.rehearsal import *  # noqa: F401,F403
from auditlog.rehearsal import (  # noqa: F401
    AuditExportCursor,
    AuditRehearsal,
    CandidateJudgement,
    Rehearsal,
    RehearsalCandidate,
    RehearsalConfirmation,
    RehearsalContext,
    RehearsalJudgement,
    RehearsalReceipt,
    RehearsalReport,
    RehearsalScope,
    audit_rehearsal,
    dry_run,
    dryrun,
    export_cursor,
    export_entries,
    get_active_rehearsal,
    is_rehearsing,
    iter_exportable,
    rehearse,
    rehearsal,
)
