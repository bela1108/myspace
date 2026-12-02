"""Hook specifications for the audit-service scenario."""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any

from pluggy import HookspecMarker


#: Marker namespace matching the ``PluginManager("audit")`` project name.
audit_spec = HookspecMarker("audit")


class AuditHooks:
    """Hooks of the audit service.

    ``audit_review`` carries the financial projections (``ledger`` and
    ``accounts``). ``audit_findings`` and ``audit_notify`` only carry
    non-sensitive parameters, so legacy narrow signatures keep working.
    """

    @audit_spec
    def audit_review(
        self,
        report_id: str,
        title: str,
        ledger: Sequence[dict[str, Any]] | None = None,
        accounts: Mapping[str, float] | None = None,
        auditor: str = "audit-bot",
    ) -> dict[str, Any]:
        """Review one audit report and return per-plugin review fragments."""

    @audit_spec
    def audit_findings(
        self,
        report_id: str,
        title: str,
        findings: Sequence[str],
    ) -> list[str]:
        """Collect non-financial review findings from plugins."""

    @audit_spec
    def audit_notify(
        self,
        report_id: str,
        message: str,
        channel: str = "ops",
    ) -> None:
        """Send a non-sensitive notification about a review."""
