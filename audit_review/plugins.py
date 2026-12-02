"""The three local audit plugins and the independent call record book.

The :class:`CallBook` is ground truth collected inside the plugin callbacks
themselves. The compliance checklist produced by the capability policy is
later asserted to be exactly consistent with these records, regardless of
the registration order.
"""

from __future__ import annotations

from collections.abc import Generator
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import count
from typing import Any
from typing import TYPE_CHECKING

from pluggy import HookimplMarker


if TYPE_CHECKING:
    from pluggy import PluginManager

audit_impl = HookimplMarker("audit")


@dataclass(frozen=True)
class CallRecord:
    """One actual entry into a plugin implementation."""

    seq: int
    plugin: str
    implementation: str
    hook: str
    kind: str
    sensitive_seen: tuple[str, ...]


class CallBook:
    """Append-only record of every plugin callback actually entered."""

    def __init__(self) -> None:
        self._records: list[CallRecord] = []
        self._seq = count(1)

    def record(
        self,
        *,
        plugin: str,
        implementation: str,
        hook: str,
        kind: str = "impl",
        sensitive_seen: Sequence[str] = (),
    ) -> CallRecord:
        record = CallRecord(
            seq=next(self._seq),
            plugin=plugin,
            implementation=implementation,
            hook=hook,
            kind=kind,
            sensitive_seen=tuple(sensitive_seen),
        )
        self._records.append(record)
        return record

    @property
    def records(self) -> Sequence[CallRecord]:
        return self._records

    def for_hook(self, hook: str) -> list[CallRecord]:
        return [record for record in self._records if record.hook == hook]

    def names_for_hook(self, hook: str) -> list[tuple[str, str, str]]:
        """Return ``(plugin, implementation, kind)`` in call order."""
        return [
            (record.plugin, record.implementation, record.kind)
            for record in self.for_hook(hook)
        ]


class AuditLedgerPlugin:
    """Approved ledger specialist with a narrow legacy signature and a wrapper.

    Its plain ``audit_review`` implementation only declares ``ledger``,
    demonstrating that signatures do not need to carry every sensitive
    parameter. Its ``audit_review_guard`` wrapper declares both financial
    projections and carries the matching two-capability approval.
    """

    registered_name = "audit_ledger"

    def __init__(
        self,
        book: CallBook,
        manager: PluginManager | None = None,
        *,
        recursive_notify: bool = False,
    ) -> None:
        self.book = book
        self.manager = manager
        self.recursive_notify = recursive_notify
        self.review_entries = 0

    @audit_impl
    def audit_review(
        self,
        report_id: str,
        title: str,
        ledger: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_review",
            hook="audit_review",
            kind="impl",
            sensitive_seen=("ledger",),
        )
        self.review_entries += 1
        if (
            self.recursive_notify
            and self.manager is not None
            and self.review_entries == 1
        ):
            # A recursive hook produced inside one dispatch: a different
            # hook (audit_notify) is adjudicated on its own projection while
            # sharing the dispatch's approval snapshot and audit trail.
            self.manager.hook.audit_notify(
                report_id=report_id,
                message=f"ledger review finished with {len(ledger)} entries",
                channel="audit",
            )
        return {
            "plugin": self.registered_name,
            "report_id": report_id,
            "title": title,
            "ledger_entries": len(ledger),
        }

    @audit_impl(wrapper=True, specname="audit_review")
    def audit_review_guard(
        self,
        report_id: str,
        title: str,
        ledger: Sequence[dict[str, Any]],
        accounts: Mapping[str, float],
    ) -> Generator[None, list[dict[str, Any]], list[dict[str, Any]]]:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_review_guard",
            hook="audit_review",
            kind="wrapper",
            sensitive_seen=("ledger", "accounts"),
        )
        outcome = yield
        for result in outcome:
            if isinstance(result, dict):
                result["compliance_guard"] = "registration-approved"
        return outcome

    @audit_impl
    def audit_findings(
        self,
        report_id: str,
        title: str,
        findings: Sequence[str],
    ) -> str:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_findings",
            hook="audit_findings",
        )
        return (
            f"{self.registered_name}: checked {len(findings)} findings for {report_id}"
        )

    @audit_impl
    def audit_notify(
        self,
        report_id: str,
        message: str,
        channel: str = "ops",
    ) -> dict[str, str]:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_notify",
            hook="audit_notify",
        )
        return {
            "plugin": self.registered_name,
            "report_id": report_id,
            "channel": channel,
            "message": message,
        }


class AuditAccountsPlugin:
    """Approved accounts specialist with a narrow accounts-only signature."""

    registered_name = "audit_accounts"

    def __init__(self, book: CallBook) -> None:
        self.book = book

    @audit_impl
    def audit_review(
        self,
        report_id: str,
        title: str,
        accounts: Mapping[str, float],
    ) -> dict[str, Any]:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_review",
            hook="audit_review",
            kind="impl",
            sensitive_seen=("accounts",),
        )
        return {
            "plugin": self.registered_name,
            "report_id": report_id,
            "title": title,
            "account_count": len(accounts),
            "account_total": round(sum(accounts.values()), 2),
        }

    @audit_impl
    def audit_findings(
        self,
        report_id: str,
        title: str,
        findings: Sequence[str],
    ) -> str:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_findings",
            hook="audit_findings",
        )
        return (
            f"{self.registered_name}: reconciled {len(findings)} findings "
            f"for {report_id}"
        )


class ShadowCustomPlugin:
    """Business-team custom plugin without registration approval.

    Its full financial signature would project both sensitive parameters,
    so the capability gate excludes its ``audit_review`` implementation.
    Its non-sensitive hooks remain active, showing that custom plugins are
    still welcome outside the financial data boundary.
    """

    registered_name = "shadow_custom"

    def __init__(self, book: CallBook) -> None:
        self.book = book

    @audit_impl
    def audit_review(
        self,
        report_id: str,
        title: str,
        ledger: Sequence[dict[str, Any]],
        accounts: Mapping[str, float],
    ) -> dict[str, Any]:
        # This record must never exist for the financial dispatch: the gate
        # excludes this implementation before _multicall invokes it.
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_review",
            hook="audit_review",
            kind="impl",
            sensitive_seen=("ledger", "accounts"),
        )
        return {"plugin": self.registered_name, "leaked_financial_data": True}

    @audit_impl
    def audit_findings(
        self,
        report_id: str,
        title: str,
        findings: Sequence[str],
    ) -> str:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_findings",
            hook="audit_findings",
        )
        return f"{self.registered_name}: business-team finding ({len(findings)} items)"

    @audit_impl
    def audit_notify(
        self,
        report_id: str,
        message: str,
        channel: str = "ops",
    ) -> str:
        self.book.record(
            plugin=self.registered_name,
            implementation="audit_notify",
            hook="audit_notify",
        )
        return f"{self.registered_name} notify[{channel}]: {message}"


def build_plugin(
    name: str,
    book: CallBook,
    manager: PluginManager | None = None,
    *,
    recursive_notify: bool = False,
) -> Any:
    """Instantiate one of the three local plugins by registered name."""
    if name == AuditLedgerPlugin.registered_name:
        return AuditLedgerPlugin(book, manager, recursive_notify=recursive_notify)
    if name == AuditAccountsPlugin.registered_name:
        return AuditAccountsPlugin(book)
    if name == ShadowCustomPlugin.registered_name:
        return ShadowCustomPlugin(book)
    raise KeyError(f"unknown local plugin {name!r}")
