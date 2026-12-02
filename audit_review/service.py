"""Run the three local plugins in every registration order and verify
that the policy-generated review checklist matches the actual calls.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
import itertools
from typing import Any

from .hooks import AuditHooks
from .plugins import build_plugin
from .plugins import CallBook
from .policy import build_policy
from .policy import PLUGIN_NAMES
from pluggy import CapabilityPolicy
from pluggy import PluginManager


REPORT_ID = "R-2026-1203-001"
REPORT_TITLE = "2026 年第三季度财务审计"
LEDGER_PAYLOAD: list[dict[str, Any]] = [
    {"entry_id": "L-1", "account": "cash", "amount": 1200.5},
    {"entry_id": "L-2", "account": "revenue", "amount": -1200.5},
    {"entry_id": "L-3", "account": "receivable", "amount": 800.0},
]
ACCOUNTS_PAYLOAD: dict[str, float] = {
    "cash": 1200.5,
    "revenue": -1200.5,
    "receivable": 800.0,
}
FINDINGS: list[str] = [
    "银行流水与总账余额一致",
    "两笔大额凭证缺少审批单号",
    "应收账款账龄超过 90 天",
]

#: The exact approved financial-dispatch call set every order must produce,
#: as ``(plugin, implementation, wrapper_kind)`` triples.
EXPECTED_REVIEW_CALLS: frozenset[tuple[str, str, str]] = frozenset(
    {
        ("audit_ledger", "audit_review_guard", "wrapper"),
        ("audit_ledger", "audit_review", "impl"),
        ("audit_accounts", "audit_review", "impl"),
    }
)


@dataclass
class OrderRun:
    """Result of mounting the three plugins in one specific order."""

    order: tuple[str, ...]
    book: CallBook
    policy: CapabilityPolicy
    review_results: list[Any]
    findings_results: list[Any]
    notify_results: list[Any]
    checklist_rows: list[dict[str, Any]]
    mismatches: list[str] = field(default_factory=list)

    @property
    def consistent(self) -> bool:
        """Whether the checklist agrees with the independently recorded calls."""
        return not self.mismatches

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": list(self.order),
            "consistent": self.consistent,
            "mismatches": self.mismatches,
            "checklist": self.checklist_rows,
            "actual_review_calls": self.book.names_for_hook("audit_review"),
            "actual_findings_calls": self.book.names_for_hook("audit_findings"),
            "actual_notify_calls": self.book.names_for_hook("audit_notify"),
            "sensitive_seen": [
                {
                    "plugin": record.plugin,
                    "implementation": record.implementation,
                    "sensitive_seen": list(record.sensitive_seen),
                }
                for record in self.book.for_hook("audit_review")
            ],
            "review_results": self.review_results,
            "findings_results": self.findings_results,
        }


def verify_consistency(
    order: tuple[str, ...],
    book: CallBook,
    checklist_rows: list[dict[str, Any]],
) -> list[str]:
    """Compare the policy checklist with the plugin-side call ground truth."""
    mismatches: list[str] = []

    checklist_triples = [
        (row["plugin"], row["implementation"], row["wrapper_kind"])
        for row in checklist_rows
    ]
    actual_triples = book.names_for_hook("audit_review")

    if checklist_triples != actual_triples:
        mismatches.append(
            "checklist order/identity does not match actual review calls: "
            f"checklist={checklist_triples!r} actual={actual_triples!r}"
        )

    if set(checklist_triples) != EXPECTED_REVIEW_CALLS:
        mismatches.append(
            "approved review call set mismatch: "
            f"got {sorted(set(checklist_triples))!r}, "
            f"expected {sorted(EXPECTED_REVIEW_CALLS)!r}"
        )

    if any(row["plugin"] == "shadow_custom" for row in checklist_rows):
        mismatches.append(
            "unapproved shadow_custom implementation appears in checklist"
        )

    shadow_review = [
        record
        for record in book.for_hook("audit_review")
        if record.plugin == "shadow_custom"
    ]
    if shadow_review:
        mismatches.append(
            "unapproved shadow_custom.audit_review was actually called: "
            f"{shadow_review!r}"
        )

    exposure = {
        (record.plugin, record.implementation): record.sensitive_seen
        for record in book.for_hook("audit_review")
    }
    expected_exposure = {
        ("audit_ledger", "audit_review"): ("ledger",),
        ("audit_ledger", "audit_review_guard"): ("ledger", "accounts"),
        ("audit_accounts", "audit_review"): ("accounts",),
    }
    for identity, seen in expected_exposure.items():
        if exposure.get(identity) != seen:
            mismatches.append(
                f"projection exposure for {identity} is {exposure.get(identity)!r}, "
                f"expected {seen!r}"
            )

    return mismatches


def run_order(
    order: Sequence[str],
    *,
    recursive_notify: bool = False,
) -> OrderRun:
    """Mount the three plugins in ``order`` and run the audit dispatch."""
    order_tuple = tuple(order)
    book = CallBook()
    policy = build_policy()
    manager = PluginManager("audit", capability_policy=policy)
    manager.add_hookspecs(AuditHooks)

    for name in order_tuple:
        plugin = build_plugin(
            name,
            book,
            manager,
            recursive_notify=recursive_notify and name == PLUGIN_NAMES[0],
        )
        manager.register(plugin, name=name)

    review_results = manager.hook.audit_review(
        report_id=REPORT_ID,
        title=REPORT_TITLE,
        ledger=LEDGER_PAYLOAD,
        accounts=ACCOUNTS_PAYLOAD,
        auditor="audit-bot",
    )
    findings_results = manager.hook.audit_findings(
        report_id=REPORT_ID,
        title=REPORT_TITLE,
        findings=FINDINGS,
    )
    notify_results = manager.hook.audit_notify(
        report_id=REPORT_ID,
        message="audit review dispatch completed",
        channel="ops",
    )

    checklist_rows = [
        row for row in policy.review_checklist() if row["hook"] == "audit_review"
    ]

    mismatches = verify_consistency(order_tuple, book, checklist_rows)
    # The denial cross-check needs the run's decision log; attach it here.
    decision_dicts = [
        entry.details
        for entry in policy.audit_log.entries
        if entry.kind == "decision" and entry.details is not None
    ]
    if not any(
        d.get("allowed") is False
        and d.get("plugin_name") == "shadow_custom"
        and d.get("hook_name") == "audit_review"
        for d in decision_dicts
    ):
        mismatches.append("expected an explicit denial decision for shadow_custom")

    return OrderRun(
        order=order_tuple,
        book=book,
        policy=policy,
        review_results=review_results,
        findings_results=findings_results,
        notify_results=notify_results,
        checklist_rows=checklist_rows,
        mismatches=mismatches,
    )


def all_order_permutations() -> list[tuple[str, ...]]:
    """Return all six permutations of the three local plugins."""
    return [tuple(permutation) for permutation in itertools.permutations(PLUGIN_NAMES)]


def run_all_orders(
    *,
    recursive_notify: bool = False,
) -> list[OrderRun]:
    """Run the audit scenario for every registration-order permutation."""
    return [
        run_order(order, recursive_notify=recursive_notify)
        for order in all_order_permutations()
    ]
