"""Explainable lifecycle demos for the capability constraint.

Each demo exercises one of the tricky selection rules required by the
audit scenario and returns JSON-safe trace data plus a consistency flag:

* dynamic registration while a dispatch is running (the copied chain and
  snapshot exclude the newcomer from the current dispatch);
* deregistration while a callback is running (the in-flight dispatch keeps
  its consistent snapshot and finishes the selected callbacks);
* recursive hook calls produced inside one dispatch (nested hooks are
  adjudicated on their own projection but share the dispatch snapshot and
  audit trail).
"""

from __future__ import annotations

from typing import Any

from .hooks import AuditHooks
from .plugins import audit_impl
from .plugins import AuditAccountsPlugin
from .plugins import AuditLedgerPlugin
from .plugins import CallBook
from .plugins import ShadowCustomPlugin
from .policy import build_policy
from pluggy import CapabilityPolicy
from pluggy import PluginManager


REPORT_ID = "R-LIFECYCLE-001"
LEDGER: list[dict[str, Any]] = [{"entry_id": "L-1", "amount": 100.0}]


def _entries(policy: CapabilityPolicy, kind: str) -> list[dict[str, Any]]:
    return [entry.as_dict() for entry in policy.audit_log.entries if entry.kind == kind]


def run_dynamic_registration_demo() -> dict[str, Any]:
    """A callback registers an approved helper and an unapproved shadow."""
    book = CallBook()
    policy = CapabilityPolicy(param_capabilities={"ledger": "finance.ledger"})
    policy.approve(
        "late_helper", "audit_review", "finance.ledger", impl_name="audit_review"
    )
    manager = PluginManager("audit", capability_policy=policy)
    manager.add_hookspecs(AuditHooks)

    class LateApprovedHelper:
        @audit_impl
        def audit_review(
            self,
            report_id: str,
            title: str,
            ledger: list[dict[str, Any]],
        ) -> dict[str, Any]:
            book.record(
                plugin="late_helper",
                implementation="audit_review",
                hook="audit_review",
                sensitive_seen=("ledger",),
            )
            return {"plugin": "late_helper", "entries": len(ledger)}

    class LateShadow:
        @audit_impl
        def audit_review(
            self,
            report_id: str,
            title: str,
            ledger: list[dict[str, Any]],
        ) -> dict[str, Any]:
            book.record(
                plugin="late_shadow",
                implementation="audit_review",
                hook="audit_review",
                sensitive_seen=("ledger",),
            )
            return {"plugin": "late_shadow"}

    class TriggerPlugin:
        registered_name = "trigger"

        def __init__(self) -> None:
            self.registered = False

        @audit_impl
        def audit_review(self, report_id: str, title: str) -> dict[str, Any]:
            book.record(
                plugin="trigger",
                implementation="audit_review",
                hook="audit_review",
            )
            if not self.registered:
                self.registered = True
                manager.register(LateApprovedHelper(), name="late_helper")
                manager.register(LateShadow(), name="late_shadow")
            return {"plugin": "trigger"}

    manager.register(TriggerPlugin(), name="trigger")

    first = manager.hook.audit_review(
        report_id=REPORT_ID, title="dynamic", ledger=LEDGER
    )
    call1_called = book.names_for_hook("audit_review")
    first_dispatch = next(
        entry.dispatch_id
        for entry in policy.audit_log.entries
        if entry.kind == "call" and entry.hook_name == "audit_review"
    )

    second = manager.hook.audit_review(
        report_id=REPORT_ID, title="dynamic", ledger=LEDGER
    )
    call2_called = book.names_for_hook("audit_review")[len(call1_called) :]

    registration_events = [
        entry.as_dict()
        for entry in policy.audit_log.entries
        if entry.kind == "registration"
        and entry.plugin_name in {"late_helper", "late_shadow"}
    ]
    denied_second = [
        entry.as_dict()
        for entry in policy.audit_log.entries
        if entry.kind == "decision"
        and entry.allowed is False
        and entry.plugin_name == "late_shadow"
    ]

    consistent = (
        [name for name, _, _ in call1_called] == ["trigger"]
        and {name for name, _, _ in call2_called} == {"trigger", "late_helper"}
        and all(event["dispatch_id"] == first_dispatch for event in registration_events)
        and len(denied_second) == 1
        and not any(name == "late_shadow" for name, _, _ in call2_called)
        and len(first) == 1
        and len(second) == 2
    )
    return {
        "consistent": consistent,
        "rule": (
            "dispatch copies the impl chain at call start and freezes the "
            "approval snapshot; plugins registered mid-dispatch join the "
            "next dispatch only"
        ),
        "call1_called": [list(record) for record in call1_called],
        "call2_called": [list(record) for record in call2_called],
        "registrations_during_dispatch": registration_events,
        "denied_on_next_dispatch": denied_second,
    }


def run_deregistration_demo() -> dict[str, Any]:
    """A callback unregisters an approved peer while the dispatch is running."""
    book = CallBook()
    policy = CapabilityPolicy(param_capabilities={"ledger": "finance.ledger"})
    policy.approve("victim", "audit_review", "finance.ledger")
    manager = PluginManager("audit", capability_policy=policy)
    manager.add_hookspecs(AuditHooks)

    class VictimPlugin:
        @audit_impl
        def audit_review(
            self,
            report_id: str,
            title: str,
            ledger: list[dict[str, Any]],
        ) -> dict[str, Any]:
            book.record(
                plugin="victim",
                implementation="audit_review",
                hook="audit_review",
                sensitive_seen=("ledger",),
            )
            return {"plugin": "victim"}

    victim = VictimPlugin()

    class RemoverPlugin:
        @audit_impl
        def audit_review(self, report_id: str, title: str) -> dict[str, Any]:
            book.record(
                plugin="remover",
                implementation="audit_review",
                hook="audit_review",
            )
            if manager.has_plugin("victim"):
                manager.unregister(victim, name="victim")
            return {"plugin": "remover"}

    manager.register(victim, name="victim")
    manager.register(RemoverPlugin(), name="remover")

    manager.hook.audit_review(report_id=REPORT_ID, title="unregister", ledger=LEDGER)
    call1_called = book.names_for_hook("audit_review")
    dispatch_id = next(
        entry.dispatch_id
        for entry in policy.audit_log.entries
        if entry.kind == "call" and entry.hook_name == "audit_review"
    )
    decision_versions = {
        entry.details["snapshot_version"]
        for entry in policy.audit_log.entries
        if entry.kind == "decision"
        and entry.dispatch_id == dispatch_id
        and entry.details is not None
    }
    unregister_events = _entries(policy, "unregistration")

    manager.hook.audit_review(report_id=REPORT_ID, title="unregister", ledger=LEDGER)
    call2_called = book.names_for_hook("audit_review")[len(call1_called) :]

    consistent = (
        [name for name, _, _ in call1_called] == ["remover", "victim"]
        and [name for name, _, _ in call2_called] == ["remover"]
        and len(decision_versions) == 1
        and any(event["dispatch_id"] == dispatch_id for event in unregister_events)
        and not manager.has_plugin("victim")
    )
    return {
        "consistent": consistent,
        "rule": (
            "deregistration mutates the live registry, but the in-flight "
            "dispatch keeps its copied chain and snapshot; selected "
            "callbacks finish consistently and the plugin is absent from "
            "later dispatches"
        ),
        "call1_called": [list(record) for record in call1_called],
        "call2_called": [list(record) for record in call2_called],
        "snapshot_versions_in_dispatch": sorted(decision_versions),
        "unregistration_events": unregister_events,
    }


def run_recursive_hooks_demo() -> dict[str, Any]:
    """An approved financial callback emits a nested notification hook."""
    book = CallBook()
    policy = build_policy()
    manager = PluginManager("audit", capability_policy=policy)
    manager.add_hookspecs(AuditHooks)

    ledger = AuditLedgerPlugin(book, manager, recursive_notify=True)
    accounts = AuditAccountsPlugin(book)
    shadow = ShadowCustomPlugin(book)
    manager.register(ledger, name="audit_ledger")
    manager.register(accounts, name="audit_accounts")
    manager.register(shadow, name="shadow_custom")

    manager.hook.audit_review(
        report_id=REPORT_ID,
        title="recursive",
        ledger=[{"entry_id": "L-1", "amount": 100.0}],
        accounts={"cash": 100.0},
    )

    review_calls = [
        entry
        for entry in policy.audit_log.entries
        if entry.kind == "call" and entry.hook_name == "audit_review"
    ]
    dispatch_id = review_calls[0].dispatch_id
    invocation_entries = [
        entry
        for entry in policy.audit_log.entries
        if entry.kind == "invocation" and entry.dispatch_id == dispatch_id
    ]
    nested_notifications = [
        entry.as_dict()
        for entry in invocation_entries
        if entry.hook_name == "audit_notify" and entry.depth == 1
    ]
    snapshot_versions = {
        entry.details["snapshot_version"]
        for entry in invocation_entries
        if entry.details is not None
    }
    paths = [
        entry.details.get("path")
        for entry in invocation_entries
        if entry.details is not None and entry.depth == 1
    ]

    consistent = (
        len(nested_notifications) >= 1
        and all(entry.dispatch_id == dispatch_id for entry in invocation_entries)
        and len(snapshot_versions) == 1
        and any(
            path and "audit_review" in path and "audit_notify" in path for path in paths
        )
        and any(
            record.plugin == "audit_ledger" and record.hook == "audit_notify"
            for record in book.records
        )
    )
    return {
        "consistent": consistent,
        "rule": (
            "recursive hooks open a new adjudication for the actual nested "
            "hook and its own projection, but reuse the root dispatch "
            "snapshot and audit trail; depth and call path are recorded"
        ),
        "dispatch_id": dispatch_id,
        "nested_notification_invocations": nested_notifications,
        "snapshot_versions": sorted(snapshot_versions),
        "depth_paths": paths,
        "book_notify_calls": book.names_for_hook("audit_notify"),
    }


def run_lifecycle_demos() -> dict[str, Any]:
    dynamic = run_dynamic_registration_demo()
    deregistration = run_deregistration_demo()
    recursion = run_recursive_hooks_demo()
    return {
        "dynamic_registration": dynamic,
        "deregistration": deregistration,
        "recursive_hooks": recursion,
        "all_consistent": bool(
            dynamic["consistent"]
            and deregistration["consistent"]
            and recursion["consistent"]
        ),
    }
