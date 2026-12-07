"""Tests for deletion vouchers in front of Pluggy historic replay.

The acceptance scenario mirrors the monthly compliance archive workflow:
three local historic calls, the middle one withdrawn under an approved
deletion, then repeated registration of late plugins. Every late plugin must
receive only the two still-replayable events while the audit desk keeps a
body-free trace of the approved deletion.
"""

from __future__ import annotations

from collections.abc import Callable
import json

import pytest

import pluggy
from pluggy import ComplianceArchive
from pluggy import DeletionApproval
from pluggy import DeletionTrace
from pluggy import EventState
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy.compliance import body_digest


hookspec = HookspecMarker("compliance")
hookimpl = HookimplMarker("compliance")


class ComplianceHookSpec:
    @hookspec(historic=True)
    def record_compliance_result(self, month: str, body: str) -> None:
        """Record one monthly compliance hook result."""


class CapturingLatePlugin:
    def __init__(self, label: str) -> None:
        self.label = label
        self.received: list[tuple[str, str]] = []

    @hookimpl
    def record_compliance_result(self, month: str, body: str) -> None:
        self.received.append((month, body))


def build_archive() -> tuple[PluginManager, ComplianceArchive]:
    manager = PluginManager("compliance")
    manager.add_hookspecs(ComplianceHookSpec)
    archive = ComplianceArchive.bind(
        manager, "record_compliance_result", month="2026-05"
    )
    return manager, archive


THREE_EVENTS = (
    ("evt-first", {"month": "2026-05", "body": "first-month-report"}),
    ("evt-middle", {"month": "2026-05", "body": "middle-cleaned-body"}),
    ("evt-third", {"month": "2026-05", "body": "third-month-report"}),
)
SURVIVORS = [
    ("2026-05", "first-month-report"),
    ("2026-05", "third-month-report"),
]
APPROVAL = DeletionApproval(
    approval_id="APV-2026-05-007",
    approver="compliance-officer",
    reason="monthly retention cleanup approved",
    month="2026-05",
)


def test_withdraw_middle_then_repeated_late_registration_gets_two_events() -> None:
    manager, archive = build_archive()

    for event_id, kwargs in THREE_EVENTS:
        archive.record_call(kwargs, event_id=event_id)

    trace = archive.withdraw("evt-middle", APPROVAL)

    assert trace.state is EventState.DELETED
    assert trace.event_id == "evt-middle"
    assert trace.voucher.approval_id == APPROVAL.approval_id
    assert archive.state("evt-middle") is EventState.DELETED
    assert archive.deleted_event_ids() == ("evt-middle",)

    late_plugins = [CapturingLatePlugin(f"late-{index}") for index in range(6)]
    for index, plugin in enumerate(late_plugins):
        registered_name = manager.register(plugin, name=f"late_plugin_{index}")
        assert registered_name == f"late_plugin_{index}"

    for plugin in late_plugins:
        assert plugin.received == SURVIVORS, plugin.label

    assert [event.event_id for event in archive.replayable_events()] == [
        "evt-first",
        "evt-third",
    ]


def test_audit_desk_traces_approved_deletion_without_retaining_body() -> None:
    manager, archive = build_archive()
    for event_id, kwargs in THREE_EVENTS:
        archive.record_call(kwargs, event_id=event_id)

    trace = archive.withdraw("evt-middle", APPROVAL, note="cleanup batch 3")

    traced = archive.audit.trace("evt-middle")
    assert traced is trace
    by_approval = archive.audit.for_approval(APPROVAL.approval_id)
    assert [item.event_id for item in by_approval] == ["evt-middle"]

    summary = trace.summary
    assert summary.voucher_id == trace.voucher.voucher_id
    assert summary.approval is APPROVAL
    assert summary.body_field_names == ("body", "month")
    assert summary.content_digest == body_digest(THREE_EVENTS[1][1])
    assert len(summary.content_digest) == 64
    assert summary.body_bytes > 0

    report = json.dumps(archive.audit.snapshot(), ensure_ascii=False)
    assert "middle-cleaned-body" not in report
    assert "evt-middle" in report
    assert APPROVAL.approval_id in report
    assert "compliance-officer" in report
    assert trace.voucher.voucher_id in report

    stored_history = json.dumps(
        manager.hook.record_compliance_result._call_history,
        default=str,
        ensure_ascii=False,
    )
    assert "middle-cleaned-body" not in stored_history
    assert "first-month-report" in stored_history
    assert "third-month-report" in stored_history


def test_finalization_exception_keeps_deletion_conclusion() -> None:
    manager, archive = build_archive()
    for event_id, kwargs in THREE_EVENTS:
        archive.record_call(kwargs, event_id=event_id)

    def failing_finalizer(trace: DeletionTrace) -> None:
        raise RuntimeError("audit desk sink unavailable")

    with pytest.raises(RuntimeError, match="audit desk sink unavailable"):
        archive.withdraw("evt-middle", APPROVAL, finalize=failing_finalizer)

    assert archive.state("evt-middle") is EventState.DELETED
    assert archive.audit.trace("evt-middle") is not None
    record = archive._records["evt-middle"]
    assert isinstance(record.finalization_error, RuntimeError)

    late_plugin = CapturingLatePlugin("after-failed-finalize")
    manager.register(late_plugin, name="late_after_failure")
    assert late_plugin.received == SURVIVORS

    finalize_calls = 0

    def counting_finalizer(trace: DeletionTrace) -> None:
        nonlocal finalize_calls
        finalize_calls += 1

    original_voucher_id = archive.audit.trace("evt-middle")
    assert original_voucher_id is not None
    original_voucher_id = original_voucher_id.voucher.voucher_id

    repeated = archive.withdraw("evt-middle", APPROVAL, finalize=counting_finalizer)
    assert repeated.voucher.voucher_id == original_voucher_id
    assert finalize_calls == 0


def test_finalizer_observes_committed_deletion() -> None:
    _, archive = build_archive()
    archive.record_call(THREE_EVENTS[0][1], event_id="evt-first")
    archive.record_call(THREE_EVENTS[1][1], event_id="evt-middle")
    archive.record_call(THREE_EVENTS[2][1], event_id="evt-third")

    observed: dict[str, object] = {}

    def inspecting_finalizer(trace: DeletionTrace) -> None:
        observed["middle"] = archive.state("evt-middle")
        observed["late_view"] = [
            event.event_id for event in archive.replayable_events()
        ]

    archive.withdraw("evt-middle", APPROVAL, finalize=inspecting_finalizer)

    assert observed == {
        "middle": EventState.DELETED,
        "late_view": ["evt-first", "evt-third"],
    }


def test_repeated_register_and_unregister_cycles_keep_survivors() -> None:
    manager, archive = build_archive()
    for event_id, kwargs in THREE_EVENTS:
        archive.record_call(kwargs, event_id=event_id)
    archive.withdraw("evt-middle", APPROVAL)

    for cycle in range(4):
        plugin = CapturingLatePlugin(f"cycle-{cycle}")
        name = f"cycle_plugin_{cycle}"
        manager.register(plugin, name=name)
        assert plugin.received == SURVIVORS
        manager.unregister(plugin)

    final_plugin = CapturingLatePlugin("final")
    manager.register(final_plugin, name="final_plugin")
    assert final_plugin.received == SURVIVORS


def test_replay_callbacks_skip_deleted_event() -> None:
    spec_marker = HookspecMarker("callback-demo")
    impl_marker = HookimplMarker("callback-demo")

    class CallbackSpec:
        @spec_marker(historic=True)
        def announce(self, month: str, body: str) -> str:
            """Return the processed announcement."""

    class UpperPlugin:
        @impl_marker
        def announce(self, month: str, body: str) -> str:
            return body.upper()

    manager = PluginManager("callback-demo")
    manager.add_hookspecs(CallbackSpec)
    archive = ComplianceArchive.bind(manager, "announce")
    callbacks: list[tuple[str, object]] = []

    def callback_for(event_id: str) -> Callable[[object], None]:
        def callback(result: object) -> None:
            callbacks.append((event_id, result))

        return callback

    archive.record_call(
        {"month": "2026-05", "body": "first"},
        event_id="evt-first",
        result_callback=callback_for("evt-first"),
    )
    archive.record_call(
        {"month": "2026-05", "body": "middle"},
        event_id="evt-middle",
        result_callback=callback_for("evt-middle"),
    )
    archive.record_call(
        {"month": "2026-05", "body": "third"},
        event_id="evt-third",
        result_callback=callback_for("evt-third"),
    )
    archive.withdraw("evt-middle", APPROVAL)

    manager.register(UpperPlugin(), name="upper")

    assert callbacks == [("evt-first", "FIRST"), ("evt-third", "THIRD")]


def test_archive_rejects_non_historic_caller() -> None:
    manager = PluginManager("plain")

    class PlainSpec:
        @HookspecMarker("plain")
        def plain_hook(self, value: int) -> int:
            return value

    manager.add_hookspecs(PlainSpec)
    with pytest.raises(ValueError, match="historic=True"):
        ComplianceArchive.bind(manager, "plain_hook")


def test_duplicate_and_unknown_event_ids_are_rejected() -> None:
    _, archive = build_archive()
    archive.record_call({"month": "2026-05", "body": "one"}, event_id="dup")
    with pytest.raises(ValueError, match="duplicate"):
        archive.record_call({"month": "2026-05", "body": "two"}, event_id="dup")
    with pytest.raises(KeyError, match="unknown compliance event"):
        archive.withdraw("missing", APPROVAL)
    assert "dup" in archive
    assert "missing" not in archive


def test_package_exports_and_module_aliases() -> None:
    assert pluggy.ComplianceArchive is ComplianceArchive
    assert pluggy.DeletionApproval is DeletionApproval
    assert pluggy.EventState is EventState
    from pluggy.compliance import DeletionVoucherLedger
    from pluggy.compliance import HistoricArchive

    assert HistoricArchive is ComplianceArchive
    assert DeletionVoucherLedger is ComplianceArchive


def test_subset_caller_shares_voucher_gate() -> None:
    manager, archive = build_archive()
    subset = manager.subset_hook_caller("record_compliance_result", set())
    assert subset.is_historic()
    assert subset._history_gate == archive._replay_gate
