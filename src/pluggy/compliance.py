"""Deletion vouchers and audit summaries for historic hook replay.

Compliance hook results are archived by month. Pluggy's historic mechanism
(:meth:`HookCaller.call_historic`) stores every call and replays the stored
entries to plugins registered later. After an approved monthly cleanup, a
deleted event's body must never be restored by that replay.

This module places a voucher layer between the historical event store
(``HookCaller._call_history``) and late-registration replay:

* :meth:`ComplianceArchive.record_call` records events through the real
  historic call machinery while their bodies stay replayable.
* :meth:`ComplianceArchive.withdraw` commits an approved deletion: it issues
  a :class:`DeletionVoucher`, retains a body-free :class:`AuditSummary` in the
  :class:`AuditDesk`, purges the body from the stored history slot and marks
  the event :attr:`EventState.DELETED`.
* The gate installed on the :class:`HookCaller` only forwards entries of
  replayable events to ``HookCaller._maybe_apply_history``.
* Finalization callbacks run after the deletion is committed, so a failure
  while closing the month or flushing the audit desk cannot undo the deletion
  conclusion. Repeated withdrawal returns the original trace and does not
  run finalization again.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from enum import Enum
from hashlib import sha256
import json
import time
from types import MappingProxyType
from typing import Any
from typing import TYPE_CHECKING
import uuid


if TYPE_CHECKING:
    from ._caller import HookCaller

_HistoryEntry = tuple[Mapping[str, object], Callable[[Any], None] | None]
_TombstoneKwargs: Mapping[str, object] = MappingProxyType({})


def new_id(prefix: str) -> str:
    """Generate a short opaque identifier with a domain prefix."""
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def _json_default(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def canonical_body(kwargs: Mapping[str, Any]) -> bytes:
    """Serialize an event body deterministically for fingerprinting."""
    return json.dumps(
        dict(kwargs), sort_keys=True, ensure_ascii=False, default=_json_default
    ).encode("utf-8")


def body_digest(kwargs: Mapping[str, Any]) -> str:
    """Return the SHA-256 digest of the canonical event body."""
    return sha256(canonical_body(kwargs)).hexdigest()


class EventState(str, Enum):
    """Disposition of a stored historic event."""

    REPLAYABLE = "replayable"
    DELETED = "deleted"


@dataclass(frozen=True)
class DeletionApproval:
    """The human/control approval authorizing one event deletion."""

    approval_id: str
    approver: str
    reason: str = ""
    approved_at: float = field(default_factory=time.time)
    month: str | None = None


@dataclass(frozen=True)
class DeletionVoucher:
    """Immutable credential proving an event was deleted under approval."""

    voucher_id: str
    event_id: str
    hook_name: str
    sequence: int
    month: str | None
    approval_id: str
    approver: str
    reason: str
    content_digest: str
    issued_at: float


@dataclass(frozen=True)
class AuditSummary:
    """Minimal, body-free audit record retained after deletion."""

    event_id: str
    hook_name: str
    sequence: int
    month: str | None
    voucher_id: str
    approval: DeletionApproval
    content_digest: str
    body_field_names: tuple[str, ...]
    body_bytes: int
    deleted_at: float
    note: str = ""


@dataclass(frozen=True)
class DeletionTrace:
    """The full audit chain for one withdrawn event."""

    event_id: str
    hook_name: str
    sequence: int
    month: str | None
    state: EventState
    voucher: DeletionVoucher
    summary: AuditSummary


@dataclass(frozen=True)
class ReplayableEvent:
    """A surviving event that may still be replayed to late plugins."""

    event_id: str
    sequence: int
    hook_name: str
    month: str | None
    kwargs: Mapping[str, Any]


class AuditDesk:
    """Append-only audit console holding minimal deletion summaries."""

    def __init__(self) -> None:
        self._summaries: list[AuditSummary] = []
        self._traces: dict[str, DeletionTrace] = {}

    def _record(self, trace: DeletionTrace) -> None:
        self._summaries.append(trace.summary)
        self._traces[trace.event_id] = trace

    @property
    def summaries(self) -> tuple[AuditSummary, ...]:
        """All retained minimal summaries in deletion order."""
        return tuple(self._summaries)

    @property
    def traces(self) -> tuple[DeletionTrace, ...]:
        """All deletion traces (voucher plus approval and summary)."""
        return tuple(self._traces.values())

    def trace(self, event_id: str) -> DeletionTrace | None:
        """Return the deletion chain for ``event_id`` or ``None``."""
        return self._traces.get(event_id)

    def for_approval(self, approval_id: str) -> tuple[DeletionTrace, ...]:
        """Return every deletion authorized by the given approval id."""
        return tuple(
            trace
            for trace in self._traces.values()
            if trace.voucher.approval_id == approval_id
        )

    def snapshot(self) -> list[dict[str, Any]]:
        """Return JSON-serializable, body-free audit records."""
        return [self._summary_dict(summary) for summary in self._summaries]

    @staticmethod
    def _summary_dict(summary: AuditSummary) -> dict[str, Any]:
        return {
            "event_id": summary.event_id,
            "hook_name": summary.hook_name,
            "sequence": summary.sequence,
            "month": summary.month,
            "voucher_id": summary.voucher_id,
            "approval_id": summary.approval.approval_id,
            "approver": summary.approval.approver,
            "approval_reason": summary.approval.reason,
            "approved_at": summary.approval.approved_at,
            "reason": summary.approval.reason,
            "content_digest": summary.content_digest,
            "body_field_names": list(summary.body_field_names),
            "body_bytes": summary.body_bytes,
            "deleted_at": summary.deleted_at,
            "note": summary.note,
        }


@dataclass
class _EventRecord:
    event_id: str
    hook_name: str
    sequence: int
    month: str | None
    state: EventState
    kwargs: Mapping[str, Any] | None
    entry: _HistoryEntry | None
    voucher: DeletionVoucher | None = None
    summary: AuditSummary | None = None
    finalization_error: BaseException | None = None


class ComplianceArchive:
    """Voucher-guarded archive in front of a historic :class:`HookCaller`.

    Every recorded call goes through the real ``call_historic`` path, so
    plugins registered after the calls receive exactly the events that are
    still replayable. Approved withdrawals purge the body from the stored
    history and leave an audit summary plus a deletion voucher.
    """

    def __init__(
        self,
        caller: HookCaller,
        *,
        month: str | None = None,
        clock: Callable[[], float] | None = None,
        id_factory: Callable[[str], str] | None = None,
    ) -> None:
        if not caller.is_historic():
            raise ValueError(
                "ComplianceArchive requires a historic HookCaller; "
                "mark the hookspec with historic=True"
            )
        self._caller = caller
        self._default_month = month
        self._clock: Callable[[], float] = clock or time.time
        self._id_factory: Callable[[str], str] = id_factory or new_id
        self._records: dict[str, _EventRecord] = {}
        self._entry_index: dict[int, str] = {}
        self._sequence = 0
        self.audit: AuditDesk = AuditDesk()
        caller.set_history_gate(self._replay_gate)

    @classmethod
    def bind(
        cls,
        plugin_manager: Any,
        hook_name: str,
        *,
        month: str | None = None,
        clock: Callable[[], float] | None = None,
        id_factory: Callable[[str], str] | None = None,
    ) -> ComplianceArchive:
        """Bind an archive to ``plugin_manager.hook.<hook_name>``."""
        caller = getattr(plugin_manager.hook, hook_name)
        return cls(caller, month=month, clock=clock, id_factory=id_factory)

    @property
    def caller(self) -> HookCaller:
        """The guarded historic HookCaller."""
        return self._caller

    def __contains__(self, event_id: object) -> bool:
        return event_id in self._records

    def record_call(
        self,
        kwargs: Mapping[str, Any] | None = None,
        *,
        event_id: str | None = None,
        month: str | None = None,
        result_callback: Callable[[Any], None] | None = None,
    ) -> str:
        """Record one historic compliance event and dispatch it now."""
        body = dict(kwargs or {})
        event_id = event_id or self._id_factory("evt")
        if event_id in self._records:
            raise ValueError(f"duplicate compliance event id: {event_id!r}")
        sequence = self._sequence
        self._sequence += 1
        self._caller.call_historic(result_callback=result_callback, kwargs=body)
        history = self._caller._call_history
        assert history is not None
        entry = history[-1]
        record = _EventRecord(
            event_id=event_id,
            hook_name=self._caller.name,
            sequence=sequence,
            month=month if month is not None else self._default_month,
            state=EventState.REPLAYABLE,
            kwargs=entry[0],
            entry=entry,
        )
        self._records[event_id] = record
        self._entry_index[id(entry)] = event_id
        return event_id

    def withdraw(
        self,
        event_id: str,
        approval: DeletionApproval | Mapping[str, Any] | str,
        *,
        reason: str | None = None,
        finalize: Callable[[DeletionTrace], None] | None = None,
        note: str = "",
    ) -> DeletionTrace:
        """Delete one event under an approved voucher.

        The deletion conclusion (state, voucher and audit summary plus body
        purge) is committed before ``finalize`` runs. If finalization raises,
        the exception propagates but the deletion stays in force; a later
        withdrawal of the same event returns the original trace.
        """
        record = self._records.get(event_id)
        if record is None:
            raise KeyError(f"unknown compliance event: {event_id!r}")
        existing = self.audit.trace(event_id)
        if record.state is EventState.DELETED and existing is not None:
            return existing
        approval_obj = self._coerce_approval(
            approval, reason=reason, month=record.month
        )
        if not approval_obj.reason and reason:
            approval_obj = replace(approval_obj, reason=reason)
        body = record.kwargs if record.kwargs is not None else {}
        digest = body_digest(body)
        issued_at = self._clock()
        voucher = DeletionVoucher(
            voucher_id=self._id_factory("vch"),
            event_id=event_id,
            hook_name=record.hook_name,
            sequence=record.sequence,
            month=record.month,
            approval_id=approval_obj.approval_id,
            approver=approval_obj.approver,
            reason=approval_obj.reason or reason or "",
            content_digest=digest,
            issued_at=issued_at,
        )
        summary = AuditSummary(
            event_id=event_id,
            hook_name=record.hook_name,
            sequence=record.sequence,
            month=record.month,
            voucher_id=voucher.voucher_id,
            approval=approval_obj,
            content_digest=digest,
            body_field_names=tuple(sorted(body)),
            body_bytes=len(canonical_body(body)),
            deleted_at=issued_at,
            note=note,
        )
        trace = DeletionTrace(
            event_id=event_id,
            hook_name=record.hook_name,
            sequence=record.sequence,
            month=record.month,
            state=EventState.DELETED,
            voucher=voucher,
            summary=summary,
        )
        record.state = EventState.DELETED
        record.voucher = voucher
        record.summary = summary
        self.audit._record(trace)
        self._purge_history_entry(record)
        record.kwargs = None
        record.entry = None
        if finalize is not None:
            try:
                finalize(trace)
            except BaseException as exc:
                record.finalization_error = exc
                raise
        return trace

    # Domain vocabulary aliases for the approved withdrawal operation.
    delete = withdraw
    retract = withdraw

    def state(self, event_id: str) -> EventState:
        """Return the current disposition of an event."""
        return self._records[event_id].state

    def trace(self, event_id: str) -> DeletionTrace | None:
        """Return the audit chain for a withdrawn event."""
        return self.audit.trace(event_id)

    def replayable_events(self) -> tuple[ReplayableEvent, ...]:
        """Return surviving events in original call order with their bodies."""
        return tuple(
            ReplayableEvent(
                event_id=record.event_id,
                sequence=record.sequence,
                hook_name=record.hook_name,
                month=record.month,
                kwargs=record.kwargs,
            )
            for record in sorted(self._records.values(), key=lambda item: item.sequence)
            if record.state is EventState.REPLAYABLE and record.kwargs is not None
        )

    def deleted_event_ids(self) -> tuple[str, ...]:
        """Return ids of events that were approved for deletion."""
        return tuple(
            event_id
            for event_id, record in self._records.items()
            if record.state is EventState.DELETED
        )

    def _replay_gate(self, history: list[_HistoryEntry]) -> list[_HistoryEntry]:
        allowed: list[_HistoryEntry] = []
        for entry in history:
            event_id = self._entry_index.get(id(entry))
            record = self._records.get(event_id) if event_id is not None else None
            if record is None or record.state is EventState.REPLAYABLE:
                allowed.append(entry)
        return allowed

    def _purge_history_entry(self, record: _EventRecord) -> None:
        history = self._caller._call_history
        target = record.entry
        if history is None or target is None:
            return
        for index, entry in enumerate(history):
            if entry is target:
                tombstone: _HistoryEntry = (_TombstoneKwargs, None)
                history[index] = tombstone
                self._entry_index.pop(id(target), None)
                self._entry_index[id(tombstone)] = record.event_id
                record.entry = tombstone
                return
        self._entry_index.pop(id(target), None)

    @staticmethod
    def _coerce_approval(
        approval: DeletionApproval | Mapping[str, Any] | str,
        *,
        reason: str | None,
        month: str | None,
    ) -> DeletionApproval:
        if isinstance(approval, DeletionApproval):
            return approval
        if isinstance(approval, Mapping):
            approval_month = approval.get("month")
            return DeletionApproval(
                approval_id=str(
                    approval.get("approval_id") or approval.get("id") or new_id("apv")
                ),
                approver=str(
                    approval.get("approver")
                    or approval.get("approved_by")
                    or "unknown-approver"
                ),
                reason=str(approval.get("reason") or reason or ""),
                approved_at=float(approval.get("approved_at") or time.time()),
                month=approval_month if isinstance(approval_month, str) else month,
            )
        if isinstance(approval, str):
            return DeletionApproval(
                approval_id=approval, approver="", reason=reason or "", month=month
            )
        raise TypeError(
            "approval must be a DeletionApproval, a mapping, or an approval id string"
        )


# Vocabulary aliases for the retention and audit concepts.
HistoricArchive = ComplianceArchive
DeletionVoucherLedger = ComplianceArchive
AuditLedger = AuditDesk


def bind_compliance_archive(
    plugin_manager: Any, hook_name: str, **kwargs: Any
) -> ComplianceArchive:
    """Bind a :class:`ComplianceArchive` to a manager's historic hook."""
    return ComplianceArchive.bind(plugin_manager, hook_name, **kwargs)
