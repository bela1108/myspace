"""
Explicit rehearsal (dry-run) scope for Auditlog.

A rehearsal gives an archiving operator a preview of the audit-log entries a
mutation would produce. The scope runs the observed work inside a transaction
that is rolled back on exit, so neither the audited object's changes nor the
speculative LogEntry rows are persisted. An asynchronous exporter that reads the
committed LogEntry table through AuditExportCursor therefore keeps consuming only
real records.

The scope keeps the three layers that must stay separate:

1. Signal-layer candidates (RehearsalCandidate): every candidate observed through
   auditlog.signals.pre_log and auditlog.signals.post_log, plus the many-to-many
   manager path (which does not emit the auditlog signals). Each candidate carries
   a source provenance label, the operation/action type and the planned changes.
2. Transaction confirmation (RehearsalConfirmation): whether the candidate's
   LogEntry row was accepted by the ORM/transaction and whether that transaction
   committed or was rolled back.
3. Exportable entries (AuditExportCursor): the rows that actually exist in the
   committed LogEntry table and can be walked by an exporter cursor.

RehearsalReceipt is the serializable rehearsal receipt. After the scope exits and
the database has been rolled back, it still retains the proposed field changes,
can be round-tripped through JSON and can be re-judged with the rejudge method.
"""

from __future__ import annotations

import json
import uuid
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from typing import Any, Iterator

from django.db import DEFAULT_DB_ALIAS, transaction
from django.utils import timezone as django_timezone

from auditlog.models import AuditExportCursor
from auditlog.signals import post_log, pre_log

__all__ = [
    "RehearsalCandidate",
    "RehearsalConfirmation",
    "CandidateJudgement",
    "RehearsalJudgement",
    "RehearsalReceipt",
    "RehearsalScope",
    "RehearsalReport",
    "Rehearsal",
    "AuditRehearsal",
    "RehearsalContext",
    "rehearsal",
    "rehearse",
    "dry_run",
    "dryrun",
    "audit_rehearsal",
    "get_active_rehearsal",
    "is_rehearsing",
    "export_cursor",
    "iter_exportable",
    "export_entries",
]

rehearsal_active: ContextVar[Any] = ContextVar("auditlog_rehearsal_scope", default=None)

_ACTION_NAMES = {0: "create", 1: "update", 2: "delete", 3: "access"}
_ACTION_ACCESS = 3
_ACTION_RECEIVER_SOURCES = {
    0: "auditlog.receivers.log_create",
    1: "auditlog.receivers.log_update",
    2: "auditlog.receivers.log_delete",
    3: "auditlog.receivers.log_access",
}
_SOURCE_PRE_SIGNAL = "auditlog.signals.pre_log"
_SOURCE_POST_SIGNAL = "auditlog.signals.post_log"
_SOURCE_LOG_CREATE_MANAGER = "auditlog.models.LogEntryManager.log_create"
_SOURCE_M2M_MANAGER = "auditlog.models.LogEntryManager.log_m2m_changes"
_SOURCE_M2M_SIGNAL = "django.db.models.signals.m2m_changed"
_SOURCE_M2M_RECEIVER = "auditlog.receivers.make_log_m2m_changes"


def _now() -> str:
    return django_timezone.now().isoformat()


def _new_id(prefix: str) -> str:
    return prefix + "_" + uuid.uuid4().hex[:12]


def _action_value(action: Any) -> int | None:
    if action is None:
        return None
    value = getattr(action, "value", action)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _model_label(sender: Any) -> str | None:
    if isinstance(sender, str):
        return sender
    meta = getattr(sender, "_meta", None)
    if meta is not None:
        class_name = getattr(sender, "__name__", None) or meta.model_name
        return meta.app_label + "." + class_name
    return getattr(sender, "__name__", None)


def _safe_str(value: Any) -> str | None:
    if value is None:
        return None
    try:
        return str(value)
    except Exception:  # pragma: no cover - defensive repr fallback
        return repr(value)


@dataclass
class RehearsalConfirmation:
    """Transaction-level confirmation state for one candidate."""

    candidate_id: str
    persisted: bool = False
    committed: bool = False
    rolled_back: bool = False
    entry_pk: Any = None
    via: str = "orm_create"
    confirmed_at: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RehearsalConfirmation":
        fields_ = cls.__dataclass_fields__
        return cls(**{key: value for key, value in data.items() if key in fields_})


@dataclass
class RehearsalCandidate:
    """
    One audit-log candidate observed inside a rehearsal scope.

    A candidate is created at the signal layer (pre_log) and enriched by the
    post_log signal or by the LogEntry manager chokepoint. The changes mapping
    keeps the proposed field values even after the database rollback.
    """

    candidate_id: str
    source: str
    sequence: int = 0
    action: int | None = None
    action_name: str | None = None
    operation: str | None = None
    sender: str | None = None
    object_pk: Any = None
    object_repr: str | None = None
    changes: dict[str, Any] | None = None
    phase: str = "signal"
    outcome: str = "pending"
    log_created: bool | None = None
    force_log: bool = False
    error: str | None = None
    entry_pk: Any = None
    provenance: list[str] = field(default_factory=list)
    pre_log_receivers: list[str] = field(default_factory=list)
    observed_at: str = field(default_factory=_now)
    confirmation: RehearsalConfirmation | None = None
    instance: Any = field(default=None, repr=False, compare=False)
    log_entry: Any = field(default=None, repr=False, compare=False)

    @property
    def changed_fields(self) -> list[str]:
        return sorted((self.changes or {}).keys())

    def to_dict(self) -> dict[str, Any]:
        action_value = (
            self.action if isinstance(self.action, int) else _action_value(self.action)
        )
        return {
            "candidate_id": self.candidate_id,
            "source": self.source,
            "sequence": self.sequence,
            "action": action_value,
            "action_name": self.action_name or _ACTION_NAMES.get(action_value),
            "operation": self.operation,
            "sender": self.sender,
            "object_pk": self.object_pk,
            "object_repr": self.object_repr,
            "changes": self.changes,
            "changed_fields": self.changed_fields,
            "phase": self.phase,
            "outcome": self.outcome,
            "log_created": self.log_created,
            "force_log": self.force_log,
            "error": self.error,
            "entry_pk": self.entry_pk,
            "provenance": list(self.provenance),
            "pre_log_receivers": list(self.pre_log_receivers),
            "observed_at": self.observed_at,
            "confirmation": (
                self.confirmation.to_dict()
                if isinstance(self.confirmation, RehearsalConfirmation)
                else self.confirmation
            ),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RehearsalCandidate":
        data = dict(data)
        data.pop("changed_fields", None)
        confirmation = data.pop("confirmation", None)
        fields_ = cls.__dataclass_fields__
        candidate = cls(**{key: value for key, value in data.items() if key in fields_})
        if isinstance(confirmation, dict):
            candidate.confirmation = RehearsalConfirmation.from_dict(confirmation)
        return candidate


@dataclass
class CandidateJudgement:
    """Re-evaluation verdict for a single rehearsal candidate."""

    candidate_id: str
    verdict: str
    reasons: list[str]
    changed_fields: list[str]
    source: str | None = None
    action: int | None = None
    action_name: str | None = None
    would_export: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RehearsalJudgement:
    """Result of re-judging a rehearsal receipt."""

    receipt_id: str
    judgements: list[CandidateJudgement] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        items = [judgement.to_dict() for judgement in self.judgements]
        return {
            "receipt_id": self.receipt_id,
            "total": len(items),
            "would_record": sum(
                1 for item in items if item["verdict"] == "would_record"
            ),
            "would_not_record": sum(
                1 for item in items if item["verdict"] == "would_not_record"
            ),
            "error": sum(1 for item in items if item["verdict"] == "error"),
            "judgements": items,
        }


@dataclass
class RehearsalReceipt:
    """
    The serializable rehearsal receipt.

    It is the artifact the archiving colleague keeps after the rehearsal: it
    lists the signal-layer candidates with their sources and planned field
    changes, the transaction confirmations and the rollback outcome. It can be
    serialized to JSON, reconstructed and re-judged at any later time.
    """

    receipt_id: str
    scope_id: str
    started_at: str
    database_alias: str = DEFAULT_DB_ALIAS
    vendor: str | None = None
    finished_at: str | None = None
    auto_rollback: bool = True
    rolled_back: bool = False
    label: str | None = None
    candidates: list[RehearsalCandidate] = field(default_factory=list)
    confirmations: list[RehearsalConfirmation] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def changed_fields(self) -> list[str]:
        """All field names proposed across candidates, in first-seen order."""
        fields: list[str] = []
        for candidate in self.candidates:
            for name in candidate.changed_fields:
                if name not in fields:
                    fields.append(name)
        return fields

    def get_candidate(self, candidate_id: str) -> RehearsalCandidate | None:
        for candidate in self.candidates:
            if candidate.candidate_id == candidate_id:
                return candidate
        return None

    def candidates_for_object(
        self,
        instance: Any = None,
        *,
        model: type | str | None = None,
        pk: Any = None,
    ) -> list[RehearsalCandidate]:
        """Return candidates targeting the given instance, model or pk."""
        if instance is not None:
            model_label = _model_label(instance.__class__)
            pk = getattr(instance, "pk", None)
        elif model is not None:
            model_label = _model_label(model)
        else:
            model_label = None

        result = []
        for candidate in self.candidates:
            if model_label is not None and candidate.sender != model_label:
                continue
            if pk is not None and str(candidate.object_pk) != str(pk):
                continue
            result.append(candidate)
        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "scope_id": self.scope_id,
            "label": self.label,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "database_alias": self.database_alias,
            "vendor": self.vendor,
            "auto_rollback": self.auto_rollback,
            "rolled_back": self.rolled_back,
            "layers": {
                "signal_candidates": len(self.candidates),
                "transaction_confirmations": len(self.confirmations),
                "committed": sum(1 for item in self.confirmations if item.committed),
                "rolled_back_confirmations": sum(
                    1 for item in self.confirmations if item.rolled_back
                ),
                "exportable_via": "LogEntry.objects.export_cursor",
            },
            "changed_fields": self.changed_fields,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "confirmations": [item.to_dict() for item in self.confirmations],
            "metadata": self.metadata,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, default=str
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RehearsalReceipt":
        data = dict(data)
        data.pop("layers", None)
        data.pop("changed_fields", None)
        candidates = [
            RehearsalCandidate.from_dict(item) for item in data.pop("candidates", [])
        ]
        confirmations = [
            RehearsalConfirmation.from_dict(item)
            for item in data.pop("confirmations", [])
        ]
        fields_ = cls.__dataclass_fields__
        receipt = cls(**{key: value for key, value in data.items() if key in fields_})
        receipt.candidates = candidates
        receipt.confirmations = confirmations
        for candidate, confirmation in zip(receipt.candidates, receipt.confirmations):
            if candidate.confirmation is None:
                candidate.confirmation = confirmation
        return receipt

    @classmethod
    def from_json(cls, payload: str) -> "RehearsalReceipt":
        return cls.from_dict(json.loads(payload))

    def rejudge(self) -> RehearsalJudgement:
        """
        Re-evaluate every candidate from the receipt data alone.

        This is a deterministic, source-backed judgement: it does not touch the
        database and can be run later by the archiving side to decide whether a
        candidate would have produced an exportable audit entry.
        """
        judgements: list[CandidateJudgement] = []
        for candidate in self.candidates:
            action_value = (
                candidate.action
                if isinstance(candidate.action, int)
                else _action_value(candidate.action)
            )
            reasons: list[str] = []
            verdict = "would_record"

            if candidate.error:
                verdict = "error"
                reasons.append(
                    "audit entry creation raised an error: " + candidate.error
                )
            elif candidate.outcome == "pre_signal_only":
                verdict = "would_not_record"
                reasons.append(
                    "the signal layer received the candidate but no LogEntry was "
                    "produced (empty diff or a pre_log receiver opted out)"
                )
            elif candidate.log_entry is None and candidate.entry_pk is None:
                verdict = "would_not_record"
                reasons.append("no LogEntry row was persisted for this candidate")
            elif action_value == _ACTION_ACCESS or candidate.force_log:
                reasons.append(
                    "access/force-log entries are recorded even without changes"
                )
            elif candidate.changes:
                names = candidate.changed_fields
                reasons.append(
                    str(len(names)) + " planned field change(s): " + ", ".join(names)
                )
            else:
                verdict = "would_not_record"
                reasons.append("no field changes were detected")

            judgements.append(
                CandidateJudgement(
                    candidate_id=candidate.candidate_id,
                    verdict=verdict,
                    reasons=reasons,
                    changed_fields=list(candidate.changed_fields),
                    source=candidate.source,
                    action=action_value,
                    action_name=candidate.action_name
                    or _ACTION_NAMES.get(action_value),
                    would_export=verdict == "would_record",
                )
            )
        return RehearsalJudgement(receipt_id=self.receipt_id, judgements=judgements)

    # Vocabulary alias for callers that prefer the re-evaluate wording.
    reevaluate = rejudge

    def verify_rollback(self, using: str | None = None) -> dict[str, Any]:
        """
        Check that no LogEntry row captured by this receipt survived the scope.

        Returns the checked primary keys and any leaked primary keys.
        """
        from auditlog import get_logentry_model

        alias = using or self.database_alias or DEFAULT_DB_ALIAS
        log_entry_model = get_logentry_model()
        entry_pks = [
            candidate.entry_pk
            for candidate in self.candidates
            if candidate.entry_pk is not None
        ]
        leaked: list[Any] = []
        if entry_pks:
            leaked = list(
                log_entry_model.objects.using(alias)
                .filter(pk__in=entry_pks)
                .values_list("pk", flat=True)
            )
        return {
            "checked_entry_pks": len(entry_pks),
            "leaked_entry_pks": leaked,
            "rollback_verified": not leaked,
        }

    def summary(self) -> dict[str, Any]:
        judgement = self.rejudge().to_dict()
        return {
            "receipt_id": self.receipt_id,
            "scope_id": self.scope_id,
            "vendor": self.vendor,
            "rolled_back": self.rolled_back,
            "candidate_count": len(self.candidates),
            "confirmation_count": len(self.confirmations),
            "changed_fields": self.changed_fields,
            "judgement": judgement,
        }


class RehearsalScope:
    """
    Explicit rehearsal scope used as a context manager.

    Example::

        with rehearsal() as report:
            my_object.text = "proposed value"
            my_object.save()

        # The scope rolled the transaction back; report.receipt keeps the
        # candidates and the proposed field changes.
        for candidate in report.candidates:
            print(candidate.source, candidate.changes)

        # The export cursor only walks committed, real audit entries.
        for entry in report.export_cursor():
            export(entry)
    """

    def __init__(
        self,
        *,
        using: str = DEFAULT_DB_ALIAS,
        auto_rollback: bool = True,
        capture_m2m: bool = True,
        label: str | None = None,
    ):
        self.using = using
        self.auto_rollback = auto_rollback
        self.capture_m2m = capture_m2m
        self.label = label
        self.scope_id = _new_id("scope")
        self.receipt = RehearsalReceipt(
            receipt_id=_new_id("receipt"),
            scope_id=self.scope_id,
            started_at=_now(),
            database_alias=using,
            auto_rollback=auto_rollback,
            label=label,
        )
        self._sequence = 0
        self._signal_bindings: list[tuple[Any, str, Any]] = []
        self._context_token: Any = None
        self._atomic: Any = None
        self._manager: Any = None
        self._finalized = False
        self._rollback_performed = False

    # -- context manager protocol -----------------------------------------

    def __enter__(self) -> "RehearsalScope":
        from django.db import connections

        self.receipt.vendor = connections[self.using].vendor
        self._context_token = rehearsal_active.set(self)
        self._connect_signals()
        if self.capture_m2m:
            self._patch_log_entry_manager()
        self._atomic = transaction.atomic(using=self.using)
        self._atomic.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        try:
            if exc_type is None and self.auto_rollback:
                # Force the enclosing atomic block to roll back its transaction
                # or savepoint without raising a sentinel exception.
                transaction.set_rollback(True, using=self.using)
                self._rollback_performed = True
            elif exc_type is not None:
                self._rollback_performed = True
            self._atomic.__exit__(exc_type, exc_value, traceback)
        finally:
            self._restore_log_entry_manager()
            self._disconnect_signals()
            if self._context_token is not None:
                rehearsal_active.reset(self._context_token)
            self._finalize(exc_type is not None)
        return False

    # -- layer accessors ---------------------------------------------------

    @property
    def candidates(self) -> list[RehearsalCandidate]:
        """Signal-layer candidates observed in this scope."""
        return self.receipt.candidates

    @property
    def signal_candidates(self) -> list[RehearsalCandidate]:
        return self.receipt.candidates

    @property
    def confirmations(self) -> list[RehearsalConfirmation]:
        """Transaction-confirmation records for persisted candidates."""
        return self.receipt.confirmations

    @property
    def transaction_confirmations(self) -> list[RehearsalConfirmation]:
        return self.receipt.confirmations

    @property
    def confirmed(self) -> list[RehearsalCandidate]:
        """Candidates whose LogEntry transaction was confirmed as committed."""
        return [
            candidate
            for candidate in self.receipt.candidates
            if isinstance(candidate.confirmation, RehearsalConfirmation)
            and candidate.confirmation.committed
        ]

    @property
    def confirmed_candidates(self) -> list[RehearsalCandidate]:
        return self.confirmed

    def export_cursor(self, **kwargs: Any) -> AuditExportCursor:
        """Open a cursor over the real, committed LogEntry rows."""
        from auditlog import get_logentry_model

        return get_logentry_model().objects.export_cursor(**kwargs)

    def iter_exportable(self, **kwargs: Any) -> Iterator[Any]:
        """Yield the real, exportable LogEntry rows one by one."""
        cursor = self.export_cursor(**kwargs)
        try:
            for entry in cursor:
                yield entry
        finally:
            cursor.close()

    def exportable_entries(self, **kwargs: Any) -> list[Any]:
        """Drain the export cursor into a list of real LogEntry instances."""
        return list(self.export_cursor(**kwargs))

    @property
    def exportable(self) -> list[Any]:
        """Snapshot of the real exportable entries at call time."""
        return self.exportable_entries()

    @property
    def entries(self) -> list[Any]:
        """Live LogEntry instances captured for the would-be audit entries."""
        return [
            candidate.log_entry
            for candidate in self.receipt.candidates
            if candidate.log_entry is not None
        ]

    @property
    def rehearsed_entries(self) -> list[Any]:
        return self.entries

    def __getattr__(self, name: str) -> Any:
        # Transparent facade over the receipt so callers may use the scope
        # handle as either the live report or the serializable receipt.
        receipt = self.__dict__.get("receipt")
        if receipt is not None:
            return getattr(receipt, name)
        raise AttributeError(name)

    def to_dict(self) -> dict[str, Any]:
        return self.receipt.to_dict()

    def to_json(self, indent: int = 2) -> str:
        return self.receipt.to_json(indent=indent)

    def rejudge(self) -> RehearsalJudgement:
        return self.receipt.rejudge()

    def reevaluate(self) -> RehearsalJudgement:
        return self.receipt.rejudge()

    def verify_rollback(self, using: str | None = None) -> dict[str, Any]:
        return self.receipt.verify_rollback(using)

    # -- signal collection ------------------------------------------------

    def _next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def _make_candidate(
        self,
        *,
        source: str,
        phase: str,
        action: Any,
        instance: Any = None,
        sender: Any = None,
        **extra: Any,
    ) -> RehearsalCandidate:
        action_value = _action_value(action)
        if sender is not None:
            model_label = _model_label(sender)
        elif instance is not None:
            model_label = _model_label(instance.__class__)
        else:
            model_label = None
        candidate = RehearsalCandidate(
            candidate_id=_new_id("cand"),
            source=source,
            sequence=self._next_sequence(),
            action=action_value,
            action_name=_ACTION_NAMES.get(action_value),
            sender=model_label,
            object_pk=getattr(instance, "pk", None),
            object_repr=_safe_str(instance) if instance is not None else None,
            phase=phase,
            observed_at=_now(),
            **extra,
        )
        if instance is not None:
            candidate.instance = instance
        self.receipt.candidates.append(candidate)
        return candidate

    def _find_pending(self, instance: Any, action: Any) -> RehearsalCandidate | None:
        action_value = _action_value(action)
        for candidate in reversed(self.receipt.candidates):
            if candidate.outcome != "pending":
                continue
            if candidate.action != action_value:
                continue
            if (
                instance is not None
                and candidate.instance is not None
                and candidate.instance is not instance
            ):
                continue
            return candidate
        return None

    def _connect_signals(self) -> None:
        pre_uid = "auditlog-rehearsal-pre-" + self.scope_id
        post_uid = "auditlog-rehearsal-post-" + self.scope_id
        pre_log.connect(self._on_pre_log, dispatch_uid=pre_uid, weak=False)
        post_log.connect(self._on_post_log, dispatch_uid=post_uid, weak=False)
        self._signal_bindings = [
            (pre_log, pre_uid, self._on_pre_log),
            (post_log, post_uid, self._on_post_log),
        ]

    def _disconnect_signals(self) -> None:
        for signal, uid, receiver in self._signal_bindings:
            try:
                signal.disconnect(receiver=receiver, dispatch_uid=uid)
            except Exception:
                pass
        self._signal_bindings = []

    def _on_pre_log(
        self, sender: Any, instance: Any, action: Any, **_kwargs: Any
    ) -> None:
        action_value = _action_value(action)
        self._make_candidate(
            source=_ACTION_RECEIVER_SOURCES.get(
                action_value if action_value is not None else -1,
                _SOURCE_PRE_SIGNAL,
            ),
            phase="pre_signal",
            action=action,
            instance=instance,
            sender=sender,
            outcome="pending",
            provenance=[_SOURCE_PRE_SIGNAL],
        )

    def _on_post_log(
        self,
        sender: Any,
        instance: Any,
        action: Any,
        error: BaseException | None,
        log_entry: Any,
        changes: dict[str, Any] | None,
        pre_log_results: list[tuple[Any, Any]] | None = None,
        **_kwargs: Any,
    ) -> None:
        candidate = self._find_pending(instance, action)
        if candidate is None:
            candidate = self._make_candidate(
                source=_SOURCE_POST_SIGNAL,
                phase="post_signal",
                action=action,
                instance=instance,
                sender=sender,
                outcome="pending",
                provenance=[],
            )

        candidate.changes = changes
        candidate.error = (
            type(error).__name__ + ": " + _safe_str(error)
            if error is not None
            else None
        )
        candidate.log_entry = log_entry
        candidate.entry_pk = (
            getattr(log_entry, "pk", None) if log_entry is not None else None
        )
        candidate.log_created = log_entry is not None
        if error is not None:
            candidate.outcome = "error"
        elif log_entry is not None:
            candidate.outcome = "created"
        else:
            candidate.outcome = "no_changes"
        if _SOURCE_POST_SIGNAL not in candidate.provenance:
            candidate.provenance.append(_SOURCE_POST_SIGNAL)
        if pre_log_results:
            candidate.pre_log_receivers = [
                getattr(receiver, "__name__", _safe_str(receiver) or "receiver")
                for receiver, _result in pre_log_results
            ]
        if log_entry is not None and candidate.confirmation is None:
            self._register_confirmation(candidate, log_entry, via=_SOURCE_POST_SIGNAL)

    # -- manager chokepoints (covers m2m and direct manager calls) ----------

    def _patch_log_entry_manager(self) -> None:
        from auditlog import get_logentry_model

        log_entry_model = get_logentry_model()
        manager = log_entry_model.objects
        self._manager = manager
        original_log_create = getattr(manager, "log_create", None)
        original_log_m2m = getattr(manager, "log_m2m_changes", None)
        scope = self

        def wrapped_log_create(
            instance: Any, force_log: bool = False, **kwargs: Any
        ) -> Any:
            entry = original_log_create(instance, force_log=force_log, **kwargs)
            scope._handle_manager_log_create(entry, instance, force_log, kwargs)
            return entry

        def wrapped_log_m2m(
            changed_queryset: Any,
            instance: Any,
            operation: str,
            field_name: str,
            **kwargs: Any,
        ) -> Any:
            entry = original_log_m2m(
                changed_queryset, instance, operation, field_name, **kwargs
            )
            scope._handle_manager_log_m2m(
                entry, changed_queryset, instance, operation, field_name
            )
            return entry

        manager.log_create = wrapped_log_create
        manager.log_m2m_changes = wrapped_log_m2m

    def _restore_log_entry_manager(self) -> None:
        manager = self._manager
        if manager is None:
            return
        for method_name in ("log_create", "log_m2m_changes"):
            try:
                delattr(manager, method_name)
            except AttributeError:
                pass
        self._manager = None

    def _handle_manager_log_create(
        self,
        entry: Any,
        instance: Any,
        force_log: bool,
        kwargs: dict[str, Any],
    ) -> None:
        action = kwargs.get("action")
        candidate = self._find_pending(instance, action)
        if candidate is None:
            candidate = self._make_candidate(
                source=_SOURCE_LOG_CREATE_MANAGER,
                phase="manager",
                action=action,
                instance=instance,
                outcome="created" if entry is not None else "no_changes",
                force_log=force_log,
                provenance=[_SOURCE_LOG_CREATE_MANAGER],
            )
        if entry is not None:
            candidate.log_entry = entry
            candidate.entry_pk = getattr(entry, "pk", None)
            candidate.log_created = True
            candidate.force_log = force_log or candidate.force_log
            if candidate.confirmation is None:
                self._register_confirmation(
                    candidate, entry, via=_SOURCE_LOG_CREATE_MANAGER
                )

    def _handle_manager_log_m2m(
        self,
        entry: Any,
        changed_queryset: Any,
        instance: Any,
        operation: str,
        field_name: str,
    ) -> None:
        changes = getattr(entry, "changes", None)
        if changes is None:
            objects = [_safe_str(obj) for obj in changed_queryset]
            changes = {
                field_name: {
                    "type": "m2m",
                    "operation": operation,
                    "objects": objects,
                }
            }
        candidate = self._make_candidate(
            source=_SOURCE_M2M_MANAGER,
            phase="manager",
            action=1,
            operation=operation,
            instance=instance,
            outcome="created" if entry is not None else "no_changes",
            changes=changes,
            entry_pk=getattr(entry, "pk", None) if entry is not None else None,
            log_entry=entry,
            log_created=entry is not None,
            provenance=[
                _SOURCE_M2M_SIGNAL,
                _SOURCE_M2M_RECEIVER,
                _SOURCE_M2M_MANAGER,
            ],
        )
        if entry is not None:
            self._register_confirmation(candidate, entry, via=_SOURCE_M2M_MANAGER)

    # -- transaction confirmation -----------------------------------------

    def _register_confirmation(
        self, candidate: RehearsalCandidate, entry: Any, *, via: str
    ) -> None:
        confirmation = RehearsalConfirmation(
            candidate_id=candidate.candidate_id,
            persisted=True,
            entry_pk=getattr(entry, "pk", None),
            via=via,
        )
        candidate.confirmation = confirmation
        self.receipt.confirmations.append(confirmation)

        scope = self

        def mark_committed() -> None:
            # The authoritative rehearsal outcome is decided when the scope
            # exits; a lingering on_commit hook from an outer test transaction
            # must not flip a rolled-back confirmation to committed.
            if scope._finalized or scope._rollback_performed:
                return
            confirmation.committed = True
            confirmation.confirmed_at = _now()

        try:
            transaction.on_commit(mark_committed, using=self.using)
        except Exception:  # pragma: no cover - hook registration is best effort
            pass

    def _finalize(self, had_exception: bool) -> None:
        if self._finalized:
            return
        self._finalized = True

        for candidate in self.receipt.candidates:
            if candidate.outcome == "pending":
                candidate.outcome = "pre_signal_only"

        for confirmation in self.receipt.confirmations:
            if not confirmation.committed:
                confirmation.rolled_back = (
                    self._rollback_performed or self.auto_rollback
                )
                if confirmation.rolled_back:
                    confirmation.detail.setdefault(
                        "outcome", "rolled_back_before_commit"
                    )

        self.receipt.finished_at = _now()
        self.receipt.rolled_back = self._rollback_performed
        self.receipt.metadata.update(
            {
                "had_exception": had_exception,
                "candidate_count": len(self.receipt.candidates),
                "confirmation_count": len(self.receipt.confirmations),
                "export_cursor": "auditlog.models.LogEntryManager.export_cursor",
            }
        )


# Public factory and vocabulary aliases. The canonical entry point is
# auditlog.rehearsal.rehearsal / auditlog.rehearsal.RehearsalScope.
def rehearsal(*args: Any, **kwargs: Any) -> RehearsalScope:
    return RehearsalScope(*args, **kwargs)


rehearse = rehearsal
dry_run = rehearsal
dryrun = rehearsal
audit_rehearsal = rehearsal

RehearsalReport = RehearsalScope
Rehearsal = RehearsalScope
AuditRehearsal = RehearsalScope
RehearsalContext = RehearsalScope


def get_active_rehearsal() -> RehearsalScope | None:
    """Return the innermost active rehearsal scope, or None."""
    return rehearsal_active.get(None)


def is_rehearsing() -> bool:
    """Return whether a rehearsal scope is currently active."""
    return rehearsal_active.get(None) is not None


def export_cursor(**kwargs: Any) -> AuditExportCursor:
    """Open an export cursor over the real committed LogEntry rows."""
    from auditlog import get_logentry_model

    return get_logentry_model().objects.export_cursor(**kwargs)


def iter_exportable(**kwargs: Any) -> Iterator[Any]:
    """Yield the real committed LogEntry rows through an export cursor."""
    cursor = export_cursor(**kwargs)
    try:
        for entry in cursor:
            yield entry
    finally:
        cursor.close()


def export_entries(**kwargs: Any) -> list[Any]:
    """Return all real committed LogEntry rows as a list."""
    return list(export_cursor(**kwargs))


audit_cursor = export_cursor
cursor = export_cursor
