from __future__ import annotations

import contextlib
import copy
import uuid
from collections import defaultdict
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from django.db import DEFAULT_DB_ALIAS, connections, transaction


TRANSACTION_STATE_PENDING = "pending"
TRANSACTION_STATE_COMMITTED = "committed"
TRANSACTION_STATE_ROLLED_BACK = "rolled_back"

TRANSACTION_STATE_CHOICES = (
    (TRANSACTION_STATE_PENDING, "pending"),
    (TRANSACTION_STATE_COMMITTED, "committed"),
    (TRANSACTION_STATE_ROLLED_BACK, "rolled back"),
)


_active_transaction: ContextVar[AuditTransaction | None] = ContextVar(
    "auditlog_active_transaction", default=None
)
_pending_savepoint_name: ContextVar[str | None] = ContextVar(
    "auditlog_pending_savepoint_name", default=None
)


def get_active_audit_transaction(using: str | None = None):
    """Return the audit transaction active in the current context."""
    active = _active_transaction.get()
    if active is None:
        return None
    if using is not None and active.using != using:
        return None
    return active


@dataclass
class _Observation:
    """An audit row plus enough state to recreate it after a rollback."""

    values: dict[str, Any]
    savepoint_ids: tuple[str, ...]
    savepoint_path: tuple[str, ...]
    state: str = TRANSACTION_STATE_PENDING
    pk: int | None = None
    row_present: bool = True
    sequence: int = field(default=0)


class AuditTransaction:
    """
    Wrap the outermost database transaction and retain audit observations.

    Audit rows are still written by the normal auditlog receivers. While the
    transaction is active they are marked ``pending``. If a nested savepoint
    rolls back, the row is remembered and exposed as ``rolled_back`` without
    waiting for the outer commit. If the outer transaction itself rolls back,
    all observations are recreated as ``rolled_back`` after the database
    rollback.
    """

    def __init__(self, using: str = DEFAULT_DB_ALIAS):
        self.using = using
        self.transaction_id = uuid.uuid4()
        self._connection = connections[using]
        self._atomic = transaction.atomic(using=using)
        self._observations: list[_Observation] = []
        self._savepoint_ids: dict[str, tuple[str, ...]] = {}
        self._savepoint_labels: dict[str, str] = {}
        self._savepoint_outcomes: dict[str, str] = {}
        self._used_labels: defaultdict[str, int] = defaultdict(int)
        self._baseline_savepoint_ids: tuple[str, ...] = ()
        self._savepoint_counter = 0
        self._token = None
        self._originals: dict[str, Any] = {}

    @property
    def view(self):
        return AuditTransactionView(self.transaction_id, using=self.using)

    def __enter__(self):
        if get_active_audit_transaction() is not None:
            raise RuntimeError(
                "audit_transaction() cannot be nested; use transaction.atomic() "
                "or audit_savepoint() for nested scopes."
            )

        self._install_savepoint_hooks()
        self._token = _active_transaction.set(self)
        try:
            self._atomic.__enter__()
        except BaseException:
            self._restore_savepoint_hooks()
            _active_transaction.reset(self._token)
            self._token = None
            raise
        self._baseline_savepoint_ids = tuple(
            sid for sid in self._connection.savepoint_ids if sid is not None
        )
        for sid in self._baseline_savepoint_ids:
            label = self._savepoint_labels.get(sid)
            if label == f"sp{self._savepoint_counter}":
                self._savepoint_labels.pop(sid, None)
                self._used_labels.pop(label, None)
                self._savepoint_counter -= 1
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        commit = exc_type is None and not self._connection.needs_rollback

        try:
            if commit:
                try:
                    self._mark_and_flush_committed()
                    self._atomic.__exit__(None, None, None)
                except BaseException:
                    self._flush_rolled_back()
                    raise
            else:
                self._atomic.__exit__(exc_type, exc_value, traceback)
                self._flush_rolled_back()
        finally:
            self._restore_savepoint_hooks()
            if self._token is not None:
                _active_transaction.reset(self._token)
                self._token = None

        return False

    def prepare_kwargs(self, kwargs: dict[str, Any]) -> None:
        """Add transaction metadata to a LogEntry creation call."""
        kwargs.setdefault("transaction_id", self.transaction_id)
        kwargs.setdefault("transaction_savepoint", self.current_savepoint_label)
        kwargs.setdefault("transaction_depth", self.current_depth)
        kwargs.setdefault("transaction_state", TRANSACTION_STATE_PENDING)

    def record(self, entry) -> None:
        """Remember a newly created LogEntry so it can survive rollback."""
        values: dict[str, Any] = {}
        for model_field in entry._meta.concrete_fields:
            if model_field.primary_key:
                continue
            values[model_field.attname] = copy.deepcopy(
                getattr(entry, model_field.attname)
            )

        observation = _Observation(
            values=values,
            savepoint_ids=self.current_savepoint_ids,
            savepoint_path=self.current_savepoint_path,
            pk=entry.pk,
            sequence=len(self._observations),
        )
        self._observations.append(observation)

    @property
    def current_savepoint_ids(self) -> tuple[str, ...]:
        return tuple(
            sid
            for sid in self._connection.savepoint_ids
            if sid is not None and sid not in self._baseline_savepoint_ids
        )

    @property
    def current_savepoint_path(self) -> tuple[str, ...]:
        return tuple(
            self._savepoint_labels.get(sid, sid)
            for sid in self.current_savepoint_ids
        )

    @property
    def current_savepoint_label(self) -> str:
        return "/".join(self.current_savepoint_path) or "root"

    @property
    def current_depth(self) -> int:
        return len(self.current_savepoint_path)

    def _install_savepoint_hooks(self) -> None:
        connection = self._connection
        self._originals = {
            "savepoint": connection.savepoint,
            "savepoint_commit": connection.savepoint_commit,
            "savepoint_rollback": connection.savepoint_rollback,
        }

        def savepoint(*args, **kwargs):
            sid = self._originals["savepoint"](*args, **kwargs)
            if sid is None:
                return sid

            parent_ids = tuple(
                item for item in connection.savepoint_ids if item is not None
            )
            requested_name = _pending_savepoint_name.get()
            if requested_name is not None:
                _pending_savepoint_name.set(None)

            self._savepoint_ids[sid] = parent_ids
            self._savepoint_labels[sid] = self._next_savepoint_label(requested_name)
            return sid

        def savepoint_commit(sid, *args, **kwargs):
            result = self._originals["savepoint_commit"](sid, *args, **kwargs)
            if sid is not None:
                if self._savepoint_outcomes.get(sid) != "rolled_back":
                    self._savepoint_outcomes[sid] = "released"
            return result

        def savepoint_rollback(sid, *args, **kwargs):
            try:
                return self._originals["savepoint_rollback"](
                    sid, *args, **kwargs
                )
            finally:
                if sid is not None:
                    self._savepoint_outcomes[sid] = "rolled_back"
                    self._mark_rolled_back(sid)

        connection.savepoint = savepoint
        connection.savepoint_commit = savepoint_commit
        connection.savepoint_rollback = savepoint_rollback

    def _restore_savepoint_hooks(self) -> None:
        if not self._originals:
            return
        connection = self._connection
        for name, original in self._originals.items():
            setattr(connection, name, original)
        self._originals = {}

    def _next_savepoint_label(self, requested_name: str | None) -> str:
        if requested_name:
            base = requested_name
        else:
            self._savepoint_counter += 1
            base = f"sp{self._savepoint_counter}"

        self._used_labels[base] += 1
        if self._used_labels[base] > 1:
            return f"{base}#{self._used_labels[base]}"
        return base

    def _mark_rolled_back(self, sid: str) -> None:
        changed: list[_Observation] = []
        for observation in self._observations:
            if sid in observation.savepoint_ids:
                observation.state = TRANSACTION_STATE_ROLLED_BACK
                observation.row_present = False
                changed.append(observation)

        if changed:
            self._persist_rolled_back_observations(changed)

    def _persist_rolled_back_observations(
        self, observations: list[_Observation]
    ) -> None:
        """Best-effort exposure of rolled-back rows before the outer commit."""
        from auditlog import get_logentry_model

        manager = get_logentry_model().objects.using(self.using)
        for observation in observations:
            try:
                data = dict(observation.values)
                data["transaction_state"] = TRANSACTION_STATE_ROLLED_BACK
                entry = manager.create(**data)
            except Exception:
                observation.row_present = False
            else:
                observation.pk = entry.pk
                observation.row_present = True

    def _mark_and_flush_committed(self) -> None:
        from auditlog import get_logentry_model

        LogEntry = get_logentry_model()
        manager = LogEntry.objects.using(self.using)

        for observation in self._observations:
            if observation.state == TRANSACTION_STATE_PENDING:
                observation.state = TRANSACTION_STATE_COMMITTED

            data = dict(observation.values)
            data["transaction_state"] = observation.state

            if observation.row_present and observation.pk is not None:
                updated = manager.filter(pk=observation.pk).update(
                    transaction_state=observation.state
                )
                if updated:
                    continue

            entry = manager.create(**data)
            observation.pk = entry.pk
            observation.row_present = True

    def _flush_rolled_back(self) -> None:
        from auditlog import get_logentry_model

        if not self._observations:
            return

        LogEntry = get_logentry_model()
        manager = LogEntry.objects.using(self.using)

        with transaction.atomic(using=self.using):
            for observation in self._observations:
                observation.state = TRANSACTION_STATE_ROLLED_BACK
                data = dict(observation.values)
                data["transaction_state"] = TRANSACTION_STATE_ROLLED_BACK
                manager.create(**data)


class AuditTransactionView:
    """Read model for the audit observations belonging to one transaction."""

    def __init__(
        self,
        transaction_id,
        using: str = DEFAULT_DB_ALIAS,
        instance=None,
    ):
        self.transaction_id = transaction_id
        self.using = using
        self.instance = instance

    def _base_queryset(self):
        from auditlog import get_logentry_model

        LogEntry = get_logentry_model()
        queryset = LogEntry.objects.using(self.using).filter(
            transaction_id=self.transaction_id
        )
        if self.instance is not None:
            queryset = LogEntry.objects.using(self.using).get_for_object(self.instance)
            queryset = queryset.filter(transaction_id=self.transaction_id)
        return queryset.order_by("timestamp", "pk")

    @property
    def entries(self):
        return self._base_queryset()

    @property
    def confirmed_entries(self):
        return self.entries.filter(
            transaction_state=TRANSACTION_STATE_COMMITTED
        )

    @property
    def rolled_back_entries(self):
        return self.entries.filter(
            transaction_state=TRANSACTION_STATE_ROLLED_BACK
        )

    @property
    def pending_entries(self):
        return self.entries.filter(transaction_state=TRANSACTION_STATE_PENDING)

    @property
    def savepoints(self):
        groups: defaultdict[str, list] = defaultdict(list)
        for entry in self.entries:
            groups[entry.transaction_savepoint or "root"].append(entry)
        return dict(groups)

    def confirmed_facts(self):
        """Return only observations that were actually committed."""
        return list(self.confirmed_entries)

    def summary(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "committed": self.confirmed_entries.count(),
            "rolled_back": self.rolled_back_entries.count(),
            "pending": self.pending_entries.count(),
            "savepoints": list(self.savepoints),
        }

    def __repr__(self) -> str:
        return f"<AuditTransactionView {self.transaction_id}>"


@contextlib.contextmanager
def audit_transaction(using: str = DEFAULT_DB_ALIAS):
    """
    Run a transaction while retaining audit observations across savepoints.

    Use this at the outermost transaction boundary. Nested ``transaction.atomic``
    blocks are observed automatically as savepoints.
    """
    with AuditTransaction(using=using) as audit_transaction_instance:
        yield audit_transaction_instance


@contextlib.contextmanager
def audit_savepoint(name: str | None = None, using: str = DEFAULT_DB_ALIAS):
    """Create a named savepoint within an :class:`AuditTransaction`."""
    token = None
    if name is not None:
        token = _pending_savepoint_name.set(name)
    try:
        with transaction.atomic(using=using):
            yield
    finally:
        if token is not None:
            _pending_savepoint_name.reset(token)
