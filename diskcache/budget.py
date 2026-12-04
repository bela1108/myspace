"""Crash-safe display-budget reservation ledger backed by FanoutCache.

The safety-metric pipeline reserves *display budget* before generating a
metric.  A reservation must never be granted twice for the same request, and
it must never be both refunded and counted as published consumption.  This
module provides an explicit, traceable lifecycle on top of the ordinary
FanoutCache read/write interface (get/set/add/delete and key iteration); it
does not change any existing cache method.

Reservation lifecycle::

    RESERVED --settle------------> SETTLED      published metric, counted
    RESERVED --release-----------> RELEASED     voluntary cancel + refund
    RESERVED --ttl sweep---------> EXPIRED       expiry marker, reclaim pending
    EXPIRED  --reclaim-----------> RECLAIMED     expiry refund completed

Durable namespaces (all ordinary cache keys):

* budget:budget:<id>   immutable budget specification (the granted total)
* budget:account:<id>  derived aggregate total/available/held/consumed/refunded
* budget:res:<rid>     reservation state record with an append-only event trail
* budget:req:<request> request idempotency map (same-request redelivery)
* budget:metric:<key>  active single-flight pointer for a recompute key
* budget:pub:<sid>     immutable published consumption records
* budget:ref:<rid2>    immutable refund/reclamation records
* budget:conf:<cid>    conflicts that need manual reconciliation
* budget:lock:<id>      short-lived per-budget advisory lock token

Published consumption (budget:pub:* ) and expiry/reclamation state
(EXPIRED/RECLAIMED plus budget:ref:* ) are stored separately so the budget
report can say exactly which reservations are still refundable and which have
already entered the public metrics.

The sweep and BudgetLedger.reconcile are idempotent and resumable: each record
transition is guarded by a per-budget lock and deterministic record ids, and
a pass over the sharded key space continues past per-record failures.
Running recover again after a worker exit or a failed shard write converges
every record and rebuilds the account aggregate from the source-of-truth
records.

Typical usage::

    from diskcache import FanoutCache
    from diskcache.budget import BudgetLedger

    cache = FanoutCache("budget-cache", shards=4, timeout=30)
    ledger = BudgetLedger(cache, budget_id="safety-display", total=100)

    reservation = ledger.reserve(
        request_id="req-20261205-0001",
        metric_key="safety.metric.score",
        amount=3,
        ttl_seconds=600,
        worker_id="metric-worker-7",
    )
    # ... generate and publish the safety metric ...
    receipt = ledger.settle(
        reservation.reservation_id,
        settlement_id="stl-20261205-0001",
        metric_ref="safety-metric://score/2026-12-05",
    )

    # Worker exit / TTL expiry / cross-shard partial failure:
    recovery = ledger.recover()
    print(ledger.report_text())
    cache.close()
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Iterator

__all__ = [
    "ReservationState",
    "BudgetError",
    "BudgetNotFound",
    "BudgetExhausted",
    "BudgetLockTimeout",
    "ReservationStateError",
    "BudgetSpec",
    "Account",
    "Reservation",
    "PublishedConsumption",
    "ReclamationRecord",
    "ConflictRecord",
    "OperationReport",
    "ReconcileItem",
    "ReconcileReport",
    "RecoveryReport",
    "BudgetReport",
    "BudgetLedger",
    "render_budget_report",
]

BUDGET_SPEC_PREFIX = "budget:budget:"
ACCOUNT_PREFIX = "budget:account:"
RESERVATION_PREFIX = "budget:res:"
REQUEST_PREFIX = "budget:req:"
METRIC_PREFIX = "budget:metric:"
PUBLISHED_PREFIX = "budget:pub:"
REFUND_PREFIX = "budget:ref:"
CONFLICT_PREFIX = "budget:conf:"
LOCK_PREFIX = "budget:lock:"

NL = chr(10)


class ReservationState:
    """Explicit reservation states and the transitions allowed from each."""

    RESERVED = "reserved"
    SETTLED = "settled"
    RELEASED = "released"
    EXPIRED = "expired"
    RECLAIMED = "reclaimed"

    # Money is still held by the reservation and can be returned.
    REFUNDABLE = (RESERVED,)
    # Already counted as published public-metric consumption.
    PUBLISHED = (SETTLED,)
    # Refund completed through voluntary release or TTL reclamation.
    REFUNDED = (RELEASED, RECLAIMED)
    TERMINAL = (SETTLED, RELEASED, EXPIRED, RECLAIMED)


class BudgetError(Exception):
    """Base class for budget ledger errors."""


class BudgetNotFound(BudgetError):
    """A budget, reservation or request mapping does not exist."""


class BudgetExhausted(BudgetError):
    """A reservation cannot be granted because the available budget is too small."""


class BudgetLockTimeout(BudgetError):
    """The per-budget serialization lock was not acquired in time."""


class ReservationStateError(BudgetError):
    """A requested transition is illegal for the reservation's current state."""


def _validate_amount(amount: Any) -> int:
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise TypeError("budget amount must be a positive integer number of units")
    if amount <= 0:
        raise ValueError("budget amount must be positive")
    return amount


def _validate_total(total: Any) -> int:
    if isinstance(total, bool) or not isinstance(total, int):
        raise TypeError("budget total must be a non-negative integer number of units")
    if total < 0:
        raise ValueError("budget total must be non-negative")
    return total


def _new_id(prefix: str) -> str:
    return prefix + "-" + uuid.uuid4().hex


def _event(
    at: float,
    source: str | None,
    target: str,
    actor: str | None,
    reason: str,
    detail: str | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "at": float(at),
        "from": source,
        "to": target,
        "actor": actor,
        "reason": reason,
    }
    if detail is not None:
        event["detail"] = detail
    return event


def _format_timestamp(value: float | None) -> str:
    if value is None:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value)))


def _dataclass_from_dict(cls: type, data: dict[str, Any]) -> Any:
    fields = cls.__dataclass_fields__
    return cls(**{key: value for key, value in data.items() if key in fields})


@dataclass
class BudgetSpec:
    """Immutable description of a granted budget pool."""

    budget_id: str
    total: int
    created_at: float
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BudgetSpec":
        return _dataclass_from_dict(cls, data)


@dataclass
class Account:
    """Aggregate counters for one budget.

    The invariant is total equals available plus held plus consumed.  The
    refunded counter is cumulative; refunded units have already moved back
    into available.
    """

    budget_id: str
    total: int
    available: int
    held: int
    consumed: int
    refunded: int = 0
    version: int = 1
    updated_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Account":
        return _dataclass_from_dict(cls, data)

    @property
    def balanced(self) -> bool:
        return self.total == self.available + self.held + self.consumed


@dataclass
class Reservation:
    """One budget hold for a metric generation request."""

    reservation_id: str
    budget_id: str
    request_id: str | None
    metric_key: str | None
    amount: int
    state: str
    worker_id: str | None = None
    created_at: float = 0.0
    updated_at: float = 0.0
    expires_at: float | None = None
    settled_at: float | None = None
    released_at: float | None = None
    expired_at: float | None = None
    reclaimed_at: float | None = None
    settlement_id: str | None = None
    refund_id: str | None = None
    reason: str | None = None
    attempt: int = 1
    retry_of: str | None = None
    coalesced_requests: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Reservation":
        return _dataclass_from_dict(cls, data)

    def is_due(self, now: float) -> bool:
        return self.expires_at is not None and self.expires_at <= now

    @property
    def refundable(self) -> bool:
        return self.state == ReservationState.RESERVED


@dataclass
class PublishedConsumption:
    """Immutable record that a reservation became public metric consumption."""

    settlement_id: str
    reservation_id: str
    budget_id: str
    request_id: str | None
    metric_key: str | None
    amount: int
    published_at: float
    actor: str | None = None
    metric_ref: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PublishedConsumption":
        return _dataclass_from_dict(cls, data)


@dataclass
class ReclamationRecord:
    """Immutable refund record, either a release or a TTL expiry reclamation."""

    refund_id: str
    reservation_id: str
    budget_id: str
    request_id: str | None
    metric_key: str | None
    amount: int
    reason: str
    reclaimed_at: float
    actor: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ReclamationRecord":
        return _dataclass_from_dict(cls, data)


@dataclass
class ConflictRecord:
    """A state conflict that must be traceable and reviewed."""

    conflict_id: str
    kind: str
    at: float
    message: str
    reservation_id: str | None = None
    budget_id: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConflictRecord":
        return _dataclass_from_dict(cls, data)


@dataclass
class OperationReport:
    """Result of one idempotent sweep phase."""

    phase: str
    processed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failures: list[dict[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReconcileItem:
    """Aggregate comparison for one budget."""

    budget_id: str
    before: dict[str, Any] | None
    after: dict[str, Any]
    repaired: bool
    drift: bool
    issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReconcileReport:
    """Result of rebuilding/checking account aggregates from records."""

    items: list[ReconcileItem] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues and all(not item.issues for item in self.items)

    @property
    def repaired_count(self) -> int:
        return sum(1 for item in self.items if item.repaired)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryReport:
    """Convergence result for expiry marking, reclamation and reconciliation."""

    expired: OperationReport
    reclaimed: OperationReport
    reconcile: ReconcileReport

    @property
    def ok(self) -> bool:
        return self.expired.ok and self.reclaimed.ok and self.reconcile.ok

    @property
    def failures(self) -> list[dict[str, str]]:
        return self.expired.failures + self.reclaimed.failures

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "expired": self.expired.to_dict(),
            "reclaimed": self.reclaimed.to_dict(),
            "reconcile": self.reconcile.to_dict(),
        }


@dataclass
class BudgetReport:
    """Categorized budget view separating refundable holds from published use."""

    generated_at: float
    budget_id: str | None
    accounts: list[Account]
    specs: list[BudgetSpec]
    refundable: list[Reservation]
    reclaim_pending: list[Reservation]
    published: list[PublishedConsumption]
    reclaimed: list[ReclamationRecord]
    conflicts: list[ConflictRecord]
    issues: list[str]

    @property
    def total_budget(self) -> int:
        return sum(account.total for account in self.accounts)

    @property
    def available_total(self) -> int:
        return sum(account.available for account in self.accounts)

    @property
    def held_total(self) -> int:
        return sum(account.held for account in self.accounts)

    @property
    def published_amount(self) -> int:
        return sum(record.amount for record in self.published)

    @property
    def refundable_amount(self) -> int:
        return sum(record.amount for record in self.refundable)

    @property
    def pending_reclaim_amount(self) -> int:
        return sum(record.amount for record in self.reclaim_pending)

    @property
    def reclaimed_amount(self) -> int:
        return sum(record.amount for record in self.reclaimed)

    @property
    def balanced(self) -> bool:
        return all(account.balanced for account in self.accounts) and not self.issues

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def render(self) -> str:
        return render_budget_report(self)


def render_budget_report(report: BudgetReport) -> str:
    """Render a human-readable Chinese budget report.

    The sections make the two money outcomes unambiguous: active reserved
    holds are refundable, while published records are already counted in
    public metrics and cannot be returned.  Expiry/reclamation records are
    reported as their own category.
    """

    lines: list[str] = []
    scope = report.budget_id or "全部预算"
    lines.append("安全展示预算报表")
    lines.append(
        "预算范围: " + scope + "    生成时间: " + _format_timestamp(report.generated_at)
    )
    lines.append("")

    lines.append("一、账户勾稽（total = available + held + consumed）")
    if report.accounts:
        for account in report.accounts:
            status = "勾稽一致" if account.balanced else "勾稽不平衡"
            lines.append(
                "  - "
                + account.budget_id
                + ": 总额 "
                + str(account.total)
                + " | 可用 "
                + str(account.available)
                + " | 在途预留 "
                + str(account.held)
                + " | 已发布消费 "
                + str(account.consumed)
                + " | 累计退回 "
                + str(account.refunded)
                + " ["
                + status
                + "]"
            )
    else:
        lines.append("  (无账户记录)")
    lines.append("")

    lines.append(
        "二、可退预留（状态 reserved，尚未计入公开指标；合计 "
        + str(report.refundable_amount)
        + " 单位）"
    )
    if report.refundable:
        for record in report.refundable:
            if record.is_due(report.generated_at):
                expiry = "已到期，等待扫描回收"
            else:
                expiry = "到期时间 " + _format_timestamp(record.expires_at)
            lines.append(
                "  - "
                + record.reservation_id
                + " | 请求 "
                + (record.request_id or "-")
                + " | 指标 "
                + (record.metric_key or "-")
                + " | 金额 "
                + str(record.amount)
                + " | 工作进程 "
                + (record.worker_id or "-")
                + " | "
                + expiry
            )
    else:
        lines.append("  (无可退预留)")
    lines.append("")

    lines.append(
        "三、待回收（状态 expired，过期标记已落盘、退款收敛中；合计 "
        + str(report.pending_reclaim_amount)
        + " 单位）"
    )
    if report.reclaim_pending:
        for record in report.reclaim_pending:
            lines.append(
                "  - "
                + record.reservation_id
                + " | 请求 "
                + (record.request_id or "-")
                + " | 指标 "
                + (record.metric_key or "-")
                + " | 金额 "
                + str(record.amount)
                + " | 过期于 "
                + _format_timestamp(record.expired_at)
            )
    else:
        lines.append("  (无待回收记录)")
    lines.append("")

    lines.append(
        "四、已计入公开指标的消费（状态 settled / budget:pub 记录，不可退；合计 "
        + str(report.published_amount)
        + " 单位）"
    )
    if report.published:
        for record in report.published:
            lines.append(
                "  - "
                + record.settlement_id
                + " | 预留 "
                + record.reservation_id
                + " | 请求 "
                + (record.request_id or "-")
                + " | 指标 "
                + (record.metric_key or "-")
                + " | 金额 "
                + str(record.amount)
                + " | 发布于 "
                + _format_timestamp(record.published_at)
                + " | 公开凭据 "
                + (record.metric_ref or "-")
            )
    else:
        lines.append("  (暂无已发布消费)")
    lines.append("")

    lines.append(
        "五、回收/退回记录（过期回收与主动释放分开留痕；合计 "
        + str(report.reclaimed_amount)
        + " 单位）"
    )
    if report.reclaimed:
        for record in report.reclaimed:
            reason = "过期回收" if record.reason == "ttl_expiry" else "主动释放"
            lines.append(
                "  - "
                + record.refund_id
                + " | 预留 "
                + record.reservation_id
                + " | 指标 "
                + (record.metric_key or "-")
                + " | 金额 "
                + str(record.amount)
                + " | "
                + reason
                + " | 完成于 "
                + _format_timestamp(record.reclaimed_at)
            )
    else:
        lines.append("  (无回收/退回记录)")
    lines.append("")

    lines.append("六、冲突与待人工核对（结算确认晚于回收等异常）")
    if report.conflicts:
        for conflict in report.conflicts:
            lines.append(
                "  - "
                + conflict.conflict_id
                + " | 类型 "
                + conflict.kind
                + " | 预留 "
                + (conflict.reservation_id or "-")
                + " | "
                + conflict.message
            )
    else:
        lines.append("  (无冲突)")
    lines.append("")

    if report.issues:
        lines.append("勾稽/一致性问题：")
        for issue in report.issues:
            lines.append("  ! " + issue)
    else:
        lines.append("勾稽结论：预留、结算与回收账目一致，未发现漂移。")
    lines.append("")
    lines.append(
        "结论：当前仍可退预算 "
        + str(report.refundable_amount + report.pending_reclaim_amount)
        + " 单位（在途预留 "
        + str(report.refundable_amount)
        + " + 待回收 "
        + str(report.pending_reclaim_amount)
        + "）；已算进公开指标 "
        + str(report.published_amount)
        + " 单位；已回收退回 "
        + str(report.reclaimed_amount)
        + " 单位。"
    )
    return NL.join(lines)


class BudgetLedger:
    """Reservation/settlement/reclamation ledger backed by a cache handle.

    The cache object only needs the ordinary mapping-style methods used by
    diskcache.FanoutCache (and diskcache.Cache): get, set, add, delete and
    iteration over keys.  Two FanoutCache handles opened on the same directory
    with the same shard count behave as two local worker processes.
    """

    def __init__(
        self,
        cache: Any,
        budget_id: str = "default",
        total: int | None = None,
        clock: Any = time.time,
        lock_wait: float = 30.0,
        lock_ttl: float = 15.0,
    ) -> None:
        self._cache = cache
        self.default_budget = budget_id
        self._clock = clock
        self._lock_wait = float(lock_wait)
        self._lock_ttl = float(lock_ttl)
        if total is not None:
            self.create_budget(budget_id, total)

    def _now(self) -> float:
        return float(self._clock())

    # ------------------------------------------------------------------ cache
    def _get(self, key: str, default: Any = None) -> Any:
        return self._cache.get(key, default)

    def _set(self, key: str, value: Any) -> Any:
        return self._cache.set(key, value, retry=True)

    def _add(self, key: str, value: Any, expire: float | None = None) -> bool:
        return self._cache.add(key, value, expire=expire, retry=True)

    def _delete(self, key: str) -> Any:
        return self._cache.delete(key, retry=True)

    def _scan(self, prefix: str) -> Iterator[tuple[str, str]]:
        for key in self._cache:
            if isinstance(key, str) and key.startswith(prefix):
                yield key[len(prefix) :], key

    @contextlib.contextmanager
    def _budget_lock(self, budget_id: str) -> Iterator[str]:
        """Cross-handle/cross-process advisory lock for one budget aggregate."""

        key = LOCK_PREFIX + budget_id
        token = (
            str(os.getpid()) + ":" + str(threading.get_ident()) + ":" + uuid.uuid4().hex
        )
        deadline = time.monotonic() + self._lock_wait
        while True:
            acquired = self._add(key, token, expire=self._lock_ttl)
            if acquired:
                try:
                    yield token
                finally:
                    with contextlib.suppress(Exception):
                        if self._get(key) == token:
                            self._delete(key)
                return
            if time.monotonic() >= deadline:
                raise BudgetLockTimeout(
                    "timed out waiting for budget lock " + repr(budget_id)
                )
            time.sleep(0.005)

    # ---------------------------------------------------------------- budget
    def create_budget(
        self,
        budget_id: str | None = None,
        total: int | None = None,
        note: str | None = None,
    ) -> Account:
        """Create a budget pool with total display units (idempotent)."""

        bid = budget_id or self.default_budget
        if total is None:
            raise ValueError("total is required when creating a budget")
        total_units = _validate_total(total)
        now = self._now()
        spec_key = BUDGET_SPEC_PREFIX + bid
        spec = BudgetSpec(budget_id=bid, total=total_units, created_at=now, note=note)
        if self._add(spec_key, spec.to_dict()):
            account = Account(
                budget_id=bid,
                total=total_units,
                available=total_units,
                held=0,
                consumed=0,
                refunded=0,
                version=1,
                updated_at=now,
            )
            self._set(ACCOUNT_PREFIX + bid, account.to_dict())
        return self.get_account(bid)

    def get_account(self, budget_id: str | None = None) -> Account:
        bid = budget_id or self.default_budget
        data = self._get(ACCOUNT_PREFIX + bid)
        if not isinstance(data, dict):
            raise BudgetNotFound(
                "budget " + repr(bid) + " does not exist; call create_budget() first"
            )
        return Account.from_dict(data)

    def _save_account(self, account: Account, now: float) -> None:
        account.updated_at = now
        account.version += 1
        self._set(ACCOUNT_PREFIX + account.budget_id, account.to_dict())

    # ------------------------------------------------------------ reservations
    def get_reservation(self, reservation_id: str) -> Reservation:
        data = self._get(RESERVATION_PREFIX + reservation_id)
        if not isinstance(data, dict):
            raise BudgetNotFound("reservation " + repr(reservation_id) + " not found")
        return Reservation.from_dict(data)

    def get_by_request(self, request_id: str) -> Reservation | None:
        reservation_id = self._get(REQUEST_PREFIX + request_id)
        if not reservation_id:
            return None
        return self.get_reservation(str(reservation_id))

    def list_reservations(
        self, budget_id: str | None = None, state: str | None = None
    ) -> list[Reservation]:
        result: list[Reservation] = []
        for reservation_id, _key in self._scan(RESERVATION_PREFIX):
            record = self.get_reservation(reservation_id)
            if budget_id is not None and record.budget_id != budget_id:
                continue
            if state is not None and record.state != state:
                continue
            result.append(record)
        result.sort(key=lambda record: (record.created_at, record.reservation_id))
        return result

    def _save_reservation(self, record: Reservation) -> None:
        self._set(RESERVATION_PREFIX + record.reservation_id, record.to_dict())

    def _record_conflict(
        self,
        kind: str,
        record: Reservation | None,
        now: float,
        message: str,
        detail: dict[str, Any] | None = None,
    ) -> ConflictRecord:
        conflict = ConflictRecord(
            conflict_id=_new_id("conf"),
            kind=kind,
            at=now,
            message=message,
            reservation_id=record.reservation_id if record is not None else None,
            budget_id=record.budget_id if record is not None else None,
            detail=dict(detail or {}),
        )
        self._set(CONFLICT_PREFIX + conflict.conflict_id, conflict.to_dict())
        return conflict

    def reserve(
        self,
        request_id: str | None = None,
        amount: int = 1,
        *,
        metric_key: str | None = None,
        budget_id: str | None = None,
        ttl_seconds: float | None = None,
        worker_id: str | None = None,
        reservation_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> Reservation:
        """Reserve amount display units for a metric generation request.

        Same request_id redelivery returns the original reservation
        (idempotent).  Concurrent recomputation of the same metric_key
        coalesces onto the single active flight; joining request ids are
        recorded on the reservation.  Raises BudgetExhausted when the pool
        cannot cover the amount.
        """

        current = self._now() if now is None else float(now)
        units = _validate_amount(amount)
        bid = budget_id or self.default_budget
        worker = worker_id or "pid-" + str(os.getpid())
        if request_id is None:
            request_id = _new_id("req")

        self.get_account(bid)

        with self._budget_lock(bid):
            retry_of: str | None = None
            mapped = self._get(REQUEST_PREFIX + request_id)
            if mapped:
                existing = self.get_reservation(str(mapped))
                if existing.state in (
                    ReservationState.RESERVED,
                    ReservationState.SETTLED,
                ):
                    return existing
                retry_of = existing.reservation_id

            if metric_key:
                active_id = self._get(METRIC_PREFIX + metric_key)
                if active_id:
                    active = self.get_reservation(str(active_id))
                    if active.state == ReservationState.RESERVED and not active.is_due(
                        current
                    ):
                        self._set(REQUEST_PREFIX + request_id, active.reservation_id)
                        if (
                            request_id != active.request_id
                            and request_id not in active.coalesced_requests
                        ):
                            active.coalesced_requests.append(request_id)
                            active.updated_at = current
                            active.events.append(
                                _event(
                                    current,
                                    ReservationState.RESERVED,
                                    ReservationState.RESERVED,
                                    worker,
                                    "coalesced_request",
                                    request_id,
                                )
                            )
                            self._save_reservation(active)
                        return active

            account = self.get_account(bid)
            if account.available < units:
                raise BudgetExhausted(
                    "budget "
                    + repr(bid)
                    + " has "
                    + str(account.available)
                    + " available units, cannot reserve "
                    + str(units)
                )

            rid = reservation_id or _new_id("res")
            if self._get(RESERVATION_PREFIX + rid) is not None:
                raise BudgetError("reservation id " + repr(rid) + " already exists")

            expires_at = None if ttl_seconds is None else current + float(ttl_seconds)
            detail = "amount=" + str(units)
            if ttl_seconds is not None:
                detail += " ttl_seconds=" + str(ttl_seconds)
            record = Reservation(
                reservation_id=rid,
                budget_id=bid,
                request_id=request_id,
                metric_key=metric_key,
                amount=units,
                state=ReservationState.RESERVED,
                worker_id=worker,
                created_at=current,
                updated_at=current,
                expires_at=expires_at,
                attempt=2 if retry_of else 1,
                retry_of=retry_of,
                metadata=dict(metadata or {}),
                events=[
                    _event(
                        current,
                        None,
                        ReservationState.RESERVED,
                        worker,
                        "reserve",
                        detail,
                    )
                ],
            )
            self._save_reservation(record)
            self._set(REQUEST_PREFIX + request_id, rid)
            if metric_key:
                self._set(METRIC_PREFIX + metric_key, rid)

            account.available -= units
            account.held += units
            self._save_account(account, current)
            return record

    # -------------------------------------------------------------- settlement
    def _find_published_dict(self, reservation_id: str) -> dict[str, Any] | None:
        for _sid, key in self._scan(PUBLISHED_PREFIX):
            data = self._get(key)
            if isinstance(data, dict) and data.get("reservation_id") == reservation_id:
                return data
        return None

    def settle(
        self,
        reservation_id: str | None = None,
        *,
        request_id: str | None = None,
        settlement_id: str | None = None,
        metric_ref: str | None = None,
        actor: str | None = None,
        metadata: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> PublishedConsumption:
        """Settle a reservation and record published consumption.

        Idempotent: repeating the same settlement (for example after the
        confirmation receipt is lost) returns the original
        PublishedConsumption and never counts the amount twice.  Settling a
        reservation that was already refunded records a conflict and raises
        ReservationStateError.
        """

        current = self._now() if now is None else float(now)
        if reservation_id is None:
            if request_id is None:
                raise ValueError("settle requires reservation_id or request_id")
            reservation_id = self._get(REQUEST_PREFIX + request_id)
            if not reservation_id:
                raise BudgetNotFound(
                    "no reservation mapped for request " + repr(request_id)
                )

        record = self.get_reservation(reservation_id)
        sid = settlement_id or ("STL-" + record.reservation_id)

        with self._budget_lock(record.budget_id):
            fresh = self.get_reservation(reservation_id)
            pub_key = PUBLISHED_PREFIX + sid
            pub_data = self._get(pub_key)

            if fresh.state == ReservationState.SETTLED:
                if not isinstance(pub_data, dict):
                    pub_data = self._find_published_dict(fresh.reservation_id)
                if not isinstance(pub_data, dict):
                    raise BudgetError(
                        "reservation "
                        + reservation_id
                        + " is settled but its published consumption record is missing"
                    )
                return PublishedConsumption.from_dict(pub_data)

            if fresh.state != ReservationState.RESERVED:
                message = (
                    "cannot settle reservation "
                    + reservation_id
                    + " in state "
                    + fresh.state
                    + "; its budget was already returned"
                )
                self._record_conflict(
                    "settle_after_" + fresh.state,
                    fresh,
                    current,
                    message,
                    {"settlement_id": sid},
                )
                raise ReservationStateError(message)

            if isinstance(pub_data, dict):
                published = PublishedConsumption.from_dict(pub_data)
            else:
                published = PublishedConsumption(
                    settlement_id=sid,
                    reservation_id=fresh.reservation_id,
                    budget_id=fresh.budget_id,
                    request_id=fresh.request_id,
                    metric_key=fresh.metric_key,
                    amount=fresh.amount,
                    published_at=current,
                    actor=actor or fresh.worker_id,
                    metric_ref=metric_ref,
                    metadata=dict(metadata or {}),
                )
                self._set(pub_key, published.to_dict())

            fresh.state = ReservationState.SETTLED
            fresh.settled_at = current
            fresh.settlement_id = sid
            fresh.updated_at = current
            if metadata:
                fresh.metadata.update(metadata)
            fresh.events.append(
                _event(
                    current,
                    ReservationState.RESERVED,
                    ReservationState.SETTLED,
                    actor or fresh.worker_id,
                    "settled",
                    metric_ref or sid,
                )
            )
            self._save_reservation(fresh)

            account = self.get_account(fresh.budget_id)
            account.held -= fresh.amount
            account.consumed += fresh.amount
            self._save_account(account, current)
            return published

    # ----------------------------------------------------------------- release
    def release(
        self,
        reservation_id: str,
        *,
        reason: str = "cancelled",
        actor: str | None = None,
        now: float | None = None,
    ) -> Reservation:
        """Voluntarily release an active reservation and refund its units.

        Idempotent for an already RELEASED reservation.  Releasing a SETTLED
        (published) reservation is rejected and conflict-tracked.
        """

        current = self._now() if now is None else float(now)
        record = self.get_reservation(reservation_id)

        with self._budget_lock(record.budget_id):
            fresh = self.get_reservation(reservation_id)
            if fresh.state == ReservationState.RELEASED:
                return fresh
            if fresh.state == ReservationState.SETTLED:
                message = (
                    "cannot release settled reservation "
                    + reservation_id
                    + "; its consumption is already published"
                )
                self._record_conflict(
                    "release_after_settled", fresh, current, message, {"reason": reason}
                )
                raise ReservationStateError(message)
            if fresh.state in (ReservationState.EXPIRED, ReservationState.RECLAIMED):
                return fresh

            refund_id = "RFD-" + fresh.reservation_id
            refund = ReclamationRecord(
                refund_id=refund_id,
                reservation_id=fresh.reservation_id,
                budget_id=fresh.budget_id,
                request_id=fresh.request_id,
                metric_key=fresh.metric_key,
                amount=fresh.amount,
                reason="release",
                reclaimed_at=current,
                actor=actor or fresh.worker_id,
                detail=reason,
            )
            self._set(REFUND_PREFIX + refund_id, refund.to_dict())

            fresh.state = ReservationState.RELEASED
            fresh.released_at = current
            fresh.refund_id = refund_id
            fresh.reason = reason
            fresh.updated_at = current
            fresh.events.append(
                _event(
                    current,
                    ReservationState.RESERVED,
                    ReservationState.RELEASED,
                    actor or fresh.worker_id,
                    "release",
                    reason,
                )
            )
            self._save_reservation(fresh)

            account = self.get_account(fresh.budget_id)
            account.held -= fresh.amount
            account.available += fresh.amount
            account.refunded += fresh.amount
            self._save_account(account, current)
            return fresh

    # ------------------------------------------------------------- recovery
    def mark_expired(
        self, now: float | None = None, budget_id: str | None = None
    ) -> OperationReport:
        """Phase 1: mark due RESERVED records as EXPIRED.

        No money moves in this phase; the marker is the traceable expiry
        state kept separate from published consumption.
        """

        current = self._now() if now is None else float(now)
        report = OperationReport(phase="mark_expired")
        active = self.list_reservations(
            budget_id=budget_id, state=ReservationState.RESERVED
        )
        for record in active:
            if not record.is_due(current):
                report.skipped.append(record.reservation_id)
                continue
            try:
                with self._budget_lock(record.budget_id):
                    fresh = self.get_reservation(record.reservation_id)
                    if fresh.state != ReservationState.RESERVED or not fresh.is_due(
                        current
                    ):
                        report.skipped.append(record.reservation_id)
                        continue
                    fresh.state = ReservationState.EXPIRED
                    fresh.expired_at = current
                    fresh.reason = "ttl_expired"
                    fresh.updated_at = current
                    fresh.events.append(
                        _event(
                            current,
                            ReservationState.RESERVED,
                            ReservationState.EXPIRED,
                            fresh.worker_id,
                            "ttl_expired",
                            "expires_at=" + str(fresh.expires_at),
                        )
                    )
                    self._save_reservation(fresh)
                report.processed.append(record.reservation_id)
            except Exception as exc:  # continue across shard/record failures
                report.failures.append(
                    {
                        "reservation_id": record.reservation_id,
                        "error": type(exc).__name__ + ": " + str(exc),
                    }
                )
        return report

    def reclaim_expired(
        self, now: float | None = None, budget_id: str | None = None
    ) -> OperationReport:
        """Phase 2: refund EXPIRED records and mark them RECLAIMED.

        The refund record id is deterministic (RFD-<reservation_id>) so a
        retried phase never refunds the same reservation twice.
        """

        current = self._now() if now is None else float(now)
        report = OperationReport(phase="reclaim_expired")
        pending = self.list_reservations(
            budget_id=budget_id, state=ReservationState.EXPIRED
        )
        for record in pending:
            try:
                with self._budget_lock(record.budget_id):
                    fresh = self.get_reservation(record.reservation_id)
                    if fresh.state != ReservationState.EXPIRED:
                        report.skipped.append(record.reservation_id)
                        continue

                    refund_id = fresh.refund_id or ("RFD-" + fresh.reservation_id)
                    refund_key = REFUND_PREFIX + refund_id
                    refund_data = self._get(refund_key)
                    if isinstance(refund_data, dict):
                        refund = ReclamationRecord.from_dict(refund_data)
                    else:
                        refund = ReclamationRecord(
                            refund_id=refund_id,
                            reservation_id=fresh.reservation_id,
                            budget_id=fresh.budget_id,
                            request_id=fresh.request_id,
                            metric_key=fresh.metric_key,
                            amount=fresh.amount,
                            reason="ttl_expiry",
                            reclaimed_at=current,
                            actor=fresh.worker_id,
                            detail="ttl sweep reclamation",
                        )
                        self._set(refund_key, refund.to_dict())

                    fresh.state = ReservationState.RECLAIMED
                    fresh.reclaimed_at = current
                    fresh.refund_id = refund_id
                    fresh.reason = "ttl_expiry_reclaimed"
                    fresh.updated_at = current
                    fresh.events.append(
                        _event(
                            current,
                            ReservationState.EXPIRED,
                            ReservationState.RECLAIMED,
                            fresh.worker_id,
                            "reclaim",
                            refund_id,
                        )
                    )
                    self._save_reservation(fresh)

                    account = self.get_account(fresh.budget_id)
                    account.held -= fresh.amount
                    account.available += fresh.amount
                    account.refunded += fresh.amount
                    self._save_account(account, current)

                report.processed.append(fresh.reservation_id)
            except Exception as exc:  # continue across shard/record failures
                report.failures.append(
                    {
                        "reservation_id": record.reservation_id,
                        "error": type(exc).__name__ + ": " + str(exc),
                    }
                )
        return report

    def _load_all(self, prefix: str, cls: type) -> list[Any]:
        loaded: list[Any] = []
        for _suffix, key in self._scan(prefix):
            data = self._get(key)
            if isinstance(data, dict):
                loaded.append(cls.from_dict(data))
        return loaded

    def reconcile(
        self, budget_id: str | None = None, repair: bool = True
    ) -> ReconcileReport:
        """Rebuild account aggregates from the record ledgers.

        Records are the source of truth.  When repair is true (default),
        drifted account documents are overwritten with the recomputed
        counters.  The operation is idempotent and safe to rerun after
        cross-shard partial failures.
        """

        current = self._now()
        reservations = self.list_reservations(budget_id=budget_id)
        published = self._load_all(PUBLISHED_PREFIX, PublishedConsumption)
        refunds = self._load_all(REFUND_PREFIX, ReclamationRecord)
        specs = {
            spec.budget_id: spec
            for spec in self._load_all(BUDGET_SPEC_PREFIX, BudgetSpec)
        }
        accounts = {
            account.budget_id: account
            for account in self._load_all(ACCOUNT_PREFIX, Account)
        }

        budget_ids: set[str] = set()
        budget_ids.update(record.budget_id for record in reservations)
        for record in published:
            if budget_id is None or record.budget_id == budget_id:
                budget_ids.add(record.budget_id)
        for record in refunds:
            if budget_id is None or record.budget_id == budget_id:
                budget_ids.add(record.budget_id)
        for bid in accounts:
            if budget_id is None or bid == budget_id:
                budget_ids.add(bid)
        for bid in specs:
            if budget_id is None or bid == budget_id:
                budget_ids.add(bid)

        items: list[ReconcileItem] = []
        issues: list[str] = []
        for bid in sorted(budget_ids):
            recs = [record for record in reservations if record.budget_id == bid]
            pubs = [record for record in published if record.budget_id == bid]
            refs = [record for record in refunds if record.budget_id == bid]
            item_issues: list[str] = []

            held = sum(
                record.amount
                for record in recs
                if record.state == ReservationState.RESERVED
            )
            consumed_by_records = sum(
                record.amount
                for record in recs
                if record.state == ReservationState.SETTLED
            )
            consumed_published = sum(record.amount for record in pubs)
            refunded = sum(record.amount for record in refs)

            if consumed_by_records != consumed_published:
                item_issues.append(
                    bid
                    + ": settled reservation amount "
                    + str(consumed_by_records)
                    + " does not match published records "
                    + str(consumed_published)
                )
            for pub in pubs:
                linked = next(
                    (
                        record
                        for record in recs
                        if record.reservation_id == pub.reservation_id
                    ),
                    None,
                )
                if linked is None:
                    item_issues.append(
                        bid
                        + ": published record "
                        + pub.settlement_id
                        + " references missing reservation "
                        + pub.reservation_id
                    )
                elif linked.state != ReservationState.SETTLED:
                    item_issues.append(
                        bid
                        + ": published record "
                        + pub.settlement_id
                        + " points at reservation "
                        + linked.reservation_id
                        + " in state "
                        + linked.state
                    )

            total = (
                specs[bid].total
                if bid in specs
                else accounts[bid].total if bid in accounts else None
            )
            before = accounts[bid].to_dict() if bid in accounts else None
            if total is None:
                item_issues.append(
                    bid + ": neither budget spec nor account exists; cannot rebuild"
                )
                items.append(
                    ReconcileItem(bid, before, before or {}, False, False, item_issues)
                )
                issues.extend(item_issues)
                continue

            available = total - held - consumed_published
            if available < 0:
                item_issues.append(
                    bid
                    + ": recomputed available "
                    + str(available)
                    + " is negative (over-commit)"
                )

            after = Account(
                budget_id=bid,
                total=total,
                available=available,
                held=held,
                consumed=consumed_published,
                refunded=refunded,
                version=accounts[bid].version + 1 if bid in accounts else 1,
                updated_at=current,
            )
            drift = before is None or any(
                getattr(accounts[bid], name) != getattr(after, name)
                for name in ("total", "available", "held", "consumed", "refunded")
            )
            repaired = False
            if drift and repair:
                with self._budget_lock(bid):
                    self._set(ACCOUNT_PREFIX + bid, after.to_dict())
                repaired = True
            elif drift:
                item_issues.append(
                    bid
                    + ": account aggregate drift; recomputed available="
                    + str(available)
                    + " held="
                    + str(held)
                    + " consumed="
                    + str(consumed_published)
                    + " refunded="
                    + str(refunded)
                )

            items.append(
                ReconcileItem(
                    budget_id=bid,
                    before=before,
                    after=after.to_dict(),
                    repaired=repaired,
                    drift=drift,
                    issues=item_issues,
                )
            )
            issues.extend(item_issues)

        return ReconcileReport(items=items, issues=issues)

    def recover(
        self, now: float | None = None, budget_id: str | None = None
    ) -> RecoveryReport:
        """Run the full resumable convergence pipeline.

        Marks due reservations expired, reclaims the expired ones, then
        reconciles and repairs account aggregates.  Per-record shard failures
        are captured in the returned report so a caller can rerun recover and
        continue convergence.
        """

        current = self._now() if now is None else float(now)
        expired = self.mark_expired(current, budget_id)
        reclaimed = self.reclaim_expired(current, budget_id)
        reconcile_report = self.reconcile(budget_id=budget_id, repair=True)
        return RecoveryReport(
            expired=expired,
            reclaimed=reclaimed,
            reconcile=reconcile_report,
        )

    # ----------------------------------------------------------------- report
    def report(
        self, budget_id: str | None = None, now: float | None = None
    ) -> BudgetReport:
        """Build the categorized budget report from all durable records."""

        current = self._now() if now is None else float(now)

        specs: list[BudgetSpec] = []
        for _bid, key in self._scan(BUDGET_SPEC_PREFIX):
            data = self._get(key)
            if isinstance(data, dict):
                spec = BudgetSpec.from_dict(data)
                if budget_id is None or spec.budget_id == budget_id:
                    specs.append(spec)
        specs.sort(key=lambda spec: spec.budget_id)

        accounts: list[Account] = []
        for _bid, key in self._scan(ACCOUNT_PREFIX):
            data = self._get(key)
            if isinstance(data, dict):
                account = Account.from_dict(data)
                if budget_id is None or account.budget_id == budget_id:
                    accounts.append(account)
        accounts.sort(key=lambda account: account.budget_id)

        reservations = self.list_reservations(budget_id=budget_id)
        published = [
            record
            for record in self._load_all(PUBLISHED_PREFIX, PublishedConsumption)
            if budget_id is None or record.budget_id == budget_id
        ]
        published.sort(key=lambda record: (record.published_at, record.settlement_id))

        reclaimed = [
            record
            for record in self._load_all(REFUND_PREFIX, ReclamationRecord)
            if budget_id is None or record.budget_id == budget_id
        ]
        reclaimed.sort(key=lambda record: (record.reclaimed_at, record.refund_id))

        conflicts = [
            record
            for record in self._load_all(CONFLICT_PREFIX, ConflictRecord)
            if budget_id is None or record.budget_id == budget_id
        ]
        conflicts.sort(key=lambda record: (record.at, record.conflict_id))

        reconcile_report = self.reconcile(budget_id=budget_id, repair=False)
        issues = list(reconcile_report.issues)

        refundable = [
            record
            for record in reservations
            if record.state == ReservationState.RESERVED
        ]
        refundable.sort(key=lambda record: (record.created_at, record.reservation_id))
        reclaim_pending = [
            record
            for record in reservations
            if record.state == ReservationState.EXPIRED
        ]
        reclaim_pending.sort(
            key=lambda record: (record.expired_at or 0.0, record.reservation_id)
        )

        return BudgetReport(
            generated_at=current,
            budget_id=budget_id,
            accounts=accounts,
            specs=specs,
            refundable=refundable,
            reclaim_pending=reclaim_pending,
            published=published,
            reclaimed=reclaimed,
            conflicts=conflicts,
            issues=issues,
        )

    def report_text(
        self, budget_id: str | None = None, now: float | None = None
    ) -> str:
        """Return the human-readable Chinese budget report text."""

        return self.report(budget_id=budget_id, now=now).render()
