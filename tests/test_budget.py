"""Tests for the FanoutCache-backed display-budget reservation ledger.

The scenarios map directly to the task contract:

* two local FanoutCache handles on one directory emulate two workers;
* same-request redelivery is idempotent across handles and threads;
* settlement confirmation loss is retried without double counting;
* worker process exit leaves the reservation durable and TTL reclamation
  converges through a fresh handle (real subprocess);
* same-key concurrent recompute coalesces to one hold;
* expired state and published consumption live in separate ledgers;
* cross-shard write failures are captured and a rerun converges;
* the report separates refundable reservations from published metrics.
"""

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import diskcache as dc
from diskcache.budget import (
    ACCOUNT_PREFIX,
    CONFLICT_PREFIX,
    PUBLISHED_PREFIX,
    REFUND_PREFIX,
    REQUEST_PREFIX,
    RESERVATION_PREFIX,
    BudgetExhausted,
    BudgetLedger,
    ReservationState,
    ReservationStateError,
)

REPO_ROOT = Path(dc.__file__).resolve().parent.parent

CHILD_WORKER_SCRIPT = """
import os
import sys
from diskcache import FanoutCache
from diskcache.budget import BudgetLedger

directory = sys.argv[1]
cache = FanoutCache(directory, shards=4, timeout=30)
ledger = BudgetLedger(cache, budget_id="b-exit")
ledger.create_budget("b-exit", total=100)
reservation = ledger.reserve(
    request_id="req-worker-exit",
    metric_key="safety.metric.worker_exit",
    amount=7,
    ttl_seconds=30,
    worker_id="worker-exit-01",
)
print("RID=" + reservation.reservation_id, flush=True)
os._exit(0)
"""


class MutableClock:
    """Deterministic clock so TTL expiry tests are fast and exact."""

    def __init__(self, value=1_700_000_000.0):
        self.value = float(value)

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += float(seconds)
        return self.value


class FaultRule:
    """One injected failure matching an operation/key prefix/shard."""

    def __init__(
        self,
        op,
        key_prefix=None,
        shard=None,
        times=1,
        mode="before",
        exc=None,
    ):
        self.op = op
        self.key_prefix = key_prefix
        self.shard = shard
        self.times = times
        self.mode = mode
        self.exc = exc or OSError("injected cache failure")
        self.calls = 0

    def matches(self, op, key, underlying):
        if op != self.op:
            return False
        if self.key_prefix is not None and not key.startswith(self.key_prefix):
            return False
        if self.shard is not None:
            index = underlying._hash(key) % underlying._count
            if index != self.shard:
                return False
        return True

    def consume(self):
        self.calls += 1
        return self.calls <= self.times


class FlakyCache:
    """Transparent FanoutCache wrapper that injects targeted failures."""

    def __init__(self, cache, rules):
        self._cache = cache
        self._rules = rules

    def _fail(self, op, key, when):
        for rule in self._rules:
            if rule.mode != when:
                continue
            if rule.matches(op, key, self._cache) and rule.consume():
                raise rule.exc

    def get(self, key, default=None, **kwargs):
        self._fail("get", key, "before")
        return self._cache.get(key, default, **kwargs)

    def set(self, key, value, **kwargs):
        self._fail("set", key, "before")
        result = self._cache.set(key, value, **kwargs)
        self._fail("set", key, "after")
        return result

    def add(self, key, value, **kwargs):
        self._fail("add", key, "before")
        return self._cache.add(key, value, **kwargs)

    def delete(self, key, **kwargs):
        self._fail("delete", key, "before")
        return self._cache.delete(key, **kwargs)

    def __iter__(self):
        return iter(self._cache)

    def __getattr__(self, name):
        return getattr(self._cache, name)


def count_keys(cache, prefix):
    return sum(1 for key in cache if isinstance(key, str) and key.startswith(prefix))


@pytest.fixture
def clock():
    return MutableClock()


@pytest.fixture
def pair(tmp_path, clock):
    """Two FanoutCache handles on one directory (two local workers)."""

    directory = tmp_path / "fanout-budget"
    cache_a = dc.FanoutCache(str(directory), shards=4, timeout=30)
    cache_b = dc.FanoutCache(str(directory), shards=4, timeout=30)
    ledger_a = BudgetLedger(cache_a, budget_id="b-main", clock=clock)
    ledger_b = BudgetLedger(cache_b, budget_id="b-main", clock=clock)
    ledger_a.create_budget("b-main", total=100)
    yield SimpleNamespace(
        dir=directory,
        cache_a=cache_a,
        cache_b=cache_b,
        ledger_a=ledger_a,
        ledger_b=ledger_b,
        clock=clock,
    )
    cache_a.close()
    cache_b.close()


def test_existing_fanout_read_write_interface_is_preserved(pair):
    pair.cache_a.set("plain-key", {"answer": 42})
    assert pair.cache_b.get("plain-key") == {"answer": 42}
    assert pair.cache_a.incr("plain-counter", 2) == 2
    assert pair.cache_b.incr("plain-counter", 3) == 5
    assert pair.cache_a.add("plain-add", "v") is True
    assert pair.cache_b.add("plain-add", "v") is False
    assert pair.cache_b.delete("plain-key") is True
    assert pair.cache_a.get("plain-key") is None
    pair.cache_a.check()
    pair.cache_b.check()


def test_reserve_settle_report_categories(pair):
    reservation = pair.ledger_a.reserve(
        request_id="req-1",
        amount=10,
        metric_key="safety.metric.demo",
        ttl_seconds=60,
        worker_id="worker-a",
    )
    assert reservation.state == ReservationState.RESERVED

    account = pair.ledger_b.get_account()
    assert (account.total, account.available, account.held, account.consumed) == (
        100,
        90,
        10,
        0,
    )

    report = pair.ledger_b.report()
    assert [item.reservation_id for item in report.refundable] == [
        reservation.reservation_id
    ]
    assert report.published == []
    assert report.refundable_amount == 10
    text = report.render()
    assert "可退预留" in text
    assert reservation.reservation_id in text
    assert "尚未计入公开指标" in text

    receipt = pair.ledger_b.settle(
        reservation.reservation_id,
        settlement_id="stl-1",
        metric_ref="safety-metric://demo/2026-12-05",
    )
    assert receipt.settlement_id == "stl-1"
    assert receipt.amount == 10

    account = pair.ledger_a.get_account()
    assert (account.available, account.held, account.consumed) == (90, 0, 10)

    report = pair.ledger_a.report()
    assert report.refundable == []
    assert len(report.published) == 1
    assert report.published[0].reservation_id == reservation.reservation_id
    assert report.published_amount == 10
    assert report.balanced
    text = report.render()
    assert "已计入公开指标的消费" in text
    assert "stl-1" in text
    assert "不可退" in text
    assert reservation.reservation_id in text


def test_same_request_redelivery_with_two_handles(pair):
    first = pair.ledger_a.reserve(
        request_id="req-redeliver",
        amount=7,
        metric_key="safety.metric.redeliver",
    )
    second = pair.ledger_b.reserve(
        request_id="req-redeliver",
        amount=7,
        metric_key="safety.metric.redeliver",
    )
    third = pair.ledger_a.reserve(request_id="req-redeliver", amount=7)

    assert second.reservation_id == first.reservation_id
    assert third.reservation_id == first.reservation_id
    assert count_keys(pair.cache_a, RESERVATION_PREFIX) == 1
    assert count_keys(pair.cache_b, REQUEST_PREFIX) == 1

    account = pair.ledger_b.get_account()
    assert account.held == 7
    assert account.available == 93

    receipt = pair.ledger_b.settle(request_id="req-redeliver")
    assert receipt.reservation_id == first.reservation_id
    assert count_keys(pair.cache_a, PUBLISHED_PREFIX) == 1
    assert pair.ledger_a.get_account().consumed == 7


def test_concurrent_same_request_redelivery_threads(pair):
    barrier = threading.Barrier(8)
    reservation_ids = []
    errors = []

    def worker(index):
        try:
            barrier.wait()
            ledger = pair.ledger_a if index % 2 == 0 else pair.ledger_b
            reservation = ledger.reserve(
                request_id="req-concurrent-redeliver",
                amount=3,
                metric_key="safety.metric.concurrent-redeliver",
            )
            reservation_ids.append(reservation.reservation_id)
        except BaseException as exc:  # reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == []
    assert len(set(reservation_ids)) == 1
    assert count_keys(pair.cache_a, RESERVATION_PREFIX) == 1
    assert pair.ledger_b.get_account().held == 3
    assert pair.ledger_a.get_account().available == 97


def test_same_metric_key_concurrent_recompute_coalesces(pair):
    workers = 12
    barrier = threading.Barrier(workers)
    results = []
    errors = []

    def worker(index):
        try:
            barrier.wait()
            ledger = pair.ledger_a if index % 2 == 0 else pair.ledger_b
            reservation = ledger.reserve(
                request_id="req-recompute-" + str(index),
                amount=2,
                metric_key="safety.metric.hot-key",
                worker_id="worker-" + str(index),
            )
            results.append(reservation)
        except BaseException as exc:  # reported below
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(index,)) for index in range(workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == []
    reservation_ids = {item.reservation_id for item in results}
    assert len(reservation_ids) == 1
    winner = results[0]

    hot = [
        record
        for record in pair.ledger_a.list_reservations()
        if record.metric_key == "safety.metric.hot-key"
    ]
    assert len(hot) == 1
    assert hot[0].amount == 2
    assert len(hot[0].coalesced_requests) == workers - 1
    assert pair.ledger_b.get_account().held == 2

    receipt = pair.ledger_b.settle(winner.reservation_id, settlement_id="stl-hot")
    assert receipt.amount == 2
    assert pair.ledger_a.report().published_amount == 2

    # A later recompute cycle after publication creates a fresh flight.
    second_cycle = pair.ledger_a.reserve(
        request_id="req-recompute-cycle-2",
        amount=2,
        metric_key="safety.metric.hot-key",
    )
    assert second_cycle.reservation_id != winner.reservation_id
    pair.ledger_b.settle(second_cycle.reservation_id)
    assert pair.ledger_a.get_account().consumed == 4
    assert count_keys(pair.cache_a, PUBLISHED_PREFIX) == 2


def test_settlement_confirmation_loss_with_two_handles(pair):
    reservation = pair.ledger_a.reserve(
        request_id="req-confirm-loss",
        amount=5,
        metric_key="safety.metric.confirm",
    )

    # The settlement commit lands but the confirmation/response is lost: the
    # account write is the last durable step; make its return path raise once
    # after the underlying write succeeded.
    flaky = FlakyCache(
        pair.cache_a,
        [
            FaultRule(
                op="set",
                key_prefix=ACCOUNT_PREFIX,
                times=1,
                mode="after",
                exc=ConnectionResetError("settlement confirmation lost"),
            )
        ],
    )
    lossy_ledger = BudgetLedger(flaky, budget_id="b-main", clock=pair.clock)
    with pytest.raises(ConnectionResetError):
        lossy_ledger.settle(
            reservation.reservation_id,
            settlement_id="stl-confirm-loss",
        )

    # Retry through the second healthy handle with the same settlement id.
    receipt = pair.ledger_b.settle(
        reservation.reservation_id,
        settlement_id="stl-confirm-loss",
    )
    assert receipt.settlement_id == "stl-confirm-loss"
    replay = pair.ledger_a.settle(
        reservation.reservation_id,
        settlement_id="stl-confirm-loss",
    )
    assert replay == receipt

    assert count_keys(pair.cache_b, PUBLISHED_PREFIX) == 1
    account = pair.ledger_b.get_account()
    assert account.consumed == 5
    assert account.held == 0
    report = pair.ledger_a.report()
    assert report.published_amount == 5
    assert report.balanced


def test_worker_process_exit_reservation_survives_and_reclaims(tmp_path):
    directory = tmp_path / "exit-fanout"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    process = subprocess.run(
        [sys.executable, "-c", CHILD_WORKER_SCRIPT, str(directory)],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
        env=env,
    )
    assert process.returncode == 0, process.stderr
    assert "RID=res-" in process.stdout, process.stdout + process.stderr
    rid = process.stdout.split("RID=", 1)[1].strip().splitlines()[0].strip()
    assert rid.startswith("res-")

    # A fresh handle (the restarted worker / sweeper) sees the durable hold.
    cache = dc.FanoutCache(str(directory), shards=4, timeout=30)
    try:
        ledger = BudgetLedger(cache, budget_id="b-exit")
        surviving = ledger.get_reservation(rid)
        assert surviving.state == ReservationState.RESERVED
        assert surviving.amount == 7
        assert surviving.worker_id == "worker-exit-01"
        assert ledger.get_account().held == 7

        # Time advances well past the 30s TTL; recovery converges.
        recovery = ledger.recover(now=time.time() + 120)
        assert recovery.ok, recovery.to_dict()
        reclaimed = ledger.get_reservation(rid)
        assert reclaimed.state == ReservationState.RECLAIMED
        assert reclaimed.refund_id == "RFD-" + rid

        account = ledger.get_account()
        assert (
            account.total,
            account.available,
            account.held,
            account.consumed,
            account.refunded,
        ) == (100, 100, 0, 0, 7)

        report = ledger.report()
        assert report.published == []
        assert {item.reservation_id for item in report.reclaimed} == {rid}
        assert report.reclaimed[0].reason == "ttl_expiry"
        text = report.render()
        assert rid in text
        assert "过期回收" in text
        assert "已计入公开指标" in text
        assert report.balanced
    finally:
        cache.close()


def test_expired_state_is_separated_from_published_consumption(pair):
    clock = pair.clock
    pair.ledger_a.reserve(
        request_id="req-expired",
        amount=5,
        metric_key="safety.metric.expired",
        ttl_seconds=10,
        reservation_id="res-expired-1",
    )
    pair.ledger_a.reserve(
        request_id="req-published",
        amount=8,
        metric_key="safety.metric.published",
        ttl_seconds=10,
        reservation_id="res-published-1",
    )
    pair.ledger_a.reserve(
        request_id="req-active",
        amount=3,
        metric_key="safety.metric.active",
        ttl_seconds=1000,
        reservation_id="res-active-1",
    )
    pair.ledger_b.settle("res-published-1", settlement_id="stl-published-1")

    clock.advance(100)
    recovery = pair.ledger_b.recover(now=clock())
    assert recovery.ok, recovery.to_dict()

    assert pair.ledger_a.get_reservation("res-expired-1").state == (
        ReservationState.RECLAIMED
    )
    assert pair.ledger_a.get_reservation("res-published-1").state == (
        ReservationState.SETTLED
    )
    assert pair.ledger_a.get_reservation("res-active-1").state == (
        ReservationState.RESERVED
    )

    account = pair.ledger_b.get_account()
    assert (
        account.total,
        account.available,
        account.held,
        account.consumed,
        account.refunded,
    ) == (100, 89, 3, 8, 5)

    report = pair.ledger_a.report(now=clock())
    assert {item.reservation_id for item in report.refundable} == {"res-active-1"}
    assert {item.reservation_id for item in report.reclaim_pending} == set()
    assert {item.reservation_id for item in report.published} == {"res-published-1"}
    assert {item.reservation_id for item in report.reclaimed} == {"res-expired-1"}
    assert report.refundable_amount == 3
    assert report.published_amount == 8
    assert report.reclaimed_amount == 5
    assert report.balanced

    text = report.render()
    assert "res-expired-1" in text and "过期回收" in text
    assert "res-published-1" in text and "已计入公开指标的消费" in text
    assert "res-active-1" in text and "可退预留" in text


def test_release_refund_idempotent_and_late_settle_conflict(pair):
    pair.ledger_a.reserve(
        request_id="req-release",
        amount=4,
        reservation_id="res-release-1",
    )
    released = pair.ledger_b.release("res-release-1", reason="generation_aborted")
    assert released.state == ReservationState.RELEASED

    account = pair.ledger_a.get_account()
    assert (account.available, account.held, account.refunded) == (100, 0, 4)

    # Repeated release is a no-op replay and must not refund twice.
    again = pair.ledger_b.release("res-release-1")
    assert again.state == ReservationState.RELEASED
    assert count_keys(pair.cache_a, REFUND_PREFIX) == 1
    assert pair.ledger_a.get_account().refunded == 4

    # A late settlement after refund is rejected and conflict-tracked.
    with pytest.raises(ReservationStateError):
        pair.ledger_a.settle("res-release-1")
    assert count_keys(pair.cache_b, CONFLICT_PREFIX) == 1
    report = pair.ledger_b.report()
    assert len(report.conflicts) == 1
    assert report.conflicts[0].kind == "settle_after_released"

    # Redelivery of the same request after its prior hold was refunded starts
    # a fresh attempt linked to the old reservation.
    retry = pair.ledger_a.reserve(request_id="req-release", amount=4)
    assert retry.reservation_id != "res-release-1"
    assert retry.retry_of == "res-release-1"
    assert retry.state == ReservationState.RESERVED


def test_cross_shard_failure_during_sweep_continues_and_converges(pair):
    clock = pair.clock
    amounts = [2, 3, 4, 5, 6, 7]
    rids = []
    shard_by_rid = {}
    for index, amount in enumerate(amounts):
        rid = "res-shard-" + str(index)
        pair.ledger_a.reserve(
            request_id="req-shard-" + str(index),
            amount=amount,
            metric_key="safety.metric.shard." + str(index),
            ttl_seconds=10,
            reservation_id=rid,
        )
        shard_by_rid[rid] = (
            pair.cache_a._hash(RESERVATION_PREFIX + rid) % pair.cache_a._count
        )
        rids.append(rid)

    assert len(set(shard_by_rid.values())) >= 2
    target_shard = sorted(shard_by_rid.values())[0]

    flaky = FlakyCache(
        pair.cache_b,
        [
            FaultRule(
                op="set",
                key_prefix=RESERVATION_PREFIX,
                shard=target_shard,
                times=1,
                mode="before",
                exc=OSError("simulated shard write failure"),
            )
        ],
    )
    recovering = BudgetLedger(flaky, budget_id="b-main", clock=clock)

    clock.advance(1000)
    first = recovering.recover(now=clock())
    assert not first.ok
    assert first.failures
    states_after_first = {rid: pair.ledger_a.get_reservation(rid).state for rid in rids}
    assert any(
        state != ReservationState.RECLAIMED for state in states_after_first.values()
    )

    second = recovering.recover(now=clock())
    assert second.ok, second.to_dict()

    final_states = {rid: pair.ledger_b.get_reservation(rid).state for rid in rids}
    assert all(state == ReservationState.RECLAIMED for state in final_states.values())

    account = pair.ledger_b.get_account()
    assert (account.held, account.consumed, account.refunded, account.available) == (
        0,
        0,
        sum(amounts),
        100,
    )
    assert count_keys(pair.cache_a, REFUND_PREFIX) == len(amounts)

    report = pair.ledger_a.report()
    assert report.balanced
    assert report.reclaimed_amount == sum(amounts)
    pair.cache_a.check()
    pair.cache_b.check()


def test_failed_reserve_write_is_repaired_by_reconcile(pair):
    flaky = FlakyCache(
        pair.cache_a,
        [
            FaultRule(
                op="set",
                key_prefix=ACCOUNT_PREFIX,
                times=1,
                mode="before",
                exc=OSError("account shard unavailable"),
            )
        ],
    )
    lossy = BudgetLedger(flaky, budget_id="b-main", clock=pair.clock)

    with pytest.raises(OSError):
        lossy.reserve(
            request_id="req-partial",
            amount=9,
            metric_key="safety.metric.partial",
            ttl_seconds=10,
            reservation_id="res-partial-1",
        )

    # The reservation record and maps are durable; the aggregate update failed.
    record = pair.ledger_b.get_reservation("res-partial-1")
    assert record.state == ReservationState.RESERVED
    assert record.amount == 9
    assert pair.ledger_b.get_account().held == 0

    reconcile = pair.ledger_b.reconcile(repair=True)
    assert reconcile.ok, reconcile.to_dict()
    account = pair.ledger_b.get_account()
    assert (account.held, account.available) == (9, 91)

    report = pair.ledger_a.report()
    assert report.refundable_amount == 9
    assert report.balanced

    pair.clock.advance(1000)
    recovery = pair.ledger_b.recover(now=pair.clock())
    assert recovery.ok, recovery.to_dict()
    account = pair.ledger_b.get_account()
    assert (account.held, account.available, account.refunded) == (0, 100, 9)
    assert pair.ledger_b.get_reservation("res-partial-1").state == (
        ReservationState.RECLAIMED
    )


def test_budget_exhausted_does_not_create_hold(pair):
    pair.ledger_a.create_budget("b-tiny", total=5)
    pair.ledger_a.reserve(request_id="req-tiny-1", amount=5, budget_id="b-tiny")
    with pytest.raises(BudgetExhausted):
        pair.ledger_b.reserve(request_id="req-tiny-2", amount=1, budget_id="b-tiny")
    account = pair.ledger_b.get_account("b-tiny")
    assert (account.available, account.held) == (0, 5)
    assert pair.ledger_b.get_by_request("req-tiny-2") is None


def test_report_dict_contract_and_plain_cache(tmp_path):
    cache = dc.Cache(str(tmp_path / "single-cache"), timeout=30)
    try:
        ledger = BudgetLedger(cache, budget_id="single", total=10)
        report = ledger.report()
        assert report.balanced
        data = report.to_dict()
        assert {
            "accounts",
            "refundable",
            "reclaim_pending",
            "published",
            "reclaimed",
            "conflicts",
            "issues",
        } <= set(data)
        text = report.render()
        assert "安全展示预算报表" in text
        assert "可退预算" in text

        reservation = ledger.reserve("req-single", amount=2)
        ledger.settle(reservation.reservation_id, settlement_id="stl-single")
        report = ledger.report()
        assert report.published_amount == 2
        assert report.refundable_amount == 0
        assert report.balanced
    finally:
        cache.close()


def test_reconcile_is_idempotent(pair):
    pair.ledger_a.reserve(request_id="req-idem", amount=4, ttl_seconds=10)
    first = pair.ledger_b.reconcile(repair=True)
    second = pair.ledger_b.reconcile(repair=True)
    assert first.ok and second.ok
    assert second.repaired_count == 0
    assert pair.ledger_a.report().balanced
