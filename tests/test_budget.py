"""Test diskcache.budget."""

import shutil
import threading
import time

import pytest

import diskcache as dc

from diskcache.budget import BudgetLedger, InsufficientBudget, Receipt


@pytest.fixture
def cache():
    with dc.Cache() as cache:
        yield cache
    shutil.rmtree(cache.directory, ignore_errors=True)


@pytest.fixture
def ledger(cache):
    return BudgetLedger(cache)


def test_set_limit_and_inspect(ledger):
    ledger.set_limit('alice', 10, rule_version='v1')
    assert ledger.limit('alice') == (10, 'v1')
    assert ledger.balance('alice') == 10
    assert ledger.limit('bob') is None
    assert ledger.limit('bob', default=(0, 'none')) == (0, 'none')
    assert ledger.balance('bob') is None
    assert ledger.balance('bob', default=0) == 0


def test_consume_returns_receipt(ledger):
    ledger.set_limit('alice', 10, rule_version='v1')
    receipt = ledger.consume('alice', 4, operation_id='op-1')
    assert isinstance(receipt, Receipt)
    assert receipt.operation_id == 'op-1'
    assert receipt.identity == 'alice'
    assert receipt.amount == 4
    assert receipt.remaining == 6
    assert receipt.rule_version == 'v1'
    assert receipt.created <= time.time()
    assert receipt.expire_time is None
    assert ledger.balance('alice') == 6
    assert ledger.receipt('op-1') == receipt
    assert ledger.receipt('op-missing') is None
    assert ledger.receipt('op-missing', default='none') == 'none'


def test_consume_replay_same_operation(ledger):
    ledger.set_limit('alice', 10, rule_version='v1')
    first = ledger.consume('alice', 4, operation_id='op-1')
    second = ledger.consume('alice', 4, operation_id='op-1')
    assert first == second
    assert ledger.balance('alice') == 6


def test_consume_over_budget_no_partial_write(ledger):
    ledger.set_limit('alice', 5, rule_version='v1')
    with pytest.raises(InsufficientBudget) as exc_info:
        ledger.consume('alice', 6, operation_id='op-1')
    exc = exc_info.value
    assert exc.identity == 'alice'
    assert exc.amount == 6
    assert exc.remaining == 5
    assert exc.rule_version == 'v1'
    assert 'insufficient budget' in str(exc)
    assert ledger.balance('alice') == 5
    assert ledger.receipt('op-1') is None


def test_consume_without_grant(ledger):
    with pytest.raises(InsufficientBudget) as exc_info:
        ledger.consume('alice', 1, operation_id='op-1')
    exc = exc_info.value
    assert exc.remaining is None
    assert 'no budget granted' in str(exc)
    assert ledger.receipt('op-1') is None


def test_consume_invalid_amount(ledger):
    ledger.set_limit('alice', 5, rule_version='v1')
    with pytest.raises(ValueError):
        ledger.consume('alice', 0, operation_id='op-1')
    with pytest.raises(ValueError):
        ledger.consume('alice', -1, operation_id='op-2')
    assert ledger.balance('alice') == 5


def test_concurrent_deductions(ledger):
    ledger.set_limit('alice', 3, rule_version='v1')
    receipts = []
    errors = []

    def worker(num):
        try:
            receipt = ledger.consume('alice', 1, operation_id='op-%d' % num)
        except InsufficientBudget:
            errors.append(num)
        else:
            receipts.append(receipt)

    threads = [
        threading.Thread(target=worker, args=(num,)) for num in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(receipts) == 3
    assert len(errors) == 5
    assert ledger.balance('alice') == 0


def test_concurrent_single_unit(ledger):
    ledger.set_limit('alice', 1, rule_version='v1')
    receipts = []

    def worker(num):
        try:
            receipt = ledger.consume('alice', 1, operation_id='op-%d' % num)
            receipts.append(receipt)
        except InsufficientBudget:
            pass

    threads = [
        threading.Thread(target=worker, args=(num,)) for num in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(receipts) == 1
    assert ledger.balance('alice') == 0


def test_rule_version_snapshot(ledger):
    ledger.set_limit('alice', 10, rule_version='v1')
    first = ledger.consume('alice', 4, operation_id='op-1')
    assert first.rule_version == 'v1'

    ledger.set_limit('alice', 10, rule_version='v2')
    replay = ledger.consume('alice', 4, operation_id='op-1')
    assert replay == first
    assert replay.rule_version == 'v1'
    assert ledger.balance('alice') == 10

    second = ledger.consume('alice', 4, operation_id='op-2')
    assert second.rule_version == 'v2'
    assert ledger.balance('alice') == 6


def test_receipt_inherits_budget_expiry(ledger):
    ledger.set_limit('alice', 10, rule_version='v1', expire=60)
    before = time.time()
    receipt = ledger.consume('alice', 1, operation_id='op-1')
    assert receipt.expire_time is not None
    assert before < receipt.expire_time <= time.time() + 60


def test_receipt_explicit_expiry(ledger):
    ledger.set_limit('alice', 10, rule_version='v1')
    before = time.time()
    receipt = ledger.consume('alice', 1, operation_id='op-1', expire=30)
    assert before + 30 <= receipt.expire_time <= time.time() + 30


def test_budget_expires(ledger):
    ledger.set_limit('alice', 5, rule_version='v1', expire=0.1)
    assert ledger.consume('alice', 1, operation_id='op-1').remaining == 4
    time.sleep(0.5)
    assert ledger.balance('alice') is None
    assert ledger.limit('alice') is None
    with pytest.raises(InsufficientBudget):
        ledger.consume('alice', 1, operation_id='op-2')


def test_restart_recovery(tmp_path):
    directory = str(tmp_path / 'cache')
    with dc.Cache(directory) as cache:
        ledger = BudgetLedger(cache)
        ledger.set_limit('alice', 5, rule_version='v1', expire=600)
        receipt = ledger.consume('alice', 2, operation_id='op-1')

    with dc.Cache(directory) as cache:
        ledger = BudgetLedger(cache)
        assert ledger.balance('alice') == 3
        assert ledger.limit('alice') == (5, 'v1')
        recovered = ledger.receipt('op-1')
        assert recovered == receipt
        assert recovered.expire_time is not None
        assert recovered.expire_time > time.time()
        replay = ledger.consume('alice', 2, operation_id='op-1')
        assert replay == recovered
        assert ledger.balance('alice') == 3


def test_fanout_cache(tmp_path):
    with dc.FanoutCache(str(tmp_path / 'fanout'), shards=4) as cache:
        ledger = BudgetLedger(cache)
        ledger.set_limit('alice', 2, rule_version='v1')
        receipt = ledger.consume('alice', 1, operation_id='op-1')
        assert ledger.consume('alice', 1, operation_id='op-1') == receipt
        assert ledger.balance('alice') == 1
        with pytest.raises(InsufficientBudget):
            ledger.consume('alice', 2, operation_id='op-2')
        assert ledger.balance('alice') == 1
