"""Budget Ledger Recipe

Short-term budget accounting for a shared compute pool on top of a
:class:`diskcache.Cache` (or :class:`diskcache.FanoutCache`). No external
storage is required: limits, balances, idempotency records, and receipts
all live in the same cache directory and survive process restarts.

An auditor grants each identity a boundary with
:meth:`BudgetLedger.set_limit`. Consumers then charge operations with
:meth:`BudgetLedger.consume`. The budget check and the charge are decided
in a single storage transaction so an over-budget operation commits no
partial writes. Retries of one business operation reuse its
``operation_id`` and are never recorded twice.

Expiry points are stored as absolute timestamps by the cache, so they
remain unambiguous across restarts. Receipts inherit the expiry of the
budget window unless an explicit ``expire`` is given.

>>> import diskcache
>>> cache = diskcache.Cache()
>>> ledger = diskcache.BudgetLedger(cache)
>>> ledger.set_limit('alice', 10, rule_version='v1', expire=60)
>>> receipt = ledger.consume('alice', 4, operation_id='op-0001')
>>> receipt.remaining
6
>>> ledger.consume('alice', 4, operation_id='op-0001') == receipt
True
>>> ledger.balance('alice')
6
>>> ledger.consume('alice', 100, operation_id='op-0002')
Traceback (most recent call last):
    ...
diskcache.budget.InsufficientBudget: insufficient budget for 'alice': requested 100, remaining 6 (rule version 'v1')
>>> ledger.balance('alice')
6

"""

import time

from collections import namedtuple


class InsufficientBudget(Exception):
    """Budget consumption exceeds the remaining balance.

    Raised by :meth:`BudgetLedger.consume`. When raised, the transaction
    is rolled back and nothing is recorded: no balance change and no
    receipt.

    """

    def __init__(self, identity, amount, remaining, rule_version):
        self.identity = identity
        self.amount = amount
        self.remaining = remaining
        self.rule_version = rule_version
        if remaining is None:
            message = "no budget granted for '%s'" % (identity,)
        else:
            message = (
                "insufficient budget for '%s':"
                ' requested %s, remaining %s'
                " (rule version '%s')"
            ) % (identity, amount, remaining, rule_version)
        super().__init__(message)


class Receipt(
    namedtuple(
        'Receipt',
        (
            'operation_id',
            'identity',
            'amount',
            'remaining',
            'rule_version',
            'created',
            'expire_time',
        ),
    )
):
    """Accounting receipt for one committed consume operation.

    Records the rule version that was in effect when the operation was
    charged. ``created`` and ``expire_time`` are absolute timestamps
    (or ``None`` for no expiry) so they stay meaningful after a restart.

    """

    __slots__ = ()

    @classmethod
    def from_dict(cls, fields):
        "Build receipt from stored mapping."
        return cls(**fields)

    def to_dict(self):
        "Return receipt as a plain mapping for storage."
        return self._asdict()


class BudgetLedger:
    """Recipe for transactional budget accounting on a cache.

    All state is kept in the given cache under keys namespaced by
    `prefix`. Both :class:`diskcache.Cache` and
    :class:`diskcache.FanoutCache` are supported; in the fan-out case
    every shard is locked for the duration of a transaction, so a
    retried operation is still recorded at most once.

    Assumes the keys will not be evicted. Set the eviction policy to
    'none' on the cache to guarantee the keys are not evicted.

    """

    def __init__(self, cache, prefix='budget'):
        "Initialize ledger with cache and key prefix."
        self._cache = cache
        self._prefix = prefix

    def _key(self, kind, name):
        return '%s:%s:%s' % (self._prefix, kind, name)

    def set_limit(self, identity, amount, rule_version, expire=None):
        """Grant `identity` a budget boundary of `amount`.

        Atomically records the current `rule_version` and resets the
        remaining balance to `amount`. When `expire` is given, the grant
        expires that many seconds from now; the absolute expiry point is
        stored by the cache and survives restarts.

        :param identity: identity the boundary applies to
        :param amount: budget amount granted
        :param str rule_version: auditor's rule version for this grant
        :param float expire: seconds until the grant expires
            (default None, no expiry)

        """
        cache = self._cache
        meta_key = self._key('meta', identity)
        balance_key = self._key('balance', identity)
        with cache.transact(retry=True):
            cache.set(
                meta_key, (amount, rule_version), expire=expire, retry=True
            )
            cache.set(balance_key, amount, expire=expire, retry=True)

    def limit(self, identity, default=None):
        """Return ``(amount, rule_version)`` granted to `identity`.

        Returns `default` when no grant exists or it has expired.

        """
        meta = self._cache.get(
            self._key('meta', identity), default=None, retry=True
        )
        return default if meta is None else meta

    def balance(self, identity, default=None):
        """Return remaining balance for `identity`.

        Returns `default` when no grant exists or it has expired.

        """
        return self._cache.get(
            self._key('balance', identity), default=default, retry=True
        )

    def receipt(self, operation_id, default=None):
        """Return the receipt recorded for `operation_id`.

        Returns `default` when the operation was never committed or its
        receipt has expired.

        """
        fields = self._cache.get(
            self._key('op', operation_id), default=None, retry=True
        )
        return default if fields is None else Receipt.from_dict(fields)

    def consume(self, identity, amount, operation_id, expire=None):
        """Charge `amount` against the budget of `identity`.

        The budget check, the balance decrement, and the receipt record
        are committed in one storage transaction: an over-budget
        operation writes nothing. Concurrent charges are serialized by
        the transaction, so a balance of one admits exactly one of two
        simultaneous deductions.

        Re-issuing an already committed `operation_id` (for example a
        shard retry) returns the original receipt without recording or
        charging again.

        The receipt inherits the expiry point of the budget window
        unless `expire` (seconds from now) is given.

        :param identity: identity to charge
        :param amount: positive amount to consume
        :param operation_id: unique id of the business operation
        :param float expire: seconds until the receipt expires
            (default None, inherit the budget expiry)
        :return: :class:`Receipt` for the operation
        :raises InsufficientBudget: if no grant exists or the remaining
            balance is less than `amount`
        :raises ValueError: if `amount` is not positive

        """
        if amount <= 0:
            raise ValueError('amount must be positive: %r' % (amount,))
        cache = self._cache
        meta_key = self._key('meta', identity)
        balance_key = self._key('balance', identity)
        op_key = self._key('op', operation_id)
        with cache.transact(retry=True):
            fields = cache.get(op_key, default=None, retry=True)
            if fields is not None:
                return Receipt.from_dict(fields)
            meta = cache.get(meta_key, default=None, retry=True)
            balance, balance_expire = cache.get(
                balance_key, default=None, expire_time=True, retry=True
            )
            if meta is None or balance is None:
                raise InsufficientBudget(identity, amount, None, None)
            _, rule_version = meta
            if balance < amount:
                raise InsufficientBudget(
                    identity, amount, balance, rule_version
                )
            remaining = cache.incr(balance_key, -amount, retry=True)
            now = time.time()
            if expire is not None:
                expire_time = now + expire
                receipt_expire = expire
            elif balance_expire is not None:
                expire_time = balance_expire
                receipt_expire = max(balance_expire - now, 0.0)
            else:
                expire_time = None
                receipt_expire = None
            receipt = Receipt(
                operation_id=operation_id,
                identity=identity,
                amount=amount,
                remaining=remaining,
                rule_version=rule_version,
                created=now,
                expire_time=expire_time,
            )
            cache.add(
                op_key, receipt.to_dict(), expire=receipt_expire, retry=True
            )
            return receipt
