# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Common constants, exceptions and helper functions
"""
import sys
import threading
import xml.parsers.expat

PY3 = True

# Fail early when pyexpat is not installed correctly
if not hasattr(xml.parsers.expat, "ParserCreate"):
    raise ImportError("pyexpat")  # pragma: no cover


class DefusedXmlException(ValueError):
    """Base exception"""

    def __repr__(self):
        return str(self)


class DTDForbidden(DefusedXmlException):
    """Document type definition is forbidden"""

    def __init__(self, name, sysid, pubid):
        super().__init__()
        self.name = name
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "DTDForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid)


class EntitiesForbidden(DefusedXmlException):
    """Entity definition is forbidden"""

    def __init__(self, name, value, base, sysid, pubid, notation_name):
        super().__init__()
        self.name = name
        self.value = value
        self.base = base
        self.sysid = sysid
        self.pubid = pubid
        self.notation_name = notation_name

    def __str__(self):
        tpl = "EntitiesForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid)


class ExternalReferenceForbidden(DefusedXmlException):
    """Resolving an external reference is forbidden"""

    def __init__(self, context, base, sysid, pubid):
        super().__init__()
        self.context = context
        self.base = base
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "ExternalReferenceForbidden(system_id='{}', public_id={})"
        return tpl.format(self.sysid, self.pubid)


class NotSupportedError(DefusedXmlException):
    """The operation is not supported"""


class QuotaExceeded(DefusedXmlException):
    """A shared parsing quota or one of its sub-budgets is exhausted."""

    def __init__(self, scope=None, limit=None, consumed=None):
        super().__init__()
        self.scope = scope
        self.limit = limit
        self.consumed = consumed

    def __str__(self):
        tpl = "QuotaExceeded(scope={!r}, limit={!r}, consumed={!r})"
        return tpl.format(self.scope, self.limit, self.consumed)


class ParseCancelled(DefusedXmlException):
    """Parsing was cancelled before it could finish."""

    def __init__(self, scope=None, reason=None):
        super().__init__()
        self.scope = scope
        self.reason = reason

    def __str__(self):
        tpl = "ParseCancelled(scope={!r}, reason={!r})"
        return tpl.format(self.scope, self.reason)


def _check_limit(limit, name="limit"):
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("{} must be an integer or None".format(name))
    if limit < 0:
        raise ValueError("{} must not be negative".format(name))
    return limit


def _cancel_token_is_set(token):
    if token is None:
        return False
    if isinstance(token, SubBudget):
        return token.cancelled
    if isinstance(token, SharedQuota):
        return token.cancelled
    is_set = getattr(token, "is_set", None)
    if callable(is_set):
        return bool(is_set())
    is_cancelled = getattr(token, "is_cancelled", None)
    if callable(is_cancelled):
        return bool(is_cancelled())
    cancelled = getattr(token, "cancelled", None)
    if callable(cancelled):
        return bool(cancelled())
    if cancelled is not None:
        return bool(cancelled)
    if callable(token):
        return bool(token())
    return bool(token)


class SubBudget:
    """An independent budget drawn from a :class:`SharedQuota`.

    A sub-budget has its own optional ``limit`` and also consumes from the
    parent quota.  Consumption is never refunded, not even when parsing is
    cancelled.  Cancelling a sub-budget only affects that budget; it does not
    cancel or release budget belonging to other requests or sub-budgets.
    """

    def __init__(self, quota, limit=None, name=None):
        if not isinstance(quota, SharedQuota):
            raise TypeError("quota must be a SharedQuota instance")
        if isinstance(limit, str) and (name is None or isinstance(name, int)):
            limit, name = name, limit
        self._quota = quota
        self._limit = _check_limit(limit)
        self.name = name
        self._consumed = 0
        self._cancel_event = threading.Event()
        self._reason = None

    @property
    def quota(self):
        return self._quota

    @property
    def limit(self):
        return self._limit

    @property
    def consumed(self):
        with self._quota._lock:
            return self._consumed

    @property
    def used(self):
        return self.consumed

    @property
    def remaining(self):
        with self._quota._lock:
            own_remaining = self._own_remaining_locked()
            return min(own_remaining, self._quota._remaining_locked())

    @property
    def available(self):
        return self.remaining

    @property
    def cancelled(self):
        return self._cancel_event.is_set() or self._quota.cancelled

    @property
    def is_cancelled(self):
        return self.cancelled

    def _own_remaining_locked(self):
        if self._limit is None:
            return float("inf")
        return max(0, self._limit - self._consumed)

    def cancel(self, reason=None):
        if reason is not None:
            self._reason = reason
        self._cancel_event.set()

    def check_cancelled(self, token=None):
        if self.cancelled:
            raise ParseCancelled(self.name, self._reason)
        if _cancel_token_is_set(token):
            raise ParseCancelled(self.name, reason=getattr(token, "reason", None))

    def consume(self, amount):
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise TypeError("amount must be an integer")
        if amount < 0:
            raise ValueError("amount must not be negative")
        if self._cancel_event.is_set():
            raise ParseCancelled(self.name, self._reason)

        quota = self._quota
        with quota._lock:
            if self._cancel_event.is_set():
                raise ParseCancelled(self.name, self._reason)
            if quota._cancel_event.is_set():
                raise ParseCancelled(self.name, quota._reason)
            available = min(self._own_remaining_locked(), quota._remaining_locked())
            if amount > available:
                # Keep everything that was consumed while making progress.
                # A cancelled or exhausted parse must not restore budget.
                take = max(0, int(available))
                self._consumed += take
                quota._consumed += take
                raise QuotaExceeded(
                    self.name,
                    self._limit if self._limit is not None else quota._limit,
                    self._consumed,
                )
            self._consumed += amount
            quota._consumed += amount

    reserve = consume

    def __enter__(self):
        self.check_cancelled()
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __repr__(self):
        return "SubBudget(name={!r}, limit={!r}, consumed={!r})".format(
            self.name, self._limit, self.consumed
        )


class SharedQuota:
    """Thread-safe quota shared by several parses in a single request.

    ``limit`` is expressed in the same unit that the caller charges through
    :meth:`consume` (the defused ElementTree entry points charge input
    length).  A quota instance is intentionally request-local: separate
    requests must use separate instances so cancellation or exhaustion in one
    request cannot consume the budget of another request.
    """

    def __init__(
        self, limit=None, total=None, name=None, sub_budgets=None, budgets=None, max_bytes=None
    ):
        if max_bytes is not None:
            if limit is not None:
                raise TypeError("pass either limit or max_bytes, not both")
            limit = max_bytes
        if total is not None:
            if limit is not None:
                raise TypeError("pass either limit or total, not both")
            limit = total
        self._limit = _check_limit(limit)
        self.name = name
        self._consumed = 0
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._reason = None
        self._budgets = {}
        mapping = sub_budgets if sub_budgets is not None else budgets
        if mapping is not None:
            for budget_name, budget_limit in mapping.items():
                self.sub_budget(limit=budget_limit, name=budget_name)

    @property
    def limit(self):
        return self._limit

    @property
    def total(self):
        return self._limit

    @property
    def consumed(self):
        with self._lock:
            return self._consumed

    @property
    def used(self):
        return self.consumed

    @property
    def remaining(self):
        with self._lock:
            return self._remaining_locked()

    @property
    def available(self):
        return self.remaining

    @property
    def budgets(self):
        with self._lock:
            return dict(self._budgets)

    @property
    def sub_budgets(self):
        return self.budgets

    @property
    def cancelled(self):
        return self._cancel_event.is_set()

    @property
    def is_cancelled(self):
        return self.cancelled

    def _remaining_locked(self):
        if self._limit is None:
            return float("inf")
        return max(0, self._limit - self._consumed)

    def consume(self, amount):
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise TypeError("amount must be an integer")
        if amount < 0:
            raise ValueError("amount must not be negative")
        with self._lock:
            if self.cancelled:
                raise ParseCancelled(self.name, self._reason)
            available = self._remaining_locked()
            if amount > available:
                take = max(0, int(available))
                self._consumed += take
                raise QuotaExceeded(self.name, self._limit, self._consumed)
            self._consumed += amount

    reserve = consume

    def check_cancelled(self, token=None):
        if self.cancelled:
            raise ParseCancelled(self.name, self._reason)
        if _cancel_token_is_set(token):
            raise ParseCancelled(self.name, reason=getattr(token, "reason", None))

    def cancel(self, reason=None):
        budget = self._budgets.get(reason) if isinstance(reason, str) else None
        if budget is not None:
            budget.cancel("cancelled")
            return budget
        if reason is not None:
            self._reason = reason
        self._cancel_event.set()
        return None

    def sub_budget(self, limit=None, name=None):
        """Create or reuse a named independent budget.

        Reusing the same name returns the same budget instance, which makes
        ``quota.budget("body")`` usable from each parse call.  The limit is
        fixed when the named budget is first created.
        """
        if isinstance(limit, str) and (name is None or isinstance(name, int)):
            limit, name = name, limit
        with self._lock:
            existing = self._budgets.get(name) if name is not None else None
            if existing is not None:
                return existing
            budget = SubBudget(self, limit=limit, name=name)
            if name is not None:
                self._budgets[name] = budget
            return budget

    budget = sub_budget
    subbudget = sub_budget
    new_budget = sub_budget
    child = sub_budget
    branch = sub_budget

    def get_budget(self, name):
        return self.sub_budget(name=name)

    def cancel_budget(self, name, reason=None):
        budget = self._budgets.get(name)
        if budget is not None:
            budget.cancel(reason)
            return budget
        return None

    cancel_sub_budget = cancel_budget

    def __enter__(self):
        self.check_cancelled()
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __repr__(self):
        return "SharedQuota(name={!r}, limit={!r}, consumed={!r})".format(
            self.name, self._limit, self.consumed
        )


# Compatibility aliases for callers that use the more explicit names.
Quota = SharedQuota
ParseQuota = SharedQuota
SharedParseQuota = SharedQuota
SharedBudget = SharedQuota
ParseBudget = SharedQuota
Budget = SharedQuota
SubQuota = SubBudget
QuotaExceededError = QuotaExceeded
ParseQuotaExceeded = QuotaExceeded
BudgetExceeded = QuotaExceeded
ParseBudgetExceeded = QuotaExceeded
SharedQuotaExceeded = QuotaExceeded
ParseCancelledError = ParseCancelled
QuotaCancelled = ParseCancelled
Cancelled = ParseCancelled
CancellationError = ParseCancelled
BudgetCancelled = ParseCancelled
SharedQuotaCancelled = ParseCancelled


def _coerce_quota(quota):
    if quota is None or isinstance(quota, (SharedQuota, SubBudget)):
        return quota
    if isinstance(quota, bool) or not isinstance(quota, int):
        raise TypeError("quota must be a SharedQuota, SubBudget, int, or None")
    return SharedQuota(quota)


def _resolve_budget(quota, spec):
    """Resolve a quota and an optional budget specification.

    ``spec`` may be a SubBudget, a budget name, a ``(name, limit)`` tuple, or a
    mapping with ``name`` and ``limit`` entries.  When no spec is provided the
    shared quota itself is returned.
    """
    quota = _coerce_quota(quota)
    if spec is None:
        return quota
    if isinstance(spec, SubBudget):
        if quota is not None and spec.quota is not quota:
            raise ValueError("sub-budget belongs to a different shared quota")
        return spec
    if isinstance(spec, SharedQuota):
        return spec
    if isinstance(spec, int) and not isinstance(spec, bool):
        if quota is None:
            raise TypeError("a shared quota is required for a numeric sub-budget")
        return quota.sub_budget(limit=spec)
    limit = None
    if isinstance(spec, tuple):
        if len(spec) != 2:
            raise TypeError("budget tuple must be (name, limit)")
        name, limit = spec
    elif isinstance(spec, dict):
        name = spec.get("name")
        limit = spec.get("limit")
    else:
        name = spec
    if quota is None:
        raise TypeError("a shared quota is required when naming a sub-budget")
    return quota.sub_budget(limit=limit, name=name)


def _apply_defusing(defused_mod):
    assert defused_mod is sys.modules[defused_mod.__name__]
    stdlib_name = defused_mod.__origin__
    __import__(stdlib_name, {}, {}, ["*"])
    stdlib_mod = sys.modules[stdlib_name]
    stdlib_names = set(dir(stdlib_mod))
    for name, obj in vars(defused_mod).items():
        if name.startswith("_") or name not in stdlib_names:
            continue
        setattr(stdlib_mod, name, obj)
    return stdlib_mod
