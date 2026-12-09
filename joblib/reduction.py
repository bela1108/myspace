"""Exact, streaming reduction of shard-tagged contributions.

This module provides a small protocol for consuming contributions that can be
split across workers and received in any order.  Contributions are keyed by a
stable shard identifier: receiving the same payload for an identifier again is
idempotent, while two different payloads for the same identifier produce an
explicit conflict.

The numerical accumulator keeps an exact expansion of every finite IEEE-754
input.  Partial accumulators can be merged, so changing task chunk boundaries
does not change the result.  Rounded additions or running totals are never
used, which avoids losing small contributions to large intermediate values.
"""

from __future__ import annotations

import math
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from numbers import Integral, Real
from typing import Any, NamedTuple


class ShardContribution(NamedTuple):
    """A value contributed by a stable shard identifier."""

    shard_id: Hashable
    value: Any


class SettlementStatus(str, Enum):
    """Status of a shard settlement."""

    COMPLETE = "complete"
    MISSING = "missing"
    CONFLICT = "conflict"
    MISSING_AND_CONFLICT = "missing_and_conflict"
    UNEXPECTED = "unexpected"

    def __str__(self):
        return self.value


_MISSING = object()


def _as_float(value):
    if isinstance(value, ExactSum):
        raise TypeError("an ExactSum cannot be used as a scalar contribution")
    if isinstance(value, float):
        return value
    if isinstance(value, Real):
        return float(value)
    raise TypeError(
        "contribution values must be real numbers, got "
        f"{type(value).__name__}"
    )


def _is_contribution_value(value):
    return (
        isinstance(value, float)
        or isinstance(value, ExactSum)
        or isinstance(value, Real)
    )


class ExactSum:
    """A streaming, mergeable, exact sum of finite real contributions.

    Finite inputs are accumulated as a non-overlapping expansion of IEEE-754
    floats.  Merging two accumulators preserves that expansion exactly.  The
    final value is rounded once when :attr:`value` is requested.

    ``inf`` and ``nan`` follow :func:`math.fsum` semantics: infinities are
    tracked separately and opposite infinities make the result ``nan``.
    """

    __slots__ = ("_partials", "_special")

    def __init__(self, values=None):
        self._partials = []
        self._special = {"nan": 0, "inf": 0, "-inf": 0}
        if values is not None:
            if isinstance(values, ExactSum):
                self.merge(values)
            else:
                self.update(values)

    def _add_float(self, value):
        if value != value:
            self._special["nan"] += 1
            return
        if value == math.inf:
            self._special["inf"] += 1
            return
        if value == -math.inf:
            self._special["-inf"] += 1
            return
        if value == 0.0:
            return

        partials = self._partials
        i = 0
        for y in partials:
            if abs(value) < abs(y):
                value, y = y, value
            hi = value + y
            lo = y - (hi - value)
            if lo:
                partials[i] = lo
                i += 1
            value = hi
        partials[i:] = [value]

    def add(self, value):
        """Add one scalar value, or merge another :class:`ExactSum`."""
        if isinstance(value, ExactSum):
            self.merge(value)
        else:
            self._add_float(_as_float(value))
        return self

    def remove(self, value):
        """Remove a value previously added to this accumulator."""
        if isinstance(value, ExactSum):
            for partial in value._partials:
                self._add_float(-partial)
            for name, count in value._special.items():
                self._special[name] -= count
        else:
            value = _as_float(value)
            if math.isnan(value):
                self._special["nan"] -= 1
            elif math.isinf(value):
                self._special["inf" if value > 0 else "-inf"] -= 1
            else:
                self._add_float(-value)
        return self

    def update(self, values):
        """Add every value from an iterable."""
        for value in values:
            self.add(value)
        return self

    def merge(self, other):
        """Merge another accumulator without rounding its partials."""
        if not isinstance(other, ExactSum):
            raise TypeError(
                "can only merge an ExactSum, got " f"{type(other).__name__}"
            )
        for partial in other._partials:
            self._add_float(partial)
        for name, count in other._special.items():
            self._special[name] += count
        return self

    @property
    def value(self):
        """Return the correctly rounded sum."""
        if self._special["nan"] or (
            self._special["inf"] and self._special["-inf"]
        ):
            return math.nan
        if self._special["inf"]:
            return math.inf
        if self._special["-inf"]:
            return -math.inf
        return math.fsum(self._partials) if self._partials else 0.0

    def copy(self):
        """Return an independent copy of this accumulator."""
        result = type(self)()
        result._partials = list(self._partials)
        result._special = dict(self._special)
        return result

    def __float__(self):
        return self.value

    def __iadd__(self, value):
        return self.add(value)

    def __add__(self, value):
        result = self.copy()
        return result.add(value)

    def __neg__(self):
        result = type(self)()
        result._partials = [-partial for partial in self._partials]
        result._special = {
            "nan": self._special["nan"],
            "inf": self._special["-inf"],
            "-inf": self._special["inf"],
        }
        return result

    def __repr__(self):
        return f"ExactSum(value={self.value!r})"

    def __getstate__(self):
        return self._partials, self._special

    def __setstate__(self, state):
        self._partials, self._special = state


def _unpack_contribution(contribution):
    if isinstance(contribution, ShardContribution):
        return contribution.shard_id, contribution.value
    if isinstance(contribution, Mapping):
        if "shard_id" in contribution:
            return contribution["shard_id"], contribution["value"]
        if "id" in contribution:
            return contribution["id"], contribution["value"]
        raise TypeError(
            "contribution mappings must contain 'shard_id' (or 'id') and 'value'"
        )
    if isinstance(contribution, (tuple, list)) and len(contribution) == 2:
        return contribution
    raise TypeError(
        "contributions must be (shard_id, value) pairs, mappings, or "
        "ShardContribution instances"
    )


def _is_single_contribution(contribution):
    if isinstance(contribution, ShardContribution):
        return True
    if isinstance(contribution, Mapping):
        return (
            ("shard_id" in contribution or "id" in contribution)
            and "value" in contribution
        )
    if isinstance(contribution, (tuple, list)) and len(contribution) == 2:
        return _is_contribution_value(contribution[1])
    return False


def _coerce_value(value):
    if isinstance(value, ExactSum):
        return value.copy()
    return _as_float(value)


def _value_identity(value):
    if isinstance(value, ExactSum):
        special = tuple(sorted(value._special.items()))
        return ("exact", tuple(value._partials), special)
    return ("float", float.hex(_as_float(value)))


def _values_equal(left, right):
    if isinstance(left, ExactSum) or isinstance(right, ExactSum):
        return _value_identity(left) == _value_identity(right)
    if isinstance(left, float) and isinstance(right, float):
        return (left == right) or (math.isnan(left) and math.isnan(right))
    return left == right


def _stable_order(values):
    try:
        return tuple(sorted(values))
    except TypeError:
        return tuple(
            sorted(
                values,
                key=lambda value: (
                    type(value).__module__,
                    type(value).__qualname__,
                    repr(value),
                ),
            )
        )


def _normalise_expected_ids(expected_ids):
    if expected_ids is None:
        return None, None
    if isinstance(expected_ids, Integral):
        expected_ids = range(int(expected_ids))
    expected = tuple(expected_ids)
    try:
        expected_set = frozenset(expected)
    except TypeError as exc:
        raise TypeError("shard identifiers must be hashable") from exc
    if len(expected_set) != len(expected):
        raise ValueError("expected shard identifiers must be unique")
    return expected, expected_set


@dataclass(frozen=True)
class Settlement:
    """Immutable result of a shard settlement.

    ``value`` is the exact sum of the unique, non-conflicting contributions.
    Conflicting identifiers are excluded from the sum and listed in
    ``conflict_ids``.  Identifiers present in ``expected_ids`` but never received
    are listed in ``missing_ids``.  Repeated payloads are idempotent and listed
    in ``duplicate_ids``.
    """

    value: float
    status: SettlementStatus
    expected_ids: tuple | None = None
    missing_ids: tuple = ()
    conflict_ids: tuple = ()
    duplicate_ids: tuple = ()
    unexpected_ids: tuple = ()
    conflicts: Mapping = field(default_factory=dict)
    duplicate_count: int = 0
    received_count: int = 0
    settled_count: int = 0

    @property
    def total(self):
        """Alias for :attr:`value`."""
        return self.value

    @property
    def is_complete(self):
        return self.status is SettlementStatus.COMPLETE

    @property
    def complete(self):
        return self.is_complete

    @property
    def missing(self):
        return self.missing_ids

    @property
    def duplicated_ids(self):
        return self.duplicate_ids

    def __float__(self):
        return self.value


class ShardSettlement:
    """Streaming settlement state keyed by stable shard identifiers.

    The instance processes each contribution as it is added; it does not retain
    the incoming result stream.  Duplicate payloads are ignored after the first
    occurrence.  A conflicting payload marks the identifier as invalid and
    removes its previously accepted value from the running total.
    """

    __slots__ = (
        "_expected_ids",
        "_expected_set",
        "_accepted",
        "_conflicts",
        "_duplicates",
        "_duplicate_count",
        "_unexpected",
        "_sum",
    )

    def __init__(self, expected_ids=None):
        self._expected_ids, self._expected_set = _normalise_expected_ids(
            expected_ids
        )
        self._accepted = {}
        self._conflicts = {}
        self._duplicates = set()
        self._duplicate_count = 0
        self._unexpected = set()
        self._sum = ExactSum()

    @property
    def value(self):
        """Current exact total, useful while consuming a stream."""
        return self._sum.value

    def _add_pair(self, shard_id, value):
        """Fast path for an already unpacked shard/value pair."""
        try:
            accepted_value = self._accepted.get(shard_id, _MISSING)
        except TypeError as exc:
            raise TypeError("shard identifiers must be hashable") from exc

        new_value = value if isinstance(value, float) else _coerce_value(value)

        if accepted_value is _MISSING:
            self._accepted[shard_id] = new_value
            if isinstance(new_value, float):
                self._sum._add_float(new_value)
            else:
                self._sum.add(new_value)
            if self._expected_set is not None and shard_id not in self._expected_set:
                self._unexpected.add(shard_id)
            return self

        if _values_equal(accepted_value, new_value):
            self._duplicates.add(shard_id)
            self._duplicate_count += 1
            return self

        conflict_values = self._conflicts.setdefault(shard_id, [accepted_value])
        if any(
            _values_equal(conflict_value, new_value)
            for conflict_value in conflict_values
        ):
            self._duplicates.add(shard_id)
            self._duplicate_count += 1
            return self
        conflict_values.append(new_value)
        if len(conflict_values) == 2:
            self._sum.remove(accepted_value)
        return self

    def add(self, contribution, value=_MISSING):
        """Add one tagged contribution and return ``self``."""
        if value is _MISSING:
            shard_id, value = _unpack_contribution(contribution)
        else:
            shard_id = contribution
        return self._add_pair(shard_id, value)

    def update(self, contributions):
        """Consume contributions from an iterable as they arrive.

        Nested batches, such as lists returned by chunked worker tasks, are
        flattened without buffering the whole stream.
        """
        for contribution in contributions:
            if isinstance(contribution, ShardContribution):
                self._add_pair(contribution.shard_id, contribution.value)
            elif (
                isinstance(contribution, (tuple, list))
                and len(contribution) == 2
                and _is_contribution_value(contribution[1])
            ):
                self._add_pair(contribution[0], contribution[1])
            elif _is_single_contribution(contribution):
                self.add(contribution)
            elif isinstance(contribution, Mapping):
                self.update(contribution.items())
            elif isinstance(contribution, Iterable) and not isinstance(
                contribution, (str, bytes)
            ):
                self.update(contribution)
            else:
                self.add(contribution)
        return self

    def add_many(self, contributions):
        """Alias for :meth:`update`."""
        return self.update(contributions)

    def finalize(self):
        """Return an immutable :class:`Settlement` snapshot."""
        conflict_ids = _stable_order(self._conflicts)
        conflicts = {
            shard_id: tuple(
                sorted(
                    values,
                    key=lambda value: repr(_value_identity(value)),
                )
            )
            for shard_id, values in self._conflicts.items()
        }
        duplicate_ids = _stable_order(self._duplicates)
        unexpected_ids = _stable_order(self._unexpected)

        if self._expected_set is None:
            missing_ids = ()
        else:
            missing_ids = tuple(
                shard_id
                for shard_id in self._expected_ids
                if shard_id not in self._accepted
            )

        has_missing = bool(missing_ids)
        has_conflict = bool(conflict_ids)
        has_unexpected = bool(unexpected_ids)
        if has_missing and has_conflict:
            status = SettlementStatus.MISSING_AND_CONFLICT
        elif has_missing:
            status = SettlementStatus.MISSING
        elif has_conflict:
            status = SettlementStatus.CONFLICT
        elif has_unexpected:
            status = SettlementStatus.UNEXPECTED
        else:
            status = SettlementStatus.COMPLETE

        return Settlement(
            value=self._sum.value,
            status=status,
            expected_ids=self._expected_ids,
            missing_ids=missing_ids,
            conflict_ids=conflict_ids,
            duplicate_ids=duplicate_ids,
            unexpected_ids=unexpected_ids,
            conflicts=conflicts,
            duplicate_count=self._duplicate_count,
            received_count=len(self._accepted),
            settled_count=len(self._accepted) - len(conflict_ids),
        )


SettlementAccumulator = ShardSettlement


def settle_contributions(contributions, *, expected_ids=None):
    """Settle a stream of shard-tagged contributions into one exact result.

    Parameters
    ----------
    contributions : iterable
        Iterable of ``(shard_id, value)`` pairs, contribution mappings, or
        :class:`ShardContribution` instances.  It is consumed incrementally,
        making unordered ``Parallel`` result generators suitable inputs.  A
        value can also be an :class:`ExactSum` partial produced by a worker.
    expected_ids : iterable or int, optional
        Authoritative set of shard identifiers, or a count ``N`` meaning
        ``range(N)``.  Missing and unexpected identifiers are reported when
        provided.

    Returns
    -------
    Settlement
        The exact sum and an explicit status for missing or conflicting IDs.
    """
    settlement = ShardSettlement(expected_ids=expected_ids)
    settlement.update(contributions)
    return settlement.finalize()


settle_stream = settle_contributions


def exact_sum(values):
    """Return the correctly rounded exact sum of ``values``."""
    return ExactSum(values).value


__all__ = [
    "ExactSum",
    "ShardContribution",
    "ShardSettlement",
    "Settlement",
    "SettlementAccumulator",
    "SettlementStatus",
    "exact_sum",
    "settle_contributions",
    "settle_stream",
]
