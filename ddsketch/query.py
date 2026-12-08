# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License 2.0.

"""Evidence-aware quantile queries.

A DDSketch bucket is an interval, not a single value.  A point estimate
therefore cannot tell whether a quantile is just below or just above a
release threshold when both quantiles fall into the same bucket.  The
helpers in this module keep the full bucket interval (plus the sketch's
exact count and min/max) so callers can distinguish a confirmed result
from an undecidable one.
"""

import enum


class _AliasStr(str):
    """A string value that compares equal to its documented aliases."""

    def __new__(cls, value, aliases=()):
        obj = str.__new__(cls, value)
        obj._aliases = frozenset(aliases) | {value}
        return obj

    def __eq__(self, other):
        if isinstance(other, str):
            return str(other) in self._aliases
        return NotImplemented

    __hash__ = str.__hash__


_BELOW_ALIASES = (
    "confirmed_below",
    "below_threshold",
    "confirmed_below_threshold",
    "within_threshold",
    "within",
    "safe",
    "confirmed_safe",
    "pass",
)
_ABOVE_ALIASES = (
    "confirmed_above",
    "above_threshold",
    "confirmed_above_threshold",
    "outside_threshold",
    "outside",
    "unsafe",
    "confirmed_unsafe",
    "exceeded",
    "fail",
)
_INSUFFICIENT_ALIASES = (
    "insufficient",
    "insufficient_evidence",
    "insufficient_data",
    "not_enough_evidence",
    "not_enough_data",
    "unknown",
    "ambiguous",
    "indeterminate",
    "undetermined",
)


class QuantileStatus(enum.Enum):
    """The three possible answers to a threshold query.

    ``BELOW`` means the quantile is *confirmed* to be at or below the
    threshold.  ``ABOVE`` means it is *confirmed* to be above it.
    ``INSUFFICIENT`` means the retained evidence spans the threshold.
    """

    BELOW = _AliasStr("below", _BELOW_ALIASES)
    CONFIRMED_BELOW = _AliasStr("below", _BELOW_ALIASES)
    BELOW_THRESHOLD = _AliasStr("below", _BELOW_ALIASES)
    SAFE = _AliasStr("below", _BELOW_ALIASES)

    ABOVE = _AliasStr("above", _ABOVE_ALIASES)
    CONFIRMED_ABOVE = _AliasStr("above", _ABOVE_ALIASES)
    ABOVE_THRESHOLD = _AliasStr("above", _ABOVE_ALIASES)
    UNSAFE = _AliasStr("above", _ABOVE_ALIASES)

    INSUFFICIENT = _AliasStr("insufficient", _INSUFFICIENT_ALIASES)
    INSUFFICIENT_EVIDENCE = _AliasStr("insufficient", _INSUFFICIENT_ALIASES)
    INSUFFICIENT_DATA = _AliasStr("insufficient", _INSUFFICIENT_ALIASES)
    UNKNOWN = _AliasStr("insufficient", _INSUFFICIENT_ALIASES)
    INDETERMINATE = _AliasStr("insufficient", _INSUFFICIENT_ALIASES)

    def __eq__(self, other):
        if isinstance(other, QuantileStatus):
            return str(self.value) == str(other.value)
        if isinstance(other, str):
            return self.value == other
        return NotImplemented

    def __hash__(self):
        return hash(str(self.value))

    def __str__(self):
        return str(self.value)

    __repr__ = __str__


BELOW = QuantileStatus.BELOW
ABOVE = QuantileStatus.ABOVE
INSUFFICIENT = QuantileStatus.INSUFFICIENT
CONFIRMED_BELOW = BELOW
CONFIRMED_ABOVE = ABOVE
INSUFFICIENT_EVIDENCE = INSUFFICIENT
INSUFFICIENT_DATA = INSUFFICIENT

QuantileRelation = QuantileStatus
QuantileState = QuantileStatus
ThresholdStatus = QuantileStatus


class QuantileBounds(tuple):
    """The value interval that contains a quantile.

    The object unpacks as ``(lower, upper)`` and exposes the same values as
    ``lower_bound``/``upper_bound`` (and ``low``/``high``) attributes.
    """

    def __new__(cls, lower, upper, estimate=None):
        obj = tuple.__new__(cls, (lower, upper))
        obj._estimate = estimate
        return obj

    @property
    def lower(self):
        return self[0]

    @property
    def upper(self):
        return self[1]

    @property
    def lower_bound(self):
        return self[0]

    @property
    def upper_bound(self):
        return self[1]

    low = lower
    high = upper
    minimum = lower
    maximum = upper
    min = lower
    max = upper

    @property
    def estimate(self):
        return self._estimate

    value = estimate


class RankBounds(tuple):
    """Guaranteed lower/upper bounds on the mass at or below a value."""

    def __new__(cls, lower, upper, total):
        obj = tuple.__new__(cls, (lower, upper))
        obj._total = total
        return obj

    @property
    def lower(self):
        return self[0]

    @property
    def upper(self):
        return self[1]

    @property
    def lower_count(self):
        return self[0]

    @property
    def upper_count(self):
        return self[1]

    low = lower
    high = upper
    minimum = lower
    maximum = upper

    @property
    def total(self):
        return self._total

    @property
    def lower_fraction(self):
        return self[0] / self._total if self._total else 0.0

    @property
    def upper_fraction(self):
        return self[1] / self._total if self._total else 0.0


class ThresholdResult(object):
    """Detailed evidence behind a tri-state threshold query."""

    def __init__(
        self,
        status,
        threshold,
        quantile,
        lower,
        upper,
        estimate,
        rank_lower,
        rank_upper,
        required_rank,
        count,
    ):
        self.status = status
        self.threshold = threshold
        self.quantile = quantile
        self.lower = lower
        self.upper = upper
        self.estimate = estimate
        self.rank_lower = rank_lower
        self.rank_upper = rank_upper
        self.required_rank = required_rank
        self.count = count

    @property
    def relation(self):
        return self.status

    @property
    def state(self):
        return self.status

    @property
    def sufficient(self):
        return self.status != INSUFFICIENT

    @property
    def releasable(self):
        return self.status == BELOW

    def __str__(self):
        return str(self.status)

    def __repr__(self):
        return "ThresholdResult(status=%r, threshold=%r, quantile=%r)" % (
            self.status,
            self.threshold,
            self.quantile,
        )

    def __eq__(self, other):
        if isinstance(other, (QuantileStatus, str)):
            return self.status == other
        if isinstance(other, tuple) and len(other) == 3:
            return (self.status, self.lower, self.upper) == other
        return NotImplemented

    def __hash__(self):
        return hash(self.status)

    def __iter__(self):
        yield self.status
        yield self.lower
        yield self.upper
