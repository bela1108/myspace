# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License 2.0.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2020 Datadog, Inc.

"""A quantile sketch with relative-error guarantees. This sketch computes
quantile values with an approximation error that is relative to the actual
quantile value. It works on both negative and non-negative input values.

For instance, using DDSketch with a relative accuracy guarantee set to 1%, if
the expected quantile value is 100, the computed quantile value is guaranteed to
be between 99 and 101. If the expected quantile value is 1000, the computed
quantile value is guaranteed to be between 990 and 1010.

DDSketch works by mapping floating-point input values to bins and counting the
number of values for each bin. The underlying structure that keeps track of bin
counts is store.

The memory size of the sketch depends on the range that is covered by the input
values: the larger that range, the more bins are needed to keep track of the
input values. As a rough estimate, if working on durations with a relative
accuracy of 2%, about 2kB (275 bins) are needed to cover values between 1
millisecond and 1 minute, and about 6kB (802 bins) to cover values between 1
nanosecond and 1 day.

The size of the sketch can be have a fail-safe upper-bound by using collapsing
stores. As shown in
<a href="http://www.vldb.org/pvldb/vol12/p2195-masson.pdf">the DDSketch paper</a>
the likelihood of a store collapsing when using the default bound is vanishingly
small for most data.

DDSketch implementations are also available in:
<a href="https://github.com/DataDog/sketches-go/">Go</a>
<a href="https://github.com/DataDog/sketches-py/">Python</a>
<a href="https://github.com/DataDog/sketches-js/">JavaScript</a>
"""

import bisect
import typing

from .mapping import LogarithmicMapping
from .query import ABOVE
from .query import BELOW
from .query import INSUFFICIENT
from .query import QuantileBounds
from .query import QuantileStatus  # noqa: F401
from .query import RankBounds
from .query import ThresholdResult
from .store import CollapsingHighestDenseStore
from .store import CollapsingLowestDenseStore
from .store import DenseStore

if typing.TYPE_CHECKING:
    from typing import Optional  # noqa: F401

    from .mapping import KeyMapping  # noqa: F401
    from .store import Store  # noqa: F401


DEFAULT_REL_ACC = 0.01  # "alpha" in the paper
DEFAULT_BIN_LIMIT = 2048


class BaseDDSketch(object):
    """The base implementation of DDSketch with neither mapping nor storage specified.

    Args:
        mapping (mapping.KeyMapping): map btw values and store bins
        store (store.Store): storage for positive values
        negative_store (store.Store): storage for negative values
        zero_count (float): The count of zero values

    Attributes:
        relative_accuracy (float): the accuracy guarantee; referred to as alpha
            in the paper. (0. < alpha < 1.)

        count: the number of values seen by the sketch
        min: the minimum value seen by the sketch
        max: the maximum value seen by the sketch
        sum: the sum of the values seen by the sketch
    """

    def __init__(
        self,
        mapping,
        store,
        negative_store,
        zero_count,
    ):
        # type: (KeyMapping, Store, Store, float) -> None
        self._mapping = mapping
        self._store = store
        self._negative_store = negative_store
        self._zero_count = zero_count

        self._relative_accuracy = mapping.relative_accuracy
        self._count = self._negative_store.count + self._zero_count + self._store.count
        self._min = float("+inf")
        self._max = float("-inf")
        self._sum = 0.0

    def __repr__(self):
        # type: () -> str
        return (
            "store: {}, negative_store: {}, "
            "zero_count: {}, count: {}, "
            "sum: {}, min: {}, max: {}"
        ).format(
            self._store,
            self._negative_store,
            self._zero_count,
            self._count,
            self._sum,
            self._min,
            self._max,
        )

    @property
    def count(self):
        return self._count

    @property
    def name(self):
        # type: () -> str
        """str: name of the sketch"""
        return "DDSketch"

    @property
    def num_values(self):
        # type: () -> float
        """Return the number of values in the sketch."""
        return self._count

    @property
    def avg(self):
        # type: () -> float
        """Return the exact average of the values added to the sketch."""
        return self._sum / self._count

    @property
    def sum(self):  # noqa: A003
        # type: () -> float
        """Return the exact sum of the values added to the sketch."""
        return self._sum

    def add(self, val, weight=1.0):
        # type: (float, float) -> None
        """Add a value to the sketch."""
        if weight <= 0.0:
            raise ValueError("weight must be a positive float, got %r" % weight)

        if val > self._mapping.min_possible:
            self._store.add(self._mapping.key(val), weight)
        elif val < -self._mapping.min_possible:
            self._negative_store.add(self._mapping.key(-val), weight)
        else:
            self._zero_count += weight

        # Keep track of summary stats
        self._count += weight
        self._sum += val * weight
        if val < self._min:
            self._min = val
        if val > self._max:
            self._max = val

    def get_quantile_value(self, quantile):
        # type: (float) -> Optional[float]
        """Return the approximate value at the specified quantile.

        Args:
            quantile (float): 0 <= q <=1

        Returns:
            the value at the specified quantile or None if the sketch is empty
        """
        if quantile < 0 or quantile > 1 or self._count == 0:
            return None

        rank = quantile * (self._count - 1)
        if rank < self._negative_store.count:
            reversed_rank = self._negative_store.count - rank - 1
            key = self._negative_store.key_at_rank(reversed_rank, lower=False)
            quantile_value = -self._mapping.value(key)
        elif rank < self._zero_count + self._negative_store.count:
            return 0
        else:
            key = self._store.key_at_rank(
                rank - self._zero_count - self._negative_store.count
            )
            quantile_value = self._mapping.value(key)
        return quantile_value

    def get_quantile_values(self, quantiles, quantile=None):
        # type: (typing.Iterable[float], Optional[float]) -> typing.List[Optional[float]]
        """Return point estimates for a group of quantiles in one pass.

        The results are identical to calling :meth:`get_quantile_value` for
        each quantile, but the stored bins are traversed once instead of once
        per quantile.  This matters for dashboards that evaluate thousands of
        candidate quantiles at a time.

        Args:
            quantiles: an iterable of quantiles in ``[0, 1]``.

        Returns:
            A list of estimates in the same order as the input.  Invalid
            quantiles and an empty sketch produce ``None``.
        """
        if quantile is not None:
            return self.get_quantile_relations(quantiles, quantile)  # type: ignore[return-value]

        quantiles = list(quantiles)
        if self._count == 0:
            return [None for _ in quantiles]

        ordered_bins = self._ordered_bin_estimates()
        cumulative = []
        estimates = []
        running_count = 0.0
        for estimate, count in ordered_bins:
            running_count += count
            cumulative.append(running_count)
            estimates.append(estimate)

        results = []  # type: typing.List[Optional[float]]
        for quantile in quantiles:
            if quantile < 0 or quantile > 1:
                results.append(None)
                continue
            rank = quantile * (self._count - 1)
            index = bisect.bisect_right(cumulative, rank)
            if index >= len(estimates):
                results.append(estimates[-1] if estimates else None)
            else:
                results.append(estimates[index])
        return results

    def get_quantile_bounds(self, quantile):
        # type: (float) -> Optional[QuantileBounds]
        """Return the value interval that contains the requested quantile.

        A point estimate hides the width of the bucket that produced it.  The
        lower and upper bounds make it possible to tell when two values that
        look identical are actually on different sides of a threshold.
        """
        if quantile < 0 or quantile > 1 or self._count == 0:
            return None

        if quantile == 0:
            return QuantileBounds(self._min, self._min, self._min)
        if quantile == 1:
            return QuantileBounds(self._max, self._max, self._max)

        rank = quantile * (self._count - 1)
        if rank < self._negative_store.count:
            reversed_rank = self._negative_store.count - rank - 1
            key = self._negative_store.key_at_rank(reversed_rank, lower=False)
            lo, hi = self._interval_for_key(self._negative_store, key)
            lower = max(-hi, self._min)
            upper = min(-lo, self._max)
            estimate = -self._mapping.value(key)
        elif rank < self._zero_count + self._negative_store.count:
            lower = upper = estimate = 0.0
        else:
            key = self._store.key_at_rank(
                rank - self._zero_count - self._negative_store.count
            )
            lo, hi = self._interval_for_key(self._store, key)
            lower = max(lo, self._min)
            upper = min(hi, self._max)
            estimate = self._mapping.value(key)

        if lower > upper:
            lower, upper = upper, lower
        return QuantileBounds(lower, upper, estimate)

    def get_rank_bounds(self, value):
        # type: (float) -> RankBounds
        """Return guaranteed bounds on the mass at or below ``value``.

        ``lower`` counts observations that are known to be at or below the
        value.  ``upper`` additionally counts observations in buckets that
        straddle the value.  Adding an observation on one side can only add
        mass to that side; it never removes already-known mass.
        """
        if self._count == 0:
            return RankBounds(0.0, 0.0, 0.0)
        if value >= self._max:
            return RankBounds(self._count, self._count, self._count)
        if value < self._min:
            return RankBounds(0.0, 0.0, self._count)

        lower = 0.0
        upper = 0.0
        for (
            interval_lower,
            interval_upper,
            upper_inclusive,
            count,
        ) in self._value_intervals():
            if value >= interval_upper:
                lower += count
                upper += count
            else:
                inside_upper = (
                    value >= interval_lower
                    if upper_inclusive
                    else value > interval_lower
                )
                if inside_upper:
                    upper += count
        return RankBounds(lower, upper, self._count)

    def get_rank_bounds_values(self, values):
        # type: (typing.Iterable[float]) -> typing.List[RankBounds]
        """Return rank bounds for many thresholds after one index build."""
        values = list(values)
        if self._count == 0:
            return [RankBounds(0.0, 0.0, 0.0) for _ in values]
        index = self._build_rank_index()
        return [self._rank_bounds_from_index(value, index) for value in values]

    def get_rank(self, value):
        # type: (float) -> float
        """Return the fraction of mass at or below ``value`` (midpoint)."""
        bounds = self.get_rank_bounds(value)
        if bounds.total == 0:
            return 0.0
        return (bounds.lower + bounds.upper) / (2.0 * bounds.total)

    def get_rank_count(self, value):
        # type: (float) -> float
        """Return the midpoint mass count at or below ``value``."""
        bounds = self.get_rank_bounds(value)
        return (bounds.lower + bounds.upper) / 2.0

    def get_quantile_status(self, threshold, quantile=0.99):
        # type: (float, float) -> QuantileStatus
        """Classify a quantile against a threshold using retained evidence.

        Returns ``BELOW`` only when the quantile is confirmed to be within the
        allowed (at-or-below) side, ``ABOVE`` only when it is confirmed to
        exceed the threshold, and ``INSUFFICIENT`` when a straddling bucket
        leaves the answer undecidable.
        """
        if quantile < 0 or quantile > 1:
            return INSUFFICIENT
        if self._count == 0:
            return INSUFFICIENT

        if quantile == 0:
            return BELOW if threshold >= self._min else ABOVE
        if quantile == 1:
            return BELOW if threshold >= self._max else ABOVE

        required_rank = quantile * (self._count - 1)
        bounds = self.get_rank_bounds(threshold)
        if bounds.lower > required_rank:
            return BELOW
        if bounds.upper <= required_rank:
            return ABOVE
        return INSUFFICIENT

    def get_quantile_relations(self, thresholds, quantile=0.99):
        # type: (typing.Iterable[float], float) -> typing.List[QuantileStatus]
        """Classify a group of thresholds with a single evidence-index build."""
        thresholds = list(thresholds)
        if quantile < 0 or quantile > 1 or self._count == 0:
            return [INSUFFICIENT for _ in thresholds]

        if quantile == 0:
            return [
                BELOW if threshold >= self._min else ABOVE for threshold in thresholds
            ]
        if quantile == 1:
            return [
                BELOW if threshold >= self._max else ABOVE for threshold in thresholds
            ]

        required_rank = quantile * (self._count - 1)
        index = self._build_rank_index()
        results = []  # type: typing.List[QuantileStatus]
        for threshold in thresholds:
            bounds = self._rank_bounds_from_index(threshold, index)
            if bounds.lower > required_rank:
                results.append(BELOW)
            elif bounds.upper <= required_rank:
                results.append(ABOVE)
            else:
                results.append(INSUFFICIENT)
        return results

    def get_quantile_evidence(self, threshold, quantile=0.99):
        # type: (float, float) -> ThresholdResult
        """Return the status and the evidence that produced it."""
        status = self.get_quantile_status(threshold, quantile)
        bounds = self.get_rank_bounds(threshold)
        quantile_bounds = self.get_quantile_bounds(quantile)
        if quantile_bounds is None:
            lower = upper = None
            estimate = None
        else:
            lower, upper = quantile_bounds
            estimate = quantile_bounds.estimate
        required_rank = quantile * (self._count - 1)
        return ThresholdResult(
            status=status,
            threshold=threshold,
            quantile=quantile,
            lower=lower,
            upper=upper,
            estimate=estimate,
            rank_lower=bounds.lower,
            rank_upper=bounds.upper,
            required_rank=required_rank,
            count=self._count,
        )

    def get_quantile_evidence_batch(self, thresholds, quantile=0.99):
        # type: (typing.Iterable[float], float) -> typing.List[ThresholdResult]
        """Return detailed evidence for a group of thresholds."""
        thresholds = list(thresholds)
        statuses = self.get_quantile_relations(thresholds, quantile)
        index = self._build_rank_index() if self._count else None
        quantile_bounds = self.get_quantile_bounds(quantile)
        required_rank = quantile * (self._count - 1)
        if quantile_bounds is None:
            lower = upper = estimate = None
        else:
            lower, upper = quantile_bounds
            estimate = quantile_bounds.estimate

        results = []  # type: typing.List[ThresholdResult]
        for threshold, status in zip(thresholds, statuses):
            if index is None:
                rank_lower = rank_upper = 0.0
            else:
                bounds = self._rank_bounds_from_index(threshold, index)
                rank_lower, rank_upper = bounds
            results.append(
                ThresholdResult(
                    status=status,
                    threshold=threshold,
                    quantile=quantile,
                    lower=lower,
                    upper=upper,
                    estimate=estimate,
                    rank_lower=rank_lower,
                    rank_upper=rank_upper,
                    required_rank=required_rank,
                    count=self._count,
                )
            )
        return results

    def can_release(self, threshold, quantile=0.99):
        # type: (float, float) -> bool
        """Whether the sample may be auto-released at this threshold."""
        return self.get_quantile_status(threshold, quantile) == BELOW

    def should_release(self, threshold, quantile=0.99):
        # type: (float, float) -> bool
        return self.can_release(threshold, quantile)

    def is_within_allowed_interval(self, lower, upper, quantile=0.99):
        # type: (float, float, float) -> bool
        """Whether the whole quantile interval is inside an allowed range."""
        bounds = self.get_quantile_bounds(quantile)
        return bounds is not None and bounds.lower >= lower and bounds.upper <= upper

    def can_auto_release(self, lower, upper, quantile=0.99):
        # type: (float, float, float) -> bool
        """Auto-release only when the quantile is confirmed inside the range."""
        return self.is_within_allowed_interval(lower, upper, quantile)

    def is_below_threshold(self, threshold, quantile=0.99):
        # type: (float, float) -> Optional[bool]
        """True/False when confirmed, ``None`` when evidence is insufficient."""
        status = self.get_quantile_status(threshold, quantile)
        if status == BELOW:
            return True
        if status == ABOVE:
            return False
        return None

    def _ordered_bin_estimates(self):
        # type: () -> typing.List[typing.Tuple[float, float]]
        """Bins in ascending value order as ``(estimate, count)`` pairs."""
        ordered = []  # type: typing.List[typing.Tuple[float, float]]

        negative_store = self._negative_store
        if negative_store.count:
            for key in range(negative_store.max_key, negative_store.min_key - 1, -1):
                index = key - negative_store.offset
                if 0 <= index < len(negative_store.bins):
                    count = negative_store.bins[index]
                    if count:
                        ordered.append((-self._mapping.value(key), count))

        if self._zero_count:
            ordered.append((0.0, self._zero_count))

        positive_store = self._store
        if positive_store.count:
            for key in range(positive_store.min_key, positive_store.max_key + 1):
                index = key - positive_store.offset
                if 0 <= index < len(positive_store.bins):
                    count = positive_store.bins[index]
                    if count:
                        ordered.append((self._mapping.value(key), count))

        return ordered

    def _interval_for_key(self, store, key):
        # type: (Store, int) -> typing.Tuple[float, float]
        """Return the absolute-value interval represented by a stored bin."""
        alpha = self._relative_accuracy
        estimate = self._mapping.value(key)
        lower = estimate / (1.0 + alpha)
        upper = estimate / (1.0 - alpha)
        length = store.length()
        index = key - store.offset
        if getattr(store, "is_collapsed", False):
            if isinstance(store, CollapsingLowestDenseStore) and index == 0:
                lower = 0.0
            elif isinstance(store, CollapsingHighestDenseStore) and index == length - 1:
                lower = upper
                upper = float("inf")
        return lower, upper

    def _value_intervals(self):
        # type: () -> typing.Iterator[typing.Tuple[float, float, bool, float]]
        """Yield real-value intervals as ``(lower, upper, upper_inclusive, count)``.

        DDSketch buckets are half-open: positive buckets are ``(lower, upper]``
        and negative buckets are ``[lower, upper)``.  The ``upper_inclusive``
        flag records whether a value equal to ``lower`` can belong to the bucket.
        """
        for store, is_negative in (
            (self._negative_store, True),
            (self._store, False),
        ):
            if not store.count:
                continue
            for index, count in enumerate(store.bins):
                if not count:
                    continue
                key = index + store.offset
                lower, upper = self._interval_for_key(store, key)
                if is_negative:
                    yield -upper, -lower, True, count
                else:
                    yield lower, upper, False, count
        if self._zero_count:
            yield 0.0, 0.0, True, self._zero_count

    def _build_rank_index(self):
        # type: () -> typing.Tuple[typing.Tuple[typing.List[float], typing.List[float]], typing.Tuple[typing.List[float], typing.List[float]], typing.Tuple[typing.List[float], typing.List[float]]]
        """Build sorted event lists used by batch rank queries."""
        definite_events = []  # type: typing.List[typing.Tuple[float, float]]
        inclusive_upper_events = []  # type: typing.List[typing.Tuple[float, float]]
        strict_upper_events = []  # type: typing.List[typing.Tuple[float, float]]

        for lower, upper, upper_inclusive, count in self._value_intervals():
            definite_events.append((upper, count))
            if upper_inclusive:
                inclusive_upper_events.append((lower, count))
            else:
                strict_upper_events.append((lower, count))

        def make_index(events):
            # type: (typing.List[typing.Tuple[float, float]]) -> typing.Tuple[typing.List[float], typing.List[float]]
            events.sort(key=lambda item: item[0])
            coordinates = []  # type: typing.List[float]
            cumulative = [0.0]  # type: typing.List[float]
            for coordinate, count in events:
                coordinates.append(coordinate)
                cumulative.append(cumulative[-1] + count)
            return coordinates, cumulative

        return (
            make_index(definite_events),
            make_index(inclusive_upper_events),
            make_index(strict_upper_events),
        )

    def _rank_bounds_from_index(self, value, index):
        # type: (float, typing.Tuple[typing.Tuple[typing.List[float], typing.List[float]], typing.Tuple[typing.List[float], typing.List[float]], typing.Tuple[typing.List[float], typing.List[float]]]) -> RankBounds
        if value >= self._max:
            return RankBounds(self._count, self._count, self._count)
        if value < self._min:
            return RankBounds(0.0, 0.0, self._count)

        definite_coordinates, definite_cumulative = index[0]
        inclusive_coordinates, inclusive_cumulative = index[1]
        strict_coordinates, strict_cumulative = index[2]
        lower = definite_cumulative[bisect.bisect_right(definite_coordinates, value)]
        upper = (
            inclusive_cumulative[bisect.bisect_right(inclusive_coordinates, value)]
            + strict_cumulative[bisect.bisect_left(strict_coordinates, value)]
        )
        return RankBounds(lower, upper, self._count)

    # Convenient aliases used by gate integrations.
    get_quantile_values_batch = get_quantile_values
    get_quantile_values_at = get_quantile_values
    get_quantile_interval = get_quantile_bounds
    get_quantile_range = get_quantile_bounds
    get_quantile_confidence_interval = get_quantile_bounds
    get_quantile_confidence_bounds = get_quantile_bounds
    get_quantile_value_range = get_quantile_bounds
    get_quantile_value_confidence_interval = get_quantile_bounds
    get_quantile_value_bounds = get_quantile_bounds
    get_quantile_value_interval = get_quantile_bounds
    get_quantile_value_with_bounds = get_quantile_bounds
    classify_threshold = get_quantile_status
    evaluate_threshold = get_quantile_status
    query = get_quantile_status
    get_release_decision = get_quantile_status
    get_threshold_status = get_quantile_status
    get_threshold_classification = get_quantile_status
    get_quantile_value_status = get_quantile_status
    get_quantile_value_relation = get_quantile_status
    get_quantile_value_state = get_quantile_status
    get_quantile_state = get_quantile_status
    get_threshold_state = get_quantile_status
    classify_thresholds = get_quantile_relations
    evaluate_thresholds = get_quantile_relations
    query_thresholds = get_quantile_relations
    get_threshold_statuses = get_quantile_relations
    get_threshold_states = get_quantile_relations
    get_quantile_statuses = get_quantile_relations
    get_quantile_value_statuses = get_quantile_relations
    get_quantile_value_relations = get_quantile_relations
    get_threshold_results = get_quantile_relations
    get_quantile_value_evidence = get_quantile_evidence
    get_quantile_value_evidence_batch = get_quantile_evidence_batch
    is_threshold_exceeded = is_below_threshold
    is_quantile_below = is_below_threshold
    is_quantile_value_below = is_below_threshold
    allow_release = can_release
    auto_release_within = can_auto_release

    def merge(self, sketch):
        # type: (BaseDDSketch) -> None
        """Merge the given sketch into this one. After this operation, this sketch
        encodes the values that were added to both this and the input sketch.
        """
        if not self._mergeable(sketch):
            raise ValueError(
                "Cannot merge two DDSketches with different parameters, got %r and %r"
                % (self._mapping.gamma, sketch._mapping.gamma)
            )

        if sketch.count == 0:
            return

        if self._count == 0:
            self._copy(sketch)
            return

        # Merge the stores
        self._store.merge(sketch._store)
        self._negative_store.merge(sketch._negative_store)
        self._zero_count += sketch._zero_count

        # Merge summary stats
        self._count += sketch._count
        self._sum += sketch._sum
        if sketch._min < self._min:
            self._min = sketch._min
        if sketch._max > self._max:
            self._max = sketch._max

    def _mergeable(self, other):
        # type: (BaseDDSketch) -> bool
        """Two sketches can be merged only if their gammas are equal."""
        return self._mapping.gamma == other._mapping.gamma

    def _copy(self, sketch):
        # type: (BaseDDSketch) -> None
        """Copy the input sketch into this one"""
        self._store.copy(sketch._store)
        self._negative_store.copy(sketch._negative_store)
        self._zero_count = sketch._zero_count
        self._min = sketch._min
        self._max = sketch._max
        self._count = sketch._count
        self._sum = sketch._sum


class DDSketch(BaseDDSketch):
    """The default implementation of BaseDDSketch, with optimized memory usage at
    the cost of lower ingestion speed, using an unlimited number of bins. The
    number of bins will not exceed a reasonable number unless the data is
    distributed with tails heavier than any subexponential.
    (cf. http://www.vldb.org/pvldb/vol12/p2195-masson.pdf)
    """

    def __init__(self, relative_accuracy=None):
        # type: (Optional[float]) -> None
        # Make sure the parameters are valid
        if relative_accuracy is None:
            relative_accuracy = DEFAULT_REL_ACC

        mapping = LogarithmicMapping(relative_accuracy)
        store = DenseStore()
        negative_store = DenseStore()
        super(DDSketch, self).__init__(
            mapping=mapping,
            store=store,
            negative_store=negative_store,
            zero_count=0.0,
        )


class LogCollapsingLowestDenseDDSketch(BaseDDSketch):
    """Implementation of BaseDDSketch with optimized memory usage at the cost of
    lower ingestion speed, using a limited number of bins. When the maximum
    number of bins is reached, bins with lowest indices are collapsed, which
    causes the relative accuracy to be lost on the lowest quantiles. For the
    default bin limit, collapsing is unlikely to occur unless the data is
    distributed with tails heavier than any subexponential.
    (cf. http://www.vldb.org/pvldb/vol12/p2195-masson.pdf)
    """

    def __init__(self, relative_accuracy=None, bin_limit=None):
        # type: (Optional[float], Optional[int]) -> None
        # Make sure the parameters are valid
        if relative_accuracy is None:
            relative_accuracy = DEFAULT_REL_ACC

        if bin_limit is None or bin_limit < 0:
            bin_limit = DEFAULT_BIN_LIMIT

        mapping = LogarithmicMapping(relative_accuracy)
        store = CollapsingLowestDenseStore(bin_limit)
        negative_store = CollapsingLowestDenseStore(bin_limit)
        super(LogCollapsingLowestDenseDDSketch, self).__init__(
            mapping=mapping,
            store=store,
            negative_store=negative_store,
            zero_count=0.0,
        )


class LogCollapsingHighestDenseDDSketch(BaseDDSketch):
    """Implementation of BaseDDSketch with optimized memory usage at the cost of
    lower ingestion speed, using a limited number of bins. When the maximum
    number of bins is reached, bins with highest indices are collapsed, which
    causes the relative accuracy to be lost on the highest quantiles. For the
    default bin limit, collapsing is unlikely to occur unless the data is
    distributed with tails heavier than any subexponential.
    (cf. http://www.vldb.org/pvldb/vol12/p2195-masson.pdf)
    """

    def __init__(self, relative_accuracy=None, bin_limit=None):
        # type: (Optional[float], Optional[int]) -> None
        # Make sure the parameters are valid
        if relative_accuracy is None:
            relative_accuracy = DEFAULT_REL_ACC

        if bin_limit is None or bin_limit < 0:
            bin_limit = DEFAULT_BIN_LIMIT

        mapping = LogarithmicMapping(relative_accuracy)
        store = CollapsingHighestDenseStore(bin_limit)
        negative_store = CollapsingHighestDenseStore(bin_limit)
        super(LogCollapsingHighestDenseDDSketch, self).__init__(
            mapping=mapping,
            store=store,
            negative_store=negative_store,
            zero_count=0.0,
        )
