'''Schedule-aware coordinated-omission correction.

A load generator normally plans one request per expected interval.  A long
request prevents later requests from being issued, and the resulting missing
measurements must be corrected.  An explicitly declared idle gap is different:
no request was planned there, so it must never be reported or compensated as a
missed planned request.

``CorrectionLedger`` keeps those cases separate while storing spans instead of
individual slots.  Counts use the schedule origin and arithmetic division, so a
gap spanning a million expected intervals costs the same as a one-interval gap
and occupies no per-slot memory.
'''
from __future__ import division

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class IntervalSpan:
    '''A half-open span of schedule ticks, ``[start, end)``.'''

    start: int
    end: int

    def __post_init__(self):
        if self.end < self.start:
            raise ValueError('span end must not precede span start')

    @property
    def length(self):
        return self.end - self.start

    def overlaps(self, other):
        return self.start < other.end and other.start < self.end

    def intersection(self, other):
        start = max(self.start, other.start)
        end = min(self.end, other.end)
        if end <= start:
            return None
        return IntervalSpan(start, end)

    def split(self, at):
        '''Split the span in the middle of an interval if requested.

        The resulting spans are contiguous and their union is exactly the
        original span.  No rounding to an interval boundary is performed; the
        slot arithmetic in ``CorrectionLedger`` remains additive for arbitrary
        split points.
        '''
        if not self.start <= at <= self.end:
            raise ValueError('split point must lie within the span')
        return (IntervalSpan(self.start, at), IntervalSpan(at, self.end))


@dataclass(frozen=True, slots=True)
class CorrectionSummary:
    '''A stable snapshot of scheduled-correction accounting.'''

    normal_samples: int
    missed_planned_samples: int
    explicit_gap_slots: int
    missed_spans: tuple
    gap_spans: tuple
    compensated_samples: int = 0

    @property
    def sampled_slots(self):
        return self.normal_samples + self.missed_planned_samples

    def rate_limit_ok(self, max_missed_samples):
        '''Decide using planned misses only; explicit gaps never count.'''
        if max_missed_samples < 0:
            raise ValueError('max_missed_samples must be non-negative')
        return self.missed_planned_samples <= max_missed_samples

    def decision(self, max_missed_samples):
        return 'allow' if self.rate_limit_ok(max_missed_samples) else 'deny'


def _merge_spans(spans):
    '''Return the union of spans as sorted, disjoint, non-adjacent spans.'''
    if not spans:
        return []
    ordered = sorted(spans, key=lambda span: (span.start, span.end))
    merged = [IntervalSpan(ordered[0].start, ordered[0].end)]
    for span in ordered[1:]:
        last = merged[-1]
        if span.start <= last.end:
            merged[-1] = IntervalSpan(last.start, max(last.end, span.end))
        else:
            merged.append(IntervalSpan(span.start, span.end))
    return merged


def _subtract_spans(spans, holes):
    '''Return ``spans`` with every part covered by ``holes`` removed.'''
    if not holes:
        return spans
    holes = _merge_spans(holes)
    result = []
    for span in spans:
        cursor = span.start
        for hole in holes:
            if hole.end <= cursor:
                continue
            if hole.start >= span.end:
                break
            if hole.start > cursor:
                result.append(IntervalSpan(cursor, min(hole.start, span.end)))
            cursor = max(cursor, hole.end)
            if cursor >= span.end:
                break
        if cursor < span.end:
            result.append(IntervalSpan(cursor, span.end))
    return result


class CorrectionLedger:
    '''Account for expected request slots under a fixed-interval schedule.

    The schedule consists of the ticks ``origin + k * expected_interval``.  A
    span counts the scheduled ticks whose start lies inside ``[start, end)``.
    Therefore splitting a span at any tick, including the middle of an expected
    interval, preserves both the total compensation count and the boundary
    union.

    Normal observations, provable misses, and explicit gaps are kept in
    separate accounts.  Misses are always intersected with the explicit gaps,
    so a slot can never be both "missed because work was stuck" and "idle by
    agreement".
    '''

    def __init__(self, expected_interval, origin=0, histogram=None):
        if not isinstance(expected_interval, int) or expected_interval <= 0:
            raise ValueError('expected_interval must be a positive integer')
        if not isinstance(origin, int):
            raise ValueError('origin must be an integer')
        self._expected_interval = expected_interval
        self.origin = origin
        self.histogram = histogram
        self._normal_samples = 0
        self._compensated_samples = 0
        self._missed = []
        self._gaps = []
        self._cache = None

    def _invalidate(self):
        self._cache = None

    @property
    def expected_interval(self):
        return self._expected_interval

    def interval_count(self, start, end=None):
        '''Count scheduled slots whose start lies in ``[start, end)``.'''
        if end is None:
            span = start
            if not isinstance(span, IntervalSpan):
                raise ValueError('end is required when start is not a span')
            start, end = span.start, span.end
        elif isinstance(start, IntervalSpan):
            raise ValueError('end must be omitted when start is a span')
        if end < start:
            raise ValueError('end must not precede start')
        interval = self._expected_interval
        # ceil((x - origin) / interval), written with integer floor division so
        # it also works for timelines that begin before the origin.  The
        # difference is additive, so arbitrary mid-interval splits preserve the
        # count exactly.
        end_index = -((self.origin - end) // interval)
        start_index = -((self.origin - start) // interval)
        return end_index - start_index

    def add_sample(self, tick=None, value=None, count=1):
        '''Account for an actual (normal) observed request sample.

        ``tick`` is optional and is accepted so callers can keep the schedule
        timeline next to the observation.  The ledger does not infer misses
        from latency automatically because only the caller knows whether a gap
        was planned; use :meth:`add_missed` or :meth:`add_completion` for that.
        If a histogram was supplied, the actual value is recorded normally.
        '''
        if value is None:
            value = tick
        if count < 0:
            raise ValueError('count must be non-negative')
        self._normal_samples += count
        if self.histogram is not None and count:
            self.histogram.record_value(value, count)
        self._invalidate()
        return self

    record_sample = add_sample

    def add_completion(self, start, value, count=1, gap=None):
        '''Account for one completed request and its implied blocked slots.

        The actual sample is recorded normally.  Expected ticks strictly after
        this request's scheduled slot and before completion are marked as
        missed planned slots, unless covered by ``gap`` (an ``IntervalSpan`` or
        ``(start, end)`` pair).  Explicit gaps therefore remain visible but are
        excluded from the miss account and from the rate-limit decision.
        '''
        if count < 0:
            raise ValueError('count must be non-negative')
        self.add_sample(start, value, count=count)
        end = start + value
        miss_start = start + self._expected_interval
        if miss_start < end:
            self.add_missed(miss_start, end)
        if gap is not None:
            self.add_gap(gap)
        return self

    def add_missed(self, start, end=None):
        '''Mark planned request slots as provably missed.'''
        span = self._coerce_span(start, end)
        if span.length:
            self._missed.append(span)
        self._invalidate()
        return self

    record_missed = add_missed

    def add_gap(self, start, end=None):
        '''Mark an explicit, agreed idle span.  It is never a planned miss.'''
        span = self._coerce_span(start, end)
        if span.length:
            self._gaps.append(span)
        self._invalidate()
        return self

    mark_gap = add_gap
    record_gap = add_gap

    def add_batch(self, start, end, samples=(), missed=(), gaps=()):
        '''Add all evidence belonging to a batch half-open span.

        ``samples`` is an iterable of ``(tick, value)`` pairs; ``missed`` and
        ``gaps`` accept spans or ``(start, end)`` pairs.  Anything outside the
        batch span is clipped, so splitting a batch at any tick produces the
        same union of evidence as adding it in one piece.
        '''
        batch = self._coerce_span(start, end)
        for tick, value in samples:
            if batch.start <= tick < batch.end:
                self.add_sample(tick, value)
        for item in missed:
            clipped = batch.intersection(self._coerce_span(item))
            if clipped is not None:
                self.add_missed(clipped)
        for item in gaps:
            clipped = batch.intersection(self._coerce_span(item))
            if clipped is not None:
                self.add_gap(clipped)
        return self

    def split_add(self, start, end, at, samples=(), missed=(), gaps=()):
        '''Add a batch by splitting it in the middle of an interval.

        This convenience method exists to make boundary behavior explicit:
        callers that receive a split batch can simply use :meth:`add_batch` on
        each part, and the ledger must produce the same account.
        '''
        if not start <= at <= end:
            raise ValueError('split point must lie within the batch')
        samples = tuple(samples)
        missed = tuple(missed)
        gaps = tuple(gaps)
        self.add_batch(start, at, samples=samples, missed=missed, gaps=gaps)
        self.add_batch(at, end, samples=samples, missed=missed, gaps=gaps)
        return self

    def summary(self):
        '''Return a cached immutable snapshot of the current accounts.'''
        if self._cache is not None:
            return self._cache
        gaps = _merge_spans(self._gaps)
        missed = _subtract_spans(_merge_spans(self._missed), gaps)
        missed = tuple(_merge_spans(missed))
        gaps = tuple(gaps)
        summary = CorrectionSummary(
            normal_samples=self._normal_samples,
            missed_planned_samples=sum(self.interval_count(span)
                                       for span in missed),
            explicit_gap_slots=sum(self.interval_count(span)
                                   for span in gaps),
            missed_spans=missed,
            gap_spans=gaps,
            compensated_samples=self._compensated_samples)
        self._cache = summary
        return summary

    def rate_limit_ok(self, max_missed_samples):
        '''Allow or deny using only provably missed planned samples.'''
        return self.summary().rate_limit_ok(max_missed_samples)

    def decision(self, max_missed_samples):
        return self.summary().decision(max_missed_samples)

    def apply_corrections(self, histogram=None, value=None, count=1):
        '''Record synthetic samples for all missed planned slots.

        Explicit gaps are absent from the miss spans, so they cannot increase
        the number of synthetic samples.  Recording is performed by the
        histogram's bulk correction path; the cost depends on the histogram's
        bucket range, not on the number of missed intervals.
        '''
        if histogram is None:
            histogram = self.histogram
        if histogram is None:
            raise ValueError('a histogram is required')
        if value is None:
            raise ValueError('a compensation value is required')
        missed = self.summary().missed_planned_samples
        if not missed:
            return 0
        histogram.record_corrected_series(value,
                                          self._expected_interval,
                                          missed,
                                          count)
        self._compensated_samples += missed * count
        self._invalidate()
        return missed

    def reset(self):
        self._normal_samples = 0
        self._compensated_samples = 0
        self._missed = []
        self._gaps = []
        self._invalidate()

    def _coerce_span(self, start, end=None):
        if isinstance(start, IntervalSpan):
            if end is not None:
                raise ValueError('end must be omitted when start is a span')
            return start
        if end is None and isinstance(start, (tuple, list)):
            if len(start) != 2:
                raise ValueError('a span pair must contain start and end')
            start, end = start
        if end is None:
            raise ValueError('end is required')
        return IntervalSpan(start, end)
