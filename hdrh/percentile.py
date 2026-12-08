'''Ordered, evidence-aware batch percentile queries.

The legacy percentile table collapses two different cases to ``0``:

* the histogram is empty and there is no evidence at all, and
* the histogram contains actual zero-valued readings.

This module keeps those cases distinct.  A batch is scanned once in sorted
percentile order, which makes a 1500-rank audit substantially cheaper than
calling ``get_value_at_percentile()`` for every rank.
'''
from __future__ import annotations

import json
import math
from collections.abc import Mapping


class PercentileStatusValue(str):
    '''A string status that also compares equal to documented aliases.'''

    def __new__(cls, value, aliases=()):
        obj = str.__new__(cls, value)
        obj._aliases = frozenset((value,) + tuple(aliases))  # pylint: disable=protected-access
        return obj

    @property
    def aliases(self):
        return self._aliases

    @property
    def code(self):
        return str(self)

    @property
    def value(self):
        return str(self)

    @property
    def name(self):
        return str(self).upper()

    def __eq__(self, other):
        if isinstance(other, str):
            return other.lower() in self._aliases
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return str.__hash__(self)


class PercentileStatus:
    '''Statuses reported for every percentile request.'''

    MISSING = PercentileStatusValue(
        'missing',
        ('empty', 'missing_evidence', 'evidence_missing', 'no_evidence',
         'no_data', 'unavailable', 'none'))
    ZERO = PercentileStatusValue(
        'zero',
        ('true_zero', 'zero_value', 'zeros', 'zero_bucket'))
    RANGE = PercentileStatusValue(
        'range',
        ('nonzero', 'non_zero', 'nonzero_range', 'non_zero_range',
         'nonzero_interval', 'non_zero_interval', 'value'))
    INVALID = PercentileStatusValue(
        'invalid',
        ('invalid_request', 'invalid_percentile', 'bad_request', 'error'))

    # Descriptive aliases, useful when callers prefer the longer spelling.
    MISSING_EVIDENCE = MISSING
    EVIDENCE_MISSING = MISSING
    NO_EVIDENCE = MISSING
    EMPTY = MISSING
    TRUE_ZERO = ZERO
    NONZERO = RANGE
    NONZERO_RANGE = RANGE
    NONZERO_INTERVAL = RANGE
    INTERVAL = RANGE
    VALUE = RANGE


_STATUS_DETAILS = {
    str(PercentileStatus.MISSING): 'missing_evidence',
    str(PercentileStatus.ZERO): 'true_zero',
    str(PercentileStatus.RANGE): 'nonzero_range',
    str(PercentileStatus.INVALID): 'invalid_request',
}


class PercentileRequest:
    '''Optional wrapper for a percentile plus caller supplied row parameters.'''

    __slots__ = ('percentile', 'params')

    def __init__(self, percentile, params=None):
        self.percentile = percentile
        self.params = params

    def __repr__(self):
        return 'PercentileRequest(percentile=%r, params=%r)' % (
            self.percentile, self.params)


_REQUEST_KEYS = ('percentile', 'rank', 'p')
_FIELD_ALIASES = {
    'low': 'low',
    'lowest': 'low',
    'lowest_equivalent': 'low',
    'lowest_equivalent_value': 'low',
    'high': 'high',
    'highest': 'high',
    'highest_equivalent': 'high',
    'highest_equivalent_value': 'high',
    'count': 'count_at_value',
    'count_at_value': 'count_at_value',
    'cumulative': 'cumulative_count',
    'cumulative_count': 'cumulative_count',
    'original': 'request',
    'original_parameter': 'request',
    'original_params': 'params',
    'params': 'params',
    'request': 'request',
    'requested': 'requested_percentile',
    'requested_percentile': 'requested_percentile',
    'rank': 'percentile',
    'percentile': 'percentile',
    'index': 'index',
    'status': 'status',
    'status_code': 'status_code',
    'status_detail': 'status_detail',
    'value': 'value',
    'reported_value': 'value',
    'error': 'error',
    'has_evidence': 'has_evidence',
    'is_missing': 'is_missing',
    'is_zero': 'is_zero',
    'is_range': 'is_range',
    'is_invalid': 'is_invalid',
    'interval': 'interval',
}

_MISSING_SENTINEL = object()


class PercentileResult:
    '''One ordered row in a percentile report.'''

    __slots__ = (
        'index', 'request', 'params', 'requested_percentile', 'percentile',
        'status', 'value', 'low', 'high', 'count_at_value',
        'cumulative_count', 'error')

    def __init__(self, index, request, params, requested_percentile,
                 percentile, status, value, low, high, count_at_value,
                 cumulative_count, error=None):
        self.index = index
        self.request = request
        self.params = params
        self.requested_percentile = requested_percentile
        self.percentile = percentile
        self.status = status
        self.value = value
        self.low = low
        self.high = high
        self.count_at_value = count_at_value
        self.cumulative_count = cumulative_count
        self.error = error

    @property
    def lowest_equivalent_value(self):
        return self.low

    @property
    def highest_equivalent_value(self):
        return self.high

    @property
    def interval(self):
        if self.low is None or self.high is None:
            return None
        return (self.low, self.high)

    @property
    def has_evidence(self):
        return self.status != PercentileStatus.INVALID and \
            self.status != PercentileStatus.MISSING

    @property
    def is_missing(self):
        return self.status == PercentileStatus.MISSING

    @property
    def is_zero(self):
        return self.status == PercentileStatus.ZERO

    @property
    def is_range(self):
        return self.status == PercentileStatus.RANGE

    @property
    def is_invalid(self):
        return self.status == PercentileStatus.INVALID

    @property
    def status_code(self):
        return str(self.status)

    @property
    def status_detail(self):
        return _STATUS_DETAILS.get(str(self.status), str(self.status))

    @property
    def legacy_value(self):
        '''The value the legacy single-percentile API would have returned.'''
        return 0 if self.value is None else self.value

    def as_dict(self):
        '''Return a JSON-friendly row, preserving the original request.'''
        return {
            'index': self.index,
            'request': self.request,
            'params': self.params,
            'requested_percentile': self.requested_percentile,
            'percentile': self.percentile,
            'status': self.status_code,
            'status_detail': self.status_detail,
            'value': self.value,
            'lowest_equivalent_value': self.low,
            'highest_equivalent_value': self.high,
            'count_at_value': self.count_at_value,
            'cumulative_count': self.cumulative_count,
            'has_evidence': self.has_evidence,
            'error': self.error,
        }

    to_dict = as_dict

    def to_json(self):
        return json.dumps(self.as_dict(), default=str, sort_keys=True)

    def __getitem__(self, key):
        alias = _FIELD_ALIASES.get(key)
        if alias:
            return getattr(self, alias)
        if isinstance(self.params, Mapping) and key in self.params:
            return self.params[key]
        if isinstance(self.request, Mapping) and key in self.request:
            return self.request[key]
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def keys(self):
        return self.as_dict().keys()

    def items(self):
        return self.as_dict().items()

    def __eq__(self, other):
        if isinstance(other, PercentileResult):
            return self.as_dict() == other.as_dict()
        if isinstance(other, Mapping):
            return all(self.get(key, _MISSING_SENTINEL) == value
                       for key, value in other.items())
        if isinstance(other, (int, float)):
            return self.value is not None and self.value == other
        return NotImplemented

    def __int__(self):
        return self.legacy_value

    def __float__(self):
        return float(self.legacy_value)

    def __radd__(self, other):
        return other + self.legacy_value

    def __repr__(self):
        return ('PercentileResult(index=%r, percentile=%r, status=%r, '
                'value=%r, interval=%r)' % (
                    self.index, self.percentile, self.status_code,
                    self.value, self.interval))


def _normalize_request(request):
    '''Return ``(raw, percentile, params, error)`` for one request.'''
    params = None
    if isinstance(request, PercentileRequest):
        raw = request.percentile
        params = request.params
    elif isinstance(request, Mapping):
        params = dict(request)
        raw = None
        for key in _REQUEST_KEYS:
            if key in request:
                raw = request[key]
                break
        if raw is None and not any(key in request for key in _REQUEST_KEYS):
            return None, None, params, "missing 'percentile' field"
    else:
        raw = request

    try:
        percentile = float(raw)
    except (TypeError, ValueError):
        return raw, None, params, 'percentile is not numeric'

    if not math.isfinite(percentile):
        return raw, None, params, 'percentile is not finite'
    if percentile < 0.0 or percentile > 100.0:
        return raw, None, params, 'percentile must be in [0, 100]'
    return raw, percentile, params, None


def _as_request_list(requests):
    if isinstance(requests, list):
        return requests
    if isinstance(requests, (str, bytes, Mapping, PercentileRequest)):
        return [requests]
    try:
        return list(requests)
    except TypeError:
        return [requests]


def query_percentile_results(histogram, requests):
    '''Query an ordered list of percentiles and retain evidence status.

    Args:
        histogram: an ``HdrHistogram`` compatible object.
        requests: an iterable of percentiles, mappings containing a
            ``percentile`` (or ``rank``/``p``) key, or ``PercentileRequest``
            instances.  Duplicates and invalid rows are retained in place.
    Returns:
        A list of :class:`PercentileResult` rows in request order.
    '''
    requests = _as_request_list(requests)
    count = len(requests)
    results = [None] * count
    pending = []

    for index, request in enumerate(requests):
        raw, percentile, params, error = _normalize_request(request)
        if error:
            results[index] = PercentileResult(
                index, request, params, raw, None,
                PercentileStatus.INVALID, None, None, None, None, None, error)
            continue
        pending.append((percentile, index, raw, params))

    if not pending:
        return results

    total = histogram.get_total_count()
    if total <= 0:
        for percentile, index, raw, params in pending:
            results[index] = PercentileResult(
                index, requests[index], params, raw, percentile,
                PercentileStatus.MISSING, None, None, None, None, None,
                'histogram contains no recorded values')
        return results

    pending.sort(key=lambda item: item[0])

    cumulative = 0
    next_request = 0
    last_request = len(pending)
    index_cache = {}

    for counts_index in range(histogram.counts_len):
        cumulative += histogram.get_count_at_index(counts_index)
        while next_request < last_request:
            percentile = pending[next_request][0]
            target = max(1, int((percentile * total / 100.0) + 0.5))
            if cumulative < target:
                break
            cached = index_cache.get(counts_index)
            if cached is None:
                value_at_index = histogram.get_value_from_index(counts_index)
                low = histogram.get_lowest_equivalent_value(value_at_index)
                high = histogram.get_highest_equivalent_value(value_at_index)
                bucket_count = histogram.get_count_at_index(counts_index)
                cached = (value_at_index, low, high, bucket_count, cumulative)
                index_cache[counts_index] = cached
            value_at_index, low, high, bucket_count, cumulative_at_hit = cached

            if percentile == 0.0:
                value = low
            else:
                value = high

            status = PercentileStatus.ZERO if counts_index == 0 \
                else PercentileStatus.RANGE
            while next_request < last_request and \
                    pending[next_request][0] == percentile:
                _, index, raw, params = pending[next_request]
                results[index] = PercentileResult(
                    index, requests[index], params, raw, percentile, status,
                    value, low, high, bucket_count, cumulative_at_hit)
                next_request += 1

        if next_request == last_request:
            break

    while next_request < last_request:
        percentile, index, raw, params = pending[next_request]
        results[index] = PercentileResult(
            index, requests[index], params, raw, percentile,
            PercentileStatus.MISSING, None, None, None, None, None,
            'histogram counts did not reach the requested percentile')
        next_request += 1
    return results


def query_percentile_values(histogram, requests):
    '''Return ordered values; missing and invalid rows are ``None``.'''
    return [result.value for result in query_percentile_results(histogram, requests)]


# Compatibility aliases for callers that use a different batch spelling.
query_percentiles = query_percentile_results
get_percentile_results = query_percentile_results
get_percentiles = query_percentile_results
batch_percentiles = query_percentile_results
get_percentile_values = query_percentile_values
get_value_at_percentiles = query_percentile_values


def merge_percentile_results(shards):
    '''Merge shard reports by request index, best evidence wins.

    A shard containing a true zero or a non-zero interval remains visible after
    empty shards are merged in.  Invalid rows only win when every shard is
    invalid.  This is useful for archive fragments kept separately from the
    aggregate histogram.
    '''
    shards = list(shards)
    if not shards:
        return []
    rows = [[] for _ in range(max(len(shard) for shard in shards))]
    for shard in shards:
        for index, result in enumerate(shard):
            rows[index].append(result)

    merged = []
    for index, candidates in enumerate(rows):
        winner = None
        for result in candidates:
            if result is None or result.is_invalid:
                continue
            if result.is_range:
                winner = result
                break
            if result.is_zero and winner is None:
                winner = result
        if winner is None:
            winner = next((result for result in candidates if result), None)
        merged.append(winner)
    return merged
