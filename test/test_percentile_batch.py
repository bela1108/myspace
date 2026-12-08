'''Tests for ordered, evidence-aware batch percentile queries.'''
import json
import random
import time
import tracemalloc
from pathlib import Path

import pytest

from hdrh.histogram import HdrHistogram
from hdrh.percentile import PercentileRequest
from hdrh.percentile import PercentileStatus
from hdrh.percentile import merge_percentile_results


MATERIAL_PATH = Path(__file__).with_name('percentile_offline_material.material')


def load_material():
    with MATERIAL_PATH.open(encoding='utf-8') as material_file:
        return json.load(material_file)


def make_mixed_histogram():
    histogram = HdrHistogram(1, 1000, 3)
    histogram.record_value(0, 3)
    histogram.record_value(100, 2)
    histogram.record_value(200, 5)
    return histogram


def test_offline_material_matches_every_status():
    material = load_material()
    histogram = HdrHistogram.decode(material['encoded_histogram'])
    results = histogram.get_percentile_results(material['requests'])

    assert len(results) == len(material['expected'])
    for index, (result, expected) in enumerate(zip(results, material['expected'])):
        assert result.index == index
        assert result.percentile == expected['percentile']
        assert result.status == expected['status']
        assert result.value == expected['value']
        assert result.low == expected['low']
        assert result.high == expected['high']
        assert result.count_at_value == expected['count']
        assert result.cumulative_count == expected['cumulative']
        assert result.request['label'] == material['requests'][index]['label']

    empty = HdrHistogram.decode(material['empty_encoded_histogram'])
    empty_results = empty.get_percentile_results([0, 50, 100])
    for result, expected in zip(empty_results, material['empty_expected']):
        assert result.percentile == expected['percentile']
        assert result.status == expected['status']
        assert result.value == expected['value']
        assert not result.has_evidence


def test_missing_true_zero_and_nonzero_range_are_distinct():
    empty = HdrHistogram(1, 1000, 3)
    empty_results = empty.get_percentiles([0, 50, 100])
    assert [result.status for result in empty_results] == [
        PercentileStatus.MISSING, PercentileStatus.MISSING,
        PercentileStatus.MISSING]
    assert [result.value for result in empty_results] == [None, None, None]
    assert all(not result.has_evidence for result in empty_results)
    assert [result.legacy_value for result in empty_results] == [0, 0, 0]

    zeros = HdrHistogram(1, 1000, 3)
    zeros.record_value(0, 5)
    zero_results = zeros.get_percentiles([0, 50, 100])
    assert all(result.status == PercentileStatus.ZERO for result in zero_results)
    assert all(result.value == 0 for result in zero_results)
    assert all(result.interval == (0, 0) for result in zero_results)
    assert all(result.has_evidence for result in zero_results)

    mixed = make_mixed_histogram()
    mixed_results = mixed.get_percentiles([0, 35, 90])
    assert mixed_results[0].status == PercentileStatus.ZERO
    assert mixed_results[1].status == PercentileStatus.RANGE
    assert mixed_results[1].interval == (100, 100)
    assert mixed_results[1].count_at_value == 2
    assert mixed_results[2].status == PercentileStatus.RANGE
    assert mixed_results[2].interval == (200, 200)
    assert mixed_results[2].count_at_value == 5


def test_order_duplicates_invalid_and_original_parameters():
    histogram = make_mixed_histogram()
    requests = [
        90, 90, '90',
        {'percentile': 99, 'tag': 'row-99'},
        PercentileRequest(100, {'tag': 'row-100'}),
        101, -1, float('nan'), float('inf'), 'bad', None,
        {'tag': 'missing-rank'},
    ]
    results = histogram.get_percentile_results(requests)

    assert [result.index for result in results] == list(range(len(requests)))
    assert [result.request for result in results[:3]] == requests[:3]
    assert [result.percentile for result in results[:3]] == [90.0, 90.0, 90.0]
    assert all(result.value == results[0].value for result in results[:3])

    assert results[3].percentile == 99.0
    assert results[3]['tag'] == 'row-99'
    assert results[3].params == {'percentile': 99, 'tag': 'row-99'}
    assert results[4]['tag'] == 'row-100'

    for result in results[5:]:
        assert result.status == PercentileStatus.INVALID
        assert result.value is None
        assert result.error
    assert results[5].requested_percentile == 101
    assert results[6].requested_percentile == -1
    assert results[7].percentile is None


def test_batch_values_match_legacy_single_query():
    rng = random.Random(7)
    percentiles = [0, 0.1, 1, 5, 25, 50, 75, 90, 99, 99.9, 100]
    for _ in range(10):
        histogram = HdrHistogram(1, 1000000, 3)
        for _ in range(rng.randint(0, 3)):
            histogram.record_value(0)
        for _ in range(rng.randint(1, 40)):
            histogram.record_value(rng.randint(1, 1000000))

        results = histogram.get_percentiles(percentiles)
        for result in results:
            assert result.value == histogram.get_value_at_percentile(result.percentile)
        assert histogram.get_value_at_percentiles(percentiles) == [
            result.value for result in results]


def test_value_only_batch_keeps_missing_as_none():
    histogram = HdrHistogram(1, 1000, 3)
    assert histogram.get_percentile_values([0, 50, 100]) == [None, None, None]
    assert histogram.get_value_at_percentiles([0, 50, 100]) == [None, None, None]

    histogram.record_value(0, 2)
    assert histogram.get_percentile_values([0, 50, 100]) == [0, 0, 0]
    assert histogram.get_value_at_percentiles([0, 50, 100]) == [0, 0, 0]


def test_zero_shard_survives_merge_with_empty_material():
    zero = HdrHistogram(1, 1000, 3)
    zero.record_value(0, 5)
    zero_blob = zero.encode()
    empty = HdrHistogram(1, 1000, 3)

    merged = HdrHistogram(1, 1000, 3)
    merged.add(zero)
    merged.add(empty)
    assert merged.get_total_count() == 5
    assert merged.get_count_at_value(0) == 5
    assert all(result.status == PercentileStatus.ZERO
               for result in merged.get_percentiles([0, 50, 100]))

    merged = HdrHistogram(1, 1000, 3)
    merged.add(empty)
    merged.add(zero)
    assert merged.get_total_count() == 5
    assert all(result.status == PercentileStatus.ZERO
               for result in merged.get_percentiles([0, 50, 100]))

    merged = HdrHistogram(1, 1000, 3)
    merged.decode_and_add(zero_blob)
    merged.decode_and_add(empty.encode())
    assert merged.get_total_count() == 5
    assert all(result.status == PercentileStatus.ZERO
               for result in merged.get_percentiles([0, 50, 100]))

    empty_merged = HdrHistogram(1, 1000, 3)
    empty_merged.add(empty)
    empty_merged.decode_and_add(empty.encode())
    assert all(result.status == PercentileStatus.MISSING
               for result in empty_merged.get_percentiles([0, 50, 100]))


def test_zero_shard_survives_layout_fallback_merge():
    zero = HdrHistogram(1, 1000, 3, word_size=4)
    zero.record_value(0, 2)
    accumulator = HdrHistogram(1, 1000, 3, word_size=8)
    accumulator.add(zero)
    assert accumulator.get_total_count() == 2
    assert accumulator.get_count_at_value(0) == 2
    assert all(result.status == PercentileStatus.ZERO
               for result in accumulator.get_percentiles([0, 50, 100]))


def test_empty_shard_does_not_erase_nonzero_evidence():
    histogram = HdrHistogram(1, 1000, 3)
    histogram.record_value(100, 2)
    before_min = histogram.get_min_value()
    before_max = histogram.get_max_value()
    histogram.add(HdrHistogram(1, 1000, 3))
    assert histogram.get_min_value() == before_min
    assert histogram.get_max_value() == before_max
    assert histogram.get_total_count() == 2
    assert histogram.get_percentiles([50])[0].status == PercentileStatus.RANGE


def test_merge_percentile_reports_prefers_best_evidence():
    empty_report = HdrHistogram(1, 1000, 3).get_percentiles([50])
    zero_report = HdrHistogram(1, 1000, 3)
    zero_report.record_value(0, 2)
    zero_rows = zero_report.get_percentiles([50])
    range_report = HdrHistogram(1, 1000, 3)
    range_report.record_value(100, 2)
    range_rows = range_report.get_percentiles([50])

    assert merge_percentile_results([empty_report, zero_rows])[0].status == \
        PercentileStatus.ZERO
    assert merge_percentile_results([empty_report, zero_rows, range_rows])[0].status == \
        PercentileStatus.RANGE


def test_result_rows_are_json_friendly_and_preserve_request_data():
    request = {'percentile': 99, 'source': 'health-1'}
    result = make_mixed_histogram().get_percentiles([request])[0]
    row = result.as_dict()
    assert row['request'] is request
    assert row['params']['source'] == 'health-1'
    assert row['status'] == 'range'
    assert row['status_detail'] == 'nonzero_range'
    assert json.loads(json.dumps(row, default=str))['status'] == 'range'
    assert result == {'status': 'range', 'value': result.value}


def test_batch_extra_space_stays_within_budget():
    histogram = _make_health_summary(17)
    ranks = [index * 100.0 / 1499 for index in range(1500)]
    tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0]
    results = histogram.get_percentile_results(ranks)
    peak_extra = tracemalloc.get_traced_memory()[1] - baseline
    tracemalloc.stop()

    output_bytes = len(json.dumps([result.as_dict() for result in results], default=str))
    histogram_bytes = histogram.counts_len * histogram.word_size
    assert peak_extra <= 2 * (output_bytes + histogram_bytes), (
        'extra %d bytes for output %d and histogram %d' % (
            peak_extra, output_bytes, histogram_bytes))


def _make_health_summary(seed):
    rng = random.Random(seed)
    histogram = HdrHistogram(1, 1000000, 3)
    for _ in range(200):
        histogram.record_value(rng.randint(1, 1000000))
    return histogram


@pytest.mark.perf
def test_batch_query_is_at_least_4x_faster_than_per_call_scan():
    summaries = [_make_health_summary(seed) for seed in range(10)]
    ranks = [index * 100.0 / 1499 for index in range(1500)]

    for histogram in summaries:
        histogram.get_percentile_results(ranks)
    for histogram in summaries:
        histogram.get_value_at_percentile(ranks[0])

    start = time.perf_counter()
    for histogram in summaries:
        histogram.get_percentile_results(ranks)
    batch_elapsed = time.perf_counter() - start

    start = time.perf_counter()
    for histogram in summaries:
        for percentile in ranks:
            histogram.get_value_at_percentile(percentile)
    sequential_elapsed = time.perf_counter() - start

    assert batch_elapsed > 0
    assert sequential_elapsed >= batch_elapsed * 4, (
        'batch %.6fs sequential %.6fs' % (batch_elapsed, sequential_elapsed))
