#!/usr/bin/env python
'''Single-process benchmark for the ordered batch percentile query.

Default workload: 100 health summaries, 1500 fixed percentile ranks each.
The baseline is the legacy one-rank-at-a-time bucket scan.  The benchmark
fails if the batch query is less than four times faster.
'''
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hdrh.histogram import HdrHistogram


def build_summaries(count, values_per_summary, max_value):
    summaries = []
    for seed in range(count):
        rng = random.Random(seed)
        histogram = HdrHistogram(1, max_value, 3)
        for _ in range(values_per_summary):
            histogram.record_value(rng.randint(1, max_value))
        summaries.append(histogram)
    return summaries


def fixed_ranks(count):
    if count == 1:
        return [0.0]
    return [index * 100.0 / (count - 1) for index in range(count)]


def measure_batch(summaries, ranks):
    start = time.perf_counter()
    for histogram in summaries:
        histogram.get_percentile_results(ranks)
    return time.perf_counter() - start


def measure_sequential(summaries, ranks):
    start = time.perf_counter()
    for histogram in summaries:
        for percentile in ranks:
            histogram.get_value_at_percentile(percentile)
    return time.perf_counter() - start


def measure_memory(histogram, ranks):
    tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0]
    results = histogram.get_percentile_results(ranks)
    peak_extra = tracemalloc.get_traced_memory()[1] - baseline
    tracemalloc.stop()
    output_bytes = len(json.dumps([result.as_dict() for result in results], default=str))
    histogram_bytes = histogram.counts_len * histogram.word_size
    budget = 2 * (output_bytes + histogram_bytes)
    return peak_extra, budget


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summaries', type=int, default=100)
    parser.add_argument('--percentiles', type=int, default=1500)
    parser.add_argument('--values-per-summary', type=int, default=200)
    parser.add_argument('--max-value', type=int, default=1000000)
    parser.add_argument('--minimum-speedup', type=float, default=4.0)
    args = parser.parse_args(argv)

    summaries = build_summaries(args.summaries, args.values_per_summary,
                                args.max_value)
    ranks = fixed_ranks(args.percentiles)

    # Warm both paths so import/CPU scaling noise does not dominate.
    summaries[0].get_percentile_results(ranks[:10])
    for percentile in ranks[:10]:
        summaries[0].get_value_at_percentile(percentile)

    batch_elapsed = measure_batch(summaries, ranks)
    sequential_elapsed = measure_sequential(summaries, ranks)
    speedup = sequential_elapsed / batch_elapsed if batch_elapsed else float('inf')
    peak_extra, budget = measure_memory(summaries[0], ranks)

    print('summaries=%d ranks=%d values_per_summary=%d' % (
        args.summaries, args.percentiles, args.values_per_summary))
    print('batch_seconds=%.6f sequential_seconds=%.6f speedup=%.2fx' % (
        batch_elapsed, sequential_elapsed, speedup))
    print('peak_extra_bytes=%d budget_bytes=%d memory_ratio=%.2f' % (
        peak_extra, budget, peak_extra / budget if budget else float('inf')))

    if speedup < args.minimum_speedup:
        print('FAIL: speedup %.2fx is below %.2fx' % (speedup, args.minimum_speedup))
        return 1
    if peak_extra > budget:
        print('FAIL: extra space exceeds two times output plus histogram')
        return 1
    print('OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
