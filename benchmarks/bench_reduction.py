"""Benchmark exact shard settlement against unordered consumption.

The cancellation-heavy workload contains 5,400 contributions whose exact sum
is 1,800.  Slow chunks exercise the streaming reduction while preserving the
same result for different chunk sizes and worker counts.
"""

import statistics
import time

from joblib import Parallel, delayed, settle_contributions


N_SHARDS = 5400
VALUES = [1e16, 1.0, -1e16] * (N_SHARDS // 3)


def slow_chunk(start, stop, delay=0.003):
    time.sleep(delay)
    return [(index, VALUES[index]) for index in range(start, stop)]


def consume_unordered(parallel, ranges):
    total = 0.0
    for batch in parallel(
        delayed(slow_chunk)(start, stop, delay)
        for start, stop, delay in ranges
    ):
        total = sum((value for _, value in batch), total)
    return total


def settle_unordered(parallel, ranges):
    stream = parallel(
        delayed(slow_chunk)(start, stop, delay)
        for start, stop, delay in ranges
    )
    return settle_contributions(stream, expected_ids=range(N_SHARDS))


def bench(n_jobs, chunk_size, repeats):
    ranges = [
        (
            start,
            min(start + chunk_size, N_SHARDS),
            0.012 if index % 5 == 0 else 0.001,
        )
        for index, start in enumerate(range(0, N_SHARDS, chunk_size))
    ]
    parallel = Parallel(
        n_jobs=n_jobs,
        backend="threading",
        return_as="generator_unordered",
    )
    baseline_times = []
    settlement_times = []
    for _ in range(repeats):
        start = time.perf_counter()
        consume_unordered(parallel, ranges)
        baseline_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        settlement = settle_unordered(parallel, ranges)
        settlement_times.append(time.perf_counter() - start)

    baseline = statistics.median(baseline_times)
    settled = statistics.median(settlement_times)
    throughput = baseline / settled if settled else 0.0
    print(
        f"n_jobs={n_jobs} chunk_size={chunk_size} "
        f"baseline={baseline:.3f}s settlement={settled:.3f}s "
        f"throughput={throughput:.2%} value={settlement.value} "
        f"status={settlement.status}"
    )
    return throughput, settlement


if __name__ == "__main__":
    for n_jobs in (1, 2, 4):
        for chunk_size in (50, 100, 300):
            bench(n_jobs, chunk_size, repeats=5)
