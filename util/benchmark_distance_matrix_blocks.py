"""Benchmark block streaming against the native compact distance matrix.

Run from the repository root::

    python util/benchmark_distance_matrix_blocks.py

The default workload uses 740 variable-length series and a block that covers
179,700 pairs (approximately 180,000).
"""
import argparse
import statistics
import time
import tracemalloc

import numpy as np

from dtaidistance import dtw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--series', type=int, default=740)
    parser.add_argument('--rows', type=int, default=600)
    parser.add_argument('--block-rows', type=int, default=64)
    parser.add_argument('--top-k', type=int, default=10)
    parser.add_argument('--min-length', type=int, default=8)
    parser.add_argument('--max-length', type=int, default=40)
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args()

    rng = np.random.default_rng(args.seed)
    lengths = rng.integers(args.min_length, args.max_length, size=args.series)
    series = [rng.normal(size=int(length)).astype(np.double) for length in lengths]
    block = ((0, args.rows), (0, args.rows))
    expected_pairs = args.rows * (args.rows - 1) // 2

    def native_compact():
        return dtw.distance_matrix(
            series, block=block, compact=True, use_c=True, parallel=False)

    def stream_from(dists, nb_series):
        return dtw.distance_matrix_blocks(
            dists=dists, nb_series=nb_series, block=block,
            block_rows=args.block_rows, top_k=args.top_k)

    def stream_series():
        return dtw.distance_matrix_blocks(
            series, block=block, block_rows=args.block_rows,
            top_k=args.top_k, use_c=True)

    # Warm up import/allocator paths before timing.
    compact = native_compact()
    for result in stream_from(compact, len(series)):
        pass
    for result in stream_series():
        pass

    native_times = []
    stream_times = []
    for _ in range(3):
        t0 = time.perf_counter()
        compact = native_compact()
        native_times.append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        for result in stream_from(compact, len(series)):
            pass
        stream_times.append(time.perf_counter() - t0)
    native_seconds = statistics.median(native_times)
    stream_seconds = statistics.median(stream_times)

    tracemalloc.start()
    tracemalloc.reset_peak()
    t0 = time.perf_counter()
    nb_blocks = 0
    nb_visited = 0
    max_block_seconds = 0
    previous = time.perf_counter()
    for result in stream_from(compact, len(series)):
        now = time.perf_counter()
        max_block_seconds = max(max_block_seconds, now - previous)
        previous = now
        nb_blocks += 1
        nb_visited += int(result.mask.sum())
    _, stream_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    tracemalloc.reset_peak()
    for result in stream_series():
        pass
    _, end_to_end_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    end_to_end_times = []
    for _ in range(3):
        t0 = time.perf_counter()
        for result in stream_series():
            pass
        end_to_end_times.append(time.perf_counter() - t0)
    end_to_end_seconds = statistics.median(end_to_end_times)

    print(f'compact entries: {len(compact)} (expected pairs: {expected_pairs})')
    print(f'visited entries: {nb_visited}, blocks: {nb_blocks}')
    print(f'native compact (median): {native_seconds:.3f}s')
    print(f'stream from compact: {stream_seconds:.3f}s, '
          f'extra peak: {stream_peak / 1024 / 1024:.2f} MiB, '
          f'ratio: {stream_seconds / native_seconds:.3f}, '
          f'max block: {max_block_seconds / native_seconds:.3f}x native')
    print(f'stream from series (median): {end_to_end_seconds:.3f}s, '
          f'extra peak: {end_to_end_peak / 1024 / 1024:.2f} MiB, '
          f'ratio: {end_to_end_seconds / native_seconds:.3f}')
    assert len(compact) == expected_pairs
    assert nb_visited == expected_pairs
    assert stream_peak < 8 * 1024 * 1024
    assert end_to_end_peak < 8 * 1024 * 1024


if __name__ == '__main__':
    main()
