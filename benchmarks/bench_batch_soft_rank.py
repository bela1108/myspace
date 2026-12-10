#!/usr/bin/env python3
"""Benchmark the 5,000 x 51 soft-ranking workload from the task.

The fixture is the same fixed-seed reversed view used by the original probe:

    rng = np.random.default_rng(11)
    values = rng.normal(size=(5000, 51))[:, ::-1]
    values.strides == (408, -8)

The baseline is the warmed one-dimensional SoftRank loop.  The optimized path
runs the fused forward/VJP kernel in one call.  Memory is reported with
tracemalloc and excludes the input/upstream arrays and the returned rank and
gradient arrays.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import time
import tracemalloc

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")
os.environ.setdefault("NUMBA_NUM_THREADS", "1")

import numpy as np

from fast_soft_sort.batch_ops import batch_soft_rank, warmup_batch_soft_rank
from fast_soft_sort.numpy_ops import SoftRank


def make_workload(rows: int = 5000, width: int = 51):
  rng = np.random.default_rng(11)
  values = rng.normal(size=(rows, width))[:, ::-1]
  upstream = np.random.default_rng(12).normal(size=values.shape)
  return values, upstream


def baseline_forward(values: np.ndarray) -> np.ndarray:
  return np.stack([SoftRank(row).compute() for row in values], axis=0)


def optimized_forward_backward(
    values: np.ndarray,
    upstream: np.ndarray,
    chunk_size: int,
):
  return batch_soft_rank(
      values,
      grad_output=upstream,
      chunk_size=chunk_size,
  )


def measure(function, repeats: int, warmups: int):
  for _ in range(warmups):
    function()
  samples = []
  for _ in range(repeats):
    start = time.perf_counter()
    function()
    samples.append((time.perf_counter() - start) * 1_000.0)
  return {
      "min_ms": min(samples),
      "median_ms": statistics.median(samples),
      "mean_ms": statistics.mean(samples),
      "samples_ms": samples,
  }


def measure_work_memory(values, upstream, chunk_size):
  warmup_batch_soft_rank(width=values.shape[1])
  tracemalloc.start(25)
  try:
    result = optimized_forward_backward(values, upstream, chunk_size)
    _, peak_bytes = tracemalloc.get_traced_memory()
  finally:
    tracemalloc.stop()

  final_bytes = int(result.ranks.nbytes + result.grads.nbytes)
  work_peak_bytes = max(0, peak_bytes - final_bytes)
  return {
      "tracemalloc_peak_bytes": int(peak_bytes),
      "final_rank_and_grad_bytes": final_bytes,
      "tracked_work_peak_after_final_output_exclusion_bytes":
          int(work_peak_bytes),
      "tracked_work_peak_after_final_output_exclusion_mib":
          work_peak_bytes / (1024 ** 2),
  }


def main():
  parser = argparse.ArgumentParser()
  parser.add_argument("--rows", type=int, default=5000)
  parser.add_argument("--width", type=int, default=51)
  parser.add_argument("--repeats", type=int, default=31)
  parser.add_argument("--warmups", type=int, default=5)
  parser.add_argument("--chunk-size", type=int, default=256)
  parser.add_argument("--check", action="store_true")
  args = parser.parse_args()

  values, upstream = make_workload(args.rows, args.width)
  warmup_batch_soft_rank(width=args.width)
  baseline_forward(values[:2])
  optimized_forward_backward(values[:2], upstream[:2], args.chunk_size)

  baseline = measure(
      lambda: baseline_forward(values), args.repeats, args.warmups)
  optimized = measure(
      lambda: optimized_forward_backward(values, upstream, args.chunk_size),
      args.repeats,
      args.warmups,
  )
  memory = measure_work_memory(values, upstream, args.chunk_size)

  ratio_min = optimized["min_ms"] / baseline["min_ms"]
  ratio_median = optimized["median_ms"] / baseline["median_ms"]
  report = {
      "shape": list(values.shape),
      "strides": list(values.strides),
      "chunk_size": args.chunk_size,
      "baseline_row_forward": baseline,
      "optimized_fused_forward_backward": optimized,
      "optimized_over_baseline_min_ratio": ratio_min,
      "optimized_over_baseline_median_ratio": ratio_median,
      "threshold_ratio": 1.0 / 3.0,
      "memory": memory,
      "memory_limit_mib": 8.0,
      "passes_time_threshold": ratio_min < (1.0 / 3.0),
      "passes_memory_threshold":
          memory["tracked_work_peak_after_final_output_exclusion_mib"] < 8.0,
  }
  print(json.dumps(report, indent=2, sort_keys=True))

  if args.check and not (
      report["passes_time_threshold"] and report["passes_memory_threshold"]):
    raise SystemExit(1)


if __name__ == "__main__":
  main()
