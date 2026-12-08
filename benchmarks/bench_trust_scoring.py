"""Offline acceptance benchmark for placeholder-safe trust scoring.

Run directly with the repository virtual environment:

    .venv/bin/python benchmarks/bench_trust_scoring.py
"""

from __future__ import annotations

import json
import sys
import tracemalloc
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import trust_scoring as ts

SAMPLE_COUNT = 8192
DIMENSION = 16
SEED = 20261209
MEMORY_LIMIT_BYTES = 12 * ts.MEBIBYTE


def balanced_sizes(total: int, target: int) -> list[int]:
    chunk_count = min(
        total // 4,
        max((total + 255) // 256, round(total / target)),
    )
    base, remainder = divmod(total, chunk_count)
    sizes = [base + (1 if index < remainder else 0) for index in range(chunk_count)]
    assert all(4 <= size <= 256 for size in sizes)
    assert sum(sizes) == total
    return sizes


def partition(samples: np.ndarray, sizes: list[int]) -> list[np.ndarray]:
    chunks = []
    start = 0
    for size in sizes:
        chunks.append(samples[start : start + size])
        start += size
    assert start == len(samples)
    return chunks


def reference_scores(samples: np.ndarray, weights: np.ndarray) -> np.ndarray:
    return np.array(
        [ts.reference_linear_score(row, weights) for row in samples],
        dtype=np.float64,
    )


def run_acceptance() -> dict[str, object]:
    rng = np.random.default_rng(SEED)
    samples = rng.normal(size=(SAMPLE_COUNT, DIMENSION)).astype(np.float64)
    weights = np.linspace(-0.75, 0.75, DIMENSION, dtype=np.float64)
    reference = reference_scores(samples, weights)
    empty = np.empty((0, DIMENSION), dtype=np.float64)

    max_score_error = 0.0
    max_gradient_error = 0.0
    peak_bytes = 0
    checked_chunk_lengths: list[int] = []

    for target_size in range(4, 257):
        sizes = balanced_sizes(SAMPLE_COUNT, target_size)
        chunks = partition(samples, sizes)
        shards = [empty]
        for index, chunk in enumerate(chunks):
            shards.append(chunk)
            if index % max(1, len(chunks) // 10) == 0:
                shards.append(empty)
        shards.append(empty)

        tracemalloc.start(25)
        try:
            scores, gradients = ts.score_feature_shards(shards, weights)
            _, current_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        peak_bytes = max(peak_bytes, int(current_peak))
        max_score_error = max(
            max_score_error,
            float(np.max(np.abs(scores - reference))),
        )
        expected_gradients = np.broadcast_to(weights, (SAMPLE_COUNT, DIMENSION))
        max_gradient_error = max(
            max_gradient_error,
            float(np.max(np.abs(gradients - expected_gradients))),
        )
        checked_chunk_lengths.append(target_size)

    swap_order = np.random.default_rng(SEED + 1).permutation(SAMPLE_COUNT // 64)
    swapped_chunks = [samples[index * 64 : (index + 1) * 64] for index in swap_order]
    swapped_samples = np.concatenate(swapped_chunks, axis=0)
    swapped_reference = reference_scores(swapped_samples, weights)
    swapped_scores, swapped_gradients = ts.score_feature_shards([empty, *swapped_chunks, empty], weights)
    max_score_error = max(
        max_score_error,
        float(np.max(np.abs(swapped_scores - swapped_reference))),
    )
    max_gradient_error = max(
        max_gradient_error,
        float(np.max(np.abs(swapped_gradients - np.broadcast_to(weights, swapped_samples.shape)))),
    )

    memory_chunks = partition(samples, balanced_sizes(SAMPLE_COUNT, 256))
    tracemalloc.start(25)
    try:
        _, _ = ts.score_feature_shards([empty, *memory_chunks, empty], weights)
        _, memory_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    peak_bytes = max(peak_bytes, int(memory_peak))

    passed = max_score_error < 1e-9 and max_gradient_error < 1e-9 and peak_bytes < MEMORY_LIMIT_BYTES
    return {
        "sample_count": SAMPLE_COUNT,
        "dimension": DIMENSION,
        "seed": SEED,
        "chunk_length_range": [4, 256],
        "checked_target_lengths": len(checked_chunk_lengths),
        "swapped_batch_order": True,
        "empty_shards_swept": True,
        "max_score_error": max_score_error,
        "max_gradient_error": max_gradient_error,
        "tracemalloc_peak_bytes": peak_bytes,
        "tracemalloc_peak_mib": peak_bytes / ts.MEBIBYTE,
        "memory_limit_mib": 12.0,
        "passed": passed,
    }


def main() -> int:
    result = run_acceptance()
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
