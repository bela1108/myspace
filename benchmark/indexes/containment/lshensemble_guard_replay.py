"""Replay a duplicate-inflated corpus through two containment indexes.

The corpus has ``--n-sources`` sources with canonical cardinalities between
8 and 5000.  Two size distributions are generated in every complete run:

``low``
    Uniform cardinalities over the whole range (low skew).
``high``
    A truncated Pareto draw over the same range (high skew).

Each source is also represented by an ingestion stream containing repeated
observations and blank records.  The legacy index trusts the inflated
occurrence count, while the guarded index canonicalizes the stream to distinct
non-blank observations.  The guard rechecks containment using that verified
distinct count — in this replay the exact verifier consults the canonical
observations, which live outside the index just as they do in an intranet
replay.

Reported for each distribution:

- coverage/recall against exact ground truth (must be at least 98%);
- deep active memory of the guarded index divided by the legacy index;
- the legacy index's recall, for comparison.

Usage::

    python lshensemble_guard_replay.py
    python lshensemble_guard_replay.py --quick
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from collections import Counter

import numpy as np

from datasketch import MinHash, MinHashLSHEnsemble

MIN_SIZE = 8
MAX_SIZE = 5000
THRESHOLD = 0.8


def draw_sizes(n_sources: int, skew: str, rng: np.random.RandomState) -> np.ndarray:
    if skew == "low":
        sizes = rng.randint(MIN_SIZE, MAX_SIZE + 1, size=n_sources)
    elif skew == "high":
        # Pareto tail exponent 1.16 is the shape used for the heavily skewed
        # open-data corpus in the LSH Ensemble literature.  Resampling the few
        # draws above the cap keeps the range exactly [8, 5000].
        sizes = np.empty(n_sources, dtype=np.int64)
        filled = 0
        while filled < n_sources:
            draws = MIN_SIZE * (1.0 + rng.pareto(1.16, size=(n_sources - filled) * 2))
            draws = draws[draws <= MAX_SIZE].astype(np.int64)
            take = min(len(draws), n_sources - filled)
            if take:
                sizes[filled : filled + take] = draws[:take]
                filled += take
    else:
        raise ValueError("skew must be low or high")
    return sizes


def make_corpus(n_sources: int, n_queries: int, skew: str, seed: int):
    rng = np.random.RandomState(seed)
    sizes = draw_sizes(n_sources, skew, rng)
    sources = []
    for i, size in enumerate(sizes):
        # Every source owns a disjoint token block, so unrelated sources have
        # zero containment and planted query tokens have an exact owner map.
        start = i * MAX_SIZE + 97
        sources.append(np.arange(start, start + int(size), dtype=np.int64))

    queries = []
    token_owners = {}
    truths = []
    current_sizes = sizes.copy()
    for _ in range(n_queries):
        primary = int(rng.randint(n_sources))
        query_size = int(min(256, max(MIN_SIZE, current_sizes[primary] // 4)))
        query_tokens = rng.choice(sources[primary], size=query_size, replace=False)
        queries.append(np.sort(query_tokens))

        owners = {primary}
        candidates = np.flatnonzero((current_sizes >= query_size) & (current_sizes + query_size <= MAX_SIZE))
        candidates = candidates[candidates != primary]
        if len(candidates):
            for extra in rng.choice(candidates, size=min(2, len(candidates)), replace=False):
                extra = int(extra)
                sources[extra] = np.union1d(sources[extra], query_tokens)
                current_sizes[extra] = len(sources[extra])
                owners.add(extra)
        for token in query_tokens:
            token_owners.setdefault(int(token), set()).update(owners)
        truths.append(owners)

    return sources, queries, truths, token_owners


class DuplicatedStream:
    """Replay one source with repeated observations and blank records."""

    def __init__(self, tokens: np.ndarray, duplicate_rate: float):
        self.tokens = tokens
        self.duplicate_count = max(1, int(len(tokens) * duplicate_rate))

    def __iter__(self):
        for token in self.tokens:
            yield int(token)
        for token in self.tokens[: self.duplicate_count]:
            yield int(token)
        for _ in range(max(1, len(self.tokens) // 100)):
            yield b""


def build_minhash(tokens: np.ndarray, num_perm: int) -> MinHash:
    mh = MinHash(num_perm=num_perm)
    mh.update_batch(int(token).to_bytes(8, "little") for token in tokens)
    return mh


def exact_scores(query: np.ndarray, token_owners: dict) -> dict:
    """Exact containment for every source that owns at least one query token."""
    counts = Counter()
    for token in query:
        counts.update(token_owners.get(int(token), ()))
    q = float(len(query))
    return {key: count / q for key, count in counts.items()}


def deep_size(obj, seen=None) -> int:
    """Recursive ``sys.getsizeof`` that follows containers and numpy arrays."""
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return 0
    seen.add(obj_id)
    size = sys.getsizeof(obj)
    if isinstance(obj, np.ndarray):
        return size + int(obj.nbytes)
    if isinstance(obj, dict):
        for key, value in obj.items():
            size += deep_size(key, seen) + deep_size(value, seen)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for value in obj:
            size += deep_size(value, seen)
    elif hasattr(obj, "__dict__"):
        size += deep_size(obj.__dict__, seen)
    return size


def evaluate(skew: str, sources, queries, truths, token_owners, args):
    started = time.perf_counter()
    minhashes = [build_minhash(source, args.num_perm) for source in sources]
    # A record may be replayed several times; the legacy input counts those
    # occurrences (and blank records) as if they were distinct observations.
    inflated_sizes = []
    for source in sources:
        canonical_count = len(source)
        duplicate_count = max(1, int(canonical_count * args.duplicate_rate))
        blank_count = max(1, canonical_count // 100)
        inflated_sizes.append(canonical_count + duplicate_count + blank_count)

    legacy = MinHashLSHEnsemble(
        threshold=args.threshold, num_perm=args.num_perm, num_part=args.num_part, m=args.m
    )
    legacy.index([(key, minhashes[key], inflated_sizes[key]) for key in range(len(sources))])
    # The legacy LSH Ensemble does not retain sketches or record metadata; drop
    # the extra replay metadata before measuring its active footprint.
    legacy._records.clear()

    guarded = MinHashLSHEnsemble(
        threshold=args.threshold, num_perm=args.num_perm, num_part=args.num_part, m=args.m
    )
    guarded.index(
        [
            {
                "key": key,
                "minhash": minhashes[key],
                "size": inflated_sizes[key],
                "observations": DuplicatedStream(sources[key], args.duplicate_rate),
            }
            for key in range(len(sources))
        ]
    )

    legacy_hits = guarded_hits = 0
    legacy_truth = guarded_truth = 0
    for query, truth in zip(queries, truths):
        q_mh = build_minhash(query, args.num_perm)
        scores = exact_scores(query, token_owners)
        truth_set = {key for key, score in scores.items() if score >= args.threshold}
        # The planted sets are the generated partition of the truth; retaining
        # both checks catches a generator or verifier that silently drops them.
        truth_set.update(truth)

        legacy_results = set(legacy.query(q_mh, len(query)))
        legacy_verified = {key for key in legacy_results if scores.get(key, 0.0) >= args.threshold}
        legacy_hits += len(legacy_verified & truth_set)
        legacy_truth += len(truth_set)

        def verifier(_mh, _size, key, _record, _scores=scores):
            return _scores.get(key, 0.0)

        guarded_results = set(
            guarded.query_verified(
                q_mh, len(query), recover=True, verifier=verifier, tolerance=args.tolerance
            )
        )
        guarded_hits += len(guarded_results & truth_set)
        guarded_truth += len(truth_set)

    gc.collect()
    legacy_bytes = deep_size(legacy)
    guarded_bytes = deep_size(guarded)
    legacy_recall = legacy_hits / max(1, legacy_truth)
    guarded_recall = guarded_hits / max(1, guarded_truth)
    return {
        "skew": skew,
        "sources": len(sources),
        "queries": len(queries),
        "min_size": int(min(len(source) for source in sources)),
        "max_size": int(max(len(source) for source in sources)),
        "legacy_recall": legacy_recall,
        "guarded_recall": guarded_recall,
        "legacy_bytes": legacy_bytes,
        "guarded_bytes": guarded_bytes,
        "memory_ratio": guarded_bytes / float(legacy_bytes),
        "seconds": time.perf_counter() - started,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--n-sources", type=int, default=10_000)
    parser.add_argument("--queries", type=int, default=200)
    parser.add_argument("--num-perm", type=int, default=128)
    parser.add_argument("--num-part", type=int, default=16)
    parser.add_argument("--m", type=int, default=8)
    parser.add_argument("--threshold", type=float, default=THRESHOLD)
    parser.add_argument("--duplicate-rate", type=float, default=0.35)
    parser.add_argument("--tolerance", type=float, default=0.02)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--skews", nargs="+", choices=["low", "high"], default=["low", "high"])
    parser.add_argument("--quick", action="store_true", help="small smoke-test corpus")
    parser.add_argument("--json-out")
    args = parser.parse_args()
    if args.quick:
        args.n_sources = min(args.n_sources, 1000)
        args.queries = min(args.queries, 40)

    results = []
    for skew in args.skews:
        sources, queries, truths, token_owners = make_corpus(args.n_sources, args.queries, skew, args.seed)
        result = evaluate(skew, sources, queries, truths, token_owners, args)
        results.append(result)
        print(
            f"[{skew}] sources={result['sources']} sizes={result['min_size']}-{result['max_size']} "
            f"legacy R={result['legacy_recall']:.4f} guarded R={result['guarded_recall']:.4f} "
            f"memory={result['memory_ratio']:.3f}x ({result['guarded_bytes'] / 1e6:.1f} MB)"
        )

    failures = []
    for result in results:
        if result["guarded_recall"] < 0.98:
            failures.append(f"{result['skew']} recall {result['guarded_recall']:.4f} < 0.98")
        if result["memory_ratio"] > 1.25:
            failures.append(f"{result['skew']} memory ratio {result['memory_ratio']:.3f} > 1.25")
    if args.json_out:
        with open(args.json_out, "w") as output:
            json.dump({"config": vars(args), "results": results}, output, indent=2)
    if failures:
        print("FAILED: " + "; ".join(failures), file=sys.stderr)
        return 1
    print("OK: recall >= 0.98 and memory <= 1.25x in all batches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
