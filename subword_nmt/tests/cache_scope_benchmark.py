#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import print_function

import io
import itertools
import json
import math
import os
import sys
import time
import tracemalloc

currentdir = os.path.dirname(os.path.abspath(__file__))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

from apply_bpe import (
    BPE,
    BoundedSemanticCache,
    SegmentationRequest,
    VersionedBPEWorker,
)


RULES = """#version: 0.2
a b
ab c
abc d</w>
b c
bc d</w>
c d</w>
a a
aa a</w>
"""

OLD_VOCAB = {"abcd", "ab@@", "c@@", "d", "a@@", "b@@"}
NEW_VOCAB = set(OLD_VOCAB)
NEW_VOCAB.remove("abcd")

HOT_WORDS = [
    "".join(chars)
    for chars in itertools.islice(itertools.product("abcd", repeat=4), 96)
]
RARE_COUNT = 39000
HOT_INTERVAL = 20
MIB = 1024 * 1024


def percentile_microseconds(values, percentile=0.95):
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1,
                       math.ceil(percentile * len(ordered)) - 1))
    return ordered[index] / 1000.0


def benchmark_single_version():
    cache = BoundedSemanticCache()
    bpe = BPE(io.StringIO(RULES), vocab=set(OLD_VOCAB), cache=cache)
    bpe.warm(HOT_WORDS)

    latencies_ns = []
    hot_index = 0
    for index in range(RARE_COUNT):
        bpe.segment("one-time-{0}".format(index))
        if index % HOT_INTERVAL == 0:
            word = HOT_WORDS[hot_index % len(HOT_WORDS)]
            hot_index += 1
            started = time.perf_counter_ns()
            bpe.process_line(word)
            latencies_ns.append(time.perf_counter_ns() - started)

    return percentile_microseconds(latencies_ns), cache.stats()


def benchmark_two_versions():
    worker = VersionedBPEWorker()
    worker.register_model(
        "model-v1", io.StringIO(RULES), vocab=set(OLD_VOCAB))
    worker.register_model(
        "model-v2", io.StringIO(RULES), vocab=set(NEW_VOCAB))
    worker.warm("model-v1", HOT_WORDS)
    worker.warm("model-v2", HOT_WORDS)

    latencies_ns = []
    hot_index = 0
    for index in range(RARE_COUNT):
        model_version = "model-v1" if index % 2 == 0 else "model-v2"
        worker.model(model_version).segment("one-time-{0}".format(index))
        if index % HOT_INTERVAL == 0:
            word = HOT_WORDS[hot_index % len(HOT_WORDS)]
            hot_index += 1
            request = SegmentationRequest(
                text=word, model_version=model_version)
            started = time.perf_counter_ns()
            worker.process(request)
            latencies_ns.append(time.perf_counter_ns() - started)

    return percentile_microseconds(latencies_ns), worker.stats()


def measure_memory_peak():
    cache = BoundedSemanticCache()
    bpe = BPE(io.StringIO(RULES), vocab=set(OLD_VOCAB), cache=cache)
    bpe.warm(["abcd"])

    tracemalloc.start()
    try:
        bpe.segment("abcd")
        for index in range(RARE_COUNT):
            bpe.segment("abcd-{0}".format(index))
        peak_bytes = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    return peak_bytes / float(MIB), cache.stats()


def main():
    single_p95, single_stats = benchmark_single_version()
    dual_p95, dual_stats = benchmark_two_versions()
    memory_peak_mib, memory_stats = measure_memory_peak()
    ratio = dual_p95 / single_p95 if single_p95 else float("inf")
    result = {
        "rare_count": RARE_COUNT,
        "hot_request_count": (RARE_COUNT + HOT_INTERVAL - 1) // HOT_INTERVAL,
        "single_version_hot_p95_us": round(single_p95, 3),
        "two_version_hot_p95_us": round(dual_p95, 3),
        "two_version_over_single_ratio": round(ratio, 3),
        "tracemalloc_peak_mib": round(memory_peak_mib, 3),
        "single_cache_stats": single_stats,
        "dual_cache_stats": dual_stats,
        "memory_cache_stats": memory_stats,
        "p95_limit_ratio": 1.5,
        "memory_limit_mib": 5.0,
        "checks_pass": ratio <= 1.5 and memory_peak_mib < 5.0,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    if "--check" in sys.argv and not result["checks_pass"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
