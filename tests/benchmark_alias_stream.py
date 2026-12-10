#!/usr/bin/env python
"""Benchmark the alias stream against one-way PyYAML event parsing.

This script is not named test_*.py, so pytest does not collect it.
Run it with: PYTHONPATH=lib python tests/benchmark_alias_stream.py --n 100000
"""

from __future__ import annotations

import argparse
import statistics
import time

import yaml
from yaml import AliasStream


def build_source(count: int) -> str:
    lines = [
        "defaults: &defaults",
        "  model: base-model",
        "  temperature: 0.7",
        "  runtime:",
        "    timeout: 10",
        "  tags: [a, b]",
        "samples:",
    ]
    for index in range(count):
        lines.append("  - id: sample-%d" % index)
        lines.append("    config: *defaults")
    return "\n".join(lines) + "\n"


def consume_parse(source: str, count: int) -> int:
    aliases = 0
    for event in yaml.parse(source, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            aliases += 1
    assert aliases == count
    return aliases


def consume_alias_stream(source: str, count: int) -> int:
    aliases = 0
    with AliasStream(segment_id="benchmark") as stream:
        for record in stream.consume(
            source, tenant="benchmark", segment_id="benchmark"
        ):
            record.value["temperature"] = float(record.sequence % 100)
            aliases += 1
    assert aliases == count
    return aliases


def measure(function, source: str, count: int, warmup: int, repeats: int):
    for _ in range(warmup):
        function(source, count)
    times = []
    for _ in range(repeats):
        started = time.perf_counter()
        function(source, count)
        times.append(time.perf_counter() - started)
    return times


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=100_000)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--max-ratio", type=float, default=2.0)
    args = parser.parse_args()

    source = build_source(args.n)
    base_times = measure(
        consume_parse, source, args.n, args.warmup, args.repeats
    )
    stream_times = measure(
        consume_alias_stream, source, args.n, args.warmup, args.repeats
    )
    base_median = statistics.median(base_times)
    stream_median = statistics.median(stream_times)
    ratio = stream_median / base_median

    print(
        "n=%d warmup=%d repeats=%d "
        "parse_median=%.6fs stream_median=%.6fs ratio=%.3f"
        % (args.n, args.warmup, args.repeats, base_median, stream_median, ratio)
    )
    print("parse_times=%s" % [round(value, 6) for value in base_times])
    print("stream_times=%s" % [round(value, 6) for value in stream_times])
    if ratio > args.max_ratio:
        print("benchmark failed: ratio %.3f > %.2f" % (ratio, args.max_ratio))
        return 1
    print("benchmark passed: ratio %.3f <= %.2f" % (ratio, args.max_ratio))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
