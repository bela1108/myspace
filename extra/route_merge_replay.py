#!/usr/bin/env python3
"""Offline CPU replay for composite-identity route merging.

The default workload scans 32 destination groups with 1024 inputs each and 8
deterministic reorderings. Every reordering is fed as two batches. The replay
compares the sparse aggregator with an independent dictionary reference and
measures traced allocations in the merge path.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
  sys.path.insert(0, str(REPO_ROOT))

from tinygrad.route_merge import (
  MIB,
  Attribution,
  RouteAggregator,
  RouteMergeResult,
  RoutePolicy,
  RouteRecord,
  RouteRow,
  canonical_signature,
)

VERDICTS = ("supported", "conflicting", "unclear")


def build_records(groups: int, inputs_per_group: int) -> list[RouteRecord]:
  records: list[RouteRecord] = []
  for group in range(groups):
    for index in range(inputs_per_group):
      kind = (index + 2 * group) % 8
      if kind in (0, 1):
        source, request = "alpha", "REQ-1"
      elif kind in (2, 3):
        source, request = "beta", "REQ-1"
      elif kind in (4, 5):
        source, request = "alpha", "REQ-2"
      elif kind == 6:
        source, request = "beta", "REQ-2"
      else:
        source, request = "gamma-disabled", "REQ-1"
      local_id = 10**12 + (index % 37) * 1_000_003 + (group % 4) * 10**9
      records.append(RouteRecord(group, source, request, local_id, VERDICTS[index % 3], 1 + index % 3))
  return records


def build_policy() -> RoutePolicy:
  return RoutePolicy(disabled_sources=frozenset({"gamma-disabled"}))


def independent_result(records: list[RouteRecord], policy: RoutePolicy) -> RouteMergeResult:
  route_cells: dict[tuple, list[int]] = {}
  attribution_cells: dict[tuple, dict[str, object]] = {}
  excluded: Counter[str] = Counter()

  for record in records:
    if not policy.source_enabled(record.source):
      excluded["source_disabled"] += 1
      continue
    if not policy.pair_approved(record.source, record.request):
      excluded["pair_not_approved"] += 1
      continue

    route_key = (record.group, record.source, record.request, record.local_id)
    route_cell = route_cells.setdefault(route_key, [0, 0])
    route_cell[0] += 1
    route_cell[1] += record.weight

    attribution_key = (record.group, record.source, record.request)
    cell = attribution_cells.setdefault(
      attribution_key, {"count": 0, "weight": 0, "verdicts": Counter()}
    )
    cell["count"] = int(cell["count"]) + 1
    cell["weight"] = int(cell["weight"]) + record.weight
    verdicts = cell["verdicts"]
    assert isinstance(verdicts, Counter)
    verdicts[record.verdict] += 1

  attributions = tuple(
    sorted(
      (
        Attribution(
          group=key[0],
          source=key[1],
          request=key[2],
          evidence_count=int(cell["count"]),
          weight_total=int(cell["weight"]),
          verdict_counts=tuple(sorted(cell["verdicts"].items())),  # type: ignore[arg-type]
        )
        for key, cell in attribution_cells.items()
      ),
      key=lambda item: json.dumps(
        (item.group, item.source, item.request), ensure_ascii=False, sort_keys=True, default=str
      ),
    )
  )
  routes = tuple(
    sorted(
      (
        RouteRow(key[0], key[1], key[2], key[3], cell[0], cell[1])
        for key, cell in route_cells.items()
      ),
      key=lambda item: json.dumps(
        (item.group, item.source, item.request, item.local_id),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
      ),
    )
  )
  group_counts: Counter = Counter()
  for attribution in attributions:
    group_counts[attribution.group] += attribution.evidence_count

  accepted_count = sum(item.evidence_count for item in attributions)
  return RouteMergeResult(
    attributions=attributions,
    routes=routes,
    group_counts=dict(sorted(group_counts.items(), key=lambda item: json.dumps(item[0], default=str))),
    excluded_counts=dict(sorted(excluded.items())),
    input_count=len(records),
    accepted_count=accepted_count,
  )


def run_replay(
  groups: int, inputs_per_group: int, permutations: int, memory_limit_mib: int
) -> dict[str, object]:
  records = build_records(groups, inputs_per_group)
  policy = build_policy()
  expected = independent_result(records, policy)
  expected_signature = canonical_signature(expected)
  total_inputs = groups * inputs_per_group
  midpoint = total_inputs // 2

  signatures: list[str] = []
  max_peak_bytes = 0
  max_distinct_routes = 0
  started = time.perf_counter()
  tracemalloc.start(25)
  try:
    for permutation in range(permutations):
      order = random.Random(20261209 + permutation).sample(range(total_inputs), total_inputs)
      tracemalloc.reset_peak()
      aggregator = RouteAggregator(policy)
      aggregator.add_many(records[index] for index in order[:midpoint])
      aggregator.add_many(records[index] for index in order[midpoint:])
      result = aggregator.result()
      _, peak_bytes = tracemalloc.get_traced_memory()
      max_peak_bytes = max(max_peak_bytes, peak_bytes)
      max_distinct_routes = max(max_distinct_routes, aggregator.distinct_route_count)
      signatures.append(result.signature)
      del result, aggregator
  finally:
    tracemalloc.stop()
  elapsed_seconds = time.perf_counter() - started

  memory_limit_bytes = memory_limit_mib * MIB
  report: dict[str, object] = {
    "groups": groups,
    "inputs_per_group": inputs_per_group,
    "permutations": permutations,
    "total_inputs": total_inputs,
    "expected_accepted": expected.accepted_count,
    "expected_excluded": expected.excluded_counts,
    "expected_signature": expected_signature,
    "signatures": signatures,
    "all_signatures_equal": all(signature == expected_signature for signature in signatures),
    "max_distinct_routes": max_distinct_routes,
    "max_local_id": max(record.local_id for record in records),
    "min_local_id": min(record.local_id for record in records),
    "max_tracemalloc_peak_bytes": max_peak_bytes,
    "memory_limit_bytes": memory_limit_bytes,
    "memory_within_limit": max_peak_bytes < memory_limit_bytes,
    "elapsed_seconds": round(elapsed_seconds, 6),
  }
  return report


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("--groups", type=int, default=32)
  parser.add_argument("--inputs", type=int, default=1024)
  parser.add_argument("--permutations", type=int, default=8)
  parser.add_argument("--memory-limit-mib", type=int, default=10)
  parser.add_argument("--output", type=Path, default=None)
  args = parser.parse_args()

  if min(args.groups, args.inputs, args.permutations, args.memory_limit_mib) <= 0:
    parser.error("all replay dimensions must be positive")

  report = run_replay(args.groups, args.inputs, args.permutations, args.memory_limit_mib)
  rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
  if args.output is not None:
    args.output.write_text(rendered + "\n", encoding="utf-8")
  print(rendered)

  if not report["all_signatures_equal"]:
    print("route attribution signatures differ across reorderings", file=sys.stderr)
    return 1
  if not report["memory_within_limit"]:
    print(
      f"extra peak {report['max_tracemalloc_peak_bytes']} bytes exceeds "
      f"{args.memory_limit_mib} MiB",
      file=sys.stderr,
    )
    return 1
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
