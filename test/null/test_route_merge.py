import json
import random
import subprocess
import sys
import tracemalloc
from collections import Counter
from pathlib import Path

from tinygrad.route_merge import (
  MIB,
  Attribution,
  RouteAggregator,
  RouteMergeResult,
  RoutePolicy,
  RouteRecord,
  RouteRow,
  combine_route_aggregators,
  merge_routes,
)

REPO_ROOT = Path(__file__).absolute().parents[2]
REPLAY_SCRIPT = REPO_ROOT / "extra" / "route_merge_replay.py"


def scale_policy() -> RoutePolicy:
  return RoutePolicy(disabled_sources=frozenset({"gamma-disabled"}))


def make_scale_records(groups: int = 32, per_group: int = 1024) -> list[RouteRecord]:
  records: list[RouteRecord] = []
  verdicts = ("supported", "conflicting", "unclear")
  for group in range(groups):
    for index in range(per_group):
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
      records.append(RouteRecord(group, source, request, local_id, verdicts[index % 3], 1 + index % 3))
  return records


def reference_result(records: list[RouteRecord], policy: RoutePolicy) -> RouteMergeResult:
  route_counts: dict[tuple, int] = {}
  route_weights: dict[tuple, int] = {}
  attribution_counts: dict[tuple, int] = {}
  attribution_weights: dict[tuple, int] = {}
  attribution_verdicts: dict[tuple, Counter[str]] = {}
  excluded: Counter[str] = Counter()
  input_count = 0

  for record in records:
    input_count += 1
    if not policy.source_enabled(record.source):
      excluded["source_disabled"] += 1
      continue
    if not policy.pair_approved(record.source, record.request):
      excluded["pair_not_approved"] += 1
      continue

    route_key = (record.group, record.source, record.request, record.local_id)
    route_counts[route_key] = route_counts.get(route_key, 0) + 1
    route_weights[route_key] = route_weights.get(route_key, 0) + record.weight

    attribution_key = (record.group, record.source, record.request)
    attribution_counts[attribution_key] = attribution_counts.get(attribution_key, 0) + 1
    attribution_weights[attribution_key] = attribution_weights.get(attribution_key, 0) + record.weight
    attribution_verdicts.setdefault(attribution_key, Counter())[record.verdict] += 1

  attributions = tuple(
    sorted(
      (
        Attribution(
          group=key[0],
          source=key[1],
          request=key[2],
          evidence_count=attribution_counts[key],
          weight_total=attribution_weights[key],
          verdict_counts=tuple(sorted(attribution_verdicts[key].items())),
        )
        for key in attribution_counts
      ),
      key=lambda attribution: json.dumps(
        (attribution.group, attribution.source, attribution.request),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
      ),
    )
  )
  routes = tuple(
    sorted(
      (
        RouteRow(
          key[0], key[1], key[2], key[3], route_counts[key], route_weights[key]
        )
        for key in route_counts
      ),
      key=lambda route: json.dumps(
        (route.group, route.source, route.request, route.local_id),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
      ),
    )
  )
  group_counts: Counter = Counter()
  for attribution in attributions:
    group_counts[attribution.group] += attribution.evidence_count

  return RouteMergeResult(
    attributions=attributions,
    routes=routes,
    group_counts=dict(sorted(group_counts.items(), key=lambda item: json.dumps(item[0], default=str))),
    excluded_counts=dict(sorted(excluded.items())),
    input_count=input_count,
    accepted_count=sum(attribution.evidence_count for attribution in attributions),
  )


def test_duplicate_local_ids_across_sources_keep_separate_attribution() -> None:
  records = [
    RouteRecord(0, "alpha", "REQ-1", 7, "supported"),
    RouteRecord(0, "beta", "REQ-1", 7, "supported", weight=2),
    RouteRecord(0, "alpha", "REQ-1", 8, "conflicting"),
    RouteRecord(1, "alpha", "REQ-1", 10**18, "supported"),
  ]
  result = merge_routes(records, RoutePolicy.allow_all())

  assert [
    (item.group, item.source, item.request, item.evidence_count, item.weight_total)
    for item in result.attributions
  ] == [
    (0, "alpha", "REQ-1", 2, 2),
    (0, "beta", "REQ-1", 1, 2),
    (1, "alpha", "REQ-1", 1, 1),
  ]
  assert result.group_counts == {0: 3, 1: 1}
  serialized = json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True)
  assert "1000000000000000000" in serialized
  assert [
    (route.group, route.source, route.request, route.local_id, route.evidence_count, route.weight_total)
    for route in result.routes
  ] == [
    (0, "alpha", "REQ-1", 7, 1, 1),
    (0, "alpha", "REQ-1", 8, 1, 1),
    (0, "beta", "REQ-1", 7, 1, 2),
    (1, "alpha", "REQ-1", 10**18, 1, 1),
  ]


def test_disabled_source_and_unapproved_pair_are_excluded() -> None:
  policy = RoutePolicy(
    disabled_sources=frozenset({"gamma"}),
    approved_pairs=frozenset({("alpha", "REQ-1"), ("beta", "REQ-1")}),
  )
  records = [
    RouteRecord(0, "alpha", "REQ-1", 7),
    RouteRecord(0, "beta", "REQ-1", 7),
    RouteRecord(0, "gamma", "REQ-1", 7),
    RouteRecord(0, "alpha", "REQ-2", 7),
  ]
  result = merge_routes(records, policy)

  assert result.accepted_count == 2
  assert result.excluded_counts == {"pair_not_approved": 1, "source_disabled": 1}
  assert {(item.source, item.request) for item in result.attributions} == {
    ("alpha", "REQ-1"), ("beta", "REQ-1")
  }
  assert all(route.source != "gamma" for route in result.routes)


def test_permutation_and_batch_boundaries_match_independent_calculation() -> None:
  records = make_scale_records(groups=6, per_group=80)
  policy = scale_policy()
  expected = reference_result(records, policy)

  assert merge_routes(records, policy).signature == expected.signature

  rng = random.Random(11053)
  permuted = records.copy()
  rng.shuffle(permuted)

  for cut in (1, 3, 17, 64, 128, len(permuted)):
    aggregator = RouteAggregator(policy)
    aggregator.add_many(permuted[:cut])
    aggregator.add_many(permuted[cut:])
    assert aggregator.result().signature == expected.signature

  first = RouteAggregator(policy).add_many(permuted[:200])
  second = RouteAggregator(policy).add_many(permuted[200:])
  assert combine_route_aggregators((first, second)).signature == expected.signature
  assert RouteAggregator(policy).merge(first).merge(second).result().signature == expected.signature
  assert RouteAggregator(policy).merge(second).merge(first).result().signature == expected.signature


def test_full_scale_sparse_index_and_memory_budget() -> None:
  records = make_scale_records()
  policy = scale_policy()
  expected = reference_result(records, policy)

  tracemalloc.start(25)
  try:
    tracemalloc.reset_peak()
    aggregator = RouteAggregator(policy)
    aggregator.add_many(records)
    result = aggregator.result()
    _, peak_bytes = tracemalloc.get_traced_memory()
  finally:
    tracemalloc.stop()

  assert result.signature == expected.signature
  assert result.input_count == 32 * 1024
  assert result.accepted_count == 32 * 1024 // 8 * 7
  assert aggregator.distinct_route_count == len(result.routes)
  assert len(aggregator._route_counts) == aggregator.distinct_route_count
  assert peak_bytes < 10 * MIB, peak_bytes


def test_replay_script_small_scale_exits_successfully(tmp_path: Path) -> None:
  output = tmp_path / "route-replay.json"
  completed = subprocess.run(
    [
      sys.executable,
      str(REPLAY_SCRIPT),
      "--groups",
      "3",
      "--inputs",
      "64",
      "--permutations",
      "2",
      "--output",
      str(output),
    ],
    cwd=REPO_ROOT,
    check=False,
    capture_output=True,
    text=True,
    timeout=120,
  )
  assert completed.returncode == 0, completed.stderr + completed.stdout
  report = json.loads(output.read_text())
  assert report["groups"] == 3
  assert report["inputs_per_group"] == 64
  assert report["permutations"] == 2
  assert report["all_signatures_equal"] is True
  assert report["memory_within_limit"] is True
