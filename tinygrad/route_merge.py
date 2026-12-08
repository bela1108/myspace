"""Sparse composite-identity routing for order-independent evidence merging.

The local identifier is a routing coordinate inside one source/day. It is not a
globally unique array index: the same local number can occur in different
sources and different approved request combinations. Every route key therefore
contains the destination scope, source, request number and local identifier.

The aggregator assigns a compact slot to each distinct composite key. It never
allocates a dense array sized by the largest local identifier, so identifiers
with a very large numeric span use the same sparse state as small identifiers.
"""

from __future__ import annotations

from array import array
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from typing import Any, Hashable, Iterable, Mapping

MIB = 1024 * 1024

RouteKey = tuple[Hashable, str, str, int]
AttributionKey = tuple[Hashable, str, str]


@dataclass(frozen=True, slots=True)
class RouteRecord:
  """One offline evidence item."

  ``group`` is the destination purpose scope. ``source`` and ``request`` are
  the approved attribution coordinates. ``local_id`` is the source-local route
  index and may repeat across sources.
  """

  group: Hashable
  source: str
  request: str
  local_id: int
  verdict: str = "evidence"
  weight: int = 1

  def __post_init__(self) -> None:
    if not isinstance(self.source, str) or not self.source:
      raise ValueError("source must be a non-empty string")
    if not isinstance(self.request, str) or not self.request:
      raise ValueError("request must be a non-empty string")
    if isinstance(self.local_id, bool) or not isinstance(self.local_id, int):
      raise TypeError("local_id must be an integer")
    if isinstance(self.weight, bool) or not isinstance(self.weight, int) or self.weight < 0:
      raise ValueError("weight must be a non-negative integer")
    if not isinstance(self.verdict, str) or not self.verdict:
      raise ValueError("verdict must be a non-empty string")


@dataclass(frozen=True, slots=True)
class RoutePolicy:
  """Source activity and approved source/request attribution pairs."

  ``active_sources=None`` means every source is active. ``approved_pairs=None``
  means every active source/request pair is approved. Explicit empty sets
  disable all corresponding records.
  """

  active_sources: frozenset[str] | None = None
  disabled_sources: frozenset[str] = frozenset()
  approved_pairs: frozenset[tuple[str, str]] | None = None

  @classmethod
  def allow_all(cls) -> RoutePolicy:
    return cls()

  def source_enabled(self, source: str) -> bool:
    return source not in self.disabled_sources and (
      self.active_sources is None or source in self.active_sources
    )

  def pair_approved(self, source: str, request: str) -> bool:
    return self.approved_pairs is None or (source, request) in self.approved_pairs

  def accepts(self, record: RouteRecord) -> bool:
    return self.source_enabled(record.source) and self.pair_approved(record.source, record.request)


@dataclass(frozen=True, slots=True)
class Attribution:
  """Merged evidence for one approved destination/source/request combination."""

  group: Hashable
  source: str
  request: str
  evidence_count: int
  weight_total: int
  verdict_counts: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class RouteRow:
  """Merged evidence for one sparse composite route identity."""

  group: Hashable
  source: str
  request: str
  local_id: int
  evidence_count: int
  weight_total: int


@dataclass(frozen=True, slots=True)
class RouteMergeResult:
  attributions: tuple[Attribution, ...]
  routes: tuple[RouteRow, ...]
  group_counts: Mapping[Hashable, int]
  excluded_counts: Mapping[str, int]
  input_count: int
  accepted_count: int

  def to_dict(self) -> dict[str, Any]:
    return {
      "attributions": [
        {
          "group": attribution.group,
          "source": attribution.source,
          "request": attribution.request,
          "evidence_count": attribution.evidence_count,
          "weight_total": attribution.weight_total,
          "verdict_counts": dict(attribution.verdict_counts),
        }
        for attribution in self.attributions
      ],
      "routes": [
        {
          "group": route.group,
          "source": route.source,
          "request": route.request,
          "local_id": route.local_id,
          "evidence_count": route.evidence_count,
          "weight_total": route.weight_total,
        }
        for route in self.routes
      ],
      "group_counts": dict(self.group_counts),
      "excluded_counts": dict(self.excluded_counts),
      "input_count": self.input_count,
      "accepted_count": self.accepted_count,
      "signature": self.signature,
    }

  @property
  def signature(self) -> str:
    return canonical_signature(self)


def canonical_json(value: object) -> str:
  return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def canonical_signature(result: RouteMergeResult) -> str:
  payload = {
    "attributions": sorted(
      [
        [
          attribution.group,
          attribution.source,
          attribution.request,
          attribution.evidence_count,
          attribution.weight_total,
          list(attribution.verdict_counts),
        ]
        for attribution in result.attributions
      ],
      key=canonical_json,
    ),
    "routes": sorted(
      [
        [
          route.group,
          route.source,
          route.request,
          route.local_id,
          route.evidence_count,
          route.weight_total,
        ]
        for route in result.routes
      ],
      key=canonical_json,
    ),
    "group_counts": sorted(result.group_counts.items(), key=lambda item: canonical_json(item[0])),
    "excluded_counts": sorted(result.excluded_counts.items()),
    "input_count": result.input_count,
    "accepted_count": result.accepted_count,
  }
  return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class RouteAggregator:
  """Incremental, order-independent sparse route merger."""

  def __init__(self, policy: RoutePolicy | None = None) -> None:
    self.policy = policy if policy is not None else RoutePolicy.allow_all()
    self._route_slots: dict[RouteKey, int] = {}
    self._route_keys: list[RouteKey] = []
    self._route_counts: array[int] = array("Q")
    self._route_weights: array[int] = array("Q")
    self._route_attributions: array[int] = array("I")
    self._attribution_slots: dict[AttributionKey, int] = {}
    self._attribution_keys: list[AttributionKey] = []
    self._attribution_counts: array[int] = array("Q")
    self._attribution_weights: array[int] = array("Q")
    self._attribution_verdicts: list[dict[str, int]] = []
    self._excluded: Counter[str] = Counter()
    self._input_count = 0
    self._accepted_count = 0

  @property
  def distinct_route_count(self) -> int:
    return len(self._route_keys)

  @property
  def distinct_attribution_count(self) -> int:
    return len(self._attribution_keys)

  def add(self, record: RouteRecord) -> RouteAggregator:
    self._input_count += 1
    if not self.policy.source_enabled(record.source):
      self._excluded["source_disabled"] += 1
      return self
    if not self.policy.pair_approved(record.source, record.request):
      self._excluded["pair_not_approved"] += 1
      return self

    attribution_key = (record.group, record.source, record.request)
    attribution_slot = self._get_attribution_slot(attribution_key)
    route_key = (record.group, record.source, record.request, record.local_id)
    route_slot = self._get_route_slot(route_key, attribution_slot)

    self._route_counts[route_slot] += 1
    self._route_weights[route_slot] += record.weight
    self._attribution_counts[attribution_slot] += 1
    self._attribution_weights[attribution_slot] += record.weight

    verdicts = self._attribution_verdicts[attribution_slot]
    verdicts[record.verdict] = verdicts.get(record.verdict, 0) + 1
    self._accepted_count += 1
    return self

  def add_many(self, records: Iterable[RouteRecord]) -> RouteAggregator:
    for record in records:
      self.add(record)
    return self

  def merge(self, other: RouteAggregator) -> RouteAggregator:
    if self.policy != other.policy:
      raise ValueError("cannot merge route aggregators with different policies")

    self._input_count += other._input_count
    self._accepted_count += other._accepted_count
    for reason, count in other._excluded.items():
      self._excluded[reason] += count

    for attribution_slot, attribution_key in enumerate(other._attribution_keys):
      target_slot = self._get_attribution_slot(attribution_key)
      self._attribution_counts[target_slot] += other._attribution_counts[attribution_slot]
      self._attribution_weights[target_slot] += other._attribution_weights[attribution_slot]
      for verdict, count in other._attribution_verdicts[attribution_slot].items():
        target_verdicts = self._attribution_verdicts[target_slot]
        target_verdicts[verdict] = target_verdicts.get(verdict, 0) + count

    for route_slot, route_key in enumerate(other._route_keys):
      source_attribution_slot = other._route_attributions[route_slot]
      source_attribution_key = other._attribution_keys[source_attribution_slot]
      target_attribution_slot = self._get_attribution_slot(source_attribution_key)
      target_route_slot = self._get_route_slot(route_key, target_attribution_slot)
      self._route_counts[target_route_slot] += other._route_counts[route_slot]
      self._route_weights[target_route_slot] += other._route_weights[route_slot]
    return self

  def result(self) -> RouteMergeResult:
    attributions = [
      Attribution(
        group=key[0],
        source=key[1],
        request=key[2],
        evidence_count=self._attribution_counts[slot],
        weight_total=self._attribution_weights[slot],
        verdict_counts=tuple(sorted(self._attribution_verdicts[slot].items())),
      )
      for slot, key in enumerate(self._attribution_keys)
    ]
    attributions.sort(key=lambda attribution: canonical_json(
      (attribution.group, attribution.source, attribution.request)
    ))

    routes = [
      RouteRow(
        group=key[0],
        source=key[1],
        request=key[2],
        local_id=key[3],
        evidence_count=self._route_counts[slot],
        weight_total=self._route_weights[slot],
      )
      for slot, key in enumerate(self._route_keys)
    ]
    routes.sort(key=lambda route: canonical_json(
      (route.group, route.source, route.request, route.local_id)
    ))

    group_counts: dict[Hashable, int] = {}
    for attribution in attributions:
      group_counts[attribution.group] = group_counts.get(attribution.group, 0) + attribution.evidence_count
    ordered_group_counts = dict(sorted(group_counts.items(), key=lambda item: canonical_json(item[0])))

    return RouteMergeResult(
      attributions=tuple(attributions),
      routes=tuple(routes),
      group_counts=ordered_group_counts,
      excluded_counts=dict(sorted(self._excluded.items())),
      input_count=self._input_count,
      accepted_count=self._accepted_count,
    )

  def _get_attribution_slot(self, key: AttributionKey) -> int:
    slot = self._attribution_slots.get(key)
    if slot is None:
      slot = len(self._attribution_keys)
      self._attribution_slots[key] = slot
      self._attribution_keys.append(key)
      self._attribution_counts.append(0)
      self._attribution_weights.append(0)
      self._attribution_verdicts.append({})
    return slot

  def _get_route_slot(self, key: RouteKey, attribution_slot: int) -> int:
    slot = self._route_slots.get(key)
    if slot is None:
      slot = len(self._route_keys)
      self._route_slots[key] = slot
      self._route_keys.append(key)
      self._route_counts.append(0)
      self._route_weights.append(0)
      self._route_attributions.append(attribution_slot)
    return slot


def merge_routes(records: Iterable[RouteRecord], policy: RoutePolicy | None = None) -> RouteMergeResult:
  """Merge all records in one pass using a sparse composite route index."""
  return RouteAggregator(policy).add_many(records).result()


def merge_route_batches(
  batches: Iterable[Iterable[RouteRecord]], policy: RoutePolicy | None = None
) -> RouteMergeResult:
  """Merge independently supplied batches through one associative aggregator."""
  aggregator = RouteAggregator(policy)
  for batch in batches:
    aggregator.add_many(batch)
  return aggregator.result()


def combine_route_aggregators(aggregators: Iterable[RouteAggregator]) -> RouteMergeResult:
  """Combine completed batch aggregators while preserving composite attribution."""
  items = tuple(aggregators)
  if not items:
    return RouteAggregator().result()
  combined = RouteAggregator(items[0].policy)
  for aggregator in items:
    combined.merge(aggregator)
  return combined.result()
