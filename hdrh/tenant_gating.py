"""Tenant-scoped latency evidence and release gating.

The aggregate :class:`~hdrh.histogram.HdrHistogram` is retained only for
overall trend views.  A release decision for a tenant is made from that
tenant's own observations and one fixed :class:`SLOReference`.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
import tracemalloc
from array import array
from bisect import bisect_right
from collections import Counter
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from time import perf_counter
from typing import Any
from typing import Hashable
from typing import Iterable
from typing import Mapping

from hdrh.histogram import HdrHistogram

ONE_MIB = 1024 * 1024
DEFAULT_LIMIT = 100.0
DEFAULT_PERCENTILE = 99.0
DEFAULT_MIN_SAMPLES = 32
DEFAULT_TENANT_COUNT = 128
DEFAULT_RECORD_COUNT = 100000
DEFAULT_SEED = 20261209
PROTECTED_TENANT_INDEX = 1
PROTECTED_SAMPLE_COUNT = 50
DEFAULT_AGGREGATE_HIGH = 10**12


class DecisionStatus(str, Enum):
    """Stable release evidence states."""

    PASS = "pass"
    FAIL = "fail"
    INSUFFICIENT_SAMPLES = "insufficient_samples"


@dataclass(frozen=True)
class SLOReference:
    """Fixed latency line and the evidence required to decide it."""

    limit: float = DEFAULT_LIMIT
    percentile: float = DEFAULT_PERCENTILE
    min_samples: int = DEFAULT_MIN_SAMPLES
    name: str = "fixed-latency-reference"

    def __post_init__(self) -> None:
        if not math.isfinite(self.limit) or self.limit < 0:
            raise ValueError("limit must be a finite non-negative number")
        if not 0.0 < self.percentile <= 100.0:
            raise ValueError("percentile must be in (0, 100]")
        if not isinstance(self.min_samples, int) or self.min_samples < 1:
            raise ValueError("min_samples must be a positive integer")


@dataclass(frozen=True)
class TenantObservation:
    """One latency observation belonging to a tenant."""

    tenant_id: Hashable
    latency: int
    batch_id: str | None = None


@dataclass(frozen=True)
class TenantDecision:
    """Independent decision for one tenant."""

    tenant_id: Hashable
    status: str
    release_allowed: bool
    sample_count: int
    required_samples: int
    percentile: float
    reference_limit: float
    percentile_rank: int | None
    percentile_value: int | None
    min_value: int | None
    max_value: int | None
    above_limit_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ImportReport:
    """Result of importing a sequence of observations."""

    accepted: int
    tenant_count: int
    empty_batches: int


@dataclass
class ReplayConfig:
    """Deterministic 128-tenant high-skew replay configuration."""

    tenant_count: int = DEFAULT_TENANT_COUNT
    record_count: int = DEFAULT_RECORD_COUNT
    seed: int = DEFAULT_SEED
    protected_tenant_index: int = PROTECTED_TENANT_INDEX
    reference: SLOReference = field(default_factory=SLOReference)

    def __post_init__(self) -> None:
        if self.tenant_count < 3:
            raise ValueError("tenant_count must be at least 3")
        if self.record_count < self.tenant_count + PROTECTED_SAMPLE_COUNT - 1:
            raise ValueError("record_count is too small for the tenant fixture")
        if not 0 <= self.protected_tenant_index < self.tenant_count:
            raise ValueError("protected_tenant_index is outside tenant_count")


@dataclass
class ReplayResult:
    """Gate, per-tenant decisions, and serializable replay summary."""

    gate: "TenantGate"
    decisions: dict[Hashable, TenantDecision]
    summary: dict[str, Any]
    records: list[tuple[Hashable, int]]


class TenantState:
    """Compact multiset of one tenant's integer latency observations."""

    __slots__ = ("values", "batch_count")

    def __init__(self) -> None:
        self.values: array[int] = array("Q")
        self.batch_count = 0

    def add(self, latency: int) -> None:
        self.values.append(latency)

    def extend(self, values: array[int] | Iterable[int]) -> None:
        if isinstance(values, array):
            self.values.extend(values)
        else:
            for latency in values:
                self.add(latency)

    def estimated_bytes(self) -> int:
        return sys.getsizeof(self) + sys.getsizeof(self.values)


def coerce_latency(value: Any) -> int:
    """Coerce a supported latency value to the integer tick used by HDR."""
    if isinstance(value, bool):
        result = int(value)
    elif isinstance(value, int):
        result = value
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("latency must be finite")
        result = int(value)
    elif isinstance(value, str):
        text = value.strip()
        try:
            result = int(text)
        except ValueError:
            result = int(float(text))
    else:
        result = int(value)
    if result < 0:
        raise ValueError("latency cannot be negative")
    return result


def parse_observation(record: Any) -> tuple[Hashable, Any]:
    """Parse tuple, mapping, or :class:`TenantObservation` records."""
    if isinstance(record, TenantObservation):
        return record.tenant_id, record.latency
    if isinstance(record, Mapping):
        tenant_id = record.get("tenant_id", record.get("tenant", record.get("id")))
        latency = record.get(
            "latency",
            record.get("latency_us", record.get("duration", record.get("value"))),
        )
        if tenant_id is None or latency is None:
            raise ValueError("mapping record requires tenant and latency fields")
        return tenant_id, latency
    if isinstance(record, (tuple, list)) and len(record) == 2:
        return record[0], record[1]
    raise TypeError("observation must be a (tenant_id, latency) pair or mapping")


def tenant_sort_key(tenant_id: Hashable) -> tuple[str, str]:
    return type(tenant_id).__name__, str(tenant_id)


class TenantGate:
    """Record tenant observations and make independent release decisions.

    The gate does not derive a release verdict from the pooled histogram.
    The pooled histogram is updated as a convenience for trend dashboards.
    """

    def __init__(
        self,
        reference: SLOReference | None = None,
        *,
        aggregate_high: int = DEFAULT_AGGREGATE_HIGH,
        aggregate_significant_figures: int = 3,
        maintain_aggregate: bool = True,
    ) -> None:
        self.default_reference = reference or SLOReference()
        self._tenants: dict[Hashable, TenantState] = {}
        self._accepted = 0
        self._empty_batches = 0
        self._aggregate_out_of_range = 0
        self._aggregate = (
            HdrHistogram(1, aggregate_high, aggregate_significant_figures)
            if maintain_aggregate
            else None
        )

    @property
    def tenants(self) -> Mapping[Hashable, TenantState]:
        return self._tenants

    @property
    def aggregate_histogram(self) -> HdrHistogram | None:
        return self._aggregate

    @property
    def total_count(self) -> int:
        return self._accepted

    @property
    def empty_batch_count(self) -> int:
        return self._empty_batches

    def record(self, tenant_id: Hashable, latency: Any) -> None:
        value = coerce_latency(latency)
        state = self._tenants.get(tenant_id)
        if state is None:
            state = TenantState()
            self._tenants[tenant_id] = state
        state.add(value)
        self._accepted += 1
        if self._aggregate is not None and not self._aggregate.record_value(value):
            self._aggregate_out_of_range += 1

    def add_batch(
        self,
        tenant_id: Hashable,
        values: Iterable[Any],
        *,
        batch_id: str | None = None,
    ) -> ImportReport:
        del batch_id
        batch_values = list(values)
        if not batch_values:
            self._empty_batches += 1
            return ImportReport(0, 0, 1)
        for latency in batch_values:
            self.record(tenant_id, latency)
        state = self._tenants[tenant_id]
        state.batch_count += 1
        return ImportReport(len(batch_values), 1, 0)

    def import_records(self, records: Iterable[Any]) -> ImportReport:
        accepted = 0
        touched: set[Hashable] = set()
        for record in records:
            tenant_id, latency = parse_observation(record)
            self.record(tenant_id, latency)
            accepted += 1
            touched.add(tenant_id)
        return ImportReport(accepted, len(touched), 0)

    def add_histogram(self, tenant_id: Hashable, histogram: HdrHistogram) -> ImportReport:
        """Add one HdrHistogram batch as that tenant's distribution evidence."""
        if not isinstance(histogram, HdrHistogram):
            raise TypeError("histogram must be an HdrHistogram instance")
        count = histogram.get_total_count()
        if count == 0:
            self._empty_batches += 1
            return ImportReport(0, 0, 1)

        state = self._tenants.setdefault(tenant_id, TenantState())
        for item in histogram.get_recorded_iterator():
            value = coerce_latency(item.value_iterated_to)
            item_count = int(item.count_added_in_this_iter_step)
            for _ in range(item_count):
                state.add(value)
            self._accepted += item_count
        state.batch_count += 1

        if self._aggregate is not None:
            try:
                self._aggregate.add(histogram)
            except IndexError:
                for item in histogram.get_recorded_iterator():
                    self._aggregate.record_value(
                        item.value_iterated_to,
                        item.count_added_in_this_iter_step,
                    )
        return ImportReport(count, 1, 0)

    def add_histoblob(self, tenant_id: Hashable, encoded_histogram: str) -> ImportReport:
        """Decode and add a transportable HdrHistogram V2 histoblob batch."""
        return self.add_histogram(tenant_id, HdrHistogram.decode(encoded_histogram))

    def merge_gate(self, other: "TenantGate") -> "TenantGate":
        if not isinstance(other, TenantGate):
            raise TypeError("can only merge another TenantGate")
        for tenant_id, other_state in other.tenants.items():
            state = self._tenants.setdefault(tenant_id, TenantState())
            state.extend(other_state.values)
            state.batch_count += other_state.batch_count
        self._accepted += other.total_count
        self._empty_batches += other.empty_batch_count
        if self._aggregate is not None and other.aggregate_histogram is not None:
            try:
                self._aggregate.add(other.aggregate_histogram)
            except IndexError:
                iterator = other.aggregate_histogram.get_recorded_iterator()
                for item in iterator:
                    self._aggregate.record_value(
                        item.value_iterated_to,
                        item.count_added_in_this_iter_step,
                    )
        return self

    def _reference_for(
        self,
        tenant_id: Hashable,
        reference: SLOReference | Mapping[Hashable, SLOReference] | None,
    ) -> SLOReference:
        if reference is None:
            return self.default_reference
        if isinstance(reference, Mapping):
            return reference.get(tenant_id, self.default_reference)
        return reference

    def evaluate(
        self,
        tenant_id: Hashable,
        reference: SLOReference | Mapping[Hashable, SLOReference] | None = None,
    ) -> TenantDecision:
        slo = self._reference_for(tenant_id, reference)
        state = self._tenants.get(tenant_id)
        count = len(state.values) if state is not None else 0
        base = TenantDecision(
            tenant_id=tenant_id,
            status=DecisionStatus.INSUFFICIENT_SAMPLES.value,
            release_allowed=False,
            sample_count=count,
            required_samples=slo.min_samples,
            percentile=slo.percentile,
            reference_limit=slo.limit,
            percentile_rank=None,
            percentile_value=None,
            min_value=None,
            max_value=None,
            above_limit_count=0,
            reason=(
                f"tenant {tenant_id!r} has {count} credible samples; "
                f"minimum is {slo.min_samples}"
            ),
        )
        if count < slo.min_samples:
            return base

        ordered = sorted(state.values)
        rank = min(count, max(1, math.ceil(slo.percentile * count / 100.0)))
        percentile_value = ordered[rank - 1]
        above_limit_count = count - bisect_right(ordered, slo.limit)
        if percentile_value > slo.limit:
            return TenantDecision(
                tenant_id=tenant_id,
                status=DecisionStatus.FAIL.value,
                release_allowed=False,
                sample_count=count,
                required_samples=slo.min_samples,
                percentile=slo.percentile,
                reference_limit=slo.limit,
                percentile_rank=rank,
                percentile_value=percentile_value,
                min_value=ordered[0],
                max_value=ordered[-1],
                above_limit_count=above_limit_count,
                reason=(
                    f"{slo.percentile:g}th percentile {percentile_value} "
                    f"exceeds fixed limit {slo.limit:g}"
                ),
            )
        return TenantDecision(
            tenant_id=tenant_id,
            status=DecisionStatus.PASS.value,
            release_allowed=True,
            sample_count=count,
            required_samples=slo.min_samples,
            percentile=slo.percentile,
            reference_limit=slo.limit,
            percentile_rank=rank,
            percentile_value=percentile_value,
            min_value=ordered[0],
            max_value=ordered[-1],
            above_limit_count=above_limit_count,
            reason=(
                f"{slo.percentile:g}th percentile {percentile_value} "
                f"is within fixed limit {slo.limit:g}"
            ),
        )

    def evaluate_all(
        self,
        reference: SLOReference | Mapping[Hashable, SLOReference] | None = None,
    ) -> dict[Hashable, TenantDecision]:
        return {
            tenant_id: self.evaluate(tenant_id, reference)
            for tenant_id in sorted(self._tenants, key=tenant_sort_key)
        }

    def status_counts(
        self,
        reference: SLOReference | Mapping[Hashable, SLOReference] | None = None,
    ) -> dict[str, int]:
        return dict(Counter(decision.status for decision in self.evaluate_all(reference).values()))

    def aggregate_trend(self, percentile: float = DEFAULT_PERCENTILE) -> dict[str, Any]:
        if self._aggregate is None or self._aggregate.get_total_count() == 0:
            return {
                "count": 0,
                "percentile": percentile,
                "percentile_value": None,
                "min_value": None,
                "max_value": None,
                "used_for_release": False,
            }
        return {
            "count": self._aggregate.get_total_count(),
            "percentile": percentile,
            "percentile_value": self._aggregate.get_value_at_percentile(percentile),
            "min_value": self._aggregate.get_min_value(),
            "max_value": self._aggregate.get_max_value(),
            "out_of_range_count": self._aggregate_out_of_range,
            "used_for_release": False,
        }

    def compact_observation_bytes(self) -> int:
        return sum(len(state.values) * state.values.itemsize for state in self._tenants.values())

    def tenant_state_bytes(self) -> int:
        return sum(
            sys.getsizeof(tenant_id) + state.estimated_bytes()
            for tenant_id, state in self._tenants.items()
        )

    def memory_report(self) -> dict[str, int]:
        aggregate_bytes = (
            self._aggregate.counts_len * self._aggregate.get_word_size()
            if self._aggregate is not None
            else 0
        )
        return {
            "tenant_count": len(self._tenants),
            "compact_observation_bytes": self.compact_observation_bytes(),
            "estimated_tenant_state_bytes": self.tenant_state_bytes(),
            "aggregate_histogram_counter_bytes": aggregate_bytes,
        }


def replay_tenant_counts(config: ReplayConfig) -> list[int]:
    """Return deterministic skewed tenant frequencies summing to record_count."""
    counts = [1] * config.tenant_count
    protected = config.protected_tenant_index
    counts[protected] = PROTECTED_SAMPLE_COUNT

    reserved = sum(counts)
    big_index = 0
    counts[big_index] += int(round((config.record_count - reserved) * 0.60))

    remaining = config.record_count - sum(counts)
    other_indices = [
        index
        for index in range(config.tenant_count)
        if index not in (big_index, protected)
    ]
    weights = [1.0 / (position + 1) ** 1.25 for position in range(len(other_indices))]
    weight_sum = sum(weights)
    raw_counts = [remaining * weight / weight_sum for weight in weights]
    floor_counts = [int(value) for value in raw_counts]
    for index, count in zip(other_indices, floor_counts):
        counts[index] += count

    leftover = remaining - sum(floor_counts)
    fractional_order = sorted(
        range(len(other_indices)),
        key=lambda position: raw_counts[position] - floor_counts[position],
        reverse=True,
    )
    for position in fractional_order:
        if leftover <= 0:
            break
        counts[other_indices[position]] += 1
        leftover -= 1
    if sum(counts) != config.record_count:
        raise RuntimeError("replay tenant counts do not conserve record count")
    return counts


def iter_replay_records(config: ReplayConfig) -> Iterable[tuple[str, int]]:
    """Yield the fixed 128-tenant, 100000-record high-skew fixture."""
    rng = random.Random(config.seed)
    counts = replay_tenant_counts(config)
    protected = config.protected_tenant_index
    for tenant_index, count in enumerate(counts):
        tenant_id = f"tenant-{tenant_index:03d}"
        if tenant_index == protected:
            for _ in range(count):
                yield tenant_id, rng.randint(600, 899)
            continue

        extreme_tail_count = min(180, count // 300) if tenant_index == 0 else 0
        for position in range(count):
            if position < extreme_tail_count:
                latency = rng.randint(10_000, 1_000_000)
            else:
                latency = max(1, min(90, int(rng.lognormvariate(math.log(10.0), 0.60))))
            yield tenant_id, latency


def generate_replay_records(config: ReplayConfig | None = None) -> list[tuple[str, int]]:
    return list(iter_replay_records(config or ReplayConfig()))


def low_frequency_memory_probe() -> dict[str, Any]:
    """Compare resident tenant state for 32 and 64 one-record tenants."""
    sizes: dict[int, int] = {}
    compact: dict[int, int] = {}
    for tenant_count in (32, 64):
        gate = TenantGate(SLOReference(limit=DEFAULT_LIMIT, min_samples=1))
        for index in range(tenant_count):
            gate.record(f"low-frequency-{index:03d}", index + 1)
        sizes[tenant_count] = gate.tenant_state_bytes()
        compact[tenant_count] = gate.compact_observation_bytes()
    delta = sizes[64] - sizes[32]
    return {
        "tenants_32_state_bytes": sizes[32],
        "tenants_64_state_bytes": sizes[64],
        "state_growth_bytes": delta,
        "compact_32_bytes": compact[32],
        "compact_64_bytes": compact[64],
        "compact_growth_bytes": compact[64] - compact[32],
        "limit_bytes": ONE_MIB,
        "within_one_mib": delta < ONE_MIB,
    }


def run_replay(
    config: ReplayConfig | None = None,
    *,
    shuffle: bool = True,
    batch_size: int = 1000,
) -> ReplayResult:
    """Import the deterministic fixture in shuffled batches and judge every tenant."""
    config = config or ReplayConfig()
    records = generate_replay_records(config)
    ingestion = list(records)
    if shuffle:
        random.Random(config.seed ^ 0x5EED).shuffle(ingestion)

    gate = TenantGate(config.reference)
    for start in range(0, len(ingestion), batch_size):
        gate.import_records(ingestion[start : start + batch_size])

    decisions = gate.evaluate_all()
    protected_id = f"tenant-{config.protected_tenant_index:03d}"
    summary = {
        "config": {
            "tenant_count": config.tenant_count,
            "record_count": config.record_count,
            "seed": config.seed,
            "protected_tenant_id": protected_id,
            "reference": asdict(config.reference),
        },
        "record_count": gate.total_count,
        "tenant_count": len(decisions),
        "status_counts": gate.status_counts(config.reference),
        "protected_decision": decisions[protected_id].to_dict(),
        "aggregate_trend": gate.aggregate_trend(config.reference.percentile),
        "memory_growth": low_frequency_memory_probe(),
        "memory_report": gate.memory_report(),
    }
    return ReplayResult(gate, decisions, summary, records)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay tenant latency gating fixtures")
    parser.add_argument("--tenants", type=int, default=DEFAULT_TENANT_COUNT)
    parser.add_argument("--records", type=int, default=DEFAULT_RECORD_COUNT)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--limit", type=float, default=DEFAULT_LIMIT)
    parser.add_argument("--percentile", type=float, default=DEFAULT_PERCENTILE)
    parser.add_argument("--min-samples", type=int, default=DEFAULT_MIN_SAMPLES)
    parser.add_argument("--no-shuffle", action="store_true", help="keep generated tenant order")
    args = parser.parse_args(argv)

    tracemalloc.start()
    started = perf_counter()
    reference = SLOReference(
        limit=args.limit,
        percentile=args.percentile,
        min_samples=args.min_samples,
    )
    config = ReplayConfig(
        tenant_count=args.tenants,
        record_count=args.records,
        seed=args.seed,
        reference=reference,
    )
    result = run_replay(config, shuffle=not args.no_shuffle)
    result.summary["elapsed_seconds"] = round(perf_counter() - started, 4)
    _, peak = tracemalloc.get_traced_memory()
    result.summary["tracemalloc_peak_bytes"] = peak
    print(json.dumps(result.summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
