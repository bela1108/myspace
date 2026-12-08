'''Tests for tenant-scoped latency release gating.'''

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import pytest

from hdrh.tenant_gating import ONE_MIB
from hdrh.tenant_gating import SLOReference
from hdrh.tenant_gating import TenantGate
from hdrh.tenant_gating import low_frequency_memory_probe
from hdrh.tenant_gating import run_replay
from hdrh.histogram import HdrHistogram

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = SLOReference(limit=100.0, percentile=99.0, min_samples=32)


def test_pooled_percentile_cannot_replace_tenant_decision():
    gate = TenantGate(REFERENCE)
    gate.add_batch("big-tenant", [5] * 10000)
    gate.add_batch("small-protected-tenant", [600] * 50)

    big = gate.evaluate("big-tenant")
    small = gate.evaluate("small-protected-tenant")
    trend = gate.aggregate_trend(99.0)

    assert big.status == "pass"
    assert big.release_allowed is True
    assert big.percentile_value == 5
    assert small.status == "fail"
    assert small.release_allowed is False
    assert small.percentile_value == 600
    assert small.above_limit_count == 50
    assert trend["percentile_value"] <= REFERENCE.limit
    assert trend["used_for_release"] is False


def test_minimum_sample_floor_is_consistent_across_import_paths():
    values = [12 + (index % 7) for index in range(32)]

    def build_gate(mode: str) -> TenantGate:
        gate = TenantGate(REFERENCE, maintain_aggregate=False)
        if mode == "whole-batch":
            gate.add_batch("tenant", values)
        elif mode == "chunked-batches":
            for chunk in (values[:7], values[7:20], values[20:]):
                gate.add_batch("tenant", chunk)
        elif mode == "shuffled-records":
            shuffled = values.copy()
            random.Random(17).shuffle(shuffled)
            gate.import_records([("tenant", value) for value in shuffled])
        elif mode == "mapping-records":
            gate.import_records(
                {"tenant_id": "tenant", "latency": value} for value in values
            )
        elif mode == "empty-batches-between":
            gate.add_batch("tenant", [])
            for chunk in (values[:11], values[11:23], values[23:]):
                gate.add_batch("tenant", chunk)
            gate.add_batch("tenant", [])
        else:
            raise AssertionError(mode)
        return gate

    decisions = {mode: asdict(build_gate(mode).evaluate("tenant")) for mode in (
        "whole-batch",
        "chunked-batches",
        "shuffled-records",
        "mapping-records",
        "empty-batches-between",
    )}
    canonical = decisions["whole-batch"]
    for decision in decisions.values():
        assert decision == canonical
        assert decision["status"] == "pass"
        assert decision["sample_count"] == 32
        assert decision["percentile_value"] == max(values)

    for mode in ("whole-batch", "chunked-batches", "shuffled-records"):
        gate = TenantGate(REFERENCE, maintain_aggregate=False)
        short_values = values[:31]
        if mode == "whole-batch":
            gate.add_batch("tenant", short_values)
        elif mode == "chunked-batches":
            gate.add_batch("tenant", short_values[:10])
            gate.add_batch("tenant", short_values[10:])
        else:
            shuffled = short_values.copy()
            random.Random(19).shuffle(shuffled)
            gate.import_records([("tenant", value) for value in shuffled])
        decision = gate.evaluate("tenant")
        assert decision.status == "insufficient_samples"
        assert decision.release_allowed is False
        assert decision.sample_count == 31

    empty_gate = TenantGate(REFERENCE)
    empty_report = empty_gate.add_batch("empty-tenant", [])
    assert empty_report.accepted == 0
    assert empty_report.empty_batches == 1
    assert empty_gate.tenants == {}
    empty_decision = empty_gate.evaluate("empty-tenant")
    missing_decision = empty_gate.evaluate("never-seen-tenant")
    assert empty_decision.status == "insufficient_samples"
    assert empty_decision.sample_count == 0
    assert missing_decision.status == empty_decision.status
    assert missing_decision.release_allowed == empty_decision.release_allowed
    assert missing_decision.sample_count == empty_decision.sample_count
    assert missing_decision.required_samples == empty_decision.required_samples

    canonical_gate = build_gate("whole-batch")
    canonical_gate.merge_gate(empty_gate)
    merged_decision = canonical_gate.evaluate("tenant")
    assert merged_decision.status == "pass"
    assert merged_decision.sample_count == 32


def test_batch_merge_is_commutative_and_order_independent():
    values = [3 + (index % 11) for index in range(48)]
    first = TenantGate(REFERENCE, maintain_aggregate=False)
    first.add_batch("tenant", values[:18])
    first.add_batch("other", [1, 2])
    second = TenantGate(REFERENCE, maintain_aggregate=False)
    second.add_batch("tenant", values[18:])

    left_to_right = TenantGate(REFERENCE, maintain_aggregate=False)
    left_to_right.merge_gate(first).merge_gate(second)
    right_to_left = TenantGate(REFERENCE, maintain_aggregate=False)
    right_to_left.merge_gate(second).merge_gate(first)

    left = left_to_right.evaluate("tenant")
    right = right_to_left.evaluate("tenant")
    assert asdict(left) == asdict(right)
    assert left.sample_count == 48
    assert sorted(left_to_right.tenants["tenant"].values) == sorted(values)
    assert sorted(right_to_left.tenants["tenant"].values) == sorted(values)


def test_low_frequency_tenant_doubling_growth_is_below_one_mib():
    def state_bytes(tenant_count: int) -> int:
        gate = TenantGate(SLOReference(limit=100, min_samples=1), maintain_aggregate=False)
        for index in range(tenant_count):
            gate.record(f"low-frequency-{index:03d}", index + 1)
        return gate.tenant_state_bytes()

    growth = state_bytes(64) - state_bytes(32)
    assert growth < ONE_MIB
    probe = low_frequency_memory_probe()
    assert probe["within_one_mib"] is True
    assert probe["state_growth_bytes"] < ONE_MIB
    assert probe["compact_growth_bytes"] == 32 * 8


def test_histogram_and_histoblob_batches_use_same_sample_floor():
    source = HdrHistogram(1, 1000, 3)
    for value in [12 + (index % 7) for index in range(32)]:
        assert source.record_value(value)

    gate = TenantGate(REFERENCE, maintain_aggregate=False)
    report = gate.add_histogram("histogram-tenant", source)
    decision = gate.evaluate("histogram-tenant")
    assert report.accepted == 32
    assert report.tenant_count == 1
    assert decision.status == "pass"
    assert decision.sample_count == 32

    blob_gate = TenantGate(REFERENCE, maintain_aggregate=False)
    blob_report = blob_gate.add_histoblob("blob-tenant", source.encode())
    blob_decision = blob_gate.evaluate("blob-tenant")
    assert blob_report.accepted == 32
    assert blob_decision.status == "pass"
    assert blob_decision.sample_count == 32

    empty_histogram = HdrHistogram(1, 1000, 3)
    empty_gate = TenantGate(REFERENCE)
    empty_report = empty_gate.add_histogram("empty-histogram", empty_histogram)
    assert empty_report.empty_batches == 1
    assert empty_gate.tenants == {}
    assert empty_gate.evaluate("empty-histogram").status == "insufficient_samples"


def test_standard_replay_has_128_tenants_and_100000_records():
    result = run_replay()
    summary = result.summary
    tenant_counts = Counter(tenant_id for tenant_id, _ in result.records)

    assert summary["record_count"] == 100000
    assert summary["tenant_count"] == 128
    assert len(result.records) == 100000
    assert len(tenant_counts) == 128
    assert sum(tenant_counts.values()) == 100000

    protected = summary["protected_decision"]
    assert protected["tenant_id"] == "tenant-001"
    assert protected["status"] == "fail"
    assert protected["release_allowed"] is False
    assert protected["sample_count"] == 50
    assert protected["above_limit_count"] == 50
    assert all(
        latency > REFERENCE.limit
        for tenant_id, latency in result.records
        if tenant_id == "tenant-001"
    )
    assert summary["aggregate_trend"]["percentile_value"] <= REFERENCE.limit
    assert summary["status_counts"]["fail"] == 1
    assert sum(summary["status_counts"].values()) == 128
    assert summary["memory_growth"]["within_one_mib"] is True

    repeated = run_replay()
    assert repeated.summary["status_counts"] == summary["status_counts"]
    assert repeated.summary["protected_decision"]["percentile_value"] == \
        protected["percentile_value"]


def test_reference_validation_and_tenant_specific_references():
    with pytest.raises(ValueError):
        SLOReference(limit=-1)
    with pytest.raises(ValueError):
        SLOReference(percentile=0)
    with pytest.raises(ValueError):
        SLOReference(percentile=101)
    with pytest.raises(ValueError):
        SLOReference(min_samples=0)

    gate = TenantGate(SLOReference(limit=100, min_samples=1))
    gate.record("strict-tenant", 50)
    gate.record("loose-tenant", 200)
    references = {
        "strict-tenant": SLOReference(limit=40, min_samples=1),
        "loose-tenant": SLOReference(limit=300, min_samples=1),
    }
    assert gate.evaluate("strict-tenant", references).status == "fail"
    assert gate.evaluate("loose-tenant", references).status == "pass"

    with pytest.raises(ValueError):
        gate.record("bad", -1)
    with pytest.raises(ValueError):
        gate.record("bad", float("nan"))


def test_cli_replay_emits_json_summary():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    process = subprocess.run(
        [
            sys.executable,
            "-m",
            "hdrh.tenant_gating",
            "--tenants",
            "16",
            "--records",
            "2000",
            "--min-samples",
            "8",
        ],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    payload = json.loads(process.stdout)
    assert payload["tenant_count"] == 16
    assert payload["record_count"] == 2000
    assert payload["protected_decision"]["status"] == "fail"
    assert payload["memory_growth"]["within_one_mib"] is True
