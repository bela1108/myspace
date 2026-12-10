"""Tests for deterministic quota-weight bucket reconciliation."""

from __future__ import annotations

import math

import numpy as np
import pytest

from jax.experimental import quota_weights as qw


def _reference_nets(positions, weights, edges):
  count = len(edges) - 1
  nets = []
  for bucket in range(count):
    left = edges[bucket]
    right = edges[bucket + 1]
    values = []
    for x, weight in zip(positions, weights):
      if not math.isfinite(x) or not math.isfinite(weight):
        continue
      if bucket == count - 1:
        inside = left <= x <= right
      else:
        inside = left <= x < right
      if inside:
        values.append(weight)
    nets.append(math.fsum(values))
  return np.asarray(nets, dtype=np.float64)


def _make_stream(n=4096, seed=11):
  rng = np.random.default_rng(seed)
  edges = np.linspace(-3.0, 3.0, 8)
  positions = rng.uniform(-3.0, 3.0, n)
  weights = rng.normal(0.0, 4.0, n)
  for start in range(20, n - 2, 37):
    magnitude = float(rng.choice([1_000.0, 12_000.0, 80_000.0]))
    coordinate = float(rng.uniform(-2.9, 2.9))
    positions[start] = coordinate
    positions[start + 1] = coordinate
    weights[start] = magnitude
    weights[start + 1] = -magnitude
  missing = rng.choice(n, 80, replace=False)
  weights[missing] = np.nan
  positions[rng.choice(n, 25, replace=False)] = np.nan
  return edges, positions, weights


def test_boundary_ownership_matches_histogram_default():
  edges = np.array([0.0, 10.0, 20.0])
  positions = np.array([0.0, 10.0, 20.0])
  weights = np.array([3.0, 7.0, 9.0])

  left_closed = qw.reconcile_quota_weights(
    weights, positions=positions, boundaries=edges, backend="exact"
  )
  right_closed = qw.reconcile_quota_weights(
    weights,
    positions=positions,
    boundaries=edges,
    edge_policy="right_closed",
    backend="exact",
  )

  np.testing.assert_array_equal(left_closed.net, [3.0, 16.0])
  np.testing.assert_array_equal(left_closed.valid_count, [1, 2])
  np.testing.assert_array_equal(right_closed.net, [10.0, 9.0])
  np.testing.assert_array_equal(right_closed.valid_count, [2, 1])


def test_zero_settlement_is_distinct_from_empty_bucket():
  edges = np.array([0.0, 1.0, 2.0, 3.0, 4.0])
  positions = np.array([0.5, 0.5, 1.5, 2.5, 3.5])
  weights = np.array([100.0, -100.0, 25.0, np.nan, 9.0])
  valid = np.array([True, True, True, True, False])

  report = qw.reconcile_quota_weights(
    weights, positions=positions, boundaries=edges, valid=valid, backend="exact"
  )

  np.testing.assert_array_equal(report.net, [0.0, 25.0, 0.0, 0.0])
  np.testing.assert_array_equal(report.valid_count, [2, 1, 0, 0])
  np.testing.assert_array_equal(report.sample_count, [2, 1, 1, 1])
  np.testing.assert_array_equal(report.missing_count, [0, 0, 1, 1])
  assert list(report.status) == [
    qw.BucketStatus.ZERO_SETTLED.value,
    qw.BucketStatus.SETTLED.value,
    qw.BucketStatus.EMPTY.value,
    qw.BucketStatus.EMPTY.value,
  ]


def test_forward_reverse_and_seven_shard_merge_match_reference():
  edges, positions, weights = _make_stream()
  reference = _reference_nets(positions, weights, edges)
  full = qw.reconcile_quota_weights(
    weights, positions=positions, boundaries=edges, backend="exact"
  )
  reverse = qw.reconcile_quota_weights(
    weights[::-1], positions=positions[::-1], boundaries=edges, backend="exact"
  )
  split = qw.reconcile_split_arrays(
    weights,
    positions=positions,
    boundaries=edges,
    shard_count=7,
    backend="exact",
  )

  assert np.max(np.abs(full.net - reference)) <= 1e-6
  assert np.array_equal(full.net, reverse.net)
  assert len(split.shard_reports) == 7
  assert split.max_merge_error <= 1e-6
  assert np.max(np.abs(split.merged.net - reference)) <= 1e-6

  transported = [
    qw.BucketSettlement.from_bytes(report.to_bytes())
    for report in split.shard_reports
  ]
  merged = qw.merge_settlements(transported)
  np.testing.assert_allclose(merged.net, split.merged.net, atol=0.0, rtol=0.0)


def test_jax_compiled_backend_matches_double_reference():
  pytest.importorskip("jax")
  edges, positions, weights = _make_stream(n=2048, seed=19)
  reference = _reference_nets(positions, weights, edges)
  report = qw.reconcile_quota_weights(
    weights, positions=positions, boundaries=edges, backend="jax"
  )

  assert report.method == "jax-jit-float64"
  assert report.net.dtype == np.float64
  assert np.max(np.abs(report.net - reference)) <= 1e-6


def test_records_serialization_and_fixed_ledger():
  edges, positions, weights = _make_stream(n=1024, seed=23)
  records = [
    qw.QuotaRecord(
      weight=float(weight) if math.isfinite(weight) else float("nan"),
      position=float(position) if math.isfinite(position) else None,
    )
    for position, weight in zip(positions, weights)
  ]
  record_report = qw.reconcile_records(
    records, boundaries=edges, backend="numpy"
  )
  array_report = qw.reconcile_quota_weights(
    weights, positions=positions, boundaries=edges, backend="numpy"
  )
  np.testing.assert_allclose(record_report.net, array_report.net, atol=1e-12)

  ledger = qw.QuotaWeightLedger(boundaries=edges)
  for start, end in qw.chunk_bounds(len(weights), 7):
    ledger.update(weights[start:end], positions=positions[start:end])
  ledger_report = ledger.report()

  assert ledger.update_count == 7
  assert ledger.net.shape == (len(edges) - 1,)
  assert not hasattr(ledger, "samples")
  np.testing.assert_allclose(ledger_report.net, array_report.net, atol=1e-8)

  restored = qw.BucketSettlement.from_json(record_report.to_json())
  np.testing.assert_array_equal(restored.net, record_report.net)
  assert list(restored.status) == list(record_report.status)


def test_explicit_bucket_ids():
  report = qw.reconcile_quota_weights(
    np.array([1.0, 2.0, 3.0, 4.0]),
    bucket_ids=np.array([0, 1, -1, 2]),
    num_buckets=3,
    backend="exact",
  )
  np.testing.assert_array_equal(report.net, [1.0, 2.0, 4.0])
  assert report.outside_count == 1
