import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import trust_scoring as ts

DIMENSION = 16
SAMPLE_COUNT = 8192
SEED = 20261209


def fixed_samples():
    rng = np.random.default_rng(SEED)
    return rng.normal(size=(SAMPLE_COUNT, DIMENSION)).astype(np.float64)


def fixed_weights():
    return np.linspace(-0.75, 0.75, DIMENSION, dtype=np.float64)


def balanced_sizes(total, target):
    chunk_count = min(
        total // 4,
        max((total + 255) // 256, round(total / target)),
    )
    base, remainder = divmod(total, chunk_count)
    sizes = [base + (1 if index < remainder else 0) for index in range(chunk_count)]
    assert all(4 <= size <= 256 for size in sizes)
    assert sum(sizes) == total
    return sizes


def partition_chunks(samples, sizes):
    chunks = []
    start = 0
    for size in sizes:
        chunks.append(samples[start : start + size])
        start += size
    assert start == len(samples)
    return chunks


def canonical_reference(samples, weights):
    return np.array(
        [ts.reference_linear_score(row, weights) for row in samples],
        dtype=np.float64,
    )


def test_chunk_kernel_matches_per_record_reference():
    rng = np.random.default_rng(1)
    samples = rng.normal(size=(37, DIMENSION))
    weights = rng.normal(size=DIMENSION)
    empty = np.empty((0, DIMENSION), dtype=np.float64)
    shards = [samples[:7], empty, samples[7:20], samples[20:]]

    assert np.array_equal(ts.concatenate_feature_shards(shards), samples)

    scores, gradients = ts.score_feature_shards(shards, weights)
    reference = canonical_reference(samples, weights)

    assert scores.shape == (37,)
    assert gradients.shape == (37, DIMENSION)
    assert np.max(np.abs(scores - reference)) < 1e-12
    np.testing.assert_array_equal(gradients, np.broadcast_to(weights, (37, DIMENSION)))


def test_all_chunk_lengths_empty_shards_and_swapped_order():
    samples = fixed_samples()
    weights = fixed_weights()
    reference = canonical_reference(samples, weights)
    empty = np.empty((0, DIMENSION), dtype=np.float64)

    for target_size in range(4, 257):
        sizes = balanced_sizes(SAMPLE_COUNT, target_size)
        chunks = partition_chunks(samples, sizes)
        shards = [empty]
        for index, chunk in enumerate(chunks):
            shards.append(chunk)
            if index % max(1, len(chunks) // 10) == 0:
                shards.append(empty)
        shards.append(empty)

        scores, gradients = ts.score_feature_shards(shards, weights)

        assert scores.shape == (SAMPLE_COUNT,)
        assert gradients.shape == (SAMPLE_COUNT, DIMENSION)
        assert np.max(np.abs(scores - reference)) < 1e-9
        np.testing.assert_array_equal(gradients, np.broadcast_to(weights, (SAMPLE_COUNT, DIMENSION)))

    sizes = balanced_sizes(SAMPLE_COUNT, 64)
    chunks = partition_chunks(samples, sizes)
    order = np.random.default_rng(11).permutation(len(chunks))
    swapped_chunks = [chunks[index] for index in order]
    swapped_samples = np.concatenate(swapped_chunks, axis=0)
    swapped_reference = canonical_reference(swapped_samples, weights)

    scores, gradients = ts.score_feature_shards([empty, *swapped_chunks, empty], weights)

    assert np.max(np.abs(scores - swapped_reference)) < 1e-9
    np.testing.assert_array_equal(gradients, np.broadcast_to(weights, swapped_samples.shape))


def test_scale_extra_peak_memory_is_below_12_mib():
    samples = fixed_samples()
    weights = fixed_weights()
    chunks = partition_chunks(samples, balanced_sizes(SAMPLE_COUNT, 128))
    empty = np.empty((0, DIMENSION), dtype=np.float64)

    (scores, gradients), peak_bytes = ts.traced_peak_bytes(
        ts.score_feature_shards, [empty, *chunks, empty], weights
    )

    assert scores.size == SAMPLE_COUNT
    assert gradients.shape == (SAMPLE_COUNT, DIMENSION)
    assert peak_bytes < 12 * ts.MEBIBYTE, f"peak={peak_bytes / ts.MEBIBYTE:.3f} MiB"


def test_placeholder_payloads_cannot_change_valid_decisions():
    weights = np.zeros(DIMENSION, dtype=np.float64)
    weights[0] = 0.5
    policy = ts.AuditPolicy(threshold=0.5)

    def valid_record(record_id, first_value):
        features = np.zeros(DIMENSION, dtype=np.float64)
        features[0] = first_value
        return {"record_id": record_id, "valid": True, "features": features}

    baseline_records = [valid_record("A", 1.0), valid_record("B", -2.0)]
    baseline = ts.audit_trust_records(baseline_records, weights, policy=policy, batch_id="baseline")

    placeholder_records = [
        {"record_id": "P-blank", "valid": False, "features": None},
        {"record_id": "P-empty", "marker": "placeholder", "features": []},
        {
            "record_id": "P-zero",
            "valid": 0,
            "features": [0.0] * DIMENSION,
            "weights": [1.0] * DIMENSION,
        },
        {
            "record_id": "P-finite",
            "valid": "占位",
            "features": [1e100] * DIMENSION,
            "weights": [1e100] * DIMENSION,
        },
        {"record_id": "P-marker", "record_marker": "PLACEHOLDER", "features": ["?"]},
    ]
    mixed_records = baseline_records + placeholder_records
    np.random.default_rng(3).shuffle(mixed_records)

    batch = ts.audit_trust_records(mixed_records, weights, policy=policy, batch_id="mixed")

    assert batch.status == ts.STATUS_SCORED
    assert batch.valid_count == 2
    assert batch.placeholder_count == len(placeholder_records)
    assert batch.invalid_count == 0

    for record_id in ("A", "B"):
        baseline_record = baseline.by_id()[record_id]
        mixed_record = batch.by_id()[record_id]
        assert mixed_record.risk_score == baseline_record.risk_score
        assert mixed_record.decision == baseline_record.decision
        np.testing.assert_array_equal(mixed_record.gradient, baseline_record.gradient)

    assert batch.by_id()["A"].risk_score == 0.5
    assert batch.by_id()["A"].decision == ts.DECISION_REJECTED
    assert batch.by_id()["B"].risk_score == -1.0
    assert batch.by_id()["B"].decision == ts.DECISION_APPROVED
    json.dumps(batch.to_dict(), ensure_ascii=False)


def test_critical_boundary_decision_is_stable_across_sharding():
    weights = np.zeros(DIMENSION, dtype=np.float64)
    weights[0] = 0.5
    boundary = np.zeros(DIMENSION, dtype=np.float64)
    boundary[0] = 1.0
    below_boundary = np.zeros(DIMENSION, dtype=np.float64)
    below_boundary[0] = np.nextafter(1.0, 0.0)

    batch = ts.audit_trust_records(
        [
            {"record_id": "exact", "valid": True, "features": boundary},
            {"record_id": "below", "valid": True, "features": below_boundary},
        ],
        weights,
        policy=ts.AuditPolicy(threshold=0.5),
    )

    exact = batch.by_id()["exact"]
    below = batch.by_id()["below"]
    assert exact.risk_score == 0.5
    assert exact.decision == ts.DECISION_REJECTED
    assert below.risk_score < 0.5
    assert below.decision == ts.DECISION_APPROVED

    samples = np.vstack([boundary, below_boundary, np.zeros((254, DIMENSION))])
    for chunk_size in (4, 16, 64, 256):
        shards = [samples[start : start + chunk_size] for start in range(0, len(samples), chunk_size)]
        scores, _ = ts.score_feature_shards(shards, weights)
        assert scores[0] == 0.5
        assert scores[1] < 0.5


def test_all_placeholder_batch_pending_differs_from_zero_score():
    weights = np.ones(DIMENSION, dtype=np.float64)

    pending = ts.audit_trust_records(
        [{"record_id": "P1", "valid": False, "features": [0.0] * DIMENSION}],
        weights,
    )
    assert pending.status == ts.STATUS_PENDING_REVIEW
    assert pending.summary()["status_label"] == "待核"
    assert pending.pending_reason == "no_valid_records"
    assert pending.valid_count == 0
    assert pending.scores.shape == (0,)
    assert pending.gradients.shape == (0, DIMENSION)

    zero_batch = ts.audit_trust_records(
        [{"record_id": "Z1", "valid": True, "features": [0.0] * DIMENSION}],
        weights,
        policy=ts.AuditPolicy(threshold=0.0),
    )
    assert zero_batch.status == ts.STATUS_SCORED
    assert zero_batch.scores[0] == 0.0
    assert zero_batch.summary()["zero_score_count"] == 1
    assert zero_batch.records[0].decision == ts.DECISION_REJECTED

    strict_zero = ts.audit_trust_records(
        [{"record_id": "Z2", "valid": True, "features": [0.0] * DIMENSION}],
        weights,
        policy=ts.AuditPolicy(threshold=0.0, reject_at_or_above=False),
    )
    assert strict_zero.status == ts.STATUS_SCORED
    assert strict_zero.records[0].decision == ts.DECISION_APPROVED


def test_noncompliant_records_are_isolated_from_valid_neighbor():
    weights = np.ones(DIMENSION, dtype=np.float64)
    records = [
        {"record_id": "bad-shape", "valid": True, "features": [1.0] * 15},
        {"record_id": "good", "valid": True, "features": np.ones(DIMENSION)},
        {"record_id": "bad-nan", "valid": True, "features": [np.nan, *([1.0] * 15)]},
    ]

    batch = ts.audit_trust_records(records, weights)

    assert batch.status == ts.STATUS_SCORED
    assert batch.valid_count == 1
    assert batch.invalid_count == 2
    assert [record.state for record in batch.records] == [
        ts.STATE_INVALID,
        ts.STATE_SCORED,
        ts.STATE_INVALID,
    ]
    assert batch.by_id()["good"].risk_score == 16.0


def test_chinese_and_column_key_schema():
    features = np.arange(1, DIMENSION + 1, dtype=np.float64)
    weights = np.arange(DIMENSION, dtype=np.float64)
    record = {
        "申请单号": "CN-001",
        "有效标记": "有效",
        "权重": weights.tolist(),
    }
    for index, value in enumerate(features):
        record[f"特征值_{index}"] = float(value)

    batch = ts.audit_trust_records([record])
    expected = ts.reference_linear_score(features, weights)

    assert batch.valid_count == 1
    assert batch.valid_ids == ["CN-001"]
    assert batch.scores[0] == expected
    np.testing.assert_allclose(batch.gradients[0], weights)


def test_autograd_linear_gradient_matches_reference():
    import autograd.numpy as anp
    from autograd import grad

    rng = np.random.default_rng(21)
    features = rng.normal(size=DIMENSION)
    weights = rng.normal(size=DIMENSION)

    def score_model(values):
        return anp.dot(values, weights)

    autograd_score = float(score_model(features))
    autograd_gradient = grad(score_model)(features)

    assert ts.reference_linear_score(features, weights) == pytest.approx(autograd_score, abs=1e-12)
    np.testing.assert_allclose(autograd_gradient, weights, atol=1e-14)
