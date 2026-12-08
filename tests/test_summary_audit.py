import json
import random
import tracemalloc

import numpy as np
import pytest

import ddsketch
from ddsketch import Interval
from ddsketch import SummaryProfile
from ddsketch import SummaryRecord
from ddsketch import audit_summary_batch
from ddsketch.ddsketch import BaseDDSketch
from ddsketch.mapping import CubicallyInterpolatedMapping
from ddsketch.mapping import LinearlyInterpolatedMapping
from ddsketch.mapping import LogarithmicMapping
from ddsketch.store import DenseStore
from ddsketch.summary_audit import MAPPING_CUBIC
from ddsketch.summary_audit import MAPPING_LINEAR
from ddsketch.summary_audit import MAPPING_LOGARITHMIC
from ddsketch.summary_audit import REPORT_COMPLETE
from ddsketch.summary_audit import REPORT_EMPTY
from ddsketch.summary_audit import REPORT_PARTIAL
from ddsketch.summary_audit import THRESHOLD_ABOVE
from ddsketch.summary_audit import THRESHOLD_BELOW
from ddsketch.summary_audit import THRESHOLD_UNPROVEN

QUANTILES = [0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 1.0]


def gamma_for(alpha):
    return 1.0 + 2.0 * alpha / (1.0 - alpha)


def reference_quantile(values, quantile):
    ordered = np.sort(np.asarray(values, dtype=float))
    index = int(quantile * (len(ordered) - 1))
    return float(ordered[index])


def make_sketch(
    values, mapping_class=LogarithmicMapping, alpha=0.05, offset=0.0, source_id=None
):
    mapping = mapping_class(alpha, offset)
    sketch = BaseDDSketch(mapping, DenseStore(), DenseStore(), 0.0)
    for value in values:
        sketch.add(float(value))
    if source_id is not None:
        sketch.source_id = source_id
    return sketch


def make_record(
    source_id,
    intervals,
    alpha=0.01,
    mapping_kind=MAPPING_LOGARITHMIC,
    offset=0.0,
    capacity=512,
    total_count=None,
    **profile_kwargs
):
    profile = SummaryProfile(
        mapping_kind=mapping_kind,
        relative_accuracy=alpha,
        offset=offset,
        gamma=gamma_for(alpha),
        capacity=capacity,
        **profile_kwargs,
    )
    parsed_intervals = [
        item if isinstance(item, Interval) else Interval(*item) for item in intervals
    ]
    if total_count is None:
        total_count = sum(interval.count for interval in parsed_intervals)
    return SummaryRecord(source_id, profile, parsed_intervals, total_count=total_count)


def test_top_level_api_is_exported():
    assert ddsketch.audit_summary_batch is audit_summary_batch
    assert ddsketch.Interval is Interval
    assert ddsketch.SummaryRecord is SummaryRecord
    assert ddsketch.SummaryProfile is SummaryProfile
    assert callable(ddsketch.merge_summary_batch)


def test_merge_requires_identical_mapping_identity():
    target = make_sketch([1.0, 2.0, 3.0], source_id="target")
    same_generation = make_sketch([4.0, 5.0], source_id="same")
    target.merge(same_generation)
    assert target.count == 5.0

    incompatible = [
        (LogarithmicMapping, 0.01, 0.0),
        (LogarithmicMapping, 0.050000001, 0.0),
        (LogarithmicMapping, 0.05, 1.0),
        (LinearlyInterpolatedMapping, 0.05, 0.0),
        (CubicallyInterpolatedMapping, 0.05, 0.0),
    ]
    for mapping_class, alpha, offset in incompatible:
        other = make_sketch([1.0], mapping_class, alpha, offset, "incompatible")
        count_before = target.count
        with pytest.raises(ValueError, match="mapping identities"):
            target.merge(other)
        assert target.count == count_before


def test_supported_generations_cover_reference_and_permutation_state():
    rng = np.random.default_rng(20261209)
    values = np.clip(rng.lognormal(mean=2.0, sigma=1.1, size=3000), 1e-5, 1e5)
    parts = np.array_split(values, 8)
    profiles = [
        (LogarithmicMapping, 0.02, 0.0),
        (LogarithmicMapping, 0.05, 3.0),
        (LinearlyInterpolatedMapping, 0.03, -2.0),
        (CubicallyInterpolatedMapping, 0.04, 1.0),
        (LogarithmicMapping, 0.01, 0.0),
        (LinearlyInterpolatedMapping, 0.06, 5.0),
        (CubicallyInterpolatedMapping, 0.025, -4.0),
        (LogarithmicMapping, 0.08, 2.0),
    ]
    sketches = [
        make_sketch(part, mapping_class, alpha, offset, "generation-%02d" % index)
        for index, (part, (mapping_class, alpha, offset)) in enumerate(
            zip(parts, profiles)
        )
    ]

    report = audit_summary_batch(
        sketches,
        quantiles=QUANTILES,
        threshold_requests=[(0.5, float(np.min(values)) * 0.1)],
    )
    assert report.status == REPORT_COMPLETE
    assert all(
        shard.status == "accepted" and not shard.reasons for shard in report.shards
    )

    ordered = np.sort(values)
    for quantile in QUANTILES:
        true_quantile = float(ordered[int(quantile * (len(ordered) - 1))])
        result = report.quantile_reports[quantile]
        tolerance = 1e-10 * max(1.0, abs(true_quantile))
        assert result.lower_bound <= true_quantile + tolerance
        assert result.upper_bound >= true_quantile - tolerance

    low_decision = report.decide_threshold(0.5, float(np.min(values)) * 0.1)
    high_decision = report.decide_threshold(0.5, float(np.max(values)) * 10.0)
    assert low_decision.state == THRESHOLD_ABOVE
    assert high_decision.state == THRESHOLD_BELOW
    assert report.threshold_decisions[0].state == THRESHOLD_ABOVE

    reversed_report = audit_summary_batch(list(reversed(sketches)), quantiles=QUANTILES)
    shuffled = random.Random(110017).sample(sketches, len(sketches))
    shuffled_report = audit_summary_batch(shuffled, quantiles=QUANTILES)
    assert (
        report.state_digest
        == reversed_report.state_digest
        == shuffled_report.state_digest
    )
    assert reversed_report.to_dict()["quantiles"] == report.to_dict()["quantiles"]
    assert shuffled_report.to_dict()["shards"] == report.to_dict()["shards"]
    json.loads(report.to_json())


def test_threshold_decision_requires_complete_interval_on_one_side():
    record = make_record(
        "narrow",
        [(99.0, 101.0, 1.0), (199.0, 201.0, 1.0)],
        alpha=0.01,
    )
    report = audit_summary_batch([record], quantiles=[0.5])

    assert report.quantile(0.5).lower_bound == pytest.approx(99.0)
    assert report.quantile(0.5).upper_bound == pytest.approx(101.0)
    assert report.decide_threshold(0.5, 102.0).state == THRESHOLD_BELOW
    assert report.decide_threshold(0.5, 98.0).state == THRESHOLD_ABOVE
    uncertain = report.decide_threshold(0.5, 100.0)
    assert uncertain.state == THRESHOLD_UNPROVEN
    assert uncertain.evidence_scope == REPORT_COMPLETE


def test_unverifiable_shard_is_quarantined_but_neighbors_remain():
    good_a = make_record("good-a", [(90.0, 110.0, 10.0)])
    good_b = make_record("good-b", [(190.0, 210.0, 20.0)])
    good_c = make_record("good-c", [(290.0, 310.0, 30.0)])
    bad_profile = SummaryProfile(
        mapping_kind="future-worker-mapping",
        relative_accuracy=0.01,
        gamma=gamma_for(0.01),
        capacity=512,
    )
    bad = SummaryRecord(
        "bad-future",
        bad_profile,
        [Interval(1.0, 2.0, 1.0)],
        total_count=1.0,
    )

    report = audit_summary_batch([good_a, bad, good_b, good_c], quantiles=[0.5])
    accepted_only = audit_summary_batch([good_a, good_b, good_c], quantiles=[0.5])

    assert report.status == REPORT_PARTIAL
    assert len(report.accepted_records) == 3
    assert len(report.quarantined_records) == 1
    assert report.quarantined_records[0].source_id == "bad-future"
    bad_audit = next(
        shard for shard in report.shards if shard.source_id == "bad-future"
    )
    assert bad_audit.status == "quarantined"
    assert any("unsupported_mapping" in reason for reason in bad_audit.reasons)
    assert report.quantile_reports[0.5] == accepted_only.quantile_reports[0.5]
    assert any("bad-future" in explanation for explanation in report.explanations)
    serialized = json.loads(report.to_json(include_retained=True))
    assert serialized["retained_quarantined_shards"][0]["source_id"] == "bad-future"
    assert serialized["status"] == REPORT_PARTIAL


def test_plain_dictionary_summary_accepts_common_field_names():
    report = audit_summary_batch(
        [
            {
                "worker_id": "dict-shard",
                "mapping": {
                    "interpolation": "linear",
                    "relative_accuracy": 0.03,
                    "indexOffset": -1,
                },
                "capacity": 512,
                "intervals": [
                    {"low": 10.0, "high": 20.0, "count": 2},
                    [20.0, 30.0, 3],
                ],
                "total_count": 5,
            }
        ],
        quantiles=[0.5],
    )
    assert report.status == REPORT_COMPLETE
    result = report.quantile(0.5)
    assert result.lower_bound == pytest.approx(20.0)
    assert result.upper_bound == pytest.approx(30.0)
    assert report.shards[0].profile["mapping_kind"] == MAPPING_LINEAR


def test_permutation_of_interval_records_is_state_equivalent():
    rng = random.Random(99)
    records = []
    for shard_index in range(12):
        intervals = []
        for interval_index in range(20):
            base = shard_index * 100.0 + interval_index * 3.0
            count = rng.randint(1, 5)
            intervals.append(Interval(base, base + 1.5, count, base + 0.75))
        alpha = rng.choice([0.01, 0.02, 0.05])
        kind = rng.choice([MAPPING_LOGARITHMIC, MAPPING_LINEAR, MAPPING_CUBIC])
        offset = rng.choice([0.0, 1.0, -1.0])
        records.append(
            make_record(
                "interval-shard-%02d" % shard_index,
                intervals,
                alpha=alpha,
                mapping_kind=kind,
                offset=offset,
            )
        )

    orders = [
        records,
        list(reversed(records)),
        [
            records[index]
            for index in random.Random(1).sample(range(len(records)), len(records))
        ],
    ]
    reports = [
        audit_summary_batch(
            order,
            quantiles=[0.0, 0.25, 0.5, 0.75, 0.99],
            threshold_requests=[(0.5, 500.0)],
        )
        for order in orders
    ]
    assert len({report.state_digest for report in reports}) == 1
    canonical = reports[0].to_dict()
    for report in reports[1:]:
        assert report.to_dict() == canonical


def test_oversized_summary_is_quarantined_without_batch_failure():
    profile = SummaryProfile(
        mapping_kind=MAPPING_LOGARITHMIC,
        relative_accuracy=0.01,
        gamma=gamma_for(0.01),
        capacity=512,
    )
    record = SummaryRecord(
        "too-many-intervals",
        profile,
        [Interval(float(index), float(index + 1), 1.0) for index in range(513)],
        total_count=513.0,
    )
    report = audit_summary_batch([record], quantiles=[0.5])
    assert report.status == REPORT_EMPTY
    assert len(report.quarantined_records) == 1
    assert "interval_limit_exceeded:513>512" in report.shards[0].reasons[0]


def test_64_by_512_merge_extra_peak_is_below_4_mib():
    profile = SummaryProfile(
        mapping_kind=MAPPING_LOGARITHMIC,
        relative_accuracy=0.01,
        gamma=gamma_for(0.01),
        capacity=512,
    )
    records = []
    for shard_index in range(64):
        intervals = []
        for interval_index in range(512):
            lower = shard_index * 100000.0 + interval_index * 1.0
            intervals.append(Interval(lower, lower + 0.25, 1.0, lower + 0.125))
        records.append(
            SummaryRecord(
                "memory-shard-%02d" % shard_index,
                profile,
                intervals,
                total_count=512.0,
            )
        )

    tracemalloc.start(25)
    try:
        current_before, _ = tracemalloc.get_traced_memory()
        report = audit_summary_batch(records, quantiles=(0.5, 0.99))
        _, peak_after = tracemalloc.get_traced_memory()
        extra_peak_bytes = peak_after - current_before
    finally:
        tracemalloc.stop()

    assert report.status == REPORT_COMPLETE
    assert len(report.ledger) == 64 * 512
    assert report.ledger.total_weight == pytest.approx(32768.0)
    assert extra_peak_bytes < 4 * 1024 * 1024, extra_peak_bytes
