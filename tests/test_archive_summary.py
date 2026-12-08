import random

import pytest

from ddsketch import DDSketch
from ddsketch.pb import ddsketch_pb2 as pb
from ddsketch.pb.proto import DDSketchProto


def load_archive(data):
    message = pb.DDSketch()
    message.ParseFromString(data)
    return DDSketchProto.from_proto(message)


def quantile_only_archive(sketch):
    """Return the v1 wire snapshot containing only mapping and bins."""
    full = DDSketchProto.to_proto(sketch)
    snapshot = pb.DDSketch()
    snapshot.mapping.CopyFrom(full.mapping)
    snapshot.positiveValues.CopyFrom(full.positiveValues)
    snapshot.negativeValues.CopyFrom(full.negativeValues)
    snapshot.zeroCount = full.zeroCount
    return snapshot.SerializeToString()


def test_negative_summary_survives_restart():
    values = [-3.0, -2.5, -1.0, 0.0, 1.5]
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(value)

    archive = DDSketchProto.to_proto(sketch).SerializeToString()
    restored = load_archive(archive)

    assert restored.count == 5.0
    assert restored.sum == -5.0
    assert restored.avg == -1.0
    assert restored.min == -3.0
    assert restored.max == 1.5
    assert restored.total == -5.0
    assert restored.mean == -1.0

    report = restored.summary
    assert report["status"] == "complete"
    assert report["complete"] is True
    assert report["coverage"] == 1.0
    assert report["missing_fields"] == []

    for quantile in (0.0, 0.25, 0.5, 0.75, 1.0):
        assert restored.get_quantile_value(quantile) == pytest.approx(
            sketch.get_quantile_value(quantile), rel=1e-12
        )


def test_legacy_archive_keeps_quantiles_but_reports_missing_summary():
    values = [-4.0, -2.0, -1.0, 0.0, 3.0]
    sketch = DDSketch(0.01)
    for value in values:
        sketch.add(value)

    legacy = load_archive(quantile_only_archive(sketch))

    assert legacy.count == 5.0
    assert legacy.summary_status == "missing"
    report = legacy.summary
    assert report["complete"] is False
    assert report["coverage"] == 0.0
    assert report["missing_fields"] == ["sum", "mean", "min", "max"]

    assert legacy.sum is None
    assert legacy.avg is None
    assert legacy.total is None
    assert legacy.mean is None
    assert legacy.min is None
    assert legacy.max is None

    for quantile in (0.0, 0.1, 0.5, 0.9, 1.0):
        assert legacy.get_quantile_value(quantile) == pytest.approx(
            sketch.get_quantile_value(quantile), rel=1e-12
        )


def test_200_archives_roundtrip_within_128_byte_overhead(tmp_path):
    rng = random.Random(20261209)

    for archive_index in range(200):
        bin_count = rng.randint(1, 256)
        sketch = DDSketch(0.01)
        mapping = sketch._mapping
        use_negative_store = rng.random() < 0.7
        keys = list(range(1, bin_count + 1))
        rng.shuffle(keys)

        for key in keys:
            value = mapping.value(key)
            sketch.add(-value if use_negative_store else value)

        nonempty_bins = sum(count > 0 for count in sketch._store.bins)
        nonempty_bins += sum(count > 0 for count in sketch._negative_store.bins)
        assert nonempty_bins <= 256

        full_proto = DDSketchProto.to_proto(sketch)
        new_archive = full_proto.SerializeToString()
        quantile_snapshot = quantile_only_archive(sketch)
        overhead = len(new_archive) - len(quantile_snapshot)
        assert 0 <= overhead <= 128

        archive_path = tmp_path / "archive-{:03d}.bin".format(archive_index)
        archive_path.write_bytes(new_archive)
        restored = load_archive(archive_path.read_bytes())

        assert restored.count == sketch.count
        assert restored.sum == sketch.sum
        assert restored.avg == sketch.avg
        assert restored.min == sketch.min
        assert restored.max == sketch.max
        assert restored.summary_status == "complete"
        assert restored.summary["coverage"] == 1.0

        for quantile in (0.0, 0.25, 0.5, 0.75, 1.0):
            assert restored.get_quantile_value(quantile) == pytest.approx(
                sketch.get_quantile_value(quantile), rel=1e-12
            )


def test_merge_half_legacy_evidence_is_not_complete_population():
    new_sketch = DDSketch(0.01)
    for index in range(50):
        new_sketch.add(-(index + 1) * 0.5)

    legacy_source = DDSketch(0.01)
    for index in range(50):
        legacy_source.add(-(1000 + index) * 0.1)

    new_archive = DDSketchProto.to_proto(new_sketch).SerializeToString()
    legacy_archive = quantile_only_archive(legacy_source)

    for reverse in (False, True):
        new_loaded = load_archive(new_archive)
        legacy_loaded = load_archive(legacy_archive)
        if reverse:
            merged = legacy_loaded.merge(new_loaded)
        else:
            merged = new_loaded.merge(legacy_loaded)

        report = merged.summary
        assert merged.count == 100.0
        assert merged.summary_status == "partial"
        assert report["complete"] is False
        assert report["evidence_count"] == 50.0
        assert report["coverage"] == pytest.approx(0.5)

        assert merged.sum is None
        assert merged.avg is None
        assert merged.min is None
        assert merged.max is None

        assert report["verified_total"] == pytest.approx(new_sketch.sum)
        assert report["verified_mean"] == pytest.approx(new_sketch.avg)
        assert report["verified_min"] == new_sketch.min
        assert report["verified_max"] == new_sketch.max
        assert merged.get_quantile_value(0.5) is not None

        reloaded = load_archive(DDSketchProto.to_proto(merged).SerializeToString())
        assert reloaded.summary_status == "partial"
        assert reloaded.summary["coverage"] == pytest.approx(0.5)
        assert reloaded.summary["verified_mean"] == pytest.approx(new_sketch.avg)
        assert reloaded.avg is None


def test_merge_two_legacy_archives_has_no_summary_evidence():
    legacy_source = DDSketch(0.01)
    legacy_source.add(-1.0)
    legacy_source.add(-2.0)
    legacy_archive = quantile_only_archive(legacy_source)
    first = load_archive(legacy_archive)
    second = load_archive(legacy_archive)
    merged = first.merge(second)

    assert merged.summary_status == "missing"
    assert merged.summary["coverage"] == 0.0
    assert merged.avg is None
    assert merged.summary["verified_mean"] is None
    assert merged.get_quantile_value(0.5) is not None


def test_merge_two_complete_archives_remains_complete():
    first = DDSketch(0.01)
    first.add(-4.0)
    first.add(-2.0)
    second = DDSketch(0.01)
    second.add(-1.0)
    second.add(3.0)

    merged = first.merge(second)

    assert merged.summary_status == "complete"
    assert merged.count == 4.0
    assert merged.sum == -4.0
    assert merged.avg == -1.0
    assert merged.min == -4.0
    assert merged.max == 3.0
