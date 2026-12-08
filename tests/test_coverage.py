import json

import pytest

from ddsketch import CoverageBatch
from ddsketch import CoverageCompatibilityError
from ddsketch import CoverageStatus
from ddsketch import DDSketch
from ddsketch import RangeInterval
from ddsketch.ddsketch import BaseDDSketch
from ddsketch.mapping import LogarithmicMapping
from ddsketch.store import DenseStore


def make_sketch(values, relative_accuracy=0.01):
    sketch = DDSketch(relative_accuracy=relative_accuracy)
    for value in values:
        sketch.add(float(value))
    return sketch


def test_disjoint_64_shards_match_original_replay():
    blocks = [list(range(index * 16, (index + 1) * 16)) for index in range(64)]
    batch = CoverageBatch(expected_ranges={"batch": (0, 1024)})
    reference = DDSketch()

    for shard_index, block in enumerate(blocks):
        for value in block:
            reference.add(float(value))
        shard = make_sketch(block)
        batch.submit(
            "batch",
            "shard-{:02d}".format(shard_index),
            (shard_index * 16, (shard_index + 1) * 16),
            shard,
            revision=1,
        )

    report = batch.report("batch")

    assert report.status == CoverageStatus.COMPLETE
    assert report.publishable is True
    assert report.count == 1024.0
    assert report.covered_ranges == (RangeInterval(0.0, 1024.0),)
    assert report.gaps == ()
    assert report.overlaps == ()
    assert report.credible_ranges == (RangeInterval(0.0, 1024.0),)

    for quantile in (0.0, 0.01, 0.1, 0.5, 0.9, 0.99, 1.0):
        assert report.quantile(quantile) == reference.get_quantile_value(quantile)

    page = batch.publication_page()
    json.dumps(page)
    assert page["autopublishable_segments"] == ["batch"]


def test_partial_sync_reports_gap_and_credible_interval():
    batch = CoverageBatch()
    partial = make_sketch(range(50))

    report = batch.submit(
        "latency",
        "shard-7",
        (0, 50),
        partial,
        revision=1,
        declared_range=(0, 100),
    )

    assert report.status == CoverageStatus.PARTIAL
    assert report.publishable is False
    assert report.count == 50.0
    assert report.gaps == (RangeInterval(50.0, 100.0),)
    assert report.covered_ranges == (RangeInterval(0.0, 50.0),)
    assert report.credible_ranges == (RangeInterval(0.0, 50.0),)
    assert report.quantile(0.6) == partial.get_quantile_value(0.6)

    page = batch.publication_page()
    assert page["autopublishable_segments"] == []
    assert page["issuable_segments"] == ["latency"]
    assert batch.issue("latency") is report


def test_complete_update_replaces_partial_and_duplicate_material_is_idempotent():
    partial_values = [1.0] * 50
    complete_values = [1.0] * 50 + [10.0] * 50
    partial = make_sketch(partial_values)
    complete = make_sketch(complete_values)
    naive = make_sketch(partial_values)
    naive.merge(complete)
    assert naive.count == 150.0
    assert naive.get_quantile_value(0.6) != complete.get_quantile_value(0.6)

    batch = CoverageBatch()
    batch.submit(
        "latency",
        "shard-1",
        (0, 50),
        partial,
        revision=1,
        declared_range=(0, 100),
    )

    report = batch.replace_shard(
        "latency",
        "shard-1",
        (0, 100),
        complete,
        revision=2,
        declared_range=(0, 100),
    )

    assert report.status == CoverageStatus.COMPLETE
    assert report.publishable is True
    assert report.count == 100.0
    assert report.gaps == ()
    assert report.quantile(0.6) == complete.get_quantile_value(0.6)

    repeated_revision = batch.replace_shard(
        "latency",
        "shard-1",
        (0, 100),
        complete,
        revision=2,
        declared_range=(0, 100),
    )
    assert repeated_revision.count == 100.0
    assert len(repeated_revision.contributions) == 1

    first_material = batch.replace_shard(
        "latency",
        "shard-1",
        (0, 100),
        complete,
        revision=3,
        material_id="complete-material",
    )
    second_material = batch.replace_shard(
        "latency",
        "shard-1",
        (0, 100),
        complete,
        revision=3,
        material_id="complete-material",
    )
    assert first_material.count == 100.0
    assert second_material.count == 100.0
    assert len(second_material.contributions) == 1

    batch.submit("latency", "shard-1", (0, 50), partial, revision=1)
    stale_report = batch.report("latency")
    assert stale_report.count == 100.0
    assert len(stale_report.contributions) == 1


def test_partial_overlap_is_reported_with_credible_end_intervals():
    batch = CoverageBatch()

    for shard_index in range(64):
        start = shard_index * 6
        block = list(range(start, start + 16))
        shard = make_sketch(block)
        batch.submit(
            "batch",
            "shard-{:02d}".format(shard_index),
            (block[0], block[-1] + 1),
            shard,
            revision=1,
        )

    report = batch.report("batch")
    assert report.status == CoverageStatus.OVERLAPPING
    assert report.publishable is False
    assert len(report.overlaps) == 125
    assert any(
        overlap.interval == RangeInterval(6.0, 16.0)
        and overlap.left_id == "shard-00:1"
        and overlap.right_id == "shard-01:1"
        for overlap in report.overlaps
    )
    assert report.credible_ranges == (
        RangeInterval(0.0, 6.0),
        RangeInterval(388.0, 394.0),
    )


def test_eight_overlapping_revisions_keep_only_active_contributions():
    batch = CoverageBatch()
    reference = make_sketch(range(1024))

    for shard_index in range(64):
        start = shard_index * 16
        block = list(range(start, start + 16))
        for revision in range(8):
            batch.replace_shard(
                "batch",
                "shard-{:02d}".format(shard_index),
                (start, start + 16),
                make_sketch(block),
                revision=revision,
            )

    report = batch.report("batch")
    assert len(batch._segments["batch"].seen_ids) == 512
    assert len(report.contributions) == 64
    assert report.status == CoverageStatus.COMPLETE
    assert report.count == 1024.0
    assert report.overlaps == ()
    for quantile in (0.0, 0.5, 0.99, 1.0):
        assert report.quantile(quantile) == reference.get_quantile_value(quantile)


def test_unrelated_segment_reports_remain_issuable():
    batch = CoverageBatch(expected_ranges={"healthy": (0, 4), "broken": (0, 10)})
    batch.submit(
        "healthy", "healthy-shard", (0, 4), make_sketch([1, 2, 3, 4]), revision=1
    )
    batch.submit(
        "broken",
        "broken-shard",
        (0, 5),
        make_sketch(range(5)),
        revision=1,
        declared_range=(0, 10),
    )

    healthy = batch.issue("healthy")
    broken = batch.issue("broken")

    assert healthy.status == CoverageStatus.COMPLETE
    assert healthy.publishable is True
    assert broken.status == CoverageStatus.PARTIAL
    assert broken.publishable is False
    assert healthy.quantile(0.5) is not None
    assert broken.quantile(0.5) is not None

    page = batch.publication_page()
    assert set(page["segments"]) == {"healthy", "broken"}
    assert page["autopublishable_segments"] == ["healthy"]


def test_incompatible_mapping_coordinates_are_rejected():
    batch = CoverageBatch()
    batch.submit("segment", "same-gamma-offset-zero", (0, 1), DDSketch(), revision=1)
    shifted_mapping = LogarithmicMapping(0.01, offset=100)
    shifted_sketch = BaseDDSketch(
        shifted_mapping,
        DenseStore(),
        DenseStore(),
        0.0,
    )
    with pytest.raises(
        CoverageCompatibilityError, match="different mapping coordinates"
    ):
        batch.submit(
            "segment",
            "same-gamma-offset-100",
            (1, 2),
            shifted_sketch,
            revision=1,
        )

    with pytest.raises(
        CoverageCompatibilityError, match="different mapping coordinates"
    ):
        batch.report("segment")


def test_interval_validation():
    with pytest.raises(ValueError):
        RangeInterval(2, 1)
    with pytest.raises(ValueError):
        RangeInterval(float("nan"), 2)
    assert RangeInterval(0, 1).intersection(RangeInterval(1, 2)) is None
