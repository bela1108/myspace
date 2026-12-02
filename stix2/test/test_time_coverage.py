import copy

import pytest

import stix2
from stix2 import CompositeDataSource, Filter, MemorySource, MemoryStore
from stix2.time_coverage import (
    CONFIRMED_COLLECTION_GAP, CONFIRMED_OBSERVATION, UNCONFIRMED_GAP,
    has_full_time_coverage, make_time_coverage, query_time_coverage,
    with_time_coverage,
)
from stix2.utils import parse_into_datetime


DAY_START = "2026-01-01T00:00:00Z"
DAY_END = "2026-01-02T00:00:00Z"
OBJECT_REF = "url--00000000-0000-4000-8000-000000000001"


def _observed_data(report_id):
    return stix2.v21.ObservedData(
        id=report_id,
        first_observed=DAY_START,
        last_observed=DAY_END,
        number_observed=100,
        object_refs=[OBJECT_REF],
    )


def _timestamp(value):
    return parse_into_datetime(value)


def test_full_coverage_preserves_source_intervals():
    observed_data = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000001",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[
            {
                "start": _timestamp("2026-01-01T00:00:00Z"),
                "end": _timestamp("2026-01-01T12:00:00Z"),
                "source_ref": "identity--collector-a",
            },
            {
                "start": _timestamp("2026-01-01T12:00:00Z"),
                "end": _timestamp("2026-01-02T00:00:00Z"),
                "source_ref": "identity--collector-b",
            },
        ],
    )

    coverage = observed_data["x_time_coverage"]
    assert coverage["coverage_status"] == CONFIRMED_OBSERVATION
    assert coverage["full_coverage"] is True
    assert coverage["source_intervals"] == [
        {
            "start": _timestamp("2026-01-01T00:00:00Z"),
            "end": _timestamp("2026-01-01T12:00:00Z"),
            "coverage_status": CONFIRMED_OBSERVATION,
            "source_ref": "identity--collector-a",
        },
        {
            "start": _timestamp("2026-01-01T12:00:00Z"),
            "end": _timestamp("2026-01-02T00:00:00Z"),
            "coverage_status": CONFIRMED_OBSERVATION,
            "source_ref": "identity--collector-b",
        },
    ]
    assert coverage["gap_intervals"] == []
    assert has_full_time_coverage(observed_data) is True
    serialized = observed_data.serialize()
    assert "2026-01-01T00:00:00Z" in serialized


def test_confirmed_collection_gap_is_not_full_coverage():
    observed_data = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000002",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[
            {
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-01T10:00:00Z",
                "source_ref": "identity--collector-a",
            },
            {
                "start": "2026-01-01T16:00:00Z",
                "end": "2026-01-02T00:00:00Z",
                "source_ref": "identity--collector-a",
            },
        ],
        stopped_intervals=[
            {
                "start": "2026-01-01T10:00:00Z",
                "end": "2026-01-01T14:00:00Z",
                "source_ref": "identity--collector-a",
            },
        ],
    )

    coverage = observed_data["x_time_coverage"]
    assert coverage["coverage_status"] == CONFIRMED_COLLECTION_GAP
    assert coverage["full_coverage"] is False
    assert coverage["gap_intervals"] == [
        {
            "start": _timestamp("2026-01-01T10:00:00Z"),
            "end": _timestamp("2026-01-01T14:00:00Z"),
            "coverage_status": CONFIRMED_COLLECTION_GAP,
            "source_ref": "identity--collector-a",
        },
        {
            "start": _timestamp("2026-01-01T14:00:00Z"),
            "end": _timestamp("2026-01-01T16:00:00Z"),
            "coverage_status": UNCONFIRMED_GAP,
        },
    ]
    assert has_full_time_coverage(observed_data) is False


def test_unconfirmed_gap_is_distinct_from_confirmed_collection_gap():
    observed_data = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000004",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": "2026-01-01T10:00:00Z",
            "source_ref": "identity--collector-a",
        }],
    )

    coverage = observed_data["x_time_coverage"]
    assert coverage["coverage_status"] == UNCONFIRMED_GAP
    assert coverage["full_coverage"] is False
    assert coverage["gap_intervals"] == [{
        "start": _timestamp("2026-01-01T10:00:00Z"),
        "end": _timestamp(DAY_END),
        "coverage_status": UNCONFIRMED_GAP,
    }]


def test_coverage_supports_stix_20_observed_data():
    observed_data = stix2.v20.ObservedData(
        first_observed=DAY_START,
        last_observed=DAY_END,
        number_observed=100,
        objects={
            "0": {
                "type": "url",
                "value": "https://example.com/",
            },
        },
    )

    covered = with_time_coverage(
        observed_data,
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )

    assert covered["x_time_coverage"]["coverage_status"] == CONFIRMED_OBSERVATION
    assert '"x_time_coverage"' in covered.serialize()


def test_equal_observation_counts_remain_distinct_in_datastore_query():
    full = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000001",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    interrupted = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000002",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": "2026-01-01T10:00:00Z",
            "source_ref": "identity--collector-a",
        }],
        stopped_intervals=[{
            "start": "2026-01-01T10:00:00Z",
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    store = MemoryStore([full, interrupted])

    assert full["number_observed"] == interrupted["number_observed"] == 100
    assert store.query(
        [Filter("type", "=", "observed-data")],
        time_coverage=CONFIRMED_OBSERVATION,
    ) == [full]
    assert query_time_coverage(
        store,
        coverage_status=CONFIRMED_COLLECTION_GAP,
    ) == [interrupted]
    assert [
        report["x_time_coverage"]["full_coverage"]
        for report in store.query([Filter("type", "=", "observed-data")])
    ] == [True, False]


def test_filesystem_query_filters_by_time_coverage(tmp_path):
    full = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000005",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    interrupted = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000006",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": "2026-01-01T10:00:00Z",
            "source_ref": "identity--collector-a",
        }],
        stopped_intervals=[{
            "start": "2026-01-01T10:00:00Z",
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    store = stix2.FileSystemStore(str(tmp_path))
    store.add(full)
    store.add(interrupted)

    results = store.query(
        [Filter("type", "=", "observed-data")],
        time_coverage=CONFIRMED_COLLECTION_GAP,
    )
    assert len(results) == 1
    assert results[0].id == interrupted.id
    assert results[0]["x_time_coverage"]["coverage_status"] == CONFIRMED_COLLECTION_GAP


def test_composite_query_filters_by_time_coverage():
    full = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000007",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    interrupted = with_time_coverage(
        _observed_data(
            "observed-data--00000000-0000-4000-8000-000000000008",
        ),
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": "2026-01-01T10:00:00Z",
            "source_ref": "identity--collector-a",
        }],
        stopped_intervals=[{
            "start": "2026-01-01T10:00:00Z",
            "end": DAY_END,
            "source_ref": "identity--collector-a",
        }],
    )
    composite = CompositeDataSource()
    composite.add_data_source(MemorySource(full))
    composite.add_data_source(MemorySource(interrupted))

    results = composite.query(
        [Filter("type", "=", "observed-data")],
        time_coverage=CONFIRMED_OBSERVATION,
    )

    assert [result.id for result in results] == [full.id]


def test_coverage_intervals_must_be_ordered():
    with pytest.raises(ValueError):
        make_time_coverage(
            expected_start=DAY_END,
            expected_end=DAY_START,
            source_intervals=[],
        )


def test_invalid_coverage_status_is_rejected():
    with pytest.raises(ValueError):
        query_time_coverage(
            MemoryStore(),
            coverage_status="not-a-status",
        )
    with pytest.raises(ValueError):
        MemoryStore().query(time_coverage="not-a-status")


def test_with_time_coverage_does_not_mutate_original():
    original = _observed_data(
        "observed-data--00000000-0000-4000-8000-000000000003",
    )
    before = copy.deepcopy(original)

    with_time_coverage(
        original,
        expected_start=DAY_START,
        expected_end=DAY_END,
        source_intervals=[{
            "start": DAY_START,
            "end": DAY_END,
        }],
    )

    assert original == before
