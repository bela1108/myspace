"""Helpers for describing temporal coverage of observed-data objects."""

import copy

from .datastore.filters import Filter
from .utils import parse_into_datetime

CONFIRMED_OBSERVATION = "confirmed_observation"
CONFIRMED_COLLECTION_GAP = "confirmed_collection_gap"
UNCONFIRMED_GAP = "unconfirmed_gap"

COVERAGE_STATUSES = (
    CONFIRMED_OBSERVATION,
    CONFIRMED_COLLECTION_GAP,
    UNCONFIRMED_GAP,
)

TIME_COVERAGE_PROPERTY = "x_time_coverage"


def _timestamp(value):
    timestamp = parse_into_datetime(value)
    if timestamp.tzinfo is None:
        raise ValueError("time coverage timestamps must include a timezone")
    return timestamp


def _interval(interval):
    start = _timestamp(interval["start"])
    end = _timestamp(interval["end"])
    if end < start:
        raise ValueError("time coverage interval end must not precede start")

    result = dict(interval)
    result["start"] = start
    result["end"] = end
    return result


def _validate_coverage_status(status):
    if status not in COVERAGE_STATUSES:
        raise ValueError(
            "time coverage status must be one of: {}".format(
                ", ".join(COVERAGE_STATUSES),
            ),
        )


def make_time_coverage(
    expected_start,
    expected_end,
    source_intervals,
    stopped_intervals=None,
):
    """Build an x_time_coverage value from source collection intervals."""
    expected_start = _timestamp(expected_start)
    expected_end = _timestamp(expected_end)
    if expected_end < expected_start:
        raise ValueError("expected coverage end must not precede start")

    confirmed_intervals = [_interval(item) for item in source_intervals]
    stopped_intervals = [_interval(item) for item in (stopped_intervals or [])]
    for interval in stopped_intervals:
        if not interval.get("source_ref"):
            raise ValueError("confirmed collection gaps require source_ref")

    for interval in confirmed_intervals + stopped_intervals:
        if interval["start"] < expected_start or interval["end"] > expected_end:
            raise ValueError("coverage intervals must be within expected coverage")
    _ensure_intervals_do_not_overlap(
        confirmed_intervals,
        "source intervals must not overlap",
    )
    _ensure_intervals_do_not_overlap(
        stopped_intervals,
        "stopped intervals must not overlap",
    )
    _ensure_interval_groups_do_not_overlap(
        confirmed_intervals,
        stopped_intervals,
    )

    has_unconfirmed_gap = _has_unconfirmed_gap(
        expected_start,
        expected_end,
        confirmed_intervals,
    )
    if stopped_intervals:
        coverage_status = CONFIRMED_COLLECTION_GAP
    elif has_unconfirmed_gap:
        coverage_status = UNCONFIRMED_GAP
    else:
        coverage_status = CONFIRMED_OBSERVATION
    has_gap = bool(stopped_intervals) or has_unconfirmed_gap

    return {
        "coverage_status": coverage_status,
        "expected_start": expected_start,
        "expected_end": expected_end,
        "full_coverage": not has_gap,
        "source_intervals": [
            _interval_for_serialization(interval)
            for interval in confirmed_intervals
        ],
        "gap_intervals": [
            _gap_for_serialization(interval)
            for interval in _gap_intervals(
                expected_start,
                expected_end,
                confirmed_intervals,
                stopped_intervals,
            )
        ],
    }


def with_time_coverage(observed_data, **kwargs):
    """Return a copy of observed-data with x_time_coverage attached."""
    coverage = make_time_coverage(**kwargs)
    new_inner = copy.deepcopy(observed_data._inner)
    new_inner[TIME_COVERAGE_PROPERTY] = coverage
    return type(observed_data)(allow_custom=True, **new_inner)


def query_time_coverage(data_source, query=None, coverage_status=None):
    """Query observed-data and optionally filter by coverage status."""
    if coverage_status is not None:
        _validate_coverage_status(coverage_status)
    filters = list(query or [])
    filters.append(Filter("type", "=", "observed-data"))
    results = data_source.query(filters)
    if coverage_status is None:
        return results
    return filter_by_time_coverage(results, coverage_status)


def has_full_time_coverage(observed_data):
    """Return whether observed-data explicitly covers its expected window."""
    coverage = observed_data.get(TIME_COVERAGE_PROPERTY)
    return bool(coverage and coverage.get("full_coverage") is True)


def filter_by_time_coverage(stix_objects, coverage_status):
    """Filter observed-data objects by x_time_coverage status."""
    _validate_coverage_status(coverage_status)
    return [
        stix_obj for stix_obj in stix_objects
        if stix_obj.get(TIME_COVERAGE_PROPERTY, {}).get("coverage_status")
        == coverage_status
    ]


def _has_unconfirmed_gap(expected_start, expected_end, confirmed_intervals):
    cursor = expected_start
    for interval in _merge_intervals(confirmed_intervals):
        if interval["start"] > cursor:
            return True
        cursor = max(cursor, interval["end"])
    return cursor < expected_end


def _gap_intervals(
    expected_start,
    expected_end,
    confirmed_intervals,
    stopped_intervals,
):
    gaps = []
    cursor = expected_start
    occupied = _merge_intervals(confirmed_intervals + stopped_intervals)
    for interval in occupied:
        if interval["start"] > cursor:
            gaps.append({
                "start": cursor,
                "end": interval["start"],
                "coverage_status": UNCONFIRMED_GAP,
            })
        cursor = max(cursor, interval["end"])

    if cursor < expected_end:
        gaps.append({
            "start": cursor,
            "end": expected_end,
            "coverage_status": UNCONFIRMED_GAP,
        })

    for interval in _sorted_intervals(stopped_intervals):
        gaps.append({
            "start": interval["start"],
            "end": interval["end"],
            "coverage_status": CONFIRMED_COLLECTION_GAP,
            "source_ref": interval.get("source_ref"),
        })

    return _sorted_intervals(gap for gap in gaps if gap["start"] != gap["end"])


def _sorted_intervals(intervals):
    return sorted(
        intervals,
        key=lambda interval: (interval["start"], interval["end"]),
    )


def _merge_intervals(intervals):
    merged = []
    for interval in _sorted_intervals(intervals):
        if not merged or interval["start"] > merged[-1]["end"]:
            merged.append(dict(interval))
        else:
            if merged[-1].get("source_ref") != interval.get("source_ref"):
                merged[-1].pop("source_ref", None)
            merged[-1]["end"] = max(merged[-1]["end"], interval["end"])
    return merged


def _ensure_intervals_do_not_overlap(intervals, message):
    previous_end = None
    for interval in _sorted_intervals(intervals):
        if previous_end is not None and interval["start"] < previous_end:
            raise ValueError(message)
        previous_end = interval["end"]


def _ensure_interval_groups_do_not_overlap(left_intervals, right_intervals):
    for left in left_intervals:
        for right in right_intervals:
            if left["start"] < right["end"] and right["start"] < left["end"]:
                raise ValueError(
                    "source and stopped intervals must not overlap",
                )


def _interval_for_serialization(interval):
    result = {
        "start": interval["start"],
        "end": interval["end"],
        "coverage_status": CONFIRMED_OBSERVATION,
    }
    if interval.get("source_ref") is not None:
        result["source_ref"] = interval["source_ref"]
    return result


def _gap_for_serialization(interval):
    result = {
        "start": interval["start"],
        "end": interval["end"],
        "coverage_status": interval["coverage_status"],
    }
    if interval.get("source_ref") is not None:
        result["source_ref"] = interval["source_ref"]
    return result
