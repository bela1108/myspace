"""Tests for the compliance evidence summarizer."""

from ipaddress import ip_network

import pytest

from compliance import evidence, make_fixtures

UPLINK_WIRE = 14 + 20 + 8 + make_fixtures.UPLINK_PAYLOAD
DOWNLINK_WIRE = 14 + 20 + 8 + make_fixtures.DOWNLINK_PAYLOAD

SUBNETS = [ip_network(make_fixtures.SUBSCRIBER_NET)]


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    out_dir = tmp_path_factory.mktemp("fixtures")
    config_path = make_fixtures.generate(str(out_dir))
    return evidence.run(config_path)


def _report(result, point, window, direction):
    for report in result["direction_reports"]:
        if (
            report["point"] == point
            and report["window"] == window
            and report["direction"] == direction
        ):
            return report
    raise AssertionError("missing report %s/%s/%s" % (point, window, direction))


def _verdict(result, window):
    for verdict in result["window_verdicts"]:
        if verdict["window"] == window:
            return verdict
    raise AssertionError("missing verdict " + window)


def test_coverage_segments_merges_within_tolerance():
    segments = evidence.coverage_segments([1.0, 2.0, 2.4, 9.0, 10.0], 2.5)
    assert segments == [(1.0, 2.4), (9.0, 10.0)]


def test_coverage_segments_empty():
    assert evidence.coverage_segments([], 2.5) == []


def test_clip_to_window():
    window = evidence.Window("W", 10.0, 20.0)
    assert evidence.clip_to_window([(0.0, 12.0), (15.0, 30.0)], window) == [
        (10.0, 12.0),
        (15.0, 20.0),
    ]


def test_classify_direction():
    assert evidence.classify_direction("10.0.0.7", "203.0.113.9", SUBNETS) == "uplink"
    assert evidence.classify_direction("203.0.113.9", "10.0.0.7", SUBNETS) == "downlink"
    assert evidence.classify_direction("192.0.2.1", "192.0.2.2", SUBNETS) is None


def test_zero_kind_no_coverage_without_packets():
    point = evidence.CapturePoint("p", "x", frozenset({"uplink"}))
    window = evidence.Window("W", 0.0, 60.0)
    directional = {"uplink": [], "downlink": []}
    report = evidence.summarize_direction([], directional, point, window, "uplink", 2.5, 0.99)
    assert report.zero_kind == evidence.ZeroKind.NO_COVERAGE


def test_w1_activity_lower_bounds(result):
    uplink = _report(result, "edge-a", "W1", "uplink")
    assert uplink["bytes_lower_bound"] == 20 * UPLINK_WIRE
    assert uplink["zero_kind"] is None
    downlink = _report(result, "edge-a", "W1", "downlink")
    assert downlink["bytes_lower_bound"] == 19 * DOWNLINK_WIRE
    assert _verdict(result, "W1")["verdict"] == "activity_observed"


def test_w1_coverage_shows_missing_segment(result):
    uplink = _report(result, "edge-a", "W1", "uplink")
    assert uplink["coverage_ratio"] == pytest.approx(38 / 60, abs=1e-3)
    assert len(uplink["covered_segments"]) == 2


def test_w2_zero_values_are_typed(result):
    uplink = _report(result, "edge-a", "W2", "uplink")
    assert uplink["bytes_lower_bound"] == 0
    assert uplink["zero_kind"] == "partial_coverage"
    downlink_b = _report(result, "edge-b", "W2", "downlink")
    assert downlink_b["zero_kind"] == "no_coverage"
    uplink_b = _report(result, "edge-b", "W2", "uplink")
    assert uplink_b["responsible"] is False
    assert uplink_b["zero_kind"] == "not_responsible"


def test_w2_single_direction_coverage_is_not_bidirectional_silence(result):
    verdict = _verdict(result, "W2")
    assert verdict["verdict"] == "silence_not_provable"
    assert verdict["verdict"] != "bidirectional_silence_proven"
    assert verdict["directions"]["uplink"]["state"] == "silent_unproven"
    assert verdict["reasons"]


def test_w3_full_coverage_silence_is_provable(result):
    uplink = _report(result, "edge-a", "W3", "uplink")
    assert uplink["zero_kind"] == "observed_silence"
    assert uplink["coverage_ratio"] == pytest.approx(1.0)
    assert _verdict(result, "W3")["verdict"] == "bidirectional_silence_proven"


def test_downlink_only_point_never_testifies_uplink(result):
    for report in result["direction_reports"]:
        if report["point"] == "edge-b" and report["direction"] == "uplink":
            assert report["responsible"] is False
            assert report["bytes_lower_bound"] is None


def test_no_window_overclaims_silence(result):
    """A window with any coverage gap must never read as bidirectional silence."""
    for verdict in result["window_verdicts"]:
        if verdict["verdict"] == "bidirectional_silence_proven":
            continue
        states = [d["state"] for d in verdict["directions"].values()]
        assert not all(s == "silent_proven" for s in states)
    proven = [
        v["window"]
        for v in result["window_verdicts"]
        if v["verdict"] == "bidirectional_silence_proven"
    ]
    assert proven == ["W3"]
