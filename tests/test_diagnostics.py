import time

import numpy as np
import pytest
from scipy.signal import argrelextrema

from kneed import KneeLocator, diagnose_curve, diagnose_knee
from kneed.data_generator import DataGenerator
from kneed.diagnostics import scan_detection_state


def alternating_extrema_curve(n=28_000):
    x = np.arange(n, dtype=float)
    parity = np.arange(n) % 2
    y = x / (n - 1) + 0.01 * np.where(parity == 0, 1.0, -1.0)
    return x, y


def sparse_high_peak_curve(n=28_000, peak_count=31):
    x = np.arange(n, dtype=float)
    y = np.sqrt(np.linspace(0.0, 1.0, n))
    peak_indices = np.linspace(2_000, n - 2_000, peak_count, dtype=int)
    y[peak_indices] += 3.0
    return x, y


def equal_plateau_curve(n=28_000, block_count=1_400):
    block_size = n // block_count
    x = np.arange(n, dtype=float)
    y = np.repeat(np.linspace(0.0, 1.0, block_count), block_size)
    return x, y


def overlapping_difference_plateau_curve(n=300):
    x = np.arange(n, dtype=float)
    normalized_x = x / (n - 1)
    difference_shape = np.zeros(n)
    plateau_start, plateau_end = 100, 200
    difference_shape[plateau_start : plateau_end + 1] = 0.2
    difference_shape[:plateau_start] = np.linspace(0.0, 0.2, plateau_start)
    difference_shape[plateau_end + 1 :] = np.linspace(
        0.2, 0.0, n - plateau_end - 1
    )
    y = normalized_x + difference_shape
    y[0] = 0.0
    y[-1] = 1.0
    return x, y


def legacy_candidate_knees(locator, online=True):
    """Small-reference implementation of the pre-optimization nested scan."""
    difference = locator.y_difference
    maxima_indices = locator.maxima_indices
    minima_indices = locator.minima_indices
    maxima_threshold_index = 0
    minima_threshold_index = 0
    detection_active = True
    threshold = None
    threshold_index = None
    candidates = []
    seen = set()

    for i in range(len(difference)):
        if i < maxima_indices[0]:
            continue
        j = i + 1
        if i == len(difference) - 1:
            break

        if (maxima_indices == i).any():
            threshold = locator.Tmx[maxima_threshold_index]
            threshold_index = i
            maxima_threshold_index += 1
            detection_active = True
        if (minima_indices == i).any():
            threshold = 0.0
            minima_threshold_index += 1
            detection_active = False

        if detection_active and difference[j] < threshold:
            if locator.curve == "convex":
                if locator.direction == "decreasing":
                    knee = locator.x[threshold_index]
                    norm_knee = locator.x_normalized[threshold_index]
                else:
                    knee = locator.x[-(threshold_index + 1)]
                    norm_knee = locator.x_normalized[threshold_index]
            else:
                if locator.direction == "decreasing":
                    knee = locator.x[-(threshold_index + 1)]
                    norm_knee = locator.x_normalized[threshold_index]
                else:
                    knee = locator.x[threshold_index]
                    norm_knee = locator.x_normalized[threshold_index]

            if knee not in seen:
                seen.add(knee)
                candidates.append((knee, norm_knee))
            if not online:
                return candidates

    return candidates


def test_online_order_and_offline_first_position():
    x, y = DataGenerator.bumpy()
    online = KneeLocator(
        x, y, curve="convex", direction="decreasing", online=True
    )
    offline = KneeLocator(
        x, y, curve="convex", direction="decreasing", online=False
    )
    trace = online.diagnose()

    assert trace.candidate_knees.tolist() == [26, 31, 41, 46, 53]
    assert trace.candidate_norm_knees == pytest.approx(
        [
            0.2921348314606742,
            0.348314606741573,
            0.4606741573033708,
            0.5168539325842696,
            0.5955056179775281,
        ]
    )
    assert online.all_knees == [26, 31, 41, 46, 53]
    assert online.knee == 53
    assert offline.knee == 26
    assert trace.offline_knee == 26
    assert trace.online_knee == 53
    assert offline.diagnose().offline_knee == 26
    assert diagnose_curve(x, y, curve="convex", direction="decreasing").candidate_knees.tolist() == [
        26,
        31,
        41,
        46,
        53,
    ]


def test_repeated_diagnosis_does_not_append_history():
    x, y = DataGenerator.bumpy()
    locator = KneeLocator(
        x, y, curve="convex", direction="decreasing", online=True
    )
    first = locator.diagnose()
    second = locator.diagnose()

    assert first is second
    assert locator.diagnostics is first
    assert locator.diagnostic is first
    assert locator.trace is first
    assert locator.disabled_points == first.disabled_indices
    assert locator.re_enabled_indices == first.reactivated_indices
    assert locator.candidate_trajectory == first.candidates
    assert tuple(first["overlap_points"]) == first.overlap_indices
    assert first["candidate_scores"] == pytest.approx(first.candidate_scores)
    assert first.get("does_not_exist", "default") == "default"
    assert len(locator.diagnostic_history) == 1
    assert locator.diagnostic_history[0] is first

    knees_before = list(locator.all_knees)
    norm_knees_before = list(locator.all_norm_knees)
    locator.find_knee()
    locator.find_knee()
    locator.diagnose()
    locator.diagnose()

    assert locator.all_knees == knees_before
    assert locator.all_norm_knees == norm_knees_before
    assert len(locator.diagnostic_history) == 1

    report_one = diagnose_curve(*alternating_extrema_curve(n=200))
    report_two = diagnose_curve(*alternating_extrema_curve(n=200))
    assert report_one.to_dict()["candidate_knees"] == report_two.to_dict()["candidate_knees"]
    assert diagnose_knee(
        *alternating_extrema_curve(n=50), S=0.0
    ).candidate_indices.size > 0


def test_alternating_state_events_and_coordinates():
    n = 12
    x = np.arange(n, dtype=float)
    y = x / (n - 1) + 0.01 * np.where(np.arange(n) % 2 == 0, 1.0, -1.0)
    locator = KneeLocator(x, y, S=0.0, online=True)
    trace = locator.diagnose()

    assert trace.reactivated_indices == tuple(range(0, n - 1, 2))
    assert trace.disabled_indices == tuple(range(1, n - 2, 2))
    assert trace.candidate_indices.tolist() == list(range(0, n - 1, 2))
    assert trace.candidate_knees == pytest.approx(np.arange(0, n - 1, 2))
    assert trace.candidate_norm_knees == pytest.approx(
        np.arange(0, n - 1, 2) / (n - 1)
    )

    for point in trace.candidates:
        assert point.normalized_knee == pytest.approx(
            trace.x_normalized[point.anchor_index]
        )
        assert point.score == pytest.approx(
            point.anchor_difference - point.crossing_difference
        )
        assert point.threshold_margin == pytest.approx(
            point.threshold - point.crossing_difference
        )
        assert point.score > 0.0


def test_overlap_points_are_recorded_on_equal_plateau():
    difference = np.array([0.0, 1.0, 1.0, 1.0, 0.0])
    maxima = argrelextrema(difference, np.greater_equal)[0]
    minima = argrelextrema(difference, np.less_equal)[0]
    scan = scan_detection_state(difference, maxima, minima, difference[maxima])

    assert scan.overlap_indices == (2,)
    overlap_events = [event for event in scan.events if event.overlap]
    assert [(event.index, event.kind) for event in overlap_events] == [
        (2, "maximum"),
        (2, "minimum"),
    ]
    maximum_event, minimum_event = overlap_events
    assert maximum_event.active_after is True
    assert minimum_event.active_after is False

    x, y = overlapping_difference_plateau_curve()
    locator = KneeLocator(x, y, curve="concave", direction="increasing", S=0.0)
    trace = locator.diagnose()
    assert len(trace.overlap_indices) >= 90
    assert {100, 101, 102}.issubset(set(trace.overlap_indices))
    assert all(
        event.overlap
        for event in trace.events
        if event.index in {100, 101, 102} and event.kind == "maximum"
    )


@pytest.mark.parametrize(
    "curve, direction",
    [
        ("concave", "increasing"),
        ("concave", "decreasing"),
        ("convex", "increasing"),
        ("convex", "decreasing"),
    ],
)
@pytest.mark.parametrize("seed", range(12))
def test_optimized_scan_matches_legacy_order(curve, direction, seed):
    rng = np.random.default_rng(1_300_077 + seed)
    n = int(rng.integers(12, 180))
    x = np.arange(n, dtype=float)
    kind = seed % 4
    if kind == 0:
        y = rng.normal(size=n)
    elif kind == 1:
        y = np.cumsum(rng.normal(scale=0.2, size=n))
    elif kind == 2:
        y = np.repeat(rng.normal(size=(n + 3) // 4), 4)[:n]
    else:
        y = x / (n - 1) + rng.choice([-1.0, 1.0]) * 0.05 * (
            np.arange(n) % 2 == 0
        )

    locator = KneeLocator(
        x,
        y,
        S=float(rng.choice([0.0, 0.5, 1.0, 2.0])),
        curve=curve,
        direction=direction,
        online=True,
    )
    trace = locator.diagnose()
    expected = legacy_candidate_knees(locator, online=True)

    assert trace.candidate_knees.tolist() == [knee for knee, _ in expected]
    assert trace.candidate_norm_knees == pytest.approx(
        [norm_knee for _, norm_knee in expected], rel=1e-12, abs=1e-12
    )

    offline = KneeLocator(
        x,
        y,
        S=locator.S,
        curve=curve,
        direction=direction,
        online=False,
    )
    expected_offline = legacy_candidate_knees(offline, online=False)
    if expected_offline:
        assert offline.knee == expected_offline[0][0]
        assert trace.offline_knee == expected_offline[0][0]


def test_28000_alternating_extrema_complexity_and_completeness():
    n = 28_000
    x, y = alternating_extrema_curve(n)

    started = time.perf_counter()
    locator = KneeLocator(x, y, S=1.0, online=True)
    elapsed = time.perf_counter() - started
    trace = locator.diagnose()

    assert elapsed < 5.0
    assert locator.N == n
    assert len(locator.x) == n and len(locator.y) == n
    assert len(locator.x_difference) == n and len(locator.y_difference) == n
    assert len(locator.maxima_indices) == 14_000
    assert len(locator.minima_indices) == 14_000
    assert trace.candidate_indices.tolist() == list(range(0, n, 2))
    assert trace.candidate_knees == pytest.approx(np.arange(0, n, 2, dtype=float))
    assert len(locator.all_knees) == 14_000
    assert locator.knee == n - 2
    assert locator.norm_knee == pytest.approx((n - 2) / (n - 1))
    assert np.all(np.isfinite(trace.candidate_scores))

    repeated = locator.diagnose()
    assert repeated is trace
    assert len(locator.diagnostic_history) == 1


def test_sparse_high_peak_load_retains_every_observation():
    n = 28_000
    x, y = sparse_high_peak_curve(n)

    started = time.perf_counter()
    locator = KneeLocator(x, y, S=1.0, online=True)
    elapsed = time.perf_counter() - started
    trace = locator.diagnose()

    assert elapsed < 5.0
    assert len(locator.y) == n
    assert len(trace.y_difference) == n
    assert len(trace.candidates) == len(locator.all_knees)
    assert trace.candidate_knees.tolist() == locator.all_knees
    assert trace.candidate_indices.size == len(locator.all_knees)
    assert len(trace.reactivated_indices) >= 31
    assert locator.diagnose() is trace


def test_equal_plateau_load_is_deterministic_and_full_resolution():
    n = 28_000
    x, y = equal_plateau_curve(n)

    started = time.perf_counter()
    first = KneeLocator(x, y, S=1.0, online=True)
    first_elapsed = time.perf_counter() - started
    second = KneeLocator(x, y, S=1.0, online=True)

    assert first_elapsed < 5.0
    assert len(np.unique(y)) == 1_400
    assert len(first.y) == n
    assert len(first.y_difference) == n
    assert first.diagnose().candidate_knees.tolist() == second.diagnose().candidate_knees.tolist()
    assert first.diagnose().candidate_scores == pytest.approx(
        second.diagnose().candidate_scores
    )
    assert first.diagnose().candidate_norm_knees == pytest.approx(
        second.diagnose().candidate_norm_knees
    )
    assert len(first.diagnostic_history) == 1
    first.diagnose()
    assert len(first.diagnostic_history) == 1
