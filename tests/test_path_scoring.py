import tracemalloc

from dtaidistance import path_scoring as ps


def test_interval_overlap_touch_and_separation():
    differences = list(
        ps.iter_point_differences(
            [
                ((0.0, 2.0), (1.0, 3.0)),
                ((2.0, 3.0), (3.0, 4.0)),
                ((4.0, 5.0), (6.0, 7.0)),
            ]
        )
    )

    overlap, touch, separated = differences

    assert overlap.overlaps and not overlap.touches and not overlap.separated
    assert overlap.strict_distance == 1.0
    assert overlap.lenient_distance == 0.0

    assert not touch.overlaps and touch.touches and not touch.separated
    assert touch.strict_distance == 1.0
    assert touch.lenient_distance == 0.0

    assert not separated.overlaps and not separated.touches and separated.separated
    assert separated.strict_distance == 2.0
    assert separated.lenient_distance == 1.0


def test_zero_width_point_samples_can_touch():
    point_touch = list(ps.iter_point_differences([(1.0, 1.0)]))[0]

    assert point_touch.touches
    assert not point_touch.overlaps
    assert not point_touch.separated
    assert point_touch.strict_distance == 0.0
    assert point_touch.lenient_distance == 0.0


def test_strict_and_lenient_scores_share_point_differences():
    path = [
        ((0.0, 2.0), (1.0, 3.0)),
        ((2.0, 3.0), (3.0, 4.0)),
        ((4.0, 5.0), (6.0, 7.0)),
    ]
    differences = list(ps.iter_point_differences(path))

    strict_score = ps.score_differences(
        iter(differences), threshold=0.5, scoring=ps.STRICT
    )
    lenient_score = ps.score_differences(
        iter(differences), threshold=0.5, scoring=ps.LENIENT
    )

    assert strict_score.count == 3
    assert strict_score.mean_distance == 4.0 / 3.0
    assert strict_score.rms_distance == (6.0 / 3.0) ** 0.5
    assert strict_score.violation_count == 3

    assert lenient_score.mean_distance == 1.0 / 3.0
    assert lenient_score.rms_distance == (1.0 / 3.0) ** 0.5
    assert lenient_score.violation_count == 1

    strict_violations = ps.violations_from_differences(
        iter(differences), 0.5, scoring=ps.STRICT
    )
    lenient_violations = ps.violations_from_differences(
        iter(differences), 0.5, scoring=ps.LENIENT
    )
    assert [item.index for item in strict_violations] == [0, 1, 2]
    assert [item.index for item in lenient_violations] == [2]
    assert lenient_violations[0].excess == 0.5


def test_two_endpoint_and_single_point_paths():
    two_endpoints = [
        ((2.0, 3.0), (3.0, 4.0)),
        ((4.0, 5.0), (6.0, 7.0)),
    ]

    strict = ps.score_path(two_endpoints, scoring=ps.STRICT)
    lenient = ps.score_path(two_endpoints, scoring=ps.LENIENT)

    assert strict.count == 2
    assert strict.mean_distance == 1.5
    assert strict.rms_distance == 2.5 ** 0.5
    assert lenient.mean_distance == 0.5
    assert lenient.rms_distance == 0.5 ** 0.5

    single = ps.score_path([(1.0, (0.0, 2.0))], threshold=0.0)
    assert single.count == 1
    assert single.score == 0.0
    assert single.violation_count == 0

    single_strict = ps.score_path(
        [((3.0, 4.0), (0.0, 2.0))], threshold=0.0, scoring=ps.STRICT
    )
    assert single_strict.score == 2.5
    assert single_strict.violation_count == 1
    assert ps.score_path([((3.0, 4.0), (0.0, 2.0))], threshold=0.0).score == 1.0


def test_repeated_non_one_to_one_mapping_is_counted_each_time():
    shared_left = (0.0, 2.0)
    path = [
        (shared_left, (1.0, 3.0)),
        (shared_left, (2.0, 4.0)),
        (shared_left, (3.0, 5.0)),
    ]

    score = ps.score_path(path, threshold=[0.0, 0.0, 0.5])
    violations = ps.list_threshold_violations(path, [0.0, 0.0, 0.5])

    assert score.count == 3
    assert score.mean_distance == 1.0 / 3.0
    assert [item.index for item in violations] == [2]
    assert violations[0].difference.left == ps.SampleInterval(0.0, 2.0)


def test_strict_and_lenient_production_helpers_agree_with_core_scoring():
    path = [
        ((0.0, 2.0), (1.0, 3.0)),
        ((4.0, 5.0), (6.0, 7.0)),
    ]

    strict_score = ps.strict_path_score(path, threshold=0.5)
    lenient_score = ps.lenient_path_score(path, threshold=0.5)
    strict_violations = ps.strict_threshold_violations(path, 0.5)
    lenient_violations = ps.lenient_threshold_violations(path, 0.5)

    assert strict_score.score == ps.score_path(path, scoring=ps.STRICT).score
    assert lenient_score.score == ps.score_path(path).score
    assert [item.index for item in strict_violations] == [0, 1]
    assert [item.index for item in lenient_violations] == [1]


def test_mapping_and_named_interval_inputs_are_supported():
    path = [
        ({"low": 0.0, "high": 2.0}, {"lower": 1.0, "upper": 3.0}),
        (
            ps.SampleInterval(4.0, 5.0),
            type("Candidate", (), {"low": 6.0, "high": 7.0})(),
        ),
    ]

    differences = list(ps.iter_point_differences(path))
    assert [difference.index for difference in differences] == [0, 1]
    assert differences[0].overlaps
    assert differences[1].separated


def test_threshold_length_mismatch_is_rejected():
    path = [((0.0, 1.0), (2.0, 3.0)), ((0.0, 1.0), (3.0, 4.0))]

    try:
        ps.score_path(path, threshold=[1.0])
    except ValueError as exc:
        assert "shorter" in str(exc)
    else:
        raise AssertionError("short threshold sequence was accepted")

    try:
        ps.list_threshold_violations(path, [1.0, 1.0, 1.0])
    except ValueError as exc:
        assert "longer" in str(exc)
    else:
        raise AssertionError("long threshold sequence was accepted")


def test_production_paths_share_one_stream_of_point_differences():
    path = [
        ((0.0, 2.0), (1.0, 3.0)),
        ((2.0, 3.0), (3.0, 4.0)),
        ((4.0, 5.0), (6.0, 7.0)),
    ]

    class SinglePassPath:
        def __init__(self):
            self.iterations = 0

        def __iter__(self):
            self.iterations += 1
            if self.iterations > 1:
                raise AssertionError("aligned path was streamed more than once")
            return iter(path)

    single_pass_path = SinglePassPath()
    aggregate, violations = ps.analyze_path(
        single_pass_path, threshold=0.5, scoring=ps.LENIENT
    )
    expected_aggregate = ps.score_path(path, threshold=0.5)
    expected_violations = ps.list_threshold_violations(path, 0.5)

    assert single_pass_path.iterations == 1
    assert aggregate.score == expected_aggregate.score
    assert aggregate.violation_count == expected_aggregate.violation_count
    assert [item.index for item in violations] == [
        item.index for item in expected_violations
    ]
    assert violations[0].difference == expected_violations[0].difference


def test_large_streaming_path_keeps_only_reported_violations():
    path_size = 14_000
    pair = ((0.0, 1.0), (1.0, 2.0))

    def aligned_path():
        for _ in range(path_size):
            yield pair

    tracemalloc.start()
    score = ps.score_path(aligned_path(), threshold=0.5)
    _current, peak_without_reports = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert score.count == path_size
    assert score.score == 0.0
    assert score.violation_count == 0
    assert peak_without_reports < 65_536

    tracemalloc.start()
    strict_violations = ps.list_threshold_violations(
        aligned_path(), 0.5, scoring=ps.STRICT
    )
    _current, peak_with_reports = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(strict_violations) == path_size
    assert peak_with_reports > peak_without_reports


def test_point_difference_does_not_store_four_alternative_distances():
    assert ps.PointDifference._fields == (
        "index",
        "left",
        "right",
        "center_distance",
        "signed_gap",
    )
