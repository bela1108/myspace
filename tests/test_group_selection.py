# -*- coding: UTF-8 -*-
"""Tests for whole-group non-overlapping candidate selection."""

import itertools
import json
import random
import time

import pytest

from dtaidistance import util_numpy
from dtaidistance.subsequence.groupselection import (
    GroupCandidate,
    GroupSelectionError,
    select_group,
    select_group_or_raise,
)


numpyonly = pytest.mark.skipif(
    util_numpy.test_without_numpy(), reason="NumPy/DTW integration test requires NumPy"
)


def candidate(start, end, difference, candidate_id=None, source_index=None, path=None):
    if source_index is None:
        source_index = start * 1000 + end
    return GroupCandidate(
        start=start,
        end=end,
        difference=difference,
        candidate_id=candidate_id if candidate_id is not None else f"{start}:{end}",
        path=path,
        source_index=source_index,
    )


def brute_force_group(
    candidates, count, shared_endpoints=False, min_length=1, max_length=None
):
    """Small-sample combinatorial oracle; intentionally not used by production."""
    eligible = []
    for index, item in enumerate(candidates):
        length = item.end - item.start + 1
        if length < min_length:
            continue
        if max_length is not None and length > max_length:
            continue
        eligible.append((index, item))

    best = None
    for combo in itertools.combinations(eligible, count):
        chosen = [item for _, item in combo]
        chosen.sort(key=lambda item: item.endpoint_key())
        compatible = all(
            chosen[index].is_compatible_before(chosen[index + 1], shared_endpoints)
            for index in range(count - 1)
        )
        if not compatible:
            continue
        total = sum(item.difference for item in chosen)
        signature = tuple(item.endpoint_key() for item in chosen)
        key = (total, signature)
        if best is None or key < best[0]:
            best = (key, tuple(item.source_index for item in chosen), chosen)
    return best


def test_cheap_long_segment_does_not_hide_two_short_events():
    long_segment = candidate(
        0, 10, 0.5, "long", source_index=0, path=[(0, 0), (1, 1), (2, 2)]
    )
    left_short = candidate(
        0, 4, 1.2, "left", source_index=1, path=[(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)]
    )
    right_short = candidate(
        6,
        10,
        1.2,
        "right",
        source_index=2,
        path=[(0, 6), (1, 7), (2, 8), (3, 9), (4, 10)],
    )
    candidates = [long_segment, left_short, right_short]

    result = select_group(candidates, max_count=2)

    assert result.feasible is True
    assert result.requested_count == 2
    assert result.min_count == 2
    assert result.max_count == 2
    assert result.maximum_cardinality == 2
    assert result.intervals == ((0, 4), (6, 10))
    assert [item.candidate_id for item in result.selected] == ["left", "right"]
    assert result.total_difference == pytest.approx(2.4)
    assert result.endpoint_policy == "disjoint_samples"
    assert result.input_count == 3
    assert result.eligible_count == 3
    assert len(result.path_evidence) == 2
    assert result.path_evidence[0]["interval"] == [0, 4]
    assert result.path_evidence[0]["path"] == [[0, 0], [1, 1], [2, 2], [3, 3], [4, 4]]
    assert result.path_evidence[1]["interval"] == [6, 10]
    assert result.path_evidence[1]["path"] == [[0, 6], [1, 7], [2, 8], [3, 9], [4, 10]]
    json.dumps(result.to_dict(), ensure_ascii=False)


def test_inclusive_length_rule_is_fixed():
    assert candidate(0, 0, 1.0).length == 1
    assert candidate(0, 1, 1.0).length == 2
    assert candidate(0, 2, 1.0).length == 3

    candidates = [
        candidate(0, 0, 0.1, "one-sample"),
        candidate(0, 2, 0.2, "three-samples"),
        candidate(0, 6, 0.3, "seven-samples"),
    ]

    result = select_group(candidates, max_count=1, min_length=2, max_length=6)

    assert result.feasible
    assert result.intervals == ((0, 2),)
    assert result.length_rule == {"min_length": 2, "max_length": 6}
    assert result.eligible_count == 1
    assert result.excluded_by_length == 2

    with pytest.raises(GroupSelectionError):
        select_group(candidates, max_count=1, min_length=3, max_length=2)


def test_shared_endpoint_has_explicit_default_and_allowed_mode():
    first = candidate(0, 3, 1.0, "first")
    second = candidate(3, 7, 1.0, "second")
    adjacent_samples = candidate(4, 7, 1.0, "adjacent")

    default_result = select_group([first, second], max_count=2)
    assert default_result.feasible is False
    assert default_result.selected == ()
    assert default_result.maximum_cardinality == 1
    assert default_result.endpoint_policy == "disjoint_samples"

    shared_result = select_group([first, second], max_count=2, shared_endpoints=True)
    assert shared_result.feasible
    assert shared_result.intervals == ((0, 3), (3, 7))
    assert shared_result.total_difference == 2.0
    assert shared_result.endpoint_policy == "shared_boundary"

    # Raw intervals [0, 3] and [4, 7] do not share a sampled index.
    touching_after_gap = select_group([first, adjacent_samples], max_count=2)
    assert touching_after_gap.feasible
    assert touching_after_gap.intervals == ((0, 3), (4, 7))


def test_tied_total_uses_canonical_chronological_signature():
    candidates = [
        candidate(0, 1, 1.0, "early-short", source_index=0),
        candidate(4, 5, 1.0, "middle-short", source_index=1),
        candidate(0, 2, 1.0, "early-long", source_index=2),
        candidate(6, 7, 1.0, "late-short", source_index=3),
    ]

    first = select_group(candidates, max_count=2)
    shuffled = candidates[:]
    random.Random(7).shuffle(shuffled)
    second = select_group(shuffled, max_count=2)

    expected = ((0, 1), (4, 5))
    assert first.intervals == expected
    assert second.intervals == expected
    assert [item.candidate_id for item in first.selected] == [
        "early-short",
        "middle-short",
    ]
    assert first.total_difference == second.total_difference == 2.0


def test_candidate_limit_is_a_fixed_input_prefix_truncation():
    long_segment = candidate(0, 10, 0.5, "long", source_index=0)
    left_short = candidate(0, 4, 1.2, "left", source_index=1)
    right_short = candidate(6, 10, 1.2, "right", source_index=2)
    candidates = [long_segment, left_short, right_short]

    truncated = select_group(candidates, max_count=2, candidate_limit=2)
    assert truncated.input_count == 3
    assert truncated.candidate_limit == 2
    assert truncated.truncated_count == 1
    assert truncated.eligible_count == 2
    assert truncated.feasible is False
    assert truncated.maximum_cardinality == 1

    complete = select_group(candidates, max_count=2, candidate_limit=3)
    assert complete.truncated_count == 0
    assert complete.intervals == ((0, 4), (6, 10))

    empty_prefix = select_group(candidates, max_count=2, candidate_limit=0)
    assert empty_prefix.feasible is False
    assert empty_prefix.eligible_count == 0
    assert empty_prefix.truncated_count == 3


@pytest.mark.parametrize("shared_endpoints", [False, True])
@pytest.mark.parametrize("count", [1, 2, 3])
def test_dynamic_program_matches_small_combinatorial_enumeration(
    shared_endpoints, count
):
    rng = random.Random(20261212 + count + int(shared_endpoints))
    for trial in range(120):
        candidate_count = rng.randint(1, 9)
        candidates = []
        for source_index in range(candidate_count):
            start = rng.randrange(0, 8)
            end = rng.randrange(start, min(10, start + 5))
            difference = rng.choice([0.0, 0.1, 0.2, 0.5, 1.0, 1.5, rng.random() * 2.0])
            candidates.append(
                candidate(
                    start,
                    end,
                    difference,
                    candidate_id=f"c{source_index}",
                    source_index=source_index,
                )
            )

        result = select_group(
            candidates,
            max_count=count,
            min_count=count,
            shared_endpoints=shared_endpoints,
        )
        oracle = brute_force_group(candidates, count, shared_endpoints=shared_endpoints)

        if oracle is None:
            assert result.feasible is False
            assert result.selected == ()
            continue

        assert result.feasible is True
        assert tuple(item.source_index for item in result.selected) == oracle[1]
        assert result.intervals == tuple(item.interval for item in oracle[2])
        assert result.total_difference == pytest.approx(oracle[0][0], abs=1e-12)
        assert len(result.path_evidence) == count


def test_select_group_or_raise_and_parameter_validation():
    candidates = [candidate(0, 1, 1.0), candidate(3, 4, 1.0)]
    selected = select_group_or_raise(candidates, max_count=2)
    assert selected.intervals == ((0, 1), (3, 4))

    overlapping = [candidate(0, 3, 1.0), candidate(2, 5, 1.0)]
    with pytest.raises(GroupSelectionError, match="maximum cardinality"):
        select_group_or_raise(overlapping, max_count=2)

    with pytest.raises(GroupSelectionError):
        select_group(candidates, max_count=0)
    with pytest.raises(GroupSelectionError):
        select_group(candidates, max_count=2, min_count=3)
    with pytest.raises(GroupSelectionError):
        select_group(candidates, max_count=2, min_length=3, max_length=2)
    with pytest.raises(GroupSelectionError):
        select_group(candidates, tie_break="unknown")


@numpyonly
def test_group_selection_uses_real_420_time_point_candidates():
    np = pytest.importorskip("numpy")
    from dtaidistance.subsequence import subsequence_alignment

    motif = np.array(
        [0.0, 1.0, 2.0, 1.0, 0.0, -1.0, -2.0, -1.0, 0.0, 1.0, 2.0, 3.0, 2.0, 1.0]
    )
    signal = np.tile(motif, 30)
    assert signal.shape == (420,)

    alignment = subsequence_alignment(motif, signal, penalty=0.1, use_c=False)
    result = alignment.group_kbest_matches(k=2, minlength=2)

    assert result.feasible is True
    assert len(result) == 2
    assert result.intervals == ((0, 13), (14, 27))
    assert [match.idx for match in result.matches] == [13, 27]
    assert [match.segment for match in result.matches] == [[0, 13], [14, 27]]
    assert result.selection.input_count == 420
    assert result.selection.eligible_count >= 2

    for match, evidence in zip(result.matches, result.path_evidence):
        assert evidence["interval"] == [int(match.segment[0]), int(match.segment[1])]
        assert evidence["length"] == int(match.segment[1]) - int(match.segment[0]) + 1
        assert len(evidence["path"]) == len(match.path)
        assert evidence["path"][0] == [int(match.path[0][0]), int(match.path[0][1])]
        assert evidence["path"][-1] == [int(match.path[-1][0]), int(match.path[-1][1])]

    serialized = json.dumps(result.to_dict(), ensure_ascii=False)
    assert "[0, 13]" in serialized and "[14, 27]" in serialized

    # The original sequential greedy entry point remains available and unchanged.
    greedy = list(alignment.kbest_matches(k=2, overlap=0, minlength=2))
    assert [match.segment for match in greedy] == [[0, 13], [14, 27]]

    alias_result = alignment.best_group_matches(k=2, minlength=2)
    assert alias_result.intervals == result.intervals


@numpyonly
def test_real_420_candidate_group_matches_pair_enumeration_oracle():
    np = pytest.importorskip("numpy")
    from dtaidistance.subsequence import subsequence_alignment

    motif = np.array(
        [0.0, 1.0, 2.0, 1.0, 0.0, -1.0, -2.0, -1.0, 0.0, 1.0, 2.0, 3.0, 2.0, 1.0]
    )
    signal = np.tile(motif, 30)
    alignment = subsequence_alignment(motif, signal, penalty=0.1, use_c=False)
    candidates = [alignment.get_match(idx) for idx in range(len(alignment.matching))]

    result = select_group(candidates, max_count=2, min_count=2, min_length=2)

    oracle_best = None
    for left, right in itertools.combinations(candidates, 2):
        left_length = left.segment[1] - left.segment[0] + 1
        right_length = right.segment[1] - right.segment[0] + 1
        if left_length < 2 or right_length < 2:
            continue
        left_start, left_end = map(int, left.segment)
        right_start, right_end = map(int, right.segment)
        if left_end >= right_start:
            continue
        total = float(left.value) + float(right.value)
        signature = (
            (left_start, left_end, left.idx),
            (right_start, right_end, right.idx),
        )
        key = (total, signature)
        if oracle_best is None or key < oracle_best[0]:
            oracle_best = (key, (left.idx, right.idx))

    assert oracle_best is not None
    assert [item.candidate_id for item in result.selected] == list(oracle_best[1])
    assert result.intervals == ((0, 13), (14, 27))


def test_dynamic_program_handles_large_candidate_set_without_combinations():
    rng = random.Random(9107)
    candidates = []
    for source_index in range(2000):
        start = rng.randrange(0, 20000)
        end = start + rng.randrange(1, 25) - 1
        candidates.append(
            candidate(
                start,
                end,
                difference=rng.random(),
                source_index=source_index,
            )
        )

    started = time.perf_counter()
    result = select_group(candidates, max_count=4, min_count=4)
    elapsed = time.perf_counter() - started

    assert result.feasible is True
    assert len(result) == 4
    assert elapsed < 5.0
    selected = result.selected
    assert all(
        selected[index].is_compatible_before(selected[index + 1])
        for index in range(len(selected) - 1)
    )
