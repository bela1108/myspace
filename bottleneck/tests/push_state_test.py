import math
import pickle

import numpy as np
import pytest
from numpy.testing import assert_array_equal

import bottleneck as bn


def reference(a, n=None, axis=-1):
    values = np.array(a, dtype=float, copy=True)
    valid = np.zeros(values.shape, dtype=bool)
    observed = ~np.isnan(values)
    source = np.full(values.shape, -1, dtype=np.int64)
    age = np.full(values.shape, -1, dtype=np.int64)
    moved = np.moveaxis(values, axis, -1)
    valid_moved = np.moveaxis(valid, axis, -1)
    source_moved = np.moveaxis(source, axis, -1)
    age_moved = np.moveaxis(age, axis, -1)
    observed_moved = np.moveaxis(observed, axis, -1)
    limit = math.inf if n is None else n
    if moved.shape[-1] == 0:
        return values, valid, source, observed, age
    flat = moved.reshape(-1, moved.shape[-1])
    for row, out in enumerate(flat):
        last = None
        last_index = -1
        for index, value in enumerate(out):
            if not np.isnan(value):
                out[index] = value
                valid_moved.reshape(-1, moved.shape[-1])[row, index] = True
                source_moved.reshape(-1, moved.shape[-1])[row, index] = index
                age_moved.reshape(-1, moved.shape[-1])[row, index] = 0
                last = value
                last_index = index
            elif last_index >= 0 and index - last_index <= limit:
                out[index] = last
                valid_moved.reshape(-1, moved.shape[-1])[row, index] = True
                source_moved.reshape(-1, moved.shape[-1])[row, index] = last_index
                age_moved.reshape(-1, moved.shape[-1])[row, index] = index - last_index
            else:
                out[index] = np.nan
    return (
        np.moveaxis(moved, -1, axis),
        np.moveaxis(valid_moved, -1, axis),
        np.moveaxis(source_moved, -1, axis),
        np.moveaxis(observed_moved, -1, axis),
        np.moveaxis(age_moved, -1, axis),
    )


def assert_result(result, expected):
    for name, desired in zip(("values", "valid", "source", "observed", "age"), expected):
        actual = getattr(result, name)
        assert_array_equal(actual, desired, err_msg=name)


@pytest.mark.parametrize("n", [None, 0, 1, 2, 37, 100])
@pytest.mark.parametrize("shape", [(1,), (41,), (4, 101), (3, 0)])
def test_push_matches_whole_array_reference(shape, n):
    rng = np.random.default_rng(71)
    a = rng.normal(size=shape)
    a[rng.random(shape) < 0.45] = np.nan
    result = bn.push(a, n=n, return_info=True)
    assert_result(result, reference(a, n))


@pytest.mark.parametrize("split", [(0,), (1,), (2,), (7,), (13,), (5, 9, 27, 60)])
def test_arbitrary_cut_points_match_whole_batch(split):
    rng = np.random.default_rng(912)
    a = rng.normal(size=61)
    a[rng.random(a.shape) < 0.55] = np.nan
    expected = reference(a, 37)
    result = bn.push_partition(a, n=37, cuts=split, return_info=True)
    assert_result(result, expected)


def test_every_cut_position_matches_whole_batch():
    rng = np.random.default_rng(4)
    a = rng.normal(size=80)
    a[rng.random(a.shape) < 0.5] = np.nan
    expected = reference(a, 37)
    for cut in range(len(a) + 1):
        result = bn.push_partition(a, n=37, partitions=[cut, len(a) - cut], return_info=True)
        assert_result(result, expected)


def test_info_distinguishes_fresh_and_reused_values():
    state = bn.PushState(n=2)
    result = state.push([5.0, np.nan, np.nan, np.nan, 6.0], return_info=True)
    assert_array_equal(result.values, [5.0, 5.0, 5.0, np.nan, 6.0])
    assert_array_equal(result.valid, [True, True, True, False, True])
    assert_array_equal(result.observed, [True, False, False, False, True])
    assert_array_equal(result.source, [0, 0, 0, -1, 4])
    assert_array_equal(result.age, [0, 1, 2, -1, 0])


def test_multiple_info_aliases_are_consumed_together():
    state = bn.PushState(n=3)
    result = state.push([1.0, np.nan], return_mask=True, return_source=True)
    assert_array_equal(result.valid, [True, True])
    assert_array_equal(result.source, [0, 0])


def test_empty_chunk_does_not_advance_logical_position():
    state = bn.PushState(n=37)
    state.push([1.0, np.nan], return_info=True)
    position = state.position
    result = state.push(np.empty(0), return_info=True)
    assert state.position == position
    assert result.values.size == 0
    state.push([np.nan], return_info=True)
    assert state.position == position + 1
    assert state.last_index == 0


def test_all_missing_chunk_preserves_observation_age():
    state = bn.PushState(n=37)
    first = state.push([9.0], return_info=True)
    assert first.source[0] == 0
    second = state.push(np.full(10, np.nan), return_info=True)
    assert_array_equal(second.source, np.zeros(10, dtype=np.int64))
    assert_array_equal(second.age, np.arange(1, 11))
    assert state.last_index == 0
    assert state.last_value == 9.0


def test_state_evicts_observations_that_cannot_be_reused():
    state = bn.PushState(n=3)
    state.push([2.0, np.nan, np.nan], return_info=True)
    assert state.last_index == 0
    result = state.push(np.full(2, np.nan), return_info=True)
    assert_array_equal(result.values, [2.0, np.nan])
    assert state.last_index is None or state.last_index == -1
    assert np.isnan(state.last_value)


def test_pickle_roundtrip_preserves_positions_and_continuation():
    rng = np.random.default_rng(38)
    a = rng.normal(size=120)
    a[rng.random(a.shape) < 0.4] = np.nan
    state = bn.PushState(n=37)
    first = state.push(a[:51], return_info=True)
    restored = pickle.loads(pickle.dumps(state))
    second = restored.push(a[51:], return_info=True)
    combined = np.concatenate([first.values, second.values])
    expected = reference(a, 37)[0]
    assert_array_equal(combined, expected)
    assert restored.position == len(a)


def test_channels_are_independent_and_split_independently():
    a = np.array(
        [
            [1.0, np.nan, np.nan, np.nan, np.nan],
            [np.nan, 2.0, np.nan, np.nan, np.nan],
            [3.0, np.nan, 4.0, np.nan, np.nan],
        ]
    )
    expected_values = reference(a, 2)[0]
    result = bn.push(a, n=2, return_info=True)
    assert_result(result, reference(a, 2))

    states = [bn.PushState(n=2) for _ in range(a.shape[0])]
    pieces = [
        states[0].push(a[0, :2]),
        states[0].push(a[0, 2:]),
        states[1].push(a[1]),
        states[2].push(a[2, :4]),
        states[2].push(a[2, 4:]),
    ]
    assert_array_equal(np.concatenate([pieces[0], pieces[1]]), expected_values[0])
    assert_array_equal(pieces[2], expected_values[1])
    assert_array_equal(np.concatenate([pieces[3], pieces[4]]), expected_values[2])

    nested = bn.push_partition(
        a,
        n=2,
        axis=1,
        partitions=[[2, 3], [5], [1, 4]],
        return_info=True,
    )
    assert_result(nested, reference(a, 2))


def test_axis_zero_and_non_contiguous_input():
    rng = np.random.default_rng(10)
    a = rng.normal(size=(40, 3))
    a[rng.random(a.shape) < 0.4] = np.nan
    expected = reference(a, 5, axis=0)
    result = bn.push_partition(a, n=5, axis=0, partitions=[0, 11, 39, 40], return_info=True)
    assert_result(result, expected)

    view = a[::-1, ::-1]
    expected_view = reference(view, 5, axis=0)
    result_view = bn.push(view, n=5, axis=0, return_info=True)
    assert_result(result_view, expected_view)


def test_mapping_state_is_updated_in_place():
    state = {"n": 2}
    first = bn.push([1.0, np.nan], state=state, return_info=True)
    assert state["position"] == 2
    second = bn.push([np.nan, 2.0], state=state, return_info=True)
    assert_array_equal(np.concatenate([first.values, second.values]), [1.0, 1.0, 1.0, 2.0])


def test_push_stream_and_partition_sizes():
    a = np.array([np.nan, 1.0, np.nan, np.nan, 2.0, np.nan, np.nan, np.nan])
    expected = reference(a, 2)[0]
    streamed = np.concatenate(list(bn.push_stream([a[:3], a[3:6], a[6:]], n=2)))
    assert_array_equal(streamed, expected)
    assert_array_equal(bn.push_partition(a, n=2, partitions=[3, 3, 2]), expected)
    assert_array_equal(bn.push_chunks([a[:2], a[2:5], a[5:]], n=2), expected)


def test_state_keeps_only_one_observation_per_channel():
    state = bn.PushState(n=5)
    state.push(np.arange(2000.0), return_info=True)
    assert state._last_index.size == 1
    assert state._last_value.size == 1
    assert state.position == 2000


def test_default_push_still_uses_native_whole_array_path():
    a = np.array([4.0, np.nan, np.nan, 5.0, np.nan])
    assert_array_equal(bn.push(a, n=1), bn._c_push(a, 1, -1))
    assert_array_equal(bn.push(a), bn.slow.push(a))
