import numpy as np
import pytest
from numpy.testing import (
    assert_array_almost_equal,
    assert_array_equal,
    assert_equal,
    assert_raises,
)

import bottleneck as bn

from .reduce_test import (
    unit_maker as reduce_unit_maker,
)
from .reduce_test import (
    unit_maker_argparse as unit_maker_parse_rankdata,
)
from .util import DTYPES, array_order, arrays

# ---------------------------------------------------------------------------
# partition, argpartition


@pytest.mark.parametrize(
    "func", (bn.partition, bn.argpartition), ids=lambda x: x.__name__
)
def test_partition_and_argpartition(func):
    """test partition or argpartition"""

    msg = "\nfunc %s | input %s (%s) | shape %s | n %d | axis %s | order %s\n"
    msg += "\nInput array:\n%s\n"

    name = func.__name__
    func0 = eval(f"bn.slow.{name}")

    rs = np.random.RandomState([1, 2, 3])
    for i, a in enumerate(arrays(name)):
        if a.ndim == 0 or a.size == 0 or a.ndim > 3:
            continue
        for axis in list(range(-1, a.ndim)) + [None]:
            if axis is None:
                nmax = a.size - 1
            else:
                nmax = a.shape[axis] - 1
            if nmax < 1:
                continue
            n = rs.randint(nmax)
            s0 = func0(a, n, axis)
            s1 = func(a, n, axis)
            if name == "argpartition":
                s0 = complete_the_argpartition(s0, a, n, axis)
                s1 = complete_the_argpartition(s1, a, n, axis)
            else:
                s0 = complete_the_partition(s0, n, axis)
                s1 = complete_the_partition(s1, n, axis)
            tup = (
                name,
                "a" + str(i),
                str(a.dtype),
                str(a.shape),
                n,
                str(axis),
                array_order(a),
                a,
            )
            err_msg = msg % tup
            assert_array_equal(s1, s0, err_msg)


def complete_the_partition(a, n, axis):
    def func1d(a, n):
        a[:n] = np.sort(a[:n])
        a[n + 1 :] = np.sort(a[n + 1 :])
        return a

    a = a.copy()
    ndim = a.ndim
    if axis is None:
        if ndim != 1:
            raise ValueError("`a` must be 1d when axis is None")
        axis = 0
    elif axis < 0:
        axis += ndim
        if axis < 0:
            raise ValueError("`axis` out of range")
    a = np.apply_along_axis(func1d, axis, a, n)
    return a


def complete_the_argpartition(index, a, n, axis):
    a = a.copy()
    ndim = a.ndim
    if axis is None:
        if index.ndim != 1:
            raise ValueError("`index` must be 1d when axis is None")
        axis = 0
        ndim = 1
        a = a.reshape(-1)
    elif axis < 0:
        axis += ndim
        if axis < 0:
            raise ValueError("`axis` out of range")
    if ndim == 1:
        a = a[index]
    elif ndim == 2:
        if axis == 0:
            for i in range(a.shape[1]):
                a[:, i] = a[index[:, i], i]
        elif axis == 1:
            for i in range(a.shape[0]):
                a[i] = a[i, index[i]]
        else:
            raise ValueError("`axis` out of range")
    elif ndim == 3:
        if axis == 0:
            for i in range(a.shape[1]):
                for j in range(a.shape[2]):
                    a[:, i, j] = a[index[:, i, j], i, j]
        elif axis == 1:
            for i in range(a.shape[0]):
                for j in range(a.shape[2]):
                    a[i, :, j] = a[i, index[i, :, j], j]
        elif axis == 2:
            for i in range(a.shape[0]):
                for j in range(a.shape[1]):
                    a[i, j, :] = a[i, j, index[i, j, :]]
        else:
            raise ValueError("`axis` out of range")
    else:
        raise ValueError("`a.ndim` must be 1, 2, or 3")
    a = complete_the_partition(a, n, axis)
    return a


def test_transpose():
    """partition transpose test"""
    a = np.arange(12).reshape(4, 3)
    actual = bn.partition(a.T, 2, -1).T
    desired = bn.slow.partition(a.T, 2, -1).T
    assert_equal(actual, desired, "partition transpose test")


@pytest.mark.parametrize("score_dtype", (np.float64, np.float32, np.int64, np.int32))
@pytest.mark.parametrize("id_dtype", (np.int64, np.int32))
def test_nanargtopk_matches_reference(score_dtype, id_dtype):
    rs = np.random.RandomState([4, 5, 6])
    scores = rs.normal(size=(24, 17)).astype(score_dtype)
    if np.issubdtype(scores.dtype, np.floating):
        scores[rs.random(scores.shape) < 0.18] = np.nan
    sample_id = rs.randint(-9, 10, size=scores.shape).astype(id_dtype)
    valid = rs.random(scores.shape) > 0.25

    for axis in (0, 1, -1):
        actual = bn.nanargtopk(scores, sample_id, 5, valid=valid, axis=axis)
        desired = bn.slow.nanargtopk(scores, sample_id, 5, valid=valid, axis=axis)
        assert_array_equal(actual[0], desired[0])
        assert_array_equal(actual[1], desired[1])


def test_nanargtopk_deterministic_ties_and_invalid_count():
    scores = np.array([np.nan, 1.0, 1.0, 0.0, 0.0, np.inf])
    sample_id = np.array([9, 2, 1, 1, 1, 8], dtype=np.int64)
    valid = np.array([0, 1, 0, 1, 1, 1], dtype=bool)

    selected, count = bn.nanargtopk(scores, sample_id, 10, valid=valid)
    assert_array_equal(selected, np.array([1, 1, 2, 8, -1, -1]))
    assert count.shape == ()
    assert_equal(count, 4)

    shuffled = np.array([4, 0, 2, 5, 1, 3])
    shuffled_selected, shuffled_count = bn.nanargtopk(
        scores[shuffled], sample_id[shuffled], 10, valid=valid[shuffled]
    )
    assert_array_equal(shuffled_selected, selected)
    assert_equal(shuffled_count, count)


def test_nanargtopk_zero_and_empty_results():
    scores = np.array([np.nan, np.nan, 1.0], dtype=np.float32)
    sample_id = np.array([3, 2, 1], dtype=np.int32)

    selected, count = bn.nanargtopk(scores, sample_id, 0)
    assert selected.shape == (0,)
    assert selected.dtype == np.int32
    assert_equal(count, 3)

    selected, count = bn.nanargtopk(scores[:2], sample_id[:2], 4)
    assert_array_equal(selected, np.array([-1, -1], dtype=np.int32))
    assert count.shape == ()
    assert_equal(count, 0)


def test_nanargtopk_negative_stride_and_axes():
    scores = np.array(
        [[np.nan, 2.0, 0.0], [1.0, np.nan, 0.0], [3.0, 1.0, np.nan]]
    )
    sample_id = np.array([[10, 11, 12], [20, 21, 22], [30, 31, 32]])

    forward = bn.nanargtopk(scores, sample_id, 2, axis=0)
    reversed_view = bn.nanargtopk(scores[::-1], sample_id[::-1], 2, axis=0)
    assert_array_equal(reversed_view[0], forward[0])
    assert_array_equal(reversed_view[1], forward[1])

    transposed = bn.nanargtopk(scores.T, sample_id.T, 2, axis=1)
    assert_array_equal(transposed[0], forward[0])
    assert_array_equal(transposed[1], forward[1])


def test_nanargtopk_shard_merge_boundary():
    rs = np.random.RandomState(7)
    scores = np.repeat(np.array([1.0, 2.0, 3.0]), 8)
    sample_id = rs.permutation(np.arange(scores.size, dtype=np.int64))
    shards = np.array_split(np.arange(scores.size), 4)
    k = 6

    candidates = []
    for shard in shards:
        selected = bn.nanargtopk(scores[shard], sample_id[shard], k)[0]
        for selected_id in selected:
            position = shard[np.flatnonzero(sample_id[shard] == selected_id)[0]]
            candidates.append((scores[position], selected_id, position))
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    merged = np.array([item[1] for item in candidates[:k]], dtype=np.int64)
    desired = bn.nanargtopk(scores, sample_id, k)[0]
    assert_array_equal(merged, desired)


@pytest.mark.parametrize(
    "kwargs, message",
    (
        (dict(sample_id=np.arange(1)), "same shape"),
        (dict(valid=np.ones(1, dtype=bool)), "same shape"),
        (dict(k=-1), "nonnegative"),
        (dict(axis=2), "out of bounds"),
    ),
)
def test_nanargtopk_validation(kwargs, message):
    scores = np.array([1.0, np.nan])
    sample_id = np.array([0, 1], dtype=np.int64)
    options = dict(valid=None, k=1, axis=-1)
    options.update(kwargs)
    with pytest.raises((ValueError, np.exceptions.AxisError), match=message):
        bn.nanargtopk(scores, sample_id, options["k"],
                      valid=options["valid"], axis=options["axis"])


def test_nanargtopk_rejects_floating_sample_id():
    with pytest.raises(TypeError, match="integer"):
        bn.slow.nanargtopk(np.array([1.0]), np.array([1]), 1)


def test_nanargtopk_rejects_unsigned_sample_id():
    with pytest.raises(TypeError, match="signed integer"):
        bn.nanargtopk(
            np.array([1.0]), np.array([1], dtype=np.uint64), 1
        )


# ---------------------------------------------------------------------------
# rankdata, nanrankdata, push


@pytest.mark.parametrize(
    "func", (bn.rankdata, bn.nanrankdata, bn.push), ids=lambda x: x.__name__
)
def test_nonreduce_axis(func):
    """Test nonreduce axis functions"""
    return reduce_unit_maker(func)


def test_push():
    """Test push"""
    ns = (0, 1, 2, 3, 4, 5, None)
    a = np.array([np.nan, 1, 2, np.nan, np.nan, np.nan, np.nan, 3, np.nan])
    for n in ns:
        actual = bn.push(a.copy(), n=n)
        desired = bn.slow.push(a.copy(), n=n)
        assert_array_equal(actual, desired, f"failed on n={str(n)}")


# ---------------------------------------------------------------------------
# Test argument parsing


@pytest.mark.parametrize(
    "func", bn.get_functions("nonreduce_axis"), ids=lambda x: x.__name__
)
def test_arg_parsing(func):
    """test argument parsing in nonreduce_axis"""
    name = func.__name__
    if name in ("partition", "argpartition"):
        return unit_maker_parse(func)
    elif name in ("push"):
        return unit_maker_parse(func)
    elif name in ("rankdata", "nanrankdata"):
        return unit_maker_parse_rankdata(func)
    else:
        fmt = "``%s` is an unknown nonreduce_axis function"
        raise ValueError(fmt % name)
    return unit_maker_raises(func)


def unit_maker_parse(func, decimal=5):
    """test argument parsing."""

    name = func.__name__
    func0 = eval(f"bn.slow.{name}")

    a = np.array([1.0, 2, 3])

    fmt = f"\n{func}"
    fmt += "%s\n"
    fmt += f"\nInput array:\n{a}\n"

    actual = func(a, 1)
    desired = func0(a, 1)
    err_msg = fmt % "(a, 1)"
    assert_array_almost_equal(actual, desired, decimal, err_msg)

    actual = func(a, 1, axis=0)
    desired = func0(a, 1, axis=0)
    err_msg = fmt % "(a, 1, axis=0)"
    assert_array_almost_equal(actual, desired, decimal, err_msg)

    if name != "push":
        actual = func(a, 2, None)
        desired = func0(a, 2, None)
        err_msg = fmt % "(a, 2, None)"
        assert_array_almost_equal(actual, desired, decimal, err_msg)

        actual = func(a, 1, axis=None)
        desired = func0(a, 1, axis=None)
        err_msg = fmt % "(a, 1, axis=None)"
        assert_array_almost_equal(actual, desired, decimal, err_msg)

        # regression test: make sure len(kwargs) == 0 doesn't raise
        args = (a, 1, -1)
        kwargs = {}
        func(*args, **kwargs)

    else:
        # regression test: make sure len(kwargs) == 0 doesn't raise
        args = (a, 1)
        kwargs = {}
        func(*args, **kwargs)


def unit_maker_raises(func):
    """test argument parsing raises in nonreduce_axis"""
    a = np.array([1.0, 2, 3])
    assert_raises(TypeError, func)
    assert_raises(TypeError, func, axis=a)
    assert_raises(TypeError, func, a, axis=0, extra=0)
    assert_raises(TypeError, func, a, axis=0, a=a)
    if func.__name__ in ("partition", "argpartition"):
        assert_raises(TypeError, func, a, 0, 0, 0, 0, 0)
        assert_raises(TypeError, func, a, axis="0")


@pytest.mark.parametrize("dtype", DTYPES)
@pytest.mark.parametrize(
    "func", (bn.partition, bn.argpartition), ids=lambda x: x.__name__
)
def test_out_of_bounds_raises(func, dtype):
    array = np.ones((10, 10), dtype=dtype)
    for axis in [None, 0, 1, -1]:
        with pytest.raises(ValueError, match="must be between"):
            func(array, 1000, axis=axis)

        with pytest.raises(ValueError, match="must be between"):
            func(array, -1, axis=axis)
