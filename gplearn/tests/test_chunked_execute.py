"""Tests for block-wise execution of element-wise programs."""

import tracemalloc

import numpy as np
import pytest
from numpy.testing import assert_array_equal
from sklearn.utils.validation import check_random_state

from gplearn._program import _Program
from gplearn.functions import (abs1, add2, div2, make_function, mul2, sub2)


def _make_program(program, function_set=None):
    """Build a small program for execution tests."""
    if function_set is None:
        function_set = [add2, sub2, mul2, div2, abs1]
    return _Program(function_set=function_set,
                    arities={1: [abs1], 2: [add2, sub2, mul2, div2]},
                    init_depth=(2, 6),
                    init_method='grow',
                    n_features=3,
                    const_range=(-1.0, 1.0),
                    metric='mean absolute error',
                    p_point_replace=0.05,
                    parsimony_coefficient=0.1,
                    random_state=check_random_state(0),
                    program=program)


def test_execute_chunked_repeated_subexpression_and_numpy():
    """Repeated subtrees, dtypes, and row order match full execution."""
    random_state = check_random_state(3)
    X = random_state.uniform(-2.0, 2.0, size=(120000, 3))
    repeated = [add2, mul2, 0, 1, mul2, 0, 1]
    program = _make_program(repeated)

    expected = program.execute(X)
    reference = X[:, 0] * X[:, 1] + X[:, 0] * X[:, 1]
    assert_array_equal(expected, reference)
    assert expected.dtype == reference.dtype

    for chunk_size in (1, 7, 997, 20000, 120000, 200000):
        result = program.execute(X, chunk_size=chunk_size)
        assert_array_equal(result, expected)
        assert result.dtype == expected.dtype

    X32 = X.astype(np.float32)
    program32 = _make_program([add2, 0, 1])
    expected32 = program32.execute(X32)
    result32 = program32.execute(X32, chunk_size=997)
    assert result32.dtype == expected32.dtype == np.float32
    assert_array_equal(result32, expected32)

    Xi = np.arange(120000 * 3, dtype=np.int64).reshape(120000, 3)
    program_i = _make_program([sub2, 2, 1])
    expected_i = program_i.execute(Xi)
    result_i = program_i.execute(Xi, chunk_size=977)
    assert result_i.dtype == expected_i.dtype == np.int64
    assert_array_equal(result_i, expected_i)


def test_execute_chunked_strided_views_and_output_buffer():
    """Strided input views and negative-stride outputs keep sample order."""
    random_state = check_random_state(11)
    X = random_state.uniform(-2.0, 2.0, size=(120000, 3))
    program = _make_program([add2, mul2, 0, 1, sub2, 2, 1])

    for view in (X[::-1], X[:, ::-1], X[::-1, ::-1]):
        expected = program.execute(view)
        result = program.execute(view, chunk_size=431)
        assert_array_equal(result, expected)
        assert result.dtype == expected.dtype

    out_backing = np.full(120000, np.nan)
    out = out_backing[::-1]
    returned = program.execute(X, chunk_size=431, out=out)
    assert returned is out
    assert_array_equal(out_backing[::-1], program.execute(X))

    # The named entry point and its batch-size alias behave identically.
    expected = program.execute(X)
    assert_array_equal(program.execute_chunked(X, 97), expected)
    assert_array_equal(program.execute_batched(X, batch_size=97), expected)
    assert_array_equal(program.execute(X, batch_size=97), expected)


def test_execute_chunked_protected_division_branches():
    """Both sides of the protected division threshold are evaluated."""
    X = np.array([[1.0, 0.0],
                  [1.0, 0.001],
                  [1.0, 0.0011],
                  [2.0, -0.0011],
                  [2.0, -0.001],
                  [3.0, 2.0]], dtype=np.float64)
    program = _make_program([div2, 0, 1])

    expected = program.execute(X)
    result = program.execute(X, chunk_size=2)
    assert_array_equal(result, expected)

    with np.errstate(divide='ignore', invalid='ignore'):
        reference = np.where(np.abs(X[:, 1]) > 0.001,
                             np.divide(X[:, 0], X[:, 1]), 1.0)
    assert_array_equal(result, reference)


def test_execute_chunked_custom_function_boundary():
    """Custom cross-row functions must opt in before being split."""
    X = np.arange(30, dtype=np.float64).reshape(10, 3)

    def row_sum(x1, x2):
        return np.full(x1.shape, x1.sum() + x2.sum())

    cross_row = make_function(function=row_sum, name='row_sum', arity=2,
                              wrap=False)
    assert cross_row.elementwise is False
    program = _make_program([cross_row, 0, 1], function_set=[cross_row])
    assert_array_equal(program.execute(X), program.execute(X))
    with pytest.raises(ValueError, match='not declared element-wise'):
        program.execute(X, chunk_size=3)

    elementwise = make_function(function=lambda x1, x2: x1 + x2,
                                name='plus', arity=2, wrap=False,
                                elementwise=True)
    program = _make_program([elementwise, 0, 1],
                            function_set=[elementwise])
    assert_array_equal(program.execute(X, chunk_size=3), program.execute(X))


def test_execute_chunked_peak_tracks_block_size():
    """Peak allocation follows the block size rather than the full input."""
    random_state = check_random_state(19)
    X = random_state.uniform(-2.0, 2.0, size=(120000, 3))
    program = _make_program([add2, mul2, add2, mul2, 0, 1,
                             sub2, 1, 2, abs1, 2, abs1, 1])

    def peak_for(chunk_size):
        tracemalloc.start()
        program.execute(X, chunk_size=chunk_size)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak

    small = peak_for(1000)
    large = peak_for(20000)
    assert small < large
