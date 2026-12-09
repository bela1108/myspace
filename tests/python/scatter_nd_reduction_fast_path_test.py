# Copyright (c) ONNX Project Contributors

# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import numpy as np
import pytest

from onnx import TensorProto, helper
from onnx.reference import ReferenceEvaluator
from onnx.reference.ops.op_scatternd import _scatter_nd_impl


def _ordered_row_reference(
    data: np.ndarray,
    indices: np.ndarray,
    updates: np.ndarray,
    reduction: str,
) -> np.ndarray:
    expected = np.copy(data)
    for prefix in np.ndindex(indices.shape[:-1]):
        target = tuple(indices[prefix])
        update = updates[prefix]
        if reduction == "add":
            expected[target] += update
        elif reduction == "mul":
            expected[target] *= update
        elif reduction == "max":
            expected[target] = np.maximum(expected[target], update)
        else:
            expected[target] = np.minimum(expected[target], update)
    return expected


def _assert_bitwise_equal(actual: np.ndarray, expected: np.ndarray) -> None:
    assert actual.shape == expected.shape
    assert actual.dtype == expected.dtype
    if np.issubdtype(actual.dtype, np.floating):
        bit_dtype = {
            np.dtype(np.float16): np.uint16,
            np.dtype(np.float32): np.uint32,
            np.dtype(np.float64): np.uint64,
        }[actual.dtype]
        np.testing.assert_array_equal(actual.view(bit_dtype), expected.view(bit_dtype))
    else:
        np.testing.assert_array_equal(actual, expected)


@pytest.mark.parametrize("reduction", ["add", "mul", "max", "min"])
def test_cancellation_and_signed_zeros_use_row_order(reduction: str) -> None:
    data = np.array(
        [np.float32(0.0), np.float32(-0.0), np.float32(1.0)],
        dtype=np.float32,
    )
    indices = np.array(
        [
            [0],
            [0],
            [0],
            [1],
            [1],
            [2],
            [2],
        ],
        dtype=np.int64,
    )
    updates = np.array(
        [
            np.float32(1e8),
            np.float32(1.0),
            np.float32(-1e8),
            np.float32(-0.0),
            np.float32(0.0),
            np.float32(-2.0),
            np.float32(2.0),
        ],
        dtype=np.float32,
    )

    actual = _scatter_nd_impl(data, indices, updates, reduction=reduction)
    expected = _ordered_row_reference(data, indices, updates, reduction)

    _assert_bitwise_equal(actual, expected)


@pytest.mark.parametrize("reduction", ["add", "mul", "max", "min"])
@pytest.mark.parametrize("index_dtype", [np.int32, np.int64])
def test_negative_and_noncontiguous_three_column_updates(
    reduction: str, index_dtype: type[np.generic]
) -> None:
    data_base = np.arange(2 * 3 * 2, dtype=np.float32).reshape(2, 3, 2)
    data = np.transpose(data_base, (2, 1, 0))
    indices_base = np.array(
        [
            [0, 0],
            [1, 2],
            [0, -1],
            [1, -3],
            [0, 1],
            [1, 0],
            [0, 0],
            [1, -1],
        ],
        dtype=index_dtype,
    )
    updates_base = np.arange(8 * 2, dtype=np.float32).reshape(8, 2) + np.float32(0.25)

    indices = indices_base[::-1]
    updates = updates_base[::-1]

    assert not data.flags.c_contiguous
    assert not indices.flags.c_contiguous
    assert not updates.flags.c_contiguous

    data_before = data.copy()
    indices_before = indices.copy()
    updates_before = updates.copy()

    actual = _scatter_nd_impl(data, indices, updates, reduction=reduction)
    expected = _ordered_row_reference(data, indices, updates, reduction)

    _assert_bitwise_equal(actual, expected)
    _assert_bitwise_equal(data, data_before)
    np.testing.assert_array_equal(indices, indices_before)
    _assert_bitwise_equal(updates, updates_before)


def test_reference_evaluator_three_column_add_path() -> None:
    data = np.zeros((5, 3), dtype=np.float32)
    indices = np.array(
        [[0], [0], [2], [-1], [2]],
        dtype=np.int64,
    )
    updates = np.array(
        [
            [1.0, 2.0, 3.0],
            [4.0, 5.0, 6.0],
            [7.0, 8.0, 9.0],
            [10.0, 11.0, 12.0],
            [13.0, 14.0, 15.0],
        ],
        dtype=np.float32,
    )
    node = helper.make_node(
        "ScatterND",
        ["data", "indices", "updates"],
        ["output"],
        reduction="add",
    )
    graph = helper.make_graph(
        [node],
        "scatter_nd_fast_path",
        [
            helper.make_tensor_value_info("data", TensorProto.FLOAT, data.shape),
            helper.make_tensor_value_info("indices", TensorProto.INT64, indices.shape),
            helper.make_tensor_value_info("updates", TensorProto.FLOAT, updates.shape),
        ],
        [helper.make_tensor_value_info("output", TensorProto.FLOAT, data.shape)],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 29)])

    actual = ReferenceEvaluator(model).run(
        None, {"data": data, "indices": indices, "updates": updates}
    )[0]
    expected = _ordered_row_reference(data, indices, updates, "add")

    _assert_bitwise_equal(actual, expected)
