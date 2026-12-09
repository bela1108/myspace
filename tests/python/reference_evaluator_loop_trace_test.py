# Copyright (c) ONNX Project Contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import tracemalloc

import numpy as np
import pytest
from numpy.testing import assert_array_equal

from onnx import TensorProto, checker, helper
from onnx.reference import ReferenceEvaluator


def _value_info(name, elem_type, shape):
    return helper.make_tensor_value_info(name, elem_type, shape)


def _identity_trace_model(dtype):
    elem_type = TensorProto.FLOAT if dtype == np.float32 else TensorProto.DOUBLE
    values = np.arange(6, dtype=dtype).reshape(2, 3)
    body = helper.make_graph(
        [
            helper.make_node("Identity", ["cond_in"], ["cond_out"]),
            helper.make_node("Identity", ["state_in"], ["state_out"]),
            helper.make_node("Identity", ["state_in"], ["trace"]),
        ],
        "loop_body",
        [
            _value_info("iteration", TensorProto.INT64, []),
            _value_info("cond_in", TensorProto.BOOL, []),
            _value_info("state_in", elem_type, [2, 3]),
        ],
        [
            _value_info("cond_out", TensorProto.BOOL, []),
            _value_info("state_out", elem_type, [2, 3]),
            _value_info("trace", elem_type, [2, 3]),
        ],
    )
    graph = helper.make_graph(
        [
            helper.make_node(
                "Loop",
                ["trip_count", "keep_going", "initial_state"],
                ["final_state", "trace"],
                body=body,
            )
        ],
        "loop_trace_graph",
        [
            _value_info("trip_count", TensorProto.INT64, []),
            _value_info("keep_going", TensorProto.BOOL, []),
            _value_info("initial_state", elem_type, [2, 3]),
        ],
        [
            _value_info("final_state", elem_type, [2, 3]),
            _value_info("trace", elem_type, [None, 2, 3]),
        ],
    )
    model = helper.make_model(
        graph, opset_imports=[helper.make_opsetid("", 21)], ir_version=10
    )
    checker.check_model(model)
    return model, values


@pytest.mark.parametrize("dtype", [np.float32, np.float64], ids=["float32", "float64"])
@pytest.mark.parametrize("count", [0, 1, 3])
def test_loop_trace_axis_and_empty_declaration(dtype, count):
    model, values = _identity_trace_model(dtype)
    session = ReferenceEvaluator(model)
    final_state, trace = session.run(
        None,
        {
            "trip_count": np.array(count, dtype=np.int64),
            "keep_going": np.array(True, dtype=bool),
            "initial_state": values,
        },
    )

    assert final_state.shape == (2, 3)
    assert final_state.dtype == dtype
    assert_array_equal(final_state, values)
    assert trace.shape == (count, 2, 3)
    assert trace.dtype == dtype
    assert_array_equal(trace, np.broadcast_to(values, (count, 2, 3)))


def _recurrent_trace_model(dtype, sample_size, *, dynamic_sample, early_stop):
    elem_type = TensorProto.FLOAT if dtype == np.float32 else TensorProto.DOUBLE
    sample_dimension = "sample" if dynamic_sample else sample_size
    nodes = [
        helper.make_node("Cast", ["iteration"], ["iteration_value"], to=elem_type),
        helper.make_node("Add", ["state_in", "iteration_value"], ["state_out"]),
        helper.make_node("Identity", ["state_out"], ["trace_state"]),
        helper.make_node(
            "Constant",
            [],
            ["two"],
            value=helper.make_tensor("two", elem_type, (), [2.0]),
        ),
        helper.make_node("Mul", ["state_out", "two"], ["trace_scaled"]),
    ]
    if early_stop is None:
        nodes.append(helper.make_node("Identity", ["cond_in"], ["cond_out"]))
    else:
        nodes.append(helper.make_node("Less", ["iteration", "stop"], ["cond_out"]))

    body = helper.make_graph(
        nodes,
        "recurrent_loop_body",
        [
            _value_info("iteration", TensorProto.INT64, []),
            _value_info("cond_in", TensorProto.BOOL, []),
            _value_info("state_in", elem_type, [sample_dimension, 3]),
        ],
        [
            _value_info("cond_out", TensorProto.BOOL, []),
            _value_info("state_out", elem_type, [sample_dimension, 3]),
            _value_info("trace_state", elem_type, [sample_dimension, 3]),
            _value_info("trace_scaled", elem_type, [sample_dimension, 3]),
        ],
    )
    graph_inputs = [
        _value_info("trip_count", TensorProto.INT64, []),
        _value_info("keep_going", TensorProto.BOOL, []),
        _value_info("initial_state", elem_type, [sample_dimension, 3]),
    ]
    if early_stop is not None:
        graph_inputs.append(_value_info("stop", TensorProto.INT64, []))
    graph = helper.make_graph(
        [
            helper.make_node(
                "Loop",
                ["trip_count", "keep_going", "initial_state"],
                ["final_state", "trace_state", "trace_scaled"],
                body=body,
            )
        ],
        "recurrent_loop_graph",
        graph_inputs,
        [
            _value_info("final_state", elem_type, [sample_dimension, 3]),
            _value_info("trace_state", elem_type, ["iteration", sample_dimension, 3]),
            _value_info("trace_scaled", elem_type, ["iteration", sample_dimension, 3]),
        ],
    )
    model = helper.make_model(
        graph, opset_imports=[helper.make_opsetid("", 21)], ir_version=10
    )
    checker.check_model(model)
    return model


def _recurrent_reference(initial_state, count):
    state = initial_state.copy()
    state_traces = []
    scaled_traces = []
    for iteration in range(count):
        state = state + np.array(iteration, dtype=initial_state.dtype)
        state_traces.append(state.copy())
        scaled_traces.append(state * np.array(2, dtype=initial_state.dtype))
    return (
        state,
        np.stack(state_traces, axis=0),
        np.stack(scaled_traces, axis=0),
    )


@pytest.mark.parametrize("dtype", [np.float32, np.float64], ids=["float32", "float64"])
def test_loop_dynamic_sample_dtypes_early_exit_and_empty(dtype):
    early_stop = 5
    expected_count = early_stop + 1
    for sample_size in (2, 5):
        model = _recurrent_trace_model(
            dtype, sample_size, dynamic_sample=True, early_stop=early_stop
        )
        session = ReferenceEvaluator(model)
        initial_state = np.arange(sample_size * 3, dtype=dtype).reshape(sample_size, 3)
        feeds = {
            "trip_count": np.array(3700, dtype=np.int64),
            "keep_going": np.array(True, dtype=bool),
            "initial_state": initial_state,
            "stop": np.array(early_stop, dtype=np.int64),
        }

        final_state, trace_state, trace_scaled = session.run(None, feeds)
        expected_final, expected_trace, expected_scaled = _recurrent_reference(
            initial_state, expected_count
        )

        assert final_state.shape == (sample_size, 3)
        assert trace_state.shape == (expected_count, sample_size, 3)
        assert trace_scaled.shape == (expected_count, sample_size, 3)
        assert final_state.dtype == trace_state.dtype == trace_scaled.dtype == dtype
        assert_array_equal(final_state, expected_final)
        assert_array_equal(trace_state, expected_trace)
        assert_array_equal(trace_scaled, expected_scaled)
        assert_array_equal(trace_scaled, trace_state * 2)

        stopped_feeds = dict(feeds, keep_going=np.array(False, dtype=bool))
        empty_final, empty_trace, empty_scaled = session.run(None, stopped_feeds)
        assert_array_equal(empty_final, initial_state)
        assert empty_trace.shape == (0, sample_size, 3)
        assert empty_scaled.shape == (0, sample_size, 3)
        assert empty_trace.dtype == dtype
        assert empty_scaled.dtype == dtype


def test_loop_3700_exact_order_and_memory_bound():
    dtype = np.float32
    sample_size = 2
    model = _recurrent_trace_model(
        dtype, sample_size, dynamic_sample=False, early_stop=None
    )
    session = ReferenceEvaluator(model)
    initial_state = np.arange(sample_size * 3, dtype=dtype).reshape(sample_size, 3)
    feeds = {
        "trip_count": np.array(3700, dtype=np.int64),
        "keep_going": np.array(True, dtype=bool),
        "initial_state": initial_state,
    }

    tracemalloc.start(25)
    final_state, trace_state, trace_scaled = session.run(None, feeds)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    expected_final, expected_trace, expected_scaled = _recurrent_reference(
        initial_state, 3700
    )
    assert trace_state.shape == (3700, sample_size, 3)
    assert trace_scaled.shape == (3700, sample_size, 3)
    assert_array_equal(final_state, expected_final)
    assert_array_equal(trace_state, expected_trace)
    assert_array_equal(trace_scaled, expected_scaled)

    trajectory_bytes = trace_state.nbytes + trace_scaled.nbytes
    allowed_peak = int(trajectory_bytes * 1.25 + 1024 * 1024)
    assert peak_bytes <= allowed_peak
