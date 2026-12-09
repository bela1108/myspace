# Copyright (c) ONNX Project Contributors

# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

import numpy as np

from onnx.helper import tensor_dtype_to_np_dtype
from onnx.reference.op_run import OpRun


class _ScanTrace:
    def __init__(self, capacity: int | None) -> None:
        self._capacity = capacity
        self._parts: list[np.ndarray] = []
        self._buffer: np.ndarray | None = None
        self.count = 0

    def append(self, value: np.ndarray) -> None:
        if self._buffer is None and self._capacity is not None and self._capacity > 0:
            self._buffer = np.empty((self._capacity, *value.shape), dtype=value.dtype)
        if self._buffer is not None:
            self._buffer[self.count] = value
        else:
            self._parts.append(value)
        self.count += 1

    def result(self, empty_trace: np.ndarray) -> np.ndarray:
        if self._buffer is not None:
            return self._buffer[: self.count]
        if self._parts:
            return np.stack(self._parts, axis=0)
        return empty_trace


class Loop(OpRun):
    def __init__(self, onnx_node, run_params):
        OpRun.__init__(self, onnx_node, run_params)
        if "opsets" not in self.run_params:
            raise KeyError("run_params must contains key 'opsets'.")
        if "verbose" not in run_params:
            raise KeyError("run_params must contains key 'verbose'.")
        self.output_index = {n: i for i, n in enumerate(self.body.output_names)}
        self.N = len(self.body.input_names) - 2
        self.K = len(self.body.output_names) - self.N - 1

    @staticmethod
    def _dimension_descriptor(dim: Any) -> int | str | None:
        which = dim.WhichOneof("value")
        if which == "dim_value":
            return int(dim.dim_value)
        if which == "dim_param":
            return dim.dim_param
        return None

    @staticmethod
    def _dtype_from_type(type_proto: Any) -> np.dtype:
        tensor_type = type_proto.tensor_type
        if tensor_type.elem_type:
            try:
                return tensor_dtype_to_np_dtype(tensor_type.elem_type)
            except (KeyError, TypeError):
                pass
        return np.dtype(np.float32)

    def _scan_declaration(
        self, scan_index: int
    ) -> tuple[np.dtype, tuple[int | str | None, ...]]:
        output_types = getattr(self.body, "output_types_", None)
        body_output_index = 1 + self.N + scan_index
        if output_types is None or body_output_index >= len(output_types):
            return np.dtype(np.float32), ()
        type_proto = output_types[body_output_index]
        if not type_proto.HasField("tensor_type"):
            return np.dtype(np.float32), ()
        tensor_type = type_proto.tensor_type
        dtype = self._dtype_from_type(type_proto)
        shape = tuple(self._dimension_descriptor(dim) for dim in tensor_type.shape.dim)
        return dtype, shape

    def _symbolic_dimensions(
        self, inputs: dict[str, Any], context: dict[str, Any] | None
    ) -> dict[str, int]:
        bindings: dict[str, int] = {}

        def bind_type(type_proto: Any, value: Any) -> None:
            if not isinstance(value, np.ndarray) or type_proto is None:
                return
            if not type_proto.HasField("tensor_type"):
                return
            shape_proto = type_proto.tensor_type.shape
            for dim, actual_size in zip(shape_proto.dim, value.shape, strict=False):
                descriptor = self._dimension_descriptor(dim)
                if isinstance(descriptor, str) and descriptor not in bindings:
                    bindings[descriptor] = int(actual_size)

        body_types = getattr(self.body, "input_types_", None)
        if body_types is not None:
            for name, type_proto in zip(
                self.body.input_names, body_types, strict=False
            ):
                bind_type(type_proto, inputs.get(name))

        evaluator = self.run_params.get("evaluator")
        all_types = getattr(evaluator, "all_types_", None)
        if context is not None and all_types is not None:
            for name, value in context.items():
                if name in all_types:
                    bind_type(all_types[name], value)
        return bindings

    def _empty_scan_trace(
        self, scan_index: int, symbolic_dimensions: dict[str, int]
    ) -> np.ndarray:
        dtype, element_shape = self._scan_declaration(scan_index)
        resolved_shape: list[int] = []
        for dimension in element_shape:
            if isinstance(dimension, int):
                resolved_shape.append(dimension)
            elif isinstance(dimension, str):
                resolved_shape.append(symbolic_dimensions.get(dimension, 0))
            else:
                resolved_shape.append(0)
        return np.empty((0, *resolved_shape), dtype=dtype)

    def need_context(self) -> bool:
        """The operator Loop needs to know all results produced
        so far as the loop may silently access one of them.
        Some information are not always referred in the list of inputs
        (kind of static variables).
        """
        return True

    def _run(
        self, M, cond, *args, context=None, body=None, attributes=None, bindings=None
    ):
        if args:
            v_initial = args[0]
            args = args[1:]
        else:
            v_initial = None
        if M is not None and not hasattr(M, "dtype"):
            raise TypeError(f"M must be empty or an array but its type is {type(M)}.")
        max_iterations = None if M is None else int(M)
        body = self.body
        loop_inputs = body.input_names
        inputs = dict.fromkeys(loop_inputs)
        if v_initial is not None:
            inputs[loop_inputs[2]] = v_initial
        cond_name = body.output_names[0]
        if args:
            begin = len(loop_inputs) - len(args)
            all_inputs = loop_inputs[begin:]
            for name, value in zip(all_inputs, args, strict=False):
                inputs[name] = value
        if context is not None:
            inputs.update(context)

        symbolic_dimensions = self._symbolic_dimensions(inputs, context)
        traces = [_ScanTrace(max_iterations) for _ in range(self.K)]
        it = 0
        current_cond = True if cond is None else bool(cond)
        while current_cond and (max_iterations is None or it < max_iterations):
            self._log("  -- loop> {%r}", context)
            if loop_inputs and loop_inputs[0] is not None:
                inputs[body.input_names[0]] = np.array(it, dtype=np.int64)
            if len(loop_inputs) > 1 and loop_inputs[1] is not None:
                inputs[loop_inputs[1]] = (
                    cond if cond is not None else np.array(True, dtype=bool)
                )
            outputs = self._run_body(inputs, attributes=attributes, bindings=bindings)
            if self.K > 0:
                for k in range(self.K):
                    traces[k].append(outputs[1 + self.N + k])
            index_cond = self.output_index[cond_name]
            cond = outputs[index_cond]
            if cond is None:
                raise RuntimeError(
                    f"Condition {cond_name!r} returned by the subgraph cannot be None."
                )
            current_cond = bool(cond)
            for i, o in zip(body.input_names[2:], body.output_names[1:], strict=False):
                inputs[i] = outputs[self.output_index[o]]
            it += 1
            self._log("  -- loop<")

        if it == 0:
            results = [inputs[name] for name in loop_inputs[2:]]
        else:
            results = [outputs[1 + state_index] for state_index in range(self.N)]
        for scan_index, trace in enumerate(traces):
            results.append(
                trace.result(self._empty_scan_trace(scan_index, symbolic_dimensions))
            )
        while len(results) < len(self.onnx_node.output):
            results.append(np.empty(shape=()))
        res = tuple(results)
        return self._check_and_fix_outputs(res)
