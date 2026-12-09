# Copyright (c) ONNX Project Contributors

# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import numpy as np

from onnx.reference.op_run import OpRun
from onnx.reference.ops._scatter import scatter_mean

_SCATTER_ND_REDUCTION_UFUNCS = {
    "add": np.add,
    "mul": np.multiply,
    "max": np.maximum,
    "min": np.minimum,
}


def _scatter_nd_reduce_rows(output, indices, updates, reduction):
    if indices.shape[-1] == 0:
        for index in np.ndindex(indices.shape[:-1]):
            target = tuple(indices[index])
            if reduction == "add":
                output[target] += updates[index]
            elif reduction == "mul":
                output[target] *= updates[index]
            elif reduction == "max":
                output[target] = np.maximum(output[target], updates[index])
            else:
                output[target] = np.minimum(output[target], updates[index])
        return

    row_count = int(np.prod(indices.shape[:-1]))
    flat_indices = indices.reshape(row_count, indices.shape[-1])
    suffix_shape = updates.shape[indices.ndim - 1 :]
    flat_updates = updates.reshape(row_count, *suffix_shape)
    index = tuple(flat_indices.T)
    _SCATTER_ND_REDUCTION_UFUNCS[reduction].at(output, index, flat_updates)


def _scatter_nd_impl(data, indices, updates, reduction=None):
    if reduction == "mean":

        def update_pairs():
            for i in np.ndindex(indices.shape[:-1]):
                yield tuple(indices[i]), updates[i]

        return scatter_mean(data, update_pairs)
    output = np.copy(data)
    if reduction in _SCATTER_ND_REDUCTION_UFUNCS:
        _scatter_nd_reduce_rows(output, indices, updates, reduction)
        return output
    for i in np.ndindex(indices.shape[:-1]):
        if reduction == "add":
            output[tuple(indices[i])] += updates[i]
        elif reduction == "mul":
            output[tuple(indices[i])] *= updates[i]
        elif reduction == "max":
            output[tuple(indices[i])] = np.maximum(
                output[tuple(indices[i])], updates[i]
            )
        elif reduction == "min":
            output[tuple(indices[i])] = np.minimum(
                output[tuple(indices[i])], updates[i]
            )
        else:
            output[tuple(indices[i])] = updates[i]
    return output


class ScatterND(OpRun):
    def _run(self, data, indices, updates, reduction=None):
        y = _scatter_nd_impl(data, indices, updates, reduction=reduction)
        return (y,)
