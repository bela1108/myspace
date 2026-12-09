# Copyright (c) ONNX Project Contributors

# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import ml_dtypes
import numpy as np

from onnx.reference.op_run import OpRun

_MAX_FULL_FLOAT64_CAST = 1 << 20  # 8 MiB
_MAX_FLOAT64_BLOCK = 1 << 22  # 32 MiB


def _sum_and_square_sum(data: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Return per-row sums and sums of squares accumulated in float64.

    Reductions larger than the full-cast limit are tiled so the float64
    accumulator stays bounded instead of holding a full copy of the activations.
    """
    row_number, col_number = data.shape
    if data.size <= _MAX_FULL_FLOAT64_CAST:
        data64 = data.astype(np.float64)
        return data64.sum(axis=1, keepdims=True), np.einsum(
            "ij,ij->i", data64, data64
        ).reshape(-1, 1)

    sum_data = np.zeros((row_number, 1), dtype=np.float64)
    sum_sq = np.zeros((row_number, 1), dtype=np.float64)
    if row_number == 0 or col_number == 0:
        return sum_data, sum_sq

    block_size = min(_MAX_FLOAT64_BLOCK, max(_MAX_FULL_FLOAT64_CAST, data.size // 2))
    block_rows = min(row_number, block_size)
    block_cols = max(1, block_size // block_rows)
    for row_start in range(0, row_number, block_rows):
        row_end = min(row_start + block_rows, row_number)
        for col_start in range(0, col_number, block_cols):
            col_end = min(col_start + block_cols, col_number)
            block = data[row_start:row_end, col_start:col_end].astype(np.float64)
            sum_data[row_start:row_end] += block.sum(axis=1, keepdims=True)
            sum_sq[row_start:row_end] += np.einsum("ij,ij->i", block, block).reshape(
                -1, 1
            )
    return sum_data, sum_sq


def _layer_normalization(
    X: np.ndarray,
    W: np.ndarray,
    B: np.ndarray,
    axis: int = -1,
    epsilon: float = 1e-5,
    stash_type: int = 1,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    if stash_type is None:
        stash_type = 1
    if stash_type == 1:
        stash_dtype = np.float32
    elif stash_type == 16:
        stash_dtype = ml_dtypes.bfloat16
    else:
        raise NotImplementedError(
            f"LayerNormalization not implemented for stash_type={stash_type}."
        )

    X_shape = X.shape
    X_rank = len(X_shape)
    if axis < 0:
        # If axis = -1 and rank of X is 4,
        # the axis is changed to -1 + 4 = 3,
        # which means the last axis.
        axis = axis + X_rank
    unsqueezed_rank = X_rank - axis
    reduction_shape = X_shape[0:axis] + (1,) * unsqueezed_rank

    # Parameter used to convert N-D tensor layer
    # normalization to equivalent 2-D matrix operations.
    row_number = 1
    col_number = 1
    for i in range(X_rank):
        if i < axis:
            row_number *= X_shape[i]
        else:
            col_number *= X_shape[i]

    # After reshaping input tensor X into a matrix, layer normalization is
    # equivalent to standardizing each row. Both supported stash types compute
    # stage one in float32 (bfloat16 inputs are widened exactly).
    x_mat = np.reshape(X, (row_number, col_number)).astype(np.float32, copy=False)
    # Center on the first element of each row. Subtracting nearby values is
    # exact even when a large common offset makes X - mean(X) lose all local
    # variation in the source precision.
    x_shift = x_mat[:, :1]
    x_diff = x_mat - x_shift
    # The relative mean is small, so float64 accumulation keeps it accurate.
    # The second moment is evaluated from the shifted values as well, which
    # avoids cancellation from the large common offset.
    sum_diff, sum_sq_diff = _sum_and_square_sum(x_diff)
    x_mean = sum_diff / col_number
    variance = sum_sq_diff / col_number - x_mean * x_mean
    np.maximum(variance, 0, out=variance)
    x_diff -= x_mean.astype(np.float32)
    # This computes variance for every x_mat's row.
    variance += epsilon
    np.sqrt(variance, out=variance)
    np.reciprocal(variance, out=variance)
    # Standardization step. y_mat is zero-mean and unit-variance.
    inv_std_dev = variance.astype(np.float32)
    x_diff *= inv_std_dev
    y_mat = np.reshape(x_diff, X_shape)
    if y_mat.dtype != X.dtype:
        y_mat = y_mat.astype(X.dtype)
    # Apply affine transform on normalization outcome.
    # W is linear coefficient while B is bias.
    Y = y_mat * W
    if B is not None:
        Y = Y + B
    if Y.dtype != X.dtype:
        Y = Y.astype(X.dtype)
    # Matrix-level operations' outputs should be reshaped
    # to compensate the initial tensor-to-matrix reshape.
    X_mean = np.reshape(x_shift + x_mean, reduction_shape).astype(stash_dtype)
    if stash_dtype == np.float32:
        X_inv_std_dev = np.reshape(inv_std_dev, reduction_shape)
    else:
        X_inv_std_dev = np.reshape(variance, reduction_shape).astype(stash_dtype)

    return (Y, X_mean, X_inv_std_dev)


class LayerNormalization(OpRun):
    def _run(self, X, Scale, B=None, axis=None, epsilon=None, stash_type=None):
        return _layer_normalization(
            X, Scale, B, axis=axis, epsilon=epsilon, stash_type=stash_type
        )
