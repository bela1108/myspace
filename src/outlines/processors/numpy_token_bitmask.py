"""Native NumPy token-bitmask filtering.

The kernel in this module never writes through its input logits.  That makes
it safe for the read-only broadcast views (and arbitrary-strided views) that
callers use when several generation requests share the same initial scores.
"""

from __future__ import annotations

import numpy as np


def _load_numba():
    try:
        from numba import njit, prange
    except ImportError as exc:  # pragma: no cover - dependency error path
        raise ImportError(
            "`numba` is required to use the numpy token bitmask kernel. "
            "Install it with `pip install numba`."
        ) from exc

    return njit, prange


_njit, _prange = _load_numba()
_NBUMPY_DTYPES = {np.dtype(np.float32), np.dtype(np.float64)}


@_njit
def _apply_token_bitmask_row(
    logits_row, mask_row, out_row, n_cols, n_words, cutoff
):
    """Apply one row of a bitmask, writing only to ``out_row``."""
    for word_index in range(n_words):
        mval = mask_row[word_index]
        base = word_index * 32
        end = min(base + 32, n_cols)

        if mval == -1:
            for col in range(base, end):
                out_row[col] = logits_row[col]
        elif mval == 0:
            for col in range(base, end):
                out_row[col] = -np.inf
        else:
            for col in range(base, end):
                if (mval >> (col - base)) & 1:
                    out_row[col] = logits_row[col]
                else:
                    out_row[col] = -np.inf

    # Bits beyond the supplied mask are disallowed.  This mirrors the
    # existing in-place kernel's ``logits[:, cutoff:] = -inf`` behavior.
    for col in range(cutoff, n_cols):
        out_row[col] = -np.inf


@_njit(parallel=True)
def _apply_token_bitmask_parallel(logits, mask, out, n_rows, n_cols, n_words, cutoff):
    for row in _prange(n_rows):
        _apply_token_bitmask_row(
            logits[row], mask[row], out[row], n_cols, n_words, cutoff
        )


@_njit(parallel=True)
def _apply_token_bitmask_parallel_chunked(
    logits, mask, out, n_rows, n_cols, n_words, cutoff, block_size
):
    n_blocks = (n_rows + block_size - 1) // block_size
    for block in _prange(n_blocks):
        start = block * block_size
        end = min(start + block_size, n_rows)
        for row in range(start, end):
            _apply_token_bitmask_row(
                logits[row], mask[row], out[row], n_cols, n_words, cutoff
            )


@_njit
def _apply_token_bitmask_serial_kernel(
    logits, mask, out, n_rows, n_cols, n_words, cutoff
):
    for row in range(n_rows):
        _apply_token_bitmask_row(
            logits[row], mask[row], out[row], n_cols, n_words, cutoff
        )


def _normalize_inputs(logits, mask):
    logits_array = np.asarray(logits)
    mask_array = np.asarray(mask)

    if logits_array.ndim not in (1, 2):
        raise ValueError(
            "Invalid logits dimensions: Expected a 1D or 2D array, "
            f"but got {logits_array.ndim}D."
        )
    if mask_array.dtype != np.int32:
        raise ValueError(
            f"Invalid mask dtype: Expected `np.int32`, but got `{mask_array.dtype}`."
        )
    if mask_array.ndim not in (1, 2):
        raise ValueError(
            "Invalid mask dimensions: Expected a 1D or 2D array, "
            f"but got {mask_array.ndim}D."
        )
    if not np.issubdtype(logits_array.dtype, np.floating):
        raise ValueError(
            "Invalid logits dtype: Expected a floating-point array, "
            f"but got `{logits_array.dtype}`."
        )

    original_shape = logits_array.shape
    if logits_array.ndim == 1:
        logits_2d = logits_array.reshape(1, -1)
    else:
        logits_2d = logits_array

    if mask_array.ndim == 1:
        mask_2d = mask_array.reshape(1, -1)
    else:
        mask_2d = mask_array

    logits_rows = logits_2d.shape[0]
    mask_rows = mask_2d.shape[0]
    if mask_rows == 1 and logits_rows > 1:
        # A single bitmask is a valid read-only broadcast for every row.
        mask_2d = np.broadcast_to(mask_2d, (logits_rows, mask_2d.shape[1]))
        output_shape = original_shape
    elif logits_rows == 1 and mask_rows > 1:
        # One shared score row may serve every candidate mask in the batch.
        logits_2d = np.broadcast_to(logits_2d, (mask_rows, logits_2d.shape[1]))
        output_shape = (mask_rows, logits_2d.shape[1])
    elif mask_rows != logits_rows:
        raise ValueError(
            f"Invalid batch size: Expected `mask.shape[0]` ({mask_rows}) "
            f"to be 1 or match `logits.shape[0]` ({logits_rows}), unless "
            "`logits.shape[0]` is 1."
        )
    else:
        output_shape = original_shape

    return logits_array, logits_2d, mask_2d, output_shape


def _apply_token_bitmask_numpy_fallback(
    logits_2d, mask_2d, result_2d, n_rows, n_cols, n_words, cutoff
):
    """NumPy fallback for dtypes that Numba does not support (e.g. float16)."""
    if n_cols == 0:
        return
    if n_words == 0:
        result_2d[...] = -np.inf
        return

    shifts = np.arange(32, dtype=np.int32)
    block_size = max(1, (1024 * 1024) // max(n_cols, 1))
    for start in range(0, n_rows, block_size):
        stop = min(start + block_size, n_rows)
        blocked_mask = mask_2d[start:stop]
        allowed = (
            ((blocked_mask[:, :, None] >> shifts) & 1)
            .astype(np.bool_)
            .reshape(stop - start, 32 * n_words)[:, :n_cols]
        )
        if cutoff < n_cols:
            allowed[:, cutoff:] = False
        blocked_out = result_2d[start:stop]
        np.copyto(blocked_out, logits_2d[start:stop])
        np.putmask(blocked_out, ~allowed, -np.inf)


def apply_token_bitmask(logits, mask, out=None):
    """Return logits with disallowed token scores replaced by ``-inf``.

    Unlike :func:`apply_token_bitmask_inplace`, this function does not modify
    ``logits``.  It accepts read-only arrays (including stride-zero broadcast
    views) and arrays with any memory layout.  When ``out`` is provided it is
    used as the destination array; otherwise a C-contiguous result is
    allocated.

    Each mask row is interpreted independently: a set bit allows the
    corresponding token, and a clear bit replaces its score with ``-inf``.
    Tokens beyond ``32 * mask.shape[1]`` are also disallowed.
    """
    logits_array, logits_2d, mask_2d, output_shape = _normalize_inputs(
        logits, mask
    )
    n_rows, n_cols = logits_2d.shape
    n_words = mask_2d.shape[1]
    cutoff = 32 * n_words

    if out is None:
        result_2d = np.empty(logits_2d.shape, dtype=logits_array.dtype)
        result = result_2d.reshape(output_shape)
    else:
        out_array = np.asarray(out)
        if out_array.shape != output_shape:
            raise ValueError(
                "Invalid output shape: Expected "
                f"{output_shape}, but got {out_array.shape}."
            )
        if not out_array.flags.writeable:
            raise ValueError("Output array must be writable.")
        if not np.issubdtype(out_array.dtype, np.floating):
            raise ValueError(
                "Invalid output dtype: Expected a floating-point array, "
                f"but got `{out_array.dtype}`."
            )
        result_2d = out_array.reshape(logits_2d.shape)
        result = out_array

    # Parallel launch overhead is only worth paying for substantial batches.
    if (
        logits_2d.dtype not in _NBUMPY_DTYPES
        or result_2d.dtype not in _NBUMPY_DTYPES
    ):
        _apply_token_bitmask_numpy_fallback(
            logits_2d, mask_2d, result_2d, n_rows, n_cols, n_words, cutoff
        )
    elif n_rows >= 512 and n_cols <= 64:
        block_size = 256 if n_cols <= 16 else 1024
        _apply_token_bitmask_parallel_chunked(
            logits_2d,
            mask_2d,
            result_2d,
            n_rows,
            n_cols,
            n_words,
            cutoff,
            block_size,
        )
    elif n_rows >= 512 and n_cols:
        _apply_token_bitmask_parallel(
            logits_2d, mask_2d, result_2d, n_rows, n_cols, n_words, cutoff
        )
    else:
        _apply_token_bitmask_serial_kernel(
            logits_2d, mask_2d, result_2d, n_rows, n_cols, n_words, cutoff
        )

    return result


def apply_token_bitmask_out(logits, mask, out):
    """Apply a bitmask into a caller-provided output array."""
    return apply_token_bitmask(logits, mask, out=out)


def apply_token_bitmask_inplace(logits, mask):
    """Apply a bitmask in place when possible, otherwise return a new array.

    Writable logits keep the historical in-place behavior.  Read-only inputs
    (for example shared broadcast rows) transparently take the copy path so
    that the original scores remain valid for other requests.
    """
    logits_array = np.asarray(logits)
    if (
        logits_array.dtype not in _NBUMPY_DTYPES
        or not logits_array.flags.writeable
        or not logits_array.flags.c_contiguous
    ):
        return apply_token_bitmask(logits_array, mask)

    mask_array = np.asarray(mask)
    logits_rows = 1 if logits_array.ndim == 1 else logits_array.shape[0]
    mask_rows = 1 if mask_array.ndim == 1 else mask_array.shape[0]
    if mask_rows != 1 and mask_rows != logits_rows:
        return apply_token_bitmask(logits_array, mask_array)

    try:
        from outlines_core.kernels.numpy import (
            apply_token_bitmask_inplace as _core_apply_token_bitmask_inplace,
        )
    except ImportError:  # pragma: no cover - older outlines-core fallback
        return apply_token_bitmask(logits_array, mask)

    _core_apply_token_bitmask_inplace(logits_array, mask)
    return logits_array
