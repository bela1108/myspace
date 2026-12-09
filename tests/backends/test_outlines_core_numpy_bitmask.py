import gc
import time
import tracemalloc

import numpy as np

try:
    from outlines_core.kernels.numpy import (
        apply_token_bitmask,
        apply_token_bitmask_inplace,
    )
except ImportError:  # pragma: no cover - older outlines-core fallback
    from outlines.processors.numpy_token_bitmask import (
        apply_token_bitmask,
        apply_token_bitmask_inplace,
    )

from outlines.backends.outlines_core import OutlinesCoreLogitsProcessor
from outlines_core import Index, Vocabulary


def _reference(logits, mask):
    if logits.ndim == 1:
        logits = logits.reshape(1, -1)
    if mask.ndim == 1:
        mask = mask.reshape(1, -1)
    if logits.shape[0] == 1 and mask.shape[0] > 1:
        logits = np.broadcast_to(logits, (mask.shape[0], logits.shape[1]))
    elif mask.shape[0] == 1 and logits.shape[0] > 1:
        mask = np.broadcast_to(mask, (logits.shape[0], mask.shape[1]))
    rows, cols = logits.shape
    reference = np.array(logits, dtype=np.float32, copy=True)
    cutoff = 32 * mask.shape[1]
    for row in range(rows):
        for col in range(cols):
            disallowed = col >= cutoff or not (
                (int(mask[row, col // 32]) >> (col % 32)) & 1
            )
            if disallowed:
                reference[row, col] = -np.inf
    return reference


def test_read_only_broadcast_is_not_mutated():
    base = np.linspace(-1.0, 1.0, 17, dtype=np.float32).reshape(1, 17)
    logits = np.broadcast_to(base, (5, 17))
    mask = np.array([[-1, -1, 0x55555555]], dtype=np.int32)
    mask = np.broadcast_to(mask, (5, 3))

    before = base.copy()
    result = apply_token_bitmask(logits, mask)

    assert result.flags.writeable
    assert np.array_equal(result, _reference(logits, mask))
    assert np.array_equal(base, before)


def test_non_contiguous_views_and_per_row_masks():
    rng = np.random.default_rng(4)
    base = rng.standard_normal((4, 80)).astype(np.float32)
    logits = base[:, ::2]
    mask = (rng.random((4, 3)) > 0.35).astype(np.int32)[:, ::-1]

    result = apply_token_bitmask(logits, mask)

    assert result.shape == logits.shape
    assert np.array_equal(result, _reference(logits, mask))
    assert np.array_equal(base[:, ::2], logits)


def test_one_score_row_serves_multiple_candidate_masks():
    logits = np.linspace(-1.0, 1.0, 12, dtype=np.float32)
    mask = np.array(
        [[0b111100000000], [0b000011110000], [0b101010101010]],
        dtype=np.int32,
    )

    result = apply_token_bitmask(logits, mask)

    assert result.shape == (3, 12)
    assert np.array_equal(result, _reference(logits, mask))
    assert np.array_equal(logits, np.linspace(-1.0, 1.0, 12, dtype=np.float32))


def test_caller_supplied_output_and_short_mask():
    logits = np.arange(24, dtype=np.float32).reshape(3, 8)
    mask = np.array([[0b11110000], [0b00001111], [0b10101010]], dtype=np.int32)
    out = np.empty_like(logits)

    result = apply_token_bitmask(logits, mask, out=out)

    assert result is out
    assert np.array_equal(out, _reference(logits, mask))


def test_inplace_falls_back_for_strided_shared_inputs():
    rng = np.random.default_rng(7)
    base = rng.standard_normal((3, 40)).astype(np.float32)
    logits = base[:, ::2]
    mask = (rng.random((3, 1)) > 0.4).astype(np.int32)
    before = base.copy()

    result = apply_token_bitmask_inplace(logits, mask)

    assert np.array_equal(result, _reference(logits, mask))
    assert np.array_equal(base, before)


def test_48k_shared_rows_are_isolated_and_cheap(capsys):
    rows = 48_000
    cols = 8
    rng = np.random.default_rng(11)
    logits = np.broadcast_to(
        rng.standard_normal((1, cols)).astype(np.float32), (rows, cols)
    )
    shared_mask = (rng.random((1, 1)) > 0.3).astype(np.int32)
    mask = np.broadcast_to(shared_mask, (rows, 1))
    out = np.empty((rows, cols), dtype=np.float32)

    # Warm the JIT and allocator before measuring scratch memory.
    apply_token_bitmask(logits, mask, out=out)
    gc.collect()
    tracemalloc.start()
    tracemalloc.reset_peak()
    result = apply_token_bitmask(logits, mask, out=out)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert np.array_equal(result, _reference(logits, mask))
    assert peak < 4 * 1024 * 1024

    # The previous call path invoked the native kernel once per row in Python.
    per_row_start = time.perf_counter()
    try:
        from outlines_core.kernels.numpy import apply_token_bitmask_inplace
    except ImportError:  # pragma: no cover
        apply_token_bitmask_inplace = None
    if apply_token_bitmask_inplace is not None:
        writable = np.array(logits, dtype=np.float32, copy=True)
        for row in range(rows):
            apply_token_bitmask_inplace(writable[row : row + 1], mask[row : row + 1])
        per_row_time = time.perf_counter() - per_row_start

        start = time.perf_counter()
        apply_token_bitmask(logits, mask, out=out)
        batch_time = time.perf_counter() - start

        with capsys.disabled():
            print(
                f"numpy bitmask: per-row={per_row_time:.3f}s, "
                f"batch={batch_time:.4f}s"
            )
        assert batch_time < 0.6 * per_row_time


def test_processor_applies_masks_without_writing_shared_logits():
    vocabulary = Vocabulary(0, {"a": [1], "b": [2]})
    processor = OutlinesCoreLogitsProcessor(Index("a", vocabulary), "numpy")
    base = np.array([[0.1, 0.2, 0.3, 0.4]], dtype=np.float32)
    logits = np.broadcast_to(base, (2, 4))
    input_ids = np.zeros((2, 1), dtype=np.int32)

    result = processor(input_ids, logits)

    assert result.flags.writeable
    assert np.array_equal(result, np.broadcast_to(result[0], (2, 4)))
    # The shared source row is still intact for any other request.
    assert np.array_equal(logits, np.broadcast_to(base, (2, 4)))
    assert result[0, 1] == base[0, 1]
    assert np.all(result[0, [0, 2, 3]] == -np.inf)
