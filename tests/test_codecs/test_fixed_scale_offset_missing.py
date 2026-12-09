from __future__ import annotations

import numpy as np
import pytest

import zarr
from zarr.codecs.numcodecs import FixedScaleOffset


def _quantized_array(
    store: dict[str, object],
    *,
    dtype: str,
    chunks: tuple[int, ...],
    astype: str,
    offset: float,
    scale: float,
    fill_value: float,
    shards: tuple[int, ...] | None = None,
) -> zarr.Array:
    return zarr.create_array(
        store=store,
        shape=(0,),
        chunks=chunks,
        shards=shards,
        dtype=dtype,
        fill_value=fill_value,
        filters=[FixedScaleOffset(offset=offset, scale=scale, dtype=dtype, astype=astype)],
        compressors=None,
    )


def _quantization_error_bound(scale: float) -> float:
    return 0.5 / abs(scale) + 1e-5


def test_missing_values_use_reserved_code() -> None:
    """``NaN`` must not be cast to integer code zero and decode as ``offset``."""
    offset = 0.58
    scale = 100.0
    store: dict[str, object] = {}
    arr = _quantized_array(
        store,
        dtype="float64",
        chunks=(9,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    # The old code path produced exactly ``offset`` for the missing element: (NaN - offset)
    # * scale was cast to 0, and 0 / scale + offset = 0.58. A genuine value equal to the
    # offset also quantizes to code zero, and must remain distinguishable from missing.
    arr.resize((9,))
    arr[:] = np.array([1.23, np.nan, 2.0, offset, np.nan, 300.0, 2.0, np.nan, 1.23])
    result = arr[:]

    np.testing.assert_array_equal(
        np.isnan(result),
        np.array([False, True, False, False, True, False, False, True, False]),
    )
    assert not np.any(result[np.isnan(result)] == offset)
    np.testing.assert_allclose(
        result[~np.isnan(result)], np.array([1.23, 2.0, offset, 300.0, 2.0, 1.23])
    )


def test_out_of_range_values_saturate_instead_of_wrapping() -> None:
    """Valid extremes that cannot fit the code interval saturate at the same end."""
    offset = 0.58
    scale = 100.0
    code_lo = int(np.iinfo(np.int16).min) + 2
    code_hi = int(np.iinfo(np.int16).max) - 1

    high = offset + (code_hi + 50) / scale
    low = offset + (code_lo - 50) / scale
    store: dict[str, object] = {}
    arr = _quantized_array(
        store,
        dtype="float64",
        chunks=(4,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    arr.resize((4,))
    arr[:] = np.array([2.0, high, low, np.nan])
    result = arr[:]

    # Saturation preserves the side of the range: a large positive value must not emerge
    # as a large negative one (the old modular cast wrapped across zero).
    assert result[1] == pytest.approx(offset + code_hi / scale)
    assert result[2] == pytest.approx(offset + code_lo / scale)
    assert result[1] > 0
    assert result[2] < offset
    assert np.isnan(result[3])


def test_infinities_are_distinct_from_missing_and_finite_values() -> None:
    """Valid extreme markers round-trip as infinities, not as finite saturation values."""
    offset = 2.5
    scale = 10.0
    store: dict[str, object] = {}
    arr = _quantized_array(
        store,
        dtype="float64",
        chunks=(3,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    arr.resize((3,))
    arr[:] = np.array([-np.inf, np.nan, np.inf])
    result = arr[:]
    assert result[0] == -np.inf
    assert np.isnan(result[1])
    assert result[2] == np.inf


def test_85k_elements_tolerance_order_and_chunking() -> None:
    """Normal values stay within half a quantum, independent of order and chunking."""
    rng = np.random.default_rng(20261210)
    n = 85_000
    offset = 0.58
    scale = 32.0
    info = np.iinfo(np.int16)
    # Stay strictly inside the representable interval, with one exclusion for the reserved
    # missing code. Add NaNs and values right at the representable edges.
    lo_physical = (int(info.min) + 2) / scale + offset
    hi_physical = (int(info.max) - 1) / scale + offset
    data = rng.uniform(lo_physical, hi_physical, size=n)
    data[::1009] = np.nan
    data[17] = hi_physical
    data[18] = lo_physical

    missing_positions = np.flatnonzero(np.isnan(data))
    valid = ~np.isnan(data)
    tolerance = _quantization_error_bound(scale)

    store_a: dict[str, object] = {}
    arr_a = _quantized_array(
        store_a,
        dtype="float64",
        chunks=(4093,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    arr_a.resize((n,))
    arr_a[:] = data
    decoded_a = arr_a[:]

    # Shuffle the samples, write them with a different chunk size, and undo the permutation.
    permutation = rng.permutation(n)
    shuffled = data[permutation]
    store_b: dict[str, object] = {}
    arr_b = _quantized_array(
        store_b,
        dtype="float64",
        chunks=(777,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    arr_b.resize((n,))
    arr_b[:] = shuffled
    decoded_b_shuffled = arr_b[:]
    decoded_b = np.empty_like(decoded_b_shuffled)
    decoded_b[permutation] = decoded_b_shuffled

    np.testing.assert_array_equal(np.isnan(decoded_a), ~valid)
    np.testing.assert_array_equal(np.isnan(decoded_b), ~valid)
    np.testing.assert_array_equal(
        np.isnan(decoded_a[missing_positions]), np.ones_like(missing_positions, dtype=bool)
    )

    error = np.abs(decoded_a[valid] - data[valid])
    assert np.max(error) <= tolerance
    np.testing.assert_array_equal(decoded_b[valid], decoded_a[valid])

    # Normal values adjacent to missing values must not be mistaken for missing.
    for pos in missing_positions:
        for neighbour in (pos - 1, pos + 1):
            if 0 <= neighbour < n and valid[neighbour]:
                assert not np.isnan(decoded_a[neighbour])
                assert abs(decoded_a[neighbour] - data[neighbour]) <= tolerance

    # The encoded representation is the 16-bit quantized volume; this codec adds no
    # per-element side table. Allow 12% for chunk headers/indexes and encoded metadata.
    payload_bytes = 0
    for array in (arr_a, arr_b):
        memory_store = array.store_path.store
        payload_bytes += sum(
            len(buffer.to_bytes())
            for key, buffer in memory_store._store_dict.items()  # type: ignore[attr-defined]
            if key.startswith("c/")
        )
    original_16bit_bytes = 2 * n * 2
    assert payload_bytes <= 1.12 * original_16bit_bytes


def test_missing_fill_value_in_sharded_array() -> None:
    """An unwritten shard must restore the physical fill value, not its quantized code."""
    offset = 0.58
    scale = 100.0
    store: dict[str, object] = {}
    arr = _quantized_array(
        store,
        dtype="float64",
        chunks=(4,),
        shards=(8,),
        astype="int16",
        offset=offset,
        scale=scale,
        fill_value=0.0,
    )
    arr.resize((8,))
    arr[:4] = np.array([1.23, 2.0, 300.0, 1.23])
    result = arr[:]
    np.testing.assert_array_equal(result[4:], np.zeros(4))


def test_unsigned_missing_code() -> None:
    """Unsigned integer storage reserves the top code rather than zero."""
    offset = -100.0
    scale = 100.0
    store: dict[str, object] = {}
    arr = _quantized_array(
        store,
        dtype="float64",
        chunks=(4,),
        astype="uint16",
        offset=offset,
        scale=scale,
        fill_value=np.nan,
    )
    arr.resize((4,))
    arr[:] = np.array([0.25, np.nan, 100.0, 250.0])
    result = arr[:]
    assert np.isnan(result[1])
    np.testing.assert_allclose(result[[0, 2, 3]], np.array([0.25, 100.0, 250.0]))
