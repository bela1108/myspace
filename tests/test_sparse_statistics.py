from __future__ import annotations

import math
from typing import Any

import numpy as np
import pytest

import zarr
from zarr.core.sparse_statistics import (
    merge_block_statistics,
    sparse_mean,
    written_block_coverage,
)
from zarr.storage import MemoryStore


class CountingMemoryStore(MemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.sync_read_keys: list[str] = []
        self.async_read_count = 0
        self.list_prefix_count = 0

    def get_sync(
        self,
        key: str,
        *,
        prototype: Any = None,
        byte_range: Any = None,
    ) -> Any:
        self.sync_read_keys.append(key)
        return super().get_sync(key, prototype=prototype, byte_range=byte_range)

    async def get(
        self,
        key: str,
        prototype: Any = None,
        byte_range: Any = None,
    ) -> Any:
        self.async_read_count += 1
        return await super().get(key, prototype=prototype, byte_range=byte_range)

    async def list_prefix(self, prefix: str) -> Any:
        self.list_prefix_count += 1
        async for key in super().list_prefix(prefix):
            yield key


def make_canonical_array(
    *,
    zarr_format: int = 3,
    write_empty_chunks: bool = True,
    store: MemoryStore | None = None,
    n_rows: int = 131_072,
) -> tuple[zarr.Array, MemoryStore]:
    selected_store = store if store is not None else MemoryStore()
    array = zarr.create_array(
        store=selected_store,
        shape=(n_rows, 16),
        chunks=(64, 16),
        dtype="float32",
        fill_value=5.0,
        zarr_format=zarr_format,
        config={"write_empty_chunks": write_empty_chunks},
    )
    array[0:64] = np.full((64, 16), 5.0, dtype=np.float32)
    array[64:128] = np.ones((64, 16), dtype=np.float32)
    return array, selected_store


@pytest.mark.parametrize("zarr_format", [2, 3])
def test_canonical_two_written_blocks_mean_is_three(zarr_format: int) -> None:
    array, _ = make_canonical_array(zarr_format=zarr_format)

    assert array.nchunks_initialized == 2
    result = sparse_mean(array)

    assert result.block_count == 2
    assert result.count == 2 * 64 * 16
    assert result.total == pytest.approx(6144.0, abs=1e-10)
    assert result.mean == pytest.approx(3.0, abs=1e-12)
    assert [block.mean for block in result.blocks] == pytest.approx([5.0, 1.0], abs=1e-12)

    reference = np.empty((128, 16), dtype=np.float64)
    reference[:64] = 5.0
    reference[64:] = 1.0
    assert abs(result.mean - reference.mean(dtype=np.float64)) <= 1e-9

    full_read_mean = np.asarray(array[:], dtype=np.float64).mean()
    assert full_read_mean == pytest.approx(4.998046875, abs=1e-12)
    assert full_read_mean != pytest.approx(3.0, abs=1e-6)


def test_fill_valued_persisted_block_is_not_filtered_by_value() -> None:
    array, _ = make_canonical_array()
    coverage = written_block_coverage(array)

    assert coverage[0].coords == (0, 0)
    assert np.asarray(array[coverage[0].slices]).mean() == 5.0
    assert sparse_mean(array).mean == pytest.approx(3.0, abs=1e-12)


def test_audited_coverage_counts_fill_write_elided_by_default() -> None:
    array, _ = make_canonical_array(write_empty_chunks=False)
    assert array.nchunks_initialized == 1

    manifest_coords = [(0, 0), (1, 0)]
    result = sparse_mean(array, coverage=manifest_coords)

    assert result.block_count == 2
    assert result.count == 2 * 64 * 16
    assert result.mean == pytest.approx(3.0, abs=1e-9)

    first_block = sparse_mean(array, slice(0, 64), coverage=manifest_coords)
    assert first_block.count == 64 * 16
    assert first_block.mean == pytest.approx(5.0, abs=1e-12)


def test_slice_batches_merge_to_independent_statistic() -> None:
    array, _ = make_canonical_array()
    batches = [
        sparse_mean(array, slice(0, 32)),
        sparse_mean(array, slice(32, 64)),
        sparse_mean(array, slice(64, 96)),
        sparse_mean(array, slice(96, 128)),
    ]
    merged = merge_block_statistics(block for result in batches for block in result.blocks)

    assert merged.count == 2 * 64 * 16
    assert merged.mean == pytest.approx(3.0, abs=1e-9)
    assert [block.count for block in merged.blocks] == [512, 512, 512, 512]


def test_coverage_rewrite_and_position_verification() -> None:
    array = zarr.create_array(
        store=MemoryStore(),
        shape=(12,),
        chunks=(4,),
        dtype="int64",
        fill_value=5,
        config={"write_empty_chunks": True},
    )
    array[0:4] = [5, 7, 5, 2]
    array[8:12] = [1, 1, 1, 1]
    array[0:4] = [5, 2, 5, 2]

    coverage = written_block_coverage(array)
    assert [block.coords for block in coverage] == [(0,), (2,)]
    assert [block.slices[0] for block in coverage] == [slice(0, 4, 1), slice(8, 12, 1)]
    assert np.array_equal(np.asarray(array[coverage[0].slices]), np.array([5, 2, 5, 2]))
    assert np.array_equal(np.asarray(array[coverage[1].slices]), np.ones(4, dtype=np.int64))

    result = sparse_mean(array)
    assert result.count == 8
    assert result.total == 18.0
    assert result.mean == pytest.approx(2.25, abs=1e-12)

    batches = [
        sparse_mean(array, slice(0, 2)),
        sparse_mean(array, slice(2, 4)),
        sparse_mean(array, slice(8, 10)),
        sparse_mean(array, slice(10, 12)),
    ]
    merged = merge_block_statistics(block for batch in batches for block in batch.blocks)
    assert merged.count == 8
    assert merged.mean == pytest.approx(2.25, abs=1e-9)

    absent_middle = sparse_mean(array, slice(4, 8))
    assert absent_middle.count == 0
    assert math.isnan(absent_middle.mean)


def test_empty_array_has_empty_support() -> None:
    array = zarr.create_array(
        store=MemoryStore(),
        shape=(4,),
        chunks=(2,),
        dtype="int64",
        fill_value=0,
    )

    result = sparse_mean(array)
    assert result.block_count == 0
    assert result.count == 0
    assert math.isnan(result.mean)


def test_default_all_fill_write_without_key_is_not_verifiable_support() -> None:
    array = zarr.create_array(
        store=MemoryStore(),
        shape=(4,),
        chunks=(4,),
        dtype="float32",
        fill_value=5.0,
        config={"write_empty_chunks": False},
    )
    array[:] = np.full(4, 5.0, dtype=np.float32)

    assert array.nchunks_initialized == 0
    assert written_block_coverage(array) == ()
    assert sparse_mean(array).count == 0


def test_cold_start_read_work_is_proportional_to_written_blocks() -> None:
    store = CountingMemoryStore()
    array, _ = make_canonical_array(store=store)

    store.sync_read_keys.clear()
    store.async_read_count = 0
    store.list_prefix_count = 0

    result = sparse_mean(array)
    total_grid_blocks = array._chunk_grid.get_nchunks()
    data_read_count = len(store.sync_read_keys) + store.async_read_count

    assert total_grid_blocks == 2048
    assert result.block_count == 2
    assert store.list_prefix_count == 1
    assert data_read_count == 2
    assert result.count / array.size <= 0.1
    assert result.block_count / total_grid_blocks < 0.1
