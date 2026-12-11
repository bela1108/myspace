"""Statistics over the chunks that are actually present in a sparse Zarr array.

The support set is derived from verifiable storage state: the chunk or shard keys
returned by the store listing and decoded through the array's chunk-key encoding.
Values are never classified as missing by comparing them with the fill value.  A
persisted chunk whose contents happen to equal the fill value is therefore a
valid part of the statistical support.

Uninitialized chunks are not read and do not contribute a fill-valued observation.
For arrays configured with ``array.write_empty_chunks=False`` (the default), an
all-fill write may be normalized away and consequently has no chunk key to audit.
Use ``write_empty_chunks=True`` when an explicit write of fill-valued data must
remain independently visible in storage.
"""

from __future__ import annotations

import math
import operator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import numpy as np

from zarr.core.array import _shards_initialized
from zarr.core.chunk_key_encodings import V2ChunkKeyEncoding
from zarr.core.sync import sync

if TYPE_CHECKING:
    from collections.abc import Iterable

    from zarr.core.array import Array

__all__ = [
    "BlockCoverage",
    "BlockStatistics",
    "SparseStatistics",
    "iter_written_block_statistics",
    "merge_block_statistics",
    "sparse_mean",
    "written_block_coverage",
]


@dataclass(frozen=True, slots=True)
class BlockCoverage:
    """The logical region represented by one persisted chunk or shard."""

    coords: tuple[int, ...]
    slices: tuple[slice, ...]
    shape: tuple[int, ...]

    @property
    def count(self) -> int:
        return math.prod(self.shape)


@dataclass(frozen=True, slots=True)
class BlockStatistics:
    """Numerical summary for one block or for one slice intersection with a block."""

    coords: tuple[int, ...]
    slices: tuple[slice, ...]
    count: int
    total: float
    mean: float


@dataclass(frozen=True, slots=True)
class SparseStatistics:
    """Merged statistics over all selected written blocks."""

    total: float
    count: int
    mean: float
    blocks: tuple[BlockStatistics, ...]

    @property
    def block_count(self) -> int:
        return len(self.blocks)


def written_block_coverage(array: Array) -> tuple[BlockCoverage, ...]:
    """Return the logical coverage of every chunk/shard key present in storage."""

    keys = sync(_shards_initialized(array.async_array))
    grid = array._chunk_grid
    encoding = getattr(array.metadata, "chunk_key_encoding", None)
    if encoding is None:
        encoding = V2ChunkKeyEncoding(separator=getattr(array.metadata, "dimension_separator", "."))

    coverage: list[BlockCoverage] = []
    for key in keys:
        coords = tuple(operator.index(value) for value in encoding.decode_chunk_key(key))
        spec = grid[coords]
        if spec is None:
            continue
        coverage.append(
            BlockCoverage(
                coords=coords,
                slices=tuple(spec.slices),
                shape=tuple(spec.shape),
            )
        )

    return tuple(sorted(coverage, key=lambda item: item.coords))


def _coerce_coverage(
    array: Array, coverage: Iterable[BlockCoverage | tuple[int, ...]]
) -> tuple[BlockCoverage, ...]:
    resolved: list[BlockCoverage] = []
    for item in coverage:
        if isinstance(item, BlockCoverage):
            resolved.append(item)
            continue
        coords = tuple(operator.index(value) for value in item)
        spec = array._chunk_grid[coords]
        if spec is None:
            raise IndexError(f"Chunk coordinates {coords} are outside the array grid")
        resolved.append(
            BlockCoverage(
                coords=coords,
                slices=tuple(spec.slices),
                shape=tuple(spec.shape),
            )
        )
    return tuple(sorted(resolved, key=lambda item: item.coords))


def _normalize_selection(selection: Any, ndim: int) -> tuple[Any, ...]:
    if selection is None:
        return (slice(None),) * ndim

    selectors = selection if isinstance(selection, tuple) else (selection,)
    non_ellipsis = [selector for selector in selectors if selector is not Ellipsis]
    if len(non_ellipsis) > ndim:
        raise IndexError(f"Too many indices for array with {ndim} dimensions")

    expanded: list[Any] = []
    missing_axes = ndim - len(non_ellipsis)
    ellipsis_used = False
    for selector in selectors:
        if selector is Ellipsis:
            if ellipsis_used:
                raise IndexError("An index can only have a single ellipsis ('...')")
            ellipsis_used = True
            expanded.extend([slice(None)] * missing_axes)
        else:
            expanded.append(selector)

    if len(expanded) < ndim:
        expanded.extend([slice(None)] * (ndim - len(expanded)))
    return tuple(expanded[:ndim])


def _axis_slice(selector: Any, extent: int) -> slice:
    if isinstance(selector, (int, np.integer)):
        index = operator.index(selector)
        if index < 0:
            index += extent
        if not 0 <= index < extent:
            raise IndexError(f"Index {selector} is out of bounds for axis with size {extent}")
        return slice(index, index + 1)

    if isinstance(selector, slice):
        start, stop, step = selector.indices(extent)
        if step != 1:
            raise ValueError("Sparse slice aggregation supports contiguous slices only")
        return slice(start, stop)

    raise TypeError(
        "Sparse slice aggregation supports integers, slices, Ellipsis, and None; "
        f"got selector of type {type(selector).__name__}"
    )


def _intersect_slices(block_slice: slice, selected: slice) -> slice | None:
    block_start = 0 if block_slice.start is None else block_slice.start
    block_stop = block_slice.stop
    selected_start = 0 if selected.start is None else selected.start
    selected_stop = block_stop if selected.stop is None else selected.stop

    start = max(block_start, selected_start)
    stop = min(block_stop, selected_stop)
    if start >= stop:
        return None
    return slice(start, stop)


def _summarize_values(
    values: np.ndarray, coords: tuple[int, ...], region: tuple[slice, ...]
) -> BlockStatistics:
    if values.dtype.kind not in "biuf":
        raise TypeError(f"Sparse statistics require real numeric data, got dtype {values.dtype}")

    flat_values = values.reshape(-1)
    total = float(np.sum(flat_values, dtype=np.longdouble))
    count = int(flat_values.size)
    return BlockStatistics(
        coords=coords,
        slices=region,
        count=count,
        total=total,
        mean=total / count if count else math.nan,
    )


def iter_written_block_statistics(
    array: Array,
    selection: Any = None,
    *,
    coverage: Iterable[BlockCoverage | tuple[int, ...]] | None = None,
) -> Iterable[BlockStatistics]:
    """Yield block summaries, optionally restricted to a contiguous slice selection."""

    normalized_selection = _normalize_selection(selection, array.ndim)
    block_coverage = (
        written_block_coverage(array) if coverage is None else _coerce_coverage(array, coverage)
    )

    for block in block_coverage:
        region: list[slice] = []
        intersects = True
        for block_axis_slice, selector, extent in zip(
            block.slices, normalized_selection, array.shape, strict=True
        ):
            selected_slice = _axis_slice(selector, extent)
            intersection = _intersect_slices(block_axis_slice, selected_slice)
            if intersection is None:
                intersects = False
                break
            region.append(intersection)
        if not intersects:
            continue

        region_tuple = tuple(region)
        values = np.asarray(array[region_tuple])
        yield _summarize_values(values, block.coords, region_tuple)


def merge_block_statistics(blocks: Iterable[BlockStatistics]) -> SparseStatistics:
    """Merge disjoint per-block or per-slice summaries using exact integer counts."""

    block_tuple = tuple(blocks)
    count = sum(block.count for block in block_tuple)
    total = math.fsum(block.total for block in block_tuple)
    mean = total / count if count else math.nan
    return SparseStatistics(total=total, count=count, mean=mean, blocks=block_tuple)


def sparse_mean(
    array: Array,
    selection: Any = None,
    *,
    coverage: Iterable[BlockCoverage | tuple[int, ...]] | None = None,
) -> SparseStatistics:
    """Compute the mean over positions in persisted written blocks only.

    Parameters
    ----------
    array:
        A synchronous Zarr array.
    selection:
        Optional contiguous slice/int selection in array coordinates.  Only the
        intersections with persisted blocks are read and counted.
    coverage:
        Optional audited write coverage, as BlockCoverage records or chunk
        coordinates from a durable write manifest.  When omitted, coverage is
        discovered from keys present in the store listing.

    Returns
    -------
    SparseStatistics
        Merged total, count, mean, and the per-block summaries.
    """
    return merge_block_statistics(
        iter_written_block_statistics(array, selection, coverage=coverage)
    )


# A descriptive alias for callers that emphasize the storage-state semantics.
written_mean = sparse_mean
