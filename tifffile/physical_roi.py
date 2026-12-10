"""Physical-coordinate ROI reads for TIFF pyramids.

This module maps boxes expressed in one device physical coordinate system to
integer pixel slices on every pyramid level.  It reads only the tiles or
strips intersected by a batch of ROIs and reports the coordinate mapping,
selected level, reference point, and number of encoded bytes read.

The default coordinate convention treats a box as cell boundaries in the
top-left-origin coordinate frame.  Pixel ``(column, row)`` occupies
``[x * pixel_width, (x + 1) * pixel_width)`` and
``[y * pixel_height, (y + 1) * pixel_height)``.  The first pixel center is
therefore half a pixel cell from the reported grid origin.
"""

from __future__ import annotations

import math
import os

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import numpy as np

from .tifffile import TiffFile, TiffFileError, TiffPage, TiffPageSeries

__all__ = [
    'GridCoordinate',
    'PhysicalBox',
    'PhysicalROIBatch',
    'PhysicalROIReader',
    'PhysicalROIRequest',
    'PhysicalROIResult',
    'PixelMapping',
    'read_physical_region',
    'read_physical_regions',
    'read_physical_roi',
    'read_physical_rois',
]

UNIT_ALIASES = {
    'm': 'meter',
    'meter': 'meter',
    'in': 'inch',
    'inch': 'inch',
    'cm': 'centimeter',
    'centimeter': 'centimeter',
    'mm': 'millimeter',
    'millimeter': 'millimeter',
    'um': 'micrometer',
    'µm': 'micrometer',
    'micrometer': 'micrometer',
}

_ABSOLUTE_UNIT_TAGS = {2, 3, 4, 5}


@dataclass(frozen=True, slots=True)
class PhysicalBox:
    """Axis-aligned physical rectangle ``(left, top, right, bottom)``."""

    left: float
    top: float
    right: float
    bottom: float

    def __post_init__(self) -> None:
        values = (
            self.left,
            self.top,
            self.right,
            self.bottom,
        )
        if not all(math.isfinite(float(value)) for value in values):
            msg = 'physical box coordinates must be finite'
            raise ValueError(msg)
        if self.right <= self.left or self.bottom <= self.top:
            msg = 'physical box must have positive width and height'
            raise ValueError(msg)

    @classmethod
    def parse(cls, box: Any) -> PhysicalBox:
        """Create a box from a :class:`PhysicalBox`, mapping, or sequence."""
        if isinstance(box, cls):
            return box
        if isinstance(box, Mapping):
            try:
                return cls(
                    float(box['left']),
                    float(box['top']),
                    float(box['right']),
                    float(box['bottom']),
                )
            except KeyError:
                return cls(
                    float(box['x0']),
                    float(box['y0']),
                    float(box['x1']),
                    float(box['y1']),
                )
        if isinstance(box, Sequence) and not isinstance(box, str | bytes):
            if len(box) != 4:
                msg = 'physical box must contain four coordinates'
                raise ValueError(msg)
            return cls(*(float(value) for value in box))
        msg = f'unsupported physical box: {box!r}'
        raise TypeError(msg)

    @property
    def width(self) -> float:
        """Physical width."""
        return self.right - self.left

    @property
    def height(self) -> float:
        """Physical height."""
        return self.bottom - self.top

    def as_tuple(self) -> tuple[float, float, float, float]:
        """Return ``(left, top, right, bottom)``."""
        return (self.left, self.top, self.right, self.bottom)


@dataclass(frozen=True, slots=True)
class PixelMapping:
    """Continuous and integer pixel mapping of one physical box."""

    pixel_box: tuple[float, float, float, float]
    slice_y: slice
    slice_x: slice
    intersects: bool


@dataclass(frozen=True, slots=True)
class GridCoordinate:
    """Physical-to-pixel coordinate system for one pyramid level."""

    level: int
    height: int
    width: int
    resolution_x: float
    resolution_y: float
    unit: str
    origin_x: float = 0.0
    origin_y: float = 0.0
    anchor: str = 'top-left-cell-corner'
    source: str = 'tags'
    unit_tag: int | None = None
    tags_present: bool = False
    raw_resolution: tuple[float, float] | None = None
    interpretation: str = ''

    @property
    def pixel_size_x(self) -> float:
        """Physical width of one pixel cell."""
        return 1.0 / self.resolution_x

    @property
    def pixel_size_y(self) -> float:
        """Physical height of one pixel cell."""
        return 1.0 / self.resolution_y

    def map_box(
        self,
        box: PhysicalBox,
        selection: Literal['cover', 'centers'] = 'cover',
    ) -> PixelMapping:
        """Map a physical box to continuous bounds and integer slices."""
        dx = self.pixel_size_x
        dy = self.pixel_size_y
        px0 = (box.left - self.origin_x) / dx
        px1 = (box.right - self.origin_x) / dx
        py0 = (box.top - self.origin_y) / dy
        py1 = (box.bottom - self.origin_y) / dy
        epsilon = 1e-9

        if selection == 'cover':
            x0 = math.floor(px0 + epsilon)
            x1 = math.ceil(px1 - epsilon)
            y0 = math.floor(py0 + epsilon)
            y1 = math.ceil(py1 - epsilon)
        elif selection == 'centers':
            # Select pixel centers contained by the physical boundaries.
            x0 = math.ceil(px0 - 0.5 - epsilon)
            x1 = math.ceil(px1 - 0.5 - epsilon)
            y0 = math.ceil(py0 - 0.5 - epsilon)
            y1 = math.ceil(py1 - 0.5 - epsilon)
        else:
            msg = f'unsupported pixel selection: {selection!r}'
            raise ValueError(msg)

        cx0 = max(0, min(self.width, x0))
        cx1 = max(0, min(self.width, x1))
        cy0 = max(0, min(self.height, y0))
        cy1 = max(0, min(self.height, y1))
        intersects = cx1 > cx0 and cy1 > cy0
        return PixelMapping(
            pixel_box=(px0, py0, px1, py1),
            slice_y=slice(cy0, cy1),
            slice_x=slice(cx0, cx1),
            intersects=intersects,
        )

    def physical_box(
        self,
        slice_y: slice,
        slice_x: slice,
    ) -> PhysicalBox:
        """Return the cell-boundary physical range of integer slices."""
        return PhysicalBox(
            self.origin_x + slice_x.start * self.pixel_size_x,
            self.origin_y + slice_y.start * self.pixel_size_y,
            self.origin_x + slice_x.stop * self.pixel_size_x,
            self.origin_y + slice_y.stop * self.pixel_size_y,
        )


@dataclass(frozen=True, slots=True)
class PhysicalROIRequest:
    """One physical ROI request on a named pyramid level."""

    box: PhysicalBox
    level: int = 0
    series: int = 0
    selection: Literal['cover', 'centers'] = 'cover'

    @classmethod
    def coerce(
        cls,
        request: PhysicalROIRequest | PhysicalBox | Sequence[Any],
        *,
        default_series: int = 0,
    ) -> PhysicalROIRequest:
        if isinstance(request, cls):
            return request
        if isinstance(request, PhysicalBox):
            return cls(request, series=default_series)
        if isinstance(request, Sequence) and not isinstance(
            request, str | bytes
        ):
            if len(request) == 2 and isinstance(request[1], int):
                return cls(
                    PhysicalBox.parse(request[0]),
                    level=int(request[1]),
                    series=default_series,
                )
            if len(request) == 4:
                return cls(
                    PhysicalBox.parse(request),
                    series=default_series,
                )
        msg = f'unsupported physical ROI request: {request!r}'
        raise TypeError(msg)


@dataclass(slots=True)
class PhysicalROIResult:
    """Decoded ROI and all coordinates needed to reproduce it."""

    array: np.ndarray[Any, Any]
    request: PhysicalROIRequest
    level: int
    level_number: int
    series_index: int
    coordinate: GridCoordinate
    pixel_slice: tuple[slice, slice]
    mapped_pixel_box: tuple[float, float, float, float]
    requested_box: PhysicalBox
    returned_box: PhysicalBox | None
    reference_point: tuple[float, float] | None
    pixel_center: tuple[float, float] | None
    bytes_read: int
    segment_count: int
    segment_indices: tuple[int, ...]
    page_index: int | None
    page_offset: int | None

    @property
    def shape(self) -> tuple[int, ...]:
        """Shape of the returned pixel array."""
        return tuple(self.array.shape)


@dataclass(slots=True)
class PhysicalROIBatch:
    """Results and shared read accounting for a mixed ROI batch."""

    results: list[PhysicalROIResult]
    bytes_read: int
    segment_count: int
    coordinates: list[GridCoordinate]

    def __iter__(self):
        return iter(self.results)

    def __len__(self) -> int:
        return len(self.results)

    def __getitem__(self, index: int) -> PhysicalROIResult:
        return self.results[index]

    def arrays(self) -> list[np.ndarray[Any, Any]]:
        """Return decoded ROI arrays in request order."""
        return [result.array for result in self.results]


@dataclass(slots=True)
class _Plan:
    request_index: int
    request: PhysicalROIRequest
    coordinate: GridCoordinate
    mapping: PixelMapping
    output: np.ndarray[Any, Any]
    py0: int
    py1: int
    px0: int
    px1: int
    segment_indices: list[int]


def _canonical_unit(unit: str) -> str:
    try:
        return UNIT_ALIASES[unit.lower()]
    except KeyError as exc:
        msg = f'unsupported physical unit: {unit!r}'
        raise ValueError(msg) from exc


def _normalize_resolution(
    resolution: float
    | tuple[float, float]
    | Mapping[int, tuple[float, float]]
    | None,
) -> tuple[float, float] | dict[int, tuple[float, float]] | None:
    if resolution is None:
        return None
    if isinstance(resolution, Mapping):
        return {
            int(level): (float(value[0]), float(value[1]))
            for level, value in resolution.items()
        }
    if isinstance(resolution, int | float):
        value = float(resolution)
        return (value, value)
    if isinstance(resolution, Sequence) and len(resolution) == 2:
        return (float(resolution[0]), float(resolution[1]))
    msg = 'resolution must be a scalar, XY pair, or level mapping'
    raise ValueError(msg)


def _positive_pair(
    value: tuple[float, float] | None,
) -> tuple[float, float] | None:
    if value is None:
        return None
    if not all(math.isfinite(item) and item > 0 for item in value):
        return None
    return value


def _close_pair(
    actual: tuple[float, float],
    expected: tuple[float, float],
) -> bool:
    tolerance = 1e-5
    return all(
        abs(a - b) <= tolerance * max(1.0, abs(a), abs(b))
        for a, b in zip(actual, expected, strict=True)
    )


def _geometry_resolution(
    anchor: tuple[float, float],
    base_shape: tuple[int, int],
    level_shape: tuple[int, int],
) -> tuple[float, float]:
    base_height, base_width = base_shape
    height, width = level_shape
    return (
        anchor[0] * width / base_width,
        anchor[1] * height / base_height,
    )


def _segment_indices(
    page: TiffPage,
    py0: int,
    py1: int,
    px0: int,
    px1: int,
) -> list[int]:
    if py1 <= py0 or px1 <= px0:
        return []
    sample_count = page.samplesperpixel
    separate_samples = page.planarconfig == 2 and sample_count > 1

    if page.is_tiled:
        tile_height = page.tilelength
        tile_width = page.tilewidth
        grid_height = math.ceil(page.imagelength / tile_height)
        grid_width = math.ceil(page.imagewidth / tile_width)
        row0 = py0 // tile_height
        row1 = math.ceil(py1 / tile_height)
        col0 = px0 // tile_width
        col1 = math.ceil(px1 / tile_width)
        spatial = [
            row * grid_width + col
            for row in range(row0, min(grid_height, row1))
            for col in range(col0, min(grid_width, col1))
        ]
        if separate_samples:
            return [
                sample * grid_height * grid_width + index
                for sample in range(sample_count)
                for index in spatial
            ]
        return spatial

    strip_height = page.rowsperstrip
    strip_count = math.ceil(page.imagelength / strip_height)
    row0 = py0 // strip_height
    row1 = math.ceil(py1 / strip_height)
    rows = list(range(row0, min(strip_count, row1)))
    if separate_samples:
        return [
            sample * strip_count + row
            for sample in range(sample_count)
            for row in rows
        ]
    return rows


def _paste_segment(
    plan: _Plan,
    page: TiffPage,
    segment: np.ndarray[Any, Any],
    position: tuple[int, int, int, int, int],
) -> None:
    sample_index, depth_index, tile_y, tile_x, _ = position
    if depth_index != 0 or segment.ndim != 4:
        msg = 'only two-dimensional spatial pages are supported'
        raise NotImplementedError(msg)

    segment_height = segment.shape[1]
    segment_width = segment.shape[2]
    tile_bottom = min(page.imagelength, tile_y + segment_height)
    tile_right = min(page.imagewidth, tile_x + segment_width)

    overlap_y0 = max(plan.py0, tile_y)
    overlap_y1 = min(plan.py1, tile_bottom)
    overlap_x0 = max(plan.px0, tile_x)
    overlap_x1 = min(plan.px1, tile_right)
    if overlap_y1 <= overlap_y0 or overlap_x1 <= overlap_x0:
        return

    out_y0 = overlap_y0 - plan.py0
    out_y1 = overlap_y1 - plan.py0
    out_x0 = overlap_x0 - plan.px0
    out_x1 = overlap_x1 - plan.px0
    tile_y0 = overlap_y0 - tile_y
    tile_y1 = overlap_y1 - tile_y
    tile_x0 = overlap_x0 - tile_x
    tile_x1 = overlap_x1 - tile_x

    if page.axes == 'YX':
        plan.output[out_y0:out_y1, out_x0:out_x1] = segment[
            0,
            tile_y0:tile_y1,
            tile_x0:tile_x1,
            0,
        ]
    elif page.axes == 'YXS':
        plan.output[out_y0:out_y1, out_x0:out_x1, :] = segment[
            0,
            tile_y0:tile_y1,
            tile_x0:tile_x1,
            :,
        ]
    elif page.axes == 'SYX':
        plan.output[
            sample_index,
            out_y0:out_y1,
            out_x0:out_x1,
        ] = segment[0, tile_y0:tile_y1, tile_x0:tile_x1, 0]
    else:
        msg = f'unsupported spatial axes {page.axes!r}'
        raise NotImplementedError(msg)


class PhysicalROIReader:
    """Read physical-coordinate ROIs from an open TIFF or pyramid series."""

    def __init__(
        self,
        source: TiffFile | TiffPageSeries | TiffPage | str | os.PathLike[str],
        *,
        unit: str = 'micrometer',
        resolution: float
        | tuple[float, float]
        | Mapping[int, tuple[float, float]]
        | None = None,
        origin: tuple[float, float] = (0.0, 0.0),
        coordinate_mode: Literal['auto', 'tags', 'pyramid'] = 'auto',
    ) -> None:
        self._owns_file = False
        self._series_override: TiffPageSeries | None = None
        self._page_override: TiffPage | None = None

        if isinstance(source, str | os.PathLike):
            self.tif = TiffFile(os.fspath(source))
            self._owns_file = True
        elif isinstance(source, TiffFile):
            self.tif = source
        elif isinstance(source, TiffPageSeries):
            self._series_override = source
            self.tif = source.parent or source.keyframe.parent
        elif isinstance(source, TiffPage):
            self._page_override = source
            self.tif = source.parent
        else:
            msg = (
                'source must be a TiffFile, TiffPageSeries, TiffPage, or path'
            )
            raise TypeError(msg)

        self.unit = _canonical_unit(unit)
        self.origin = (float(origin[0]), float(origin[1]))
        self.coordinate_mode = coordinate_mode
        self.resolution = _normalize_resolution(resolution)
        self._coordinates: dict[int, list[GridCoordinate]] = {}

    def close(self) -> None:
        """Close the TIFF file if this reader opened it."""
        if not self._owns_file:
            return
        filehandle = getattr(self.tif, 'filehandle', None)
        if filehandle is None or not filehandle.closed:
            self.tif.close()

    def __enter__(self) -> PhysicalROIReader:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def _series(self, series_index: int) -> TiffPageSeries:
        if self._series_override is not None:
            return self._series_override
        return self.tif.series[series_index]

    def _tag_info(self, page: TiffPage) -> dict[str, Any]:
        tags = page.tags
        tags_present = 282 in tags and 283 in tags
        unit_tag = tags.valueof(296, default=None)
        raw_resolution: tuple[float, float] | None = None
        tag_resolution: tuple[float, float] | None = None

        if tags_present:
            try:
                x_value = tags.valueof(282)
                y_value = tags.valueof(283)
                raw_resolution = (
                    float(x_value[0]) / float(x_value[1]),
                    float(y_value[0]) / float(y_value[1]),
                )
            except (TypeError, ValueError, ZeroDivisionError, IndexError):
                raw_resolution = page.get_resolution()

            if unit_tag in _ABSOLUTE_UNIT_TAGS or unit_tag is None:
                try:
                    tag_resolution = _positive_pair(
                        page.get_resolution(unit=self.unit)
                    )
                except (ValueError, TypeError):
                    tag_resolution = None

        return {
            'tags_present': tags_present,
            'unit_tag': int(unit_tag) if unit_tag is not None else None,
            'raw_resolution': raw_resolution,
            'tag_resolution': tag_resolution,
        }

    def coordinates(self, series_index: int = 0) -> list[GridCoordinate]:
        """Return the reproducible coordinate systems for all levels."""
        if series_index in self._coordinates:
            return self._coordinates[series_index]

        if self._page_override is not None:
            page = self._page_override
            info = self._tag_info(page)
            coordinate = self._coordinate_for_page(
                level=0,
                page=page,
                base_shape=(page.imagelength, page.imagewidth),
                base_anchor=None,
                base_unit=self.unit,
                info=info,
                explicit=None,
                scalar_anchor=None,
                all_infos=[info],
                base_info=info,
            )
            self._coordinates[series_index] = [coordinate]
            return [coordinate]

        series = self._series(series_index)
        level_series = list(series.levels)
        pages = [level.keyframe for level in level_series]
        shapes = [(page.imagelength, page.imagewidth) for page in pages]
        infos = [self._tag_info(page) for page in pages]
        base_shape = shapes[0]
        base_info = infos[0]

        explicit = (
            self.resolution if isinstance(self.resolution, Mapping) else None
        )
        scalar_anchor = (
            self.resolution if isinstance(self.resolution, tuple) else None
        )

        if explicit is not None and 0 in explicit:
            base_anchor = explicit[0]
            base_unit = self.unit
        elif scalar_anchor is not None:
            base_anchor = scalar_anchor
            base_unit = self.unit
        elif base_info['tag_resolution'] is not None:
            base_anchor = base_info['tag_resolution']
            base_unit = self.unit
        else:
            base_anchor = (1.0, 1.0)
            base_unit = 'base-pixel'

        coordinates: list[GridCoordinate] = []
        for level, (page, shape, info) in enumerate(
            zip(pages, shapes, infos, strict=True)
        ):
            coordinate = self._coordinate_for_page(
                level=level,
                page=page,
                base_shape=base_shape,
                base_anchor=base_anchor,
                base_unit=base_unit,
                info=info,
                explicit=explicit.get(level) if explicit else None,
                scalar_anchor=scalar_anchor,
                all_infos=infos,
                base_info=base_info,
                shape=shape,
            )
            coordinates.append(coordinate)

        self._coordinates[series_index] = coordinates
        return coordinates

    def _coordinate_for_page(
        self,
        *,
        level: int,
        page: TiffPage,
        base_shape: tuple[int, int],
        base_anchor: tuple[float, float] | None,
        base_unit: str,
        info: dict[str, Any],
        explicit: tuple[float, float] | None,
        scalar_anchor: tuple[float, float] | None,
        all_infos: list[dict[str, Any]],
        base_info: dict[str, Any],
        shape: tuple[int, int] | None = None,
    ) -> GridCoordinate:
        height, width = shape or (page.imagelength, page.imagewidth)
        raw = info['raw_resolution']
        tag_res = info['tag_resolution']
        source = 'tags'
        unit = base_unit
        interpretation = ''

        if explicit is not None:
            resolution = explicit
            source = 'explicit-calibration'
            interpretation = (
                'Caller-supplied resolution is used for this level; '
                'coordinates are in the requested physical unit.'
            )
        elif scalar_anchor is not None and level > 0:
            resolution = _geometry_resolution(
                scalar_anchor, base_shape, (height, width)
            )
            source = 'explicit-base-pyramid-geometry'
            interpretation = (
                'Caller-supplied base resolution anchors the common '
                'physical extent; this level scale follows its stored '
                'dimensions, including odd and edge partial cells.'
            )
        elif self.coordinate_mode == 'tags':
            resolution = tag_res or raw or (1.0, 1.0)
            source = 'resolution-tags'
            interpretation = (
                'Coordinate mode tags uses the TIFF Resolution tags and '
                'tifffile default of 1 for missing values.'
            )
        elif self.coordinate_mode == 'pyramid':
            anchor = base_anchor or (1.0, 1.0)
            resolution = _geometry_resolution(
                anchor, base_shape, (height, width)
            )
            source = 'pyramid-dimension-geometry'
            interpretation = (
                'Level dimensions are scaled to the anchored common physical '
                'extent; no per-level Resolution tag override is used.'
            )
        else:
            geometry = _geometry_resolution(
                base_anchor or (1.0, 1.0),
                base_shape,
                (height, width),
            )
            consistent = tag_res is not None and _close_pair(tag_res, geometry)
            if level == 0 and tag_res is not None and base_info is info:
                resolution = tag_res
                source = 'resolution-tags'
                interpretation = (
                    'Base Resolution tags are present and converted to '
                    f'{self.unit}; pixel cell size is the inverse resolution.'
                )
            elif consistent:
                resolution = tag_res
                source = 'resolution-tags-consistent'
                interpretation = (
                    'Resolution tags agree with the common pyramid extent '
                    'defined by the level dimensions.'
                )
            else:
                resolution = geometry
                if base_info['tag_resolution'] is not None:
                    source = 'tag-anchored-pyramid-geometry'
                    interpretation = (
                        'This level lacks usable or consistent absolute '
                        'Resolution tags; its scale is derived from level '
                        'dimensions and the calibrated base extent.'
                    )
                else:
                    source = 'pyramid-default-base-pixel'
                    unit = 'base-pixel'
                    interpretation = (
                        'No usable absolute Resolution data was found. '
                        'Coordinates are expressed in base-pixel units; '
                        'higher levels are scaled by their stored dimensions '
                        'so the pyramid shares one coordinate frame.'
                    )

        return GridCoordinate(
            level=level,
            height=height,
            width=width,
            resolution_x=float(resolution[0]),
            resolution_y=float(resolution[1]),
            unit=unit,
            origin_x=self.origin[0],
            origin_y=self.origin[1],
            source=source,
            unit_tag=info['unit_tag'],
            tags_present=info['tags_present'],
            raw_resolution=raw,
            interpretation=interpretation,
        )

    def read(
        self,
        box: PhysicalBox | Sequence[float] | Mapping[str, float],
        /,
        *,
        level: int = 0,
        series: int = 0,
        selection: Literal['cover', 'centers'] = 'cover',
    ) -> PhysicalROIResult:
        """Read one physical ROI from the specified pyramid level."""
        request = PhysicalROIRequest(
            PhysicalBox.parse(box),
            level=int(level),
            series=int(series),
            selection=selection,
        )
        batch = self.read_batch([request])
        return batch.results[0]

    def read_batch(
        self,
        requests: Sequence[PhysicalROIRequest | PhysicalBox | Sequence[Any]],
    ) -> PhysicalROIBatch:
        """Read a mixed batch and share each intersecting segment once."""
        coerced = [PhysicalROIRequest.coerce(request) for request in requests]
        if not coerced:
            return PhysicalROIBatch([], 0, 0, [])

        for request in coerced:
            self.coordinates(request.series)

        groups: dict[tuple[int, int], list[int]] = {}
        for index, request in enumerate(coerced):
            groups.setdefault((request.series, request.level), []).append(
                index
            )

        results: list[PhysicalROIResult | None] = [None] * len(coerced)
        total_bytes = 0
        total_segments = 0
        used_coordinates: list[GridCoordinate] = []

        for (series_index, level), request_indices in groups.items():
            if self._page_override is not None and level != 0:
                msg = 'a single TiffPage has only level 0'
                raise ValueError(msg)

            coordinate = self.coordinates(series_index)[level]
            used_coordinates.append(coordinate)
            if self._page_override is not None:
                page = self._page_override
            else:
                series = self._series(series_index)
                page = series.levels[level].keyframe

            if page.dtype is None:
                msg = f'unsupported TIFF data type for {page!r}'
                raise TiffFileError(msg)

            plans: list[_Plan] = []
            for request_index in request_indices:
                request = coerced[request_index]
                mapping = coordinate.map_box(request.box, request.selection)
                rh = mapping.slice_y.stop - mapping.slice_y.start
                rw = mapping.slice_x.stop - mapping.slice_x.start
                output_shape = list(page.shape)
                axes = page.axes
                if 'Y' not in axes or 'X' not in axes or 'Z' in axes:
                    msg = f'unsupported spatial axes {axes!r}'
                    raise NotImplementedError(msg)
                output_shape[axes.index('Y')] = rh
                output_shape[axes.index('X')] = rw
                output = np.zeros(tuple(output_shape), dtype=page.dtype)

                segment_indices = _segment_indices(
                    page,
                    mapping.slice_y.start,
                    mapping.slice_y.stop,
                    mapping.slice_x.start,
                    mapping.slice_x.stop,
                )
                plan = _Plan(
                    request_index=request_index,
                    request=request,
                    coordinate=coordinate,
                    mapping=mapping,
                    output=output,
                    py0=mapping.slice_y.start,
                    py1=mapping.slice_y.stop,
                    px0=mapping.slice_x.start,
                    px1=mapping.slice_x.stop,
                    segment_indices=segment_indices,
                )
                plans.append(plan)

            needed: dict[int, list[int]] = {}
            for plan_position, plan in enumerate(plans):
                for segment_index in plan.segment_indices:
                    needed.setdefault(segment_index, []).append(plan_position)

            selected_indices = sorted(needed)
            group_bytes = sum(
                int(page.databytecounts[index]) for index in selected_indices
            )
            total_bytes += group_bytes
            total_segments += len(selected_indices)

            if selected_indices:
                file_handle = page.parent.filehandle
                if file_handle.closed:
                    file_handle.open()
                page.init_decode()
                selected_offsets = [
                    page.dataoffsets[index] for index in selected_indices
                ]
                selected_bytecounts = [
                    page.databytecounts[index] for index in selected_indices
                ]
                decode_kwargs: dict[str, Any] = {}
                if page.compression in {6, 7, 34892, 33007}:
                    decode_kwargs['jpegtables'] = page.jpegtables
                    decode_kwargs['jpegheader'] = page.jpegheader

                segment_stream = file_handle.read_segments(
                    selected_offsets,
                    selected_bytecounts,
                    indices=selected_indices,
                    length=len(selected_indices),
                    sort=True,
                    lock=file_handle.lock,
                    flat=True,
                )
                for data, segment_index in segment_stream:
                    decoded = page.decode(
                        data,
                        segment_index,
                        _fullsize=False,
                        **decode_kwargs,
                    )
                    segment, position, _shape = decoded
                    if segment is None:
                        continue
                    for plan_position in needed.get(segment_index, ()):
                        _paste_segment(
                            plans[plan_position], page, segment, position
                        )

            for plan in plans:
                mapping = plan.mapping
                returned_box: PhysicalBox | None = None
                reference_point: tuple[float, float] | None = None
                pixel_center: tuple[float, float] | None = None
                if mapping.intersects:
                    returned_box = coordinate.physical_box(
                        mapping.slice_y,
                        mapping.slice_x,
                    )
                    reference_point = (returned_box.left, returned_box.top)
                    pixel_center = (
                        returned_box.left + coordinate.pixel_size_x / 2,
                        returned_box.top + coordinate.pixel_size_y / 2,
                    )
                result_bytes = sum(
                    int(page.databytecounts[index])
                    for index in plan.segment_indices
                )
                results[plan.request_index] = PhysicalROIResult(
                    array=plan.output,
                    request=plan.request,
                    level=plan.request.level,
                    level_number=plan.request.level + 1,
                    series_index=plan.request.series,
                    coordinate=coordinate,
                    pixel_slice=(mapping.slice_y, mapping.slice_x),
                    mapped_pixel_box=mapping.pixel_box,
                    requested_box=plan.request.box,
                    returned_box=returned_box,
                    reference_point=reference_point,
                    pixel_center=pixel_center,
                    bytes_read=result_bytes,
                    segment_count=len(plan.segment_indices),
                    segment_indices=tuple(plan.segment_indices),
                    page_index=page.index,
                    page_offset=page.offset,
                )

        return PhysicalROIBatch(
            results=[result for result in results if result is not None],
            bytes_read=total_bytes,
            segment_count=total_segments,
            coordinates=used_coordinates,
        )


# Backward-friendly descriptive alias.
PhysicalPyramid = PhysicalROIReader


def read_physical_roi(
    source: TiffFile | TiffPageSeries | TiffPage | str | os.PathLike[str],
    box: PhysicalBox | Sequence[float] | Mapping[str, float],
    /,
    *,
    level: int = 0,
    series: int = 0,
    selection: Literal['cover', 'centers'] = 'cover',
    **kwargs: Any,
) -> PhysicalROIResult:
    """Read one physical ROI using a new :class:`PhysicalROIReader`."""
    with PhysicalROIReader(source, **kwargs) as reader:
        return reader.read(
            box,
            level=level,
            series=series,
            selection=selection,
        )


def read_physical_rois(
    source: TiffFile | TiffPageSeries | TiffPage | str | os.PathLike[str],
    requests: Sequence[PhysicalROIRequest | PhysicalBox | Sequence[Any]],
    /,
    **kwargs: Any,
) -> PhysicalROIBatch:
    """Read a batch of physical ROIs using a new :class:`PhysicalROIReader`."""
    with PhysicalROIReader(source, **kwargs) as reader:
        return reader.read_batch(requests)


read_physical_region = read_physical_roi
read_physical_regions = read_physical_rois
