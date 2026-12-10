"""Tests for physical-coordinate pyramid ROI reading."""

from __future__ import annotations

import random

import numpy as np
import pytest
from numpy.testing import assert_array_equal

import tifffile
from tifffile import (
    PhysicalBox,
    PhysicalROIReader,
    TiffFile,
    TiffPage,
    TiffWriter,
    read_physical_roi,
    read_physical_rois,
)

SIZES = (1300, 650, 325, 163)


def build_pyramid(
    path,
    *,
    calibrated: bool = True,
    dtype: type[np.generic] = np.uint32,
    tile: int = 128,
):
    """Build a deterministic 1300 pixel pyramid with three SubIFD levels."""
    rows, columns = np.indices((1300, 1300), dtype=np.uint32)
    if dtype == np.uint32:
        base = (rows * 1300 + columns).astype(np.uint32)
    else:
        base = ((rows + columns) % 256).astype(dtype)

    levels = [base]
    for size in SIZES[1:]:
        index = (np.arange(size, dtype=np.int64) * 1300 // size).astype(
            np.intp
        )
        levels.append(base[np.ix_(index, index)].copy())

    with TiffWriter(path) as writer:
        if calibrated:
            writer.write(
                levels[0],
                tile=(tile, tile),
                resolution=(10.0, 10.0),
                resolutionunit='micrometer',
                subifds=3,
            )
            for level, (array, size) in enumerate(
                zip(levels[1:], SIZES[1:], strict=True), start=1
            ):
                scale = 10.0 * size / 1300.0
                writer.write(
                    array,
                    tile=(tile, tile),
                    resolution=(scale, scale),
                    resolutionunit='micrometer',
                    subfiletype=1,
                )
        else:
            writer.write(
                levels[0],
                tile=(tile, tile),
                resolution=(1, 1),
                resolutionunit='NONE',
                subifds=3,
            )
            for array in levels[1:]:
                writer.write(
                    array,
                    tile=(tile, tile),
                    resolution=(1, 1),
                    resolutionunit='NONE',
                    subfiletype=1,
                )
    return levels


def box_from_pixels(coordinate, y0, x0, height, width):
    return PhysicalBox(
        x0 * coordinate.pixel_size_x,
        y0 * coordinate.pixel_size_y,
        (x0 + width) * coordinate.pixel_size_x,
        (y0 + height) * coordinate.pixel_size_y,
    )


def test_physical_roi_matches_each_pyramid_level(tmp_path):
    path = tmp_path / 'pyramid.tif'
    levels = build_pyramid(path)

    with TiffFile(path) as tif:
        reader = PhysicalROIReader(tif)
        coordinates = reader.coordinates()

        assert [coordinate.level for coordinate in coordinates] == [0, 1, 2, 3]
        assert all(
            coordinate.source.startswith('resolution')
            for coordinate in coordinates
        )

        cases = ((2, 3, 17, 19), (7, 11, 23, 29), (0, 0, 31, 37))
        for level, size in enumerate(SIZES):
            coordinate = coordinates[level]
            for y0, x0, height, width in cases:
                height = min(height, size - y0)
                width = min(width, size - x0)
                box = box_from_pixels(coordinate, y0, x0, height, width)
                result = reader.read(box, level=level)
                expected = levels[level][y0 : y0 + height, x0 : x0 + width]

                assert_array_equal(result.array, expected)
                assert result.pixel_slice == (
                    slice(y0, y0 + height),
                    slice(x0, x0 + width),
                )
                assert result.level == level
                assert result.level_number == level + 1
                assert result.series_index == 0
                assert result.returned_box == box
                assert result.reference_point == (box.left, box.top)
                assert result.pixel_center == pytest.approx(
                    (
                        box.left + coordinate.pixel_size_x / 2,
                        box.top + coordinate.pixel_size_y / 2,
                    )
                )
                assert result.segment_indices

        edge = reader.read(PhysicalBox(129.0, 129.0, 130.0, 130.0), level=3)
        assert edge.pixel_slice == (slice(161, 163), slice(161, 163))
        assert edge.array.shape == (2, 2)
        assert edge.returned_box is not None
        assert edge.returned_box.right == pytest.approx(130.0)
        assert edge.returned_box.bottom == pytest.approx(130.0)
        assert edge.coordinate.source == 'resolution-tags-consistent'
        assert 'common pyramid extent' in edge.coordinate.interpretation

        series_result = tif.series[0].read_physical_roi(
            box_from_pixels(coordinates[1], 4, 5, 8, 9),
            level=1,
        )
        assert_array_equal(series_result.array, levels[1][4:12, 5:14])

    path_result = read_physical_roi(
        path,
        box_from_pixels(coordinates[0], 10, 20, 6, 7),
        level=0,
    )
    assert_array_equal(path_result.array, levels[0][10:16, 20:27])


def test_missing_absolute_resolution_reports_used_interpretation(tmp_path):
    path = tmp_path / 'no-resolution.tif'
    levels = build_pyramid(path, calibrated=False, dtype=np.uint8, tile=32)

    with TiffFile(path) as tif:
        reader = PhysicalROIReader(tif)
        coordinates = reader.coordinates()

        assert coordinates[0].unit == 'base-pixel'
        assert coordinates[0].source == 'pyramid-default-base-pixel'
        assert coordinates[0].tags_present is True
        assert coordinates[0].unit_tag == 1
        assert 'No usable absolute Resolution data' in (
            coordinates[0].interpretation
        )

        base_result = reader.read((100, 200, 140, 260), level=0)
        assert base_result.pixel_slice == (slice(200, 260), slice(100, 140))
        assert_array_equal(base_result.array, levels[0][200:260, 100:140])

        level_result = reader.read((100, 200, 140, 260), level=1)
        assert level_result.pixel_slice == (slice(100, 130), slice(50, 70))
        assert_array_equal(level_result.array, levels[1][100:130, 50:70])

        calibrated = PhysicalROIReader(
            tif, unit='micrometer', resolution=(10.0, 10.0)
        )
        manual_result = calibrated.read(
            PhysicalBox(10.0, 20.0, 14.0, 26.0), level=1
        )
        assert manual_result.pixel_slice == (slice(100, 130), slice(50, 70))
        assert (
            manual_result.coordinate.source == 'explicit-base-pyramid-geometry'
        )
        assert_array_equal(manual_result.array, levels[1][100:130, 50:70])


def test_batch_200_random_rois_uses_quarter_layer_bytes(tmp_path, monkeypatch):
    path = tmp_path / 'batch-pyramid.tif'
    levels = build_pyramid(path, dtype=np.uint8, tile=32)

    with TiffFile(path) as tif:
        reader = PhysicalROIReader(tif)
        coordinates = reader.coordinates()

        rng = random.Random(20261211)
        requests = []
        for _ in range(200):
            level = rng.randrange(len(SIZES))
            size = SIZES[level]
            coordinate = coordinates[level]
            width = rng.randint(4, 12)
            height = rng.randint(4, 12)
            x0 = rng.randrange(0, size - width + 1)
            y0 = rng.randrange(0, size - height + 1)
            box = box_from_pixels(coordinate, y0, x0, height, width)
            requests.append((box, level))

        reader.read_batch(requests[::50])  # warm coordinate/codec paths

        def forbid_full_asarray(self, *args, **kwargs):
            raise AssertionError('physical ROI reader must not read a layer')

        monkeypatch.setattr(TiffPage, 'asarray', forbid_full_asarray)
        batch = reader.read_batch(requests)

        assert len(batch) == 200
        assert batch.segment_count > 0
        for result, (_, level) in zip(batch.results, requests, strict=True):
            y0, x0 = result.pixel_slice[0].start, result.pixel_slice[1].start
            y1, x1 = result.pixel_slice[0].stop, result.pixel_slice[1].stop
            assert_array_equal(result.array, levels[level][y0:y1, x0:x1])

        full_layer_bytes = sum(
            sum(level.keyframe.databytecounts)
            for level in tif.series[0].levels
        )
        assert batch.bytes_read <= full_layer_bytes // 4

    path_batch = read_physical_rois(path, requests[:10])
    assert len(path_batch) == 10
    assert all(result.array.size >= 0 for result in path_batch)


def test_public_api_exports_are_callable():
    assert callable(tifffile.read_physical_roi)
    assert callable(tifffile.read_physical_rois)
    assert tifffile.PhysicalROIReader is PhysicalROIReader
