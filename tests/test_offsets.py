from __future__ import annotations

import io

import pytest

from dissect.fat import FATFS, ExFAT
from tests.image_builder import build_exfat_volume, build_fat12_volume, embed_partition, file_data

PARTITION_OFFSET = 1024 * 1024
PARTITION_SECTOR = PARTITION_OFFSET // 512


def read_extents(image: bytes, extents: list[tuple[int, int]]) -> bytes:
    return b"".join(image[offset : offset + length] for offset, length in extents)


def test_fat12_offset_keeps_logical_and_physical_coordinates() -> None:
    data = file_data(1000)
    volume = build_fat12_volume(data)
    disk = embed_partition(volume, PARTITION_OFFSET)

    whole = FATFS(io.BytesIO(disk), offset=PARTITION_OFFSET)
    extracted = FATFS(io.BytesIO(volume), image_offset=PARTITION_OFFSET)

    assert whole.offset == PARTITION_OFFSET
    assert whole.image_offset == 0
    assert whole.partition_offset == PARTITION_OFFSET
    assert whole.sector_offset == PARTITION_SECTOR
    assert whole.partition_sector == PARTITION_SECTOR

    assert extracted.offset == 0
    assert extracted.image_offset == PARTITION_OFFSET
    assert extracted.partition_offset == PARTITION_OFFSET
    assert extracted.sector_offset == 0
    assert extracted.partition_sector == PARTITION_SECTOR

    whole_file = whole.get("REPORT.BIN")
    extracted_file = extracted.get("REPORT.BIN")
    assert whole_file is not None
    assert extracted_file is not None
    assert whole_file.open().read() == data
    assert extracted_file.open().read() == data
    assert whole_file.physical_extents() == extracted_file.physical_extents()

    extents = whole_file.physical_extents()
    assert read_extents(disk, extents) == data
    assert whole_file.physical_offset == extents[0][0] == whole.data_offset


def test_exfat_offset_keeps_logical_and_physical_coordinates() -> None:
    data = file_data(1000)
    volume = build_exfat_volume(data)
    disk = embed_partition(volume, PARTITION_OFFSET)

    whole = ExFAT(io.BytesIO(disk), offset=PARTITION_OFFSET)
    extracted = ExFAT(io.BytesIO(volume), image_offset=PARTITION_OFFSET)

    assert whole.offset == PARTITION_OFFSET
    assert whole.image_offset == 0
    assert whole.partition_offset == PARTITION_OFFSET
    assert whole.sector_offset == PARTITION_SECTOR
    assert whole.partition_sector == PARTITION_SECTOR

    assert extracted.offset == 0
    assert extracted.image_offset == PARTITION_OFFSET
    assert extracted.partition_offset == PARTITION_OFFSET
    assert extracted.sector_offset == 0
    assert extracted.partition_sector == PARTITION_SECTOR

    whole_file = whole.files["/"][1]["REPORT.BIN"][0]
    extracted_file = extracted.files["/"][1]["REPORT.BIN"][0]
    assert whole.file_physical_extents(whole_file) == extracted.file_physical_extents(extracted_file)

    extents = whole.file_physical_extents(whole_file)
    assert read_extents(disk, extents) == data
    assert whole.root_dir_offset == extracted.root_dir_offset
    assert whole.root_dir_sector == 2
    assert whole.partition_sector == PARTITION_SECTOR


def test_partition_sector_matches_partition_offset() -> None:
    data = file_data(1000)
    volume = build_fat12_volume(data)
    disk = embed_partition(volume, PARTITION_OFFSET)

    by_offset = FATFS(io.BytesIO(disk), partition_offset=PARTITION_OFFSET)
    by_sector = FATFS(io.BytesIO(disk), partition_sector=PARTITION_SECTOR)
    assert by_offset.offset == by_sector.offset == PARTITION_OFFSET
    assert by_offset.get("REPORT.BIN").open().read() == data
    assert by_sector.get("REPORT.BIN").open().read() == data


def test_inconsistent_partition_coordinates_are_rejected() -> None:
    volume = build_fat12_volume()
    with pytest.raises(ValueError, match="Inconsistent partition offset"):
        FATFS(io.BytesIO(volume), offset=1024, partition_offset=2048)

    with pytest.raises(ValueError, match="Inconsistent partition sector"):
        FATFS(io.BytesIO(volume), offset=1024, partition_sector=4)
