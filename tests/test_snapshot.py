from __future__ import annotations

import struct
from io import BytesIO

import pytest

from dissect.fat.exceptions import MissingSectorError
from dissect.fat.snapshot import Snapshot, SnapshotStream, VisibilityComparison

SECTOR_SIZE = 512
TOTAL_SECTORS = 64
RESERVED_SECTORS = 1
FAT_SECTORS = 1
ROOT_ENTRIES = 16

BOOT_SECTOR = 0
FAT_SECTOR = 1
ROOT_DIR_SECTOR = RESERVED_SECTORS + FAT_SECTORS
FIRST_DATA_SECTOR = ROOT_DIR_SECTOR + 1

FILE_A_CLUSTER = 2
FILE_B_CLUSTER = 3
FILE_A_SECTOR = FIRST_DATA_SECTOR + (FILE_A_CLUSTER - 2)
FILE_B_SECTOR = FIRST_DATA_SECTOR + (FILE_B_CLUSTER - 2)

FILE_A_DATA = b"file a content, written before its dirent"
FILE_B_DATA = b"file b content, written after its dirent"


def set_fat12(image: bytearray, cluster: int, value: int) -> None:
    offset = RESERVED_SECTORS * SECTOR_SIZE + cluster + cluster // 2
    if cluster % 2 == 0:
        image[offset] = value & 0xFF
        image[offset + 1] = (image[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        image[offset] = (image[offset] & 0x0F) | ((value << 4) & 0xF0)
        image[offset + 1] = (value >> 4) & 0xFF


def make_dirent(name: bytes, cluster: int, size: int) -> bytes:
    entry = bytearray(32)
    entry[0:11] = name
    entry[11] = 0x20  # archive
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def make_image() -> bytearray:
    """A minimal FAT12 volume with two adjacent files in the root directory."""
    image = bytearray(SECTOR_SIZE * TOTAL_SECTORS)

    image[0:3] = b"\xeb\x3c\x90"
    image[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", image, 11, SECTOR_SIZE)
    image[13] = 1  # sectors per cluster
    struct.pack_into("<H", image, 14, RESERVED_SECTORS)
    image[16] = 1  # number of FATs
    struct.pack_into("<H", image, 17, ROOT_ENTRIES)
    struct.pack_into("<H", image, 19, TOTAL_SECTORS)
    image[21] = 0xF8  # media descriptor
    struct.pack_into("<H", image, 22, FAT_SECTORS)

    fat_offset = RESERVED_SECTORS * SECTOR_SIZE
    image[fat_offset : fat_offset + 3] = b"\xf8\xff\xff"  # FAT[0] = media, FAT[1] = EOC
    set_fat12(image, FILE_A_CLUSTER, 0xFFF)
    set_fat12(image, FILE_B_CLUSTER, 0xFFF)

    root_offset = ROOT_DIR_SECTOR * SECTOR_SIZE
    image[root_offset : root_offset + 32] = make_dirent(b"FILEA   TXT", FILE_A_CLUSTER, len(FILE_A_DATA))
    image[root_offset + 32 : root_offset + 64] = make_dirent(b"FILEB   TXT", FILE_B_CLUSTER, len(FILE_B_DATA))

    image[FILE_A_SECTOR * SECTOR_SIZE : FILE_A_SECTOR * SECTOR_SIZE + len(FILE_A_DATA)] = FILE_A_DATA
    image[FILE_B_SECTOR * SECTOR_SIZE : FILE_B_SECTOR * SECTOR_SIZE + len(FILE_B_DATA)] = FILE_B_DATA

    return image


def make_snapshot_pair() -> tuple[Snapshot, Snapshot]:
    """Two snapshots of a card that lost power mid-backup.

    t1: FILEA's data clusters are already written but its directory entry is
        not (marked deleted); the adjacent FILEB shows the reverse order: its
        directory entry exists but its data sector is still missing.
    t2: the finished backup, everything present.
    """
    image_t1 = make_image()
    image_t1[ROOT_DIR_SECTOR * SECTOR_SIZE] = 0xE5  # FILEA dirent not visible yet

    image_t2 = make_image()

    snapshot_t1 = Snapshot("t1", BytesIO(bytes(image_t1)), missing_sectors={FILE_B_SECTOR})
    snapshot_t2 = Snapshot("t2", BytesIO(bytes(image_t2)))
    return snapshot_t1, snapshot_t2


def test_snapshot_stream_missing_sector() -> None:
    image = bytes(make_image())
    stream = SnapshotStream(BytesIO(image), missing_sectors={FILE_A_SECTOR})

    stream.seek(FILE_A_SECTOR * SECTOR_SIZE)
    with pytest.raises(MissingSectorError):
        stream.read(SECTOR_SIZE)

    stream.seek(FILE_B_SECTOR * SECTOR_SIZE)
    assert stream.read(len(FILE_B_DATA)) == FILE_B_DATA


def test_visibility_comparison() -> None:
    snapshot_t1, snapshot_t2 = make_snapshot_pair()
    comparison = VisibilityComparison([snapshot_t1, snapshot_t2])

    # Sanity: the finished backup lists and reads both files.
    assert snapshot_t2.fs.get("FILEA.TXT").open().read() == FILE_A_DATA
    assert snapshot_t2.fs.get("FILEB.TXT").open().read() == FILE_B_DATA

    # FILEA: data clusters appeared before the directory entry.
    row_a = comparison.get("FILEA.TXT")
    assert row_a.data_first_seen == "t1"
    assert row_a.dirent_first_seen == "t2"
    assert row_a.reachable_first_seen == "t2"
    assert row_a.browsable_at("t1") is False
    assert row_a.browsable_at("t2") is True

    # FILEB: the adjacent file with the reverse order of changes.
    row_b = comparison.get("FILEB.TXT")
    assert row_b.dirent_first_seen == "t1"
    assert row_b.reachable_first_seen == "t1"
    assert row_b.data_first_seen == "t2"
    # The sector missing in t1 is not filled in from t2: FILEB was not
    # browsable at t1 even though t2 has the data.
    assert row_b.snapshots[0].data_present is False
    assert row_b.browsable_at("t1") is False
    assert row_b.browsable_at("t2") is True


def test_missing_fat_sector_gives_no_conclusion() -> None:
    image = bytes(make_image())
    snapshot_t0 = Snapshot("t0", BytesIO(image), missing_sectors={FAT_SECTOR})
    snapshot_t1 = Snapshot("t1", BytesIO(image))

    comparison = VisibilityComparison([snapshot_t0, snapshot_t1])

    for path in ("FILEA.TXT", "FILEB.TXT"):
        row = comparison.get(path)
        # The directory entries are visible, but the cluster chain cannot be
        # resolved, so the evidence is insufficient for a browsable verdict.
        assert row.snapshots[0].dirent_present is True
        assert row.snapshots[0].data_present is None
        assert row.snapshots[0].browsable is None
        assert row.browsable_at("t1") is True


def test_missing_root_dir_sector_gives_no_conclusion() -> None:
    image = bytes(make_image())
    snapshot_t0 = Snapshot("t0", BytesIO(image), missing_sectors={ROOT_DIR_SECTOR})
    snapshot_t1 = Snapshot("t1", BytesIO(image))

    comparison = VisibilityComparison([snapshot_t0, snapshot_t1])

    row = comparison.get("FILEA.TXT")
    # The directory sector is missing, so absence of the entry cannot be
    # confirmed; the data clusters themselves are present.
    assert row.snapshots[0].dirent_present is None
    assert row.snapshots[0].reachable is None
    assert row.snapshots[0].data_present is True
    assert row.snapshots[0].browsable is None
    assert row.dirent_first_seen == "t1"
    assert row.data_first_seen == "t0"


def test_unparseable_snapshot() -> None:
    image = bytes(make_image())
    snapshot_t0 = Snapshot("t0", BytesIO(image), missing_sectors={BOOT_SECTOR})
    snapshot_t1 = Snapshot("t1", BytesIO(image))

    comparison = VisibilityComparison([snapshot_t0, snapshot_t1])

    row = comparison.get("FILEA.TXT")
    assert row.snapshots[0].dirent_present is None
    assert row.snapshots[0].reachable is None
    assert row.snapshots[0].data_present is None
    assert row.snapshots[0].browsable is None
    assert row.dirent_first_seen == "t1"
    assert row.data_first_seen == "t1"


def test_render() -> None:
    snapshot_t1, snapshot_t2 = make_snapshot_pair()
    comparison = VisibilityComparison([snapshot_t1, snapshot_t2])

    table = comparison.render()
    lines = table.splitlines()

    assert lines[0].split()[:4] == ["path", "dirent@", "data@", "reach@"]
    row_a = next(line for line in lines if line.startswith("FILEA.TXT"))
    assert row_a.split() == ["FILEA.TXT", "t2", "t1", "t2", "no", "browsable"]
    row_b = next(line for line in lines if line.startswith("FILEB.TXT"))
    assert row_b.split() == ["FILEB.TXT", "t1", "t2", "t1", "no", "browsable"]
