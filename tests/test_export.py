from __future__ import annotations

import io
import struct
from typing import BinaryIO

import pytest

from dissect.fat.exceptions import NotHandedOverError
from dissect.fat.export import (
    ExportManifest,
    Fragment,
    Gap,
    export,
    read_range,
    reassemble,
)
from dissect.fat.fat import FATFS

SMALL_CONTENT = b"this is a small file"
FRAGMENTED_CONTENT = (bytes(range(256)) * 5)[:1200]


def make_fat12_image() -> io.BytesIO:
    """Build a minimal FAT12 image with two regular files.

    - small.txt: 20 bytes in the single cluster 3 (sector 4)
    - big.txt: 1200 bytes fragmented over clusters 2, 4 and 5 (sectors 3, 5 and 6)
    """
    sector_size = 512
    total_sectors = 7
    image = bytearray(total_sectors * sector_size)

    # Boot sector with BPB: 1 reserved sector, 1 FAT of 1 sector, 1 root dir sector, data from sector 3
    image[0:3] = b"\xeb\x3c\x90"
    image[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", image, 11, sector_size)  # BPB_BytsPerSec
    image[13] = 1  # BPB_SecPerClus
    struct.pack_into("<H", image, 14, 1)  # BPB_RsvdSecCnt
    image[16] = 1  # BPB_NumFATs
    struct.pack_into("<H", image, 17, 16)  # BPB_RootEntCnt
    struct.pack_into("<H", image, 19, total_sectors)  # BPB_TotSec16
    image[21] = 0xF8  # BPB_Media
    struct.pack_into("<H", image, 22, 1)  # BPB_FATSz16
    struct.pack_into("<H", image, 24, 1)  # BPB_SecPerTrk
    struct.pack_into("<H", image, 26, 1)  # BPB_NumHeads

    # FAT12 entries: cluster 2 -> 4 -> 5 -> EOC, cluster 3 -> EOC
    fat = 1 * sector_size
    image[fat + 0 : fat + 3] = b"\xf8\xff\xff"  # clusters 0 and 1 (reserved)
    image[fat + 3] = 0x04  # cluster 2 -> 4
    image[fat + 4] |= 0xF0  # cluster 3 -> EOC (high nibble)
    image[fat + 5] = 0xFF
    image[fat + 6] = 0x05  # cluster 4 -> 5
    image[fat + 7] |= 0xF0  # cluster 5 -> EOC (high nibble)
    image[fat + 8] = 0xFF

    # Root directory entries at sector 2
    root = 2 * sector_size
    image[root + 0 : root + 11] = b"SMALL   TXT"
    image[root + 11] = 0x20  # ATTR_ARCHIVE
    struct.pack_into("<H", image, root + 26, 3)  # DIR_FstClusLO
    struct.pack_into("<I", image, root + 28, len(SMALL_CONTENT))  # DIR_FileSize
    image[root + 32 : root + 43] = b"BIG     TXT"
    image[root + 43] = 0x20  # ATTR_ARCHIVE
    struct.pack_into("<H", image, root + 58, 2)  # DIR_FstClusLO
    struct.pack_into("<I", image, root + 60, len(FRAGMENTED_CONTENT))  # DIR_FileSize

    # File data: cluster 2 at sector 3, cluster 3 at sector 4, cluster 4 at sector 5, cluster 5 at sector 6
    for cluster, chunk in (
        (2, FRAGMENTED_CONTENT[0:512]),
        (3, SMALL_CONTENT),
        (4, FRAGMENTED_CONTENT[512:1024]),
        (5, FRAGMENTED_CONTENT[1024:1536]),
    ):
        offset = (cluster - 2 + 3) * sector_size
        image[offset : offset + len(chunk)] = chunk

    return io.BytesIO(bytes(image))


def is_lfs_pointer(fh: BinaryIO) -> bool:
    position = fh.tell()
    fh.seek(0)
    header = fh.read(64)
    fh.seek(position)
    return header.startswith(b"version https://git-lfs.github.com")


def test_export_full_approval() -> None:
    fs = FATFS(make_fat12_image())
    entry = fs.get("small.txt")

    manifest, blob = export(entry)

    assert manifest.name == "SMALL.TXT"
    assert manifest.size == entry.size == 20
    assert manifest.gaps == []
    # Cluster 3 lives at sector 4 in the source image
    assert manifest.entries == [Fragment(0, 4 * 512, 20)]

    # Conservation: fragments + gaps == file size
    assert manifest.fragment_size + sum(gap.length for gap in manifest.gaps) == manifest.size
    assert blob == SMALL_CONTENT
    assert reassemble(manifest, blob) == SMALL_CONTENT


def test_export_with_gaps() -> None:
    fs = FATFS(make_fat12_image())
    entry = fs.get("small.txt")
    content = entry.open().read()

    # Only logical ranges [0, 5) and [10, 18) are approved for handover
    manifest, blob = export(entry, approved=[(0, 5), (10, 8)])

    assert manifest.entries == [
        Fragment(0, 4 * 512, 5),
        Gap(5, 5),
        Fragment(10, 4 * 512 + 10, 8),
        Gap(18, 2),
    ]

    # Conservation: 5 + 5 + 8 + 2 == 20
    assert manifest.fragment_size + sum(gap.length for gap in manifest.gaps) == manifest.size
    assert len(blob) == manifest.fragment_size == 13
    assert blob == content[0:5] + content[10:18]

    # The receiver only has the fragment blob and the manifest (serialized)
    received = ExportManifest.loads(manifest.dumps())
    assert received == manifest

    # Approved ranges can be reassembled from logical positions
    assert read_range(received, blob, 0, 5) == content[0:5]
    assert read_range(received, blob, 12, 4) == content[12:16]
    assert read_range(received, blob, 10, 8) == content[10:18]

    # Ranges overlapping a gap were not handed over
    with pytest.raises(NotHandedOverError):
        read_range(received, blob, 4, 2)
    with pytest.raises(NotHandedOverError):
        read_range(received, blob, 18, 1)
    with pytest.raises(NotHandedOverError):
        read_range(received, blob, 0)

    # Full reassembly zero-fills the gaps
    expected = content[0:5] + b"\x00" * 5 + content[10:18] + b"\x00" * 2
    assert reassemble(received, blob) == expected


def test_export_fragmented_multicluster() -> None:
    fs = FATFS(make_fat12_image())

    entry = fs.get("big.txt")
    assert entry.size == 1200
    assert entry.dataruns() == [(0, 1), (2, 1), (3, 1)]
    assert entry.open().read() == FRAGMENTED_CONTENT

    # Only the middle cluster (logical range [512, 1024)) is approved
    manifest, blob = export(entry, approved=[(512, 512)])

    # Data area starts at sector 3; cluster 4 lives at sector 5
    assert manifest.entries == [
        Gap(0, 512),
        Fragment(512, 5 * 512, 512),
        Gap(1024, 176),
    ]

    # Conservation: 512 + 512 + 176 == 1200
    assert manifest.fragment_size + sum(gap.length for gap in manifest.gaps) == manifest.size
    assert blob == FRAGMENTED_CONTENT[512:1024]

    received = ExportManifest.loads(manifest.dumps())
    assert read_range(received, blob, 512, 512) == FRAGMENTED_CONTENT[512:1024]
    assert read_range(received, blob, 600, 100) == FRAGMENTED_CONTENT[600:700]
    with pytest.raises(NotHandedOverError):
        read_range(received, blob, 511, 2)

    expected = b"\x00" * 512 + FRAGMENTED_CONTENT[512:1024] + b"\x00" * 176
    assert reassemble(received, blob) == expected


def test_export_fragmented_full_run_mapping() -> None:
    fs = FATFS(make_fat12_image())
    entry = fs.get("big.txt")

    manifest, blob = export(entry)

    # Each fragmented run maps to its own source image fragment
    assert manifest.entries == [
        Fragment(0, 3 * 512, 512),
        Fragment(512, 5 * 512, 512),
        Fragment(1024, 6 * 512, 176),
    ]
    assert manifest.fragment_size == manifest.size
    assert blob == FRAGMENTED_CONTENT
    assert reassemble(manifest, blob) == FRAGMENTED_CONTENT


def test_export_on_shipped_image(fat12: BinaryIO, fat16: BinaryIO, fat32: BinaryIO) -> None:
    for fh in (fat12, fat16, fat32):
        if is_lfs_pointer(fh):
            pytest.skip("test data is a Git LFS pointer")
        fs = FATFS(fh)
        entry = fs.get("file1.txt")

        manifest, blob = export(entry)

        assert manifest.size == entry.size == 20
        assert manifest.gaps == []
        assert len(manifest.fragments) == 1
        assert manifest.fragments[0].image_offset == fs.first_data_sector * fs.sector_size
        assert manifest.fragment_size == manifest.size
        assert reassemble(manifest, blob) == entry.open().read()


def test_manifest_verify_conservation() -> None:
    manifest = ExportManifest("file.txt", 10, 512, [Fragment(0, 0, 4), Gap(4, 6)])
    manifest.verify()

    with pytest.raises(ValueError, match="not contiguous"):
        ExportManifest("file.txt", 10, 512, [Fragment(1, 0, 9)]).verify()

    with pytest.raises(ValueError, match="cover"):
        ExportManifest("file.txt", 10, 512, [Fragment(0, 0, 9)]).verify()

    with pytest.raises(ValueError, match="cover"):
        ExportManifest.loads('{"name": "f", "size": 10, "cluster_size": 512, "entries": []}')


def test_export_invalid_approved_range() -> None:
    fs = FATFS(make_fat12_image())
    entry = fs.get("small.txt")

    with pytest.raises(ValueError, match="Invalid approved range"):
        export(entry, approved=[(-1, 5)])

    # Ranges past the end of the file are clipped, nothing approved at all
    manifest, blob = export(entry, approved=[(1000, 5)])
    assert manifest.entries == [Gap(0, 20)]
    assert blob == b""
    assert reassemble(manifest, blob) == b"\x00" * 20
