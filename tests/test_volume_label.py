from __future__ import annotations

import io
import struct

from dissect.fat import fat


SECTOR_SIZE = 512
TOTAL_SECTORS = 16


def _name(value: str) -> bytes:
    return value.encode("ascii").ljust(11, b" ")[:11]


def _entry(value: str, attributes: int) -> bytes:
    entry = bytearray(32)
    entry[:11] = _name(value)
    entry[11] = attributes
    return bytes(entry)


def _make_fat12(boot_label: str, root_entries: list[tuple[str, int]], hidden_sectors: int = 0) -> bytes:
    image = bytearray(SECTOR_SIZE * TOTAL_SECTORS)

    image[0:3] = b"\xeb\x3c\x90"
    image[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", image, 11, SECTOR_SIZE)
    image[13] = 1
    struct.pack_into("<H", image, 14, 1)
    image[16] = 1
    struct.pack_into("<H", image, 17, 16)
    struct.pack_into("<H", image, 19, TOTAL_SECTORS)
    image[21] = 0xF8
    struct.pack_into("<H", image, 22, 1)
    struct.pack_into("<H", image, 24, 1)
    struct.pack_into("<H", image, 26, 1)
    struct.pack_into("<I", image, 28, hidden_sectors)
    struct.pack_into("<I", image, 32, 0)

    image[36] = 0x80
    image[38] = 0x29
    struct.pack_into("<I", image, 39, 0x12345678)
    image[43:54] = _name(boot_label)
    image[54:62] = b"FAT12   "

    root_offset = 2 * SECTOR_SIZE
    for index, (name, attributes) in enumerate(root_entries):
        image[root_offset + index * 32 : root_offset + (index + 1) * 32] = _entry(name, attributes)
    image[root_offset + len(root_entries) * 32] = 0

    return bytes(image)


def test_consistent_volume_labels_record_both_sources() -> None:
    fs = fat.FATFS(io.BytesIO(_make_fat12("SAME", [("SAME", 0x08)])))

    assert fs.boot_volume_label == "SAME"
    assert fs.root_volume_label == "SAME"
    assert fs.volume_label == "SAME"
    assert fs.volume_label_consistent
    assert fs.confirmed_volume_label == "SAME"
    assert fs.volume_label_sources == {"boot_sector": "SAME", "root_directory": "SAME"}
    assert fs.volume_label_source == "boot_sector+root_directory"


def test_conflicting_volume_labels_are_not_collapsed() -> None:
    fs = fat.FATFS(io.BytesIO(_make_fat12("BOOT", [("ROOT", 0x08)])))

    assert fs.boot_volume_label == "BOOT"
    assert fs.root_volume_label == "ROOT"
    assert fs.volume_label == "BOOT"
    assert not fs.volume_label_consistent
    assert fs.volume_label_mismatch
    assert fs.confirmed_volume_label is None
    assert fs.volume_label_sources == {"boot_sector": "BOOT", "root_directory": "ROOT"}


def test_volume_offset_is_applied_and_partition_record_is_kept() -> None:
    prefix = b"\x00" * 2048
    image = prefix + _make_fat12("OFFSET", [("OFFSET", 0x08)], hidden_sectors=100)
    fs = fat.FATFS(io.BytesIO(image), partition_offset=len(prefix))

    assert fs.base_offset == len(prefix)
    assert fs.boot_volume_label == "OFFSET"
    assert fs.root_volume_label == "OFFSET"
    assert fs.volume_label == "OFFSET"
    assert fs.boot_label_offset == len(prefix) + 43
    assert fs.volume_label_claims[0]["offset"] == fs.boot_label_offset
    assert fs.volume_label_claims[1]["offset"] == len(prefix) + 2 * SECTOR_SIZE
    assert fs.hidden_sectors == 100
    assert fs.hidden_offset == 100 * SECTOR_SIZE
    assert fs.partition_record["offset"] == len(prefix)
    assert fs.partition_record["total_sectors"] == TOTAL_SECTORS


def test_missing_root_extent_keeps_the_boot_claim_and_partition_record() -> None:
    image = _make_fat12("BOOTONLY", [("ROOTLBL", 0x08)])
    fs = fat.FATFS(io.BytesIO(image[: 2 * SECTOR_SIZE]))

    assert fs.boot_volume_label == "BOOTONLY"
    assert fs.root_volume_label is None
    assert fs.volume_label == "BOOTONLY"
    assert fs.volume_label_sources == {"boot_sector": "BOOTONLY", "root_directory": None}
    assert fs.partition_record["total_sectors"] == TOTAL_SECTORS
    assert fs.partition_record["bytes_per_sector"] == SECTOR_SIZE


def test_duplicate_root_scan_copies_keep_their_offsets() -> None:
    fs = fat.FATFS(io.BytesIO(_make_fat12("DUP", [("DUP", 0x08), ("DUP", 0x08)])))

    assert fs.root_volume_label == "DUP"
    assert fs.root_volume_labels == [("DUP", 0), ("DUP", 32)]
    assert [claim["offset"] for claim in fs.volume_label_claims] == [43, 2 * SECTOR_SIZE, 2 * SECTOR_SIZE + 32]


def test_ambiguous_root_labels_are_not_confirmed() -> None:
    fs = fat.FATFS(io.BytesIO(_make_fat12("BOOT", [("ROOTA", 0x08), ("ROOTB", 0x08)])))

    assert fs.root_volume_label is None
    assert fs.root_volume_label_conflict
    assert fs.volume_label == "BOOT"
    assert not fs.volume_label_consistent
