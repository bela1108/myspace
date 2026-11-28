from __future__ import annotations

import io
import struct
from typing import TYPE_CHECKING

import pytest

from dissect.fat import FATFS, CollectionRange, ExFAT, ImageSegment, SegmentedImage, analyze_evidence

if TYPE_CHECKING:
    from dissect.fat import FileEvidence

SECTOR_SIZE = 512


def _fat12_dirent(name: str, attr: int, cluster: int, size: int) -> bytes:
    if name == ".":
        base, ext = ".", ""
    elif name == "..":
        base, ext = "..", ""
    else:
        base, ext = ([*name.split("."), ""])[:2]

    record = bytearray(32)
    record[0:8] = base.upper().ljust(8).encode()
    record[8:11] = ext.upper().ljust(3).encode()
    record[11] = attr
    struct.pack_into("<H", record, 20, cluster >> 16)
    struct.pack_into("<H", record, 26, cluster & 0xFFFF)
    struct.pack_into("<I", record, 28, size)
    return bytes(record)


def _set_fat12_entry(image: bytearray, cluster: int, value: int) -> None:
    offset = SECTOR_SIZE + cluster + (cluster // 2)
    word = image[offset] | (image[offset + 1] << 8)
    if cluster & 1:  # noqa: SIM108 - the two masks are easier to audit when split
        word = (word & 0x000F) | ((value & 0xFFF) << 4)
    else:
        word = (word & 0xF000) | (value & 0xFFF)
    image[offset] = word & 0xFF
    image[offset + 1] = (word >> 8) & 0xFF


def _fat12_image() -> io.BytesIO:
    image = bytearray(64 * SECTOR_SIZE)
    struct.pack_into(
        "<3s8sHBHBHHBHHHII",
        image,
        0,
        b"\xeb\x3c\x90",
        b"MSWIN4.1",
        SECTOR_SIZE,
        1,
        1,
        1,
        16,
        64,
        0xF8,
        1,
        32,
        2,
        0,
        0,
    )
    struct.pack_into("<BBBI11s8s", image, 36, 0x80, 0, 0x29, 0x12345678, b"VOLLAB1    ", b"FAT12   ")
    image[510:512] = b"\x55\xaa"

    for cluster, value in [
        (0, 0xFF8),
        (1, 0xFFF),
        (2, 4),
        (3, 0xFFF),
        (4, 0xFFF),
        (5, 0),
        (6, 0xFFF),
        (7, 0xFFF),
    ]:
        _set_fat12_entry(image, cluster, value)

    root_offset = 2 * SECTOR_SIZE
    root_entries = [
        _fat12_dirent("A.TXT", 0x20, 2, 700),
        _fat12_dirent("B.TXT", 0x20, 3, 100),
        _fat12_dirent("C.TXT", 0x20, 5, 300),
        _fat12_dirent("SUB", 0x10, 6, 0),
        _fat12_dirent("BAD", 0x10, 9, 0),
    ]
    image[root_offset : root_offset + 32 * len(root_entries)] = b"".join(root_entries)

    image[3 * SECTOR_SIZE : 4 * SECTOR_SIZE] = b"A" * 512
    image[5 * SECTOR_SIZE : 5 * SECTOR_SIZE + 188] = b"A" * 188
    image[4 * SECTOR_SIZE : 4 * SECTOR_SIZE + 100] = b"B" * 100

    subdir_offset = 7 * SECTOR_SIZE
    subdir_entries = [
        _fat12_dirent(".", 0x10, 6, 0),
        _fat12_dirent("..", 0x10, 0, 0),
        _fat12_dirent("C.TXT", 0x20, 7, 50),
    ]
    image[subdir_offset : subdir_offset + 32 * len(subdir_entries)] = b"".join(subdir_entries)
    image[8 * SECTOR_SIZE : 8 * SECTOR_SIZE + 50] = b"D" * 50

    return io.BytesIO(image)


def _exfat_image() -> io.BytesIO:
    image = bytearray(8 * SECTOR_SIZE)
    image[0:3] = b"\xeb\x76\x90"
    image[3:11] = b"EXFAT   "
    struct.pack_into("<Q", image, 72, 8)
    struct.pack_into("<I", image, 80, 1)
    struct.pack_into("<I", image, 84, 1)
    struct.pack_into("<I", image, 88, 2)
    struct.pack_into("<I", image, 92, 10)
    struct.pack_into("<I", image, 96, 2)
    struct.pack_into("<I", image, 100, 0x12345678)
    image[104] = 0
    image[105] = 1
    image[108] = 9
    image[109] = 0
    image[110] = 1
    image[111] = 0x80
    image[112] = 10
    image[510:512] = b"\x55\xaa"

    struct.pack_into("<I", image, SECTOR_SIZE + 8, 0xFFFFFFFF)
    struct.pack_into("<I", image, SECTOR_SIZE + 12, 0xFFFFFFFF)

    root = 2 * SECTOR_SIZE
    struct.pack_into("<BBH", image, root, 0x85, 2, 0)
    struct.pack_into("<H", image, root + 4, 0x20)
    image[root + 32] = 0xC0
    image[root + 33] = 2
    image[root + 35] = 9
    struct.pack_into("<Q", image, root + 40, 9)
    struct.pack_into("<I", image, root + 52, 3)
    struct.pack_into("<Q", image, root + 56, 9)
    image[root + 64] = 0xC1
    filename = "HELLO.TXT".encode("utf-16le")
    image[root + 66 : root + 66 + len(filename)] = filename
    image[root + 96] = 0x83
    image[root + 97] = 5
    label = "THESIS".encode("utf-16le")
    image[root + 98 : root + 98 + len(label)] = label
    image[3 * SECTOR_SIZE : 3 * SECTOR_SIZE + 9] = b"HELLO! 1!"

    return io.BytesIO(image)


def _confirmed_intervals(item: FileEvidence) -> list[tuple[int, int]]:
    return [(part.offset, part.end) for part in item.content.confirmed_ranges]


def test_file_spanning_two_ranges_reports_partial_content() -> None:
    report = FATFS(_fat12_image()).evidence([(0, 2048), (2560, 2700)])

    item = report.get("A.TXT")
    assert item.directory_complete
    assert item.confirmed_bytes == 652
    assert item.status == "content_partial"
    assert _confirmed_intervals(item) == [(0, 652)]
    assert [(gap.offset, gap.length, gap.image_offset) for gap in item.content.gaps] == [(652, 48, 2700)]

    untouched = report.get("B.TXT")
    assert untouched.directory_complete
    assert untouched.confirmed_bytes == 0
    assert untouched.status == "metadata_only"
    assert [(gap.offset, gap.length) for gap in untouched.content.gaps] == [(0, 100)]


def test_fixing_one_range_only_upgrades_its_bytes() -> None:
    fs = FATFS(_fat12_image())
    before = fs.evidence([(0, 2048), (2560, 2700)])
    after = fs.evidence([(0, 2048), (2560, 2748)])

    old = before.get("A.TXT")
    new = after.get("A.TXT")
    assert old.confirmed_bytes == 652
    assert new.confirmed_bytes == 700
    assert _confirmed_intervals(old) == [(0, 652)]
    assert _confirmed_intervals(new) == [(0, 700)]
    assert new.content.confirmed_ranges[0].sources == ("0:2048", "2560:2748")

    # The repaired back segment must not change the independently missing middle file.
    assert before.get("B.TXT").to_dict()["content"] == after.get("B.TXT").to_dict()["content"]


def test_two_segment_files_can_be_parsed_without_counting_the_gap() -> None:
    raw = _fat12_image().getvalue()
    image = SegmentedImage(
        [
            ImageSegment(CollectionRange(0, 2048, "front"), io.BytesIO(raw[:2048])),
            ImageSegment(CollectionRange(2560, 2748, "back"), io.BytesIO(raw[2560:2748])),
        ]
    )
    report = FATFS(image).evidence(image.ranges)

    assert image.size == 2748
    assert report.get("A.TXT").confirmed_bytes == 700
    assert report.get("B.TXT").confirmed_bytes == 0
    assert report.get("A.TXT").content.confirmed_ranges[0].sources == ("front", "back")


def test_directory_entry_gap_is_reported() -> None:
    report = FATFS(_fat12_image()).evidence([(0, 1070), (2048, 2148)])

    item = report.get("B.TXT")
    assert not item.directory_complete
    assert not item.directory.entry_complete
    assert not item.directory.listing_complete
    assert item.confirmed_bytes == 100
    assert item.status == "directory_incomplete"
    assert any(gap.reason == "entry_not_collected" and gap.offset == 1070 for gap in item.directory.gaps)
    assert any(gap.reason == "listing_not_collected" and gap.offset == 1070 for gap in item.directory.gaps)


def test_subdirectory_listing_gap_keeps_candidate() -> None:
    report = FATFS(_fat12_image()).evidence([(0, 2048), (3584, 3680), (4096, 4160)])

    item = report.get("SUB/C.TXT")
    assert item.directory.entry_complete
    assert not item.directory.listing_complete
    assert not item.directory_complete
    assert item.confirmed_bytes == 50
    assert item.status == "directory_incomplete"
    assert [(gap.offset, gap.length, gap.path) for gap in item.directory.gaps] == [(3680, 416, "SUB")]


def test_broken_fat_chain_becomes_explicit_gap() -> None:
    report = FATFS(_fat12_image()).evidence([(0, 64 * SECTOR_SIZE)])

    item = report.get("C.TXT")
    assert item.directory_complete
    assert item.confirmed_bytes == 0
    assert item.status == "metadata_only"
    assert item.content.gaps[0].reason == "unmapped_chain"
    assert item.content.gaps[0].length == 300


def test_broken_directory_does_not_abort_report() -> None:
    report = FATFS(_fat12_image()).evidence([(0, 64 * SECTOR_SIZE)])

    assert len(report) == 4
    assert report.get("A.TXT").status == "complete"


def test_report_serialisation_and_module_entry_point() -> None:
    fs = FATFS(_fat12_image())
    report = analyze_evidence(fs, [CollectionRange(0, 2048), {"start": 2560, "end": 2748, "source": "tail"}])
    payload = report.to_dict()

    assert payload["summary"]["candidate_files"] == 4
    assert payload["effective_ranges"][1]["source"] == "tail"
    assert "A.TXT" in report.report()
    assert report.get("A.TXT").confirmed_bytes == 700


def test_directories_can_be_included_without_changing_file_rows() -> None:
    fs = FATFS(_fat12_image())
    files_only = fs.evidence([(0, 64 * SECTOR_SIZE)])
    with_directories = fs.evidence([(0, 64 * SECTOR_SIZE)], include_directories=True)

    assert len(files_only) == 4
    assert any(item.path == "SUB" for item in with_directories)
    assert with_directories.get("A.TXT").to_dict() == files_only.get("A.TXT").to_dict()


def test_exfat_uses_same_evidence_contract() -> None:
    fs = ExFAT(_exfat_image())
    complete = fs.evidence([(0, 1536), (1536, 1545)])
    item = complete.get("HELLO.TXT")
    assert item.directory_complete
    assert item.confirmed_bytes == 9
    assert item.status == "complete"

    partial = fs.evidence([(0, 1050), (1536, 1545)])
    item = partial.get("HELLO.TXT")
    assert not item.directory_complete
    assert item.confirmed_bytes == 9
    assert any(gap.reason == "entry_not_collected" for gap in item.directory.gaps)


def test_invalid_range_is_rejected() -> None:
    with pytest.raises(ValueError, match="end precedes start"):
        CollectionRange(10, 9)
