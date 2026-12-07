from __future__ import annotations

import struct
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.fat.fat import FATFS
from dissect.fat.lineage import BoundaryKind, LineageStatus, compare_lineage

if TYPE_CHECKING:
    from dissect.fat.lineage import LineageReport

SECTOR_SIZE = 512
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20

FAT12_EOC = 0xFFF


def dos_datetime(year: int, month: int, day: int, hour: int, minute: int, second: int = 0) -> tuple[int, int]:
    date = ((year - 1980) << 9) | (month << 5) | day
    time = (hour << 11) | (minute << 5) | (second // 2)
    return date, time


T_CREATED = dos_datetime(2025, 1, 2, 10, 0)
T_MODIFIED = dos_datetime(2025, 1, 2, 10, 5)
T_REWRITTEN = dos_datetime(2025, 3, 4, 11, 30)


def file_entry(
    name: str,
    cluster: int,
    content: bytes,
    ctime: tuple[int, int] = T_CREATED,
    mtime: tuple[int, int] = T_MODIFIED,
) -> tuple:
    return ("file", name, cluster, content, ctime, mtime)


def dir_entry(
    name: str,
    cluster: int,
    children: list,
    ctime: tuple[int, int] = T_CREATED,
    mtime: tuple[int, int] = T_CREATED,
) -> tuple:
    return ("dir", name, cluster, ctime, mtime, children)


def set_fat12(fat: bytearray, cluster: int, value: int) -> None:
    offset = cluster + cluster // 2
    if cluster & 1:
        fat[offset] = (fat[offset] & 0x0F) | ((value << 4) & 0xF0)
        fat[offset + 1] = (value >> 4) & 0xFF
    else:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)


def dirent(name: str, attr: int, cluster: int, size: int, ctime: tuple[int, int], mtime: tuple[int, int]) -> bytes:
    if name in (".", ".."):
        short_name = name.encode("ascii").ljust(11, b" ")
    else:
        base, _, ext = name.upper().partition(".")
        short_name = base.encode("ascii").ljust(8, b" ") + ext.encode("ascii").ljust(3, b" ")
    return struct.pack(
        "<11sBBBHHHHHHHI",
        short_name,
        attr,
        0,  # DIR_NTRes
        0,  # DIR_CrtTimeTenth
        ctime[1],  # DIR_CrtTime
        ctime[0],  # DIR_CrtDate
        ctime[0],  # DIR_LstAccDate
        0,  # DIR_FstClusHI
        mtime[1],  # DIR_WrtTime
        mtime[0],  # DIR_WrtDate
        cluster,  # DIR_FstClusLO
        size,
    )


def entry_dirent(entry: tuple) -> bytes:
    if entry[0] == "file":
        _, name, cluster, content, ctime, mtime = entry
        return dirent(name, ATTR_ARCHIVE, cluster, len(content), ctime, mtime)
    _, name, cluster, ctime, mtime, _ = entry
    return dirent(name, ATTR_DIRECTORY, cluster, 0, ctime, mtime)


def directory_page(entries: list, self_cluster: int) -> bytes:
    page = bytearray()
    page += dirent(".", ATTR_DIRECTORY, self_cluster, 0, T_CREATED, T_CREATED)
    page += dirent("..", ATTR_DIRECTORY, 0, 0, T_CREATED, T_CREATED)
    for entry in entries:
        page += entry_dirent(entry)
    return bytes(page)


def make_fat12(
    entries: list,
    *,
    volume_label: str = "LINEAGE",
    volume_id: int = 0x5AFE0001,
    fat_overrides: dict | None = None,
) -> BytesIO:
    """Build a minimal FAT12 image with the given root directory entries."""
    total_sectors = 64
    reserved_sectors = 1
    num_fats = 2
    fat_sectors = 1
    root_entry_count = 16

    image = bytearray(total_sectors * SECTOR_SIZE)

    boot = bytearray(SECTOR_SIZE)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", boot, 11, SECTOR_SIZE)  # BPB_BytsPerSec
    boot[13] = 1  # BPB_SecPerClus
    struct.pack_into("<H", boot, 14, reserved_sectors)
    boot[16] = num_fats
    struct.pack_into("<H", boot, 17, root_entry_count)
    struct.pack_into("<H", boot, 19, total_sectors)
    boot[21] = 0xF8  # BPB_Media
    struct.pack_into("<H", boot, 22, fat_sectors)
    struct.pack_into("<H", boot, 24, 1)  # BPB_SecPerTrk
    struct.pack_into("<H", boot, 26, 1)  # BPB_NumHeads
    boot[36] = 0x80  # BS_DrvNum
    boot[38] = 0x29  # BS_BootSig
    struct.pack_into("<I", boot, 39, volume_id)
    boot[43:54] = volume_label.encode("ascii").ljust(11, b" ")
    boot[54:62] = b"FAT12   "
    boot[510:512] = b"\x55\xaa"
    image[0:SECTOR_SIZE] = boot

    fat = bytearray(fat_sectors * SECTOR_SIZE)
    set_fat12(fat, 0, 0xFF8)
    set_fat12(fat, 1, FAT12_EOC)

    def allocate(entry: tuple) -> None:
        set_fat12(fat, entry[2], FAT12_EOC)
        if entry[0] == "dir":
            for child in entry[5]:
                allocate(child)

    for entry in entries:
        allocate(entry)
    for cluster, value in (fat_overrides or {}).items():
        set_fat12(fat, cluster, value)

    fat_offset = reserved_sectors * SECTOR_SIZE
    image[fat_offset : fat_offset + len(fat)] = fat
    image[fat_offset + len(fat) : fat_offset + 2 * len(fat)] = fat

    root_offset = (reserved_sectors + num_fats * fat_sectors) * SECTOR_SIZE
    root_page = bytearray(32)
    root_page[:11] = volume_label.encode("ascii").ljust(11, b" ")
    root_page[11] = ATTR_VOLUME_ID
    for entry in entries:
        root_page += entry_dirent(entry)
    image[root_offset : root_offset + len(root_page)] = root_page

    first_data_sector = reserved_sectors + num_fats * fat_sectors + (root_entry_count * 32) // SECTOR_SIZE

    def write_data(entry: tuple) -> None:
        offset = (first_data_sector + entry[2] - 2) * SECTOR_SIZE
        if entry[0] == "file":
            image[offset : offset + len(entry[3])] = entry[3]
        else:
            page = directory_page(entry[5], entry[2])
            image[offset : offset + len(page)] = page
            for child in entry[5]:
                write_data(child)

    for entry in entries:
        write_data(entry)

    return BytesIO(image)


def first_image() -> BytesIO:
    """First acquisition of the card."""
    return make_fat12(
        [
            dir_entry("SUBDIR", 6, [file_entry("INNER.TXT", 7, b"inner content")]),
            file_entry("OLDNAME.TXT", 2, b"alpha content"),
            file_entry("KEEP.TXT", 3, b"keep content"),
            file_entry("SAME.TXT", 4, b"same content"),
            file_entry("GONE.TXT", 5, b"gone content"),
        ]
    )


def second_image(fat_overrides: dict | None = None) -> BytesIO:
    """Second acquisition, after a repair rebuilt the root directory area.

    OLDNAME.TXT was genuinely renamed to NEWNAME.TXT (same cluster, size and
    timestamps). KEEP.TXT reappears under its old name, but was rewritten to a
    new cluster with a new modification time during the repair.
    """
    return make_fat12(
        [
            file_entry("KEEP.TXT", 8, b"keep content", mtime=T_REWRITTEN),
            file_entry("SAME.TXT", 4, b"same content"),
            file_entry("NEWNAME.TXT", 2, b"alpha content"),
            file_entry("FRESH.TXT", 9, b"fresh content", ctime=T_REWRITTEN, mtime=T_REWRITTEN),
            dir_entry("SUBDIR", 6, [file_entry("INNER.TXT", 7, b"inner content")]),
        ],
        fat_overrides=fat_overrides,
    )


def records_by_path(report: LineageReport) -> dict:
    return {record.path: record for record in report.records}


def test_rename_is_continuous_and_reappearance_is_undecided() -> None:
    first = FATFS(first_image())
    second = FATFS(second_image())

    report = compare_lineage(first, second)

    assert report.volume_consistent
    assert report.volume_label == ("LINEAGE", "LINEAGE")
    assert report.volume_id == ("5afe0001", "5afe0001")

    records = records_by_path(report)

    # The genuine rename keeps a continuous lineage, proven by structure, not name.
    renamed = records["OLDNAME.TXT"]
    assert renamed.status is LineageStatus.CONTINUOUS
    assert renamed.renamed
    assert renamed.first.path == "OLDNAME.TXT"
    assert renamed.second.path == "NEWNAME.TXT"
    assert renamed.evidence == ("cluster", "size", "ctime", "mtime")

    # The renamed file can be traced back to its directory entries in both images.
    assert renamed.first.entry is first.get("OLDNAME.TXT")
    assert renamed.second.entry is second.get("NEWNAME.TXT")
    assert renamed.first.offset == 2 * 32
    assert renamed.second.offset == 3 * 32
    assert renamed.second.entry.open().read() == b"alpha content"

    # The reappearing name after the directory rebuild stays undecided: each
    # observation only proves the file existed in its own acquisition.
    reappeared = records["KEEP.TXT"]
    assert reappeared.status is LineageStatus.UNDECIDED
    assert reappeared.first.path == reappeared.second.path == "KEEP.TXT"
    assert reappeared.boundary is not None
    assert reappeared.boundary.kind is BoundaryKind.REBUILT
    assert reappeared.boundary.path == "\\"

    # Untouched files are continuous even though the root directory was rebuilt.
    assert records["SAME.TXT"].status is LineageStatus.CONTINUOUS
    assert not records["SAME.TXT"].renamed
    assert records["SUBDIR"].status is LineageStatus.CONTINUOUS
    assert records["SUBDIR\\INNER.TXT"].status is LineageStatus.CONTINUOUS

    # Entries without a counterpart are reported within their own acquisition only.
    gone = records["GONE.TXT"]
    assert gone.status is LineageStatus.FIRST_ONLY
    assert gone.second is None
    fresh = records["FRESH.TXT"]
    assert fresh.status is LineageStatus.SECOND_ONLY
    assert fresh.first is None

    assert report.renames == [renamed]
    assert report.undecided == [reappeared]
    assert any(boundary.kind is BoundaryKind.REBUILT and boundary.path == "\\" for boundary in report.boundaries)


def test_missing_directory_page_preserves_observation_boundary() -> None:
    first = FATFS(first_image())
    # The cluster holding SUBDIR's page is marked free in the second acquisition.
    second = FATFS(second_image(fat_overrides={6: 0}))

    report = compare_lineage(first, second)

    boundary = next(boundary for boundary in report.boundaries if boundary.kind is BoundaryKind.UNREADABLE_IN_SECOND)
    assert boundary.path == "SUBDIR"

    records = records_by_path(report)

    # The subdirectory entry itself still links by structure ...
    assert records["SUBDIR"].status is LineageStatus.CONTINUOUS

    # ... but its contents were never observed in the second acquisition, so the
    # inner file only proves it existed in the first one.
    inner = records["SUBDIR\\INNER.TXT"]
    assert inner.status is LineageStatus.FIRST_ONLY
    assert inner.first.entry is first.get("SUBDIR\\INNER.TXT")


def test_volume_mismatch_is_reported() -> None:
    first = FATFS(first_image())
    other = FATFS(make_fat12([], volume_label="OTHER", volume_id=0x1234))

    report = compare_lineage(first, other)

    assert not report.volume_consistent
    assert report.volume_label == ("LINEAGE", "OTHER")
