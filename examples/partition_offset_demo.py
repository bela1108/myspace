from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

# Allow running this file directly from a repository checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dissect.util.stream import RunlistStream

from dissect.fat import FATFS, ExFAT
from tests.image_builder import (
    build_exfat_volume,
    build_fat12_volume,
    embed_partition,
    file_data,
)

PARTITION_OFFSET = 1024 * 1024
LOGICAL_SECTOR_SIZE = 512
FILE_SIZE = 1000


def read_physical(path: Path, extents: list[tuple[int, int]]) -> bytes:
    """Read bytes from a real image file using only the reported physical offsets."""
    parts = []
    with path.open("rb") as fh:
        for offset, length in extents:
            fh.seek(offset)
            parts.append(fh.read(length))
    return b"".join(parts)


def short_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def report_common(fs: FATFS | ExFAT, label: str) -> None:
    print(f"  {label}")
    print(f"    image_offset     = {fs.image_offset} (byte zero of supplied image in original image)")
    print(f"    offset           = {fs.offset} (volume start relative to supplied image)")
    print(f"    partition_offset = {fs.partition_offset} (volume start in original image)")
    print(f"    sector_offset    = {fs.sector_offset} (volume start relative to supplied image, logical sectors)")
    print(f"    partition_sector = {fs.partition_sector} (volume start in original image, logical sectors)")


def check_fat(disk_path: Path, partition_path: Path, data: bytes) -> None:
    whole = FATFS(disk_path.open("rb"), offset=PARTITION_OFFSET)
    extracted = FATFS(partition_path.open("rb"), image_offset=PARTITION_OFFSET)

    print("FAT12")
    report_common(whole, "whole-disk image")
    report_common(extracted, "single-partition image")

    entry = whole.get("REPORT.BIN")
    assert entry is not None
    logical_runs = entry.dataruns()
    extents = entry.physical_extents()
    exported = entry.open().read()
    extracted_exported = extracted.get("REPORT.BIN").open().read()

    print(f"    data_offset      = {whole.data_offset}")
    print(f"    logical dataruns = {logical_runs} (cluster runs, relative to data area)")
    print(f"    physical extents = {extents} (byte offsets in original image)")
    print(f"    exported sha256  = {short_hash(exported)}")

    raw = read_physical(disk_path, extents)
    assert exported == data
    assert extracted_exported == exported
    assert raw == exported
    assert extracted.get("REPORT.BIN").physical_extents() == extents
    print(f"    raw read-back    = {short_hash(raw)}  MATCH")


def check_exfat(disk_path: Path, partition_path: Path, data: bytes) -> None:
    whole = ExFAT(disk_path.open("rb"), offset=PARTITION_OFFSET)
    extracted = ExFAT(partition_path.open("rb"), image_offset=PARTITION_OFFSET)

    print("exFAT")
    report_common(whole, "whole-disk image")
    report_common(extracted, "single-partition image")

    entry = whole.files["/"][1]["REPORT.BIN"][0]
    logical_runs = whole.file_runlist(entry)
    extents = whole.file_physical_extents(entry)

    exported = RunlistStream(whole.volume, logical_runs, entry.stream.data_length, whole.sector_size).read()
    extracted_entry = extracted.files["/"][1]["REPORT.BIN"][0]
    extracted_exported = RunlistStream(
        extracted.volume,
        extracted.file_runlist(extracted_entry),
        extracted_entry.stream.data_length,
        extracted.sector_size,
    ).read()

    print(f"    root_dir_sector  = {whole.root_dir_sector} (volume sector, not a whole-disk LBA)")
    print(f"    root_dir_offset  = {whole.root_dir_offset} (byte offset in original image)")
    print(f"    logical runlist  = {logical_runs} (volume sectors)")
    print(f"    physical extents = {extents} (byte offsets in original image)")
    print(f"    exported sha256  = {short_hash(exported)}")

    raw = read_physical(disk_path, extents)
    assert exported == data
    assert extracted_exported == exported
    assert raw == exported
    assert extracted.file_physical_extents(extracted_entry) == extents
    print(f"    raw read-back    = {short_hash(raw)}  MATCH")


def main() -> None:
    data = file_data(FILE_SIZE)

    with tempfile.TemporaryDirectory(prefix="fat-offset-demo-") as tmp:
        tmp_path = Path(tmp)

        fat_volume = build_fat12_volume(data)
        fat_disk = embed_partition(fat_volume, PARTITION_OFFSET)
        fat_disk_path = tmp_path / "fat12-whole-disk.img"
        fat_partition_path = tmp_path / "fat12-single-partition.img"
        fat_disk_path.write_bytes(fat_disk)
        fat_partition_path.write_bytes(fat_volume)

        exfat_volume = build_exfat_volume(data)
        exfat_disk = embed_partition(exfat_volume, PARTITION_OFFSET)
        exfat_disk_path = tmp_path / "exfat-whole-disk.img"
        exfat_partition_path = tmp_path / "exfat-single-partition.img"
        exfat_disk_path.write_bytes(exfat_disk)
        exfat_partition_path.write_bytes(exfat_volume)

        print(f"file size={len(data)} sha256={short_hash(data)}")
        print(
            f"partition starts at byte {PARTITION_OFFSET} (LBA {PARTITION_OFFSET // LOGICAL_SECTOR_SIZE}), "
            "not at image offset zero"
        )
        print()
        check_fat(fat_disk_path, fat_partition_path, data)
        print()
        check_exfat(exfat_disk_path, exfat_partition_path, data)


if __name__ == "__main__":
    main()
