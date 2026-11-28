from __future__ import annotations

import struct

from dissect.fat.c_exfat import c_exfat
from dissect.fat.c_fat import c_fat

SECTOR_SIZE = 512
FAT12_FILE_SIZE = 1000
EXFAT_FILE_SIZE = 1000


def file_data(size: int) -> bytes:
    """Create a deterministic byte pattern for synthetic file contents."""
    return (bytes(range(256)) * ((size // 256) + 1))[:size]


def _fat12_set_entry(fat: bytearray, cluster: int, value: int) -> None:
    offset = cluster + (cluster // 2)
    if cluster & 1:
        fat[offset] = (fat[offset] & 0x0F) | ((value << 4) & 0xF0)
        fat[offset + 1] = (value >> 4) & 0xFF
    else:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)


def build_fat12_volume(data: bytes | None = None) -> bytes:
    """Build a minimal FAT12 volume with one file named ``REPORT.BIN``."""
    if data is None:
        data = file_data(FAT12_FILE_SIZE)

    total_sectors = 80
    cluster_count = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
    image = bytearray(total_sectors * SECTOR_SIZE)

    bpb = c_fat.Bpb(
        BS_jmpBoot=bytes([0xEB, 0x3C, 0x90]),
        BS_OEMName=b"MSWIN4.1",
        BPB_BytsPerSec=SECTOR_SIZE,
        BPB_SecPerClus=1,
        BPB_RsvdSecCnt=1,
        BPB_NumFATs=2,
        BPB_RootEntCnt=16,
        BPB_TotSec16=total_sectors,
        BPB_Media=0xF8,
        BPB_FATSz16=1,
        BPB_SecPerTrk=18,
        BPB_NumHeads=2,
        BPB_HiddSec=0,
        BPB_TotSec32=0,
    )
    bpb16 = c_fat.Bpb16(
        BS_DrvNum=0x80,
        BS_Reserved1=0,
        BS_BootSig=0x29,
        BS_VolID=0x12345678,
        BS_VolLab=b"DEMOFAT    ",
        BS_FilSysType=b"FAT12   ",
    )
    image[: len(bpb.dumps())] = bpb.dumps()
    bpb16_offset = len(bpb.dumps())
    image[bpb16_offset : bpb16_offset + len(bpb16.dumps())] = bpb16.dumps()
    image[510:512] = b"\x55\xaa"

    fat = bytearray(SECTOR_SIZE)
    _fat12_set_entry(fat, 0, 0xFF8)
    _fat12_set_entry(fat, 1, 0xFFF)
    for cluster in range(2, 2 + cluster_count):
        _fat12_set_entry(fat, cluster, cluster + 1 if cluster < 1 + cluster_count else 0xFFF)
    image[1 * SECTOR_SIZE : 2 * SECTOR_SIZE] = fat
    image[2 * SECTOR_SIZE : 3 * SECTOR_SIZE] = fat

    volume_label = c_fat.Dirent(DIR_Name=b"DEMOFAT    ", DIR_Attr=0x08)
    file_entry = c_fat.Dirent(
        DIR_Name=b"REPORT  BIN",
        DIR_Attr=0x20,
        DIR_FstClusLO=2,
        DIR_FileSize=len(data),
    )
    root_dir = bytearray(SECTOR_SIZE)
    root_dir[0:32] = volume_label.dumps()
    root_dir[32:64] = file_entry.dumps()
    image[3 * SECTOR_SIZE : 4 * SECTOR_SIZE] = root_dir

    first_data_sector = 4
    image[first_data_sector * SECTOR_SIZE : first_data_sector * SECTOR_SIZE + cluster_count * SECTOR_SIZE] = data

    return bytes(image)


def build_exfat_volume(data: bytes | None = None) -> bytes:
    """Build a minimal exFAT volume with one file named ``REPORT.BIN``."""
    if data is None:
        data = file_data(EXFAT_FILE_SIZE)

    cluster_count = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
    total_sectors = 2 + cluster_count + 1
    image = bytearray(total_sectors * SECTOR_SIZE)

    header = c_exfat.EXFAT_HEADER(
        jump_boot=bytes([0xEB, 0x76, 0x90]),
        fs_name=b"EXFAT   ",
        fat32=bytes(53),
        volume_offset=0,
        volume_sector_count=total_sectors,
        fat_sector=1,
        fat_sector_count=1,
        cluster_heap_sector=2,
        cluster_heap_count=cluster_count + 1,
        root_dir_cluster=2,
        volume_serial=0xDEADBEEF,
        fs_version_min=0,
        fs_version_maj=1,
        volume_flags=0,
        bytes_per_sector_exp=9,
        sectors_per_cluster_exp=0,
        number_of_fats=1,
        drive_select=0x80,
        percent_inuse=0,
        zeros_2=bytes(7),
        boot_code=bytes(390),
        boot_signature=0xAA55,
    )
    image[0:SECTOR_SIZE] = header.dumps()

    fat = bytearray(SECTOR_SIZE)
    fat[0:4] = struct.pack("<I", 0xFFFFFFF8)
    fat[4:8] = struct.pack("<I", 0xFFFFFFFF)
    for cluster in range(2, 2 + cluster_count + 1):
        fat[cluster * 4 : cluster * 4 + 4] = struct.pack("<I", 0xFFFFFFFF)
    image[1 * SECTOR_SIZE : 2 * SECTOR_SIZE] = fat

    volume_entry = c_exfat.VOLUME_DIRECTORY_ENTRY(
        entry_type=0x83,
        label_length=9,
        volume_label="DEMOEXFAT",
        zeros_1=bytes(8),
    )
    metadata = c_exfat.FILE_DIRECTORY_ENTRY(
        entry_type=0x85,
        subentry_count=3,
        checksum=0,
        attributes=c_exfat.ATTRIBUTES(directory=0),
        zeros_1=bytes(2),
        create_time=0,
        modified_time=0,
        access_time=0,
        create_offset=0,
        modified_offset=0,
        create_timezone=0,
        modified_timezone=0,
        access_timezone=0,
        zeros_2=bytes(7),
    )
    stream = c_exfat.STREAM_DIRECTORY_ENTRY(
        entry_type=0xC0,
        flags=c_exfat.FILE_FLAGS(allocation_possible=0, not_fragmented=1),
        reserved_1=0,
        filename_length=10,
        filename_hash=0,
        protected=0,
        valid_data_length=len(data),
        reserved_2=bytes(4),
        location=3,
        data_length=len(data),
    )
    filename = c_exfat.FILENAME_DIRECTORY_ENTRY(
        entry_type=0xC1,
        flags=0,
        filename="REPORT.BIN\x00\x00\x00\x00\x00",
    )
    root_dir = bytearray(SECTOR_SIZE)
    root_dir[0:32] = volume_entry.dumps()
    root_dir[32:64] = metadata.dumps()
    root_dir[64:96] = stream.dumps()
    root_dir[96:128] = filename.dumps()
    image[2 * SECTOR_SIZE : 3 * SECTOR_SIZE] = root_dir

    file_sector = 3
    image[file_sector * SECTOR_SIZE : file_sector * SECTOR_SIZE + len(data)] = data

    return bytes(image)


def embed_partition(volume: bytes, partition_offset: int) -> bytes:
    """Embed a volume in a synthetic whole disk image at a non-zero byte offset."""
    if partition_offset <= 0:
        raise ValueError("partition_offset must be greater than zero")
    return b"\x00" * partition_offset + volume + b"\x00" * 4096
