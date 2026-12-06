from __future__ import annotations

import hashlib
import json
import struct
from io import BytesIO

import pytest

from dissect.fat import FATFS, ExFAT
from dissect.fat.c_exfat import c_exfat
from dissect.fat.c_fat import c_fat
from dissect.fat.identity import (
    Confidence,
    EvidenceKind,
    IdentityManifestError,
    fat_short_name_checksum,
    reconcile_exfat,
    reconcile_fat,
    reconcile_filesystem,
    scan_fat_directory,
)

SECTOR_SIZE = 512


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def exfat_filename_entry(text: str) -> bytes:
    padded = text + "\x00" * (15 - len(text))
    assert len(padded) == 15
    return c_exfat.FILENAME_DIRECTORY_ENTRY(
        entry_type=0xC1,
        flags=0,
        filename=padded,
    ).dumps()


def exfat_primary(subentry_count: int, checksum: int = 0) -> bytes:
    return c_exfat.FILE_DIRECTORY_ENTRY(
        entry_type=0x85,
        subentry_count=subentry_count,
        checksum=checksum,
        attributes=c_exfat.ATTRIBUTES(directory=0, archive=1),
        zeros_1=b"\x00" * 2,
        create_time=0,
        modified_time=0,
        access_time=0,
        create_offset=0,
        modified_offset=0,
        create_timezone=0,
        modified_timezone=0,
        access_timezone=0,
        zeros_2=b"\x00" * 7,
    ).dumps()


def exfat_stream(name: str, data: bytes, cluster: int) -> bytes:
    units = struct.unpack(f"<{len(name)}H", name.encode("utf-16-le"))
    digest = 0
    for unit in units:
        digest = ((digest >> 1) | ((digest & 1) << 15)) & 0xFFFF
        digest = (digest + unit) & 0xFFFF
    return c_exfat.STREAM_DIRECTORY_ENTRY(
        entry_type=0xC0,
        flags=c_exfat.FILE_FLAGS(allocation_possible=0, not_fragmented=1),
        reserved_1=0,
        filename_length=len(name),
        filename_hash=digest,
        protected=0,
        valid_data_length=len(data),
        reserved_2=b"\x00" * 4,
        location=cluster,
        data_length=len(data),
    ).dumps()


def verified_exfat_set(name: str, data: bytes, cluster: int) -> tuple[bytes, bytes, tuple[bytes, ...]]:
    fragments = [name[start : start + 15] for start in range(0, len(name), 15)]
    name_entries = tuple(exfat_filename_entry(fragment) for fragment in fragments)
    stream = exfat_stream(name, data, cluster)
    primary_zero = exfat_primary(1 + len(name_entries), 0)
    checksum = 0
    for offset, byte in enumerate(b"".join([primary_zero, stream, *name_entries])):
        if offset in (2, 3):
            continue
        checksum = ((checksum >> 1) | ((checksum & 1) << 15)) & 0xFFFF
        checksum = (checksum + byte) & 0xFFFF
    primary = exfat_primary(1 + len(name_entries), checksum)
    return primary, stream, name_entries


def build_camera_exfat_image() -> tuple[bytes, list[str], dict[str, bytes]]:
    name_a = "CAM_001.JPG"
    name_b = "CAM_002.TXT"
    name_target = "CAM_003_RECOVERED.JPG"
    target_part_one = "CAM_003_RECOVER"
    target_part_two = "ED.JPG"
    name_reordered = "CAM_005_REORDER.JPG"
    assert name_reordered[:15] == "CAM_005_REORDER"
    assert name_reordered[15:] == ".JPG"

    data_a = b"CAM_001 readable independent receipt\n"
    data_b = b"CAM_002 second item matched byte-for-byte\n"
    data_target = b"CAM_003 ambiguous stream still readable\n"
    data_reordered = b"CAM_005 checksum binds reordered records\n"
    contents = {
        name_a: data_a,
        name_b: data_b,
        name_target: data_target,
        name_reordered: data_reordered,
    }

    primary_a, stream_a, names_a = verified_exfat_set(name_a, data_a, 3)
    primary_b, stream_b, names_b = verified_exfat_set(name_b, data_b, 4)
    primary_d, stream_d, names_d = verified_exfat_set(name_reordered, data_reordered, 6)
    name_d_one, name_d_two = names_d

    volume_label = c_exfat.VOLUME_DIRECTORY_ENTRY(
        entry_type=0x83,
        label_length=3,
        volume_label="CAM",
        zeros_1=b"\x00" * 8,
    ).dumps()

    target_name_one = exfat_filename_entry(target_part_one)
    target_stream = exfat_stream(name_target, data_target, 5)
    target_primary = exfat_primary(3, 0)
    target_name_two = exfat_filename_entry(target_part_two)

    root_slots = [
        volume_label,
        primary_a,
        stream_a,
        names_a[0],
        primary_b,
        stream_b,
        names_b[0],
        target_name_one,
        target_stream,
        target_primary,
        target_name_two,
        name_d_two,
        primary_d,
        name_d_one,
        stream_d,
        b"\x00" * 32,
    ]
    assert len(root_slots) == 16
    root_directory = b"".join(root_slots)
    assert len(root_directory) == SECTOR_SIZE

    total_sectors = 20
    image = bytearray(total_sectors * SECTOR_SIZE)
    header = c_exfat.EXFAT_HEADER(
        jump_boot=bytes([0xEB, 0x76, 0x90]),
        fs_name=b"EXFAT   ",
        fat32=b"\x00" * 53,
        volume_offset=0,
        volume_sector_count=total_sectors,
        fat_sector=1,
        fat_sector_count=1,
        cluster_heap_sector=8,
        cluster_heap_count=10,
        root_dir_cluster=2,
        volume_serial=0xC0FE1234,
        fs_version_min=0,
        fs_version_maj=1,
        volume_flags=0,
        bytes_per_sector_exp=9,
        sectors_per_cluster_exp=0,
        number_of_fats=1,
        drive_select=0x80,
        percent_inuse=0,
        zeros_2=b"\x00" * 7,
        boot_code=b"\x00" * 390,
        boot_signature=0xAA55,
    )
    image[0:SECTOR_SIZE] = header.dumps()

    fat = bytearray(SECTOR_SIZE)
    fat[0:4] = struct.pack("<I", 0xFFFFFFF8)
    fat[4:8] = struct.pack("<I", 0xFFFFFFFF)
    for cluster in range(2, 12):
        fat[cluster * 4 : cluster * 4 + 4] = struct.pack("<I", 0xFFFFFFFF)
    image[SECTOR_SIZE : 2 * SECTOR_SIZE] = fat
    image[8 * SECTOR_SIZE : 9 * SECTOR_SIZE] = root_directory
    image[9 * SECTOR_SIZE : 9 * SECTOR_SIZE + len(data_a)] = data_a
    image[10 * SECTOR_SIZE : 10 * SECTOR_SIZE + len(data_b)] = data_b
    image[11 * SECTOR_SIZE : 11 * SECTOR_SIZE + len(data_target)] = data_target
    image[12 * SECTOR_SIZE : 12 * SECTOR_SIZE + len(data_reordered)] = data_reordered

    registered = [name_a, name_b, name_target, name_reordered]
    return bytes(image), registered, contents


def test_camera_manifest_issues_independent_receipts_and_holds_candidate() -> None:
    image, registered, contents = build_camera_exfat_image()
    before = sha256(image)
    fs = ExFAT(BytesIO(image))

    report = reconcile_exfat(fs, registered)
    after = sha256(image)

    assert before == after
    assert report.evidence_kind == EvidenceKind.EXFAT_SET.value
    assert report.missing == ()
    assert set(report.receipt_names) == {
        "CAM_001.JPG",
        "CAM_002.TXT",
        "CAM_005_REORDER.JPG",
    }

    receipts = {receipt.registered_name: receipt for receipt in report.receipts}
    expected_offsets = {
        "CAM_001.JPG": [32, 64, 96],
        "CAM_002.TXT": [128, 160, 192],
        "CAM_005_REORDER.JPG": [384, 448, 416, 352],
    }
    for name, data in contents.items():
        if name == "CAM_003_RECOVERED.JPG":
            continue
        receipt = receipts[name]
        assert receipt.bytes_read == len(data)
        assert receipt.sha256 == sha256(data)
        assert receipt.match_rule == "exact_utf16_name"
        assert [position.offset for position in receipt.positions] == expected_offsets[name]

    reordered_receipt = receipts["CAM_005_REORDER.JPG"]
    reordered_set = next(item for item in report.exfat_sets if item.set_id == reordered_receipt.set_id)
    assert reordered_set.confidence == Confidence.VERIFIED.value
    assert reordered_set.assembly == "checksum_reassembled_after_reorganization"
    assert reordered_set.checksum_valid is True
    assert reordered_set.name_hash_valid is True
    assert reordered_set.name == "CAM_005_REORDER.JPG"

    assert len(report.candidates) == 1
    candidate = report.candidates[0]
    assert candidate.registered_name == "CAM_003_RECOVERED.JPG"
    assert candidate.recovered_name == "CAM_003_RECOVERED.JPG"
    assert candidate.category == "entry_set_binding_unverified"
    assert candidate.set_ids
    assert "checksum" in candidate.reason
    assert "STREAM-0100" in candidate.stream_ids

    reads = {item.position.offset: item for item in report.stream_reads}
    assert reads[64].sha256 == sha256(contents["CAM_001.JPG"])
    assert reads[160].sha256 == sha256(contents["CAM_002.TXT"])
    assert reads[256].read_ok is True
    assert reads[256].sha256 == sha256(contents["CAM_003_RECOVERED.JPG"])
    assert reads[448].sha256 == sha256(contents["CAM_005_REORDER.JPG"])

    visible_texts = {item.text for item in report.visible_names}
    assert "CAM_003_RECOVERED.JPG" in visible_texts
    assert "CAM_003_RECOVER" in visible_texts

    serialized = json.loads(report.to_json())
    assert serialized["receipts"][0]["receipt_id"].startswith("RCPT-")
    assert serialized["candidates"][0]["candidate_id"].startswith("CAND-")


def test_manifest_accepts_expected_digest_and_rejects_bad_digest() -> None:
    image, _, contents = build_camera_exfat_image()
    fs = ExFAT(BytesIO(image))
    good = reconcile_exfat(fs, [{"name": "CAM_001.JPG", "sha256": sha256(contents["CAM_001.JPG"])}])
    assert good.receipt_names == {"CAM_001.JPG"}

    bad = reconcile_exfat(fs, [{"name": "CAM_001.JPG", "sha256": "0" * 64}])
    assert bad.receipts == ()
    assert len(bad.candidates) == 1
    assert bad.candidates[0].category == "verified_set_read_not_signed"

    with pytest.raises(IdentityManifestError):
        reconcile_exfat(fs, [{"filename": ""}])


def set_fat12_entry(fat: bytearray, cluster: int, value: int) -> None:
    offset = cluster + cluster // 2
    if cluster & 1:
        fat[offset] = (fat[offset] & 0x0F) | ((value << 4) & 0xF0)
        fat[offset + 1] = (value >> 4) & 0xFF
    else:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)


def fat_lfn_entry(name: str, short_bytes: bytes, ordinal: int = 0x41) -> bytes:
    encoded = name.encode("utf-16-le")
    checksum = fat_short_name_checksum(short_bytes)
    return c_fat.Ldirent(
        LDIR_Ord=ordinal,
        LDIR_Name1=encoded[0:10].ljust(10, b"\x00"),
        LDIR_Attr=c_fat.ATTR_LONG_NAME,
        LDIR_Type=0,
        LDIR_Chksum=checksum,
        LDIR_Name2=encoded[10:22].ljust(12, b"\x00"),
        LDIR_FstClusLO=0,
        LDIR_Name3=encoded[22:26].ljust(4, b"\x00"),
    ).dumps()


def build_fat_camera_image() -> tuple[bytes, list[str], dict[str, bytes]]:
    long_name = "CAM_LONG6.JPG"
    long_short = b"CAMLO~1 JPG"
    short_name = "CAM004.TXT"
    short_bytes = b"CAM004  TXT"
    long_data = b"FAT long-name verified data\n"
    short_data = b"FAT short-name verified data\n"
    contents = {long_name: long_data, short_name: short_data}

    total_sectors = 16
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
        BS_VolLab=b"CAMFAT     ",
        BS_FilSysType=b"FAT12   ",
    )
    image[: len(bpb.dumps())] = bpb.dumps()
    image[len(bpb.dumps()) : len(bpb.dumps()) + len(bpb16.dumps())] = bpb16.dumps()
    image[510:512] = b"\x55\xaa"

    fat = bytearray(SECTOR_SIZE)
    set_fat12_entry(fat, 0, 0xFF8)
    set_fat12_entry(fat, 1, 0xFFF)
    set_fat12_entry(fat, 2, 0xFFF)
    set_fat12_entry(fat, 3, 0xFFF)
    image[SECTOR_SIZE : 2 * SECTOR_SIZE] = fat
    image[2 * SECTOR_SIZE : 3 * SECTOR_SIZE] = fat

    volume_label = c_fat.Dirent(DIR_Name=b"CAMFAT     ", DIR_Attr=0x08).dumps()
    lfn = fat_lfn_entry(long_name, long_short)
    long_short_entry = c_fat.Dirent(
        DIR_Name=long_short,
        DIR_Attr=0x20,
        DIR_NTRes=0,
        DIR_CrtTimeTenth=0,
        DIR_CrtTime=0,
        DIR_CrtDate=0,
        DIR_LstAccDate=0,
        DIR_FstClusHI=0,
        DIR_WrtTime=0,
        DIR_WrtDate=0,
        DIR_FstClusLO=3,
        DIR_FileSize=len(long_data),
    ).dumps()
    short_entry = c_fat.Dirent(
        DIR_Name=short_bytes,
        DIR_Attr=0x20,
        DIR_NTRes=0,
        DIR_CrtTimeTenth=0,
        DIR_CrtTime=0,
        DIR_CrtDate=0,
        DIR_LstAccDate=0,
        DIR_FstClusHI=0,
        DIR_WrtTime=0,
        DIR_WrtDate=0,
        DIR_FstClusLO=2,
        DIR_FileSize=len(short_data),
    ).dumps()
    root = b"".join(
        [
            volume_label,
            lfn,
            long_short_entry,
            short_entry,
            b"\x00" * (SECTOR_SIZE - 4 * 32),
        ]
    )
    image[3 * SECTOR_SIZE : 4 * SECTOR_SIZE] = root
    image[4 * SECTOR_SIZE : 4 * SECTOR_SIZE + len(short_data)] = short_data
    image[5 * SECTOR_SIZE : 5 * SECTOR_SIZE + len(long_data)] = long_data
    return bytes(image), [long_name, short_name], contents


def test_fat_reconciliation_uses_separate_short_and_lfn_rules() -> None:
    image, registered, contents = build_fat_camera_image()
    fs = FATFS(BytesIO(image))
    report = reconcile_fat(fs, registered)

    assert report.evidence_kind == EvidenceKind.FAT_ENTRY.value
    assert report.missing == ()
    assert set(report.receipt_names) == {"CAM_LONG6.JPG", "CAM004.TXT"}
    receipts = {receipt.registered_name: receipt for receipt in report.receipts}
    assert receipts["CAM_LONG6.JPG"].sha256 == sha256(contents["CAM_LONG6.JPG"])
    assert receipts["CAM004.TXT"].sha256 == sha256(contents["CAM004.TXT"])

    long_entry = next(entry for entry in report.fat_entries if entry.name == "CAM_LONG6.JPG")
    assert long_entry.long_name == "CAM_LONG6.JPG"
    assert long_entry.short_name == "CAMLO~1.JPG"
    assert long_entry.lfn_checksum_valid is True
    assert long_entry.sequence_valid is True
    assert [position.offset for position in long_entry.long_positions] == [32]
    assert long_entry.short_position.offset == 64

    bad_lfn = bytearray(fat_lfn_entry("BAD_LONG.JPG", b"BAD~1   JPG"))
    bad_lfn[13] ^= 0xFF
    directory = BytesIO(bytes(bad_lfn) + c_fat.Dirent(DIR_Name=b"BAD~1   JPG", DIR_Attr=0x20).dumps() + b"\x00" * 32)
    scanned = scan_fat_directory(directory, "fat:test")
    assert len(scanned) == 1
    assert scanned[0].lfn_checksum_valid is False
    assert any("LFN checksum mismatch" in reason for reason in scanned[0].reasons)


def test_reconcile_dispatch_rejects_unknown_object() -> None:
    with pytest.raises(IdentityManifestError):
        reconcile_filesystem(object(), ["CAM_001.JPG"])
