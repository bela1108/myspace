from __future__ import annotations

import io
import struct
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING

from dissect.fat import (
    CloneCredential,
    CloneReviewService,
    ExFAT,
    FATFS,
    PathEvidence,
    compare_credentials,
)

if TYPE_CHECKING:
    from collections.abc import Mapping


def _dir_entry(name: str, attr: int = 0, first_cluster: int = 0, size: int = 0) -> bytes:
    entry = bytearray(32)
    entry[0:11] = name.ljust(11).encode("ascii")
    entry[11] = attr
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def _fat12_image(*, label: str, serial: int, alter_boot_label: bool = True) -> io.BytesIO:
    image = bytearray(100 * 512)

    image[0:3] = b"\xEB\x3C\x90"
    image[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", image, 11, 512)
    image[13] = 1
    struct.pack_into("<H", image, 14, 1)
    image[16] = 1
    struct.pack_into("<H", image, 17, 16)
    struct.pack_into("<H", image, 19, 100)
    image[21] = 0xF8
    struct.pack_into("<H", image, 22, 1)
    struct.pack_into("<I", image, 28, 100)

    serial_offset = 39
    struct.pack_into("<I", image, serial_offset, serial)
    boot_label = b"CHANGED" if alter_boot_label else label.encode("ascii")
    image[43:54] = boot_label.ljust(11, b" ")
    image[54:62] = b"FAT12   "
    image[510:512] = b"\x55\xAA"

    fat_pairs = [
        (0xFF8, 0xFFF),
        (0xFFF, 0xFFF),
    ]
    for index, (left, right) in enumerate(fat_pairs):
        packed = left | (right << 12)
        byte_offset = 1 * 512 + index * 3
        image[byte_offset : byte_offset + 3] = packed.to_bytes(3, "little")

    root_offset = 2 * 512
    root_entries = [
        _dir_entry(label, attr=0x08),
        _dir_entry("EVIDENCETXT", first_cluster=2, size=5),
        _dir_entry("SUBDIR    ", attr=0x10, first_cluster=3),
    ]
    for index, entry in enumerate(root_entries):
        image[root_offset + index * 32 : root_offset + (index + 1) * 32] = entry

    subdir_offset = 4 * 512
    subdir_entries = [
        _dir_entry(".          ", attr=0x10, first_cluster=3),
        _dir_entry("..         ", attr=0x10, first_cluster=0),
        _dir_entry("LOG     TXT", first_cluster=0, size=0),
    ]
    for index, entry in enumerate(subdir_entries):
        image[subdir_offset + index * 32 : subdir_offset + (index + 1) * 32] = entry

    data_offset = 3 * 512
    image[data_offset : data_offset + 5] = b"prove"
    return io.BytesIO(bytes(image))


def test_capture_and_verify_relabelled_true_copy() -> None:
    source = FATFS(_fat12_image(label="MASTER", serial=0x12345678, alter_boot_label=False))
    relabelled = FATFS(_fat12_image(label="RELABEL", serial=0x12345678))

    service = CloneReviewService()
    credential = service.capture(source).credential
    result = service.verify(credential, relabelled)

    assert result.matched is True
    assert result.allowed_changes == ("volume_labels",)
    assert result.mismatches == ()
    assert credential.volume_serial == 0x12345678
    assert credential.path_index["EVIDENCE.TXT"].content_digest == (
        "52dabec3560592b39f9415c8caf022b1953da960c59de8d40300709fbe4c5077"
    )
    assert set(credential.path_index) == {"EVIDENCE.TXT", "SUBDIR", "SUBDIR\\LOG.TXT"}


def test_same_label_other_volume_is_rejected_by_logical_evidence() -> None:
    source = FATFS(_fat12_image(label="MASTER", serial=0x12345678, alter_boot_label=False))
    other = FATFS(_fat12_image(label="MASTER", serial=0x87654321, alter_boot_label=False))

    service = CloneReviewService()
    credential = service.capture(source).credential
    result = service.verify(credential, other)

    assert result.matched is False
    assert result.allowed_changes == ()
    assert "volume_serial" in result.mismatches


def test_changed_file_content_invalidates_reused_path_index() -> None:
    source = FATFS(_fat12_image(label="MASTER", serial=0x12345678, alter_boot_label=False))
    tampered_image = _fat12_image(label="MASTER", serial=0x12345678, alter_boot_label=False)
    tampered_image.getbuffer()[3 * 512 : 3 * 512 + 5] = b"tampe"
    tampered = FATFS(tampered_image)

    service = CloneReviewService()
    result = service.verify(service.capture(source).credential, tampered)

    assert result.matched is False
    assert "path_index" in result.mismatches
    assert "path_index_digest" in result.mismatches


def test_credential_roundtrip_and_reusable_path_index() -> None:
    filesystem = FATFS(_fat12_image(label="MASTER", serial=0x12345678, alter_boot_label=False))
    service = CloneReviewService()
    credential = service.capture(filesystem).credential
    restored = CloneCredential.from_dict(credential.to_dict())

    assert restored == credential
    assert isinstance(credential.volume_labels, MappingProxyType)
    assert isinstance(credential.geometry, MappingProxyType)
    assert isinstance(credential.path_index, MappingProxyType)

    changed_path_index: Mapping[str, PathEvidence] = {
        path: replace(evidence, content_digest="changed" if not evidence.is_directory else evidence.content_digest)
        for path, evidence in credential.path_index.items()
    }
    changed = CloneCredential(
        filesystem=credential.filesystem,
        volume_serial=credential.volume_serial,
        volume_labels=dict(credential.volume_labels),
        boot=credential.boot,
        geometry=dict(credential.geometry),
        path_index=changed_path_index,
        path_index_digest="changed",
    )
    result = compare_credentials(credential, changed)

    assert result.matched is False
    assert "path_index" in result.mismatches
    assert "path_index_digest" in result.mismatches


def test_exfat_relabel_is_allowed_while_logical_index_matches() -> None:
    source = _exfat_filesystem(label="MASTER", serial=0x12345678)
    relabelled = _exfat_filesystem(label="RELABEL", serial=0x12345678)

    service = CloneReviewService()
    result = service.verify(service.capture(source).credential, relabelled)

    assert result.matched is True
    assert result.allowed_changes == ("volume_labels",)
    assert result.credential.path_index["EVIDENCE.TXT"].content_digest == (
        "52dabec3560592b39f9415c8caf022b1953da960c59de8d40300709fbe4c5077"
    )


def _exfat_filesystem(*, label: str, serial: int) -> ExFAT:
    filesystem = ExFAT.__new__(ExFAT)
    filesystem.filesystem = io.BytesIO(b"\x00" * 512 * 12)
    filesystem.sector_size = 512
    filesystem.cluster_size = 512
    filesystem.cluster_count = 64
    filesystem.root_dir_cluster = 5
    filesystem.root_dir_sector = 80
    filesystem.volume_serial = serial
    filesystem.volume_id = f"{serial:x}"
    filesystem.volume_label = label

    flags = SimpleNamespace(not_fragmented=True)
    stream = SimpleNamespace(flags=flags, location=6, data_length=5)
    metadata = SimpleNamespace(
        attributes=SimpleNamespace(read_only=False, hidden=False, system=False, directory=False, archive=False),
        create_time=1,
        modified_time=2,
        access_time=3,
    )
    file_entry = SimpleNamespace(stream=stream, metadata=metadata)
    filesystem.files = {"/": (None, {"EVIDENCE.TXT": (file_entry, None)})}

    def runlist(starting_cluster: int, not_fragmented: bool = True, size: int | None = None) -> list[tuple[int, int]]:
        return [(81, 1)]

    filesystem.runlist = runlist
    filesystem.filesystem.seek(81 * 512)
    filesystem.filesystem.write(b"prove")
    return filesystem
