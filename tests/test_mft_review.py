from __future__ import annotations

import io
import struct

from dissect.ntfs.mft import Mft, MftRecord
from dissect.ntfs.review import ReviewScope


def _resident_attribute(type_code: int, value: bytes, name: str = "", instance: int = 0) -> bytes:
    name_bytes = name.encode("utf-16-le")
    name_length = len(name_bytes) // 2
    name_offset = 0x18 if name_length else 0
    value_offset = 0x18
    if name_length:
        value_offset = (0x18 + len(name_bytes) + 7) // 8 * 8
    record_length = (value_offset + len(value) + 7) // 8 * 8

    buf = bytearray(record_length)
    struct.pack_into("<II", buf, 0, type_code, record_length)
    buf[8] = 0
    buf[9] = name_length
    struct.pack_into("<HHI", buf, 10, name_offset, 0, instance)
    struct.pack_into("<IH", buf, 0x10, len(value), value_offset)
    if name_length:
        buf[0x18 : 0x18 + len(name_bytes)] = name_bytes
    buf[value_offset : value_offset + len(value)] = value
    return bytes(buf)


def _file_name(name: str, parent: int = 5, parent_sequence: int = 1, flags: int = 1) -> bytes:
    encoded = name.encode("utf-16-le")
    buf = bytearray(0x42 + len(encoded))
    struct.pack_into("<IHH", buf, 0, parent, parent >> 32, parent_sequence)
    buf[0x40] = len(encoded) // 2
    buf[0x41] = flags
    buf[0x42:] = encoded
    return bytes(buf)


def _record(
    sequence: int,
    names: list[tuple[str, int, int, int]] = (),
    streams: list[tuple[str, bytes]] = (),
) -> bytes:
    """Build a small but structurally normal 1024-byte MFT record."""
    data = bytearray(1024)
    data[0:4] = b"FILE"
    struct.pack_into("<HH", data, 4, 0x30, 3)
    struct.pack_into("<HHHHII", data, 0x10, sequence, 1, 0x38, 1, 0, 1024)
    struct.pack_into("<HHH", data, 0x30, 0xAAAA, 0, 0)
    data[510:512] = b"\xaa\xaa"
    data[1022:1024] = b"\xaa\xaa"

    offset = 0x38
    instance = 0
    for name, parent, parent_sequence, flags in names:
        attr = _resident_attribute(0x30, _file_name(name, parent, parent_sequence, flags), instance=instance)
        data[offset : offset + len(attr)] = attr
        offset += len(attr)
        instance += 1

    for name, content in streams:
        attr = _resident_attribute(0x80, content, name=name, instance=instance)
        data[offset : offset + len(attr)] = attr
        offset += len(attr)
        instance += 1

    struct.pack_into("<II", data, offset, 0xFFFFFFFF, 0)
    struct.pack_into("<I", data, 0x18, offset + 8)
    return bytes(data)


def test_review_two_hard_links_and_streams() -> None:
    raw = _record(
        sequence=7,
        names=[
            ("alpha.txt", 5, 1, 1),
            ("beta.txt", 9, 3, 1),
            ("ALPHA~1.TXT", 5, 1, 2),
        ],
        streams=[("", b"default content"), ("receipt", b"named content")],
    )
    record = MftRecord.from_bytes(raw)

    observed = record.observe()
    assert observed.names == ["alpha.txt", "beta.txt", "ALPHA~1.TXT"]
    assert [name.namespace for name in observed.names] == ["ntfs", "ntfs", "dos"]
    assert observed.names.short == ["ALPHA~1.TXT"]
    assert observed.streams == ["", "receipt"]
    assert observed.streams.default.name == ""
    assert observed.sequence == 7

    mft = Mft(io.BytesIO(raw))
    receipt = mft.review(0)
    assert receipt.record_number == 0
    assert receipt.names == ["alpha.txt", "beta.txt", "ALPHA~1.TXT"]
    assert receipt.streams == ["", "receipt"]
    assert receipt.sequence == 7
    assert receipt.record_reused is False

    alternate = mft.review(0, names=["beta.txt"], streams=[""])
    assert alternate.sufficient is True
    assert alternate.matched_names == ["beta.txt"]


def test_name_disappearance_does_not_imply_stream_deletion() -> None:
    raw = _record(sequence=2, names=[], streams=[("", b"still here"), ("receipt", b"receipt")])
    receipt = Mft(io.BytesIO(raw)).review(0)

    assert receipt.names == []
    assert receipt.streams == ["", "receipt"]
    assert receipt.missing_name_evidence is True
    assert receipt.missing_object_content is False
    assert receipt.content_sufficient is True
    assert receipt.owed == "name"
    assert receipt.sufficient is False


def test_dos_alias_is_only_name_material_when_approved() -> None:
    raw = _record(sequence=3, names=[("FILE~1.TXT", 5, 1, 2)], streams=[("", b"content")])
    mft = Mft(io.BytesIO(raw))

    excluded = mft.review(0, ReviewScope(include_dos=False))
    assert excluded.missing_name_evidence is True
    assert excluded.missing_object_content is False
    assert excluded.owed == "name"

    approved = mft.review(0, names=["FILE~1.TXT"])
    assert approved.sufficient is True


def test_same_number_new_generation_is_reported_separately() -> None:
    raw = _record(sequence=8, names=[("new.txt", 5, 1, 1)], streams=[("", b"new content")])
    mft = Mft(io.BytesIO(raw))

    receipt = mft.review((0, 7))
    assert receipt.sequence == 8
    assert receipt.expected_sequence == 7
    assert receipt.record_reused is True
    assert receipt.missing_name_evidence is False
    assert receipt.missing_object_content is False
    assert receipt.owed == "identity"
    assert receipt.missing_material == []
    assert receipt.sufficient is False


def test_receipt_separates_missing_name_from_missing_content() -> None:
    raw = _record(sequence=4, names=[("kept.txt", 5, 1, 1)], streams=[("", b"present")])
    mft = Mft(io.BytesIO(raw))

    missing_name = mft.review(0, names=["absent.txt"], streams=[""])
    assert missing_name.missing_name_evidence is True
    assert missing_name.missing_object_content is False
    assert missing_name.owed == "name"
    assert "name_material" in missing_name.missing_material
    assert "object_content" not in missing_name.missing_material

    missing_content = mft.review(0, names=["kept.txt"], streams=["absent-stream"])
    assert missing_content.missing_name_evidence is False
    assert missing_content.missing_object_content is True
    assert missing_content.owed == "content"
    assert "object_content" in missing_content.missing_material
    assert "name_material" not in missing_content.missing_material

    both = mft.review(0, names=["absent.txt"], streams=["absent-stream"])
    assert both.missing_name_evidence is True
    assert both.missing_object_content is True
    assert both.owed == "both"
