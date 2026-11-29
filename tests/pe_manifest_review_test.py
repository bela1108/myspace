import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pefile
import pe_manifest_review as pmr


def make_pe(virtual_size, raw_size, payload=b""):
    """Build a minimal, valid PE32+ image with a single read-only .data
    section and no executable logic: AddressOfEntryPoint is 0 and the
    section carries no EXECUTE characteristic."""
    data = bytearray(0x200 + raw_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    # COFF header: AMD64, 1 section, no symbols, 0xF0-byte optional header.
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    # Optional header (PE32+); AddressOfEntryPoint (0x98 + 16) stays 0.
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<II", data, 0x98 + 32, 0x1000, 0x200)
    size_of_image = -(-(0x1000 + max(virtual_size, 1)) // 0x1000) * 0x1000
    struct.pack_into("<II", data, 0x98 + 56, size_of_image, 0x200)
    struct.pack_into("<I", data, 0x98 + 108, 16)
    # Section header: .data, read-only initialized data, no code.
    section_header = 0x98 + 0xF0
    data[section_header : section_header + 8] = b".data\0\0\0"
    struct.pack_into(
        "<IIII", data, section_header + 8, virtual_size, 0x1000, raw_size, 0x200
    )
    struct.pack_into("<I", data, section_header + 36, 0x40000040)
    data[0x200 : 0x200 + len(payload)] = payload
    return bytes(data)


def test_samples_have_no_executable_logic():
    for data in (make_pe(0x200, 0x200), make_pe(0x1000, 0x200)):
        with pefile.PE(data=data) as pe:
            assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0
            section = pe.sections[0]
            assert not section.IMAGE_SCN_MEM_EXECUTE
            assert not section.IMAGE_SCN_CNT_CODE


def test_sample_fully_backed():
    """Sample A: declared range equals the file-backed range."""
    payload = bytes(range(256)) * 2
    data = make_pe(0x200, 0x200, payload)
    with pefile.PE(data=data) as pe:
        report = pmr.review(
            pe,
            [pmr.ManifestEntry("obs-data", ".data", 0x1000, 0x200)],
            source="sample-a.pe",
        )
        (result,) = report.entries
        assert result.verdict is pmr.Verdict.BACKED
        assert result.missing == ()
        assert not report.needs_supplementation
        text = pmr.render_report(report)
        assert "no supplementation required" in text
        # The review must not modify the image.
        assert pe.write() == data


def test_sample_logical_extension():
    """Sample B: VirtualSize > SizeOfRawData, one manifest entry falls
    entirely in the logical extension (loader zero-fill)."""
    data = make_pe(0x1000, 0x200, b"\xAA" * 0x200)
    with pefile.PE(data=data) as pe:
        entries = [
            pmr.ManifestEntry("obs-raw", ".data", 0x1000, 0x200),
            pmr.ManifestEntry("obs-tail", ".data", 0x1200, 0x100),
        ]
        report = pmr.review(pe, entries, source="sample-b.pe")
        by_id = {result.entry.entry_id: result for result in report.entries}
        assert by_id["obs-raw"].verdict is pmr.Verdict.BACKED
        tail = by_id["obs-tail"]
        assert tail.verdict is pmr.Verdict.LOGICAL_ONLY
        assert tail.missing == ((0x1200, 0x1300),)

        text = pmr.render_report(report)
        # The four aspects are reported separately.
        assert "declared range (RVA)" in text
        assert "file-backed range (RVA)" in text
        assert "Release manifest entries" in text
        assert ".data" in text
        # The logical tail is shown as distinct from the file-backed range.
        assert "0x00001200-0x00002000" in text
        # The report states the shortfall is not the same batch of bytes.
        assert "logical extension" in text
        assert "NOT part of the existing file bytes" in text
        assert "different" in text and "provenance" in text
        assert pe.write() == data


def test_partially_backed_entry():
    data = make_pe(0x1000, 0x200, b"\xBB" * 0x200)
    with pefile.PE(data=data) as pe:
        report = pmr.review(
            pe, [pmr.ManifestEntry("obs-span", ".data", 0x1100, 0x200)]
        )
        (result,) = report.entries
        assert result.verdict is pmr.Verdict.PARTIALLY_BACKED
        assert result.missing == ((0x1200, 0x1300),)


def test_unmapped_entry():
    data = make_pe(0x200, 0x200, b"\xCC" * 0x200)
    with pefile.PE(data=data) as pe:
        report = pmr.review(
            pe, [pmr.ManifestEntry("obs-nowhere", ".data", 0x4000, 0x100)]
        )
        (result,) = report.entries
        assert result.verdict is pmr.Verdict.UNMAPPED
        assert result.missing == ((0x4000, 0x4100),)


def test_section_name_mismatch_is_noted():
    data = make_pe(0x200, 0x200, b"\xDD" * 0x200)
    with pefile.PE(data=data) as pe:
        report = pmr.review(
            pe, [pmr.ManifestEntry("obs-wrong", ".rdata", 0x1000, 0x100)]
        )
        (result,) = report.entries
        assert result.verdict is pmr.Verdict.BACKED
        assert any("'.rdata'" in note for note in result.notes)


def _demo():
    """Print the review reports for the two demonstration samples."""
    payload = bytes(range(256)) * 2
    with pefile.PE(data=make_pe(0x200, 0x200, payload)) as pe:
        report = pmr.review(
            pe,
            [pmr.ManifestEntry("obs-data", ".data", 0x1000, 0x200)],
            source="sample-a.pe",
        )
        print(pmr.render_report(report))
    print()
    with pefile.PE(data=make_pe(0x1000, 0x200, b"\xAA" * 0x200)) as pe:
        entries = [
            pmr.ManifestEntry("obs-raw", ".data", 0x1000, 0x200),
            pmr.ManifestEntry("obs-tail", ".data", 0x1200, 0x100),
        ]
        report = pmr.review(pe, entries, source="sample-b.pe")
        print(pmr.render_report(report))


if __name__ == "__main__":
    _demo()
