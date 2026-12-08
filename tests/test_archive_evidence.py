from __future__ import annotations

import hashlib
import json
import tracemalloc
from dataclasses import dataclass
from pathlib import Path

import pytest
import xmltodict

import archive_evidence as ae

MIB = 1024 * 1024
CR = chr(13)
LF = chr(10)
CRLF = CR + LF

MULTIBYTE_WORDS = (
    "标签",
    "证据",
    "証拠",
    "증거",
    "دليل",
    "доказательство",
    "Évidence",
    "😀",
    "αβγ",
    "中文-日本語-한국어",
)
LINE_ENDINGS = (LF, CRLF, CR)


@dataclass(frozen=True)
class ShortCase:
    index: int
    encoding: str
    eol: str
    xml: str
    raw: bytes
    first_id: str
    second_id: str
    label_a: str
    label_b: str
    evidence_a: str
    evidence_b: str
    record_xml_a: str
    record_xml_b: str

    @property
    def fragment_codec(self) -> str:
        return "utf-8" if self.encoding == "utf-8" else "utf-16-le"

    @property
    def span_encoding(self) -> str:
        return "utf-8" if self.encoding == "utf-8" else "utf-16-le-bom"


def build_short_cases() -> list[ShortCase]:
    cases: list[ShortCase] = []
    for index in range(60):
        word = MULTIBYTE_WORDS[index % len(MULTIBYTE_WORDS)]
        eol = LINE_ENDINGS[index % len(LINE_ENDINGS)]
        encoding = "utf-8" if index % 2 == 0 else "utf-16"
        declaration_encoding = "UTF-8" if encoding == "utf-8" else "UTF-16"

        first_id = f"case-{index:02d}-a"
        second_id = f"case-{index:02d}-b"
        label_a = f"{word} 标签 A {index}"
        label_b = f"{word} 标签 B {index}"
        evidence_a = f"甲 {word}{eol} 乙 {index}"
        evidence_b = f"丙 {word}{eol} 丁 😀 {index}"

        record_xml_a = (
            f'<record id="{first_id}">'
            f"<label>{label_a}</label>"
            f'<evidence id="ev-a-{index:02d}"><content>{evidence_a}</content></evidence>'
            "</record>"
        )
        record_xml_b = (
            f'<record id="{second_id}">'
            f"<label>{label_b}</label>"
            f'<evidence id="ev-b-{index:02d}"><content>{evidence_b}</content></evidence>'
            "</record>"
        )
        xml = (
            f'<?xml version="1.0" encoding="{declaration_encoding}"?>'
            "<archive>" + record_xml_a + record_xml_b + "</archive>"
        )
        raw = xml.encode(encoding)
        cases.append(
            ShortCase(
                index=index,
                encoding=encoding,
                eol=eol,
                xml=xml,
                raw=raw,
                first_id=first_id,
                second_id=second_id,
                label_a=label_a,
                label_b=label_b,
                evidence_a=evidence_a,
                evidence_b=evidence_b,
                record_xml_a=record_xml_a,
                record_xml_b=record_xml_b,
            )
        )
    return cases


SHORT_CASES = build_short_cases()


def normalized_line_endings(text: str) -> str:
    return text.replace(CRLF, LF).replace(CR, LF)


def expected_span(raw: bytes, fragment: str, case: ShortCase) -> ae.ByteSpan:
    expected_bytes = fragment.encode(case.fragment_codec)
    position = raw.find(expected_bytes)
    assert position >= 0, f"expected fragment not found for case {case.index}"
    return ae.ByteSpan(position, position + len(expected_bytes), case.span_encoding)


def test_sixty_cases_cover_multibyte_text_and_line_endings() -> None:
    assert len(SHORT_CASES) == 60
    assert {case.encoding for case in SHORT_CASES} == {"utf-8", "utf-16"}
    assert sum(case.encoding == "utf-8" for case in SHORT_CASES) == 30
    assert sum(case.encoding == "utf-16" for case in SHORT_CASES) == 30
    assert {case.eol for case in SHORT_CASES} == {LF, CRLF, CR}
    for case in SHORT_CASES:
        assert any(ord(character) > 127 for character in case.xml)
        assert case.eol in case.xml
        assert (
            case.raw.startswith(
                {
                    "utf-8": bytes((0x3C, 0x3F, 0x78, 0x6D)),
                    "utf-16": bytes((0xFF, 0xFE)),
                }[case.encoding]
            )
            or case.encoding == "utf-8"
        )


@pytest.mark.parametrize(
    "case", SHORT_CASES, ids=lambda case: f"case-{case.index:02d}-{case.encoding}"
)
def test_short_case_semantics_and_exact_ranges(case: ShortCase) -> None:
    decoded = case.raw.decode("utf-8" if case.encoding == "utf-8" else "utf-16")
    parsed = xmltodict.parse(decoded)
    expected_records = parsed["archive"]["record"]
    assert [record["@id"] for record in expected_records] == [
        case.first_id,
        case.second_id,
    ]

    records = ae.scan_archive(case.raw, chunk_size=5)
    assert [record.status for record in records] == [ae.COMPLETE, ae.COMPLETE]
    assert [record.record_id for record in records] == [
        case.first_id,
        case.second_id,
    ]
    assert records[0].label == case.label_a
    assert records[1].label == case.label_b
    assert records[0].references[0].role == "label"

    first_evidence = next(
        reference for reference in records[0].references if reference.role == "evidence"
    )
    second_evidence = next(
        reference for reference in records[1].references if reference.role == "evidence"
    )
    assert first_evidence.text == normalized_line_endings(case.evidence_a)
    assert second_evidence.text == normalized_line_endings(case.evidence_b)

    assert records[0].span == expected_span(case.raw, case.record_xml_a, case)
    assert records[1].span == expected_span(case.raw, case.record_xml_b, case)

    label_a_reference = next(
        reference for reference in records[0].references if reference.name == "label"
    )
    label_b_reference = next(
        reference for reference in records[1].references if reference.name == "label"
    )
    assert label_a_reference.span == expected_span(
        case.raw, f"<label>{case.label_a}</label>", case
    )
    assert label_b_reference.span == expected_span(
        case.raw, f"<label>{case.label_b}</label>", case
    )

    evidence_a_fragment = (
        f'<evidence id="ev-a-{case.index:02d}">'
        f"<content>{case.evidence_a}</content></evidence>"
    )
    evidence_b_fragment = (
        f'<evidence id="ev-b-{case.index:02d}">'
        f"<content>{case.evidence_b}</content></evidence>"
    )
    assert first_evidence.span == expected_span(case.raw, evidence_a_fragment, case)
    assert second_evidence.span == expected_span(case.raw, evidence_b_fragment, case)

    verification = ae.verify_archive_record(case.raw, records[0])
    assert len(verification.references) == len(records[0].references)
    assert (
        verification.record_span.sha256
        == hashlib.sha256(
            case.raw[records[0].span.start : records[0].span.end]
        ).hexdigest()
    )


def test_utf8_and_bom_utf16_have_identical_record_identity() -> None:
    xml = (
        '<?xml version="1.0" encoding="ENCODING"?>'
        "<archive>"
        '<record id="shared-record">'
        "<label>同一证据标签 α 😀</label>"
        '<evidence id="shared-evidence"><content>第一行'
        + CRLF
        + "第二行</content></evidence>"
        "</record>"
        "</archive>"
    )
    utf8 = xml.replace("ENCODING", "UTF-8").encode("utf-8")
    utf16 = xml.replace("ENCODING", "UTF-16").encode("utf-16")

    utf8_records = ae.scan_archive(utf8, chunk_size=7)
    utf16_records = ae.scan_archive(utf16, chunk_size=7)
    assert len(utf8_records) == len(utf16_records) == 1
    utf8_record = utf8_records[0]
    utf16_record = utf16_records[0]

    assert utf8_record.identity == utf16_record.identity == "shared-record"
    assert utf8_record.content_fingerprint == utf16_record.content_fingerprint
    assert [reference.name for reference in utf8_record.references] == [
        reference.name for reference in utf16_record.references
    ]
    assert utf8_record.span.encoding == "utf-8"
    assert utf16_record.span.encoding == "utf-16-le-bom"
    assert utf16_record.span.length > utf8_record.span.length

    for source, record in ((utf8, utf8_record), (utf16, utf16_record)):
        verification = ae.verify_archive_record(source, record)
        assert len(verification.references) == 3
        label_check = verification.references[0]
        assert "同一证据标签" in label_check.decoded
        evidence_check = next(
            check
            for check, reference in zip(
                verification.references, record.references, strict=True
            )
            if reference.role == "evidence"
        )
        expected_crlf = CRLF.encode("utf-8" if source is utf8 else "utf-16-le")
        assert expected_crlf in evidence_check.raw


@pytest.mark.parametrize(
    ("span_encoding", "raw", "crlf_codec"),
    [
        (
            "utf-8-bom",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<archive><record id='bom-record'><label>BOM 标签 α</label>"
                "<evidence><content>第一行" + CRLF + "第二行</content></evidence>"
                "</record></archive>"
            ).encode("utf-8-sig"),
            "utf-8",
        ),
        (
            "utf-16-le-bom",
            (
                '<?xml version="1.0" encoding="UTF-16"?>'
                "<archive><record id='bom-record'><label>BOM 标签 α</label>"
                "<evidence><content>第一行" + CRLF + "第二行</content></evidence>"
                "</record></archive>"
            ).encode("utf-16"),
            "utf-16-le",
        ),
        (
            "utf-16-be-bom",
            b"\xfe\xff"
            + (
                '<?xml version="1.0" encoding="UTF-16"?>'
                "<archive><record id='bom-record'><label>BOM 标签 α</label>"
                "<evidence><content>第一行" + CRLF + "第二行</content></evidence>"
                "</record></archive>"
            ).encode("utf-16-be"),
            "utf-16-be",
        ),
    ],
    ids=["utf-8-bom", "utf-16-le-bom", "utf-16-be-bom"],
)
def test_bom_variants_share_identity_and_byte_ranges(
    span_encoding: str, raw: bytes, crlf_codec: str
) -> None:
    logical = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<archive><record id='bom-record'><label>BOM 标签 α</label>"
        "<evidence><content>第一行" + CRLF + "第二行</content></evidence>"
        "</record></archive>"
    )
    baseline = ae.scan_archive(logical.encode("utf-8"), chunk_size=7)[0]
    records = ae.scan_archive(raw, chunk_size=3)

    assert len(records) == 1
    record = records[0]
    assert record.status == ae.COMPLETE
    assert record.identity == baseline.identity == "bom-record"
    assert record.content_fingerprint == baseline.content_fingerprint
    assert record.span.encoding == span_encoding

    verification = ae.verify_archive_record(raw, record)
    assert len(verification.references) == 3
    label_check = verification.references[0]
    assert "BOM 标签 α" in label_check.decoded
    evidence_check = next(
        check
        for check, reference in zip(
            verification.references, record.references, strict=True
        )
        if reference.role == "evidence"
    )
    assert CRLF.encode(crlf_codec) in evidence_check.raw


def test_all_cut_points_for_sixty_short_inputs() -> None:
    for case in SHORT_CASES:
        baseline = ae.scan_archive(case.raw, chunk_size=17)
        assert len(baseline) == 2

        for cut in range(1, len(case.raw)):
            scanner = ae.ArchiveEvidenceScanner(chunk_size=4096)
            first = scanner.feed(case.raw[:cut])
            second = scanner.feed(case.raw[cut:])
            pending = scanner.finish()
            records = first + second

            assert pending is None
            assert records == baseline
            assert scanner.last_complete == baseline[-1]
            for record in records:
                ae.verify_archive_record(case.raw, record)


def test_prefix_cut_points_report_pending_and_retain_last_complete() -> None:
    for case in SHORT_CASES:
        baseline = ae.scan_archive(case.raw, chunk_size=17)
        last_record = baseline[-1]
        record_marker_length = len(
            f"<{ae.DEFAULT_RECORD_TAG}".encode(case.fragment_codec)
        )

        for cut in range(1, len(case.raw) + 1):
            scanner = ae.ArchiveEvidenceScanner(chunk_size=4096)
            completed = scanner.feed(case.raw[:cut])
            pending = scanner.finish()

            expected_last = None
            for record in baseline:
                if record.span.end <= cut:
                    expected_last = record
            if expected_last is None:
                assert scanner.last_complete is None
            else:
                assert scanner.last_complete is not None
                assert scanner.last_complete.identity == expected_last.identity

            inside_record = next(
                (
                    record
                    for record in baseline
                    if record.span.start < cut < record.span.end
                ),
                None,
            )
            if inside_record is None:
                assert pending is None
                assert scanner.pending is None
            else:
                assert scanner.parse_error is not None
                marker_is_complete = (
                    cut >= inside_record.span.start + record_marker_length
                )
                if marker_is_complete:
                    assert pending is not None
                    assert pending.status == ae.PENDING_REVIEW
                    assert pending.span.start == inside_record.span.start
                    assert pending.span.end == cut
                    assert pending.reason
                    if pending.record_id is not None:
                        assert pending.record_id == inside_record.record_id
                else:
                    assert pending is None
                assert all(record.status == ae.COMPLETE for record in completed)

        assert scanner.last_complete is not None
        assert scanner.last_complete.identity == last_record.identity


def test_invalid_trailing_record_is_pending_and_keeps_previous_complete() -> None:
    valid_prefix = (
        "<archive>"
        '<record id="ok"><label>完整</label></record>'
        '<record id="broken"><label>'
    )
    data = (
        valid_prefix.encode("utf-8")
        + bytes([0xFF])
        + "</label></record></archive>".encode("utf-8")
    )
    scanner = ae.ArchiveEvidenceScanner()
    completed = scanner.feed(data)
    pending = scanner.finish()

    assert [record.record_id for record in completed] == ["ok"]
    assert scanner.last_complete is not None
    assert scanner.last_complete.record_id == "ok"
    assert pending is not None
    assert pending.status == ae.PENDING_REVIEW
    assert pending.record_id == "broken"
    assert pending.reason

    streamed = ae.scan_archive(data)
    assert [record.status for record in streamed] == [
        ae.COMPLETE,
        ae.PENDING_REVIEW,
    ]
    assert streamed[0].identity == "ok"


def test_entity_expansion_remains_disabled() -> None:
    data = (
        b'<!DOCTYPE archive [<!ENTITY example "expanded">]>'
        b"<archive><record id='entity'><label>&example;</label></record></archive>"
    )
    with pytest.raises(ae.ArchiveEvidenceError, match="entity expansion is disabled"):
        ae.scan_archive(data)


def test_chunk_size_cannot_exceed_memory_budget() -> None:
    with pytest.raises(ValueError, match="chunk_size"):
        ae.ArchiveEvidenceScanner(chunk_size=3 * MIB, max_extra_bytes=2 * MIB)


class CountingReader:
    def __init__(self, path: Path):
        self.handle = path.open("rb")
        self.read_sizes: list[int] = []
        self.full_reads = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            self.full_reads += 1
            return self.handle.read()
        self.read_sizes.append(size)
        return self.handle.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.handle.seek(offset, whence)

    def close(self) -> None:
        self.handle.close()


def build_large_archive(path: Path) -> list[dict[str, object]]:
    target_size = 24 * MIB
    expected: list[dict[str, object]] = []
    header = '<?xml version="1.0" encoding="UTF-8"?>' + LF + "<archive>" + LF
    footer = LF + "</archive>" + LF

    def record_xml(index: int, padding_length: int) -> str:
        word = MULTIBYTE_WORDS[index % len(MULTIBYTE_WORDS)]
        eol = LINE_ENDINGS[index % len(LINE_ENDINGS)]
        padding = "a" * padding_length
        return (
            f'<record id="big-{index:05d}">'
            f"<label>{word}-{index}</label>"
            f'<evidence id="ev-big-{index:05d}">'
            f"<content>{padding}{eol}{word} {index}</content>"
            "</evidence></record>"
        )

    with path.open("wb") as output:
        output.write(header.encode("utf-8"))

        for index in range(2072):
            padding_length = 12000
            xml = record_xml(index, padding_length)
            raw = xml.encode("utf-8")
            start = output.tell()
            output.write(raw)
            end = output.tell()

            word = MULTIBYTE_WORDS[index % len(MULTIBYTE_WORDS)]
            label_fragment = f"<label>{word}-{index}</label>".encode("utf-8")
            evidence_fragment = (
                f'<evidence id="ev-big-{index:05d}">'
                f'<content>{"a" * padding_length}{LINE_ENDINGS[index % 3]}{word} {index}</content>'
                "</evidence>"
            ).encode("utf-8")
            label_position = raw.find(label_fragment)
            evidence_position = raw.find(evidence_fragment)
            assert label_position >= 0
            assert evidence_position >= 0
            expected.append(
                {
                    "id": f"big-{index:05d}",
                    "start": start,
                    "end": end,
                    "label_start": start + label_position,
                    "label_end": start + label_position + len(label_fragment),
                    "evidence_start": start + evidence_position,
                    "evidence_end": start + evidence_position + len(evidence_fragment),
                }
            )

        footer_bytes = footer.encode("utf-8")
        final_index = 2072
        fixed_length = len(record_xml(final_index, 0).encode("utf-8"))
        available_for_final = target_size - output.tell() - len(footer_bytes)
        padding_length = available_for_final - fixed_length
        assert padding_length > 0
        final_raw = record_xml(final_index, padding_length).encode("utf-8")
        assert len(final_raw) == available_for_final

        start = output.tell()
        output.write(final_raw)
        end = output.tell()
        word = MULTIBYTE_WORDS[final_index % len(MULTIBYTE_WORDS)]
        label_fragment = f"<label>{word}-{final_index}</label>".encode("utf-8")
        evidence_fragment = (
            f'<evidence id="ev-big-{final_index:05d}">'
            f'<content>{"a" * padding_length}{LINE_ENDINGS[final_index % 3]}{word} {final_index}</content>'
            "</evidence>"
        ).encode("utf-8")
        label_position = final_raw.find(label_fragment)
        evidence_position = final_raw.find(evidence_fragment)
        expected.append(
            {
                "id": f"big-{final_index:05d}",
                "start": start,
                "end": end,
                "label_start": start + label_position,
                "label_end": start + label_position + len(label_fragment),
                "evidence_start": start + evidence_position,
                "evidence_end": start + evidence_position + len(evidence_fragment),
            }
        )
        output.write(footer_bytes)

    assert path.stat().st_size == target_size
    return expected


def test_replay_24_mib_archive_exact_ranges_and_bounded_memory(
    tmp_path: Path,
) -> None:
    archive_path = tmp_path / "archive-24mib.xml"
    expected = build_large_archive(archive_path)
    expected_count = len(expected)
    assert expected_count == 2073

    seen = 0
    for record in ae.iter_archive_records(archive_path, chunk_size=64 * 1024):
        assert record.status == ae.COMPLETE
        item = expected[seen]
        assert record.identity == item["id"]
        assert record.span.start == item["start"]
        assert record.span.end == item["end"]

        label_reference = next(
            reference for reference in record.references if reference.role == "label"
        )
        evidence_reference = next(
            reference for reference in record.references if reference.role == "evidence"
        )
        assert label_reference.span.start == item["label_start"]
        assert label_reference.span.end == item["label_end"]
        assert evidence_reference.span.start == item["evidence_start"]
        assert evidence_reference.span.end == item["evidence_end"]

        verification = ae.verify_archive_record(archive_path, record)
        assert len(verification.references) == 3
        assert all(check.raw for check in verification.references)
        seen += 1

    assert seen == len(expected)

    tracemalloc.start()
    summary = ae.replay_archive_file(archive_path, chunk_size=64 * 1024)
    _, peak_traced = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert summary.status == ae.COMPLETE
    assert summary.source_bytes == 24 * MIB
    assert summary.complete_records == expected_count
    assert summary.pending_records == 0
    assert summary.references_checked == 3 * expected_count
    assert summary.ranges_verified == 4 * expected_count
    assert summary.bytes_verified > 24 * MIB
    assert peak_traced < 2 * MIB

    reader = CountingReader(archive_path)
    try:
        bounded_summary = ae.replay_archive(
            reader,
            chunk_size=64 * 1024,
            verify_ranges=False,
        )
        assert bounded_summary.complete_records == expected_count
        assert reader.full_reads == 0
        assert reader.read_sizes
        assert max(reader.read_sizes) <= 2 * MIB
    finally:
        reader.close()


def test_cli_replay_reports_complete_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive_path = tmp_path / "small.xml"
    archive_path.write_text(
        "<archive><record id='cli-1'><label>CLI 标签</label>"
        "<evidence><content>ok</content></evidence></record></archive>",
        encoding="utf-8",
    )
    exit_code = ae.main(["replay", str(archive_path), "--chunk-size", "1024"])
    output = capsys.readouterr().out
    summary = json.loads(output)
    assert exit_code == 0
    assert summary["status"] == ae.COMPLETE
    assert summary["complete_records"] == 1
    assert summary["ranges_verified"] == 4
