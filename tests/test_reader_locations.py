"""pypcapfile ingestion, original locations and concatenation splitting."""

from __future__ import annotations

import struct
from pathlib import Path

from pcapfile.savefile import load_savefile

from forensic_slice.pcap_source import (
    extract_session_id,
    load_physical_capture,
    split_pcap_segments,
)


def test_scenario_pcaps_parse_with_pypcapfile(scenario_root: Path) -> None:
    expected = {
        "pcaps/segment_alpha_cpA.pcap": 12,
        "pcaps/segment_bravo_cpB.pcap": 10,
        "pcaps/mirror_alpha_copy.pcap": 12,
        "pcaps/segment_unattested.pcap": 5,
    }
    for relative, count in expected.items():
        with (scenario_root / relative).open("rb") as handle:
            savefile = load_savefile(handle, layers=0)
        assert savefile is not None
        assert len(savefile.packets) == count, relative


def test_record_offsets_and_frames_match_original_bytes(scenario_root: Path) -> None:
    path = scenario_root / "pcaps/segment_alpha_cpA.pcap"
    data = path.read_bytes()
    capture = load_physical_capture(path)
    expected_offset = 24
    for segment in capture.segments:
        for record in segment.records:
            assert record.record_offset == expected_offset
            header = data[record.absolute_offset : record.absolute_offset + 16]
            ts_sec, _ts_frac, capture_len, packet_len = struct.unpack("<IIII", header)
            assert ts_sec == record.ts_sec
            assert capture_len == record.capture_len == len(record.frame)
            assert packet_len == record.packet_len
            frame_start = record.absolute_offset + 16
            assert data[frame_start : frame_start + capture_len] == record.frame
            expected_offset += 16 + capture_len


def test_naive_concat_splits_into_two_hash_matching_segments(scenario_root: Path) -> None:
    stitched = scenario_root / "stitched/alpha_bravo_naive_concat.pcap"
    data = stitched.read_bytes()
    spans = split_pcap_segments(data)
    assert spans == [(0, 1271), (1271, len(data))]

    capture = load_physical_capture(stitched)
    assert [segment.index for segment in capture.segments] == [0, 1]
    assert [len(segment.records) for segment in capture.segments] == [12, 10]

    alpha = load_physical_capture(scenario_root / "pcaps/segment_alpha_cpA.pcap")
    bravo = load_physical_capture(scenario_root / "pcaps/segment_bravo_cpB.pcap")
    assert capture.segments[0].sha256 == alpha.sha256
    assert capture.segments[1].sha256 == bravo.sha256


def test_session_extraction_supports_kv_token_chinese_and_custom() -> None:
    session_id, extractor = extract_session_id(
        "会话编号: SES-CN-009\n".encode("utf-8"), b"", None
    )
    assert session_id == "SES-CN-009"
    assert extractor in {"chinese-session-number", "ses-token"}

    session_id, _ = extract_session_id(b"X-SESSION-ID: ABC-42\r\n", b"", None)
    assert session_id == "ABC-42"

    session_id, _ = extract_session_id(b"unmarked", b"prefix SES-TOKEN-77 suffix", None)
    assert session_id == "SES-TOKEN-77"

    session_id, _ = extract_session_id(b"MYID=custom.9", b"", r"MYID=([A-Za-z0-9.]+)")
    assert session_id == "custom.9"


def test_chinese_session_pattern_without_ses_prefix() -> None:
    session_id, extractor = extract_session_id(
        "会话编号: XH-CN-009".encode("utf-8"), b"", None
    )
    assert session_id == "XH-CN-009"
    assert extractor == "chinese-session-number"
