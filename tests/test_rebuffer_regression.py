from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from dissect.etl import etl as etl_module
from dissect.etl.c_etl import c_etl
from dissect.etl.headers.utils import select_event_header

from .rebuffer_samples import (
    ALIGNMENT,
    BUFFER_HEADER_SIZE,
    DEFAULT_SEED,
    EVENT_HEADER_MINIMAL_SIZE,
    EVENT_TRACE_HEADER_MINIMAL_SIZE,
    LOGFILE_RECORD_SIZE,
    TRAILING_FILL,
    build_manifest,
    build_pair,
    parse_frame,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .rebuffer_samples import Frame, Observation, Pair


SAMPLE_DIR = Path(__file__).parent / "data" / "rebuffer"
REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _restore_etl_cstruct() -> Iterator[None]:
    previous = etl_module.c_etl
    etl_module.c_etl = c_etl
    yield
    etl_module.c_etl = previous


def read_hex(path: Path) -> bytes:
    return bytes.fromhex("".join(path.read_text().split()))


def coordinate(observation: Observation) -> tuple[int, int, int, int, int]:
    return (
        observation.buffer_index,
        observation.record_offset,
        observation.buffer_file_offset,
        observation.record_file_offset,
        observation.payload_file_offset,
    )


def expected_coordinates(frame: Frame, pair: Pair) -> list[tuple[int, int, int, int, int]]:
    records = {record.seq: record for record in pair.records}
    coordinates = []

    for buffer_index, placements in enumerate(frame.placements):
        buffer_file_offset = buffer_index * frame.buffer_size
        for placement in placements:
            record = records[placement.seq]
            record_file_offset = buffer_file_offset + BUFFER_HEADER_SIZE + placement.record_offset
            minimal_size = EVENT_TRACE_HEADER_MINIMAL_SIZE if record.kind == "trace" else EVENT_HEADER_MINIMAL_SIZE
            coordinates.append(
                (
                    buffer_index,
                    placement.record_offset,
                    buffer_file_offset,
                    record_file_offset,
                    record_file_offset + minimal_size,
                )
            )

    return coordinates


def assert_pair_invariants(pair: Pair) -> None:
    observations_a = parse_frame(pair.frame_a)
    observations_b = parse_frame(pair.frame_b)
    sequences = [record.seq for record in pair.records]

    assert [observation.seq for observation in observations_a] == sequences
    assert [observation.seq for observation in observations_b] == sequences
    assert [observation.fields for observation in observations_a] == [
        observation.fields for observation in observations_b
    ]

    assert [coordinate(observation) for observation in observations_a] == expected_coordinates(pair.frame_a, pair)
    assert [coordinate(observation) for observation in observations_b] == expected_coordinates(pair.frame_b, pair)

    for observation, record in zip(observations_a, pair.records, strict=True):
        assert observation.fields["provider_id"] == str(record.provider_id)
        assert observation.fields["payload_hex"] == record.payload.hex()

    moved = [
        sequence
        for sequence, observation_a, observation_b in zip(sequences, observations_a, observations_b, strict=True)
        if coordinate(observation_a) != coordinate(observation_b)
    ]
    assert moved

    for observation in observations_a + observations_b:
        assert observation.fields["payload_hex"][:8] == struct.pack("<I", observation.seq).hex()


def test_generated_framings_preserve_events_and_move_coordinates() -> None:
    for seed in (DEFAULT_SEED, DEFAULT_SEED + 1, DEFAULT_SEED + 2):
        pair = build_pair(seed)
        assert_pair_invariants(pair)
        assert pair.frame_a.buffer_size != pair.frame_b.buffer_size
        assert pair.frame_a.data != pair.frame_b.data


def test_committed_pair_is_reproducible_and_replayable() -> None:
    manifest = json.loads((SAMPLE_DIR / "manifest.json").read_text())
    pair = build_pair(manifest["seed"], manifest["record_count"])

    assert build_manifest(pair) == manifest
    assert read_hex(SAMPLE_DIR / "frame_a.etl.hex") == pair.frame_a.data
    assert read_hex(SAMPLE_DIR / "frame_b.etl.hex") == pair.frame_b.data
    assert manifest["pair_difference"]["buffer_size_delta"] == ALIGNMENT
    assert_pair_invariants(pair)


def test_committed_pair_replays_independently(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(SAMPLE_DIR / "replay.py"), "--extract", str(tmp_path)],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "replay ok" in result.stdout
    assert (tmp_path / "frame_a.etl").read_bytes() == read_hex(SAMPLE_DIR / "frame_a.etl.hex")
    assert (tmp_path / "frame_b.etl").read_bytes() == read_hex(SAMPLE_DIR / "frame_b.etl.hex")


def test_records_are_normal_streams_with_explicit_alignment_padding() -> None:
    pair = build_pair()
    records = {record.seq: record for record in pair.records}

    for record in pair.records:
        header = select_event_header(memoryview(record.raw), Mock())
        assert header.size == len(record.raw)
        assert bytes(header.payload) == record.payload
        assert header._marker.header_type in (0x12, 0x0A)

    for frame in pair.frames:
        for buffer_index, placements in enumerate(frame.placements):
            buffer_start = buffer_index * frame.buffer_size
            data_start = buffer_start + BUFFER_HEADER_SIZE

            for placement in placements:
                record = records[placement.seq]
                assert placement.record_offset % ALIGNMENT == 0
                assert placement.raw_size == len(record.raw)
                assert placement.aligned_size == record.aligned_size

                record_start = data_start + placement.record_offset
                assert frame.data[record_start : record_start + placement.raw_size] == record.raw
                padding_start = record_start + placement.raw_size
                padding_end = record_start + placement.aligned_size
                assert frame.data[padding_start:padding_end] == bytes(placement.aligned_size - placement.raw_size)

            used_end = data_start + (
                placements[-1].record_offset + placements[-1].aligned_size if placements else LOGFILE_RECORD_SIZE
            )
            assert frame.data[used_end : buffer_start + frame.buffer_size] == bytes([TRAILING_FILL]) * (
                buffer_start + frame.buffer_size - used_end
            )
