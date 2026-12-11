"""Regression tests for bounded, subscription-filtered file-order replay."""

import struct
import tracemalloc
from io import BytesIO
from typing import Any, List, Optional, Tuple

import pytest

from mcap.data_stream import ReadDataStream
from mcap.exceptions import EndOfFile
from mcap.reader import NonSeekingReader
from mcap.replay import ReplayReader, replay, replay_messages
from mcap.stream_reader import CRCValidationError
from mcap.writer import CompressionType, IndexType, Writer

IMU_COUNT = 24
CAMERA_SIZE = 1024 * 1024
MEMORY_LIMIT = 384 * 1024
CAMERA_TARGET = b"QC_CAMERA_ORDINARY_BYTE_TARGET_0123456789"
CAMERA_TARGET_OFFSET = 256 * 1024

MessageKey = Tuple[str, int, int, bytes]


class ShortReadStream(BytesIO):
    """A BytesIO that never returns more than read_size bytes from one read."""

    def __init__(self, data: bytes, read_size: int = 4096):
        super().__init__(data)
        self._read_size = read_size

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            size = 10**18
        return super().read(min(size, self._read_size))


def _camera_frame() -> bytes:
    frame = bytearray((index * 37 + 11) & 0xFF for index in range(CAMERA_SIZE))
    start = CAMERA_TARGET_OFFSET
    frame[start : start + len(CAMERA_TARGET)] = CAMERA_TARGET
    return bytes(frame)


def build_replay_mcap(
    *,
    enable_chunk_crcs: bool = True,
    enable_data_crcs: bool = True,
    include_camera: bool = True,
    compression: CompressionType = CompressionType.NONE,
) -> bytes:
    output = BytesIO()
    writer = Writer(
        output,
        compression=compression,
        chunk_size=64 * 1024,
        index_types=IndexType.ALL,
        enable_crcs=enable_chunk_crcs,
        enable_data_crcs=enable_data_crcs,
    )
    writer.start()
    imu_channel = writer.register_channel("/imu", "raw", 0)
    camera_channel = (
        writer.register_channel("/camera", "raw", 0) if include_camera else None
    )

    for sequence in range(IMU_COUNT):
        payload = struct.pack("<II", sequence, 0x1000 + sequence)
        writer.add_message(
            imu_channel,
            log_time=sequence * 1_000_000,
            data=payload,
            publish_time=sequence * 1_000_000,
            sequence=sequence,
        )
    writer.flush()

    if include_camera and camera_channel is not None:
        writer.add_message(
            camera_channel,
            log_time=IMU_COUNT * 1_000_000,
            data=_camera_frame(),
            publish_time=IMU_COUNT * 1_000_000,
            sequence=0,
        )
        writer.flush()

    writer.finish()
    return output.getvalue()


def corrupt_camera_byte(data: bytes) -> Tuple[bytes, int]:
    target_offset = data.index(CAMERA_TARGET)
    corrupt_offset = target_offset + 7
    corrupted = bytearray(data)
    corrupted[corrupt_offset] ^= 0x01
    return bytes(corrupted), corrupt_offset


def _message_key(message_tuple: Any) -> MessageKey:
    schema, channel, message = message_tuple
    assert schema is None
    return (
        channel.topic,
        message.sequence,
        message.log_time,
        bytes(message.data),
    )


def _imu_keys(
    data: bytes, feed_size: Optional[int] = None, **selection: Any
) -> List[MessageKey]:
    source = BytesIO(data) if feed_size is None else ShortReadStream(data, feed_size)
    messages = ReplayReader(
        source, topics=["/imu"], validate_crcs=True, **selection
    ).read_messages()
    return [_message_key(item) for item in messages]


def test_read_data_stream_fills_short_reads():
    stream = ReadDataStream(ShortReadStream(b"abcdef", 2))
    assert stream.read(6) == b"abcdef"


def test_file_order_matches_unfiltered_result_at_every_feed_cut():
    data = build_replay_mcap()
    reference = ReplayReader(
        BytesIO(data), topics=None, validate_crcs=True
    ).read_messages()
    expected = [_message_key(item) for item in reference if item[1].topic == "/imu"]
    expected_payloads = [struct.pack("<II", i, 0x1000 + i) for i in range(IMU_COUNT)]
    assert [key[3] for key in expected] == expected_payloads

    for feed_size in (None, 1, 2, 3, 7, 16, 63, 64, 65, 127, 128, 4096):
        actual = _imu_keys(data, feed_size)
        assert actual == expected
        assert [key[0] for key in actual] == ["/imu"] * IMU_COUNT


@pytest.mark.parametrize("feed_size", [None, 7, 4096])
@pytest.mark.parametrize(
    "selection,expected_sequences",
    [
        ({"starting_at": 5_000_000, "ending_before": 18_000_000}, list(range(5, 18))),
        (
            {"starting_after": 4_000_000, "ending_at": 17_000_000},
            list(range(5, 18)),
        ),
        ({"starting_at": 20_000_000}, [20, 21, 22, 23]),
        ({"ending_before": 3_000_000}, [0, 1, 2]),
    ],
)
def test_selection_matches_unfiltered_across_feed_cuts(
    feed_size: Optional[int], selection: dict, expected_sequences: List[int]
):
    data = build_replay_mcap()
    reference = ReplayReader(
        BytesIO(data), topics=None, validate_crcs=True, **selection
    ).read_messages()
    expected = [
        _message_key(item)
        for item in reference
        if item[1].topic == "/imu" and item[2].sequence in expected_sequences
    ]
    actual = _imu_keys(data, feed_size, **selection)
    assert actual == expected
    assert [key[1] for key in actual] == expected_sequences


@pytest.mark.parametrize("feed_size", [None, 4096, 1])
def test_corrupted_unsubscribed_camera_is_still_detected(feed_size: Optional[int]):
    data = build_replay_mcap()
    corrupted, corrupt_offset = corrupt_camera_byte(data)
    assert corrupted[corrupt_offset] != data[corrupt_offset]

    source = (
        BytesIO(corrupted)
        if feed_size is None
        else ShortReadStream(corrupted, feed_size)
    )
    reader = ReplayReader(source, topics=["/imu"], validate_crcs=True)
    with pytest.raises(CRCValidationError) as exc_info:
        reader.read_messages()

    assert exc_info.value.expected != exc_info.value.actual
    assert type(exc_info.value.record).__name__ == "Chunk"

    source = (
        BytesIO(corrupted)
        if feed_size is None
        else ShortReadStream(corrupted, feed_size)
    )
    with pytest.raises(CRCValidationError):
        list(
            NonSeekingReader(source, validate_crcs=True).iter_messages(
                topics=["/imu"], log_time_order=False
            )
        )


def test_data_section_crc_covers_skipped_camera_without_chunk_crcs():
    data = build_replay_mcap(enable_chunk_crcs=False, enable_data_crcs=True)
    corrupted, _ = corrupt_camera_byte(data)

    with pytest.raises(CRCValidationError, match="DataEnd"):
        ReplayReader(
            BytesIO(corrupted), topics=["/imu"], validate_crcs=True
        ).read_messages()


def test_validation_disabled_gives_complete_filtered_result_for_corrupt_file():
    data = build_replay_mcap()
    corrupted, _ = corrupt_camera_byte(data)
    reader = ReplayReader(
        ShortReadStream(corrupted, 4096),
        topics=["/imu"],
        validate_crcs=False,
    )

    messages = reader.read_messages()

    assert len(messages) == IMU_COUNT
    assert all(channel.topic == "/imu" for _, channel, _ in messages)
    assert reader.complete is True
    assert reader.chunks_checked == 2

    with pytest.raises(CRCValidationError):
        ReplayReader(
            ShortReadStream(corrupted, 4096),
            topics=["/imu"],
            validate_crcs=True,
        ).read_messages()


@pytest.mark.parametrize("feed_size", [None, 4096])
def test_incomplete_tail_is_distinct_from_validation_failure(feed_size: Optional[int]):
    data = build_replay_mcap()
    truncated = data[:-40]

    source = (
        BytesIO(truncated)
        if feed_size is None
        else ShortReadStream(truncated, feed_size)
    )
    with pytest.raises(EndOfFile):
        ReplayReader(source, topics=["/imu"], validate_crcs=True).read_messages()

    source = BytesIO(data)
    assert (
        len(ReplayReader(source, topics=["/imu"], validate_crcs=True).read_messages())
        == IMU_COUNT
    )


def test_truncated_chunk_does_not_yield_partial_records_to_downstream():
    data = build_replay_mcap(include_camera=False)
    truncated = data[: len(data) // 2]
    received: List[MessageKey] = []
    reader = ReplayReader(BytesIO(truncated), topics=["/imu"], validate_crcs=True)

    with pytest.raises(EndOfFile):
        for schema, channel, message in reader.iter_messages():
            received.append(_message_key((schema, channel, message)))

    assert received == []


def test_short_and_normal_feeds_stay_under_memory_limit():
    data = build_replay_mcap()
    for feed_name, source in (
        ("normal", BytesIO(data)),
        ("short", ShortReadStream(data, read_size=4096)),
    ):
        tracemalloc.start(25)
        try:
            reader = ReplayReader(
                source,
                topics=["/imu"],
                validate_crcs=True,
                read_block_size=16 * 1024,
            )
            messages = reader.read_messages()
            _, peak_memory = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert len(messages) == IMU_COUNT, feed_name
        assert all(channel.topic == "/imu" for _, channel, _ in messages), feed_name
        assert peak_memory <= MEMORY_LIMIT, (
            feed_name,
            peak_memory,
            MEMORY_LIMIT,
        )


def test_zstd_camera_replay_remains_bounded():
    pytest.importorskip("zstandard")
    data = build_replay_mcap(compression=CompressionType.ZSTD)

    for feed_name, source in (
        ("normal", BytesIO(data)),
        ("short", ShortReadStream(data, read_size=4096)),
    ):
        tracemalloc.start(25)
        try:
            reader = ReplayReader(
                source,
                topics=["/imu"],
                validate_crcs=True,
                read_block_size=16 * 1024,
            )
            messages = reader.read_messages()
            _, peak_memory = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert len(messages) == IMU_COUNT, feed_name
        assert all(channel.topic == "/imu" for _, channel, _ in messages), feed_name
        assert reader.chunks_checked == 2
        assert peak_memory <= MEMORY_LIMIT, (feed_name, peak_memory)


def test_lz4_camera_replay_matches_file_order():
    pytest.importorskip("lz4.frame")
    data = build_replay_mcap(compression=CompressionType.LZ4)
    expected = _imu_keys(data)
    actual = _imu_keys(data, feed_size=4096)
    assert actual == expected


def test_replay_functions_are_available():
    data = build_replay_mcap()
    streamed = list(replay_messages(BytesIO(data), topics="/imu", validate_crcs=False))
    collected = replay(BytesIO(data), topics="/imu", validate_crcs=False)

    assert len(streamed) == IMU_COUNT
    assert [_message_key(item) for item in collected] == [
        _message_key(item) for item in streamed
    ]
