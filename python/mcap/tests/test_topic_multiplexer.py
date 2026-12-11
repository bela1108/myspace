import random
import tracemalloc
from io import BytesIO
from typing import List, Optional, Tuple

import pytest

from mcap.data_stream import RecordBuilder
from mcap.exceptions import EndOfFile
from mcap.multiplexer import (
    DEFAULT_BUFFERED_MESSAGES,
    DEFAULT_LAG_LIMIT,
    SequenceGapError,
    SharedTopicStream,
)
from mcap.reader import NonSeekingReader
from mcap.records import Chunk
from mcap.stream_reader import CRCValidationError, StreamReader
from mcap.writer import MCAP0_MAGIC, CompressionType, IndexType, Writer

IMU_TOPIC = "/robot/imu"
CAMERA_TOPIC = "/robot/camera"
PAIR_COUNT = 8192
PAUSE_PAIRS = 512
MEMORY_LIMIT_BYTES = 256 * 1024


def _payload(topic: str, sequence: int) -> bytes:
    prefix = b"imu" if topic == IMU_TOPIC else b"cam"
    return prefix + b"-" + f"{sequence:06d}".encode("ascii")


def build_pair_mcap(pair_count: int = PAIR_COUNT, *, chunked: bool = False) -> bytes:
    output = BytesIO()
    writer = Writer(
        output,
        compression=CompressionType.NONE,
        use_chunking=chunked,
        chunk_size=256,
        index_types=IndexType.CHUNK if chunked else IndexType.NONE,
    )
    writer.start()
    imu_channel = writer.register_channel(IMU_TOPIC, "raw", 0)
    camera_channel = writer.register_channel(CAMERA_TOPIC, "raw", 0)
    for sequence in range(pair_count):
        log_time = sequence * 1_000_000
        writer.add_message(
            imu_channel,
            log_time,
            _payload(IMU_TOPIC, sequence),
            log_time,
            sequence,
        )
        writer.add_message(
            camera_channel,
            log_time + 1_000,
            _payload(CAMERA_TOPIC, sequence),
            log_time + 1_000,
            sequence,
        )
    writer.finish()
    return output.getvalue()


class FixedCutStream:
    def __init__(self, data: bytes, cut_size: int):
        self._data = data
        self._cut_size = cut_size
        self._position = 0

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._data) - self._position
        take = min(size, self._cut_size)
        chunk = self._data[self._position : self._position + take]
        self._position += len(chunk)
        return chunk


class RandomCutStream:
    def __init__(self, data: bytes, seed: int = 20261212):
        self._data = data
        self._position = 0
        self._random = random.Random(seed)

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._data) - self._position
        cut_size = self._random.randint(1, 97)
        take = min(size, cut_size)
        chunk = self._data[self._position : self._position + take]
        self._position += len(chunk)
        return chunk


def _run_alternating(
    data: bytes,
    *,
    pair_count: int,
    cut_size: Optional[int] = None,
    random_cuts: bool = False,
    camera_first: bool = False,
) -> Tuple[List[int], List[int], List[bytes], List[bytes]]:
    if random_cuts:
        source = RandomCutStream(data)
    elif cut_size is not None:
        source = FixedCutStream(data, cut_size)
    else:
        source = BytesIO(data)

    imu_sequences: List[int] = []
    camera_sequences: List[int] = []
    imu_data: List[bytes] = []
    camera_data: List[bytes] = []

    with SharedTopicStream(source) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        camera = multiplexer.register_topic(CAMERA_TOPIC)
        first = camera if camera_first else imu
        second = imu if camera_first else camera
        first_sequences: List[int] = []
        second_sequences: List[int] = []
        first_data: List[bytes] = []
        second_data: List[bytes] = []

        for _ in range(pair_count):
            first_message = first.next_message()
            second_message = second.next_message()
            first_sequences.append(first_message.sequence)
            second_sequences.append(second_message.sequence)
            first_data.append(first_message.data)
            second_data.append(second_message.data)

        with pytest.raises(StopIteration):
            first.next_message()
        with pytest.raises(StopIteration):
            second.next_message()

    if camera_first:
        camera_sequences = first_sequences
        camera_data = first_data
        imu_sequences = second_sequences
        imu_data = second_data
    else:
        imu_sequences = first_sequences
        imu_data = first_data
        camera_sequences = second_sequences
        camera_data = second_data

    return imu_sequences, camera_sequences, imu_data, camera_data


def _drain(subscription) -> int:
    count = 0
    while True:
        try:
            subscription.next_message()
        except StopIteration:
            return count
        count += 1


@pytest.mark.parametrize("camera_first", [False, True])
@pytest.mark.parametrize("cut_size", [None, 37])
def test_8192_interleaved_pairs_are_consumed_in_order(
    camera_first: bool, cut_size: Optional[int]
):
    data = build_pair_mcap()
    imu_sequences, camera_sequences, imu_data, camera_data = _run_alternating(
        data,
        pair_count=PAIR_COUNT,
        cut_size=cut_size,
        camera_first=camera_first,
    )

    expected = list(range(PAIR_COUNT))
    assert imu_sequences == expected
    assert camera_sequences == expected
    assert imu_data == [_payload(IMU_TOPIC, sequence) for sequence in expected]
    assert camera_data == [_payload(CAMERA_TOPIC, sequence) for sequence in expected]


@pytest.mark.parametrize("cut_size", [1, 2, 3, 5, 7, 11, 13, 32, 33, 64, 127, 256])
def test_arbitrary_fixed_input_cuts_give_same_result(cut_size: int):
    pair_count = 64
    data = build_pair_mcap(pair_count)
    direct = _run_alternating(data, pair_count=pair_count)
    cut = _run_alternating(data, pair_count=pair_count, cut_size=cut_size)
    assert cut == direct


def test_random_input_cuts_give_same_result():
    pair_count = 256
    data = build_pair_mcap(pair_count)
    direct = _run_alternating(data, pair_count=pair_count)
    cut = _run_alternating(data, pair_count=pair_count, random_cuts=True)
    assert cut == direct


def test_camera_pause_512_pairs_reports_one_gap_and_recovers():
    data = build_pair_mcap()
    with SharedTopicStream(
        BytesIO(data),
        max_buffered_messages=DEFAULT_BUFFERED_MESSAGES,
        lag_limit=DEFAULT_LAG_LIMIT,
    ) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        camera = multiplexer.register_topic(CAMERA_TOPIC)

        imu_sequences = [imu.next_message().sequence]
        camera_sequences = [camera.next_message().sequence]

        # The camera is absent for 512 pairs while IMU keeps polling. Because
        # each pair is written IMU then CAM, one extra IMU pull drains CAM_512.
        for _ in range(PAUSE_PAIRS + 1):
            imu_sequences.append(imu.next_message().sequence)

        assert imu_sequences == list(range(PAUSE_PAIRS + 2))
        assert camera.pending_count == DEFAULT_BUFFERED_MESSAGES

        with pytest.raises(SequenceGapError) as exc_info:
            camera.next_message()
        gap = exc_info.value.gap
        assert gap.topic == CAMERA_TOPIC
        assert gap.start == 1
        assert gap.end == 448
        assert gap.resume_sequence == 449
        assert gap.missing_count == 448
        assert gap.lag_messages == PAUSE_PAIRS

        recovered = [
            camera.next_message().sequence for _ in range(camera.pending_count)
        ]
        assert recovered == list(range(449, 513))
        camera_sequences.extend(recovered)

        while (
            len(imu_sequences) < PAIR_COUNT
            or len(camera_sequences) < PAIR_COUNT - gap.missing_count
        ):
            try:
                imu_sequences.append(imu.next_message().sequence)
            except StopIteration:
                pass
            try:
                camera_sequences.append(camera.next_message().sequence)
            except SequenceGapError:
                raise AssertionError("unexpected second sequence gap") from None
            except StopIteration:
                pass
            if imu.eof and camera.eof:
                break

    assert imu_sequences == list(range(PAIR_COUNT))
    assert camera_sequences == [0, *range(449, PAIR_COUNT)]


def test_slow_subscription_peak_memory_is_bounded():
    data = build_pair_mcap()
    tracemalloc.start(10)
    try:
        with SharedTopicStream(FixedCutStream(data, 1)) as multiplexer:
            imu = multiplexer.register_topic(IMU_TOPIC)
            camera = multiplexer.register_topic(CAMERA_TOPIC)
            assert imu.next_message().sequence == 0
            assert camera.next_message().sequence == 0

            for _ in range(PAUSE_PAIRS + 1):
                imu.next_message()

            try:
                camera.next_message()
            except SequenceGapError:
                pass
            while camera.pending_count:
                camera.next_message()

            imu_count = PAUSE_PAIRS + 2
            camera_count = 1 + DEFAULT_BUFFERED_MESSAGES
            while imu_count < PAIR_COUNT or camera_count < PAIR_COUNT - 448:
                try:
                    imu.next_message()
                    imu_count += 1
                except StopIteration:
                    pass
                try:
                    camera.next_message()
                    camera_count += 1
                except SequenceGapError:
                    raise AssertionError("unexpected second gap") from None
                except StopIteration:
                    pass
                if imu.eof and camera.eof:
                    break

            assert imu_count == PAIR_COUNT
            assert camera_count == PAIR_COUNT - 448
            _, peak_bytes = tracemalloc.get_traced_memory()
            assert peak_bytes <= MEMORY_LIMIT_BYTES
    finally:
        tracemalloc.stop()


def _corrupt_first_chunk_crc(data: bytes) -> bytes:
    reader = StreamReader(BytesIO(data), emit_chunks=True)
    builder = RecordBuilder()
    builder.write(MCAP0_MAGIC)
    corrupted = False
    for record in reader.records:
        if isinstance(record, Chunk) and record.uncompressed_crc != 0 and not corrupted:
            record.uncompressed_crc ^= 0x00000001
            corrupted = True
        record.write(builder)
    assert corrupted
    builder.write(MCAP0_MAGIC)
    return bytes(builder.end())


def test_clean_end_truncation_and_checksum_failure_are_distinct():
    data = build_pair_mcap(pair_count=32, chunked=True)

    with SharedTopicStream(BytesIO(data), validate_crcs=True) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        assert _drain(imu) == 32
        assert imu.eof

    truncated = data[: len(data) // 2]
    with SharedTopicStream(BytesIO(truncated)) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        with pytest.raises(EndOfFile):
            _drain(imu)

    corrupted = _corrupt_first_chunk_crc(data)
    with SharedTopicStream(BytesIO(corrupted), validate_crcs=True) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        with pytest.raises(CRCValidationError):
            _drain(imu)


def test_non_seeking_reader_shares_one_source_between_subscriptions():
    data = build_pair_mcap(pair_count=128)
    reader = NonSeekingReader(BytesIO(data))
    imu = reader.subscribe_topics(IMU_TOPIC)
    camera = reader.subscribe_topics(CAMERA_TOPIC)

    imu_sequences = []
    camera_sequences = []
    for _ in range(128):
        imu_sequences.append(imu.next_message().sequence)
        camera_sequences.append(camera.next_message().sequence)

    assert imu_sequences == list(range(128))
    assert camera_sequences == list(range(128))

    with pytest.raises(RuntimeError, match="more than one query"):
        list(reader.iter_messages())


def test_never_polled_subscription_reports_initial_contiguous_gap():
    data = build_pair_mcap(pair_count=128)
    with SharedTopicStream(BytesIO(data)) as multiplexer:
        imu = multiplexer.register_topic(IMU_TOPIC)
        camera = multiplexer.register_topic(CAMERA_TOPIC)

        assert [imu.next_message().sequence for _ in range(128)] == list(range(128))

        with pytest.raises(SequenceGapError) as exc_info:
            camera.next_message()
        gap = exc_info.value.gap
        assert (gap.start, gap.end, gap.resume_sequence) == (0, 62, 63)
        assert gap.lag_messages == 127

        recovered = [
            camera.next_message().sequence for _ in range(camera.pending_count)
        ]
        assert recovered == list(range(63, 127))
        assert camera.next_message().sequence == 127

        with pytest.raises(StopIteration):
            camera.next_message()
