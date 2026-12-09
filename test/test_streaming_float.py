import gc
import io
import random
import struct
import tracemalloc

import pytest

import msgpack
from msgpack import (
    Float32BatchReader,
    Float32ExtStreamDecoder,
    FloatBatch,
    StreamingIncompleteError,
    StreamStatus,
    decode_float32_stream,
    iter_float32_batches,
)

TAIL_MARKER = b"\xc0"


def float_bits(values):
    return [struct.unpack(">I", struct.pack(">f", value))[0] for value in values]


def pack_float_ext(values, code=0x2A):
    payload = struct.pack(">%df" % len(values), *values) if values else b""
    return msgpack.Packer().pack_ext_type(code, payload)


def feed_chunks(decoder, chunks):
    batches = []
    for chunk in chunks:
        batches.extend(decoder.feed(chunk))
    return batches, decoder.finish()


def flatten(batches):
    return [value for batch in batches for value in batch.values]


SPECIAL_VALUES = [
    0.0,
    -0.0,
    1.0,
    -1.0,
    1.5,
    -2.25,
    float("inf"),
    float("-inf"),
    float("nan"),
    1e-30,
    3.4028235e38,
]


@pytest.mark.parametrize("count", [1, 2, 4, 8, 16, 32, 64, 256])
def test_all_ext_header_shapes_and_byte_by_byte_cuts(count):
    values = [(index * 0.5) - count / 2 for index in range(count)]
    values[0] = SPECIAL_VALUES[count % len(SPECIAL_VALUES)]
    if count > 1:
        values[1] = SPECIAL_VALUES[(count + 3) % len(SPECIAL_VALUES)]

    stream = pack_float_ext(values) + TAIL_MARKER
    decoder = Float32ExtStreamDecoder(batch_size=7)
    batches = []
    for byte in stream:
        batches.extend(decoder.feed(bytes((byte,))))
    state = decoder.finish()

    assert state.status == StreamStatus.COMPLETE.value
    assert state.sample_count == count
    assert state.batch_count == len(batches)
    assert state.extension_count == 1
    assert state.tail_marker_seen is True
    assert state.pending_header_bytes == 0
    assert state.pending_float_bytes == 0
    assert float_bits(flatten(batches)) == float_bits(values)
    assert all(isinstance(batch, FloatBatch) for batch in batches)
    assert all(batch.count <= 7 for batch in batches)
    assert [batch.sequence for batch in batches] == list(range(len(batches)))
    assert [batch.ext_index for batch in batches] == [0] * len(batches)
    assert [batch.ext_code for batch in batches] == [0x2A] * len(batches)
    assert all(batch.element_count == count for batch in batches)

    expected_offsets = []
    offset = 0
    while offset < count:
        expected_offsets.append(offset)
        offset += min(7, count - offset)
    assert [batch.element_offset for batch in batches] == expected_offsets
    assert [batch.last_in_ext for batch in batches] == [
        index == len(batches) - 1 for index in range(len(batches))
    ]


TWO_EXT_VALUES_A = [(index - 18) * 0.25 for index in range(37)]
TWO_EXT_VALUES_B = [(index + 1) * 1.25 for index in range(19)]
TWO_EXT_STREAM = (
    pack_float_ext(TWO_EXT_VALUES_A, code=7)
    + pack_float_ext(TWO_EXT_VALUES_B, code=8)
    + TAIL_MARKER
)
TWO_EXT_EXPECTED_BITS = float_bits(TWO_EXT_VALUES_A + TWO_EXT_VALUES_B)


def test_every_two_chunk_cut_across_two_consecutive_extensions():
    for split in range(len(TWO_EXT_STREAM) + 1):
        decoder = Float32ExtStreamDecoder(batch_size=13)
        batches, state = feed_chunks(decoder, [TWO_EXT_STREAM[:split], TWO_EXT_STREAM[split:]])

        assert state.status == StreamStatus.COMPLETE.value, (split, state)
        assert state.extension_count == 2, split
        assert state.tail_marker_seen is True, split
        assert float_bits(flatten(batches)) == TWO_EXT_EXPECTED_BITS, split
        assert all(batch.count <= 13 for batch in batches), split
        assert [batch.ext_index for batch in batches if batch.last_in_ext] == [0, 1]
        assert [batch.ext_code for batch in batches if batch.last_in_ext] == [7, 8]


def test_random_arbitrary_chunk_boundaries():
    rng = random.Random(20261210)
    for _ in range(100):
        chunks = []
        position = 0
        while position < len(TWO_EXT_STREAM):
            size = rng.randint(1, 41)
            chunks.append(TWO_EXT_STREAM[position : position + size])
            position += size

        decoder = Float32ExtStreamDecoder(batch_size=rng.randint(1, 17))
        batches, state = feed_chunks(decoder, chunks)
        assert state.status == StreamStatus.COMPLETE.value
        assert float_bits(flatten(batches)) == TWO_EXT_EXPECTED_BITS
        assert all(batch.count <= decoder.batch_size for batch in batches)


def test_split_in_half_float_and_boundary_between_extensions():
    values = [1.25, -2.5, 0.0625, 4.0]
    frame = pack_float_ext(values)
    header_length = len(frame) - len(values) * 4

    for cut in range(header_length, len(frame) + 1):
        stream = frame[:cut] + frame[cut:]
        decoder = Float32ExtStreamDecoder(batch_size=2)
        batches, state = feed_chunks(decoder, [stream[:cut], stream[cut:] + TAIL_MARKER])
        assert state.status == StreamStatus.COMPLETE.value, (cut, state)
        assert float_bits(flatten(batches)) == float_bits(values)

    boundary = len(pack_float_ext([1.0, 2.0], code=1))
    first = pack_float_ext([1.0, 2.0], code=1)
    second = pack_float_ext([3.0, 4.0], code=2)
    decoder = Float32ExtStreamDecoder(batch_size=1)
    batches, state = feed_chunks(
        decoder, [first[:boundary], first[boundary:] + second + TAIL_MARKER]
    )
    assert state.status == StreamStatus.COMPLETE.value
    assert [batch.ext_index for batch in batches] == [0, 0, 1, 1]
    assert flatten(batches) == [1.0, 2.0, 3.0, 4.0]


def test_missing_tail_marker_delivers_all_samples_and_reports_state():
    frame = pack_float_ext([1.0, 2.0, 3.0, 4.0], code=12)
    decoder = Float32ExtStreamDecoder(batch_size=2)
    batches, state = feed_chunks(decoder, [frame[i : i + 3] for i in range(0, len(frame), 3)])

    assert state.status == StreamStatus.MISSING_TAIL_MARKER.value
    assert state.sample_count == 4
    assert state.batch_count == 2
    assert state.tail_marker_seen is False
    assert flatten(batches) == [1.0, 2.0, 3.0, 4.0]

    with pytest.raises(StreamingIncompleteError):
        decoder.finish(strict=True)

    strict_decoder = Float32ExtStreamDecoder(batch_size=2)
    strict_decoder.feed(frame)
    with pytest.raises(StreamingIncompleteError, match="tail marker"):
        strict_decoder.finish(strict=True)
    assert strict_decoder.state.status == StreamStatus.MISSING_TAIL_MARKER.value


def test_optional_tail_marker_modes():
    frame = pack_float_ext([1.0, 2.0])

    eof_decoder = Float32ExtStreamDecoder(tail_marker=None)
    _, state = feed_chunks(eof_decoder, [frame])
    assert state.status == StreamStatus.COMPLETE.value

    text_decoder = Float32ExtStreamDecoder(tail_marker="END", batch_size=1)
    batches, state = feed_chunks(text_decoder, [frame + b"END"])
    assert state.status == StreamStatus.COMPLETE.value
    assert state.tail_marker_seen is True
    assert len(batches) == 2

    byte_decoder = Float32ExtStreamDecoder(tail_marker=b"\x00\x01")
    _, state = feed_chunks(byte_decoder, [frame + b"\x00\x01"])
    assert state.status == StreamStatus.COMPLETE.value


def test_two_consecutive_extensions_with_missing_tail_marker():
    first = pack_float_ext([1.0, 2.0, 3.0], code=1)
    second = pack_float_ext([4.0, 5.0, 6.0, 7.0], code=2)
    stream = first + second
    decoder = Float32ExtStreamDecoder(batch_size=2)
    chunks = [stream[index : index + 4] for index in range(0, len(stream), 4)]
    batches, state = feed_chunks(decoder, chunks)

    assert state.status == StreamStatus.MISSING_TAIL_MARKER.value
    assert state.extension_count == 2
    assert state.sample_count == 7
    assert state.tail_marker_seen is False
    assert flatten(batches) == [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0]
    terminal = [batch for batch in batches if batch.last_in_ext]
    assert [(batch.ext_index, batch.ext_code, batch.count) for batch in terminal] == [
        (0, 1, 1),
        (1, 2, 2),
    ]
    assert [batch.sequence for batch in batches] == [0, 1, 2, 3]


def test_truncated_payload_and_header_are_incomplete():
    frame = pack_float_ext(list(range(8)))

    for dropped in range(1, 6):
        decoder = Float32ExtStreamDecoder()
        truncated = frame[:-dropped]
        for index in range(0, len(truncated), 3):
            decoder.feed(truncated[index : index + 3])
        with pytest.raises(StreamingIncompleteError):
            decoder.finish(strict=True)
        assert decoder.state.status == StreamStatus.INCOMPLETE.value
        assert decoder.sample_count == 8 - (dropped + 3) // 4

    header_decoder = Float32ExtStreamDecoder()
    header_decoder.feed(frame[:1])
    with pytest.raises(StreamingIncompleteError):
        header_decoder.finish(strict=True)
    assert header_decoder.state.pending_header_bytes == 1


def test_non_ext_trailing_data_is_reported_without_losing_values():
    decoder = Float32ExtStreamDecoder(tail_marker=None)
    batches, state = feed_chunks(decoder, [pack_float_ext([1.0]) + TAIL_MARKER])
    assert state.status == StreamStatus.TRAILING_DATA.value
    assert state.trailing_bytes == 1
    assert flatten(batches) == [1.0]


def test_ext_code_filter_skips_other_extensions():
    wanted = pack_float_ext([3.0, 4.0, 5.0, 6.0], code=2)
    unwanted = pack_float_ext([1.0, 2.0], code=1)
    stream = unwanted + wanted + TAIL_MARKER
    decoder = Float32ExtStreamDecoder(ext_codes={2}, batch_size=2)
    batches, state = feed_chunks(decoder, [stream[i : i + 5] for i in range(0, len(stream), 5)])
    assert state.status == StreamStatus.COMPLETE.value
    assert state.extension_count == 2
    assert [batch.ext_code for batch in batches] == [2, 2]
    assert flatten(batches) == [3.0, 4.0, 5.0, 6.0]


class BlockSource:
    def __init__(self, data, block_size):
        self.data = data
        self.block_size = block_size
        self.position = 0
        self.read_calls = 0

    def read(self, size):
        self.read_calls += 1
        chunk = self.data[self.position : self.position + self.block_size]
        self.position += len(chunk)
        return chunk


def test_batch_reader_emits_before_whole_large_extension():
    values = list(range(10_000))
    wire = pack_float_ext(values)
    source = BlockSource(wire, 4096)
    reader = Float32BatchReader(source, batch_size=4096, read_size=4096, tail_marker=None)

    first = reader.read_batch()
    assert first.count == 4096
    assert first.sequence == 0
    assert first.last_in_ext is False
    assert source.read_calls <= 6
    assert source.position < len(wire)

    consumed = list(first.values)
    for batch in reader:
        assert batch.count <= 4096
        consumed.extend(batch.values)
    assert consumed == [float(value) for value in values]
    assert reader.state.status == StreamStatus.COMPLETE.value


def test_batch_reader_one_network_block_for_full_batch():
    values = list(range(4096))
    wire = pack_float_ext(values)
    source = BlockSource(wire, 65536)
    reader = Float32BatchReader(source, batch_size=4096, read_size=65536, tail_marker=None)
    batch = reader.read_batch()
    assert batch.count == 4096
    assert batch.last_in_ext is True
    assert source.read_calls == 1
    with pytest.raises(StopIteration):
        next(reader)


def test_iter_and_decode_helpers_accept_all_sources():
    chunks = [TWO_EXT_STREAM[i : i + 17] for i in range(0, len(TWO_EXT_STREAM), 17)]

    from_iterable = list(iter_float32_batches(iter(chunks), batch_size=13))
    assert float_bits(flatten(from_iterable)) == TWO_EXT_EXPECTED_BITS

    from_bytes = list(iter_float32_batches(TWO_EXT_STREAM, batch_size=13))
    assert float_bits(flatten(from_bytes)) == TWO_EXT_EXPECTED_BITS

    from_file = list(iter_float32_batches(io.BytesIO(TWO_EXT_STREAM), batch_size=13))
    assert float_bits(flatten(from_file)) == TWO_EXT_EXPECTED_BITS

    result = decode_float32_stream(chunks, batch_size=13)
    assert result.state.status == StreamStatus.COMPLETE.value
    assert float_bits(flatten(result.batches)) == TWO_EXT_EXPECTED_BITS


def test_on_batch_receives_same_batch_objects():
    seen = []
    decoder = Float32ExtStreamDecoder(batch_size=2, on_batch=seen.append)
    returned = decoder.feed(pack_float_ext([1.0, 2.0, 3.0]))
    decoder.finish()
    assert len(returned) == 2
    assert seen == returned
    assert seen[0] is returned[0]


def test_batch_size_must_not_exceed_contract():
    with pytest.raises(ValueError, match="4096"):
        Float32ExtStreamDecoder(batch_size=4097)
    with pytest.raises(ValueError):
        Float32ExtStreamDecoder(batch_size=0)


def test_warm_working_memory_below_768_kib():
    count = 120_000
    payload = struct.pack(">%df" % count, *[float(index) for index in range(count)])
    wire = b"\xc9" + struct.pack(">I", len(payload)) + b"\x2a" + payload + TAIL_MARKER

    decoder = Float32ExtStreamDecoder(batch_size=4096)
    warm_stream = pack_float_ext([1.0, 2.0, 3.0, 4.0]) + TAIL_MARKER
    for index in range(0, len(warm_stream), 11):
        decoder.feed(warm_stream[index : index + 11])
    decoder.finish()
    decoder.reset()

    gc.collect()
    tracemalloc.start()
    try:
        for offset in range(0, len(wire), 4096):
            for batch in decoder.iter_feed(wire[offset : offset + 4096]):
                assert batch.count <= 4096
        state = decoder.finish()
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert state.status == StreamStatus.COMPLETE.value
    assert state.sample_count == count
    assert peak_bytes < 768 * 1024, peak_bytes
