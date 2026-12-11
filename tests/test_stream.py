import io
import tracemalloc

import pytest

import bitstring
from bitstring import Array, Bits, StreamStatus, StreamingArray


def _chunks(data: bytes, sizes):
    pos = 0
    for size in sizes:
        yield data[pos:pos + size]
        pos += size
    if pos < len(data):
        yield data[pos:]


@pytest.mark.parametrize("sizes", [
    [1] * 80,
    [2, 3, 1, 7, 4, 9, 5],
    [64, 1, 64, 2, 3],
    [1000],
])
def test_stream_matches_array_for_arbitrary_chunks(sizes):
    data = bytes(range(256))
    expected = Array.from_bytes("u13", data)
    stream = StreamingArray("u13", _chunks(data, sizes), chunk_size=8)
    assert stream.to_list() == expected.to_list()


def test_records_have_exact_source_bit_ranges_and_bits():
    data = bytes(range(64))
    source = Bits.from_bytes(data)
    expected = Array.from_bytes("u13", data).to_list()
    records = list(StreamingArray("u13", data, chunk_size=3).records())

    complete = [r for r in records if r.status is StreamStatus.COMPLETE]
    assert [r.value for r in complete] == expected
    assert [r.index for r in complete] == list(range(len(expected)))
    for record in complete:
        assert record.bits == source[record.start:record.end]
        assert record.bit_range == (record.start, record.end)
        assert record.bit_length == 13
    # Every complete record starts exactly where the previous one ended.
    assert [r.end for r in complete[:-1]] == [r.start for r in complete[1:]]


def test_truncated_tail_is_a_separate_status_and_keeps_its_bits():
    data = bytes(range(4))
    stream = StreamingArray("u13", data, chunk_size=1)
    values = list(stream)
    assert values == Array.from_bytes("u13", data).to_list()
    assert len(values) == 2
    assert stream.status is StreamStatus.TRUNCATED
    assert stream.truncated and not stream.complete
    partial = stream.partial
    assert partial is not None and partial.status is StreamStatus.TRUNCATED
    assert partial.value is None
    assert partial.bit_length == 6
    assert partial.start == 26 and partial.end == 32
    source = Bits.from_bytes(data)
    assert partial.bits == source[26:32]
    assert stream.trailing_bits == source[26:32]


def test_partial_bits_carry_into_the_next_feed():
    data = bytes(range(16))
    expected = Array.from_bytes("u13", data).to_list()
    stream = StreamingArray("u13")
    got = []
    # Stop between two values, then continue. The incomplete value must be
    # completed from the following bytes, not dropped or byte-aligned.
    got.extend(stream.feed(data[:1]))
    got.extend(stream.feed(data[1:5]))
    assert stream.trailing_bits
    got.extend(stream.feed(data[5:]))
    stream.finish()
    assert got == expected


class _Transport(io.BytesIO):
    def __init__(self, data: bytes, block: int):
        super().__init__(data)
        self.block = block
        self.read_bytes = 0

    def read(self, size=-1):
        if size >= 0:
            size = min(size, self.block)
        data = super().read(size)
        self.read_bytes += len(data)
        return data


@pytest.mark.parametrize("block", [1, 3, 32, 64, 128, 4096])
def test_first_value_arrives_within_128_bytes(block):
    data = bytes((i * 37) & 0xFF for i in range(138_125))
    transport = _Transport(data, block)
    stream = StreamingArray("u13", transport)
    first = next(stream)
    assert first == Bits.from_bytes(data)[:13].uint
    assert transport.read_bytes <= 128


def test_large_byte_and_short_block_replays_are_bounded():
    n = 85_000
    data = bytes((i * 37) & 0xFF for i in range((n * 13 + 7) // 8))

    for block in (1, 32):
        transport = _Transport(data, block)
        stream = StreamingArray("u13", transport, n=n)
        tracemalloc.start()
        count = 0
        for _ in stream:
            count += 1
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert count == n
        assert peak < 2 * 1024 * 1024
        assert transport.read_bytes == len(data)
