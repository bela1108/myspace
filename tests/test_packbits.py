import tracemalloc

import numpy as np
import pytest
from numpy.testing import assert_array_equal

from numcodecs.packbits import PackBits, PackBitsStreamDecoder
from tests.common import (
    check_backwards_compatibility,
    check_config,
    check_encode_decode,
    check_repr,
)

arrays = [
    np.random.randint(0, 2, size=1000, dtype=bool),
    np.random.randint(0, 2, size=(100, 10), dtype=bool),
    np.random.randint(0, 2, size=(10, 10, 10), dtype=bool),
    np.random.randint(0, 2, size=1000, dtype=bool).reshape(10, 10, 10, order='F'),
]


def test_encode_decode():
    codec = PackBits()
    for arr in arrays:
        check_encode_decode(arr, codec)
    # check different number of left-over bits
    arr = np.random.randint(0, 2, size=1000, dtype=bool)
    for size in list(range(1, 17)):
        check_encode_decode(arr[:size], codec)


def test_config():
    codec = PackBits()
    check_config(codec)


def test_repr():
    check_repr("PackBits()")


def test_backwards_compatibility():
    check_backwards_compatibility(PackBits.codec_id, arrays, [PackBits()])


def _make_segment_stream(sizes, seed=0):
    codec = PackBits()
    rng = np.random.RandomState(seed)
    segments = [rng.randint(0, 2, size=n).astype(bool) for n in sizes]
    stream = b''.join(codec.encode(seg).tobytes() for seg in segments)
    return segments, stream


def _check_segments(out, segments):
    assert [i for i, _ in out] == list(range(len(segments)))
    for (_, bits), expected in zip(out, segments, strict=True):
        assert bits.dtype == bool
        assert_array_equal(bits, expected)


def test_stream_decoder_concatenated_segments_mismatch():
    # decoding concatenated per-segment encodings in one pass miscounts
    # logical bits, because each segment is padded to a whole byte
    codec = PackBits()
    segments, stream = _make_segment_stream([3, 13, 11])
    assert sum(seg.size for seg in segments) == 27
    naive = codec.decode(np.frombuffer(stream, dtype='u1'))
    assert naive.size == 51
    decoder = PackBitsStreamDecoder([3, 13, 11])
    out = decoder.feed(stream)
    decoder.flush()
    assert sum(bits.size for _, bits in out) == 27
    _check_segments(out, segments)


def test_stream_decoder_matches_offline_decode():
    codec = PackBits()
    sizes = [0, 1, 7, 8, 9, 100, 8190, 8191, 3, 13, 11, 0]
    segments, stream = _make_segment_stream(sizes, seed=1)
    decoder = PackBitsStreamDecoder(sizes)
    out = decoder.feed(stream)
    decoder.flush()
    assert decoder.segments_decoded == len(sizes)
    _check_segments(out, segments)
    # identical to decoding each segment offline
    pos = 0
    for n, (_, bits) in zip(sizes, out, strict=True):
        n_bytes = 1 + (n + 7) // 8
        offline = codec.decode(np.frombuffer(stream[pos : pos + n_bytes], dtype='u1'))
        assert_array_equal(bits, offline)
        pos += n_bytes


@pytest.mark.parametrize('seed', [2, 3, 4])
def test_stream_decoder_chunked_feeding(seed):
    sizes = [0, 1, 5, 8, 9, 63, 64, 65, 1000, 8191, 2, 0, 17]
    segments, stream = _make_segment_stream(sizes, seed=seed)
    rng = np.random.RandomState(seed + 100)
    # random chunk sizes between 1 and 4096 bytes, plus empty feeds
    chunks = []
    pos = 0
    while pos < len(stream):
        n = int(rng.randint(1, 4097))
        chunks.append(stream[pos : pos + n])
        pos += n
    chunks.insert(2, b'')
    decoder = PackBitsStreamDecoder(iter(sizes))
    out = []
    for chunk in chunks:
        out.extend(decoder.feed(chunk))
    decoder.flush()
    _check_segments(out, segments)
    # byte-by-byte feeding gives identical results
    decoder = PackBitsStreamDecoder(sizes)
    out = []
    for i in range(len(stream)):
        out.extend(decoder.feed(stream[i : i + 1]))
    decoder.flush()
    _check_segments(out, segments)


def test_stream_decoder_early_delivery():
    sizes = [3, 13, 11]
    segments, stream = _make_segment_stream(sizes, seed=5)
    decoder = PackBitsStreamDecoder(sizes)
    # feed exactly the first segment's bytes; it is delivered before the
    # rest of the stream arrives
    n_bytes = 1 + (3 + 7) // 8
    out = decoder.feed(stream[:n_bytes])
    assert [i for i, _ in out] == [0]
    assert_array_equal(out[0][1], segments[0])
    assert decoder.segments_decoded == 1
    # a chunk ending on the boundary between two segments delivers both
    out = decoder.feed(stream[n_bytes:])
    assert [i for i, _ in out] == [1, 2]
    decoder.flush()


def test_stream_decoder_empty_segment_vs_truncation():
    sizes = [5, 0, 7]
    segments, stream = _make_segment_stream(sizes, seed=6)
    decoder = PackBitsStreamDecoder(sizes)
    out = decoder.feed(stream)
    decoder.flush()
    _check_segments(out, segments)
    # the empty segment is delivered as an empty array at its own index
    assert out[1][0] == 1
    assert out[1][1].size == 0
    # a stream ending mid-segment is reported by flush, not silently
    # treated as an empty or complete final segment
    decoder = PackBitsStreamDecoder(sizes)
    out = decoder.feed(stream[:-1])
    assert [i for i, _ in out] == [0, 1]
    with pytest.raises(ValueError, match='truncated'):
        decoder.flush()
    # a stream ending before an empty final segment is also truncated
    decoder = PackBitsStreamDecoder([5, 0])
    decoder.feed(stream[:2])
    with pytest.raises(ValueError, match='truncated'):
        decoder.flush()


def test_stream_decoder_errors():
    _, stream = _make_segment_stream([10, 20], seed=7)
    # corrupt header byte: decoded size no longer matches the expected size
    bad = bytearray(stream)
    bad[0] = 3
    decoder = PackBitsStreamDecoder([10, 20])
    with pytest.raises(ValueError, match='corrupt'):
        decoder.feed(bytes(bad))
    # trailing garbage after the final segment
    decoder = PackBitsStreamDecoder([10, 20])
    decoder.feed(stream + b'x')
    with pytest.raises(ValueError, match='undecoded bytes'):
        decoder.flush()
    # negative segment size
    decoder = PackBitsStreamDecoder([-1])
    with pytest.raises(ValueError, match='non-negative'):
        decoder.feed(b'x')
    # non-integer segment size
    decoder = PackBitsStreamDecoder([1.5])
    with pytest.raises(TypeError):
        decoder.feed(b'x')
    # feed after flush
    decoder = PackBitsStreamDecoder([10])
    decoder.feed(stream[:3])
    decoder.flush()
    with pytest.raises(ValueError, match='closed'):
        decoder.feed(b'x')
    with pytest.raises(ValueError, match='closed'):
        decoder.flush()
    # no segments at all
    decoder = PackBitsStreamDecoder([])
    assert decoder.feed(b'') == []
    decoder.flush()
    assert decoder.closed


def test_stream_decoder_large_stream_memory():
    # one-way stream of 2,097,159 logical bits, segment sizes capped at
    # 8,191 bits, fed in chunks of 1 to 4,096 bytes; decoding must not
    # accumulate state beyond the input and the delivered segments
    target = 2_097_159
    rng = np.random.RandomState(42)
    sizes = []
    total = 0
    while target - total > 8191:
        n = int(rng.randint(1, 8192))
        sizes.append(n)
        total += n
    sizes.insert(len(sizes) // 2, 0)  # include an empty segment
    sizes.append(target - total)
    assert sum(sizes) == target
    assert max(sizes) <= 8191

    codec = PackBits()
    all_bits = rng.randint(0, 2, size=target).astype(bool)
    parts = []
    offset = 0
    for n in sizes:
        parts.append(codec.encode(all_bits[offset : offset + n]).tobytes())
        offset += n
    stream = b''.join(parts)
    del parts

    chunks = []
    pos = 0
    while pos < len(stream):
        n = int(rng.randint(1, 4097))
        chunks.append(stream[pos : pos + n])
        pos += n

    decoder = PackBitsStreamDecoder(iter(sizes))
    expected_index = 0
    offset = 0
    tracemalloc.start()
    try:
        for chunk in chunks:
            for idx, bits in decoder.feed(chunk):
                # content and segment number verifiable item by item
                assert idx == expected_index
                n = sizes[idx]
                assert_array_equal(bits, all_bits[offset : offset + n])
                offset += n
                expected_index += 1
            # undecoded buffered bytes stay bounded by one chunk plus
            # one segment
            assert decoder.pending_bytes < 4096 + 1 + (8191 + 7) // 8
        decoder.flush()
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    assert expected_index == len(sizes)
    assert offset == target
    # peak extra memory while consuming stays well below 256 KiB
    assert peak < 256 * 1024
