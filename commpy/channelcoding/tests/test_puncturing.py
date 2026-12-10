import json
import os
import tempfile
import tracemalloc

os.environ.setdefault('MPLBACKEND', 'Agg')
os.environ.setdefault(
    'MPLCONFIGDIR',
    os.path.join(tempfile.gettempdir(), 'commpy-puncturing-mpl'))
os.makedirs(os.environ['MPLCONFIGDIR'], exist_ok=True)

import numpy as np
import pytest
from numpy.testing import assert_array_equal

from commpy.channelcoding.convcode import (
    DepuncturingStream,
    PuncturingStream,
    depuncture_segments,
    depuncturing,
    puncture_segments,
    puncturing,
)


MASK = np.array([1, 1, 0, 0, 1, 1, 0], dtype=np.int8)
MASK_PERIOD = MASK.size
SEED_BITS = np.random.default_rng(65).integers(0, 2, size=45).astype(np.int8)
EXPECTED_45 = puncturing(SEED_BITS, MASK)
EXPECTED_45_TEXT = '00000110101001111011000001'
NAIVE_FIVE_SEGMENTS_TEXT = '000001100110101011011100010110'
GLOBAL_BLANK_POSITIONS = [2, 3, 6, 9, 10, 13, 16, 17, 20, 23, 24,
                          27, 30, 31, 34, 37, 38, 41, 44]


def drain_forward(stream, batch_size):
    batches = []
    for batch in stream.iter_batches(batch_size):
        assert batch.dtype == np.int8
        assert batch.size <= batch_size
        batches.append(batch)
    if not batches:
        return np.empty(0, dtype=np.int8)
    return np.concatenate(batches)


def drain_readback(stream, batch_size):
    batches = []
    for batch in stream.iter_batches(batch_size):
        assert batch.dtype == np.int8
        assert batch.size <= batch_size
        batches.append(batch)
    if not batches:
        return np.empty(0, dtype=np.int8)
    return np.concatenate(batches)


def reference_readback(bits, mask, length):
    phase = mask[np.arange(length) % mask.size].astype(bool)
    reference = np.zeros(length, dtype=np.int8)
    reference[phase] = puncturing(bits, mask) if bits is None else bits
    return reference, np.flatnonzero(~phase), np.flatnonzero(phase)


def test_legacy_puncturing_contract_remains_available():
    assert_array_equal(
        puncturing(np.arange(7), np.array([1, 0, 1])),
        np.array([0, 2, 3, 5, 6]))
    restored = depuncturing(
        np.array([0, 2, 3, 5, 6]), np.array([1, 0, 1]), 7)
    assert_array_equal(restored, np.array([0.0, 0.0, 2.0, 3.0, 0.0, 5.0, 6.0]))


def test_45_bit_example_matches_single_sequence_reference():
    assert EXPECTED_45.size == 26
    assert ''.join(map(str, EXPECTED_45)) == EXPECTED_45_TEXT

    segments = np.array_split(SEED_BITS, 5)
    naive_local = np.concatenate([puncturing(segment, MASK) for segment in segments])
    assert naive_local.size == 30
    assert ''.join(map(str, naive_local)) == NAIVE_FIVE_SEGMENTS_TEXT

    assert_array_equal(puncture_segments(segments, MASK), EXPECTED_45)

    for batch_size in (1, 2, 3, 7, 8, 9, 13, 4096):
        stream = PuncturingStream(MASK, max_batch=batch_size)
        for segment in segments:
            stream.feed(segment)
        got = drain_forward(stream, batch_size)
        assert_array_equal(got, EXPECTED_45)
        assert stream.input_position == 45
        assert stream.output_count == 26


def test_readback_blank_positions_match_global_reference():
    reference, blank_positions, filled_positions = reference_readback(
        EXPECTED_45, MASK, 45)

    assert blank_positions.tolist() == GLOBAL_BLANK_POSITIONS
    assert filled_positions.tolist() == [
        index for index in range(45) if index not in GLOBAL_BLANK_POSITIONS]
    assert_array_equal(
        depuncturing(EXPECTED_45, MASK, 45), reference.astype(float))

    segments = np.array_split(SEED_BITS, 5)
    offsets = np.cumsum([0] + [len(segment) for segment in segments[:-1]])
    segment_readback = []
    for segment, offset in zip(segments, offsets):
        kept = puncturing(segment, MASK, offset=offset)
        segment_readback.append(
            depuncturing(kept, MASK, len(segment), offset=offset).astype(np.int8))
    assert_array_equal(np.concatenate(segment_readback), reference)

    for batch_size in (1, 2, 3, 7, 8, 9, 13, 4096):
        stream = DepuncturingStream(MASK, original_length=45, max_batch=batch_size)
        stream.feed(EXPECTED_45)
        assert_array_equal(drain_readback(stream, batch_size), reference)

    stream = DepuncturingStream(MASK, original_length=45)
    stream.feed(EXPECTED_45)
    report = stream.read_batch()
    assert report.start == 0
    assert report.stop == 45
    assert_array_equal(report.bits, reference)
    assert_array_equal(report.blank_positions, blank_positions)
    assert_array_equal(report.filled_positions, filled_positions)

    bit_by_bit = DepuncturingStream(MASK, original_length=45, max_batch=4)
    for bit in EXPECTED_45:
        bit_by_bit.feed(np.array([bit], dtype=np.int8))
    assert_array_equal(drain_readback(bit_by_bit, 4), reference)


def test_empty_batches_and_empty_final_remainder_are_reviewable():
    forward = PuncturingStream(MASK)
    assert forward.read().size == 0
    forward.feed(np.empty(0, dtype=np.int8))
    assert forward.read().size == 0
    assert forward.input_position == 0
    assert forward.output_count == 0
    forward.feed(SEED_BITS)
    assert_array_equal(drain_forward(forward, 4096), EXPECTED_45)

    empty_readback = DepuncturingStream(MASK, original_length=0)
    assert empty_readback.read().size == 0
    assert empty_readback.eof
    empty_readback.feed(np.empty(0, dtype=np.int8))
    assert empty_readback.compressed_count == 0

    assert_array_equal(
        depuncture_segments([], MASK, original_length=0),
        np.empty(0, dtype=np.int8))
    assert_array_equal(puncture_segments([], MASK), np.empty(0, dtype=np.int8))

    mixed_segments = [
        np.empty(0, dtype=np.int8),
        SEED_BITS[:12],
        np.empty(0, dtype=np.int8),
        SEED_BITS[12:],
    ]
    assert_array_equal(puncture_segments(mixed_segments, MASK), EXPECTED_45)
    mixed_stream = PuncturingStream(MASK)
    for segment in mixed_segments:
        mixed_stream.feed(segment)
    assert_array_equal(drain_forward(mixed_stream, 4096), EXPECTED_45)

    incomplete = DepuncturingStream(MASK, original_length=4)
    incomplete.feed(np.array([1], dtype=np.int8))
    with pytest.raises(ValueError, match='fewer retained bits'):
        incomplete.read(4)


def test_forward_checkpoint_resumes_after_pause():
    chunks = [
        SEED_BITS[:1],
        SEED_BITS[1:8],
        SEED_BITS[8:11],
        SEED_BITS[11:28],
        SEED_BITS[28:30],
        SEED_BITS[30:45],
    ]
    first = PuncturingStream(MASK, max_batch=5)
    for chunk in chunks[:3]:
        first.feed(chunk)
    first_output = drain_forward(first, 5)
    state = json.loads(json.dumps(first.checkpoint()))

    resumed = PuncturingStream.from_checkpoint(state)
    for chunk in chunks[3:]:
        resumed.feed(chunk)
    resumed_output = drain_forward(resumed, 5)
    assert_array_equal(np.concatenate([first_output, resumed_output]), EXPECTED_45)
    assert resumed.input_position == 45
    assert resumed.output_count == 26

    consumer_batch = PuncturingStream(MASK, max_batch=10)
    consumer_batch.feed(SEED_BITS)
    first_batch = consumer_batch.read(10)
    mid_state = consumer_batch.checkpoint()
    continued = PuncturingStream.from_checkpoint(mid_state)
    continued.feed(SEED_BITS[consumer_batch.input_position:])
    assert_array_equal(
        np.concatenate([first_batch, drain_forward(continued, 4096)]),
        EXPECTED_45)


def test_readback_checkpoint_resumes_with_remaining_retained_bits():
    reference, _, _ = reference_readback(EXPECTED_45, MASK, 45)
    first = DepuncturingStream(MASK, original_length=45, max_batch=13)
    first.feed(EXPECTED_45[:10])
    first_batch = first.read(13)
    assert first.position == 13
    assert first.compressed_count == 8

    state = json.loads(json.dumps(first.checkpoint()))
    resumed = DepuncturingStream.from_checkpoint(state)
    resumed.feed(EXPECTED_45[first.compressed_count:])
    resumed_batch = drain_readback(resumed, 4096)
    assert_array_equal(np.concatenate([first_batch, resumed_batch]), reference)
    assert resumed.position == 45
    assert resumed.compressed_count == 26


@pytest.mark.parametrize('period', [1, 2, 3, 4, 5, 7, 8, 10, 13])
def test_arbitrary_periods_lengths_and_boundaries(period):
    rng = np.random.default_rng(1000 + period)
    mask = rng.integers(0, 2, size=period).astype(np.int8)
    lengths = [0, 1, 2, period - 1, period, period + 1,
              44, 45, 46, 100, 101, 4095, 4096, 4097]

    for length in lengths:
        bits = rng.integers(0, 2, size=length).astype(np.int8)
        expected = puncturing(bits, mask)
        if length == 0:
            chunks = [bits]
        else:
            cut_count = min(4, length - 1)
            cuts = np.sort(rng.choice(np.arange(1, length), size=cut_count, replace=False))
            chunks = np.split(bits, cuts)

        phase = mask[np.arange(length) % period].astype(bool)
        reference = np.zeros(length, dtype=np.int8)
        reference[phase] = expected

        for batch_size in (1, 3, period, 4096):
            forward = PuncturingStream(mask, max_batch=batch_size)
            for chunk in chunks:
                forward.feed(chunk)
            assert_array_equal(drain_forward(forward, batch_size), expected)

            readback = DepuncturingStream(
                mask, original_length=length, max_batch=batch_size)
            readback.feed(expected)
            assert_array_equal(drain_readback(readback, batch_size), reference)


def test_1_6_million_bit_stream_is_exact_and_uses_bounded_working_memory():
    length = 1_600_000
    bits = np.random.default_rng(65).integers(0, 2, size=length).astype(np.int8)
    expected = puncturing(bits, MASK)
    assert expected.size == 914_286

    phase = MASK[np.arange(length) % MASK_PERIOD].astype(bool)
    reference = np.zeros(length, dtype=np.int8)
    reference[phase] = expected

    tracemalloc.start()
    forward = PuncturingStream(MASK, max_batch=4096)
    forward.feed(bits)
    output_offset = 0
    batch_count = 0
    largest_batch = 0

    while not forward.eof:
        batch = forward.read()
        batch_count += 1
        largest_batch = max(largest_batch, batch.size)
        assert batch.size <= 4096
        assert_array_equal(batch, expected[output_offset:output_offset + batch.size])
        output_offset += batch.size

    _, forward_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert output_offset == 914_286
    assert forward.input_position == length
    assert batch_count == 224
    assert largest_batch <= 4096
    assert forward_peak < 512 * 1024, forward_peak

    tracemalloc.start()
    readback = DepuncturingStream(MASK, original_length=length, max_batch=4096)
    readback.feed(expected)
    position = 0
    while not readback.eof:
        batch = readback.read()
        assert batch.size <= 4096
        assert_array_equal(batch, reference[position:position + batch.size])
        position += batch.size

    _, readback_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert position == length
    assert readback.compressed_count == 914_286
    assert readback_peak < 512 * 1024, readback_peak
