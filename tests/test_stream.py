import tracemalloc

import numpy as np
import pytest

import resampy
from resampy import StreamResampler, stream_resample


SR_ORIG = 44100
SR_NEW = 16000
N_INPUT = 96018
EXPECTED_OUTPUT = 34836


def make_signal():
    rng = np.random.default_rng(20261210)
    return rng.normal(size=N_INPUT)


def run_stream(x, bounds, replay=True, empty=True):
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    outputs = []
    start = 0

    for end in bounds:
        if empty:
            outputs.append(stream.process(np.empty(0), start=start))
        outputs.append(stream.process(x[start:end], start=start))
        if replay:
            outputs.append(stream.process(x[start:end], start=start))
        start = end

    outputs.append(stream.flush())
    return np.concatenate(outputs), stream


def test_stream_length_matches_one_shot():
    x = make_signal()
    y, stream = run_stream(x, [N_INPUT], replay=False, empty=False)

    assert len(y) == EXPECTED_OUTPUT
    assert stream.next_output_sample == EXPECTED_OUTPUT
    assert stream.is_finished


@pytest.mark.parametrize(
    "bounds",
    [
        [N_INPUT],
        [1, 66, 67, 100, 1000, 32000, 64000, N_INPUT],
        [67, 1000, N_INPUT],
    ],
)
def test_stream_matches_one_shot_with_boundary_semantics(bounds):
    x = make_signal()
    expected = resampy.resample(x, SR_ORIG, SR_NEW, filter="kaiser_fast")
    y, _ = run_stream(x, bounds)

    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)
    assert np.array_equal(y, expected)


def test_three_worker_concatenation():
    x = make_signal()
    expected = resampy.resample(x, SR_ORIG, SR_NEW, filter="kaiser_fast")
    split_points = [0, N_INPUT // 3, 2 * N_INPUT // 3, N_INPUT]
    filter_width = StreamResampler(
        SR_ORIG, SR_NEW, filter="kaiser_fast"
    ).filter_width
    outputs = []

    for worker_id in range(3):
        owned_start = split_points[worker_id]
        owned_end = split_points[worker_id + 1]
        read_start = max(0, owned_start - filter_width)
        read_end = min(N_INPUT, owned_end + filter_width)
        stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
        head = stream.process(x[read_start:read_end], start=read_start)
        first_output = int(np.ceil(owned_start * SR_NEW / SR_ORIG))
        end_output = int(np.ceil(owned_end * SR_NEW / SR_ORIG))
        if worker_id == 2:
            end_output = len(expected)
        if worker_id == 2:
            tail = stream.flush()
            worker_output = np.concatenate([head, tail])
        else:
            worker_output = head
        produced_before = stream.next_output_sample - len(worker_output)
        outputs.append(
            worker_output[
                first_output - produced_before:end_output - produced_before
            ]
        )

    y = np.concatenate(outputs)

    assert len(y) == len(expected)
    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)


def test_empty_chunks_and_pause_do_not_change_state():
    x = make_signal()
    expected = resampy.resample(x, SR_ORIG, SR_NEW, filter="kaiser_fast")
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    outputs = []
    start = 0

    for end in [67, 1000, 32000, N_INPUT]:
        for _ in range(4):
            empty_output = stream.process([])
            assert empty_output.shape == (0,)
            assert stream.next_sample == start
        outputs.append(stream.process(x[start:end], start=start))
        start = end

    outputs.append(stream.flush())
    y = np.concatenate(outputs)

    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)


def test_replayed_accepted_chunk_is_idempotent():
    x = make_signal()
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    first = stream.process(x[:1000], start=0)
    replayed = stream.process(x[:1000], start=0)
    second = stream.process(x[1000:2000], start=1000)
    tail = stream.flush()
    y = np.concatenate([first, replayed, second, tail])

    expected = resampy.resample(x[:2000], SR_ORIG, SR_NEW, filter="kaiser_fast")
    assert replayed.shape == (0,)
    assert stream.next_sample == 2000
    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)


def test_explicit_sample_numbers_reject_gaps_and_overlap():
    x = make_signal()
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    stream.process(x[:100], start=0)

    with pytest.raises(ValueError, match="Non-contiguous"):
        stream.process(x[101:102], start=101)

    with pytest.raises(ValueError, match="overlaps unprocessed"):
        stream.process(x[90:101], start=90)


def test_flush_and_finished_semantics():
    x = make_signal()
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    head = stream.process(x[:1000], start=0)
    tail = stream.flush()

    assert stream.is_finished
    assert len(head) + len(tail) == int(1000 * SR_NEW / SR_ORIG)
    with pytest.raises(RuntimeError, match="after flush"):
        stream.process(x[1000:1001], start=1000)


def test_flush_without_input_is_empty_and_repeatable():
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    first = stream.flush()
    second = stream.flush()

    assert first.shape == (0,)
    assert second.shape == (0,)
    assert stream.is_finished


def test_reset_allows_reusing_stream_configuration():
    x = make_signal()[:1000]
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    stream.process(x, start=0)
    stream.flush()

    stream.reset()
    head = stream.process(x, start=0)
    tail = stream.flush()
    y = np.concatenate([head, tail])

    expected = resampy.resample(x, SR_ORIG, SR_NEW, filter="kaiser_fast")
    assert stream.next_sample == 1000
    assert stream.next_output_sample == len(expected)
    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)


def test_first_output_respects_fixed_lookahead_and_time_coordinates():
    x = make_signal()
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    assert stream.lookahead == 67
    assert stream.process(x[:66], start=0).shape == (0,)
    first_output = stream.process(x[66:67], start=66)

    assert len(first_output) == 1
    assert stream.next_output_sample == 1
    assert stream.output_time(0) == 0.0
    assert stream.output_time(1) == SR_ORIG / SR_NEW


def test_integer_input_uses_float32_output():
    x = (100 * make_signal()).astype(np.int16)
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    y = stream.process(x[:1000], start=0)

    assert y.dtype == np.float32
    assert stream.flush().dtype == np.float32


@pytest.mark.parametrize("dtype", [np.complex64, np.complex128])
def test_complex_input_preserves_dtype(dtype):
    x = (make_signal() + 1j * make_signal()).astype(dtype)
    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    y = stream.process(x[:1000], start=0)

    assert y.dtype == dtype
    assert stream.flush().dtype == dtype


def test_stream_resample_helper():
    x = make_signal()
    expected = resampy.resample(x, SR_ORIG, SR_NEW, filter="kaiser_fast")

    y = stream_resample(x, SR_ORIG, SR_NEW, chunk_size=1000, filter="kaiser_fast")

    np.testing.assert_allclose(y, expected, atol=2e-6, rtol=0)


def test_additional_working_memory_under_3mib():
    x = make_signal()
    warm = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")
    warm.process(np.zeros(128))
    warm.flush()

    stream = StreamResampler(SR_ORIG, SR_NEW, filter="kaiser_fast")

    tracemalloc.start()
    head = stream.process(x, start=0)
    tail = stream.flush()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(head) + len(tail) == EXPECTED_OUTPUT
    assert peak < 3 * 1024 * 1024
