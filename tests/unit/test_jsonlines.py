import random
import time
import tracemalloc

import pytest

import msgspec
from msgspec.jsonlines import (
    PendingRecord,
    Record,
    scan_json_bytes,
    scan_json_file,
    scan_json_lines,
)


def make_log_lines(count, seed=1234):
    rng = random.Random(seed)
    levels = ["DEBUG", "INFO", "WARNING", "ERROR"]
    lines = []
    for i in range(count):
        rec = {
            "seq": i,
            "ts": 1_733_788_800 + i,
            "level": rng.choice(levels),
            "msg": f"event {i} " + "x" * rng.randint(0, 40),
        }
        lines.append(msgspec.json.encode(rec))
    return lines


def make_mixed_sample(count, seed=1234, trailing_newline=True):
    """A sample log with empty lines and truncated records mixed in."""
    rng = random.Random(seed + 1)
    parts = []
    for line in make_log_lines(count, seed):
        r = rng.random()
        if r < 0.02:
            parts.append(b"")  # empty line
        elif r < 0.04:
            parts.append(line[: len(line) // 2])  # truncated record
        else:
            parts.append(line)
    data = b"\n".join(parts)
    if trailing_newline:
        data += b"\n"
    return data


def chunk_bytes(data, size):
    return [data[i : i + size] for i in range(0, len(data), size)]


def random_chunks(data, seed, min_size=16, max_size=65536):
    rng = random.Random(seed)
    chunks = []
    pos = 0
    while pos < len(data):
        step = rng.randint(min_size, max_size)
        chunks.append(data[pos : pos + step])
        pos += step
    return chunks


def assert_positions(data, events):
    """Every event must point at its line in the original bytes."""
    for event in events:
        line = data[event.offset : event.offset + event.length]
        end = event.offset + event.length
        assert end == len(data) or data[end : end + 1] == b"\n"
        if isinstance(event, Record):
            assert msgspec.json.decode(line) == event.value
        else:
            assert line  # a pending record always has content


class TestClassification:
    def test_truncated_records_between_and_after_valid_ones(self):
        # Two complete records with a truncated record in between, and a
        # truncated record at the tail: each is located independently, and
        # the valid record after the broken one is still accepted.
        data = b'{"a": 1}\n{"b": 2\n{"c": 3}\n{"d": 4'
        events = list(scan_json_lines([data]))
        assert len(events) == 4

        assert events[0] == Record(1, 0, 8, {"a": 1})
        assert events[2] == Record(3, 17, 8, {"c": 3})

        assert isinstance(events[1], PendingRecord)
        assert events[1][:3] == (2, 9, 7)
        assert isinstance(events[3], PendingRecord)
        assert events[3][:3] == (4, 26, 7)
        for event in events[1], events[3]:
            assert "DecodeError" in event.error

        assert_positions(data, events)
        # The whole-buffer reference agrees
        assert list(scan_json_bytes(data)) == events

    def test_accepted_records_are_streamed_before_a_broken_tail(self):
        # Already-accepted records are delivered before the incomplete
        # record is even seen: they are never revoked or lost.
        gen = scan_json_lines(iter([b'{"a": 1}\n', b'{"b": 2']))
        assert next(gen) == Record(1, 0, 8, {"a": 1})
        rest = list(gen)
        assert len(rest) == 1
        assert isinstance(rest[0], PendingRecord)
        assert rest[0][:3] == (2, 9, 7)

    def test_empty_lines_skipped_but_still_numbered(self):
        data = b'\n{"a": 1}\n\n\n{"b": 2}\n\n'
        events = list(scan_json_lines([data]))
        assert events == [
            Record(2, 1, 8, {"a": 1}),
            Record(5, 12, 8, {"b": 2}),
        ]
        assert_positions(data, events)
        assert list(scan_json_bytes(data)) == events

    def test_only_empty_lines(self):
        for data in (b"", b"\n", b"\n\n\n"):
            assert list(scan_json_lines([data])) == []
            assert list(scan_json_bytes(data)) == []

    def test_final_line_without_newline_same_rule(self):
        # A complete final line without a trailing newline is accepted,
        # exactly as if it were newline-terminated.
        assert list(scan_json_lines([b'{"a": 1}\n{"b": 2}'])) == list(
            scan_json_lines([b'{"a": 1}\n{"b": 2}\n'])
        )
        # An incomplete final line without a trailing newline is pending,
        # exactly as if it were newline-terminated.
        assert list(scan_json_lines([b'{"a": 1}\n{"b": 2'])) == list(
            scan_json_lines([b'{"a": 1}\n{"b": 2\n'])
        )
        # An empty final segment is skipped, with or without a newline.
        assert list(scan_json_lines([b'{"a": 1}\n'])) == list(
            scan_json_lines([b'{"a": 1}\n\n'])
        )

    def test_crlf_line_endings(self):
        data = b'{"a": 1}\r\n{"b": 2}\r\n'
        events = list(scan_json_lines([data]))
        assert events == [
            Record(1, 0, 9, {"a": 1}),
            Record(2, 10, 9, {"b": 2}),
        ]
        assert list(scan_json_bytes(data)) == events

    def test_scalars_and_nested_values(self):
        data = b'1\n"two"\n[1, 2, 3]\n{"a": {"b": null}}\ntrue\n'
        events = list(scan_json_lines([data]))
        assert [e.value for e in events] == [
            1,
            "two",
            [1, 2, 3],
            {"a": {"b": None}},
            True,
        ]
        assert [e.line_no for e in events] == [1, 2, 3, 4, 5]


class TestChunkInvariance:
    @pytest.mark.parametrize(
        "chunk_size",
        [1, 2, 3, 5, 16, 17, 64, 1000, 4096, 65536, 10**9],
    )
    def test_chunk_size_does_not_change_results(self, chunk_size):
        data = make_mixed_sample(500, trailing_newline=False)
        ref = list(scan_json_bytes(data))
        events = list(scan_json_lines(chunk_bytes(data, chunk_size)))
        assert events == ref
        assert_positions(data, events)

    def test_mixed_chunk_types(self):
        data = make_mixed_sample(100)
        ref = list(scan_json_bytes(data))
        chunks = []
        for i, chunk in enumerate(chunk_bytes(data, 37)):
            if i % 3 == 0:
                chunks.append(bytearray(chunk))
            elif i % 3 == 1:
                chunks.append(memoryview(chunk))
            else:
                chunks.append(chunk)
        assert list(scan_json_lines(chunks)) == ref

    def test_empty_chunks_ignored(self):
        data = b'{"a": 1}\n{"b": 2}\n'
        chunks = [b"", data[:5], b"", data[5:], b""]
        assert list(scan_json_lines(chunks)) == list(scan_json_bytes(data))

    def test_random_chunking_50000_lines_matches_reference(self):
        # A 50000-line sample, split into random chunks of 16 bytes to
        # 64 KiB, must yield the same ordered record numbers and byte
        # positions as the whole-buffer reference.
        data = make_mixed_sample(50000, trailing_newline=False)
        ref = list(scan_json_bytes(data))
        events = list(scan_json_lines(random_chunks(data, seed=99)))
        assert [(e.line_no, e.offset) for e in events] == [
            (e.line_no, e.offset) for e in ref
        ]
        assert events == ref
        assert_positions(data, events)
        # Both accepted and pending records are present and ordered
        kinds = [type(e) for e in events]
        assert Record in kinds and PendingRecord in kinds
        line_nos = [e.line_no for e in events]
        assert line_nos == sorted(line_nos)

    def test_random_chunking_50000_lines_repeated(self):
        data = make_mixed_sample(50000)
        ref = list(scan_json_bytes(data))
        for seed in (1, 2, 3):
            events = list(scan_json_lines(random_chunks(data, seed=seed)))
            assert events == ref


class TestScanJsonFile:
    def test_scan_path_and_file_object(self, tmp_path):
        data = make_mixed_sample(1000, trailing_newline=False)
        path = tmp_path / "sample.log"
        path.write_bytes(data)
        ref = list(scan_json_bytes(data))
        assert list(scan_json_file(path)) == ref
        assert list(scan_json_file(str(path))) == ref
        with open(path, "rb") as f:
            assert list(scan_json_file(f, chunk_size=16)) == ref

    def test_invalid_chunk_size(self, tmp_path):
        path = tmp_path / "sample.log"
        path.write_bytes(b'{"a": 1}\n')
        with pytest.raises(ValueError):
            list(scan_json_file(path, chunk_size=0))


class TestDecoders:
    def test_custom_typed_decoder(self):
        class Point(msgspec.Struct):
            x: int
            y: int

        decode = msgspec.json.Decoder(Point).decode
        data = b'{"x": 1, "y": 2}\n{"x": 1}\n{"x": 3, "y": 4}\n'
        events = list(scan_json_lines([data], decode=decode))
        assert events[0] == Record(1, 0, 16, Point(1, 2))
        assert isinstance(events[1], PendingRecord)
        assert events[1][:3] == (2, 17, 8)
        assert events[2] == Record(3, 26, 16, Point(3, 4))
        # The reference applies the same decoder
        assert list(scan_json_bytes(data, decode=decode)) == events

    def test_invalid_input_types(self):
        with pytest.raises(TypeError):
            list(scan_json_lines([b'{"a": 1}\n', "nope"]))
        with pytest.raises(TypeError):
            list(scan_json_bytes("nope"))

    def test_buffer_types_accepted(self):
        data = b'{"a": 1}\n'
        ref = list(scan_json_bytes(data))
        assert list(scan_json_bytes(bytearray(data))) == ref
        assert list(scan_json_bytes(memoryview(data))) == ref


class TestResourceUsage:
    def test_memory_peak_below_8mib(self):
        # Streaming a 50000-line healthy sample must stay bounded: the
        # extra peak (beyond the input bytes) stays well below 8 MiB.
        data = b"\n".join(make_log_lines(50000)) + b"\n"
        view = memoryview(data)
        chunks = [view[i : i + 65536] for i in range(0, len(data), 65536)]

        tracemalloc.start()
        try:
            count = 0
            checksum = 0
            for event in scan_json_lines(chunks):
                count += 1
                checksum += event.offset
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert count == 50000
        assert checksum > 0
        assert peak < 8 * 1024 * 1024

    def test_streaming_throughput_vs_batch_decode(self):
        # On healthy input, streaming throughput must be at least 70% of
        # the initial whole-buffer batch decode.
        data = b"\n".join(make_log_lines(50000)) + b"\n"
        chunks = chunk_bytes(data, 65536)

        def run_batch():
            return list(scan_json_bytes(data))

        def run_stream():
            return list(scan_json_lines(chunks))

        def best_time(fn, rounds=5):
            best = float("inf")
            for _ in range(rounds):
                start = time.perf_counter()
                fn()
                best = min(best, time.perf_counter() - start)
            return best

        run_batch()
        run_stream()
        batch = best_time(run_batch)
        stream = best_time(run_stream)
        assert stream <= batch / 0.7
