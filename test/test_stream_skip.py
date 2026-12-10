"""Regression tests for bounded, chunk-safe streaming skip intervals.

The scenario behind these tests is a sequence of metric records carrying one
large, discardable debug tensor.  A skip must consume the whole self-delimiting
value as one logical interval regardless of transport chunk boundaries, keep
memory bounded, and leave the following sealed records in order.
"""

import tracemalloc

import pytest

from msgpack import ExtType, FormatError, OutOfData, StackError, Unpacker, packb
from msgpack.fallback import Unpacker as PurePythonUnpacker

BACKENDS = [
    pytest.param(Unpacker, id="c-extension"),
    pytest.param(PurePythonUnpacker, id="pure-python"),
]


class ChunkReader:
    """Non-seekable byte source that only exposes small read() chunks."""

    def __init__(self, data, chunk_size=4096):
        self.data = data
        self.pos = 0
        self.chunk_size = chunk_size
        self.read_count = 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.chunk_size
        n = min(n, self.chunk_size)
        chunk = self.data[self.pos : self.pos + n]
        self.pos += len(chunk)
        self.read_count += 1
        return chunk


def make_metrics(half):
    return [packb({"seq": i, "kind": "metric", "value": (i * 7) % 100000}) for i in range(2 * half)]


def chunk_bytes(data, size):
    for i in range(0, len(data), size):
        yield data[i : i + size]


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("chunk_size", [1, 7, 64, 4096])
def test_skip_is_one_interval_across_file_chunks(backend, chunk_size):
    before = make_metrics(20)[:20]
    after = make_metrics(20)[20:]
    debug = packb({"kind": "debug_tensor", "data": b"D" * 300_000})
    records = before + [debug] + after
    stream = b"".join(records)
    debug_start = sum(map(len, before))
    debug_end = debug_start + len(debug)

    unpacker = backend(
        ChunkReader(stream, chunk_size),
        read_size=min(chunk_size * 4 + 1, 65536),
        max_buffer_size=256 * 1024 * 1024,
    )

    seqs = []
    for _ in before:
        seqs.append(unpacker.unpack()["seq"])
    assert seqs == list(range(20))
    assert unpacker.tell() == debug_start

    unpacker.skip()
    assert unpacker.tell() == debug_end

    for expected in range(20, 40):
        assert unpacker.unpack()["seq"] == expected
    with pytest.raises(OutOfData):
        unpacker.unpack()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("chunk_size", [1, 13, 4096])
def test_skip_interval_resumes_across_feed_splits(backend, chunk_size):
    records = make_metrics(12)
    debug = packb(["nested", {"big": b"N" * 500_000}, [b"M" * 100_000]])
    stream = b"".join(records[:12] + [debug] + records[12:])
    debug_start = sum(map(len, records[:12]))
    debug_end = debug_start + len(debug)

    unpacker = backend(max_buffer_size=16 * 1024 * 1024)
    chunks = list(chunk_bytes(stream, chunk_size))
    chunk_iter = iter(chunks)

    def run_until_complete(operation):
        while True:
            try:
                return operation()
            except OutOfData:
                unpacker.feed(next(chunk_iter))

    # Deliver and unpack the twelve pre-attachment metrics.
    for expected in range(12):
        obj = run_until_complete(unpacker.unpack)
        assert obj["seq"] == expected

    run_until_complete(unpacker.skip)
    assert unpacker.tell() == debug_end

    for expected in range(12, 24):
        obj = run_until_complete(unpacker.unpack)
        assert obj["seq"] == expected


@pytest.mark.parametrize("backend", BACKENDS)
def test_skip_nested_headers_and_ext_blocks(backend):
    nested = packb(
        [
            {"a": [1, 2, {"deep": b"X" * 100_000}]},
            (b"Y" * 50_000),
            [{"z": [b"Z" * 20_000]}],
        ]
    )
    ext_record = packb(ExtType(11, b"E" * 200_000))
    following = packb({"seq": 99})
    stream = nested + ext_record + following

    hooks = []

    def ext_hook(code, data):
        hooks.append((code, len(data)))
        return ExtType(code, data)

    unpacker = backend(ChunkReader(stream, 37), read_size=4096, ext_hook=ext_hook)
    unpacker.skip()  # nested containers with large leaves
    assert unpacker.tell() == len(nested)
    unpacker.skip()  # extension block
    assert unpacker.tell() == len(nested) + len(ext_record)
    assert hooks == []  # skipping must not construct extension objects
    assert unpacker.unpack() == {"seq": 99}


@pytest.mark.parametrize("backend", BACKENDS)
def test_truncated_skip_has_distinct_outcome_and_resumes(backend):
    declared = 0x100000  # bin32 length: 1 MiB
    header = bytes([0xC6, 0x00, 0x10, 0x00, 0x00])
    partial_payload = b"partial-payload"
    unpacker = backend()
    unpacker.feed(header + partial_payload)
    with pytest.raises(OutOfData):
        unpacker.skip()

    remainder = b"P" * (declared - len(partial_payload)) + packb({"seq": 7})
    unpacker.feed(remainder)
    unpacker.skip()
    assert unpacker.unpack() == {"seq": 7}


@pytest.mark.parametrize("backend", BACKENDS)
def test_invalid_header_and_deep_nesting_are_distinct(backend):
    unpacker = backend()
    unpacker.feed(bytes([0xC1]) + packb(1))
    with pytest.raises(FormatError):
        unpacker.skip()

    unpacker = backend()
    unpacker.feed(bytes([0x91]) * 3000)
    with pytest.raises(StackError):
        unpacker.skip()


@pytest.mark.parametrize("backend", BACKENDS)
def test_switching_methods_while_skip_pending_is_rejected(backend):
    unpacker = backend()
    unpacker.feed(bytes([0xC6, 0x00, 0x01, 0x00, 0x00]) + b"a")  # bin32 len 256
    with pytest.raises(OutOfData):
        unpacker.skip()
    with pytest.raises(ValueError):
        unpacker.unpack()


@pytest.mark.parametrize("backend", BACKENDS)
def test_large_skip_extra_traced_memory_is_bounded(backend):
    payload = b"Q" * (16 * 1024 * 1024)
    debug = packb({"kind": "debug_tensor", "tensor": payload})
    before = packb({"seq": 0})
    after = packb({"seq": 1})
    stream = before + debug + after

    tracemalloc.start()
    try:
        unpacker = backend(
            ChunkReader(stream, 4096),
            read_size=64 * 1024,
            max_buffer_size=256 * 1024 * 1024,
        )
        assert unpacker.unpack() == {"seq": 0}
        unpacker.skip()
        _, peak = tracemalloc.get_traced_memory()
        assert unpacker.unpack() == {"seq": 1}
    finally:
        tracemalloc.stop()
    assert peak < 2 * 1024 * 1024, f"skip path peak traced memory {peak} bytes"


@pytest.mark.parametrize("backend", BACKENDS)
def test_normal_long_entry_still_decodes_at_original_boundary(backend):
    payload = bytes((i * 37) % 256 for i in range(4 * 1024 * 1024))
    record = packb({"id": 42, "blob": payload})
    following = packb({"seq": 5})
    unpacker = backend(ChunkReader(record + following, 1009), read_size=4096)
    obj = unpacker.unpack()
    assert obj["id"] == 42
    assert obj["blob"] == payload
    assert unpacker.tell() == len(record)
    assert unpacker.unpack() == {"seq": 5}
