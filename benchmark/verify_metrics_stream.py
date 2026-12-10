#!/usr/bin/env python3
"""Acceptance check for bounded, chunk-safe metric-stream skip intervals.

Story mapping
-------------
An internal-reasoning metrics stream contains 4,500 ordinary metric records
and one roughly 70 MiB debug attachment (a debug tensor).  The debug interval
is allowed to be discarded, but a buffer-bound skip used to lose synchrony
once the interval exceeded the parser window, so the half of the metrics
after the attachment became unreadable.

This verifies the fixed behavior over a genuine non-seekable OS pipe:

* 2,250 ordinary metrics are delivered one by one before the attachment;
* the ~70 MiB debug interval is one explicit skip interval spanning small
  transport splits, with extra peak RSS no larger than 2 MiB;
* the remaining 2,250 sealed metrics are delivered in original order;
* nested headers, extension blocks and tail truncation produce distinct
  outcomes;
* a normal long entry is still fully decoded at its original boundary when
  the caller reads it (SHA-256 verified for the 70 MiB attachment).

Usage:
    .venv/bin/python benchmark/verify_metrics_stream.py
    .venv/bin/python benchmark/verify_metrics_stream.py --backend purepy
    .venv/bin/python benchmark/verify_metrics_stream.py --chunk 1024
"""

import argparse
import hashlib
import json
import os
import resource
import struct
import sys
import threading
import time
import tracemalloc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from msgpack import ExtType, FormatError, OutOfData, StackError, packb  # noqa: E402
from msgpack.fallback import Unpacker as PurePythonUnpacker  # noqa: E402

HALF = 2250
TOTAL_METRICS = 2 * HALF
ATTACH_BYTES = 70 * 1024 * 1024  # exactly 70 MiB, i.e. "about 70 MiB"
TRANSPORT_CHUNK = 4096
READ_SIZE = 64 * 1024
PATTERN_BLOCK = b"DTENSOR-PATTERN-0123456789ABCDEF" * (64 * 1024 // 32)
assert len(PATTERN_BLOCK) == 64 * 1024
BLOCKS = ATTACH_BYTES // len(PATTERN_BLOCK)
assert ATTACH_BYTES % len(PATTERN_BLOCK) == 0
_digest = hashlib.sha256()
for _ in range(BLOCKS):
    _digest.update(PATTERN_BLOCK)
EXPECTED_DIGEST = _digest.hexdigest()

# Exact encoded size of the hand-built attachment record.
ATTACH_RECORD_SIZE = (
    1  # fixmap(3)
    + (1 + 4)
    + (1 + len(b"debug_tensor"))  # key "kind" + value
    + (1 + 5)
    + (1 + 1 + 1 + 1 + 4)  # key "shape" + array(3)[8, 8, u32]
    + (1 + 4)
    + (1 + 4)  # key "data" + bin32 header
    + ATTACH_BYTES
)


def metric_packet(seq):
    return packb(
        {
            "seq": seq,
            "kind": "metric",
            "ts": 1765400000 + seq,
            "value": (seq * 2654435761) & 0xFFFFFFFF,
        }
    )


def write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def write_attachment_header(fd):
    write_all(fd, bytes([0x83]))  # fixmap(3)
    write_all(fd, bytes([0xA4]) + b"kind")
    write_all(fd, bytes([0xAC]) + b"debug_tensor")
    write_all(fd, bytes([0xA5]) + b"shape")
    write_all(fd, bytes([0x93, 0x08, 0x08, 0xCE]) + struct.pack(">I", ATTACH_BYTES // 64))
    write_all(fd, bytes([0xA4]) + b"data")
    write_all(fd, bytes([0xC6]) + struct.pack(">I", ATTACH_BYTES))


def write_attachment_payload(fd):
    for _ in range(BLOCKS):
        write_all(fd, PATTERN_BLOCK)


def writer_main(fd, mode):
    try:
        if mode == "baseline":
            for seq in range(TOTAL_METRICS):
                write_all(fd, metric_packet(seq))
        else:
            for seq in range(HALF):
                write_all(fd, metric_packet(seq))
            write_attachment_header(fd)
            write_attachment_payload(fd)
            for seq in range(HALF, TOTAL_METRICS):
                write_all(fd, metric_packet(seq))
    finally:
        os.close(fd)


class PipeSource:
    """Non-seekable source backed by an OS pipe read end."""

    def __init__(self, fd, chunk_size):
        self.fd = fd
        self.chunk_size = chunk_size
        self.read_count = 0
        self.byte_count = 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.chunk_size
        n = min(n, self.chunk_size)
        try:
            data = os.read(self.fd, n)
        except OSError:
            data = b""
        self.read_count += 1
        self.byte_count += len(data)
        return data


class ByteSource:
    """In-memory non-seekable-shaped source used by the edge checks."""

    def __init__(self, data, chunk_size=4096):
        self.data = data
        self.pos = 0
        self.chunk_size = chunk_size

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.chunk_size
        n = min(n, self.chunk_size)
        chunk = self.data[self.pos : self.pos + n]
        self.pos += len(chunk)
        return chunk


def unpacker_class(backend):
    if backend == "purepy":
        return PurePythonUnpacker
    import msgpack

    return msgpack.Unpacker


def run_worker(mode, backend, chunk_size):
    reader_fd, writer_fd = os.pipe()
    thread = threading.Thread(target=writer_main, args=(writer_fd, mode), daemon=True)
    thread.start()
    # The writer thread closes the process-global write end when finished;
    # this thread only owns the read end.
    source = PipeSource(reader_fd, chunk_size)
    cls = unpacker_class(backend)
    unpacker = cls(source, read_size=READ_SIZE, max_buffer_size=256 * 1024 * 1024)

    result = {"mode": mode, "backend": backend, "chunk_size": chunk_size}
    started = time.perf_counter()

    if mode == "baseline":
        seqs = [unpacker.unpack()["seq"] for _ in range(TOTAL_METRICS)]
        result["ordered"] = seqs == list(range(TOTAL_METRICS))
        result["count"] = len(seqs)

    elif mode == "skip":
        pre_seqs = [unpacker.unpack()["seq"] for _ in range(HALF)]
        result["pre_count"] = len(pre_seqs)
        result["pre_ordered"] = pre_seqs == list(range(HALF))
        result["pre_source_reads"] = source.read_count
        result["pre_last_tell"] = unpacker.tell()

        tracemalloc.start()
        skip_started = time.perf_counter()
        unpacker.skip()
        result["skip_seconds"] = time.perf_counter() - skip_started
        _, skip_traced_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        result["skip_traced_peak_bytes"] = skip_traced_peak
        result["after_skip_tell"] = unpacker.tell()
        result["interval_bytes"] = result["after_skip_tell"] - result["pre_last_tell"]
        result["interval_size_ok"] = result["interval_bytes"] == ATTACH_RECORD_SIZE

        post_seqs = [unpacker.unpack()["seq"] for _ in range(HALF, TOTAL_METRICS)]
        result["post_count"] = len(post_seqs)
        result["post_ordered"] = post_seqs == list(range(HALF, TOTAL_METRICS))
        result["all_ordered"] = pre_seqs + post_seqs == list(range(TOTAL_METRICS))
        result["source_reads"] = source.read_count
        result["source_bytes"] = source.byte_count

    elif mode == "read":
        pre_seqs = [unpacker.unpack()["seq"] for _ in range(HALF)]
        result["pre_count"] = len(pre_seqs)
        record_start_tell = unpacker.tell()
        record = unpacker.unpack()
        result["read_kind"] = record.get("kind")
        result["read_bytes"] = len(record["data"])
        result["digest_matches"] = hashlib.sha256(record["data"]).hexdigest() == EXPECTED_DIGEST
        result["record_tell_span"] = unpacker.tell() - record_start_tell
        result["record_boundary_ok"] = result["record_tell_span"] == ATTACH_RECORD_SIZE
        following = unpacker.unpack()
        result["following_seq"] = following["seq"]
        result["following_ok"] = following["seq"] == HALF
        post_seqs = [unpacker.unpack()["seq"] for _ in range(HALF + 1, TOTAL_METRICS)]
        result["post_drained_ok"] = post_seqs == list(range(HALF + 1, TOTAL_METRICS))
    else:  # pragma: no cover
        raise ValueError(mode)

    thread.join(timeout=30)
    result["writer_alive"] = thread.is_alive()
    os.close(reader_fd)
    result["elapsed_seconds"] = time.perf_counter() - started
    result["ru_maxrss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print("WORKER_JSON " + json.dumps(result, sort_keys=True), flush=True)
    return result


def run_edge_checks(backend):
    """The three required distinguishable outcomes, in-process."""
    cls = unpacker_class(backend)
    outcomes = {}

    nested = packb(
        [
            {"head": [1, 2]},
            {"tensor": b"N" * 128 * 1024},
            [{"deep": b"M" * 64 * 1024}],
        ]
    )
    ext_record = packb(ExtType(23, b"E" * 256 * 1024))
    tail = packb({"seq": 100})
    stream = nested + ext_record + tail

    hooks = []

    def ext_hook(code, data):
        hooks.append((code, len(data)))
        return ExtType(code, data)

    unpacker = cls(ByteSource(stream, 4096), read_size=4096, ext_hook=ext_hook)
    unpacker.skip()
    nested_boundary_ok = unpacker.tell() == len(nested)
    unpacker.skip()
    ext_boundary_ok = unpacker.tell() == len(nested) + len(ext_record)
    tail_obj = unpacker.unpack()
    outcomes["nested_headers_skip_ok"] = nested_boundary_ok and tail_obj == {"seq": 100}
    outcomes["extension_block_skip_ok"] = ext_boundary_ok and hooks == []

    unpacker = cls()
    unpacker.feed(bytes([0xC6, 0x00, 0x10, 0x00, 0x00]) + b"truncated")
    try:
        unpacker.skip()
        outcomes["tail_truncation_distinct"] = False
    except OutOfData:
        outcomes["tail_truncation_distinct"] = True
    except Exception as exc:  # noqa: BLE001
        outcomes["tail_truncation_distinct"] = False
        outcomes["tail_truncation_error"] = type(exc).__name__

    unpacker = cls()
    unpacker.feed(bytes([0xC1]))
    try:
        unpacker.skip()
        outcomes["invalid_header_format_error"] = False
    except FormatError:
        outcomes["invalid_header_format_error"] = True

    unpacker = cls()
    unpacker.feed(bytes([0x91]) * 3000)
    try:
        unpacker.skip()
        outcomes["nested_limit_stack_error"] = False
    except StackError:
        outcomes["nested_limit_stack_error"] = True

    return outcomes


def spawn_worker(mode, backend, chunk_size):
    import subprocess

    env = dict(os.environ)
    if backend == "purepy":
        env["MSGPACK_PUREPYTHON"] = "1"
    proc = subprocess.run(
        [
            sys.executable,
            os.path.abspath(__file__),
            "--worker",
            mode,
            "--backend",
            backend,
            "--chunk",
            str(chunk_size),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    line = next(
        (ln for ln in proc.stdout.splitlines() if ln.startswith("WORKER_JSON ")),
        None,
    )
    if line is None:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        raise SystemExit(f"worker {mode} failed (exit {proc.returncode})")
    return json.loads(line[len("WORKER_JSON ") :])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=["c", "purepy"], default="c")
    parser.add_argument("--chunk", type=int, default=TRANSPORT_CHUNK)
    parser.add_argument("--worker", choices=["baseline", "skip", "read"], default=None)
    parser.add_argument("--no-read-check", action="store_true")
    args = parser.parse_args()

    if args.worker is not None:
        run_worker(args.worker, args.backend, args.chunk)
        return

    backend_name = "msgpack._cmsgpack" if args.backend == "c" else "msgpack.fallback"
    print(
        f"== metric-stream skip acceptance (backend={backend_name}, "
        f"metrics={TOTAL_METRICS}, attachment={ATTACH_BYTES // 1024 // 1024} MiB, "
        f"transport chunk={args.chunk} B) =="
    )

    baseline = spawn_worker("baseline", args.backend, args.chunk)
    skipped = spawn_worker("skip", args.backend, args.chunk)
    print(f"baseline worker max RSS: {baseline['ru_maxrss_bytes'] / 1024 / 1024:.2f} MiB")
    print(f"skip     worker max RSS: {skipped['ru_maxrss_bytes'] / 1024 / 1024:.2f} MiB")
    extra_rss = skipped["ru_maxrss_bytes"] - baseline["ru_maxrss_bytes"]
    print(
        f"extra peak RSS for the skip interval: {extra_rss} bytes "
        f"({extra_rss / 1024:.1f} KiB; budget 2048 KiB)"
    )
    print(
        f"skip elapsed: {skipped['skip_seconds'] * 1000:.1f} ms; "
        f"pipe reads: {skipped['source_reads']}; interval span: "
        f"{skipped['interval_bytes']} bytes (expected {ATTACH_RECORD_SIZE})"
    )
    print(f"pre-attachment metrics delivered after {skipped['pre_source_reads']} transport reads")
    traced_peak = skipped.get("skip_traced_peak_bytes", 0)
    print(f"skip tracemalloc peak: {traced_peak / 1024:.1f} KiB (budget 2048 KiB)")

    failures = []
    if not baseline["ordered"] or baseline["count"] != TOTAL_METRICS:
        failures.append("baseline metric delivery mismatch")
    for key in ("pre_ordered", "post_ordered", "all_ordered", "interval_size_ok"):
        if not skipped.get(key):
            failures.append(f"skip scenario {key}")
    if skipped["pre_count"] != HALF or skipped["post_count"] != HALF:
        failures.append("metric half counts wrong")
    if extra_rss > 2 * 1024 * 1024:
        failures.append(f"extra peak RSS {extra_rss} > 2 MiB")
    if traced_peak > 2 * 1024 * 1024:
        failures.append(f"skip tracemalloc peak {traced_peak} > 2 MiB")
    if skipped.get("writer_alive"):
        failures.append("skip writer thread still alive")

    edges = run_edge_checks(args.backend)
    for name, ok in edges.items():
        print(f"edge {name}: {'OK' if ok else 'FAIL'}")
        if not ok:
            failures.append(f"edge {name}")

    if not args.no_read_check:
        read = spawn_worker("read", args.backend, args.chunk)
        print(
            f"readable long entry: {read['read_bytes']} bytes, "
            f"sha256 match={read['digest_matches']}, boundary ok="
            f"{read['record_boundary_ok']} (span {read['record_tell_span']}), "
            f"following seq={read['following_seq']}"
        )
        print(
            f"read worker max RSS: {read['ru_maxrss_bytes'] / 1024 / 1024:.2f} MiB "
            "(materializing the 70 MiB entry is expected)"
        )
        if not (
            read["digest_matches"]
            and read["read_bytes"] == ATTACH_BYTES
            and read["record_boundary_ok"]
            and read["following_ok"]
            and read.get("post_drained_ok")
            and not read["writer_alive"]
        ):
            failures.append("readable long entry boundary/checksum mismatch")

    if failures:
        print("ACCEPTANCE FAILED:")
        for item in failures:
            print("  - " + item)
        raise SystemExit(1)
    print(
        "ACCEPTANCE PASSED: 4500 metrics in order, one bounded 70 MiB skip "
        "interval, extra peak RSS within 2 MiB, distinct edge outcomes, "
        "long read boundary intact."
    )


if __name__ == "__main__":
    main()
