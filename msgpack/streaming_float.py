"""Bounded-memory streaming decoder for float32 MessagePack extensions.

The recording format handled here is a sequence of ordinary MessagePack
extension values.  Each extension payload is a concatenation of big-endian
IEEE-754 binary32 values.  The decoder never collects a whole multi-megabyte
extension: it keeps at most three bytes of a split float and one output batch
(at most 4096 Python floats).

The default optional tail marker is ``0xC0`` (MessagePack nil).  A stream may
omit it at EOF; all complete batches are still delivered, and
``finish().status`` is ``missing_tail_marker``.  Pass ``tail_marker=None``
when EOF alone marks the end, or pass another byte sequence for a custom
recording marker.  Set ``expect_tail_marker=False`` to recognize a marker when
present without treating its absence as a distinct final state.

Typical push usage::

    decoder = Float32ExtStreamDecoder()
    for chunk in network_chunks:
        for batch in decoder.feed(chunk):
            consume(batch.values)
    state = decoder.finish()

Typical pull usage with a file-like or socket-like object::

    reader = Float32BatchReader(sock.makefile("rb"))
    for batch in reader:
        consume(batch.values)
    print(reader.state.status)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Iterator

from .exceptions import FormatError

FLOAT32_SIZE = 4
DEFAULT_BATCH_SIZE = 4096
MAX_BATCH_SIZE = 4096
DEFAULT_BLOCK_SIZE = 64 * 1024

# MessagePack nil is a convenient end-of-recording marker.  Pass
# ``tail_marker=None`` when EOF itself is the only end marker.
DEFAULT_TAIL_MARKER = b"\xc0"

_FLOAT32_UNPACKER = struct.Struct(">f")

# marker -> (total header length, payload length expression kind)
_FIXEXT_HEADER_SIZE = {
    0xD4: 2,  # fixext1: one payload byte
    0xD5: 2,  # fixext2: two payload bytes
    0xD6: 2,  # fixext4: four payload bytes
    0xD7: 2,  # fixext8: eight payload bytes
    0xD8: 2,  # fixext16: sixteen payload bytes
}


class StreamStatus(str, Enum):
    """Lifecycle status reported by :class:`Float32ExtStreamDecoder`."""

    RUNNING = "running"
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    MISSING_TAIL_MARKER = "missing_tail_marker"
    TRAILING_DATA = "trailing_data"


class StreamingIncompleteError(FormatError):
    """Raised when ``finish(strict=True)`` finds a truncated stream."""


@dataclass(frozen=True, slots=True)
class FloatBatch:
    """One ordered, bounded consumer batch.

    ``values`` always contains at most ``MAX_BATCH_SIZE`` items.  Metadata is
    useful for reconciling fragment boundaries and consecutive extensions.
    """

    values: list[float]
    sequence: int
    ext_index: int
    ext_code: int
    element_offset: int
    element_count: int | None
    last_in_ext: bool

    @property
    def count(self) -> int:
        return len(self.values)


@dataclass(frozen=True, slots=True)
class StreamState:
    """Serializable snapshot of parser and reconciliation counters."""

    status: str
    phase: str
    sample_count: int
    batch_count: int
    extension_count: int
    current_ext_index: int | None
    current_ext_code: int | None
    current_ext_elements: int | None
    ext_elements_seen: int
    pending_header_bytes: int
    pending_float_bytes: int
    tail_marker_seen: bool
    trailing_bytes: int
    bytes_fed: int


@dataclass(frozen=True, slots=True)
class DecodeResult:
    """Result of decoding a small, already-available sequence of chunks."""

    batches: list[FloatBatch]
    state: StreamState


def _normalize_marker(marker: bytes | str | int | None) -> bytes | None:
    if marker is None:
        return None
    if isinstance(marker, int):
        if not 0 <= marker <= 0xFF:
            raise ValueError("tail marker byte must be in 0..255")
        return bytes((marker,))
    if isinstance(marker, str):
        if marker == "nil":
            return DEFAULT_TAIL_MARKER
        return marker.encode("utf-8")
    if isinstance(marker, (bytes, bytearray, memoryview)):
        result = bytes(marker)
    else:
        raise TypeError("tail_marker must be bytes, str, int, or None")
    if not result:
        raise ValueError("tail_marker must not be empty")
    return result


class Float32ExtStreamDecoder:
    """Incremental state machine for MessagePack float32 extension streams.

    The decoder is push-based: call :meth:`feed` with each network or file
    chunk.  Completed :class:`FloatBatch` objects are returned immediately.
    Call :meth:`finish` at EOF to obtain the final reconciliation state.
    """

    def __init__(
        self,
        batch_size: int = DEFAULT_BATCH_SIZE,
        *,
        ext_codes: int | Iterable[int] | None = None,
        tail_marker: bytes | str | int | None = DEFAULT_TAIL_MARKER,
        expect_tail_marker: bool | None = None,
        max_ext_bytes: int = 100 * 1024 * 1024,
        on_batch: Callable[[FloatBatch], None] | None = None,
    ) -> None:
        if isinstance(batch_size, bool) or not isinstance(batch_size, int):
            raise TypeError("batch_size must be an integer")
        if not 1 <= batch_size <= MAX_BATCH_SIZE:
            raise ValueError(f"batch_size must be between 1 and {MAX_BATCH_SIZE}")
        if (
            isinstance(max_ext_bytes, bool)
            or not isinstance(max_ext_bytes, int)
            or max_ext_bytes < 0
        ):
            raise ValueError("max_ext_bytes must be a non-negative integer")
        if on_batch is not None and not callable(on_batch):
            raise TypeError("on_batch must be callable")

        self.batch_size = batch_size
        self.max_ext_bytes = max_ext_bytes
        self.on_batch = on_batch
        self.tail_marker = _normalize_marker(tail_marker)
        if expect_tail_marker is None:
            self.expect_tail_marker = self.tail_marker is not None
        else:
            self.expect_tail_marker = bool(expect_tail_marker)

        if ext_codes is None:
            self.ext_codes: frozenset[int] | None = None
        elif isinstance(ext_codes, int):
            self.ext_codes = frozenset((ext_codes,))
        else:
            self.ext_codes = frozenset(ext_codes)

        self.reset()

    def reset(self) -> "Float32ExtStreamDecoder":
        """Clear all parser state and counters so the instance can be reused."""
        self._phase = "header"
        self._header = bytearray()
        self._float_carry = b""
        self._batch: list[float] = []

        self._batch_sequence = 0
        self._batch_count = 0
        self._sample_count = 0

        self._ext_index = -1
        self._extension_count = 0
        self._ext_code: int | None = None
        self._ext_length: int | None = None
        self._ext_remaining = 0
        self._ext_element_count: int | None = None
        self._ext_elements_seen = 0
        self._skip_remaining = 0

        self._tail_marker_seen = False
        self._trailing_bytes = 0
        self._bytes_fed = 0
        self._finished = False
        self._final_status: str | None = None
        return self

    @property
    def sample_count(self) -> int:
        return self._sample_count

    @property
    def batch_count(self) -> int:
        return self._batch_count

    @property
    def extension_count(self) -> int:
        return self._extension_count

    @property
    def finished(self) -> bool:
        return self._finished

    @property
    def tail_marker_seen(self) -> bool:
        return self._tail_marker_seen

    def snapshot(self, status: str | None = None) -> StreamState:
        if status is None:
            status = self._final_status or StreamStatus.RUNNING.value
        return StreamState(
            status=status,
            phase=self._phase,
            sample_count=self._sample_count,
            batch_count=self._batch_count,
            extension_count=self._extension_count,
            current_ext_index=self._ext_index if self._phase in {"payload", "skip"} else None,
            current_ext_code=self._ext_code if self._phase in {"payload", "skip"} else None,
            current_ext_elements=self._ext_element_count if self._phase == "payload" else None,
            ext_elements_seen=self._ext_elements_seen,
            pending_header_bytes=len(self._header),
            pending_float_bytes=len(self._float_carry),
            tail_marker_seen=self._tail_marker_seen,
            trailing_bytes=self._trailing_bytes,
            bytes_fed=self._bytes_fed,
        )

    @property
    def state(self) -> StreamState:
        return self.snapshot()

    def iter_feed(self, data: bytes | bytearray | memoryview) -> Iterator[FloatBatch]:
        """Feed one chunk and yield batches as soon as each one is complete."""
        if self._finished:
            raise RuntimeError("decoder is finished; call reset() before feeding more data")

        owns_view = not isinstance(data, memoryview)
        try:
            view = memoryview(data)
        except TypeError as exc:
            raise TypeError("chunk must be bytes, bytearray, or memoryview") from exc
        if view.itemsize != 1:
            view.release()
            raise TypeError("chunk must contain one-byte items")

        self._bytes_fed += len(view)
        try:
            yield from self._process(view)
        except Exception:
            self._final_status = StreamStatus.INCOMPLETE.value
            raise
        finally:
            if owns_view:
                view.release()

    def feed(self, data: bytes | bytearray | memoryview) -> list[FloatBatch]:
        """Feed one chunk and return all batches completed by this chunk."""
        return list(self.iter_feed(data))

    def finish(self, strict: bool = False) -> StreamState:
        """Mark EOF and return the final reconciliation state.

        With ``strict=True``, truncated input or a missing required tail marker
        raises :class:`StreamingIncompleteError` after all deliverable batches
        have already been returned.
        """
        if not self._finished:
            self._finished = True
            self._final_status = self._evaluate_eof_status()
        state = self.snapshot()
        if strict and state.status != StreamStatus.COMPLETE.value:
            raise StreamingIncompleteError(self._failure_message(state.status))
        return state

    def close(self) -> StreamState:
        return self.finish()

    def __enter__(self) -> "Float32ExtStreamDecoder":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if exc_type is None:
            self.finish()

    def _evaluate_eof_status(self) -> str:
        if (
            self._bytes_fed == 0
            or self._phase in {"header", "payload", "skip"}
            and (self._header or self._float_carry or self._ext_remaining or self._skip_remaining)
        ):
            return StreamStatus.INCOMPLETE.value
        if self._phase == "header" and self._header:
            return StreamStatus.INCOMPLETE.value
        if self._phase == "trailing":
            return StreamStatus.TRAILING_DATA.value
        if self._tail_marker_seen or self._phase == "done":
            return StreamStatus.COMPLETE.value
        if self.expect_tail_marker and self.tail_marker is not None:
            return StreamStatus.MISSING_TAIL_MARKER.value
        return StreamStatus.COMPLETE.value

    @staticmethod
    def _failure_message(status: str) -> str:
        messages = {
            StreamStatus.INCOMPLETE.value: "Float32 stream ended before a complete frame",
            StreamStatus.MISSING_TAIL_MARKER.value: "All values delivered; tail marker is missing",
            StreamStatus.TRAILING_DATA.value: "Unexpected non-extension trailing data",
        }
        return messages.get(status, f"stream is not complete: {status}")

    def _process(self, view: memoryview) -> Iterator[FloatBatch]:
        pos = 0
        size = len(view)
        while pos < size:
            if self._phase == "done":
                raise FormatError("unexpected bytes after terminal tail marker")
            if self._phase == "trailing":
                self._trailing_bytes += size - pos
                pos = size
                break
            if self._phase == "skip":
                pos = self._process_skip(view, pos, size)
                continue
            if self._phase == "payload":
                pos = yield from self._process_payload(view, pos, size)
                continue
            pos = self._process_header(view, pos, size)

    def _process_header(self, view: memoryview, pos: int, size: int) -> int:
        while pos < size and self._phase == "header":
            self._header.append(view[pos])
            pos += 1
            header = bytes(self._header)

            if self.tail_marker is not None and not self._tail_marker_seen:
                if header == self.tail_marker:
                    self._tail_marker_seen = True
                    self._phase = "done"
                    self._header.clear()
                    return pos
                if self.tail_marker.startswith(header):
                    continue

            parsed = self._parse_ext_header(header)
            if parsed is None:
                continue
            if parsed == "other":
                self._phase = "trailing"
                self._trailing_bytes += len(header) + (size - pos)
                return size

            code, length = parsed
            self._header.clear()
            self._begin_extension(code, length)
        return pos

    @staticmethod
    def _parse_ext_header(header: bytes) -> tuple[int, int] | str | None:
        first = header[0]

        if 0xD4 <= first <= 0xD8:
            required = _FIXEXT_HEADER_SIZE[first]
            if len(header) < required:
                return None
            code = header[1] if header[1] < 0x80 else header[1] - 0x100
            length = 1 << (first - 0xD4)
            return code, length

        if first == 0xC7:
            if len(header) < 3:
                return None
            return header[2] if header[2] < 0x80 else header[2] - 0x100, header[1]

        if first == 0xC8:
            if len(header) < 4:
                return None
            length = struct.unpack_from(">H", header, 1)[0]
            code = header[3] if header[3] < 0x80 else header[3] - 0x100
            return code, length

        if first == 0xC9:
            if len(header) < 6:
                return None
            length = struct.unpack_from(">I", header, 1)[0]
            code = header[5] if header[5] < 0x80 else header[5] - 0x100
            return code, length

        return "other"

    def _begin_extension(self, code: int, length: int) -> None:
        if length > self.max_ext_bytes:
            raise FormatError(
                f"extension length {length} exceeds max_ext_bytes={self.max_ext_bytes}"
            )

        self._ext_index += 1
        self._extension_count = self._ext_index + 1
        self._ext_code = code
        self._ext_length = length
        self._ext_remaining = length
        self._ext_elements_seen = 0
        self._float_carry = b""
        self._batch = []

        if self.ext_codes is not None and code not in self.ext_codes:
            self._phase = "skip"
            self._skip_remaining = length
            self._ext_element_count = None
            return

        if length % FLOAT32_SIZE != 0:
            raise FormatError(
                f"float32 extension code {code} has payload length {length}, not a multiple of 4"
            )
        self._ext_element_count = length // FLOAT32_SIZE
        self._phase = "payload"

    def _process_skip(self, view: memoryview, pos: int, size: int) -> int:
        take = min(size - pos, self._skip_remaining)
        pos += take
        self._skip_remaining -= take
        if self._skip_remaining == 0:
            self._phase = "header"
            self._ext_code = None
            self._ext_length = None
            self._ext_remaining = 0
        return pos

    def _process_payload(self, view: memoryview, pos: int, size: int) -> Iterator[FloatBatch]:
        take = min(size - pos, self._ext_remaining)
        segment = view[pos : pos + take]
        pos += take
        self._ext_remaining -= take

        yield from self._decode_float_segment(segment)

        if self._ext_remaining == 0:
            if self._float_carry:
                raise FormatError("float32 extension ends with a partial float element")
            final_batch = self._flush_batch()
            if final_batch is not None:
                yield final_batch
            self._phase = "header"
            self._ext_code = None
            self._ext_length = None
            self._ext_remaining = 0
            self._ext_element_count = None
        return pos

    def _decode_float_segment(self, segment: memoryview) -> Iterator[FloatBatch]:
        carry = self._float_carry
        offset = 0
        segment_length = len(segment)
        if carry:
            needed = FLOAT32_SIZE - len(carry)
            if segment_length < needed:
                self._float_carry = bytes(carry) + bytes(segment)
                return
            word = bytes(carry) + bytes(segment[:needed])
            batch = self._add_value(_FLOAT32_UNPACKER.unpack(word)[0])
            if batch is not None:
                yield batch
            offset = needed
            self._float_carry = b""

        available = segment_length - offset
        complete_count = available // FLOAT32_SIZE
        if complete_count:
            words = segment[offset : offset + complete_count * FLOAT32_SIZE]
            for (value,) in _FLOAT32_UNPACKER.iter_unpack(words):
                batch = self._add_value(value)
                if batch is not None:
                    yield batch
            offset += complete_count * FLOAT32_SIZE

        leftover = available - complete_count * FLOAT32_SIZE
        if leftover:
            self._float_carry = bytes(segment[offset : offset + leftover])
        else:
            self._float_carry = b""

    def _add_value(self, value: float) -> FloatBatch | None:
        self._sample_count += 1
        self._ext_elements_seen += 1
        batch_values = self._batch
        batch_values.append(value)

        if len(batch_values) == self.batch_size:
            last_in_ext = (
                self._ext_element_count is not None
                and self._ext_elements_seen == self._ext_element_count
            )
            batch = self._emit_batch(
                batch_values,
                self._ext_elements_seen - len(batch_values),
                last_in_ext,
            )
            self._batch = []
            return batch
        return None

    def _flush_batch(self) -> FloatBatch | None:
        batch_values = self._batch
        if not batch_values:
            return None
        batch = self._emit_batch(
            batch_values,
            self._ext_elements_seen - len(batch_values),
            True,
        )
        self._batch = []
        return batch

    def _emit_batch(
        self,
        values: list[float],
        element_offset: int,
        last_in_ext: bool,
    ) -> FloatBatch:
        batch = FloatBatch(
            values=values,
            sequence=self._batch_sequence,
            ext_index=self._ext_index,
            ext_code=self._ext_code if self._ext_code is not None else -1,
            element_offset=element_offset,
            element_count=self._ext_element_count,
            last_in_ext=last_in_ext,
        )
        self._batch_sequence += 1
        self._batch_count += 1
        if self.on_batch is not None:
            self.on_batch(batch)
        return batch


class Float32BatchReader:
    """Pull-style reader for ``read(n)`` sources such as sockets and files."""

    def __init__(
        self,
        source: Any,
        *,
        batch_size: int = DEFAULT_BATCH_SIZE,
        read_size: int = DEFAULT_BLOCK_SIZE,
        decoder: Float32ExtStreamDecoder | None = None,
        strict_eof: bool = False,
        **decoder_options: Any,
    ) -> None:
        if not callable(getattr(source, "read", None)):
            raise TypeError("source must provide a callable read(size) method")
        if isinstance(read_size, bool) or not isinstance(read_size, int) or read_size <= 0:
            raise ValueError("read_size must be a positive integer")
        self.source = source
        self.read_size = read_size
        self.decoder = decoder or Float32ExtStreamDecoder(batch_size=batch_size, **decoder_options)
        self.strict_eof = strict_eof
        self._batch_iterator: Iterator[FloatBatch] | None = None
        self._eof = False
        self._final_state: StreamState | None = None

    @property
    def state(self) -> StreamState:
        return self.decoder.state

    def read_batch(self) -> FloatBatch | None:
        """Return the next batch, or ``None`` at clean EOF."""
        while True:
            if self._batch_iterator is not None:
                try:
                    return next(self._batch_iterator)
                except StopIteration:
                    self._batch_iterator = None

            if self._eof:
                self._final_state = self.decoder.finish(strict=self.strict_eof)
                if self._final_state.status == StreamStatus.INCOMPLETE.value:
                    raise StreamingIncompleteError(
                        self.decoder._failure_message(self._final_state.status)
                    )
                return None

            chunk = self.source.read(self.read_size)
            if chunk is None or chunk == b"":
                self._eof = True
                continue
            if isinstance(chunk, str):
                raise TypeError("source.read() returned str; expected bytes")
            self._batch_iterator = self.decoder.iter_feed(chunk)

    def __iter__(self) -> "Float32BatchReader":
        return self

    def __next__(self) -> FloatBatch:
        batch = self.read_batch()
        if batch is None:
            raise StopIteration
        return batch

    def close(self) -> StreamState:
        if not self._eof:
            self._eof = True
        return self.decoder.finish()


def iter_float32_batches(
    source: Any,
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    block_size: int = DEFAULT_BLOCK_SIZE,
    **decoder_options: Any,
) -> Iterator[FloatBatch]:
    """Yield batches from a bytes-like object, chunk iterable, or read() source."""
    decoder = Float32ExtStreamDecoder(batch_size=batch_size, **decoder_options)

    if callable(getattr(source, "read", None)):
        reader = Float32BatchReader(
            source,
            batch_size=batch_size,
            read_size=block_size,
            decoder=decoder,
        )
        yield from reader
        return

    if isinstance(source, (bytes, bytearray, memoryview)):
        yield from decoder.iter_feed(source)
        decoder.finish()
        return

    for chunk in source:
        yield from decoder.iter_feed(chunk)
    decoder.finish()


# Descriptive aliases for callers that prefer a parser-oriented name.
Float32StreamDecoder = Float32ExtStreamDecoder
StreamingFloat32Decoder = Float32ExtStreamDecoder


def decode_float32_stream(
    chunks: Iterable[bytes | bytearray | memoryview],
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    **decoder_options: Any,
) -> DecodeResult:
    """Decode a finite iterable of chunks and return batches plus final state."""
    decoder = Float32ExtStreamDecoder(batch_size=batch_size, **decoder_options)
    batches: list[FloatBatch] = []
    for chunk in chunks:
        batches.extend(decoder.feed(chunk))
    state = decoder.finish()
    return DecodeResult(batches=batches, state=state)
