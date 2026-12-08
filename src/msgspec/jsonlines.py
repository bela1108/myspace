"""Streaming scanner for newline-delimited JSON (JSON Lines) logs.

This module provides a small toolkit for reading logs that contain one JSON
value per line (also known as NDJSON or JSON Lines). It is designed for
batch log processing where a single truncated or corrupt record must not
discard the records that were already read, nor the records that follow it.

The input is interpreted as a sequence of *lines*, where a line is a maximal
run of bytes terminated by ``"\\n"`` or by the end of the input. A final
line without a trailing newline is interpreted by exactly the same rule as
any other line. Each line is classified independently:

- A line whose content decodes as one complete JSON value yields a
  ``Record`` (accepted).
- A line whose content fails to decode (for example a record truncated by
  an interrupted export) yields a ``PendingRecord`` (needs review).
- An empty line (zero bytes of content) is not a record and is skipped. It
  still counts towards the line numbering.

Classification of one line never affects its neighbors: valid records after
an incomplete record are still accepted, and records that were already
accepted are never revoked.

Every emitted event carries the original 1-based ``line_no`` (counting every
line, including empty ones) and the ``offset``/``length`` of the line's
content in the original byte stream, so records can be located in the
original file.

The chunking of the input never affects the result: for the same input
bytes, any chunking (e.g. anything from 16 bytes to 64 KiB) yields the same
ordered sequence of events as ``scan_json_bytes`` on the whole buffer.
Memory use is bounded by the largest chunk plus the longest line (the
internal buffer is compacted periodically), independent of the total input
size.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Iterator, NamedTuple, Union

from .json import decode as _json_decode

__all__ = [
    "PendingRecord",
    "Record",
    "scan_json_bytes",
    "scan_json_file",
    "scan_json_lines",
]

# When this many bytes have been consumed from the front of the internal
# buffer (and they make up at least half of it), the consumed prefix is
# dropped. This bounds the buffer to roughly this size plus the current
# chunk and the longest line.
_COMPACT_THRESHOLD = 1 << 20

_Buffer = Union[bytes, bytearray, memoryview]
_Decoder = Callable[[_Buffer], Any]


class Record(NamedTuple):
    """A complete JSON record accepted from the input.

    Attributes:
        line_no: 1-based line number in the original input, counting every
            line (including empty ones).
        offset: Byte offset of the first byte of the line in the original
            input.
        length: Length of the line content in bytes, excluding the
            terminating newline.
        value: The decoded JSON value.
    """

    line_no: int
    offset: int
    length: int
    value: Any


class PendingRecord(NamedTuple):
    """An incomplete or invalid line flagged for review.

    Attributes:
        line_no: 1-based line number in the original input, counting every
            line (including empty ones).
        offset: Byte offset of the first byte of the line in the original
            input.
        length: Length of the line content in bytes, excluding the
            terminating newline.
        error: A description of why the line could not be decoded.
    """

    line_no: int
    offset: int
    length: int
    error: str


def _classify(
    line: _Buffer, line_no: int, offset: int, decode: _Decoder
) -> Record | PendingRecord | None:
    """Classify a single line. Returns None for empty lines."""
    if not line:
        return None
    try:
        value = decode(line)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        return PendingRecord(line_no, offset, len(line), error)
    return Record(line_no, offset, len(line), value)


def scan_json_lines(
    chunks: Iterable[_Buffer], decode: _Decoder | None = None
) -> Iterator[Record | PendingRecord]:
    """Scan a stream of byte chunks into per-line events.

    Args:
        chunks: The input, split into arbitrarily sized chunks. Each chunk
            must be ``bytes``, ``bytearray``, or ``memoryview``. Empty
            chunks are ignored. The chunk boundaries never affect the
            result.
        decode: The decoder applied to each non-empty line. Defaults to
            ``msgspec.json.decode``. A bound
            ``msgspec.json.Decoder.decode`` method may be passed to decode
            and validate into a custom type.

    Yields:
        ``Record`` or ``PendingRecord`` events, one per non-empty line, in
        input order. See the module docstring for the classification rules.
    """
    if decode is None:
        decode = _json_decode
    buf = bytearray()
    searched = 0  # no newline exists in buf[:searched]
    consumed = 0  # buf[:consumed] has already been emitted
    offset = 0  # absolute byte offset of buf[consumed]
    line_no = 1
    for chunk in chunks:
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            name = type(chunk).__name__
            msg = f"chunks must be bytes, bytearray, or memoryview, got {name!r}"
            raise TypeError(msg)
        if not len(chunk):
            continue
        buf += chunk
        while True:
            idx = buf.find(b"\n", searched)
            if idx < 0:
                searched = len(buf)
                break
            line = memoryview(buf)[consumed:idx]
            try:
                event = _classify(line, line_no, offset, decode)
            finally:
                line.release()
            if event is not None:
                yield event
            offset += idx + 1 - consumed
            consumed = searched = idx + 1
            line_no += 1
            if consumed >= _COMPACT_THRESHOLD and consumed * 2 >= len(buf):
                del buf[:consumed]
                searched -= consumed
                consumed = 0
    if consumed < len(buf):
        # The final line, terminated by end-of-input rather than a newline.
        # It is classified by exactly the same rule as any other line.
        line = memoryview(buf)[consumed:]
        try:
            event = _classify(line, line_no, offset, decode)
        finally:
            line.release()
        if event is not None:
            yield event


def scan_json_bytes(
    data: _Buffer, decode: _Decoder | None = None
) -> Iterator[Record | PendingRecord]:
    """Scan a whole in-memory buffer into per-line events.

    This is the whole-buffer reference for ``scan_json_lines``: both apply
    the same classification rules and produce the same ordered events for
    the same input bytes.

    Args:
        data: The complete input buffer (``bytes``, ``bytearray``, or
            ``memoryview``).
        decode: The decoder applied to each non-empty line. Defaults to
            ``msgspec.json.decode``.

    Yields:
        ``Record`` or ``PendingRecord`` events, one per non-empty line, in
        input order.
    """
    if decode is None:
        decode = _json_decode
    if isinstance(data, memoryview):
        data = data.tobytes()
    elif not isinstance(data, (bytes, bytearray)):
        name = type(data).__name__
        raise TypeError(f"data must be bytes, bytearray, or memoryview, got {name!r}")
    offset = 0
    for line_no, line in enumerate(data.split(b"\n"), 1):
        event = _classify(line, line_no, offset, decode)
        if event is not None:
            yield event
        offset += len(line) + 1


def _read_chunks(file: Any, chunk_size: int) -> Iterator[bytes]:
    while True:
        chunk = file.read(chunk_size)
        if not chunk:
            return
        yield chunk


def scan_json_file(
    file: Any, chunk_size: int = 1 << 16, decode: _Decoder | None = None
) -> Iterator[Record | PendingRecord]:
    """Scan a file of newline-delimited JSON into per-line events.

    Args:
        file: The file to read. May be a path (opened in binary mode and
            closed automatically) or a binary file object positioned at the
            start of the input.
        chunk_size: Read size in bytes. Defaults to 64 KiB. The chunk size
            never affects the result.
        decode: The decoder applied to each non-empty line. Defaults to
            ``msgspec.json.decode``.

    Yields:
        ``Record`` or ``PendingRecord`` events, one per non-empty line, in
        input order.
    """
    if chunk_size < 1:
        raise ValueError("chunk_size must be >= 1")
    if hasattr(file, "read"):
        return scan_json_lines(_read_chunks(file, chunk_size), decode=decode)

    def gen() -> Iterator[Record | PendingRecord]:
        with open(file, "rb") as f:
            yield from scan_json_lines(_read_chunks(f, chunk_size), decode=decode)

    return gen()
