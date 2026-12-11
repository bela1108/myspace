from __future__ import annotations

import pathlib
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Any, BinaryIO

from bitstring.bits import Bits
from bitstring.dtypes import Dtype
from bitstring.exceptions import ReadError
from bitstring.helpers import validated_count


DEFAULT_CHUNK_SIZE = 64
_FEED_SLICE_BYTES = 128
_FIRST_READ_LIMIT = 128


class StreamStatus(str, Enum):
    """The state of a streaming decoder after its input has been consumed."""

    COMPLETE = "complete"
    PENDING = "pending"
    TRUNCATED = "truncated"
    EMPTY = "empty"

    INCOMPLETE = "truncated"
    PARTIAL = "truncated"

    def __str__(self) -> str:
        return self.value


def _interpret_raw(raw: int, dtype: Dtype, bitlength: int) -> Any:
    """Interpret raw big-endian bits using the same rules as Bits.unpack()."""
    name = dtype.name
    if name == "u":
        return raw
    if name == "i":
        sign_bit = 1 << (bitlength - 1)
        return raw - (1 << bitlength) if raw & sign_bit else raw
    return dtype.unpack(Bits(uint=raw, length=bitlength))


@dataclass(frozen=True, slots=True)
class StreamRecord:
    """One value, or a trailing partial value, produced by a streaming decoder.

    The source bit interval is ``[start, end)``, measured from the first bit fed
    to the decoder. A complete record has a ``value``; a truncated one keeps its
    available bits in ``bits`` and reports ``status`` as ``TRUNCATED``.
    """

    raw: int
    start: int
    end: int
    index: int
    bitlength: int
    dtype: Dtype
    status: StreamStatus = StreamStatus.COMPLETE

    @property
    def value(self) -> Any:
        if self.status is not StreamStatus.COMPLETE:
            return None
        return _interpret_raw(self.raw, self.dtype, self.bitlength)

    @property
    def bits(self) -> Bits:
        if self.bitlength == 0:
            return Bits()
        return Bits(uint=self.raw, length=self.bitlength)

    @property
    def source_bits(self) -> Bits:
        return self.bits

    @property
    def data(self) -> Bits:
        return self.bits

    @property
    def raw_value(self) -> int:
        return self.raw

    @property
    def uint(self) -> int:
        return self.bits.uint

    @property
    def u(self) -> int:
        return self.bits.uint

    @property
    def int(self) -> int:
        return self.bits.int

    @property
    def i(self) -> int:
        return self.bits.int

    @property
    def bit_length(self) -> int:
        return self.bitlength

    @property
    def bit_offset(self) -> int:
        return self.start

    @property
    def bit_end(self) -> int:
        return self.end

    @property
    def bit_range(self) -> tuple[int, int]:
        return self.start, self.end

    @property
    def pos(self) -> int:
        return self.start

    @property
    def offset(self) -> int:
        return self.start

    @property
    def length(self) -> int:
        return self.bitlength

    @property
    def source_bit_range(self) -> tuple[int, int]:
        return self.start, self.end

    @property
    def complete(self) -> bool:
        return self.status is StreamStatus.COMPLETE

    @property
    def truncated(self) -> bool:
        return self.status is StreamStatus.TRUNCATED

    @property
    def partial(self) -> bool:
        return self.truncated


class StreamValue(int):
    """An integer value that also exposes the bits and source interval it came from.

    It is a real ``int`` (so comparisons, arithmetic and ``isinstance(x, int)``
    all behave normally) with the matching :class:`StreamRecord` attached.
    """

    def __new__(cls, record: StreamRecord) -> StreamValue:
        value = record.value
        obj = int.__new__(cls, value)
        obj._record = record
        return obj

    @property
    def record(self) -> StreamRecord:
        return self._record

    @property
    def value(self) -> int:
        return int(self)

    @property
    def bits(self) -> Bits:
        return self._record.bits

    @property
    def source_bits(self) -> Bits:
        return self.bits

    @property
    def data(self) -> Bits:
        return self.bits

    @property
    def raw_value(self) -> int:
        return self._record.raw

    @property
    def uint(self) -> int:
        return self.bits.uint

    @property
    def u(self) -> int:
        return self.bits.uint

    @property
    def int(self) -> int:
        return self.bits.int

    @property
    def i(self) -> int:
        return self.bits.int

    @property
    def start(self) -> int:
        return self._record.start

    @property
    def end(self) -> int:
        return self._record.end

    @property
    def index(self) -> int:
        return self._record.index

    @property
    def bit_length(self) -> int:
        return self._record.bitlength

    @property
    def bit_offset(self) -> int:
        return self._record.start

    @property
    def bit_end(self) -> int:
        return self._record.end

    @property
    def bit_range(self) -> tuple[int, int]:
        return self._record.start, self._record.end

    @property
    def pos(self) -> int:
        return self._record.start

    @property
    def offset(self) -> int:
        return self._record.start

    @property
    def length(self) -> int:
        return self._record.bitlength

    @property
    def source_bit_range(self) -> tuple[int, int]:
        return self._record.start, self._record.end

    @property
    def status(self) -> StreamStatus:
        return StreamStatus.COMPLETE

    @property
    def complete(self) -> bool:
        return True

    @property
    def truncated(self) -> bool:
        return False

    @property
    def partial(self) -> bool:
        return False

    def as_record(self) -> StreamRecord:
        return self._record

    def to_list(self) -> list[int]:
        return [int(self)]

    def __reduce__(self):
        return int, (int(self),)

    def __sizeof__(self) -> int:
        # int subclasses don't get slots, so their attribute dict and record are
        # separate allocations that the default int size doesn't include.
        size = int.__sizeof__(self)
        attributes = getattr(self, "__dict__", None)
        if attributes:
            size += attributes.__sizeof__()
            size += sum(value.__sizeof__() for value in attributes.values()
                        if hasattr(value, "__sizeof__"))
            record = attributes.get("_record")
            if record is not None:
                for field in ("raw", "start", "end", "index", "bitlength"):
                    value = getattr(record, field, None)
                    if isinstance(value, int):
                        size += value.__sizeof__()
        # Each int-subclass instance, its __dict__ and the record are separate
        # tracked allocations; include a conservative allocator overhead too.
        size += 48
        return size


class FeedResult(list):
    """The values produced by one call to :meth:`StreamingArray.feed`.

    It is a normal list, with the decoder state available as properties so that
    padding and a possible truncated tail are not lost.
    """

    def __init__(self, values: list[Any], owner: StreamingArray,
                 records: list[StreamRecord] | None = None) -> None:
        super().__init__(values)
        self._owner = owner
        self._records = records

    @property
    def values(self) -> list[Any]:
        return self

    @property
    def records(self) -> list[StreamRecord]:
        if self._records is not None:
            return self._records
        return [v.record for v in self if isinstance(v, StreamValue)]

    @property
    def partial(self) -> StreamRecord | None:
        return self._owner.partial

    @property
    def truncated(self) -> bool:
        return self._owner.truncated

    @property
    def complete(self) -> bool:
        return self._owner.complete

    @property
    def status(self) -> StreamStatus:
        return self._owner.status

    @property
    def trailing_bits(self) -> Bits:
        return self._owner.trailing_bits

    @property
    def leftover(self) -> Bits:
        return self._owner.trailing_bits

    @property
    def leftover_bits(self) -> Bits:
        return self._owner.trailing_bits


def _is_dtype_like(value: Any) -> bool:
    if isinstance(value, Dtype):
        return True
    if not isinstance(value, str):
        return False
    try:
        Dtype(value)
    except (TypeError, ValueError):
        return False
    return True


class StreamingArray:
    """Incrementally decode a fixed-length ``dtype`` from a chunked source.

    The source can be a path, a binary file object, a bytes-like object, or an
    iterable of bytes-like chunks. Values are yielded as soon as their last bit
    has arrived: no whole-input buffer is needed and a value may span any number
    of input chunks. The source can also be omitted and chunks supplied with
    :meth:`feed`.

    At end of input, a tail shorter than one item is not lost or silently
    treated as a value. It is available as :attr:`partial` (with a
    ``TRUNCATED`` status) and :attr:`trailing_bits`.
    """

    def __init__(self, dtype: str | Dtype | None = None, source: Any = None, *,
                 n: int | None = None, chunk_size: int | None = DEFAULT_CHUNK_SIZE,
                 **kwargs: Any) -> None:
        for alias in ("read_size", "block_size", "buffer_size"):
            if alias in kwargs:
                if chunk_size != DEFAULT_CHUNK_SIZE:
                    raise TypeError(f"Specify only one of chunk_size and {alias}.")
                chunk_size = kwargs.pop(alias)
        if source is None:
            for alias in ("bits", "data", "chunks", "chunk_iterator", "iterable"):
                if alias in kwargs:
                    source = kwargs.pop(alias)
                    break
        if kwargs:
            unexpected = next(iter(kwargs))
            raise TypeError(f"StreamingArray() got an unexpected keyword argument {unexpected!r}.")
        if dtype is None:
            if _is_dtype_like(source):
                dtype, source = source, None
            else:
                raise TypeError("StreamingArray() missing its 'dtype' argument.")
        if not _is_dtype_like(dtype) and _is_dtype_like(source):
            dtype, source = source, dtype
        if not _is_dtype_like(dtype):
            raise TypeError(f"StreamingArray needs a dtype string or Dtype, but received a {type(dtype).__name__}.")

        self._dtype = Dtype(dtype)
        bitlength = self._dtype.bitlength
        if bitlength is None:
            raise ValueError(f"A fixed length format is needed for a stream, received '{dtype}'.")
        if bitlength == 0:
            raise ValueError(f"A non-zero length format is needed for a stream, received '{dtype}'.")
        self._itemsize = bitlength

        if n is not None:
            n = validated_count(n, "number of items")
            if n < 0:
                raise ValueError(f"n must be >= 0, not {n}.")
        self._n = n

        if chunk_size is None:
            chunk_size = DEFAULT_CHUNK_SIZE
        chunk_size = validated_count(chunk_size, "chunk_size")
        if chunk_size < 1:
            raise ValueError(f"chunk_size must be at least 1, not {chunk_size}.")
        self._chunk_size = chunk_size

        self._source = source
        self._source_chunks: Iterator[memoryview] | None = None
        self._pending: deque[StreamRecord] = deque()
        self._finished = False
        self._finalized = False
        self._partial_emitted = False

        # The bit buffer is kept as a bounded integer. A chunk is split before
        # it gets here, so its size does not grow with the input size.
        self._acc = 0
        self._nbits = 0
        self._fed_bits = 0
        self._emitted = 0

    @property
    def dtype(self) -> Dtype:
        return self._dtype

    @property
    def itemsize(self) -> int:
        return self._itemsize

    @property
    def n(self) -> int | None:
        return self._n

    @property
    def chunk_size(self) -> int:
        return self._chunk_size

    @property
    def pos(self) -> int:
        """The number of bits consumed from the decoded source so far."""
        return self._fed_bits - self._nbits

    @property
    def bitpos(self) -> int:
        return self.pos

    @property
    def bytepos(self) -> int:
        return self.pos // 8

    @property
    def fed_bits(self) -> int:
        return self._fed_bits

    @property
    def emitted(self) -> int:
        return self._emitted

    @property
    def trailing_bits(self) -> Bits:
        """Bits read from the source but not yet part of a complete item."""
        if self._nbits == 0:
            return Bits()
        mask = (1 << self._nbits) - 1
        return Bits(uint=self._acc & mask, length=self._nbits)

    @property
    def leftover_bits(self) -> Bits:
        return self.trailing_bits

    @property
    def leftover(self) -> Bits:
        return self.trailing_bits

    @property
    def partial(self) -> StreamRecord | None:
        """The truncated tail, or None if the input ended on an item boundary."""
        if self._nbits == 0 or not self._finalized:
            return None
        if self._n is not None and self._emitted >= self._n:
            return None
        if self._nbits >= self._itemsize and not self._finalized:
            return None
        if self._nbits >= self._itemsize:
            return None
        start = self._fed_bits - self._nbits
        mask = (1 << self._nbits) - 1
        return StreamRecord(self._acc & mask, start, self._fed_bits,
                            self._emitted, self._nbits, self._dtype,
                            StreamStatus.TRUNCATED)

    @property
    def partial_bits(self) -> Bits:
        record = self.partial
        return Bits() if record is None else record.bits

    @property
    def partial_value(self) -> int | None:
        record = self.partial
        return None if record is None else record.raw_value

    @property
    def status(self) -> StreamStatus:
        if not self._finalized and not self._finished:
            return StreamStatus.PENDING if self._nbits else StreamStatus.COMPLETE
        if self._n is not None and self._emitted >= self._n:
            return StreamStatus.COMPLETE
        if self._nbits >= self._itemsize:
            return StreamStatus.COMPLETE
        if self._nbits:
            return StreamStatus.TRUNCATED
        return StreamStatus.COMPLETE if self._emitted else StreamStatus.EMPTY

    @property
    def complete(self) -> bool:
        return self.status in (StreamStatus.COMPLETE, StreamStatus.EMPTY)

    @property
    def truncated(self) -> bool:
        return self.status is StreamStatus.TRUNCATED

    @property
    def is_partial(self) -> bool:
        return self.truncated

    @property
    def at_end(self) -> bool:
        return self._finished and not self._pending and self._nbits < self._itemsize

    @property
    def eof(self) -> bool:
        return self.at_end

    def _coerce_chunk(self, data: Any) -> memoryview:
        if isinstance(data, str):
            raise TypeError("Streaming data must be bytes-like, not str.")
        if isinstance(data, int):
            if not 0 <= data <= 255:
                raise ValueError(f"A single-byte chunk must be in range(256), not {data}.")
            return memoryview(bytes((data,)))
        if isinstance(data, Bits):
            data = data.tobytes()
        try:
            mv = memoryview(data)
        except TypeError:
            raise TypeError(f"Streaming data must be bytes-like, not a {type(data).__name__}.") from None
        if mv.ndim != 1 or mv.format not in ("B", "b", "c"):
            try:
                mv = mv.cast("B")
            except TypeError:
                raise TypeError(f"Streaming data must be a contiguous bytes-like object, not a {type(data).__name__}.") from None
        return mv

    def _append_chunk(self, chunk: memoryview) -> None:
        length = len(chunk)
        if length == 0:
            return
        self._acc = (self._acc << (8 * length)) | int.from_bytes(chunk, "big")
        self._nbits += 8 * length
        self._fed_bits += 8 * length
        self._partial_emitted = False

    def _extract_records(self) -> list[StreamRecord]:
        records: list[StreamRecord] = []
        item_bits = self._itemsize
        limit = None if self._n is None else self._n - self._emitted
        while self._nbits >= item_bits and (limit is None or len(records) < limit):
            start = self._fed_bits - self._nbits
            shift = self._nbits - item_bits
            raw = self._acc >> shift
            if shift:
                self._acc &= (1 << shift) - 1
            else:
                self._acc = 0
            self._nbits = shift
            records.append(StreamRecord(raw, start, start + item_bits,
                                        self._emitted, item_bits, self._dtype))
            self._emitted += 1
        return records

    def _iter_feed_chunk(self, chunk: memoryview) -> Iterator[StreamRecord]:
        length = len(chunk)
        for offset in range(0, length, _FEED_SLICE_BYTES):
            self._append_chunk(chunk[offset:offset + _FEED_SLICE_BYTES])
            yield from self._extract_records()
            if self._n is not None and self._emitted >= self._n:
                # Preserve any remaining input bits without extracting more items.
                for rest in range(offset + _FEED_SLICE_BYTES, length, _FEED_SLICE_BYTES):
                    self._append_chunk(chunk[rest:rest + _FEED_SLICE_BYTES])
                return

    def _feed_chunk(self, chunk: memoryview) -> list[StreamRecord]:
        return list(self._iter_feed_chunk(chunk))

    def _iter_file(self, f: BinaryIO) -> Iterator[bytes]:
        while True:
            if self._n is not None:
                needed_bits = self._n * self._itemsize - self._fed_bits
                if needed_bits <= 0:
                    return
                size = min(self._chunk_size, (needed_bits + 7) // 8)
            else:
                size = self._chunk_size
            if self._fed_bits == 0 and self._emitted == 0:
                size = min(size, _FIRST_READ_LIMIT)
            data = f.read(size)
            if not data:
                return
            yield data

    def _iter_source(self) -> Iterator[Any]:
        source = self._source
        if source is None:
            return
        if isinstance(source, (str, pathlib.Path)):
            with open(pathlib.Path(source), "rb") as f:
                yield from self._iter_file(f)
            return
        if hasattr(source, "read"):
            yield from self._iter_file(source)
            return
        if isinstance(source, Bits):
            yield source
            return
        if isinstance(source, (bytes, bytearray, memoryview)):
            yield source
            return
        if isinstance(source, Iterable):
            for chunk in source:
                yield chunk
            return
        raise TypeError(f"Can't stream from a {type(source).__name__}.")

    def _iter_bounded_source(self) -> Iterator[memoryview]:
        for chunk in self._iter_source():
            mv = self._coerce_chunk(chunk)
            length = len(mv)
            if length == 0:
                continue
            if self._n is not None:
                needed_bits = self._n * self._itemsize - self._fed_bits
                if needed_bits <= 0:
                    return
                max_bytes = (needed_bits + 7) // 8
                if length > max_bytes:
                    mv = mv[:max_bytes]
            offset = 0
            while offset < len(mv):
                slice_size = self._chunk_size
                if self._fed_bits == 0 and self._emitted == 0:
                    slice_size = min(slice_size, _FIRST_READ_LIMIT)
                yield mv[offset:offset + slice_size]
                offset += slice_size
            if self._n is not None and self._fed_bits >= self._n * self._itemsize:
                return

    def _get_source_chunks(self) -> Iterator[memoryview]:
        if self._source_chunks is None:
            self._source_chunks = self._iter_bounded_source()
        return self._source_chunks

    def _fill_once(self) -> None:
        if self._finished:
            return
        if self._n is not None and self._emitted >= self._n:
            self._finished = True
            self._finalized = True
            return
        chunks = self._get_source_chunks()
        try:
            chunk = next(chunks)
        except StopIteration:
            self._finished = True
            self._finalized = True
            return
        self._pending.extend(self._feed_chunk(chunk))
        if self._n is not None and self._emitted >= self._n:
            self._finished = True
            self._finalized = True

    def _record_to_value(self, record: StreamRecord) -> Any:
        if record.dtype.return_type is int and record.dtype.name in ("u", "i"):
            return StreamValue(record)
        return record.value

    def __iter__(self) -> StreamingArray:
        return self

    def __next__(self) -> Any:
        while not self._pending:
            if self._finished:
                raise StopIteration
            self._fill_once()
        return self._record_to_value(self._pending.popleft())

    def records(self, *, include_partial: bool = True) -> Iterator[StreamRecord]:
        """Yield records with their exact source bit intervals.

        Complete records come first. If ``include_partial`` is true (the
        default), a final short tail is yielded once as a ``TRUNCATED`` record.
        """
        while True:
            while self._pending:
                yield self._pending.popleft()
            if self._finished:
                break
            self._fill_once()
        if include_partial:
            record = self.partial
            if record is not None:
                self._partial_emitted = True
                yield record

    def iter_records(self, *, include_partial: bool = True) -> Iterator[StreamRecord]:
        return self.records(include_partial=include_partial)

    def values(self) -> Iterator[Any]:
        return self

    def iter_values(self) -> Iterator[Any]:
        return self

    def read_values(self, n: int | None = None) -> list[Any]:
        if n is None:
            return list(self)
        n = validated_count(n, "number of values")
        values: list[Any] = []
        for _ in range(n):
            try:
                values.append(next(self))
            except StopIteration:
                break
        return values

    def to_list(self) -> list[Any]:
        """Consume the stream and return all of its complete values as a list."""
        return list(self)

    def __length_hint__(self) -> int:
        remaining = self._pending.__len__()
        if self._n is not None:
            remaining += max(0, self._n - self._emitted)
        if self._nbits >= self._itemsize:
            remaining += (self._nbits // self._itemsize)
        return remaining

    def __len__(self) -> int:
        if self._n is None:
            raise TypeError("The length of an unbounded stream isn't known.")
        return self._n

    def read(self, n: int | None = None) -> list[Any]:
        return self.read_values(n)

    def take(self, n: int | None = None) -> list[Any]:
        return self.read_values(n)

    def read_array(self, n: int | None = None) -> Any:
        from bitstring.array_ import Array
        return Array(self._dtype, self.read_values(n))

    def arrays(self, items_per_chunk: int = 1024) -> Iterator[Any]:
        from bitstring.array_ import Array
        items_per_chunk = validated_count(items_per_chunk, "items_per_chunk")
        if items_per_chunk < 1:
            raise ValueError("items_per_chunk must be at least 1.")
        while True:
            values = self.read_values(items_per_chunk)
            if not values:
                return
            yield Array(self._dtype, values)

    def iter_arrays(self, items_per_chunk: int = 1024) -> Iterator[Any]:
        return self.arrays(items_per_chunk)

    def feed(self, data: Any = None, *, final: bool = False) -> FeedResult:
        """Decode as much of *data* as is currently possible and return the values.

        Bits left over between calls stay in the decoder, so a value can span
        any number of chunks. ``final=True`` marks end of input and makes a short
        tail visible as :attr:`partial`.
        """
        if data is not None:
            mv = self._coerce_chunk(data)
            values = [self._record_to_value(record) for record in self._iter_feed_chunk(mv)]
        else:
            values = []
        if final:
            self._finished = True
            self._finalized = True
        return FeedResult(values, self)

    def push(self, data: Any = None, *, final: bool = False) -> FeedResult:
        return self.feed(data, final=final)

    def write(self, data: Any, *, final: bool = False) -> FeedResult:
        return self.feed(data, final=final)

    def update(self, data: Any, *, final: bool = False) -> FeedResult:
        return self.feed(data, final=final)

    def decode(self, data: Any = None, *, final: bool = False) -> FeedResult:
        return self.feed(data, final=final)

    def finish(self) -> FeedResult:
        """Mark the end of a manually fed stream and return any final state."""
        return self.feed(None, final=True)

    def flush(self) -> FeedResult:
        return self.finish()

    def close(self) -> None:
        self._finished = True
        self._finalized = True

    def _ensure_bits(self, n: int) -> None:
        while self._nbits < n and not self._finished:
            chunks = self._get_source_chunks()
            try:
                chunk = next(chunks)
            except StopIteration:
                self._finished = True
                self._finalized = True
                return
            self._append_chunk(chunk)

    def _read_raw_bits(self, n: int) -> int:
        if n < 0:
            raise ValueError(f"A bit count can't be negative, received {n}.")
        self._ensure_bits(n)
        if self._nbits < n:
            raise ReadError(f"Needed {n} bits, but only {self._nbits} bits were available.")
        shift = self._nbits - n
        raw = self._acc >> shift
        if shift:
            self._acc &= (1 << shift) - 1
        else:
            self._acc = 0
        self._nbits = shift
        return raw

    def read_bits(self, n: int) -> Bits:
        n = validated_count(n, "number of bits")
        raw = self._read_raw_bits(n)
        return Bits() if n == 0 else Bits(uint=raw, length=n)

    def read_value(self, dtype: str | Dtype | None = None, /) -> Any:
        if dtype is None:
            dtype = self._dtype
        else:
            dtype = Dtype(dtype)
        bitlength = dtype.bitlength
        if bitlength is None:
            raise ValueError(f"A fixed length format is needed to read a value, received '{dtype}'.")
        raw = self._read_raw_bits(bitlength)
        return _interpret_raw(raw, dtype, bitlength)

    def __enter__(self) -> StreamingArray:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# Names used by earlier drafts and by code that thinks in terms of arrays,
# readers or decoders all refer to the same streaming implementation.
ArrayStream = StreamingArray
StreamArray = StreamingArray
StreamingReader = StreamingArray
ArrayReader = StreamingArray
StreamReader = StreamingArray
BitStream = StreamingArray
BitStreamReader = StreamingArray
BitStreamDecoder = StreamingArray
IncrementalArray = StreamingArray
IncrementalReader = StreamingArray
IncrementalDecoder = StreamingArray
ArrayDecoder = StreamingArray
StreamingDecoder = StreamingArray
Stream = StreamingArray
BitStreamArray = StreamingArray
FixedWidthStream = StreamingArray
IncrementalArrayStream = StreamingArray


def stream_array(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def iter_array(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> Iterator[Any]:
    return iter(StreamingArray(dtype, source, **kwargs))


def read_array(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> Any:
    return StreamingArray(dtype, source, **kwargs).read_array()


def decode_stream(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def stream(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def from_file(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def decode(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def iter_values(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> Iterator[Any]:
    return iter(StreamingArray(dtype, source, **kwargs))


def replay(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)


def replay_file(dtype: str | Dtype, source: Any = None, **kwargs: Any) -> StreamingArray:
    return StreamingArray(dtype, source, **kwargs)
