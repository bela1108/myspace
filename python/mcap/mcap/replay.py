"""Bounded file-order replay for subscription-filtered MCAP streams.

The regular indexed reader can skip chunks that cannot contain a subscribed topic.
That is the right trade-off for indexed queries, but a replay/quality-check pass must
still traverse and checksum skipped channels. This reader scans the data section in
file order, validates every chunk when requested, and discards unselected payloads
in fixed-size blocks instead of retaining the largest frame in the file.
"""

from __future__ import annotations

import os
import struct
import zlib
from io import BufferedReader, BytesIO, RawIOBase
from typing import IO, Any, Dict, Iterable, Iterator, List, Optional, Tuple, Union

try:
    import zstandard
except ImportError:  # pragma: no cover - zstandard is a declared runtime dependency
    zstandard = None

from .data_stream import ReadDataStream
from .exceptions import (
    EndOfFile,
    McapError,
    RecordLengthLimitExceeded,
    TruncatedMCAPError,
)
from .opcode import Opcode
from .records import (
    MESSAGE_FIELDS,
    MESSAGE_FIELDS_SIZE,
    Channel,
    Chunk,
    DataEnd,
    Footer,
    Header,
    Message,
    Schema,
)
from .stream_reader import (
    CRCValidationError,
    _get_chunk_data,
    _parse_chunk_records,
    read_magic,
)

_RECORD_PREFIX = struct.Struct("<BQ")
_RECORD_PREFIX_SIZE = _RECORD_PREFIX.size
_DEFAULT_BLOCK_SIZE = 16 * 1024
_DEFAULT_RECORD_SIZE_LIMIT = 4 * 2**30

_OPCODE_CHANNEL = int(Opcode.CHANNEL)
_OPCODE_CHUNK = int(Opcode.CHUNK)
_OPCODE_DATA_END = int(Opcode.DATA_END)
_OPCODE_FOOTER = int(Opcode.FOOTER)
_OPCODE_HEADER = int(Opcode.HEADER)
_OPCODE_MESSAGE = int(Opcode.MESSAGE)
_OPCODE_SCHEMA = int(Opcode.SCHEMA)

MessageTuple = Tuple[Optional[Schema], Channel, Message]
Source = Union[str, "os.PathLike[str]", IO[bytes], RawIOBase]
TopicFilter = Union[str, Iterable[str], None]


class _LimitedReadSource:
    """Limits a read source to one chunk's compressed byte range."""

    def __init__(self, source: ReadDataStream, length: int):
        self._source = source
        self._remaining = length

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            size = self._remaining
        size = min(size, self._remaining)
        if size == 0:
            return b""
        data = self._source.read(size)
        self._remaining -= len(data)
        return data


class _BoundedZstdPayloadReader:
    """Exact reads from a bounded zstd stream with small output buffers."""

    def __init__(
        self,
        source: ReadDataStream,
        compressed_length: int,
        block_size: int,
        decompressor: Any,
    ):
        limited_source = _LimitedReadSource(source, compressed_length)
        self._decompressor = decompressor.stream_reader(
            limited_source,
            read_size=block_size,
            closefd=False,
        )
        self._block_size = block_size
        self._buffer = bytearray()

    def read(self, length: int) -> bytes:
        while len(self._buffer) < length:
            requested = min(self._block_size, length - len(self._buffer))
            chunk = self._decompressor.read(requested)
            if not chunk:
                raise EndOfFile()
            self._buffer.extend(chunk)
        data = bytes(self._buffer[:length])
        del self._buffer[:length]
        return data


def _normalize_topics(
    topics: TopicFilter,
    subscriptions: TopicFilter,
) -> Optional[set[str]]:
    if topics is not None and subscriptions is not None:
        topic_set = {topics} if isinstance(topics, str) else set(topics)
        subscription_set = (
            {subscriptions} if isinstance(subscriptions, str) else set(subscriptions)
        )
        if topic_set != subscription_set:
            raise ValueError(
                "topics and subscriptions cannot specify different filters"
            )
    value = topics if topics is not None else subscriptions
    if value is None:
        return None
    if isinstance(value, str):
        return {value}
    return set(value)


class ReplayReader:
    """Reads subscribed messages in file order while scanning all data records.

    Unlike an indexed topic query, this reader does not skip chunks belonging only to
    unsubscribed channels. When ``validate_crcs`` is enabled, chunk CRCs are checked
    even for camera/other frames that are discarded. Large unselected message payloads
    are drained in bounded blocks, so resident memory is proportional to the selected
    messages and parser buffers rather than the largest unselected frame.
    """

    def __init__(
        self,
        source: Source,
        *,
        topics: TopicFilter = None,
        subscriptions: TopicFilter = None,
        validate_crcs: bool = True,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
        read_block_size: int = _DEFAULT_BLOCK_SIZE,
        record_size_limit: Optional[int] = _DEFAULT_RECORD_SIZE_LIMIT,
    ):
        if read_block_size <= 0:
            raise ValueError("read_block_size must be positive")
        if sum(bound is not None for bound in (starting_at, starting_after)) > 1:
            raise ValueError("provide at most one of starting_at and starting_after")
        if sum(bound is not None for bound in (ending_at, ending_before)) > 1:
            raise ValueError("provide at most one of ending_at and ending_before")

        self._topics = _normalize_topics(topics, subscriptions)
        self._starting_at = starting_at
        if starting_after is not None:
            self._starting_at = starting_after + 1
        self._ending_before = ending_before
        if ending_at is not None:
            self._ending_before = ending_at + 1
        if (
            self._starting_at is not None
            and self._ending_before is not None
            and self._starting_at > self._ending_before
        ):
            raise ValueError("end time cannot come before start time")

        self._validate_crcs = validate_crcs
        self._block_size = read_block_size
        self._record_size_limit = record_size_limit
        self._stream = self._wrap_source(source, validate_crcs)
        self._schemas: Dict[int, Schema] = {}
        self._channels: Dict[int, Channel] = {}
        self.messages_scanned = 0
        self.messages_returned = 0
        self.chunks_checked = 0
        self.complete = False

    @staticmethod
    def _wrap_source(source: Source, calculate_crc: bool) -> ReadDataStream:
        if isinstance(source, (str, os.PathLike)):
            raw_stream = open(os.fspath(source), "rb")
        elif isinstance(source, RawIOBase):
            raw_stream = BufferedReader(source)
        else:
            raw_stream = source
        return ReadDataStream(raw_stream, calculate_crc=calculate_crc)

    def iter_messages(self) -> Iterator[MessageTuple]:
        """Yield matching ``(schema, channel, message)`` tuples in MCAP file order."""
        read_magic(self._stream)

        while not self.complete:
            checksum_before_record = (
                self._stream.checksum() if self._validate_crcs else 0
            )
            prefix = self._stream.read(_RECORD_PREFIX_SIZE)
            opcode, record_length = _RECORD_PREFIX.unpack(prefix)

            if (
                self._record_size_limit is not None
                and record_length > self._record_size_limit
            ):
                raise RecordLengthLimitExceeded(
                    opcode, record_length, self._record_size_limit
                )

            if opcode == _OPCODE_CHUNK:
                yield from self._iter_chunk()
                continue

            if opcode == _OPCODE_DATA_END:
                data_end = DataEnd.read(self._stream)
                if (
                    self._validate_crcs
                    and data_end.data_section_crc != 0
                    and data_end.data_section_crc != checksum_before_record
                ):
                    raise CRCValidationError(
                        expected=data_end.data_section_crc,
                        actual=checksum_before_record,
                        record=data_end,
                    )
                continue

            if opcode == _OPCODE_FOOTER:
                Footer.read(self._stream)
                read_magic(self._stream)
                self.complete = True
                return

            yield from self._iter_ordinary_record(opcode, record_length)

    def read_messages(self) -> List[MessageTuple]:
        """Consume the replay and return all matching messages."""
        return list(self.iter_messages())

    def _iter_ordinary_record(
        self, opcode: int, record_length: int
    ) -> Iterator[MessageTuple]:
        if opcode == _OPCODE_MESSAGE:
            message_tuple = self._read_outer_message(record_length)
            if message_tuple is not None:
                self.messages_returned += 1
                yield message_tuple
            return

        if opcode == _OPCODE_SCHEMA:
            schema = Schema.read(self._stream)
            self._schemas[schema.id] = schema
            return

        if opcode == _OPCODE_CHANNEL:
            channel = Channel.read(self._stream)
            self._register_channel(channel)
            return

        if opcode == _OPCODE_HEADER:
            Header.read(self._stream)
            return

        self._drain(record_length)

    def _read_outer_message(self, record_length: int) -> Optional[MessageTuple]:
        if record_length < MESSAGE_FIELDS_SIZE:
            raise TruncatedMCAPError("message record is shorter than its fixed fields")

        fields = self._stream.read(MESSAGE_FIELDS_SIZE)
        channel_id, sequence, log_time, publish_time = MESSAGE_FIELDS.unpack(fields)
        payload_length = record_length - MESSAGE_FIELDS_SIZE
        channel = self._channels.get(channel_id)

        if channel is None:
            self._drain(payload_length)
            raise McapError(f"no channel record found with id {channel_id}")

        if not self._matches(channel.topic, log_time):
            self._drain(payload_length)
            return None

        payload = self._stream.read(payload_length)
        message = Message(channel_id, log_time, payload, publish_time, sequence)
        self.messages_scanned += 1
        return self._resolve_message(channel, message)

    def _iter_chunk(self) -> Iterator[MessageTuple]:
        stream = self._stream
        message_start_time = stream.read8()
        message_end_time = stream.read8()
        uncompressed_size = stream.read8()
        uncompressed_crc = stream.read4()
        compression_length = stream.read4()
        compression = stream.read(compression_length).decode("utf-8")
        data_length = stream.read8()

        if compression == "":
            yield from self._iter_chunk_records(
                payload_reader=self._stream,
                payload_length=uncompressed_size,
                message_start_time=message_start_time,
                message_end_time=message_end_time,
                uncompressed_size=uncompressed_size,
                uncompressed_crc=uncompressed_crc,
            )
            return

        if compression == "zstd" and zstandard is not None:
            zstd_decompressor = zstandard.ZstdDecompressor()
            payload_reader = _BoundedZstdPayloadReader(
                self._stream,
                data_length,
                self._block_size,
                zstd_decompressor,
            )
            yield from self._iter_chunk_records(
                payload_reader=payload_reader,
                payload_length=uncompressed_size,
                message_start_time=message_start_time,
                message_end_time=message_end_time,
                uncompressed_size=uncompressed_size,
                uncompressed_crc=uncompressed_crc,
            )
            return

        yield from self._iter_compressed_chunk(
            compression=compression,
            message_start_time=message_start_time,
            message_end_time=message_end_time,
            uncompressed_size=uncompressed_size,
            uncompressed_crc=uncompressed_crc,
            data_length=data_length,
        )

    def _iter_chunk_records(
        self,
        *,
        payload_reader: Any,
        payload_length: int,
        message_start_time: int,
        message_end_time: int,
        uncompressed_size: int,
        uncompressed_crc: int,
    ) -> Iterator[MessageTuple]:
        stream = payload_reader
        chunk_crc: Optional[int] = 0 if self._validate_crcs else None
        remaining = payload_length
        pending: List[MessageTuple] = []

        while remaining > 0:
            if remaining < _RECORD_PREFIX_SIZE:
                raise TruncatedMCAPError("chunk ends with a partial record prefix")

            prefix = stream.read(_RECORD_PREFIX_SIZE)
            if chunk_crc is not None:
                chunk_crc = zlib.crc32(prefix, chunk_crc)

            opcode, record_length = _RECORD_PREFIX.unpack(prefix)
            if record_length > remaining - _RECORD_PREFIX_SIZE:
                raise TruncatedMCAPError("chunk record extends past the chunk data")
            remaining -= _RECORD_PREFIX_SIZE + record_length

            if opcode == _OPCODE_CHANNEL:
                body = stream.read(record_length)
                chunk_crc = self._update_crc(chunk_crc, body)
                channel = Channel.read(ReadDataStream(BytesIO(body)))
                self._register_channel(channel)
            elif opcode == _OPCODE_SCHEMA:
                body = stream.read(record_length)
                chunk_crc = self._update_crc(chunk_crc, body)
                schema = Schema.read(ReadDataStream(BytesIO(body)))
                self._schemas[schema.id] = schema
            elif opcode == _OPCODE_MESSAGE:
                if record_length < MESSAGE_FIELDS_SIZE:
                    raise TruncatedMCAPError(
                        "chunk message is shorter than its fixed fields"
                    )

                fields = stream.read(MESSAGE_FIELDS_SIZE)
                chunk_crc = self._update_crc(chunk_crc, fields)
                channel_id, sequence, log_time, publish_time = MESSAGE_FIELDS.unpack(
                    fields
                )
                payload_length = record_length - MESSAGE_FIELDS_SIZE
                channel = self._channels.get(channel_id)

                if channel is None:
                    chunk_crc = self._drain(payload_length, chunk_crc, stream)
                    raise McapError(f"no channel record found with id {channel_id}")

                if not self._matches(channel.topic, log_time):
                    chunk_crc = self._drain(payload_length, chunk_crc, stream)
                    continue

                payload = stream.read(payload_length)
                chunk_crc = self._update_crc(chunk_crc, payload)
                message = Message(
                    channel_id,
                    log_time,
                    payload,
                    publish_time,
                    sequence,
                )
                self.messages_scanned += 1
                pending.append(self._resolve_message(channel, message))
            else:
                chunk_crc = self._drain(record_length, chunk_crc, stream)

        if (
            self._validate_crcs
            and uncompressed_crc != 0
            and chunk_crc != uncompressed_crc
        ):
            corrupted_chunk = Chunk(
                compression="",
                data=b"",
                message_end_time=message_end_time,
                message_start_time=message_start_time,
                uncompressed_crc=uncompressed_crc,
                uncompressed_size=uncompressed_size,
            )
            raise CRCValidationError(
                expected=uncompressed_crc,
                actual=chunk_crc or 0,
                record=corrupted_chunk,
            )

        self.chunks_checked += 1
        for message_tuple in pending:
            self.messages_returned += 1
            yield message_tuple

    def _iter_compressed_chunk(
        self,
        *,
        compression: str,
        message_start_time: int,
        message_end_time: int,
        uncompressed_size: int,
        uncompressed_crc: int,
        data_length: int,
    ) -> Iterator[MessageTuple]:
        compressed_data = self._stream.read(data_length)
        chunk = Chunk(
            compression=compression,
            data=compressed_data,
            message_end_time=message_end_time,
            message_start_time=message_start_time,
            uncompressed_crc=uncompressed_crc,
            uncompressed_size=uncompressed_size,
        )
        decompressed = _get_chunk_data(chunk, validate_crc=self._validate_crcs)
        records = _parse_chunk_records(decompressed)

        pending: List[MessageTuple] = []
        for record in records:
            if isinstance(record, Channel):
                self._register_channel(record)
            elif isinstance(record, Schema):
                self._schemas[record.id] = record
            elif isinstance(record, Message):
                channel = self._channels.get(record.channel_id)
                if channel is None:
                    raise McapError(
                        f"no channel record found with id {record.channel_id}"
                    )
                if not self._matches(channel.topic, record.log_time):
                    continue
                self.messages_scanned += 1
                pending.append(self._resolve_message(channel, record))

        self.chunks_checked += 1
        for message_tuple in pending:
            self.messages_returned += 1
            yield message_tuple

    def _register_channel(self, channel: Channel) -> None:
        if channel.schema_id != 0 and channel.schema_id not in self._schemas:
            raise McapError(f"no schema record found with id {channel.schema_id}")
        self._channels[channel.id] = channel

    def _resolve_message(self, channel: Channel, message: Message) -> MessageTuple:
        if channel.schema_id == 0:
            schema = None
        else:
            schema = self._schemas.get(channel.schema_id)
            if schema is None:
                raise McapError(f"no schema record found with id {channel.schema_id}")
        return schema, channel, message

    def _matches(self, topic: str, log_time: int) -> bool:
        if self._topics is not None and topic not in self._topics:
            return False
        if self._starting_at is not None and log_time < self._starting_at:
            return False
        if self._ending_before is not None and log_time >= self._ending_before:
            return False
        return True

    @staticmethod
    def _update_crc(crc: Optional[int], data: bytes) -> Optional[int]:
        if crc is None:
            return None
        return zlib.crc32(data, crc)

    def _drain(
        self,
        length: int,
        crc: Optional[int] = None,
        reader: Optional[Any] = None,
    ) -> Optional[int]:
        remaining = length
        current_crc = crc
        source = reader if reader is not None else self._stream
        while remaining > 0:
            block_size = min(self._block_size, remaining)
            block = source.read(block_size)
            if current_crc is not None:
                current_crc = zlib.crc32(block, current_crc)
            remaining -= len(block)
        return current_crc


class Replayer(ReplayReader):
    """Convenience name for the subscription replay reader."""

    def run(self) -> List[MessageTuple]:
        return self.read_messages()


MCAPReplayer = ReplayReader


def replay_messages(
    source: Source,
    *,
    topics: TopicFilter = None,
    subscriptions: TopicFilter = None,
    validate_crcs: bool = True,
    starting_at: Optional[int] = None,
    starting_after: Optional[int] = None,
    ending_at: Optional[int] = None,
    ending_before: Optional[int] = None,
    read_block_size: int = _DEFAULT_BLOCK_SIZE,
    record_size_limit: Optional[int] = _DEFAULT_RECORD_SIZE_LIMIT,
) -> Iterator[MessageTuple]:
    """Iterate subscribed messages in file order with whole-stream CRC coverage."""
    reader = ReplayReader(
        source,
        topics=topics,
        subscriptions=subscriptions,
        validate_crcs=validate_crcs,
        starting_at=starting_at,
        starting_after=starting_after,
        ending_at=ending_at,
        ending_before=ending_before,
        read_block_size=read_block_size,
        record_size_limit=record_size_limit,
    )
    yield from reader.iter_messages()


def replay(
    source: Source,
    *,
    topics: TopicFilter = None,
    subscriptions: TopicFilter = None,
    validate_crcs: bool = True,
    **kwargs: Any,
) -> List[MessageTuple]:
    """Consume a bounded file-order replay and return the matching messages."""
    return list(
        replay_messages(
            source,
            topics=topics,
            subscriptions=subscriptions,
            validate_crcs=validate_crcs,
            **kwargs,
        )
    )
