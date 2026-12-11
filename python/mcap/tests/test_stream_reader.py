from io import BytesIO
from typing import List, Optional

import pytest

from mcap.data_stream import ReadDataStream
from mcap.exceptions import EndOfFile
from mcap.opcode import Opcode
from mcap.reader import NonSeekingReader
from mcap.records import Channel, Chunk, McapRecord, Message, Schema
from mcap.stream_reader import StreamReader, breakup_chunk
from mcap.writer import CompressionType, Writer

MESSAGE_COUNT = 4096
CHUNK_SIZES = (1, 5, 7, 2048)


class ShortReadStream:
    """A non-seekable source that hands out at most ``read_limit`` bytes per read(),
    mimicking a replay pipe whose short reads are temporary rather than final."""

    def __init__(self, data: bytes, read_limit: int):
        self._data = data
        self._offset = 0
        self._read_limit = read_limit

    def seekable(self) -> bool:
        return False

    def readable(self) -> bool:
        return True

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._data) - self._offset
        size = min(size, self._read_limit)
        start = self._offset
        self._offset = min(start + size, len(self._data))
        return self._data[start : self._offset]


def _write_mcap(use_chunking: bool) -> bytes:
    output = BytesIO()
    writer = Writer(
        output,
        compression=CompressionType.NONE,
        use_chunking=use_chunking,
        chunk_size=2048,
    )
    writer.start()
    schema_id = writer.register_schema("test-schema", "jsonschema", b"{}")
    channel_id = writer.register_channel("/test", "json", schema_id)
    for index in range(MESSAGE_COUNT):
        writer.add_message(
            channel_id,
            log_time=index + 1,
            data=f"message-{index}".encode(),
            publish_time=index,
            sequence=index,
        )
    writer.finish()
    return output.getvalue()


def _messages(records: List[McapRecord]) -> List[Message]:
    return [record for record in records if isinstance(record, Message)]


def test_breakup_chunk_raises_on_truncated_last_record():
    output = BytesIO()
    writer = Writer(output, compression=CompressionType.NONE)
    writer.start()
    channel_id = writer.register_channel(
        topic="/t", message_encoding="raw", schema_id=0
    )
    writer.add_message(channel_id, log_time=1, data=b"first", publish_time=1)
    writer.add_message(channel_id, log_time=2, data=b"second", publish_time=2)
    writer.finish()
    output.seek(0)
    records = StreamReader(output, emit_chunks=True).records
    chunk = next(r for r in records if isinstance(r, Chunk))
    messages = [r for r in breakup_chunk(chunk) if isinstance(r, Message)]
    assert [m.data for m in messages] == [b"first", b"second"]

    # Cut the chunk a few bytes into the last message's payload.
    chunk.data = chunk.data[:-3]
    chunk.uncompressed_size = len(chunk.data)
    with pytest.raises(EndOfFile):
        breakup_chunk(chunk)


@pytest.mark.parametrize("use_chunking", [False, True], ids=["direct", "chunked"])
@pytest.mark.parametrize("read_limit", CHUNK_SIZES)
def test_short_reads_replay_every_message(use_chunking, read_limit):
    data = _write_mcap(use_chunking=use_chunking)
    expected = _messages(list(StreamReader(BytesIO(data)).records))
    assert len(expected) == MESSAGE_COUNT

    records = list(StreamReader(ShortReadStream(data, read_limit)).records)
    actual = _messages(records)

    assert len(actual) == len(expected)
    for actual_message, expected_message in zip(actual, expected):
        assert actual_message.channel_id == expected_message.channel_id
        assert actual_message.sequence == expected_message.sequence
        assert actual_message.log_time == expected_message.log_time
        assert actual_message.publish_time == expected_message.publish_time
        assert actual_message.data == expected_message.data

    # Non-message records (schema, channel, header, data end, and footer) must also
    # survive reads split across magic, integer, and record-header boundaries.
    assert [type(record) for record in records if not isinstance(record, Message)] == [
        type(record)
        for record in StreamReader(BytesIO(data)).records
        if not isinstance(record, Message)
    ]


@pytest.mark.parametrize("use_chunking", [False, True], ids=["direct", "chunked"])
@pytest.mark.parametrize("read_limit", CHUNK_SIZES)
def test_non_seeking_reader_matches_file_read(use_chunking, read_limit):
    data = _write_mcap(use_chunking=use_chunking)
    expected = list(NonSeekingReader(BytesIO(data)).iter_messages())
    actual = list(NonSeekingReader(ShortReadStream(data, read_limit)).iter_messages())

    assert len(actual) == MESSAGE_COUNT
    assert len(actual) == len(expected)
    for (actual_schema, actual_channel, actual_message), (
        expected_schema,
        expected_channel,
        expected_message,
    ) in zip(actual, expected):
        assert isinstance(actual_schema, Schema)
        assert isinstance(actual_channel, Channel)
        assert actual_schema == expected_schema
        assert actual_channel == expected_channel
        assert actual_message == expected_message


@pytest.mark.parametrize("read_limit", CHUNK_SIZES)
@pytest.mark.parametrize(
    "truncation",
    [
        "magic",
        "record_prefix",
        "integer",
        "message_payload",
        "chunk_payload",
        "trailing_magic",
    ],
)
def test_truncated_stream_fails_after_real_eof(read_limit, truncation):
    data = _write_mcap(use_chunking=True)

    if truncation == "magic":
        cut = 3
    elif truncation == "record_prefix":
        # A few bytes into the header record's opcode/length prefix.
        cut = 8 + 4
    elif truncation == "integer":
        # Split the header's first string-length integer.
        cut = 8 + 9 + 2
    elif truncation == "message_payload":
        # Cut a few bytes inside the last chunk record's payload.
        offset = 8
        last_chunk_end = 0
        while offset < len(data) - 8:
            opcode = data[offset]
            length = int.from_bytes(data[offset + 1 : offset + 9], "little")
            record_end = offset + 9 + length
            if opcode == int(Opcode.CHUNK):
                last_chunk_end = record_end
            offset = record_end
        cut = last_chunk_end - 5
    elif truncation == "chunk_payload":
        # Cut inside the first chunk record's compressed payload.
        cut = 64
    else:
        cut = len(data) - 3

    with pytest.raises(EndOfFile):
        list(StreamReader(ShortReadStream(data[:cut], read_limit)).records)


def test_short_read_does_not_mask_zero_length_eof():
    data = _write_mcap(use_chunking=False)

    class ExhaustingStream(ShortReadStream):
        def read(self, size: Optional[int] = -1) -> bytes:
            if self._offset >= len(self._data):
                return b""
            return super().read(size)

    # The intact file reads fully; removing the final magic turns the same zero-length
    # read into a genuine truncation failure.
    messages = _messages(list(StreamReader(ExhaustingStream(data, 7)).records))
    assert len(messages) == MESSAGE_COUNT
    with pytest.raises(EndOfFile):
        list(StreamReader(ExhaustingStream(data[:-8], 7)).records)


def test_read_retries_none_from_nonblocking_source():
    payload = b"0123456789"

    class NoneThenChunks:
        def __init__(self):
            self.calls = 0
            self.offset = 0

        def read(self, size: Optional[int] = -1) -> Optional[bytes]:
            self.calls += 1
            if self.calls == 1:
                return None
            limit = 3 if size is None or size < 0 else size
            size = min(limit, len(payload) - self.offset)
            chunk = payload[self.offset : self.offset + size]
            self.offset += len(chunk)
            return chunk

    stream = NoneThenChunks()
    assert ReadDataStream(stream).read(len(payload)) == payload
    assert stream.calls == 2  # the None result is retried, then the full payload arrives


def test_read_raises_end_of_file_on_real_exhaustion():
    class PartialThenEmpty:
        def __init__(self):
            self.first_call = True

        def read(self, size: Optional[int] = -1) -> bytes:
            if self.first_call:
                self.first_call = False
                return b"abc"
            return b""

    with pytest.raises(EndOfFile):
        ReadDataStream(PartialThenEmpty()).read(8)
