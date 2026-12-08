import io
from unittest import TestCase
from json_stream.iterators import IterableStream


class TestIterableStream(TestCase):
    def test_read(self):
        # create some chunks of binary data
        data = (
            b"a" * io.DEFAULT_BUFFER_SIZE,
            b"b" * (io.DEFAULT_BUFFER_SIZE + 1),
            b"c" * (io.DEFAULT_BUFFER_SIZE - 1),
        )

        # stream it and check the result
        stream = IterableStream(data)
        self.assertEqual(stream.read(), b"".join(data))

    def test_read_str_chunks(self):
        # create some chunks of text data
        data_str = (
            "a" * io.DEFAULT_BUFFER_SIZE,
            "b" * (io.DEFAULT_BUFFER_SIZE + 1),
            "c" * (io.DEFAULT_BUFFER_SIZE - 1),
        )
        expected = ("".join(data_str)).encode()

        # stream it and check the result
        stream = IterableStream(data_str)
        self.assertEqual(stream.read(), expected)

    def test_empty_chunks_are_heartbeats_not_eof(self):
        payload = b'{"a": 1} {"b": 2} {"c": 3}'
        # empty blocks at the start, in the middle, and several in a row
        chunk_streams = [
            [b'', b'', payload[:8], b'', payload[8:16], b'', b'', payload[16:]],
            [b'', payload],
            [payload[:8], b'', b'', b'', payload[8:]],
            [payload, b'', b''],
        ]
        for chunks in chunk_streams:
            with self.subTest(chunks=chunks):
                stream = IterableStream(chunks)
                self.assertEqual(stream.read(), payload)

    def test_empty_text_chunks_are_heartbeats_not_eof(self):
        payload = '{"a": 1} {"b": 2} {"c": 3}'
        chunk_streams = [
            ['', '', payload[:8], '', payload[8:16], '', '', payload[16:]],
            ['', payload],
            [payload[:8], '', '', '', payload[8:]],
            [payload, '', ''],
        ]
        for chunks in chunk_streams:
            with self.subTest(chunks=chunks):
                stream = IterableStream(chunks)
                self.assertEqual(stream.read(), payload.encode())

    def test_readinto_returns_zero_only_when_exhausted(self):
        # a heartbeat while more data follows must not be reported as a zero-length read
        stream = IterableStream([b'', b'abc', b'', b'def', b''])
        buffer = bytearray(2)
        self.assertEqual(stream.readinto(buffer), 2)
        self.assertEqual(bytes(buffer), b'ab')
        # only the last byte of the first chunk remains; the heartbeat is skipped
        self.assertEqual(stream.readinto(buffer), 1)
        self.assertEqual(buffer[0], ord('c'))
        # the next read pulls straight from the chunk after the heartbeat
        self.assertEqual(stream.readinto(buffer), 2)
        self.assertEqual(bytes(buffer), b'de')
        self.assertEqual(stream.readinto(buffer), 1)
        self.assertEqual(buffer[0], ord('f'))
        # only now, with the source stopped, is EOF signalled
        self.assertEqual(stream.readinto(buffer), 0)

    def test_empty_only_source_is_eof(self):
        stream = IterableStream([b'', b'', b''])
        self.assertEqual(stream.read(), b'')
