import json
import tracemalloc
import unittest
from io import StringIO, BytesIO
from unittest import TestCase

import json_stream
from json_stream import to_standard_types


class TestLoadMany(TestCase):
    def test_load_many_without_json_value(self):
        for persistent in (False, True):
            for text in ('', ' \t\r\n'):
                sources = [
                    StringIO(text), BytesIO(text.encode()),
                    [text], [text.encode()],
                    list(text), [char.encode() for char in text],
                ]
                for source in sources:
                    with self.subTest(persistent=persistent, text=text, source=source):
                        self.assertEqual(list(json_stream.load_many(source, persistent=persistent)), [])

    def test_load_many(self):
        # NDJSON-like: one JSON value per line
        payload = "\n".join([
            '{"a": 1}',
            '[1, 2]',
            '3',
            'true',
            'null',
            '"x"',
            '{}',
            '[]',
        ])
        stream = StringIO(payload)
        items = [
            to_standard_types(v) for v in json_stream.load_many(stream, persistent=True)
        ]
        self.assertListEqual(
            items,
            [
                {"a": 1},
                [1, 2],
                3,
                True,
                None,
                "x",
                {},
                [],
            ],
        )

    def test_load_many_concatenated(self):
        payload = b'{"a": 1}[1,2]truenull"x"{}[]'
        stream = BytesIO(payload)
        items = [
            to_standard_types(v) for v in json_stream.load_many(stream, persistent=False)
        ]
        # Even when persistent=False, materialization should consume correctly per item
        self.assertListEqual(
            items,
            [
                {"a": 1},
                [1, 2],
                True,
                None,
                "x",
                {},
                [],
            ],
        )

    @unittest.expectedFailure
    def test_load_many_incompatible_concatenations(self):
        # this fails because the tokeniser want's certain primitives to be followed by delimiter
        payloads = [
            [b'{"a": 1}[]', [{"a": 1}, []]],  # this one works
            [b'3true', [3, True]],
            [b'3.0true', [3.0, True]],
            [b'1.2e11true', [120000000000.0, True]],
            [b'0true', [0, True]],
            [b'""true', [0, True]],
        ]
        errors = []
        for payload, expected in payloads:
            try:
                stream = BytesIO(payload)
                items = [
                    to_standard_types(v) for v in json_stream.load_many(stream, persistent=False)
                ]
                self.assertListEqual(expected, items)
            except ValueError as e:
                errors.append(f"{payload}: {e}")
        self.assertListEqual([], errors)

    def test_load_many_skips_after_item_partially_consumed(self):
        # Ensure that after yielding an object/array, the generator resumes and continues
        # to the next top-level JSON text correctly.
        payload = '{"first": [1, 2, 3]} {"second": {"x": 1}, "unconsumed": 7} 4'
        stream = StringIO(payload)

        gen = json_stream.load_many(stream, persistent=True)

        first = next(gen)
        # consume partially then fully
        self.assertEqual(list(first["first"]), [1, 2, 3])

        second = next(gen)
        self.assertEqual(dict(second["second"].items()), {"x": 1})

        third = next(gen)
        self.assertEqual(third, 4)

        with self.assertRaises(StopIteration):
            next(gen)

    def test_load_many_heartbeat_empty_chunks_between_records(self):
        # An empty keepalive block must not look like end-of-input: records
        # arriving after the heartbeat are still yielded intact. Check both the
        # bytes and text flavours in all the interesting positions.
        payload = '{"a": 1}{"b": 2}{"c": 3}'
        layouts = [
            ['', '', payload[:9], '', payload[9:18], '', '', payload[18:]],
            ['', payload],
            [payload[:9], '', '', '', payload[9:]],
            [payload, '', ''],
        ]
        for chunks in layouts:
            for wrap in (bytes, str):
                with self.subTest(chunks=chunks, wrap=wrap.__name__):
                    source = [
                        chunk.encode() if wrap is bytes else chunk
                        for chunk in chunks
                    ]
                    items = [
                        to_standard_types(value)
                        for value in json_stream.load_many(source)
                    ]
                    self.assertEqual(
                        items,
                        [{"a": 1}, {"b": 2}, {"c": 3}],
                    )

    def test_load_many_16mib_local_generator_replay_with_heartbeats(self):
        # Replay a locally generated 16 MiB chain of small records supplied as
        # short blocks, with an empty heartbeat mixed in every 7 blocks.
        target_size = 16 * 1024 * 1024
        short_block_size = 64
        heartbeat_every = 7
        record_size = 256

        class HeartbeatGenerator:
            def __init__(self, as_text):
                self.as_text = as_text
                self.exhausted = False
                self.chunks_yielded = 0
                self._record_id = 0
                self._remaining = b''
                self._total_records = target_size // record_size

            @staticmethod
            def _build_record(record_id):
                # size the padding so the serialised record is exactly record_size bytes
                fixed = len(json.dumps({"id": record_id, "pad": ""}).encode())
                return json.dumps({
                    "id": record_id,
                    "pad": "x" * (record_size - fixed),
                }).encode()

            def _next_record(self):
                record = self._build_record(self._record_id)
                self._record_id += 1
                return record

            def __iter__(self):
                return self

            def __next__(self):
                if self._record_id >= self._total_records and not self._remaining:
                    self.exhausted = True
                    raise StopIteration()
                if self.chunks_yielded and self.chunks_yielded % heartbeat_every == 0:
                    self.chunks_yielded += 1
                    return "" if self.as_text else b''
                while not self._remaining:
                    if self._record_id >= self._total_records:
                        self.exhausted = True
                        raise StopIteration()
                    self._remaining = self._next_record()
                block = self._remaining[:short_block_size]
                self._remaining = self._remaining[short_block_size:]
                self.chunks_yielded += 1
                return block.decode() if self.as_text else block

        for as_text in (False, True):
            with self.subTest(as_text=as_text):
                generator = HeartbeatGenerator(as_text=as_text)
                # sanity check the record geometry without consuming the generator
                sample = HeartbeatGenerator._build_record(0)
                self.assertEqual(len(sample), record_size)

                tracemalloc.start()
                try:
                    loader = json_stream.load_many(generator)

                    # The first complete record must be reachable without the
                    # generator having been drained to the end of the source.
                    first = next(loader)
                    first_value = to_standard_types(first)
                    _, peak_extra = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()

                self.assertFalse(generator.exhausted)
                # only a handful of short blocks plus buffering should have been pulled
                self.assertLess(
                    generator.chunks_yielded * short_block_size,
                    target_size // 100,
                )
                self.assertLess(peak_extra, 4 * 1024 * 1024)

                # every subsequent, independently complete record still arrives,
                # despite the periodic empty heartbeat blocks
                seen = [first_value]
                for record in loader:
                    value = to_standard_types(record)
                    self.assertEqual(value["id"], len(seen))
                    self.assertEqual(
                        len(json.dumps(value).encode()), record_size,
                    )
                    seen.append(value)

                expected_count = target_size // record_size
                self.assertEqual(len(seen), expected_count)
                self.assertTrue(generator.exhausted)
