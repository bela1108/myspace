import json
import tracemalloc
import unittest
from io import StringIO

import json_stream
from json_stream import to_standard_types
from json_stream.base import TransientAccessException


class TestStreamingListSlicing(unittest.TestCase):
    def test_slices_match_offline_list_semantics(self):
        values = list(range(10))
        slices = [
            slice(None, 3),
            slice(2, 8, 2),
            slice(-5, None),
            slice(-3, -1),
            slice(-5, 2),
            slice(8, 2, -2),
            slice(-1, -8, -2),
            slice(None, None, -1),
        ]
        for persistent in (False, True):
            for s in slices:
                with self.subTest(persistent=persistent, slice=s):
                    data = json_stream.load(json_text(values), persistent=persistent)
                    self.assertEqual(data[s], values[s])

    def test_negative_index(self):
        values = list(range(10))
        for persistent in (False, True):
            for i in (-1, -5, -10):
                with self.subTest(persistent=persistent, index=i):
                    data = json_stream.load(json_text(values), persistent=persistent)
                    self.assertEqual(data[i], values[i])
            with self.subTest(persistent=persistent, index=-11):
                data = json_stream.load(json_text(values), persistent=persistent)
                with self.assertRaises(IndexError):
                    _ = data[-11]

    def test_first_item_then_tail(self):
        values = list(range(10))
        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                data = json_stream.load(json_text(values), persistent=persistent)
                self.assertEqual(data[0], 0)
                self.assertEqual(data[-5:], values[-5:])

    def test_transient_tail_cannot_reach_already_yielded_items(self):
        data = json_stream.load(json_text([1, 2, 3]))
        self.assertEqual(data[0], 1)
        with self.assertRaises(TransientAccessException):
            _ = data[-5:]

    def test_prefix_slice_stops_before_eof(self):
        values = list(range(6))
        payload = json.dumps(values)
        chunks = [payload[i:i + 4].encode() for i in range(0, len(payload), 4)]
        pulled = []

        def source():
            for chunk in chunks:
                pulled.append(chunk)
                yield chunk

        data = json_stream.load(source())
        self.assertEqual(data[:3], [0, 1, 2])
        self.assertLess(len(pulled), len(chunks))

    def test_tail_corruption_is_not_hidden_by_cached_items(self):
        damaged = ('[1,2,3', '[1,2,3,', '[1,2,3,]')
        for persistent in (False, True):
            for payload in damaged:
                with self.subTest(persistent=persistent, payload=payload):
                    data = json_stream.load(StringIO(payload), persistent=persistent)
                    with self.assertRaises(ValueError):
                        _ = data[-5:]

    def test_nested_slices_with_arbitrary_byte_cuts(self):
        values = [
            {'id': i, 'nested': [i, [i + 1, i + 2], {'id': i + 3}]}
            for i in range(20)
        ]
        payload = json.dumps(values).encode()
        for cut in range(1, 10):
            with self.subTest(cut=cut):
                data = json_stream.load(byte_chunks(payload, cut), persistent=True)
                got = [to_standard_types(value) for value in data[-5:]]
                self.assertEqual(got, values[-5:])

                data = json_stream.load(byte_chunks(payload, cut), persistent=True)
                got = [to_standard_types(value) for value in data[:3]]
                self.assertEqual(got, values[:3])

    def test_large_tail_query_has_bounded_working_memory(self):
        values = list(range(48000))
        payload = json.dumps(values).encode()

        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                tracemalloc.start()
                data = json_stream.load(byte_chunks(payload, 257), persistent=persistent)
                self.assertEqual(data[-5:], values[-5:])
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()

                self.assertLess(peak, 512 * 1024)


def json_text(value):
    return StringIO(json.dumps(value))


def byte_chunks(payload, size):
    for i in range(0, len(payload), size):
        yield payload[i:i + size]
