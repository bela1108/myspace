import asyncio
import io
import tracemalloc

import pytest

import ijson
from ijson import access, utils


COLLISION_JSON = b'{' + b','.join((
    b'"x.y": 1',
    b'"x": {"y": 2}',
    b'"item": [3, 4]',
    b'"private": "secret"',
    b'"public": "ok"',
)) + b'}'


class SequenceReader:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.reads = []

    def read(self, size):
        self.reads.append(size)
        if not self.chunks:
            return b''
        chunk = self.chunks.pop(0)
        if len(chunk) <= size:
            return chunk
        self.chunks.insert(0, chunk[size:])
        return chunk[:size]


class AsyncSequenceReader:
    def __init__(self, data):
        self.data = data

    async def read(self, size):
        chunk = self.data[:size]
        self.data = self.data[size:]
        return chunk


class LimitedReader(SequenceReader):
    def __init__(self, data, limit):
        chunks = [data[i:i + 1024] for i in range(0, min(len(data), limit), 1024)]
        super().__init__(chunks)
        self.limit = limit
        self.total_read = 0

    def read(self, size):
        if self.total_read >= self.limit:
            return b''
        chunk = super().read(min(size, self.limit - self.total_read))
        self.total_read += len(chunk)
        return chunk


def test_structured_path_distinguishes_literal_key_member_and_array_element():
    events = list(access.structured_parse(io.BytesIO(COLLISION_JSON)))
    scalar_events = [
        (path, event, value)
        for path, event, value in events
        if event not in ('start_map', 'end_map', 'start_array', 'end_array', 'map_key')
    ]
    assert scalar_events == [
        (('x.y',), 'number', 1),
        (('x', 'y'), 'number', 2),
        (('item', 0), 'number', 3),
        (('item', 1), 'number', 4),
        (('private',), 'string', 'secret'),
        (('public',), 'string', 'ok'),
    ]


def test_authorized_records_keep_public_shape_and_exclude_private_fields():
    allowed = [
        ('x.y',),
        ('x', 'y'),
        ('item', 0),
        ('public',),
    ]
    records = list(access.authorized_records(io.BytesIO(COLLISION_JSON), allowed))
    assert records == [
        (('x.y',), 1),
        (('x', 'y'), 2),
        (('item', 0), 3),
        (('public',), 'ok'),
    ]
    assert all('private' not in (str(part) for part in path) for path, _ in records)


def test_public_api_matches_module_api():
    allowed = [('x', 'y'), ('public',)]
    public_records = list(ijson.authorized_records(io.BytesIO(COLLISION_JSON), allowed))
    module_records = list(access.authorized_records(io.BytesIO(COLLISION_JSON), allowed))
    assert public_records == module_records
    assert ijson.as_path(('item', 0)) == ('item', 0)


def test_async_authorized_records_filters_private_fields():
    allowed = [('x', 'y'), ('public',)]

    async def read_records():
        reader = AsyncSequenceReader(COLLISION_JSON)
        return [
            record
            async for record in ijson.authorized_records_async(reader, allowed)
        ]

    assert asyncio.run(read_records()) == [
        (('x', 'y'), 2),
        (('public',), 'ok'),
    ]


def test_authorized_container_includes_nested_allowed_value_without_siblings():
    document = b'{"profile": {"public": "ok", "private": "secret"}, "audit": "no"}'
    records = list(access.authorized_records(io.BytesIO(document), [('profile', 'public')]))
    assert records == [(('profile', 'public'), 'ok')]


def test_authorized_empty_containers_are_emitted_as_records():
    document = b'{"empty_map": {}, "empty_array": []}'
    allowed = [('empty_map',), ('empty_array',)]
    assert list(access.authorized_records(io.BytesIO(document), allowed)) == [
        (('empty_map',), {}),
        (('empty_array',), []),
    ]


def test_authorized_records_preserve_whole_document_order():
    document = b'{"b": 1, "a": [2, 3], "middle": {"z": 4, "y": 5}}'
    allowed = [('middle', 'y'), ('b',), ('a', 1), ('middle', 'z')]
    assert list(access.authorized_records(io.BytesIO(document), allowed)) == [
        (('b',), 1),
        (('a', 1), 3),
        (('middle', 'z'), 4),
        (('middle', 'y'), 5),
    ]


def test_authorized_events_coro_accepts_chunked_bytes():
    sink = utils.sendable_list()
    coroutine = access.authorized_events_coro(sink, [('x', 'y')])
    for chunk in (COLLISION_JSON[:10], COLLISION_JSON[10:]):
        coroutine.send(chunk)
    assert sink == [
        (('x', 'y'), 'map_key', 'y'),
        (('x', 'y'), 'number', 2),
    ]


def test_each_one_byte_cutpoint_matches_whole_document_parse():
    expected = list(access.structured_parse(io.BytesIO(COLLISION_JSON)))
    for cutpoint in range(1, len(COLLISION_JSON) + 1):
        reader = SequenceReader([
            COLLISION_JSON[:cutpoint],
            COLLISION_JSON[cutpoint:],
        ])
        actual = list(access.structured_parse(reader))
        assert actual == expected


def test_authorized_records_match_at_each_cutpoint():
    allowed = [('x.y',), ('x', 'y'), ('item', 0), ('public',)]
    expected = list(access.authorized_records(io.BytesIO(COLLISION_JSON), allowed))
    for cutpoint in range(1, len(COLLISION_JSON) + 1):
        reader = SequenceReader([
            COLLISION_JSON[:cutpoint],
            COLLISION_JSON[cutpoint:],
        ])
        actual = list(access.authorized_records(reader, allowed))
        assert actual == expected


def test_authorized_stream_emits_early_and_keeps_parse_peak_memory_small():
    record = b'{"public": 1, "private": "x"}'

    tracemalloc.start()
    data = b'[' + b','.join(record for _ in range(20000)) + b']'
    record_size = len(record) + 1
    byte_after_500_records = 1 + 500 * record_size
    allowed = [(index, 'public') for index in range(100)]
    reader = LimitedReader(data, byte_after_500_records - 1)
    records = access.authorized_records(reader, allowed, buf_size=1024)
    first_hundred = [next(records) for _ in range(100)]
    _, peak_before_500 = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert first_hundred == [((index, 'public'), 1) for index in range(100)]
    assert reader.total_read < byte_after_500_records
    assert peak_before_500 < 4 * 1024 * 1024


def test_allowed_path_rejects_non_string_and_non_integer_parts():
    reader = io.BytesIO(b'{"public": 1}')
    with pytest.raises(TypeError):
        list(access.authorized_events(reader, [('public', None)]))
