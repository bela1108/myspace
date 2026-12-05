"""Tests for the optional projection entry point of items/kvitems"""

import io
import weakref

import pytest

import ijson
from ijson import common, utils
from ijson.projection import Projection, ProjectionProgress, projection_basecoro


LABEL = '_classif'


def make_projection(**kwargs):
    kwargs.setdefault('label_key', LABEL)
    kwargs.setdefault('restricted_keys', {'secret', 'salary'})
    return Projection(**kwargs)


@pytest.fixture
def proj_adaptor(adaptor):
    if adaptor.backend.backend_name == 'yajl2_c':
        pytest.skip('the yajl2_c backend does not support projection')
    return adaptor


def count_leaves(value):
    if isinstance(value, dict):
        return sum(count_leaves(member) for member in value.values())
    if isinstance(value, list):
        return sum(count_leaves(member) for member in value)
    return 1


def test_label_first_public(proj_adaptor):
    json = b'[{"_classif": "public", "name": "a", "secret": 5}]'
    assert [{'name': 'a', 'secret': 5}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_label_first_restricted(proj_adaptor):
    json = b'[{"_classif": "confidential", "name": "a", "secret": 5, "salary": {"x": 1}}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_label_last_public(proj_adaptor):
    json = b'[{"secret": 5, "name": "a", "_classif": "public"}]'
    assert [{'name': 'a', 'secret': 5}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_label_last_restricted(proj_adaptor):
    json = b'[{"secret": 5, "salary": [1, 2], "name": "a", "_classif": "confidential"}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_label_in_the_middle(proj_adaptor):
    json = b'[{"name": "a", "secret": 5, "_classif": "confidential", "other": 1}]'
    assert [{'name': 'a', 'other': 1}] == proj_adaptor.items(json, 'item', projection=make_projection())
    json = b'[{"name": "a", "secret": 5, "_classif": "public", "other": 1}]'
    assert [{'name': 'a', 'secret': 5, 'other': 1}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_missing_label_denied_by_default(proj_adaptor):
    json = b'[{"name": "a", "secret": 5}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_missing_label_default_public(proj_adaptor):
    json = b'[{"name": "a", "secret": 5}]'
    projection = make_projection(default_public=True)
    assert [{'name': 'a', 'secret': 5}] == proj_adaptor.items(json, 'item', projection=projection)


def test_label_key_is_not_forwarded(proj_adaptor):
    json = b'[{"_classif": "public", "name": "a"}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_nested_label_denies_inner_fields(proj_adaptor):
    json = b'[{"_classif": "public", "secret": {"_classif": "confidential", "secret": 1, "ok": 2}}]'
    assert [{'secret': {'ok': 2}}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_nested_label_permits_inside_public_field_of_denied_object(proj_adaptor):
    json = b'[{"_classif": "confidential", "data": {"_classif": "public", "secret": 1}}]'
    assert [{'data': {'secret': 1}}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_denied_restricted_container_swallows_nested_labels(proj_adaptor):
    json = b'[{"_classif": "confidential", "secret": {"_classif": "public", "secret": 1}, "name": "a"}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_staged_restricted_container_replayed_with_nested_labels(proj_adaptor):
    json = b'[{"secret": {"_classif": "confidential", "secret": 1, "ok": 2}, "_classif": "public"}]'
    assert [{'secret': {'ok': 2}}] == proj_adaptor.items(json, 'item', projection=make_projection())


def test_non_object_content_passes_through(proj_adaptor):
    assert [1, 2] == proj_adaptor.items(b'[1, 2]', 'item', projection=make_projection())


def test_callable_restricted_keys(proj_adaptor):
    projection = make_projection(restricted_keys=lambda key: key.startswith('sec'))
    json = b'[{"_classif": "confidential", "secret": 1, "second": 2, "name": "a"}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=projection)


def test_kvitems_projection(proj_adaptor):
    json = b'{"_classif": "confidential", "a": 1, "secret": 2}'
    assert [('a', 1)] == proj_adaptor.kvitems(json, '', projection=make_projection())
    json = b'{"secret": 2, "a": 1, "_classif": "public"}'
    pairs = proj_adaptor.kvitems(json, '', projection=make_projection())
    assert {'a': 1, 'secret': 2} == dict(pairs)


def test_progress_consistent_with_public_fields(proj_adaptor):
    progress = ProjectionProgress()
    projection = make_projection(progress=progress)
    json = b'''[
        {"_classif": "public", "name": "a", "secret": 5},
        {"_classif": "confidential", "name": "b", "secret": 6, "salary": 7},
        {"secret": 8, "name": "c", "_classif": "public"}
    ]'''
    result = proj_adaptor.items(json, 'item', projection=projection)
    assert [
        {'name': 'a', 'secret': 5},
        {'name': 'b'},
        {'name': 'c', 'secret': 8},
    ] == result
    assert progress.fields == sum(count_leaves(item) for item in result)
    assert 5 == progress.fields


def test_progress_does_not_leak_restricted_field_count(proj_adaptor):
    results = []
    for secret in (b'1', b'{"x": 1, "y": [2, 3], "z": {"w": 4}}'):
        progress = ProjectionProgress()
        projection = make_projection(progress=progress)
        json = b'[{"_classif": "confidential", "name": "a", "secret": ' + secret + b'}]'
        assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=projection)
        results.append(progress.fields)
    assert results[0] == results[1] == 1


def test_progress_sink_can_be_a_callable(proj_adaptor):
    keys = []
    projection = make_projection(progress=keys.append)
    json = b'[{"_classif": "confidential", "name": "a", "secret": 1}]'
    assert [{'name': 'a'}] == proj_adaptor.items(json, 'item', projection=projection)
    assert ['name'] == keys


def test_truncated_input_raises_without_partial_restricted_output(proj_adaptor):
    json = b'[{"secret": "classified-payload", "_classif": "confidential"'
    with pytest.raises(common.JSONError):
        proj_adaptor.items(json, 'item', projection=make_projection())


def test_projection_requires_string_label_key():
    with pytest.raises(TypeError):
        Projection(123, {'secret'})


def test_truncation_leaves_no_restricted_content_in_error():
    backend = ijson.get_backend('python')
    json = b'[{"name": "ok"}, {"secret": "classified-payload"'
    gen = backend.items(io.BytesIO(json), 'item', projection=make_projection())
    assert {'name': 'ok'} == next(gen)
    with pytest.raises(common.JSONError) as exc_info:
        next(gen)
    assert 'classified-payload' not in str(exc_info.value)
    assert 'classified-payload' not in repr(exc_info.value)


def test_truncation_inside_restricted_token_not_in_error():
    backend = ijson.get_backend('python')
    json = b'[{"_classif": "confidential", "secret": "classified-pay'
    gen = backend.items(io.BytesIO(json), 'item', projection=make_projection())
    with pytest.raises(common.JSONError) as exc_info:
        list(gen)
    assert 'classified-pay' not in str(exc_info.value)
    assert 'classified-pay' not in repr(exc_info.value)


def test_close_discards_staged_content():
    class Sentinel:
        pass

    events = utils.sendable_list()
    coro = projection_basecoro(events, make_projection())
    coro.send(('', 'start_map', None))
    coro.send(('', 'map_key', 'secret'))
    sentinel = Sentinel()
    sentinel_ref = weakref.ref(sentinel)
    coro.send(('', 'string', sentinel))
    del sentinel
    assert sentinel_ref() is not None
    coro.close()
    assert sentinel_ref() is None
    assert [('', 'start_map', None)] == events


def test_downstream_error_discards_staged_content():
    class Sentinel:
        pass

    class FailingSink:
        def send(self, value):
            if value == ('', 'map_key', 'name'):
                raise RuntimeError('boom')

    coro = projection_basecoro(FailingSink(), make_projection())
    coro.send(('', 'start_map', None))
    coro.send(('', 'map_key', 'secret'))
    sentinel = Sentinel()
    sentinel_ref = weakref.ref(sentinel)
    coro.send(('', 'string', sentinel))
    del sentinel
    assert sentinel_ref() is not None
    with pytest.raises(RuntimeError):
        coro.send(('', 'map_key', 'name'))
    assert sentinel_ref() is None


def test_consumer_backpressure_is_preserved():
    class TrackingReader(io.BytesIO):
        reads = 0

        def read(self, size=-1):
            type(self).reads += 1
            return super().read(size)

    backend = ijson.get_backend('python')
    reader = TrackingReader(b'[{"secret": "x", "_classif": "public"}, {"name": "b"}]')
    gen = backend.items(reader, 'item', projection=make_projection())
    assert 0 == reader.reads
    assert {'secret': 'x'} == next(gen)
    gen.close()


def test_event_iterable_source():
    backend = ijson.get_backend('python')
    events = backend.parse(
        io.BytesIO(b'[{"secret": 1, "_classif": "confidential", "name": "a"}]')
    )
    result = backend.items(events, 'item', projection=make_projection())
    assert [{'name': 'a'}] == list(result)
