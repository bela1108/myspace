import random
import tracemalloc

import pytest

import yaml


MERGED_SOURCE = """\
defaults_a: &a
  region: east
  replicas: 2
  note: |
    first line
    second line
  optional: null
defaults_b: &b
  region: west
  replicas: 4
  color: blue
workers:
  - <<: [*a, *b]
    name: w0
    replicas: 1
  - <<: *b
    name: w1
    optional:
  - <<: [*a, *b]
    name: w2
    note: 'single line'
"""


def test_streaming_sequence_matches_full_load_semantics():
    expected = yaml.safe_load(MERGED_SOURCE)['workers']
    actual = list(yaml.safe_load_sequence(MERGED_SOURCE, key='workers'))

    assert actual == expected
    assert actual[0]['note'] == 'first line\nsecond line\n'
    assert actual[1]['optional'] is None


def test_streaming_sequence_accepts_arbitrary_chunks():
    class ChunkedStream:
        def __init__(self, data, sizes):
            self.data = data
            self.sizes = iter(sizes)
            self.position = 0
            self.consumed = 0

        def read(self, size=-1):
            if self.position >= len(self.data):
                return b''
            try:
                length = next(self.sizes)
            except StopIteration:
                length = 1
            if size is not None and size >= 0:
                length = min(length, size)
            chunk = self.data[self.position:self.position+length]
            self.position += len(chunk)
            self.consumed += len(chunk)
            return chunk

    data = MERGED_SOURCE.encode()
    sizes = [random.randint(1, 187) for _ in range(len(data) + 1)]
    stream = ChunkedStream(data, sizes)
    loader = yaml.SafeLoader
    actual = []
    for item in yaml.load_sequence(stream, Loader=loader, key='workers'):
        if not actual:
            assert stream.consumed < 1024
        actual.append(item)

    assert actual == yaml.safe_load(MERGED_SOURCE)['workers']


def test_streaming_sequence_memory_and_order_for_16000_records():
    lines = [
        'defaults_a: &a {region: east, replicas: 2, optional: null}',
        'defaults_b: &b {region: west, replicas: 4, color: blue}',
        'workers:',
    ]
    for index in range(16000):
        lines.append('  - <<: [*a, *b]')
        lines.append('    id: %d' % index)
        lines.append('    replicas: %d' % (index % 5))
    data = ('\n'.join(lines) + '\n').encode()

    class ChunkedStream:
        def __init__(self, data):
            self.data = data
            self.position = 0
            self.consumed = 0
            self.random = random.Random(42)

        def read(self, size=-1):
            if self.position >= len(self.data):
                return b''
            length = self.random.randint(1, 187)
            if size is not None and size >= 0:
                length = min(length, size)
            chunk = self.data[self.position:self.position+length]
            self.position += len(chunk)
            self.consumed += len(chunk)
            return chunk

    stream = ChunkedStream(data)
    ids = []
    first_read = None
    tracemalloc.start()
    try:
        for item in yaml.safe_load_sequence(stream, key='workers'):
            if first_read is None:
                first_read = stream.consumed
            ids.append(item['id'])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert first_read is not None and first_read < 1024
    assert ids == list(range(16000))
    assert peak < 6 * 1024 * 1024


def test_abandoning_stream_after_half_closes_quickly():
    data = 'workers:\n' + ''.join(
        '  - id: %d\n    value: payload-%d\n' % (index, index)
        for index in range(20000)
    )
    items = yaml.safe_load_sequence(data, key='workers')
    for _ in range(10000):
        next(items)
    items.close()


@pytest.mark.parametrize('Loader', [
    yaml.SafeLoader,
    pytest.param(getattr(yaml, 'CSafeLoader', yaml.SafeLoader),
                 marks=pytest.mark.skipif(
        not hasattr(yaml, 'CSafeLoader'),
        reason='libyaml extension is not built')),
])
def test_streaming_sequence_loader_selection(Loader):
    actual = list(yaml.load_sequence(MERGED_SOURCE, Loader=Loader,
                                     key='workers'))
    assert actual == yaml.safe_load(MERGED_SOURCE)['workers']
