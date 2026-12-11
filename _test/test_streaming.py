import gc
import tracemalloc
from io import StringIO

import pytest

import ruyaml


SAMPLE = '''# head comment
- name: first # first eol
  text: |
    你好
    world
  quoted: "  padded  "
  folded: >-
    folded
    text
# between items
- name: second
  base: &base {k: v, n: [1, 2]}
  again: *base
- name: third
  ref: *base
'''


def _plain(items):
    return [dict(item) for item in items]


def _byte_chunks(data, width):
    raw = data.encode('utf-8')
    return [raw[pos : pos + width] for pos in range(0, len(raw), width)]


@pytest.mark.parametrize(
    'chunks',
    [
        _byte_chunks(SAMPLE, 1),
        _byte_chunks(SAMPLE, 7),
        SAMPLE.splitlines(True),
        [SAMPLE[0], SAMPLE[1:13], SAMPLE[13:42], SAMPLE[42:]],
        [char for char in SAMPLE],
    ],
)
def test_chunking_does_not_change_items(chunks):
    items = ruyaml.load_items(chunks)
    assert len(items) == 3
    assert items[0]['name'] == 'first'
    assert items[0]['text'] == '你好\nworld\n'
    assert items[0]['quoted'] == '  padded  '
    assert items[0]['folded'] == 'folded text'
    assert items[1]['base'] is items[1]['again']
    assert items[2]['ref'] is items[1]['base']


def test_streaming_roundtrip_matches_full_document():
    yaml = ruyaml.YAML(typ='rt')
    yaml.preserve_quotes = True
    document = yaml.load(StringIO(SAMPLE))
    expected = StringIO()
    yaml.dump(document, expected)

    actual = StringIO()
    reader = ruyaml.ItemStreamReader(SAMPLE)
    writer = ruyaml.ItemStreamWriter(actual, metadata=reader.metadata)
    for item in reader:
        writer.write(item)
    writer.close()

    expected_document = yaml.load(StringIO(expected.getvalue()))
    actual_document = yaml.load(StringIO(actual.getvalue()))
    assert _plain(actual_document) == _plain(expected_document)
    assert '# head comment' in actual.getvalue()
    assert '# between items' in actual.getvalue()
    assert '"  padded  "' in actual.getvalue()
    assert '&base' in actual.getvalue()
    assert '*base' in actual.getvalue()


def test_anchor_defined_in_one_item_survives_to_a_later_item():
    source = '- c: &m {x: [1, 2]}\n- d: *m\n- e: &q [3, 4]\n- f: *q\n'
    output = StringIO()
    ruyaml.stream_items(StringIO(source), output)
    text = output.getvalue()
    assert '&m' in text and '*m' in text
    assert '&q' in text and '*q' in text
    items = ruyaml.load_items(StringIO(text))
    assert len(items) == 4
    assert items[0]['c'] is items[1]['d']
    assert items[2]['e'] is items[3]['f']


def test_edit_first_item_preserves_later_items_and_comments():
    def transform(item):
        if item['name'] == 'first':
            item['quoted'] = '新值'

    output = StringIO()
    count = ruyaml.stream_items(StringIO(SAMPLE), output, transform=transform)
    assert count == 3
    text = output.getvalue()
    assert '"新值"' in text
    assert '# first eol' in text
    assert '# between items' in text
    assert 'text: |' in text
    assert '&base' in text and '*base' in text

    items = ruyaml.load_items(StringIO(text))
    assert items[0]['quoted'] == '新值'
    assert items[0]['text'] == '你好\nworld\n'
    assert items[2]['ref'] is items[1]['base']


def test_truncated_tail_keeps_completed_items():
    truncated = SAMPLE[: SAMPLE.index('- name: third') + len('- name: third\n  ref: "')]
    items = ruyaml.load_items(truncated)
    assert [item['name'] for item in items] == ['first', 'second']


def test_mapping_sequence_can_be_selected_by_key_or_path():
    source = 'meta: 1\nsamples:\n- id: 1\n- id: 2\n'
    assert [item['id'] for item in ruyaml.load_items(source, key='samples')] == [1, 2]

    nested = 'outer:\n  samples:\n  - id: 3\n  - id: 4\n'
    items = ruyaml.load_items(nested, path=('outer', 'samples'))
    assert [item['id'] for item in items] == [3, 4]


def test_streaming_memory_stays_bounded_for_many_short_items():
    count = 1300
    parts = [
        '- id: {0}\n  text: "sample {0} 中文" # c{0}\n'.format(index)
        for index in range(count)
    ]

    class CountingSink:
        def __init__(self):
            self.size = 0

        def write(self, data):
            self.size += len(data)

        def flush(self):
            pass

    sink = CountingSink()
    gc.collect()
    tracemalloc.start()
    tracemalloc.reset_peak()
    written = ruyaml.stream_items(iter(parts), sink)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert written == count
    assert sink.size > 0
    assert peak <= int(1.5 * 1024 * 1024)
