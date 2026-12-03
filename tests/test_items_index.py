"""Tests for preserving original array positions in items results."""

import io

import pytest

import ijson


def _drop_array_element(events, index):
    """Drops the events of a top-level array element, subtree included."""
    skipping = False
    depth = 0
    for prefix, event, value, indexes in events:
        if not skipping and event == 'start_map' and indexes == index:
            skipping = True
            depth = 1
            continue
        if skipping:
            if event in ('start_map', 'start_array'):
                depth += 1
            elif event in ('end_map', 'end_array'):
                depth -= 1
                if depth == 0:
                    skipping = False
            continue
        yield prefix, event, value, indexes


def test_two_batches_of_equal_records_keep_both_orders():
    one_batch = b'[{"v": "same"}, {"v": "same"}]'
    source = one_batch + one_batch
    result = list(ijson.items(
        source, 'item', multiple_values=True, with_index=True
    ))

    record = {'v': 'same'}
    assert result == [
        (0, record), (1, record),
        (0, record), (1, record),
    ]


def test_parse_with_index_exposes_source_positions():
    events = list(ijson.parse(io.BytesIO(b'[10, 20]'), with_index=True))
    assert events == [
        ('', 'start_array', None, ()),
        ('item', 'number', 10, (0,)),
        ('item', 'number', 20, (1,)),
        ('', 'end_array', None, ()),
    ]


def test_nested_arrays_keep_the_full_source_path():
    source = (
        b'{"batches": ['
        b'{"records": [{"v": "same"}, {"v": "same"}]}, '
        b'{"records": [{"v": "same"}, {"v": "same"}]}'
        b']}'
    )
    result = list(ijson.items(
        source, 'batches.item.records.item', with_index=True
    ))

    record = {'v': 'same'}
    assert result == [
        ((0, 0), record), ((0, 1), record),
        ((1, 0), record), ((1, 1), record),
    ]


def test_skipped_subtree_does_not_renumber_following_siblings():
    source = b'[{"v": "same"}, {"v": "same"}, {"v": "same"}]'
    events = ijson.parse(io.BytesIO(source), with_index=True)
    filtered = _drop_array_element(events, 1)

    result = list(ijson.items(filtered, 'item', with_index=True))
    record = {'v': 'same'}
    assert result == [(0, record), (2, record)]


def test_non_selected_sibling_subtrees_do_not_renumber_siblings():
    source = (
        b'[{"v": "same"}, '
        b'{"hidden": {"deep": [1, 2, 3]}}, '
        b'{"v": "same"}]'
    )
    result = list(ijson.items(source, 'item.v', with_index=True))
    assert result == [(0, 'same'), (2, 'same')]


def test_index_option_aliases():
    source = b'[{"v": "same"}, {"v": "same"}]'
    expected = [(0, {'v': 'same'}), (1, {'v': 'same'})]
    for option in ('with_index', 'include_index', 'indices', 'item_index'):
        assert list(ijson.items(source, 'item', **{option: True})) == expected


def test_indexed_events_require_opt_in_when_consuming():
    events = ijson.parse(io.BytesIO(b'[0]'), with_index=True)
    with pytest.raises(ValueError):
        list(ijson.items(events, 'item'))
