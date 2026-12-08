from xml.parsers import expat

import pytest

import xmltodict
from xmltodict import (
    PAUSE,
    ParseCheckpoint,
    ParsingInterrupted,
    StreamPaused,
    parse,
    parse_stream,
)


def _callback_items(xml, depth, **kwargs):
    items = []

    def callback(path, item):
        items.append((list(path), item))
        return True

    parse(xml, item_depth=depth, item_callback=callback, **kwargs)
    return items


@pytest.mark.parametrize('chunk_size', [1, 2, 3, 7, 64, 1024])
@pytest.mark.parametrize('xml', [
    '<r><i>1</i><i>2</i><i>3</i></r>',
    '<r id="x"><i a="1">left<c/>tail</i><i>plain</i></r>',
    '<r><i><s><d>v</d></s>mixed</i><i> </i></r>',
])
def test_stream_matches_complete_read(xml, chunk_size):
    expected = _callback_items(xml, 2)
    stream = parse_stream(xml, item_depth=2, chunk_size=chunk_size)
    records = list(stream.records())
    assert [(record.path, record.item) for record in records] == expected
    assert stream.finished
    assert stream.bytes_read == len(xml.encode('utf-8'))


@pytest.mark.parametrize('chunk_size', [1, 3, 8, 512])
def test_stream_handles_arbitrary_input_boundaries(chunk_size):
    xml = ('<r>' + ''.join(f'<i id="{i}">value{i}</i>' for i in range(40))
           + '</r>')
    expected = parse(xml)['r']['i']
    stream = parse_stream(xml.encode('utf-8'), item_depth=2,
                          chunk_size=chunk_size)
    assert [record.item for record in stream.records()] == expected


def test_first_callback_can_pause_without_redelivery():
    xml = '<r><i>1</i><i>2</i><i>3</i></r>'
    seen = []

    def callback(path, item):
        seen.append(item)
        return PAUSE if item == '1' else True

    stream = parse_stream(xml, item_depth=2, item_callback=callback)
    first = stream.next_record()
    assert first.item == '1'
    assert stream.paused
    assert stream.pending == (first,)
    assert stream.confirmed_page == ()
    with pytest.raises(StreamPaused):
        stream.next_record()

    assert stream.confirm(first).index == 0
    stream.resume()
    assert [record.item for record in stream.records()] == ['2', '3']
    assert seen == ['1', '2', '3']
    assert [ref.index for ref in stream.confirmed_page] == [0, 1, 2]


def test_confirmation_is_idempotent_and_pending_is_excluded():
    xml = '<r><i>1</i><i>2</i></r>'
    stream = parse_stream(xml, item_depth=2)
    first = stream.next_record()
    second = stream.next_record()
    ref = stream.confirm(first)
    assert stream.confirm(first) == ref
    assert stream.confirm(0) == ref
    assert [item.index for item in stream.pending] == [1]
    assert [item.index for item in stream.confirmed_page] == [0]
    assert second.status == 'pending'
    stream.confirm(second)
    assert [item.index for item in stream.confirmed_page] == [0, 1]


@pytest.mark.parametrize('include_confirm', [True, False])
def test_checkpoint_resume_each_record(include_confirm):
    xml = ('<?xml version="1.0"?><r xmlns="u">'
           '<g><i a="1">x</i><i>2</i></g>'
           '<g><i><c>3</c>tail</i></g></r>')
    ref = parse_stream(xml.encode(), item_depth=3, chunk_size=5,
                       process_namespaces=True)
    expected = [(record.path, record.item) for record in ref.records()]

    stream = parse_stream(xml.encode(), item_depth=3, chunk_size=5,
                          process_namespaces=True)
    got = []
    total_read = 0
    while True:
        before = stream.bytes_read
        record = stream.next_record()
        total_read += stream.bytes_read - before
        if record is None:
            break
        got.append((record.path, record.item))
        if include_confirm:
            stream.confirm(record)
        checkpoint = stream.checkpoint()
        payload = ParseCheckpoint.from_bytes(checkpoint.to_bytes())
        stream.close()
        stream = parse_stream(xml.encode(), item_depth=3, chunk_size=5,
                              process_namespaces=True,
                              checkpoint=payload)
    assert got == expected
    assert total_read == len(xml.encode())


def test_checkpoint_restores_pending_without_duplicate_delivery():
    xml = '<r><i>1</i><i>2</i><i>3</i></r>'
    stream = parse_stream(xml, item_depth=2, chunk_size=3)
    stream.confirm(stream.next_record())
    pending = stream.next_record()
    assert pending.status == 'pending'

    checkpoint = ParseCheckpoint.from_bytes(stream.checkpoint().to_bytes())
    resumed = parse_stream(xml, item_depth=2, chunk_size=3,
                           checkpoint=checkpoint)
    assert [record.index for record in resumed.pending] == [1]
    assert resumed.pending[0].item == '2'
    assert [ref.index for ref in resumed.confirmed_page] == [0]
    assert resumed.next_record().index == 2
    assert [ref.index for ref in resumed.confirmed_page] == [0]
    resumed.confirm(1)
    assert [ref.index for ref in resumed.confirmed_page] == [0, 1]


def test_cancel_reports_pending_and_undelivered_range():
    xml = '<r>' + ''.join(f'<i>{i}</i>' for i in range(10)) + '</r>'
    stream = parse_stream(xml, item_depth=2, chunk_size=8)
    for _ in range(5):
        stream.confirm(stream.next_record())
    report = stream.cancel()
    assert [ref.index for ref in report.confirmed] == [0, 1, 2, 3, 4]
    assert report.pending == ()
    assert report.undelivered_range == range(5, 10)
    assert report.undelivered_count == 5
    assert report.error is None


def test_cancel_keeps_pending_record_and_no_error():
    xml = '<r><i>1</i><i>2</i><i>3</i></r>'
    stream = parse_stream(xml, item_depth=2)
    stream.confirm(stream.next_record())
    pending = stream.next_record()
    report = stream.cancel()
    assert [ref.index for ref in report.confirmed] == [0]
    assert [record.index for record in report.pending] == [1]
    assert report.undelivered_range == range(2, 3)
    assert report.undelivered_count == 2


def test_error_preserves_confirmed_references():
    xml = '<r><i>1</i><i>2</i><i>3</i>'
    stream = parse_stream(xml, item_depth=2, chunk_size=4)
    for _ in range(3):
        stream.confirm(stream.next_record())
    before = stream.confirmed_page
    with pytest.raises(expat.ExpatError):
        stream.next_record()
    assert stream.confirmed_page == before


def test_callback_false_pauses_for_confirmation():
    stream = parse_stream('<r><i>1</i><i>2</i></r>', item_depth=2,
                          item_callback=lambda path, item: False)
    first = stream.next_record()
    assert first.item == '1'
    assert stream.paused
    assert stream.confirmed_page == ()
    stream.confirm(first)
    stream.resume()
    assert stream.next_record().item == '2'
    assert [ref.index for ref in stream.confirmed_page] == [0]


def test_16_mib_pause_every_13_records():
    """Read amplification and pause-state budget from the acceptance spec."""

    target = 16 * 1024 * 1024
    value = 'x' * 960
    parts = ['<r>']
    index = 0
    size = len(parts[0])
    while size < target - 2048:
        item = f'<i id="{index}">{value}</i>'
        parts.append(item)
        size += len(item)
        index += 1
    parts.append('</r>')
    xml = ''.join(parts).encode('utf-8')
    assert len(xml) > 15 * 1024 * 1024

    stream = parse_stream(xml, item_depth=2, chunk_size=64 * 1024)
    count = 0
    max_state = 0
    while True:
        record = stream.next_record()
        if record is None:
            break
        stream.confirm(record)
        count += 1
        if count % 13 == 0:
            checkpoint = stream.pause()
            max_state = max(max_state, checkpoint.state_size)
            stream.resume()
    assert count > 13
    assert stream.bytes_read <= len(xml) * 1.25
    assert max_state < 2 * 1024 * 1024
