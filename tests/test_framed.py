import io
import json

import pytest

import ijson
from ijson.framed import (
    DamagedFrame,
    FrameSpan,
    RecordedEvent,
    TrustedRecord,
    collect_review,
    merge_damaged_ranges,
    review_events,
    review_frames,
    trusted_records,
)


FIRST = b'{"id":1,"msg":"first"}\n'
PARTIAL = b'{"id":2,"msg":"second","items":[1,2\n'
THIRD = b'{"id":3,"msg":"third"}\n'
FOURTH = b'{"id":4,"msg":"fourth"}\n'
SCENARIO = FIRST + PARTIAL + THIRD + FOURTH


def _chunk_iter(data, size):
    for offset in range(0, len(data), size):
        yield data[offset:offset + size]


def _irregular_chunks(data):
    pattern = (1, 2, 7, 3, 11, 5, 13, 4)
    offset = 0
    index = 0
    while offset < len(data):
        size = pattern[index % len(pattern)]
        yield data[offset:offset + size]
        offset += size
        index += 1


def _sources(data, size):
    yield io.BytesIO(data)
    yield _chunk_iter(data, size)
    yield _irregular_chunks(data)
    yield ijson.from_iter(_chunk_iter(data, size))


def _canonical(results):
    canonical = []
    for item in results:
        if isinstance(item, TrustedRecord):
            canonical.append(('trusted', item.frame, item.sequence,
                              item.identity.frame_index, item.content_id,
                              item.value, tuple(item.events)))
        else:
            canonical.append(('damaged', item.frame, item.reason,
                              item.last_prefix, item.last_event,
                              item.error_type, item.error_position,
                              item.next_record_sequence))
    return canonical


def _canonical_events(results):
    canonical = []
    for item in results:
        if isinstance(item, RecordedEvent):
            canonical.append(('event', item.frame, item.prefix, item.event,
                              item.value, item.identity.sequence,
                              item.identity.content_id, item.event_index))
        else:
            canonical.append(('damaged', item.frame, item.reason,
                              item.expected_prefix))
    return canonical


def test_trusted_records_and_damage_span_are_exact():
    results = list(review_frames(SCENARIO, buf_size=1))
    assert [type(item).__name__ for item in results] == [
        'TrustedRecord', 'DamagedFrame', 'TrustedRecord', 'TrustedRecord'
    ]
    first, damaged, third, fourth = results

    assert first.frame == FrameSpan(0, 0, len(FIRST), len(FIRST) - 1, True)
    assert damaged.frame == FrameSpan(
        1, len(FIRST), len(FIRST) + len(PARTIAL),
        len(FIRST) + len(PARTIAL) - 1, True,
    )
    assert third.frame.start == damaged.frame.end
    assert fourth.frame.end == len(SCENARIO)

    assert first.identity.sequence == 0
    assert first.identity.frame_index == 0
    assert first.identity.content_id == 1
    assert first.value == {'id': 1, 'msg': 'first'}
    assert damaged.accepted is False
    assert damaged.reason == 'incomplete'
    assert damaged.half_event is not None
    assert damaged.expected_prefix == 'items.item'


def test_bad_frame_does_not_leak_into_next_record():
    results = list(review_frames(SCENARIO, buf_size=1))
    damaged = results[1]
    following = results[2]

    assert not hasattr(damaged, 'value')
    assert not hasattr(damaged, 'events')
    assert not hasattr(following, 'half_event')
    assert following.identity.sequence == damaged.next_record_sequence
    assert following.content_id == 3
    assert following.events[0] == ('', 'start_map', None)
    assert all('items' not in prefix for prefix, _, _ in following.events)
    assert following.value == {'id': 3, 'msg': 'third'}
    assert json.loads(json.dumps(following.value)) == following.value


@pytest.mark.parametrize('size', [1, 7, 64, 4096])
def test_chunking_does_not_change_records_or_damage(size):
    reference = _canonical(review_frames(SCENARIO, buf_size=size))
    for source in _sources(SCENARIO, size):
        results = _canonical(review_frames(source, buf_size=size))
        assert results == reference
    review = collect_review(SCENARIO, buf_size=size)
    assert review.damaged_ranges == ((len(FIRST), len(FIRST) + len(PARTIAL)),)


def test_event_view_carries_frame_prefix_and_identity_separately():
    events = list(review_events(SCENARIO, buf_size=1))
    recorded = [event for event in events if isinstance(event, RecordedEvent)]
    damaged = [event for event in events if isinstance(event, DamagedFrame)]
    assert len(damaged) == 1

    first_events = [event for event in recorded if event.frame.index == 0]
    assert first_events[0].prefix == ''
    assert first_events[0].event == 'start_map'
    assert first_events[0].identity.content_id == 1
    assert any(event.prefix == 'msg' and event.value == 'first'
               for event in first_events)

    third_events = [event for event in recorded if event.frame.index == 2]
    assert third_events[0].identity.sequence == 1
    assert third_events[0].identity.content_id == 3
    assert third_events[0].frame.start == len(FIRST) + len(PARTIAL)
    assert all(event.prefix not in ('items', 'items.item')
               for event in third_events)


@pytest.mark.parametrize('size', [1, 7, 64, 4096])
def test_event_view_is_chunking_invariant_and_can_hide_gaps(size):
    reference = _canonical_events(review_events(SCENARIO, buf_size=size))
    for source in _sources(SCENARIO, size):
        assert _canonical_events(review_events(source, buf_size=size)) == reference
    without_damage = list(review_events(
        SCENARIO, buf_size=size, include_damage=False
    ))
    assert all(isinstance(item, RecordedEvent) for item in without_damage)
    assert len(without_damage) == len(reference) - 1


def test_valid_suffix_on_a_damaged_line_is_not_promoted():
    data = (
        FIRST +
        b'{"id":2,"msg":"second","items":[1,2 {"id":3}\n' +
        b'{"id":4}\n'
    )
    results = list(review_frames(data, buf_size=1))
    trusted = [item for item in results if item.accepted]
    assert [item.content_id for item in trusted] == [1, 4]
    assert results[1].reason == 'unexpected_token'
    assert results[1].frame.start == len(FIRST)
    assert results[1].frame.end == len(FIRST) + len(
        b'{"id":2,"msg":"second","items":[1,2 {"id":3}\n'
    )


def test_trailing_value_on_same_line_is_one_damaged_frame():
    data = b'{"id":1}{"id":2}\n{"id":3}\n'
    results = list(review_frames(data, buf_size=1))
    assert results[0].reason == 'trailing_data'
    assert results[0].frame.end == len(b'{"id":1}{"id":2}\n')
    assert [item.content_id for item in results if item.accepted] == [3]


def test_unterminated_string_is_quarantined_at_the_newline():
    data = b'{"id":1,"s":"abc\n{"id":2,"s":"def"}\n'
    results = list(review_frames(data, buf_size=1))
    assert results[0].reason == 'unterminated_string'
    assert results[0].expected_prefix == 's'
    assert results[0].half_event.prefix == 's'
    assert results[0].frame.end == len(b'{"id":1,"s":"abc\n')
    assert results[1].value == {'id': 2, 's': 'def'}
    assert results[1].value['s'] != 'abcdef'


def test_invalid_utf8_frame_is_isolated():
    data = b'{"id":1,"s":"\xff"}\n{"id":2}\n'
    results = list(review_frames(data, buf_size=1))
    assert results[0].reason == 'invalid_utf8'
    assert results[1].value == {'id': 2}


def test_half_token_marker_exists_even_before_the_first_event():
    data = b'n\n{"id":1}\n'
    results = list(review_frames(data, buf_size=1))
    assert results[0].reason == 'incomplete'
    assert results[0].half_event is not None
    assert results[0].half_event.event is None
    assert results[0].half_event.prefix == ''
    assert results[1].value == {'id': 1}


def test_blank_line_is_reported_without_creating_a_record():
    data = b'{"id":1}\n\n{"id":2}\n'
    results = list(review_frames(data, buf_size=1))
    assert results[1].reason == 'empty_frame'
    assert results[1].frame == FrameSpan(1, 9, 10, 9, True)
    assert [item.content_id for item in results if item.accepted] == [1, 2]


def test_crlf_boundaries_keep_byte_spans_stable():
    data = b'{"id":1}\r\n{"id":2}\r\n'
    results = list(review_frames(data, buf_size=1))
    assert [item.value for item in results] == [{'id': 1}, {'id': 2}]
    assert results[0].frame.end == len(b'{"id":1}\r\n')
    assert results[1].frame.start == results[0].frame.end
    assert results[1].frame.end == len(data)


def test_utf8_split_at_every_byte_still_has_exact_offsets():
    line = '{"id":7,"msg":"存档"}\n'.encode('utf-8')
    results = list(review_frames(line, buf_size=1))
    assert len(results) == 1
    record = results[0]
    assert record.value == {'id': 7, 'msg': '存档'}
    assert record.frame == FrameSpan(0, 0, len(line), len(line) - 1, True)


def test_resume_from_verified_positions_preserves_following_identity():
    full = list(review_frames(SCENARIO, buf_size=1))
    assert full
    for position, checkpoint in enumerate(full):
        suffix = list(review_frames(SCENARIO, resume_from=checkpoint, buf_size=1))
        assert _canonical(suffix) == _canonical(full[position + 1:])

    # A raw offset can also resume, provided the caller supplies the counters.
    suffix = list(review_frames(
        SCENARIO, resume_from=full[1].resume_at,
        start_frame_index=full[2].frame.index,
        start_sequence=full[2].identity.sequence,
        buf_size=1,
    ))
    assert _canonical(suffix) == _canonical(full[2:])

    for source in (
        _chunk_iter(SCENARIO, 3),
        ijson.from_iter(_chunk_iter(SCENARIO, 3)),
    ):
        suffix = list(review_frames(
            source, resume_from=full[1], buf_size=3
        ))
        assert _canonical(suffix) == _canonical(full[2:])


def test_resume_only_yields_records_after_the_checkpoint():
    full = list(review_frames(SCENARIO, buf_size=1))
    suffix = list(trusted_records(SCENARIO, resume_from=full[1], buf_size=1))
    assert [item.content_id for item in suffix] == [3, 4]


class _CountingReader:
    def __init__(self, data):
        self.data = data
        self.position = 0
        self.requests = []

    def read(self, size):
        self.requests.append(size)
        chunk = self.data[self.position:self.position + size]
        self.position += len(chunk)
        return chunk


def test_review_is_lazy_and_reads_bounded_chunks():
    data = b''.join(b'{"id":%d}\n' % index for index in range(500))
    reader = _CountingReader(data)
    results = review_frames(reader, buf_size=16)
    first = next(results)
    assert isinstance(first, TrustedRecord)
    assert reader.requests == [16]
    remaining = list(results)
    assert len(remaining) == 499
    assert max(reader.requests) == 16
    assert sum(reader.requests) >= len(data)


def test_identity_field_can_be_nested_or_omitted():
    data = b'{"meta":{"id":"nested"},"id":2}\n'
    record = next(review_frames(data, identity_field='meta.id'))
    assert record.content_id == 'nested'
    record = next(review_frames(data, identity_field=None))
    assert record.content_id is None
    assert record.record_id == record.sequence


def test_scalars_and_empty_input_are_supported():
    data = b'1\n"two"\n[3]\n'
    results = list(review_frames(data, buf_size=1))
    assert [item.value for item in results] == [1, 'two', [3]]
    assert list(review_frames(b'')) == []


def test_final_value_without_a_newline_is_still_a_complete_frame():
    data = b'{"id":1}\n{"id":2}'
    results = list(review_frames(data, buf_size=1))
    assert results[0].value == {'id': 1}
    assert results[1].value == {'id': 2}
    assert results[1].frame.terminated is False
    assert results[1].frame == FrameSpan(1, 9, len(data), len(data), False)


def test_retained_raw_and_checksum_are_payload_only():
    import hashlib
    record = next(review_frames(
        b'{"id":1}\n', buf_size=1, retain_raw=True, checksum=True
    ))
    assert record.raw == b'{"id":1}'
    assert record.checksum == hashlib.sha256(b'{"id":1}').hexdigest()


def test_collected_review_and_range_merging():
    review = collect_review(SCENARIO, buf_size=1)
    assert len(review) == 4
    assert len(review.trusted) == 3
    assert len(review.damaged) == 1
    assert review.damaged_ranges == ((len(FIRST), len(FIRST) + len(PARTIAL)),)
    assert merge_damaged_ranges([
        FrameSpan(1, 0, 5, 4, True), FrameSpan(2, 5, 9, 8, True)
    ]) == ((0, 9),)


def test_public_module_and_top_level_aliases():
    import ijson.recovery as recovery
    import ijson.frames as frames
    assert recovery.review_frames is review_frames
    assert frames.review_frames is review_frames
    assert ijson.review_frames is review_frames
    assert ijson.recover_frames is review_frames
    assert ijson.audit_frames is review_frames
    assert ijson.trusted_records is trusted_records
    assert ijson.DamagedFrame is DamagedFrame
    assert ijson.TrustedRecord is TrustedRecord
    assert ijson.FrameSpan is FrameSpan
