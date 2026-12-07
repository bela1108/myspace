"""Tests for controlled (gated, boundary-based) event/object projection."""


import pytest

import ijson
from ijson import ControlledProjection, ProjectionBufferLimit
from ijson import projection as projection_mod


# Two records with the same prefix/shape but different trailing labels. The
# classification member intentionally comes *after* the sensitive body so a
# naive field-by-field stream would leak it before the label is seen.
PUBLIC_RECORD = b'{"id": 1, "body": "public-body", "classification": "public"}'
SECRET_RECORD = b'{"id": 2, "body": "secret-body", "classification": "restricted"}'
TWO_RECORDS = b"[" + PUBLIC_RECORD + b", " + SECRET_RECORD + b"]"
PUBLIC_OBJECT = {
    "id": 1,
    "body": "public-body",
    "classification": "public",
}


class LabelPolicy(ControlledProjection):
    """Publishes a record only once an explicit public label is observed."""

    max_buffer_events = None

    def verdict_for_key(self, prefix, key, value):
        if key == "classification":
            return value == "public"
        return None

    def classify(self, prefix, events):
        # No label reached by the boundary -> never default to public.
        return False


class NestedLabelPolicy(LabelPolicy):
    """Same rule, but the label lives in a nested object."""


NESTED_RECORDS = (
    b"["
    b'{"meta": {"classification": "public"}, "v": 1}, '
    b'{"meta": {"classification": "restricted"}, "v": 2}'
    b"]"
)


def test_items_publishes_only_labeled_public_record(adaptor):
    result = adaptor.items(TWO_RECORDS, "item", projection=LabelPolicy())
    assert result == [PUBLIC_OBJECT]


def test_parse_events_keep_source_prefix_and_hide_secret(adaptor):
    events = adaptor.parse(TWO_RECORDS, projection=LabelPolicy())
    # The document envelope (root array) is always preserved...
    assert events[0] == ("", "start_array", None)
    assert events[-1] == ("", "end_array", None)
    # ...every surviving event belongs to the public record and keeps its
    # original prefix (source location).
    body_events = [e for e in events[1:-1]]
    assert body_events[0] == ("item", "start_map", None)
    assert body_events[-1] == ("item", "end_map", None)
    for prefix, event, value in body_events:
        assert prefix == "item" or prefix.startswith("item.")
    serialized = repr(events)
    assert "secret-body" not in serialized
    assert "restricted" not in serialized
    assert "public-body" in serialized


def test_nested_label_controls_whole_record(adaptor):
    result = adaptor.items(NESTED_RECORDS, "item",
                           projection=NestedLabelPolicy())
    assert result == [{"meta": {"classification": "public"}, "v": 1}]


def test_nested_parse_events_preserve_inner_prefixes(adaptor):
    events = adaptor.parse(NESTED_RECORDS, projection=NestedLabelPolicy())
    prefixes = {prefix for prefix, _, _ in events}
    assert "item.meta" in prefixes
    assert "item.meta.classification" in prefixes
    assert "item.v" in prefixes
    assert repr(events).count("restricted") == 0


@pytest.mark.parametrize("cut", range(1, len(TWO_RECORDS) + 1, 7))
def test_truncated_never_completed_record_is_not_published(adaptor, cut):
    partial = TWO_RECORDS[:cut]
    try:
        items = adaptor.items(partial, "item", projection=LabelPolicy())
    except ijson.JSONError:
        items = []
    # The restricted record can never be emitted, whatever the cut point is.
    assert all(item.get("id") != 2 for item in items)
    assert all("secret-body" not in repr(item) for item in items)


def _chunked(data, size=3):
    """Feeds data through many small reads so boundaries land mid-stream."""
    return ijson.from_iter(data[i:i + size] for i in range(0, len(data), size))


def test_completed_public_record_emitted_before_later_truncation():
    # The first record is complete and public; the second is cut mid-body.
    # Data is delivered in tiny reads (the "multiple split points" scenario),
    # so the finished public record is published before the parser notices the
    # truncated tail.
    partial = b"[" + PUBLIC_RECORD + b', {"id": 2, "body": "secret-body"'
    reader = _chunked(partial)
    items = []
    with pytest.raises(ijson.JSONError):
        for item in ijson.items(reader, "item", projection=LabelPolicy()):
            items.append(item)
    assert items == [PUBLIC_OBJECT]


def test_chunked_reads_publish_consistently_at_many_split_points():
    # Two same-prefix records, re-read with every possible chunk size: only the
    # public record is ever emitted, regardless of where reads are split.
    for size in range(1, len(TWO_RECORDS) + 1):
        reader = _chunked(TWO_RECORDS, size)
        assert list(ijson.items(reader, "item",
                                projection=LabelPolicy())) == [PUBLIC_OBJECT]


def test_truncated_record_without_label_has_no_default_result(adaptor):
    # A single, never-closed record whose label is missing: nothing may be
    # published (no implicit "public" verdict).
    partial = b'[{"id": 9, "body": "dangling"'
    with pytest.raises(ijson.JSONError):
        adaptor.items(partial, "item", projection=LabelPolicy())
    with pytest.raises(ijson.JSONError):
        adaptor.parse(partial, projection=LabelPolicy())


def test_read_interruption_drops_buffered_value():
    # Drive the coroutine directly and close it mid-record (read interrupt).
    sink = ijson.utils.sendable_list()
    coro = ijson.parse_coro(sink, projection=LabelPolicy())
    for byte in b'[{"id": 9, "body": "dangling"':
        coro.send(bytes([byte]))
    # Closing an unfinished document surfaces the usual parser error; the
    # important guarantee is that nothing buffered afterwards ever leaked.
    with pytest.raises(ijson.IncompleteJSONError):
        coro.close()
    # Only the root array opening (document envelope) made it out; the record
    # body never reached a boundary and must remain unpublished.
    assert sink == [("", "start_array", None)]
    assert "dangling" not in repr(sink)


def test_buffer_limit_is_enforced(adaptor):
    class TinyBuffer(ControlledProjection):
        max_buffer_events = 3

        def classify(self, prefix, events):
            return True

    with pytest.raises(ProjectionBufferLimit):
        adaptor.items(b'[{"a": 1, "b": 2}]', "item",
                      projection=TinyBuffer())


def test_buffer_limit_disabled_with_none(adaptor):
    class Unlimited(ControlledProjection):
        max_buffer_events = None

        def classify(self, prefix, events):
            return True

    assert adaptor.items(b'[{"a": 1, "b": 2}]', "item",
                         projection=Unlimited()) == [{"a": 1, "b": 2}]


def test_callable_policy_is_supported(adaptor):
    def classify(prefix, events):
        # Publish records whose buffered events mention the public label.
        return any(event == "string" and value == "public"
                   for _, event, value in events)

    result = adaptor.items(TWO_RECORDS, "item", projection=classify)
    assert result == [PUBLIC_OBJECT]


def test_invalid_projection_type_rejected(adaptor):
    with pytest.raises(TypeError):
        adaptor.items(TWO_RECORDS, "item", projection=object())


def test_projection_is_optional_and_changes_nothing(adaptor):
    assert adaptor.items(TWO_RECORDS, "item") == adaptor.items(
        TWO_RECORDS, "item"
    )
    plain = adaptor.parse(TWO_RECORDS)
    gated = adaptor.parse(TWO_RECORDS,
                          projection=projection_mod._CallableProjection(
                              lambda prefix, events: True))
    assert plain == gated


def test_top_level_scalar_is_gated(adaptor):
    class AllowScalars(ControlledProjection):
        def classify(self, prefix, events):
            event = events[0][1]
            return event == "number"

    assert adaptor.items(b"42", "", projection=AllowScalars()) == [42]
    assert adaptor.items(b'"secret"', "",
                         projection=AllowScalars()) == []


def test_consistent_rules_across_array_and_nested_containers(adaptor):
    # An array of arrays: inner arrays are themselves gated values, ensuring
    # arrays and nested containers follow the same boundary publication rule.
    payload = b'[[{"classification": "public", "v": 1}], ' \
              b'[{"classification": "restricted", "v": 2}]]'

    class InnerPolicy(LabelPolicy):
        def classify(self, prefix, events):
            return any(value == "public" for _, _, value in events)

    events = adaptor.parse(payload, projection=InnerPolicy())
    serialized = repr(events)
    assert "restricted" not in serialized
    # The public inner record survives with its full nested prefix.
    assert "item.item.classification" in serialized


MULTI_VALUE_JSON = (
    b'{"id": 1, "classification": "public"}'
    b'{"id": 2, "classification": "restricted"}'
)


def test_multiple_top_level_values_are_each_gated(adaptor):
    if not adaptor.backend.capabilities.multiple_values:
        pytest.skip("backend does not support multiple_values")
    result = adaptor.items(
        MULTI_VALUE_JSON, "", multiple_values=True, projection=LabelPolicy()
    )
    assert result == [{"id": 1, "classification": "public"}]
    events = adaptor.parse(
        MULTI_VALUE_JSON, multiple_values=True, projection=LabelPolicy()
    )
    assert "restricted" not in repr(events)
    assert ("id", "number", 1) in events


def test_projection_rejected_on_entries_without_prefix_context(backend):
    with pytest.raises(ValueError):
        list(backend.basic_parse(b"1", projection=LabelPolicy()))
    with pytest.raises(ValueError):
        list(backend.kvitems(b'{"a": 1}', "", projection=LabelPolicy()))
