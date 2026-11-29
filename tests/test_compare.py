from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from dissect.eventlog.compare import (
    EventIdentity,
    EventSetComparison,
    EventView,
    SourceValue,
    compare_event_sets,
    compare_events,
)
from dissect.eventlog.evt import Evt
from dissect.eventlog.evtx import Evtx
from dissect.eventlog.utils import KeyValueCollection, ValueOrigin

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


TIME = datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc)


def make_identity(record_id: int = 7, event_id: int = 1) -> EventIdentity:
    return EventIdentity(
        provider="TestApp",
        channel="Application",
        event_id=event_id,
        record_id=record_id,
        time_created=TIME,
        computer="HOST",
    )


def make_view(identity: EventIdentity, value: SourceValue) -> EventView:
    return EventView(identity=identity, values={"Data[0]": value})


def make_record(origin: ValueOrigin, message: str) -> KeyValueCollection:
    record = KeyValueCollection()
    record.origin = origin
    record.add("Provider_Name", "TestApp", ValueOrigin.EVENT_FIELD)
    record.add("Channel", "Application", ValueOrigin.EVENT_FIELD)
    record.add("EventID", 1, ValueOrigin.EVENT_FIELD)
    record.add("EventRecordID", 7, ValueOrigin.EVENT_FIELD)
    record.add("TimeCreated_SystemTime", TIME, ValueOrigin.EVENT_FIELD)
    record.add("Computer", "HOST", ValueOrigin.EVENT_FIELD)
    record.add("Data", message, origin)
    return record


def test_align_events_on_verifiable_identity() -> None:
    first = make_view(make_identity(1), SourceValue(event_field="first"))
    second = make_view(make_identity(2), SourceValue(event_field="second"))
    other_first = make_view(make_identity(1), SourceValue(event_field="first"))
    other_second = make_view(make_identity(2), SourceValue(event_field="second"))

    result = compare_event_sets([first, second], [other_second, other_first])

    assert len(result.matches) == 2
    assert result.duplicates == result.matches
    assert not result.left_only
    assert not result.right_only


def test_unverifiable_identity_is_not_aligned_by_text() -> None:
    left = make_view(EventIdentity(), SourceValue(event_field="same text"))
    right = make_view(EventIdentity(), SourceValue(event_field="same text"))

    result = compare_event_sets([left], [right])

    assert len(result.left_only) == 1
    assert len(result.right_only) == 1
    assert not result.matches


def test_multiline_display_change_requires_all_three_origins() -> None:
    identity = make_identity()
    left = make_view(
        identity,
        SourceValue(template="first line\r\nsecond line", event_field="first line\r\nsecond line"),
    )
    right = make_view(identity, SourceValue(exporter="first line\nsecond line"))

    comparison = compare_events(left, right)
    field = comparison.fields[0]

    assert field.display_same
    assert not field.source_same
    assert field.display_only
    assert field.supports_display_change
    assert field.template == ("first line\r\nsecond line", None)
    assert field.field == ("first line\r\nsecond line", None)
    assert field.exporter == (None, "first line\nsecond line")
    assert not comparison.is_duplicate


def test_display_change_is_not_claimed_without_all_origins() -> None:
    identity = make_identity()
    left = make_view(identity, SourceValue(event_field="first line\r\nsecond line"))
    right = make_view(identity, SourceValue(event_field="first line\nsecond line"))

    field = compare_events(left, right).fields[0]

    assert field.display_same
    assert not field.display_only
    assert field.kind == "source"


def test_visually_equal_source_difference_remains_searchable() -> None:
    identity = make_identity()
    left = make_view(
        identity,
        SourceValue(template="first line\r\nsecond line", event_field="first line\r\nsecond line"),
    )
    right = make_view(
        identity,
        SourceValue(
            template="first line\nsecond line",
            event_field="first line\nsecond line",
            exporter="first line\nsecond line",
        ),
    )

    result = EventSetComparison((compare_events(left, right),))
    hits = result.find("second line")

    assert len(hits) == 1
    assert hits[0].field == ("first line\r\nsecond line", "first line\nsecond line")
    assert "\\r\\n" in repr(hits[0].left.field)
    assert not result.matches[0].is_duplicate


def test_multiline_record_difference_survives_record_conversion() -> None:
    left = EventView.from_record(
        make_record(ValueOrigin.EVENT_FIELD, "first line\r\nsecond line"), include_template=True
    )
    right = EventView.from_record(make_record(ValueOrigin.EXPORTER, "first line\nsecond line"))

    comparison = compare_events(left, right)
    field = comparison.fields[0]

    assert field.display_same
    assert not field.source_same
    assert field.display_only
    assert field.template[0] == "first line\r\nsecond line"
    assert field.exporter[1] == "first line\nsecond line"
    assert not comparison.is_duplicate


def test_evtx_entry_can_return_comparison(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLogX.evtx")
    with path.open("rb") as left_file, path.open("rb") as right_file:
        result = Evtx(left_file).compare(Evtx(right_file))

    assert len(result.matches) == 5
    assert len(result.duplicates) == 5
    assert result.matches[0].fields


def test_evt_entry_can_return_comparison(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    with path.open("rb") as left_file, path.open("rb") as right_file:
        result = Evt(left_file).compare(Evt(right_file))

    assert len(result.matches) == 5
    assert len(result.duplicates) == 5
    assert result.matches[0].fields
