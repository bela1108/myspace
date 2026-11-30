from __future__ import annotations

import pytest

from etl_lineage.demo import build_demo_store
from etl_lineage.model import CaptureSpan, Event, GapDirection, TransferRef
from etl_lineage.store import LineageStore


@pytest.fixture
def demo_store() -> LineageStore:
    return build_demo_store()


def test_determined_path(demo_store: LineageStore) -> None:
    trace = demo_store.trace("e1")
    assert trace.determined
    assert trace.defects == []
    assert [segment.activity_id for segment in trace.segments] == ["act-login", "act-open"]
    assert all(hop.resolved for hop in trace.hops)
    for segment in trace.segments:
        assert all(hop.continuous for hop in segment.hops)


def test_pending_source_only_path(demo_store: LineageStore) -> None:
    trace = demo_store.trace("e5")
    assert not trace.determined
    assert trace.defects == ["pending source: activity act-stage"]
    assert [segment.activity_id for segment in trace.segments] == ["act-stage", "act-sync"]
    assert not trace.segments[0].present
    assert trace.segments[1].present
    assert trace.hops[0].pending is GapDirection.SOURCE


def test_missing_directions_are_separate(demo_store: LineageStore) -> None:
    demo_store.add_event(Event("e9", "act-report", 30, "2026-11-30T09:20:00Z", "manual", "生成报告"))
    demo_store.add_transfer(TransferRef("e9", "act-report", "act-archive", note="归档缺失"))
    pending_sources = demo_store.pending(GapDirection.SOURCE)
    pending_targets = demo_store.pending(GapDirection.TARGET)
    assert [ref.missing_activity_id for ref in pending_sources] == ["act-stage"]
    assert [ref.missing_activity_id for ref in pending_targets] == ["act-archive"]


def test_adjacent_events_are_not_connected(demo_store: LineageStore) -> None:
    # e4 (act-open) and e5 (act-sync) are adjacent in the retained buffer and
    # covered by a continuity proof, yet no edge may exist between them.
    trace = demo_store.trace("e5")
    assert "act-open" not in [segment.activity_id for segment in trace.segments]
    assert demo_store.outgoing_transfers("act-open") == []
    assert demo_store.incoming_transfers("act-sync")[0][1].source_activity_id == "act-stage"


def test_same_activity_events(demo_store: LineageStore) -> None:
    others = demo_store.same_activity_events("e1")
    assert [event.event_id for event in others] == ["e2"]


def test_continuity_requires_proof() -> None:
    events = [
        Event("a1", "act-a", 1, "2026-11-30T08:00:00Z", "manual", "第一步"),
        Event("a2", "act-a", 2, "2026-11-30T08:00:05Z", "manual", "第二步"),
    ]
    store = LineageStore.build(events=events, transfers=[], spans=[])
    trace = store.trace("a1")
    assert not trace.determined
    assert trace.defects == ["unproven capture continuity: activity act-a seq 1->2"]

    proven = LineageStore.build(events=events, transfers=[], spans=[CaptureSpan(1, 2, "缓冲区连续")])
    assert proven.trace("a1").determined


def test_known_gaps(demo_store: LineageStore) -> None:
    gaps = demo_store.known_gaps()
    assert [(gap.first_seq, gap.last_seq) for gap in gaps] == [(2, 19)]
