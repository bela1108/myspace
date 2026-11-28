from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from dissect.etl.headers.event import ExtType
from dissect.etl.processes import (
    EdgeStatus,
    LifecycleObservation,
    ObservationKind,
    ProcessFamilyView,
    ProcessStatus,
)

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def at(seconds: int) -> datetime:
    return BASE + timedelta(seconds=seconds)


def test_family_view_links_parent_and_children() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=4, timestamp=at(0)))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), parent_pid=4))
    view.observe(LifecycleObservation.start(pid=200, timestamp=at(2), parent_pid=100))

    root = view.find(4)[0]
    parent = view.find(100)[0]
    child = view.find(200)[0]

    assert view.roots() == [root]
    assert parent.edge.parent is root
    assert child.edge.parent is parent
    assert parent.children == [child]
    assert child.ancestors() == [parent, root]
    assert root.descendants() == [child, parent] or set(root.descendants()) == {parent, child}
    assert view.unproven() == []
    assert all(instance.status is ProcessStatus.PROVEN for instance in view)


def test_pid_reuse_creates_distinct_instances() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=4, timestamp=at(0)))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), parent_pid=4))
    view.observe(LifecycleObservation.start(pid=300, timestamp=at(2), parent_pid=100))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(5), parent_pid=4))
    view.observe(LifecycleObservation.start(pid=400, timestamp=at(6), parent_pid=100))

    first, second = view.find(100)

    assert first is not second
    assert first.key != second.key
    assert first.implicit_stop
    assert first.stop_time == at(5)
    assert second.stop_time is None

    # Children attach to the incarnation that was alive at their start time.
    assert view.find(300)[0].edge.parent is first
    assert view.find(400)[0].edge.parent is second
    assert view.unproven() == []


def test_conflicting_parent_is_suspended_with_evidence() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), start_key=1))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(3), start_key=2))
    # An explicit stop for the first incarnation after the reuse started:
    # both incarnations are alive when the child starts.
    view.observe(LifecycleObservation.stop(pid=100, timestamp=at(6), start_key=1))
    view.observe(LifecycleObservation.start(pid=500, timestamp=at(4), parent_pid=100))

    child = view.find(500)[0]

    assert child.edge.status is EdgeStatus.SUSPENDED
    assert child.edge.parent is None
    assert child.status is ProcessStatus.UNPROVEN

    (evidence,) = view.pending_review
    assert evidence is child.edge.evidence
    assert evidence.parent_pid == 100
    assert evidence.child_key == child.key
    assert evidence.candidate_keys == ((100, 1), (100, 2))
    assert evidence.reason


def test_parent_start_key_disambiguates_reuse() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), start_key=1))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(3), start_key=2))
    view.observe(LifecycleObservation.stop(pid=100, timestamp=at(6), start_key=1))
    view.observe(LifecycleObservation.start(pid=500, timestamp=at(4), parent_pid=100, parent_start_key=2))

    child = view.find(500)[0]

    assert child.edge.status is EdgeStatus.PROVEN
    assert child.edge.parent is view.find(100)[1]
    assert child.status is ProcessStatus.PROVEN
    assert view.pending_review == ()


def test_retract_start_observation_replays_and_scopes_unproven() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=4, timestamp=at(0)))
    first_start = view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), parent_pid=4))
    view.observe(LifecycleObservation.start(pid=200, timestamp=at(2), parent_pid=100))
    view.observe(LifecycleObservation.start(pid=400, timestamp=at(3), parent_pid=200))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(5), parent_pid=4))
    view.observe(LifecycleObservation.start(pid=300, timestamp=at(6), parent_pid=100))

    assert view.unproven() == []

    # Delete the start observation of the first incarnation and replay.
    view.retract(first_start)

    # Only the chain that depended on the reused pid loses its proof.
    assert {instance.pid for instance in view.unproven()} == {200, 400}
    assert {instance.pid for instance in view if instance.status is ProcessStatus.PROVEN} == {4, 100, 300}

    # The chain of the first incarnation is gone with its start observation.
    assert [instance.start_time for instance in view.find(100)] == [at(5)]
    assert view.find(200)[0].edge.status is EdgeStatus.MISSING


def test_retract_unknown_observation_raises() -> None:
    view = ProcessFamilyView()
    with pytest.raises(KeyError):
        view.retract(42)


def test_observation_from_header_uses_header_fields() -> None:
    extension = SimpleNamespace(ext_type=ExtType.PROCESS_START_KEY, data={"ProcessStartKey": 42})
    header = SimpleNamespace(process_id=1234, timestamp=at(7), header_extensions=[extension])

    observation = LifecycleObservation.from_header(header, ObservationKind.START, parent_pid=4)

    assert observation.pid == 1234
    assert observation.timestamp == at(7)
    assert observation.start_key == 42
    assert observation.parent_pid == 4


def test_observation_from_header_without_extensions() -> None:
    header = SimpleNamespace(process_id=1234, timestamp=at(7))

    observation = LifecycleObservation.from_header(header, ObservationKind.STOP)

    assert observation.start_key is None


def test_observe_header_integrates_with_view() -> None:
    view = ProcessFamilyView()
    header = SimpleNamespace(process_id=100, timestamp=at(1), header_extensions=[])

    observation_id = view.observe_header(header, ObservationKind.START)

    assert view.find(100)[0].observation_id == observation_id
    assert view.find(100)[0].status is ProcessStatus.PROVEN


def test_stop_observation_closes_matching_instance() -> None:
    view = ProcessFamilyView()
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(1), start_key=1))
    view.observe(LifecycleObservation.start(pid=100, timestamp=at(3), start_key=2))
    view.observe(LifecycleObservation.stop(pid=100, timestamp=at(8), start_key=2))
    # A dangling stop observation is ignored.
    view.observe(LifecycleObservation.stop(pid=999, timestamp=at(9)))

    first, second = view.find(100)

    assert first.implicit_stop
    assert first.stop_time == at(3)
    assert not second.implicit_stop
    assert second.stop_time == at(8)
