import pytest

from taxii2client.exceptions import ValidationError
from taxii2client.replica_coverage import (
    CoverageGap, MirrorUnavailableError, ReplicaCoveragePlan,
    SimulatedTAXIITransport,
)


MIRROR_A = "mirror-a"
MIRROR_B = "mirror-b"


def test_transport_simulates_alternating_mirror_outages():
    transport = SimulatedTAXIITransport()
    transport.add_page(MIRROR_A, 0, 10, [{"id": "a-1"}])
    transport.set_available(MIRROR_A, False)

    with pytest.raises(MirrorUnavailableError):
        transport.get_page(MIRROR_A, 0, 10)

    transport.add_page(MIRROR_B, 0, 10, [{"id": "b-1"}])
    response = transport.get_page(MIRROR_B, 0, 10)
    assert response["more"] is False
    assert response["objects"] == [{"id": "b-1"}]


def test_empty_page_advances_only_continuous_proven_prefix():
    transport = SimulatedTAXIITransport()
    plan = ReplicaCoveragePlan(starts_at=0)

    transport.add_page(MIRROR_A, 0, 10, [{"id": "a-1"}])
    transport.add_page(MIRROR_A, 10, 20, [])
    transport.add_page(MIRROR_A, 30, 40, [{"id": "a-3"}])

    for start, end in ((0, 10), (10, 20), (30, 40)):
        plan.record_transport_page(
            MIRROR_A, transport.get_page(MIRROR_A, start, end), start, end)

    assert plan.covered_intervals(MIRROR_A) == [(0, 20), (30, 40)]
    assert plan.empty_pages[MIRROR_A] == [(10, 20)]
    assert plan.recovery_position(MIRROR_A) == 20
    assert plan.recovery_position() == 0


def test_object_count_does_not_prove_completeness_without_final_marker():
    plan = ReplicaCoveragePlan(starts_at=0)

    with pytest.raises(ValidationError):
        plan.record_page(MIRROR_A, {"objects": [{"id": "a-1"}]}, 0, 10)

    with pytest.raises(ValidationError):
        plan.record_page(
            MIRROR_A, {"more": True, "objects": [{"id": "a-1"}]}, 0, 10)
    with pytest.raises(ValidationError):
        plan.record_page(MIRROR_A, {"more": False}, 0, 10)

    assert plan.complete_pages == {}
    assert plan.recovery_position(MIRROR_A) == 0


def test_confirmed_time_basis_allows_switch_to_continue_prefix():
    transport = SimulatedTAXIITransport()
    plan = ReplicaCoveragePlan(starts_at=0)
    plan.confirm_time_basis("clock-a", "clock-b")

    transport.add_page(
        MIRROR_A, 0, 10, [{"id": "a-1"}],
        server_time="2026-01-01T00:00:10Z", time_basis="clock-a")
    transport.add_page(
        MIRROR_B, 10, 20, [],
        server_time="2026-01-01T00:00:20Z", time_basis="clock-b")
    plan.record_transport_page(
        MIRROR_A, transport.get_page(MIRROR_A, 0, 10), 0, 10)
    plan.record_transport_page(
        MIRROR_B, transport.get_page(MIRROR_B, 10, 20), 10, 20)

    acceptance = plan.accept_switch(MIRROR_A, MIRROR_B)

    assert acceptance.gaps == []
    assert acceptance.position == 20
    assert plan.recovery_position() == 20
    assert plan.gaps == []
    assert plan.incomparable_server_times == []
    assert plan.complete_pages[MIRROR_A][0].server_time == \
        "2026-01-01T00:00:10Z"
    assert plan.complete_pages[MIRROR_B][0].time_basis == "clock-b"


def test_unconfirmed_time_basis_leaves_explicit_gap_and_keeps_prefix():
    transport = SimulatedTAXIITransport()
    plan = ReplicaCoveragePlan(starts_at=0)

    transport.add_page(
        MIRROR_A, 0, 10, [{"id": "a-1"}],
        server_time="2026-01-01T00:00:10Z", time_basis="clock-a")
    transport.add_page(
        MIRROR_B, 10, 20, [{"id": "b-1"}],
        server_time="2026-01-01T00:00:20Z", time_basis="clock-b")
    plan.record_transport_page(
        MIRROR_A, transport.get_page(MIRROR_A, 0, 10), 0, 10)
    plan.record_transport_page(
        MIRROR_B, transport.get_page(MIRROR_B, 10, 20), 10, 20)

    acceptance = plan.accept_switch(MIRROR_A, MIRROR_B)

    assert acceptance.position == 10
    assert acceptance.target_position == 20
    assert acceptance.gaps == [
        CoverageGap(
            start=10,
            end=20,
            reason="incomparable_server_time",
            source_link=MIRROR_A,
            target_link=MIRROR_B,
            source_basis="clock-a",
            target_basis="clock-b",
        )
    ]
    assert plan.recovery_position() == 10
    assert len(plan.gaps) == 1
    assert plan.gaps[0].reason == "incomparable_server_time"


def test_later_time_basis_confirmation_clears_incomparable_memory():
    transport = SimulatedTAXIITransport()
    plan = ReplicaCoveragePlan(starts_at=0)

    transport.add_page(
        MIRROR_A, 0, 10, [{"id": "a-1"}],
        server_time="2026-01-01T00:00:10Z", time_basis="clock-a")
    transport.add_page(
        MIRROR_B, 10, 20, [{"id": "b-1"}],
        server_time="2026-01-01T00:00:20Z", time_basis="clock-b")
    plan.record_transport_page(
        MIRROR_A, transport.get_page(MIRROR_A, 0, 10), 0, 10)
    plan.record_transport_page(
        MIRROR_B, transport.get_page(MIRROR_B, 10, 20), 10, 20)

    assert len(plan.incomparable_server_times) == 2

    plan.confirm_time_basis("clock-a", "clock-b")

    assert plan.incomparable_server_times == []
    assert plan.complete_pages[MIRROR_A][0].server_time is not None
    assert plan.complete_pages[MIRROR_B][0].server_time is not None


def test_switch_without_overlapping_evidence_leaves_coverage_gap():
    transport = SimulatedTAXIITransport()
    plan = ReplicaCoveragePlan(starts_at=0)
    plan.confirm_time_basis("clock-a", "clock-b")

    transport.add_page(
        MIRROR_A, 0, 10, [{"id": "a-1"}], time_basis="clock-a")
    transport.add_page(
        MIRROR_B, 15, 20, [{"id": "b-1"}], time_basis="clock-b")
    plan.record_transport_page(
        MIRROR_A, transport.get_page(MIRROR_A, 0, 10), 0, 10)
    plan.record_transport_page(
        MIRROR_B, transport.get_page(MIRROR_B, 15, 20), 15, 20)

    acceptance = plan.accept_switch(MIRROR_A, MIRROR_B)

    assert acceptance.position == 10
    assert acceptance.target_position == 20
    assert acceptance.gaps == [
        CoverageGap(
            start=10,
            end=15,
            reason="uncovered_interval",
            source_link=MIRROR_A,
            target_link=MIRROR_B,
            source_basis="clock-a",
            target_basis="clock-b",
        )
    ]
    assert plan.recovery_position() == 10
