from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sigma.collection import SigmaCollection
from sigma.matching import (
    ControlledClock,
    CorrectionStatus,
    Event,
    EventLogSource,
    OfflineMatchCorrector,
    PendingReason,
)


RULES = """
title: Audit Base Rule
name: audit_rule
status: test
logsource:
    category: audit
    product: test
detection:
    selection:
        event_type: privileged_login
    condition: selection
---
title: Repeated Privileged Login
name: repeated_privileged_login
status: test
correlation:
    type: event_count
    rules:
        - audit_rule
    group-by:
        - user
    timespan: 5m
    condition:
        gte: 3
"""


def make_corrector(
    horizon_minutes: int = 10,
    max_events: int | None = 1000,
    max_pending_reviews: int | None = 100,
):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    clock = ControlledClock(initial_time=start)
    collection = SigmaCollection.from_yaml(RULES)
    return (
        OfflineMatchCorrector(
            collection,
            correction_horizon=timedelta(minutes=horizon_minutes),
            clock=clock,
            max_events=max_events,
            max_pending_reviews=max_pending_reviews,
        ),
        clock,
        start,
    )


def audit_event(event_id: str, timestamp: datetime, user: str = "alice") -> Event:
    return Event(
        timestamp=timestamp,
        logsource=EventLogSource(category="audit", product="test"),
        data={"event_type": "privileged_login", "user": user},
        id=event_id,
    )


def corrected_event(event_id: str, timestamp: datetime, user: str = "alice") -> Event:
    event = audit_event(event_id, timestamp, user)
    event.data["event_type"] = "regular_login"
    return event


def correlation_matches(outcome):
    return tuple(
        match for match in outcome.matches if match.rule.name == "repeated_privileged_login"
    )


def revised_correlation_matches(outcome):
    return tuple(
        match
        for match in outcome.revised_matches
        if match.rule.name == "repeated_privileged_login"
    )


def retracted_correlation_matches(outcome):
    return tuple(
        match
        for match in outcome.retracted_matches
        if match.rule.name == "repeated_privileged_login"
    )


def test_early_conclusion_then_late_correction_retracts_published_correlation():
    corrector, clock, start = make_corrector()

    outcomes = [
        corrector.process_event(audit_event(f"e-{index}", start + timedelta(minutes=index)))
        for index in range(3)
    ]

    assert not correlation_matches(outcomes[0])
    assert not correlation_matches(outcomes[1])
    assert len(correlation_matches(outcomes[2])) == 1
    assert clock.watermark == start + timedelta(minutes=2)

    corrector.advance_watermark(timedelta(minutes=8))
    correction = corrector.process_event(
        corrected_event("e-1", start + timedelta(minutes=1))
    )

    assert correction.status is CorrectionStatus.ACCEPTED
    assert len(retracted_correlation_matches(correction)) == 1
    assert not revised_correlation_matches(correction)
    assert not any(
        match.rule.name == "repeated_privileged_login" for match in corrector.active_matches
    )


def test_duplicate_redelivery_is_idempotent():
    corrector, _, start = make_corrector()
    event = audit_event("e-1", start)

    first = corrector.process_event(event)
    redelivered = corrector.process_event(audit_event("e-1", start))

    assert first.status is CorrectionStatus.ACCEPTED
    assert redelivered.status is CorrectionStatus.DUPLICATE
    assert redelivered.matches == ()
    assert len(corrector.retained_events) == 1
    assert len(corrector.active_matches) == 1


def test_correction_at_exact_horizon_boundary_is_accepted():
    corrector, clock, start = make_corrector(horizon_minutes=10)
    original = audit_event("e-1", start)
    corrector.process_event(original)
    corrector.advance_watermark(start + timedelta(minutes=10))

    outcome = corrector.process_event(corrected_event("e-1", start))

    assert outcome.status is CorrectionStatus.ACCEPTED
    assert len(outcome.retracted_matches) == 1
    assert corrector.pending_reviews == ()


def test_correction_after_horizon_boundary_only_creates_pending_review():
    corrector, clock, start = make_corrector(horizon_minutes=10)
    corrector.process_event(audit_event("e-1", start))
    corrector.advance_watermark(start + timedelta(minutes=10, seconds=1))

    late = corrected_event("e-1", start - timedelta(seconds=1))
    outcome = corrector.process_event(late)

    assert outcome.status is CorrectionStatus.PENDING_REVIEW
    assert outcome.pending_review is not None
    assert outcome.pending_review.reason is PendingReason.OUTSIDE_CORRECTION_HORIZON
    assert corrector.retained_events[0].data["event_type"] == "privileged_login"
    assert len(corrector.active_matches) == 1
    assert len(corrector.pending_reviews) == 1


def test_correction_moved_before_horizon_cutoff_only_creates_pending_review():
    corrector, clock, start = make_corrector(horizon_minutes=10)
    corrector.process_event(audit_event("e-1", start + timedelta(minutes=2)))
    corrector.advance_watermark(start + timedelta(minutes=10))

    late = corrected_event("e-1", start - timedelta(seconds=1))
    outcome = corrector.process_event(late)

    assert outcome.status is CorrectionStatus.PENDING_REVIEW
    assert outcome.pending_review is not None
    assert corrector.retained_events[0].data["event_type"] == "privileged_login"


def test_late_correction_does_not_affect_adjacent_window():
    corrector, _, start = make_corrector()

    for index in range(3):
        corrector.process_event(
            audit_event(f"old-{index}", start + timedelta(minutes=index), user="alice")
        )
    for index in range(3):
        corrector.process_event(
            audit_event(f"new-{index}", start + timedelta(minutes=8 + index), user="bob")
        )

    correction = corrector.process_event(
        corrected_event("old-1", start + timedelta(minutes=1), user="alice")
    )

    revised = revised_correlation_matches(correction)
    assert len(revised) == 1
    assert revised[0].group_values == {"user": "bob"}
    assert {event.id for event in revised[0].events} == {"new-0", "new-1", "new-2"}


def test_watermark_advancement_reclaims_events_outside_combined_retention():
    corrector, _, start = make_corrector(horizon_minutes=10, max_events=None)
    corrector.process_event(audit_event("e-1", start))

    corrector.advance_watermark(start + timedelta(minutes=15, seconds=1))

    assert corrector.retained_events == ()

    late_outcome = corrector.process_event(corrected_event("e-1", start))
    assert late_outcome.status is CorrectionStatus.PENDING_REVIEW
    assert late_outcome.pending_review is not None


def test_event_memory_is_bounded():
    corrector, _, start = make_corrector(max_events=2)

    for index in range(3):
        corrector.process_event(audit_event(f"e-{index}", start + timedelta(minutes=index)))

    assert len(corrector.retained_events) == 2
    assert {event.id for event in corrector.retained_events} == {"e-1", "e-2"}


def test_pending_reviews_are_bounded_fifo():
    corrector, clock, start = make_corrector(max_pending_reviews=1)
    corrector.process_event(audit_event("e-1", start))
    corrector.process_event(audit_event("e-2", start + timedelta(minutes=1)))
    clock.advance(timedelta(minutes=11))

    first = corrector.process_event(corrected_event("e-1", start))
    second = corrector.process_event(
        corrected_event("e-2", start + timedelta(minutes=1))
    )

    assert first.status is CorrectionStatus.PENDING_REVIEW
    assert second.status is CorrectionStatus.PENDING_REVIEW
    assert len(corrector.pending_reviews) == 1
    assert corrector.pending_reviews[0].event.id == "e-2"


def test_repeated_pending_redelivery_returns_same_pending_record():
    corrector, clock, start = make_corrector()
    corrector.process_event(audit_event("e-1", start))
    clock.advance(timedelta(minutes=11))

    first = corrector.process_event(corrected_event("e-1", start))
    second = corrector.process_event(corrected_event("e-1", start))

    assert first.status is CorrectionStatus.PENDING_REVIEW
    assert second.status is CorrectionStatus.PENDING_REVIEW
    assert first.pending_review == second.pending_review
    assert len(corrector.pending_reviews) == 1


def test_accepted_replacement_clears_previous_pending_record():
    corrector, clock, start = make_corrector()
    corrector.process_event(audit_event("e-1", start))
    clock.advance(timedelta(minutes=11))
    late = corrected_event("e-1", start)
    assert corrector.process_event(late).status is CorrectionStatus.PENDING_REVIEW

    clock.advance(timedelta(minutes=-1))
    accepted = corrected_event("e-1", start)
    outcome = corrector.process_event(accepted)

    assert outcome.status is CorrectionStatus.ACCEPTED
    assert corrector.pending_reviews == ()


def test_invalid_bounds_are_rejected():
    collection = SigmaCollection.from_yaml(RULES)
    with pytest.raises(ValueError, match="max_events"):
        OfflineMatchCorrector(
            collection,
            correction_horizon=timedelta(minutes=1),
            max_events=0,
        )

    with pytest.raises(ValueError, match="max_pending_reviews"):
        OfflineMatchCorrector(
            collection,
            correction_horizon=timedelta(minutes=1),
            max_pending_reviews=0,
        )
