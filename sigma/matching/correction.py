from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Sequence

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch
from sigma.matching.matcher import SigmaMatcher
from sigma.processing.pipeline import ProcessingPipeline


class CorrectionStatus(str, Enum):
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    PENDING_REVIEW = "pending_review"


class PendingReason(str, Enum):
    OUTSIDE_CORRECTION_HORIZON = "outside_correction_horizon"


@dataclass
class ControlledClock:
    """Deterministic clock whose watermark is advanced explicitly by the caller."""

    initial_time: datetime | None = None
    time_supplier: Callable[[], datetime] | None = None
    _now: datetime | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        self._now = self.initial_time

    def now(self) -> datetime:
        if self._now is None:
            supplier = self.time_supplier or (lambda: datetime.now(tz=timezone.utc))
            self._now = supplier()
        return self._now

    def advance(self, value: datetime | timedelta | None = None) -> datetime:
        if value is None:
            if self.time_supplier is None:
                raise ValueError("A time supplier or explicit time is required")
            self._now = self.time_supplier()
        elif isinstance(value, timedelta):
            self._now = self.now() + value
        else:
            self._now = value
        return self.now()

    @property
    def watermark(self) -> datetime | None:
        return self._now


@dataclass(frozen=True)
class PendingReviewRecord:
    event: Event
    reason: PendingReason
    watermark: datetime
    horizon: timedelta


@dataclass(frozen=True)
class CorrectionOutcome:
    status: CorrectionStatus
    event: Event
    matches: tuple[SigmaMatch, ...] = ()
    revised_matches: tuple[SigmaMatch, ...] = ()
    retracted_matches: tuple[SigmaMatch, ...] = ()
    pending_review: PendingReviewRecord | None = None


def _stable_match_id(match: SigmaMatch) -> str:
    event_ids = [event.id or repr(event) for event in match.events]
    rule_id = getattr(match.rule, "id", None) or getattr(match.rule, "name", None) or "rule"
    payload = {
        "rule": str(rule_id),
        "events": sorted(event_ids),
        "timestamp": match.timestamp.isoformat(),
        "group_values": match.group_values,
    }
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class OfflineMatchCorrector:
    """Bounded offline replay and correction manager for Sigma matching results."""

    def __init__(
        self,
        collection: SigmaCollection,
        correction_horizon: timedelta,
        pipeline: ProcessingPipeline | None = None,
        clock: ControlledClock | None = None,
        max_events: int | None = 1000,
        max_pending_reviews: int | None = 100,
        max_correlation_state: int | None = None,
        max_events_per_match: int | None = 100,
    ) -> None:
        if correction_horizon < timedelta(0):
            raise ValueError("correction_horizon must not be negative")
        if max_events is not None and max_events <= 0:
            raise ValueError("max_events must be positive or None")
        if max_pending_reviews is not None and max_pending_reviews <= 0:
            raise ValueError("max_pending_reviews must be positive or None")

        self.collection = collection
        self.pipeline = pipeline
        self.correction_horizon = correction_horizon
        self.clock = clock or ControlledClock()
        self._max_events = max_events
        self._max_pending_reviews = max_pending_reviews
        self.max_correlation_state = max_correlation_state
        self.max_events_per_match = max_events_per_match
        self.max_window_seconds = max(
            (
                rule.timespan.seconds
                for rule in collection.rules
                if isinstance(rule, SigmaCorrelationRule)
            ),
            default=0,
        )
        self.retention_duration = correction_horizon + timedelta(seconds=self.max_window_seconds)

        self._events: dict[str, Event] = {}
        self._active_matches: dict[str, SigmaMatch] = {}
        self._pending_reviews: list[PendingReviewRecord] = []
        self._pending_event_ids: set[str] = set()
        self._matcher = SigmaMatcher(
            collection,
            pipeline=pipeline,
            max_events_per_match=max_events_per_match,
            max_correlation_state=max_correlation_state,
        )

    @property
    def watermark(self) -> datetime | None:
        return self.clock.watermark

    @property
    def active_matches(self) -> tuple[SigmaMatch, ...]:
        return tuple(self._active_matches.values())

    @property
    def retained_events(self) -> tuple[Event, ...]:
        return tuple(self._events.values())

    @property
    def pending_reviews(self) -> tuple[PendingReviewRecord, ...]:
        return tuple(self._pending_reviews)

    @property
    def max_events(self) -> int | None:
        return self._max_events

    @property
    def max_pending_reviews(self) -> int | None:
        return self._max_pending_reviews

    def process_event(self, event: Event) -> CorrectionOutcome:
        if not event.id:
            raise ValueError("Event.id is required for bounded offline corrections")

        watermark = self.clock.now()
        if event.timestamp > watermark:
            watermark = self.clock.advance(event.timestamp)

        existing = self._events.get(event.id)
        if existing is not None:
            if existing == event:
                return CorrectionOutcome(status=CorrectionStatus.DUPLICATE, event=event)
            if event.timestamp < self._horizon_cutoff(watermark):
                pending = self._record_pending(
                    event,
                    PendingReason.OUTSIDE_CORRECTION_HORIZON,
                    watermark,
                )
                return CorrectionOutcome(
                    status=CorrectionStatus.PENDING_REVIEW,
                    event=event,
                    pending_review=pending,
                )

        if event.timestamp < self._horizon_cutoff(watermark):
            pending = self._record_pending(
                event,
                PendingReason.OUTSIDE_CORRECTION_HORIZON,
                watermark,
            )
            return CorrectionOutcome(
                status=CorrectionStatus.PENDING_REVIEW,
                event=event,
                pending_review=pending,
            )

        self._events[event.id] = event
        outcome = self._replay(watermark)
        if existing is not None and existing != event:
            return CorrectionOutcome(
                status=CorrectionStatus.ACCEPTED,
                event=event,
                revised_matches=outcome.matches,
                retracted_matches=outcome.retracted_matches,
            )
        return outcome

    def advance_watermark(self, value: datetime | timedelta) -> None:
        self.clock.advance(value)
        self.prune()

    def prune(self, now: datetime | None = None) -> None:
        watermark = now or self.clock.now()
        cutoff = watermark - self.retention_duration
        expired_ids = {
            event_id for event_id, event in self._events.items() if event.timestamp < cutoff
        }
        for event_id in expired_ids:
            del self._events[event_id]

        if self._max_events is not None and len(self._events) > self._max_events:
            ordered = sorted(
                self._events.values(), key=lambda event: (event.timestamp, event.id)
            )
            for event in ordered[: len(self._events) - self._max_events]:
                del self._events[event.id]  # type: ignore[arg-type]

        self._matcher.prune(watermark)

    def clear_pending_reviews(self) -> None:
        self._pending_reviews.clear()
        self._pending_event_ids.clear()

    def _replay(self, watermark: datetime) -> CorrectionOutcome:
        previous_matches = dict(self._active_matches)
        self._active_matches.clear()

        self.prune(watermark)
        self._remove_resolved_pending_reviews()
        self._matcher.reset()
        events = sorted(self._events.values(), key=lambda event: (event.timestamp, event.id))
        matches = self._matcher.bulk_match(events)
        self._publish(matches)

        retracted = tuple(
            match
            for match_id, match in previous_matches.items()
            if match_id not in self._active_matches
        )
        current = tuple(self._active_matches.values())
        return CorrectionOutcome(
            status=CorrectionStatus.ACCEPTED,
            event=events[-1],
            matches=current,
            retracted_matches=retracted,
        )

    def _remove_resolved_pending_reviews(self) -> None:
        retained_ids = set(self._events)
        retained = [
            record for record in self._pending_reviews if record.event.id not in retained_ids
        ]
        self._pending_reviews = retained
        self._pending_event_ids = {
            record.event.id for record in self._pending_reviews if record.event.id is not None
        }

    def _publish(self, matches: Sequence[SigmaMatch]) -> None:
        for match in matches:
            match.match_id = _stable_match_id(match)
            self._active_matches[match.match_id] = match

    def _horizon_cutoff(self, watermark: datetime) -> datetime:
        return watermark - self.correction_horizon

    def _record_pending(
        self,
        event: Event,
        reason: PendingReason,
        watermark: datetime,
    ) -> PendingReviewRecord | None:
        if event.id in self._pending_event_ids:
            return next(
                record for record in self._pending_reviews if record.event.id == event.id
            )
        if (
            self._max_pending_reviews is not None
            and len(self._pending_reviews) >= self._max_pending_reviews
        ):
            oldest = self._pending_reviews.pop(0)
            if oldest.event.id is not None:
                self._pending_event_ids.discard(oldest.event.id)

        record = PendingReviewRecord(
            event=event,
            reason=reason,
            watermark=watermark,
            horizon=self.correction_horizon,
        )
        self._pending_event_ids.add(event.id)  # type: ignore[arg-type]
        self._pending_reviews.append(record)
        return record
