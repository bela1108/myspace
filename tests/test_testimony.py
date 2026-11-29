from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING
from uuid import UUID

import pytest

from dissect.etl.testimony import (
    BlockKind,
    Coverage,
    Lifecycle,
    MissingVerdict,
    Pause,
    ProviderWindow,
    RecordGap,
    TimeRange,
    build_report,
    read_etl,
    verify,
)
from tools.etl_fixture import BufferSpec, EventSpec, build_etl
from tools.lifecycle_testimony_demo import PROVIDER, sequence_a, sequence_b

if TYPE_CHECKING:
    from dissect.etl.testimony import EtlEvidence, TestimonyReport, VisibilityPartition

UTC = timezone.utc
_POINT = timedelta(microseconds=1)


def _at(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 11, 30, hour, minute, tzinfo=UTC)


def _uuid(prefix: str, number: int) -> UUID:
    return UUID(f"{prefix}-0000-0000-0000-{number:012d}")


def _point(value: datetime) -> TimeRange:
    return TimeRange(value, value + _POINT)


def _kinds(partition: VisibilityPartition) -> set[BlockKind]:
    return {blocker.kind for blocker in partition.blockers}


def _build(blob: bytes, coverage: Coverage, lifecycles: tuple[Lifecycle, ...]) -> tuple[TestimonyReport, EtlEvidence]:
    evidence = read_etl(io.BytesIO(blob))
    merged = Coverage(
        session=coverage.session,
        provider_windows=coverage.provider_windows,
        pauses=coverage.pauses,
        record_gaps=coverage.record_gaps + evidence.derived_gaps,
    )
    return build_report("test", "test.etl", evidence, merged, lifecycles), evidence


def test_sequence_a_blames_service_for_pause_and_provider_off() -> None:
    blob, (coverage, lifecycles) = sequence_a()
    report, _ = _build(blob, coverage, lifecycles)
    findings = {finding.lifecycle.name: finding for finding in report.lifecycles}

    assert findings["A0-control"].verdict == "paired"
    assert findings["A3-control"].verdict == "paired"

    provider_off = findings["A1-provider-off"].problems[0]
    assert provider_off.verdict is MissingVerdict.BLIND_PROVIDER_OFF
    assert provider_off.owners == ("service",)
    assert {blocker.kind for blocker in provider_off.blockers} == {BlockKind.PROVIDER_DISABLED}

    paused = findings["A2-spans-pause"].problems[0]
    assert paused.verdict is MissingVerdict.BLIND_PAUSED
    assert paused.owners == ("service",)
    assert {blocker.kind for blocker in paused.blockers} == {BlockKind.SESSION_PAUSED}

    markdown = report.to_markdown()
    assert "### 服务方补录" in markdown
    assert "A2-spans-pause" in markdown
    assert "blind_paused" in markdown


def test_sequence_b_confirms_collection_loss_but_not_buffer_gap() -> None:
    blob, (coverage, lifecycles) = sequence_b()
    report, evidence = _build(blob, coverage, lifecycles)
    findings = {finding.lifecycle.name: finding for finding in report.lifecycles}

    assert len(evidence.events) == 6
    assert all(event.event_id in {4101, 4102} for event in evidence.events)
    assert evidence.buffer_losses[0].flags == ("EVENTS_LOST",)
    assert evidence.derived_gaps[0].interval == TimeRange(_at(11, 10), _at(11, 22))
    assert evidence.derived_gaps[0].source == "buffer-loss"

    confirmed = findings["B1-fully-covered"].problems[0]
    assert confirmed.verdict is MissingVerdict.CONFIRMED
    assert confirmed.owners == ("collection",)
    assert findings["B1-fully-covered"].notes == ()

    gap = findings["B2-buffer-loss"].problems[0]
    assert gap.verdict is MissingVerdict.BLIND_RECORD_GAP
    assert gap.owners == ("collection",)
    assert {blocker.kind for blocker in gap.blockers} == {BlockKind.RECORD_GAP}

    markdown = report.to_markdown()
    assert "### 采集方补录/解释" in markdown
    assert "覆盖可证，只能找采集方找回" in markdown
    assert "记录间隙，只能找采集方解释/找回" in markdown


def test_quiet_timestamp_interval_is_not_a_gap() -> None:
    control = _uuid("cccccccc", 1)
    subject = _uuid("cccccccc", 2)
    events = (
        EventSpec(_at(10, 0), PROVIDER, 4101, 1, control),
        EventSpec(_at(10, 10), PROVIDER, 4102, 2, control),
        EventSpec(_at(11, 0), PROVIDER, 4102, 2, subject),
    )
    blob = build_etl([BufferSpec(events)], start=_at(10), end=_at(12))
    coverage = Coverage(
        session=TimeRange(_at(10), _at(12)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(_at(10), _at(12))),),
    )
    lifecycle = Lifecycle("quiet-interval", PROVIDER, 4101, 4102, subject, _at(10, 30), _at(11))

    report, evidence = _build(blob, coverage, (lifecycle,))

    assert evidence.derived_gaps == ()
    assert report.lifecycles[0].problems[0].verdict is MissingVerdict.CONFIRMED
    assert report.lifecycles[0].problems[0].owners == ("collection",)


def test_coverage_partitions_each_blind_reason() -> None:
    coverage = Coverage(
        session=TimeRange(_at(10), _at(11)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(_at(10, 10), _at(10, 50))),),
        pauses=(Pause(TimeRange(_at(10, 20), _at(10, 30)), "pause"),),
        record_gaps=(RecordGap(TimeRange(_at(10, 35), _at(10, 40)), "loss"),),
    )

    assert coverage.partition(PROVIDER, TimeRange(_at(10, 12), _at(10, 15))).fully_visible
    assert _kinds(coverage.partition(PROVIDER, _point(_at(10, 5)))) == {BlockKind.PROVIDER_DISABLED}
    assert _kinds(coverage.partition(PROVIDER, _point(_at(10, 25)))) == {BlockKind.SESSION_PAUSED}
    assert _kinds(coverage.partition(PROVIDER, _point(_at(10, 37)))) == {BlockKind.RECORD_GAP}
    assert _kinds(coverage.partition(PROVIDER, _point(_at(9, 55)))) == {BlockKind.OUTSIDE_SESSION}

    partial = coverage.partition(PROVIDER, TimeRange(_at(10, 18), _at(10, 25)))
    assert not partial.fully_visible
    assert _kinds(partial) == {BlockKind.SESSION_PAUSED}

    assert coverage.visible_ranges(PROVIDER) == (
        TimeRange(_at(10, 10), _at(10, 20)),
        TimeRange(_at(10, 30), _at(10, 35)),
        TimeRange(_at(10, 40), _at(10, 50)),
    )
    assert coverage.provider_off_ranges(PROVIDER) == (
        TimeRange(_at(10), _at(10, 10)),
        TimeRange(_at(10, 50), _at(11)),
    )


def test_partial_candidate_cannot_be_confirmed() -> None:
    subject = _uuid("dddddddd", 1)
    events = (EventSpec(_at(11, 0), PROVIDER, 4102, 2, subject),)
    blob = build_etl([BufferSpec(events)], start=_at(10), end=_at(12))
    coverage = Coverage(
        session=TimeRange(_at(10), _at(12)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(_at(10), _at(12))),),
        pauses=(Pause(TimeRange(_at(10, 30), _at(10, 40)), "pause"),),
    )
    lifecycle = Lifecycle("bounded-only", PROVIDER, 4101, 4102, subject, None, _at(11))

    report, _ = _build(blob, coverage, (lifecycle,))
    problem = report.lifecycles[0].problems[0]

    assert problem.candidate == (TimeRange(_at(10), _at(11)),)
    assert problem.verdict is MissingVerdict.BLIND_PAUSED
    assert problem.owners == ("service",)


def test_missing_stop_is_symmetric() -> None:
    subject = _uuid("eeeeeeee", 1)
    events = (EventSpec(_at(10, 5), PROVIDER, 4101, 1, subject),)
    blob = build_etl([BufferSpec(events)], start=_at(10), end=_at(11))
    coverage = Coverage(
        session=TimeRange(_at(10), _at(11)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(_at(10), _at(11))),),
    )
    lifecycle = Lifecycle("missing-stop", PROVIDER, 4101, 4102, subject, _at(10, 5), _at(10, 20))

    report, _ = _build(blob, coverage, (lifecycle,))
    problem = report.lifecycles[0].problems[0]

    assert problem.role == "stop"
    assert problem.event_id == 4102
    assert problem.verdict is MissingVerdict.CONFIRMED
    assert problem.owners == ("collection",)


def test_time_range_validates_timezone_and_order() -> None:
    naive_start = datetime.fromisoformat("2026-11-30T10:00:00")
    naive_end = datetime.fromisoformat("2026-11-30T11:00:00")
    with pytest.raises(ValueError, match="timezone-aware"):
        TimeRange(naive_start, naive_end)
    with pytest.raises(ValueError, match="invalid TimeRange"):
        TimeRange(_at(11), _at(10))


def test_both_halves_present_is_paired() -> None:
    subject = _uuid("ffffffff", 1)
    events = (
        EventSpec(_at(10, 5), PROVIDER, 4101, 1, subject),
        EventSpec(_at(10, 15), PROVIDER, 4102, 2, subject),
    )
    blob = build_etl([BufferSpec(events)], start=_at(10), end=_at(11))
    coverage = Coverage(
        session=TimeRange(_at(10), _at(11)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(_at(10), _at(11))),),
    )
    lifecycle = Lifecycle("paired", PROVIDER, 4101, 4102, subject, _at(10, 5), _at(10, 15))

    report, _ = _build(blob, coverage, (lifecycle,))

    assert verify(report.evidence, coverage, (lifecycle,))[0].verdict == "paired"
