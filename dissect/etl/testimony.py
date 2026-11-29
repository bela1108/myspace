from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING

from dissect.etl.c_etl import BufferFlag
from dissect.etl.etl import ETL

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from datetime import datetime
    from typing import BinaryIO
    from uuid import UUID

    from dissect.etl.etl import Buffer
    from dissect.etl.headers.headers import Header


_POINT = timedelta(microseconds=1)
_MATCH_TOLERANCE = timedelta(seconds=2)


class BlockKind(str, Enum):
    """Why a candidate moment was not visible in the ETL record."""

    OUTSIDE_SESSION = "outside_session"
    SESSION_PAUSED = "session_paused"
    RECORD_GAP = "record_gap"
    PROVIDER_DISABLED = "provider_disabled"


class MissingVerdict(str, Enum):
    """Verdict for a lifecycle half that has no matching ETL record."""

    CONFIRMED = "missing_confirmed"
    BLIND_PAUSED = "blind_paused"
    BLIND_PROVIDER_OFF = "blind_provider_off"
    BLIND_RECORD_GAP = "blind_record_gap"
    BLIND_OUTSIDE_SESSION = "blind_outside_session"
    BLIND_MULTIPLE = "blind_multiple"
    UNKNOWN = "unknown"


@dataclass(frozen=True, order=True)
class TimeRange:
    """A half-open time interval, ``[start, end)``, in an aware timezone."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("TimeRange requires timezone-aware datetimes")
        if self.start > self.end:
            raise ValueError(f"invalid TimeRange: start {self.start!r} is after end {self.end!r}")

    @property
    def empty(self) -> bool:
        """Whether this interval contains no time."""
        return self.start == self.end

    def contains(self, moment: datetime) -> bool:
        """Return whether ``moment`` is inside this interval."""
        return self.start <= moment < self.end


@dataclass(frozen=True)
class Pause:
    """A caller-confirmed interval in which the ETW session was paused."""

    interval: TimeRange
    reason: str = "session paused"


@dataclass(frozen=True)
class RecordGap:
    """A record gap that is explicitly declared or backed by buffer-loss flags."""

    interval: TimeRange
    reason: str
    source: str = "caller"


@dataclass(frozen=True)
class ProviderWindow:
    """A caller-confirmed interval in which a provider was enabled."""

    provider_id: UUID
    interval: TimeRange
    label: str = ""


@dataclass(frozen=True)
class Lifecycle:
    """The normal paired event IDs and the service-reported lifecycle instance."""

    name: str
    provider_id: UUID
    start_event_id: int
    stop_event_id: int
    correlation_id: UUID | None = None
    start_at: datetime | None = None
    stop_at: datetime | None = None


@dataclass(frozen=True)
class ObservedEvent:
    """A lifecycle-relevant event read from an ETL file."""

    timestamp: datetime
    provider_id: UUID
    event_id: int
    opcode: int | None
    activity_id: UUID | None
    buffer_index: int
    record_index: int

    @property
    def record_no(self) -> str:
        """Stable human-readable record locator inside the ETL file."""
        return f"B{self.buffer_index}.R{self.record_index}"


@dataclass(frozen=True)
class BufferLoss:
    """An ETW buffer that declares events or a whole buffer lost."""

    buffer_index: int
    flags: tuple[str, ...]
    gap: TimeRange | None = None


@dataclass(frozen=True)
class EtlEvidence:
    """Records and loss hints read from an ETL file with :class:`dissect.etl.ETL`."""

    file_start: datetime | None
    file_end: datetime | None
    buffers_written: int
    events: tuple[ObservedEvent, ...]
    buffer_losses: tuple[BufferLoss, ...]
    derived_gaps: tuple[RecordGap, ...]
    events_lost: int
    buffers_lost: int
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class Blocker:
    """A portion of a candidate interval that cannot be verified."""

    kind: BlockKind
    interval: TimeRange
    reason: str


@dataclass(frozen=True)
class VisibilityPartition:
    """Partition of a candidate interval into visible and blind portions."""

    candidate: tuple[TimeRange, ...]
    visible: tuple[TimeRange, ...]
    outside: tuple[TimeRange, ...]
    paused: tuple[TimeRange, ...]
    gaps: tuple[TimeRange, ...]
    provider_off: tuple[TimeRange, ...]
    blockers: tuple[Blocker, ...]

    @property
    def fully_visible(self) -> bool:
        """Whether every moment of the candidate interval was visible."""
        return bool(self.visible) and not (self.outside or self.paused or self.gaps or self.provider_off)


@dataclass(frozen=True)
class Coverage:
    """Caller-confirmed coverage plus gaps derived from the ETL itself."""

    session: TimeRange
    provider_windows: tuple[ProviderWindow, ...]
    pauses: tuple[Pause, ...] = ()
    record_gaps: tuple[RecordGap, ...] = ()

    def provider_ranges(self, provider_id: UUID) -> tuple[TimeRange, ...]:
        """Return the merged enabled intervals for one provider."""
        return tuple(_merge(window.interval for window in self.provider_windows if window.provider_id == provider_id))

    def visible_ranges(self, provider_id: UUID) -> tuple[TimeRange, ...]:
        """Return intervals in which an event from ``provider_id`` should be visible."""
        visible = _intersections([self.session], self.provider_ranges(provider_id))
        visible = _subtract(visible, (pause.interval for pause in self.pauses))
        visible = _subtract(visible, (gap.interval for gap in self.record_gaps))
        return tuple(visible)

    def provider_off_ranges(self, provider_id: UUID) -> tuple[TimeRange, ...]:
        """Return in-session intervals where the provider was not enabled."""
        return tuple(_subtract([self.session], self.provider_ranges(provider_id)))

    def partition(
        self,
        provider_id: UUID,
        candidate: TimeRange | Sequence[TimeRange],
    ) -> VisibilityPartition:
        """Partition ``candidate`` into visible and blind portions.

        The partition is ordered so each moment is counted once: outside the
        session first, then pause, record gap, provider-disabled, and finally
        visible.  This makes multiple simultaneous blind reasons visible in a
        report without double-counting the same instant.
        """
        candidate_ranges = _merge([candidate] if isinstance(candidate, TimeRange) else candidate)
        outside = _subtract(candidate_ranges, [self.session])
        in_session = _intersections(candidate_ranges, [self.session])

        pause_ranges: list[TimeRange] = []
        pause_blockers: list[Blocker] = []
        for pause in self.pauses:
            hits = _intersections(in_session, [pause.interval])
            pause_ranges.extend(hits)
            pause_blockers.extend(Blocker(BlockKind.SESSION_PAUSED, hit, pause.reason) for hit in hits)
        after_pause = _subtract(in_session, (pause.interval for pause in self.pauses))

        gap_ranges: list[TimeRange] = []
        gap_blockers: list[Blocker] = []
        for gap in self.record_gaps:
            hits = _intersections(after_pause, [gap.interval])
            gap_ranges.extend(hits)
            gap_blockers.extend(
                Blocker(BlockKind.RECORD_GAP, hit, f"{gap.reason} (source: {gap.source})") for hit in hits
            )
        after_gap = _subtract(after_pause, (gap.interval for gap in self.record_gaps))

        provider_ranges = self.provider_ranges(provider_id)
        provider_off = _subtract(after_gap, provider_ranges)
        visible = _intersections(after_gap, provider_ranges)

        outside_blockers = [
            Blocker(BlockKind.OUTSIDE_SESSION, part, "outside the caller-confirmed session") for part in outside
        ]
        provider_blockers = [
            Blocker(
                BlockKind.PROVIDER_DISABLED,
                part,
                f"provider {provider_id} was not enabled in a caller-confirmed window",
            )
            for part in provider_off
        ]

        return VisibilityPartition(
            candidate=tuple(candidate_ranges),
            visible=tuple(visible),
            outside=tuple(outside),
            paused=tuple(_merge(pause_ranges)),
            gaps=tuple(_merge(gap_ranges)),
            provider_off=tuple(provider_off),
            blockers=tuple(outside_blockers + pause_blockers + gap_blockers + provider_blockers),
        )


@dataclass(frozen=True)
class MissingRecord:
    """A lifecycle half that is absent from the ETL record."""

    lifecycle: str
    role: str
    event_id: int
    expected_at: datetime | None
    candidate: tuple[TimeRange, ...]
    verdict: MissingVerdict
    blockers: tuple[Blocker, ...]
    owners: tuple[str, ...]
    action: str


@dataclass(frozen=True)
class LifecycleFinding:
    """Observed halves, missing halves, and notes for one lifecycle."""

    lifecycle: Lifecycle
    start: ObservedEvent | None
    stop: ObservedEvent | None
    problems: tuple[MissingRecord, ...]
    notes: tuple[str, ...] = ()

    @property
    def verdict(self) -> str:
        """A compact verdict for tables and summaries."""
        if not self.problems:
            return "paired"
        if len(self.problems) == 1:
            return self.problems[0].verdict.value
        return "multiple"


@dataclass(frozen=True)
class TestimonyReport:
    """One offline verification result for one ETL file."""

    __test__ = False

    label: str
    etl_name: str
    coverage: Coverage
    evidence: EtlEvidence
    lifecycles: tuple[LifecycleFinding, ...]

    def to_markdown(self) -> str:
        """Render a self-contained Markdown report."""
        return _render_report(self)


def read_etl(fh: BinaryIO) -> EtlEvidence:
    """Read lifecycle-relevant records and buffer-loss hints from an ETL file.

    The first record of the first buffer is the logfile header.  It is read by
    :class:`dissect.etl.ETL` but is not a lifecycle event, so it is excluded from
    ``events``.  A quiet timestamp interval is *not* treated as a record gap;
    gaps come only from caller input or ETW buffer-loss flags.
    """
    etl = ETL(fh)
    events: list[ObservedEvent] = []
    per_buffer: list[list[ObservedEvent]] = []
    losses: list[BufferLoss] = []

    for buffer_index, buffer in enumerate(etl.buffers()):
        buffer_events: list[ObservedEvent] = []
        for record_index, record in enumerate(buffer):
            header = record.header
            event_id = _event_id(header)
            if event_id is None:
                continue

            try:
                timestamp = header.timestamp
            except (AttributeError, TypeError, ValueError):
                continue

            provider_id = getattr(header, "provider_id", None)
            if provider_id is None:
                continue

            event = ObservedEvent(
                timestamp=timestamp,
                provider_id=provider_id,
                event_id=event_id,
                opcode=getattr(header, "opcode", None),
                activity_id=getattr(header, "activity_id", None),
                buffer_index=buffer_index,
                record_index=record_index,
            )
            events.append(event)
            buffer_events.append(event)

        per_buffer.append(buffer_events)
        flags = _buffer_loss_flags(buffer)
        if flags:
            losses.append(BufferLoss(buffer_index=buffer_index, flags=flags))

    warnings: list[str] = []
    derived_gaps: list[RecordGap] = []
    enriched_losses: list[BufferLoss] = []
    for loss in losses:
        gap = _loss_gap(loss.buffer_index, per_buffer, etl.start, etl.end)
        enriched_losses.append(replace(loss, gap=gap))
        if gap is not None:
            derived_gaps.append(
                RecordGap(
                    interval=gap,
                    reason=f"ETW buffer {loss.buffer_index} declares {'/'.join(loss.flags)}",
                    source="buffer-loss",
                )
            )
        else:
            warnings.append(
                f"buffer {loss.buffer_index} declares {'/'.join(loss.flags)} but has no usable adjacent timestamps"
            )

    events_lost = _logfile_counter(etl, "EventsLost")
    buffers_lost = _logfile_counter(etl, "BufferLost")
    if (events_lost or buffers_lost) and not derived_gaps:
        warnings.append(
            f"logfile header declares EventsLost={events_lost}, BufferLost={buffers_lost} "
            "without a locatable buffer gap"
        )

    return EtlEvidence(
        file_start=etl.start,
        file_end=etl.end,
        buffers_written=etl.logfile_header.buffers_written,
        events=tuple(events),
        buffer_losses=tuple(enriched_losses),
        derived_gaps=tuple(derived_gaps),
        events_lost=events_lost,
        buffers_lost=buffers_lost,
        warnings=tuple(warnings),
    )


def verify(
    evidence: EtlEvidence,
    coverage: Coverage,
    lifecycles: Sequence[Lifecycle],
) -> tuple[LifecycleFinding, ...]:
    """Verify each lifecycle against the evidence and coverage inputs."""
    return tuple(_verify_lifecycle(evidence, coverage, lifecycle) for lifecycle in lifecycles)


def build_report(
    label: str,
    etl_name: str,
    evidence: EtlEvidence,
    coverage: Coverage,
    lifecycles: Sequence[Lifecycle],
) -> TestimonyReport:
    """Build a report from already-read evidence and caller inputs."""
    return TestimonyReport(
        label=label,
        etl_name=etl_name,
        coverage=coverage,
        evidence=evidence,
        lifecycles=verify(evidence, coverage, lifecycles),
    )


def _verify_lifecycle(evidence: EtlEvidence, coverage: Coverage, lifecycle: Lifecycle) -> LifecycleFinding:
    notes: list[str] = []
    start, start_matches = _match_event(evidence.events, lifecycle, lifecycle.start_event_id, lifecycle.start_at)
    stop, stop_matches = _match_event(evidence.events, lifecycle, lifecycle.stop_event_id, lifecycle.stop_at)

    if start_matches > 1:
        notes.append(f"{start_matches} start candidates matched; selected {start.record_no}" if start else "")
    if stop_matches > 1:
        notes.append(f"{stop_matches} stop candidates matched; selected {stop.record_no}" if stop else "")

    problems: list[MissingRecord] = []
    if start is None:
        problems.append(
            _missing_record(
                coverage,
                lifecycle,
                role="start",
                other=stop,
            )
        )
    if stop is None:
        problems.append(
            _missing_record(
                coverage,
                lifecycle,
                role="stop",
                other=start,
            )
        )

    for role, event in (("start", start), ("stop", stop)):
        if event is None:
            continue
        point = TimeRange(event.timestamp, event.timestamp + _POINT)
        partition = coverage.partition(lifecycle.provider_id, point)
        material_blockers = [
            blocker
            for blocker in partition.blockers
            if not (blocker.kind is BlockKind.RECORD_GAP and blocker.interval.start == event.timestamp)
        ]
        if material_blockers:
            notes.append(
                f"observed {role} at {_fmt_dt(event.timestamp)} lies in a blind window; "
                "the caller-confirmed coverage conflicts with the record"
            )

    return LifecycleFinding(
        lifecycle=lifecycle,
        start=start,
        stop=stop,
        problems=tuple(problems),
        notes=tuple(note for note in notes if note),
    )


def _missing_record(coverage: Coverage, lifecycle: Lifecycle, role: str, other: ObservedEvent | None) -> MissingRecord:
    event_id = lifecycle.start_event_id if role == "start" else lifecycle.stop_event_id
    expected_at = lifecycle.start_at if role == "start" else lifecycle.stop_at
    candidate = _missing_candidate(coverage, lifecycle, role, other)
    partition = coverage.partition(lifecycle.provider_id, candidate)

    if partition.fully_visible:
        verdict = MissingVerdict.CONFIRMED
        owners = ("collection",)
        action = (
            f"候选区间全部可见：请采集方从 buffer/上游 ETW 会话找回 {role} 记录 "
            f"event id={event_id}（ActivityId={_fmt_uuid(lifecycle.correlation_id)}）。"
            "这是覆盖可证的漏采结论。"
        )
    else:
        kinds = {blocker.kind for blocker in partition.blockers}
        owners = _owners_for(kinds)
        verdict = _verdict_for(kinds)
        action = _action_for(kinds, role, event_id, lifecycle)

    return MissingRecord(
        lifecycle=lifecycle.name,
        role=role,
        event_id=event_id,
        expected_at=expected_at,
        candidate=candidate,
        verdict=verdict,
        blockers=partition.blockers,
        owners=owners,
        action=action,
    )


def _missing_candidate(
    coverage: Coverage,
    lifecycle: Lifecycle,
    role: str,
    other: ObservedEvent | None,
) -> tuple[TimeRange, ...]:
    expected_at = lifecycle.start_at if role == "start" else lifecycle.stop_at
    if expected_at is not None:
        return (TimeRange(expected_at, expected_at + _POINT),)

    if role == "start":
        start = coverage.session.start
        end = lifecycle.stop_at or (other.timestamp if other else coverage.session.end)
    else:
        start = lifecycle.start_at or (other.timestamp if other else coverage.session.start)
        end = coverage.session.end

    if end <= start:
        end = start + _POINT
    return (TimeRange(start, end),)


def _owners_for(kinds: set[BlockKind]) -> tuple[str, ...]:
    owners: list[str] = []
    if BlockKind.RECORD_GAP in kinds:
        owners.append("collection")
    if kinds & {BlockKind.SESSION_PAUSED, BlockKind.PROVIDER_DISABLED, BlockKind.OUTSIDE_SESSION}:
        owners.append("service")
    return tuple(owners) or ("unknown",)


def _verdict_for(kinds: set[BlockKind]) -> MissingVerdict:
    if len(kinds) > 1:
        return MissingVerdict.BLIND_MULTIPLE
    if kinds == {BlockKind.SESSION_PAUSED}:
        return MissingVerdict.BLIND_PAUSED
    if kinds == {BlockKind.PROVIDER_DISABLED}:
        return MissingVerdict.BLIND_PROVIDER_OFF
    if kinds == {BlockKind.RECORD_GAP}:
        return MissingVerdict.BLIND_RECORD_GAP
    if kinds == {BlockKind.OUTSIDE_SESSION}:
        return MissingVerdict.BLIND_OUTSIDE_SESSION
    return MissingVerdict.UNKNOWN


def _action_for(kinds: set[BlockKind], role: str, event_id: int, lifecycle: Lifecycle) -> str:
    pieces: list[str] = []
    if BlockKind.SESSION_PAUSED in kinds:
        pieces.append("会话暂停期间 ETW 不应有记录，请服务方从自身日志补录，采集方无源可补")
    if BlockKind.PROVIDER_DISABLED in kinds:
        pieces.append("provider 在该时刻未启用，ETW 不应产生该事件，请服务方从自身日志补录")
    if BlockKind.OUTSIDE_SESSION in kinds:
        pieces.append("候选时刻在确认的会话之外，请服务方补录")
    if BlockKind.RECORD_GAP in kinds:
        pieces.append("记录间隙只能由采集方解释/找回，补齐前不能把未观测记录归因于服务方")
    if not pieces:
        pieces.append("候选区间无法归入已知可见或盲区，需要调用方补充覆盖信息")
    return (
        f"{'; '.join(pieces)}；目标：{role} event id={event_id}（ActivityId={_fmt_uuid(lifecycle.correlation_id)}）。"
    )


def _match_event(
    events: Sequence[ObservedEvent],
    lifecycle: Lifecycle,
    event_id: int,
    at: datetime | None,
) -> tuple[ObservedEvent | None, int]:
    candidates = [
        event for event in events if event.provider_id == lifecycle.provider_id and event.event_id == event_id
    ]
    if lifecycle.correlation_id is not None:
        candidates = [event for event in candidates if event.activity_id == lifecycle.correlation_id]
    if at is not None:
        candidates = [event for event in candidates if abs(event.timestamp - at) <= _MATCH_TOLERANCE]
        candidates.sort(key=lambda event: abs(event.timestamp - at))
    else:
        candidates.sort(key=lambda event: event.timestamp)
    return (candidates[0] if candidates else None), len(candidates)


def _event_id(header: Header) -> int | None:
    event_id = getattr(header, "id", None)
    if event_id is None:
        event_id = getattr(getattr(header, "header", None), "Id", None)
    return event_id


def _buffer_loss_flags(buffer: Buffer) -> tuple[str, ...]:
    flags = int(buffer.header.BufferFlag.value)
    result: list[str] = []
    if flags & int(BufferFlag.EVENTS_LOST.value):
        result.append("EVENTS_LOST")
    if flags & int(BufferFlag.BUFFER_LOST.value):
        result.append("BUFFER_LOST")
    return tuple(result)


def _loss_gap(
    buffer_index: int,
    per_buffer: Sequence[Sequence[ObservedEvent]],
    file_start: datetime,
    file_end: datetime,
) -> TimeRange | None:
    previous = _last_event_before(per_buffer, buffer_index)
    following = _first_event_after(per_buffer, buffer_index)
    start = previous.timestamp if previous else file_start
    end = following.timestamp if following else file_end
    if start >= end:
        return None
    return TimeRange(start, end)


def _last_event_before(per_buffer: Sequence[Sequence[ObservedEvent]], buffer_index: int) -> ObservedEvent | None:
    for index in range(buffer_index - 1, -1, -1):
        if per_buffer[index]:
            return per_buffer[index][-1]
    return None


def _first_event_after(per_buffer: Sequence[Sequence[ObservedEvent]], buffer_index: int) -> ObservedEvent | None:
    for index in range(buffer_index, len(per_buffer)):
        if per_buffer[index]:
            return per_buffer[index][0]
    return None


def _logfile_counter(etl: ETL, name: str) -> int:
    try:
        return int(getattr(etl.logfile_header.header, name))
    except (AttributeError, TypeError, ValueError):
        return 0


def _intersections(base: Iterable[TimeRange], others: Iterable[TimeRange]) -> list[TimeRange]:
    result: list[TimeRange] = []
    for left in base:
        for right in others:
            start = max(left.start, right.start)
            end = min(left.end, right.end)
            if start < end:
                result.append(TimeRange(start, end))
    return _merge(result)


def _subtract(base: Iterable[TimeRange], holes: Iterable[TimeRange]) -> list[TimeRange]:
    result = [part for part in base if not part.empty]
    for hole in holes:
        if hole.empty:
            continue
        next_result: list[TimeRange] = []
        for part in result:
            if hole.end <= part.start or hole.start >= part.end:
                next_result.append(part)
                continue
            if part.start < hole.start:
                next_result.append(TimeRange(part.start, min(hole.start, part.end)))
            if hole.end < part.end:
                next_result.append(TimeRange(max(hole.end, part.start), part.end))
        result = next_result
    return result


def _merge(ranges: Iterable[TimeRange]) -> list[TimeRange]:
    ordered = sorted((part for part in ranges if not part.empty), key=lambda part: (part.start, part.end))
    merged: list[TimeRange] = []
    for part in ordered:
        if merged and part.start <= merged[-1].end:
            if part.end > merged[-1].end:
                merged[-1] = TimeRange(merged[-1].start, part.end)
        else:
            merged.append(part)
    return merged


def _render_report(report: TestimonyReport) -> str:
    lines = [
        f"# 离线生命周期证词核验：{report.label}",
        "",
        "## 输入（调用方确认）",
        "",
        f"- ETL 文件：`{report.etl_name}`",
        "- 时区：调用方输入必须带时区；报告统一换算为 UTC 显示。",
        f"- 会话：{_fmt_ranges((report.coverage.session,))}",
        f"- 提供者启用区间：{_fmt_provider_windows(report.coverage.provider_windows)}",
        f"- 会话暂停：{_fmt_pauses(report.coverage.pauses)}",
        f"- 记录间隙：{_fmt_record_gaps(report.coverage.record_gaps)}",
        "- 正常生命周期配对：" + _fmt_lifecycle_pairs(report.lifecycles),
        "",
        "## dissect.etl 读出的记录",
        "",
        "| # | 时间 (UTC) | Provider | Event ID | Opcode | ActivityId | Buffer/Record |",
        "|---|---|---|---|---|---|---|",
    ]

    for index, event in enumerate(
        sorted(report.evidence.events, key=lambda event: (event.timestamp, event.buffer_index, event.record_index)),
        start=1,
    ):
        lines.append(
            f"| {index} | {_fmt_dt(event.timestamp)} | `{event.provider_id}` | {event.event_id} | "
            f"{event.opcode if event.opcode is not None else '-'} | `{_fmt_uuid(event.activity_id)}` | "
            f"{event.record_no} |"
        )
    if not report.evidence.events:
        lines.append("| - | - | - | - | - | - | - |")

    lines.extend(
        [
            "",
            "说明：buffer 0 的首条 `SystemHeader` 是 logfile header，不参与生命周期配对；它只用于提供文件时间基准。",
            "",
            "### Buffer loss / 记录间隙来源",
            "",
        ]
    )
    if report.evidence.buffer_losses:
        for loss in report.evidence.buffer_losses:
            gap = _fmt_ranges((loss.gap,)) if loss.gap else "无可定位区间"
            lines.append(f"- buffer {loss.buffer_index}: {'/'.join(loss.flags)}，推导间隙 {gap}")
    else:
        lines.append("- 未发现带 `EVENTS_LOST` / `BUFFER_LOST` 标志的 buffer。")
    lines.append(
        f"- logfile header 计数器：EventsLost={report.evidence.events_lost}, BufferLost={report.evidence.buffers_lost}"
    )
    lines.extend(
        [
            "",
            "> 单纯的记录时间间隔不被当作记录间隙；只有调用方声明或 ETW buffer loss 标志才能缩小可见覆盖。",
            "",
            "## 覆盖判定",
            "",
        ]
    )
    lines.extend(
        f"- `{provider}` 可见区间：{_fmt_ranges(report.coverage.visible_ranges(provider))}"
        for provider in _providers(report)
    )
    lines.extend(
        f"- `{provider}` 未启用盲区：{_fmt_ranges(report.coverage.provider_off_ranges(provider))}"
        for provider in _providers(report)
    )
    if report.coverage.pauses:
        lines.append(f"- 暂停盲区：{_fmt_pauses(report.coverage.pauses)}")
    if report.coverage.record_gaps:
        lines.append(f"- 记录间隙盲区：{_fmt_record_gaps(report.coverage.record_gaps)}")
    lines.extend(
        [
            "",
            "判定规则：只有候选时间**全部**落在“会话内 + provider 已启用 + 非暂停 + 非记录间隙”时，"
            "缺失才记为 `missing_confirmed`；否则按盲区独立说明，不把不可见当作漏采。",
            "",
            "## 生命周期对比",
            "",
            "| 生命周期 | start/stop 编号 | 观测 start | 观测 stop | 判定 | 责任 |",
            "|---|---|---|---|---|---|",
        ]
    )
    lines.extend(
        (
            f"| `{finding.lifecycle.name}` | {finding.lifecycle.start_event_id}/{finding.lifecycle.stop_event_id} | "
            f"{_fmt_observed(finding.start)} | {_fmt_observed(finding.stop)} | `{finding.verdict}` | "
            f"{_fmt_owners(finding)} |"
        )
        for finding in report.lifecycles
    )

    for finding in report.lifecycles:
        lines.extend(["", f"### `{finding.lifecycle.name}`", ""])
        lines.append(
            f"- Provider：`{finding.lifecycle.provider_id}`；ActivityId："
            f"`{_fmt_uuid(finding.lifecycle.correlation_id)}`"
        )
        lines.append(
            f"- 服务方口述时间：start={_fmt_dt(finding.lifecycle.start_at)}, stop={_fmt_dt(finding.lifecycle.stop_at)}"
        )
        lines.append(f"- ETL 观测：start={_fmt_observed(finding.start)}；stop={_fmt_observed(finding.stop)}")
        if not finding.problems:
            lines.append("- 判定：`paired`，start/stop 均出现，无需补录。")
        for problem in finding.problems:
            if problem.verdict is MissingVerdict.CONFIRMED:
                lines.append(f"- 缺失（覆盖可证）：{problem.role} event id={problem.event_id}")
            else:
                lines.append(
                    f"- 未观测到（盲区，不判缺失）：{problem.role} event id={problem.event_id}，"
                    f"判定 `{problem.verdict.value}`"
                )
            lines.append(f"- 候选区间：{_fmt_ranges(problem.candidate)}")
            if problem.expected_at is None:
                lines.append(
                    "- 注意：未提供服务方精确时间；候选区间以会话起点/已知对端时间为界，"
                    "`missing_confirmed` 依赖该下界成立。"
                )
            if problem.blockers:
                lines.append("- 盲区：" + _fmt_blockers(problem.blockers))
            lines.append(f"- 责任：{', '.join(problem.owners)}")
            lines.append(f"- 动作：{problem.action}")
        lines.extend(f"- 注意：{note}" for note in finding.notes)

    lines.extend(["", "## 应找谁补哪条记录", "", "### 服务方补录", ""])
    service_problems = _problems_by_owner(report, "service")
    if service_problems:
        for finding, problem in service_problems:
            lines.append(
                f"- `{finding.lifecycle.name}` 的 **{problem.role}** event id={problem.event_id}，"
                f"ActivityId=`{_fmt_uuid(finding.lifecycle.correlation_id)}`，"
                f"期望时间={_fmt_dt(problem.expected_at)}；原因：{problem.verdict.value}。"
            )
    else:
        lines.append("- 无。")

    lines.extend(["", "### 采集方补录/解释", ""])
    collection_problems = _problems_by_owner(report, "collection")
    if collection_problems:
        for finding, problem in collection_problems:
            if problem.verdict is MissingVerdict.CONFIRMED:
                kind = "覆盖可证，只能找采集方找回"
            else:
                kind = "记录间隙，只能找采集方解释/找回"
            lines.append(
                f"- `{finding.lifecycle.name}` 的 **{problem.role}** event id={problem.event_id}，"
                f"ActivityId=`{_fmt_uuid(finding.lifecycle.correlation_id)}`，"
                f"期望时间={_fmt_dt(problem.expected_at)}；{kind}。"
            )
    else:
        lines.append("- 无。")

    lines.extend(["", "## 结论", ""])
    confirmed = [
        (finding, problem)
        for finding in report.lifecycles
        for problem in finding.problems
        if problem.verdict is MissingVerdict.CONFIRMED
    ]
    blind = [
        (finding, problem)
        for finding in report.lifecycles
        for problem in finding.problems
        if problem.verdict is not MissingVerdict.CONFIRMED
    ]
    lines.append(f"- 覆盖可证的缺失：{len(confirmed)} 条；只能找采集方。")
    lines.append(
        f"- 落在盲区的未观测记录：{len(blind)} 条；按暂停/间隙/provider 未启用分别找服务方或采集方，不能合并归因。"
    )
    if any(problem.expected_at is None for finding in report.lifecycles for problem in finding.problems):
        lines.append(
            "- 有缺失记录没有服务方精确时间：候选区间只覆盖调用方确认的下界到已知对端；"
            "若服务方可能在更早时间启动，应先向服务方确认时间再判定。"
        )
    if report.evidence.warnings:
        lines.append("- 读取警告：" + "；".join(report.evidence.warnings))
    lines.append("")
    return "\n".join(lines)


def _problems_by_owner(report: TestimonyReport, owner: str) -> list[tuple[LifecycleFinding, MissingRecord]]:
    return [
        (finding, problem) for finding in report.lifecycles for problem in finding.problems if owner in problem.owners
    ]


def _providers(report: TestimonyReport) -> list[UUID]:
    return list(dict.fromkeys(finding.lifecycle.provider_id for finding in report.lifecycles))


def _fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "-"
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _fmt_uuid(value: UUID | None) -> str:
    return str(value) if value is not None else "-"


def _fmt_ranges(ranges: Iterable[TimeRange | None]) -> str:
    rendered = []
    for part in ranges:
        if part is None:
            continue
        if part.end - part.start <= _POINT:
            rendered.append(f"@{_fmt_dt(part.start)}")
        else:
            rendered.append(f"[{_fmt_dt(part.start)}, {_fmt_dt(part.end)})")
    return ", ".join(rendered) if rendered else "-（空）"


def _fmt_provider_windows(windows: Iterable[ProviderWindow]) -> str:
    rendered = [
        f"`{window.provider_id}` {_fmt_ranges((window.interval,))}" + (f"（{window.label}）" if window.label else "")
        for window in windows
    ]
    return "；".join(rendered) if rendered else "-（未提供）"


def _fmt_pauses(pauses: Iterable[Pause]) -> str:
    rendered = [f"{_fmt_ranges((pause.interval,))}（{pause.reason}）" for pause in pauses]
    return "；".join(rendered) if rendered else "无"


def _fmt_record_gaps(gaps: Iterable[RecordGap]) -> str:
    rendered = [f"{_fmt_ranges((gap.interval,))}（{gap.reason}; {gap.source}）" for gap in gaps]
    return "；".join(rendered) if rendered else "无"


def _fmt_lifecycle_pairs(findings: Iterable[LifecycleFinding]) -> str:
    rendered = [
        f"`{finding.lifecycle.name}`: start={finding.lifecycle.start_event_id}, stop={finding.lifecycle.stop_event_id}"
        for finding in findings
    ]
    return "；".join(rendered) if rendered else "-（未提供）"


def _fmt_observed(event: ObservedEvent | None) -> str:
    if event is None:
        return "**未观测到**"
    return f"{event.record_no} @ {_fmt_dt(event.timestamp)}"


def _fmt_owners(finding: LifecycleFinding) -> str:
    owners = sorted({owner for problem in finding.problems for owner in problem.owners})
    return ", ".join(owners) if owners else "-"


def _fmt_blockers(blockers: Iterable[Blocker]) -> str:
    rendered = [f"{blocker.kind.value} {_fmt_ranges((blocker.interval,))}（{blocker.reason}）" for blocker in blockers]
    return "；".join(rendered)
