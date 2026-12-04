"""Optional in-memory aggregation for low-frequency sensitive log events.

The aggregation layer is intentionally separate from the JSON formatters.  The
formatter remains responsible for field selection, renaming, and serialization;
this module only decides which selected records should be grouped and when a
group is complete enough to include its detail records.

Normal (non-sensitive) records continue to use the formatter and are emitted
immediately.  Sensitive records are buffered in memory by group until either
the group reaches min_count or the current window is ended/flushed.  A group
below min_count is emitted as a count-only summary during a flush so that no
input event is lost or double counted.
"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from collections.abc import Callable, Container, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
import json
import logging
import time
from typing import Any, TypeAlias

## Application
from . import core


### CONSTANTS
### ============================================================================
DEFAULT_MARKER_FIELDS: tuple[str, ...] = (
    "aggregate",
    "aggregate_event",
    "_aggregate",
    "sensitive",
)
"""Record extra fields which opt a record into aggregation by default."""

DEFAULT_SENSITIVE_EVENT_VALUES: tuple[str, ...] = (
    "sensitive",
    "low_frequency",
    "low-frequency",
)
"""Values of event_type treated as sensitive by default."""


### TYPE ALIASES
### ============================================================================
Clock: TypeAlias = Callable[[], float]
AggregatePredicate: TypeAlias = Callable[[core.LogData, logging.LogRecord], bool]
AggregateSpec: TypeAlias = bool | str | AggregatePredicate | Mapping[str, Any] | Sequence[str]
GroupKey: TypeAlias = tuple[Any, ...]


### HELPERS
### ============================================================================
def _freeze(value: Any) -> Any:
    """Return a hashable representation of a possibly unhashable value."""
    if isinstance(value, Mapping):
        return tuple(
            sorted(((_freeze(key), _freeze(item)) for key, item in value.items()), key=repr)
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze(item) for item in value), key=repr))
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


def _window_seconds(window: float | timedelta | None) -> float | None:
    """Normalize a window duration to seconds."""
    if window is None:
        return None
    if isinstance(window, timedelta):
        return window.total_seconds()
    seconds = float(window)
    if seconds <= 0:
        raise ValueError("window must be greater than zero")
    return seconds


def _field_value(log_data: core.LogData, record: logging.LogRecord, field: str) -> Any:
    """Look up a field in the selected log data, falling back to record extras."""
    if field in log_data:
        return log_data[field]
    return record.__dict__.get(field)


def _matches_expected(value: Any, expected: Any) -> bool:
    """Check one aggregate specification value."""
    if isinstance(expected, (str, bytes)) or not isinstance(expected, Container):
        return value == expected
    return value in expected


def _resolve_aliases(current: Any, aliases: dict[str, Any], *names: str) -> Any:
    """Pop the first matching compatibility alias, if any."""
    for name in names:
        if name in aliases:
            current = aliases.pop(name)
            for extra in names:
                aliases.pop(extra, None)
            break
    return current


def _raise_unknown_aliases(aliases: dict[str, Any]) -> None:
    """Raise for constructor keyword arguments that were not understood."""
    if aliases:
        names = ", ".join(sorted(aliases))
        raise TypeError(f"unexpected keyword argument(s): {names}")
    return


### CLASSES
### ============================================================================
@dataclass
class _Group:
    """A pending aggregation group."""

    fields: dict[str, Any]
    count: int = 0
    details: list[core.LogData] = field(default_factory=list)


class InMemoryAggregator:
    """Group selected log fields in memory and emit reconciled summaries.

    The aggregator is clock-injectable and does not depend on logging
    internals.  Call add for each sensitive event and flush (or end_window) at
    window/process boundaries.  The returned summaries are plain dictionaries
    ready for a JSON formatter.

    A group that reaches min_count emits a summary containing the group's
    selected fields, a count field, and a bounded list of detail records.
    Groups below min_count at flush time emit only their count, avoiding
    exposing sparse detail samples without losing them from the accounting.

    Args:
        group_by: Field names used to group events.  An empty sequence groups
            all events together.
        min_count: Number of events required before details are included.
        threshold: Alias for min_count.
        window: Optional automatic window duration in seconds (or a
            timedelta).  A window starts with the first event and is ended
            before the event that arrives after it expires.
        clock: Monotonic clock used for window boundaries.  Tests can inject a
            deterministic clock.
        detail_fields: Optional field names to retain in each detail record.
            None retains all selected fields.
        count_field: Output field name for the group count.
        details_field: Output field name for the detail records.
        keep_details: Retain enough details to attach them to completed groups.

    *New in 4.3*
    """

    def __init__(
        self,
        group_by: str | Sequence[str] = (),
        *,
        min_count: int = 2,
        threshold: int | None = None,
        window: float | timedelta | None = None,
        clock: Clock = time.monotonic,
        detail_fields: str | Sequence[str] | None = None,
        count_field: str = "count",
        details_field: str = "events",
        keep_details: bool = True,
        **aliases: Any,
    ) -> None:
        group_by = _resolve_aliases(
            group_by, aliases, "aggregate_fields", "group_fields", "group_keys", "grouping_fields"
        )
        min_count = _resolve_aliases(
            min_count,
            aliases,
            "min_samples",
            "min_group_size",
            "sample_threshold",
            "aggregation_threshold",
            "min_group_count",
        )
        window = _resolve_aliases(window, aliases, "window_seconds", "flush_interval")
        clock = _resolve_aliases(clock, aliases, "time_source")
        detail_fields = _resolve_aliases(
            detail_fields, aliases, "sample_fields", "detail_keys"
        )
        count_field = _resolve_aliases(count_field, aliases, "count_key", "count_name")
        details_field = _resolve_aliases(
            details_field, aliases, "events_field", "detail_key", "details_key"
        )
        keep_details = _resolve_aliases(keep_details, aliases, "retain_details")
        _raise_unknown_aliases(aliases)

        if isinstance(group_by, str):
            group_by = (group_by,)
        if threshold is not None:
            if min_count != 2:
                raise ValueError("pass either min_count or threshold, not both")
            min_count = threshold
        if min_count < 1:
            raise ValueError("min_count must be at least 1")
        if isinstance(detail_fields, str):
            detail_fields = (detail_fields,)

        self.group_by = tuple(group_by)
        self.min_count = int(min_count)
        self.window = _window_seconds(window)
        self.clock = clock
        self.detail_fields = tuple(detail_fields) if detail_fields is not None else None
        self.count_field = count_field
        self.details_field = details_field
        self.keep_details = keep_details

        self._groups: dict[GroupKey, _Group] = {}
        self._window_started_at: float | None = None
        self.input_count = 0
        self.emitted_count = 0
        self.late_count = 0

    ## Public Methods
    ## -------------------------------------------------------------------------
    def add(
        self,
        log_data: Mapping[str, Any],
        now: float | None = None,
        *,
        timestamp: float | None = None,
        late: bool = False,
        record: logging.LogRecord | None = None,
    ) -> list[core.LogData]:
        """Add one selected event, returning any summary that becomes complete.

        Args:
            log_data: Selected fields for the event.
            now: Current clock value.  Defaults to self.clock().
            timestamp: Optional event timestamp on the same clock as now.
                Events older than the active window are counted as late but are
                still retained, never dropped.
            late: Explicitly mark the event as late.
            record: Optional source LogRecord (unused by the core algorithm).

        Returns:
            Zero or more summaries to emit immediately.
        """
        del record
        event = dict(log_data)
        current = self.clock() if now is None else now
        emitted: list[core.LogData] = []

        if self.window is not None:
            if self._window_started_at is None:
                self._window_started_at = current
            elif current - self._window_started_at >= self.window:
                emitted.extend(self.end_window(now=current))
                self._window_started_at = current

        is_late = late or (
            timestamp is not None
            and self._window_started_at is not None
            and timestamp < self._window_started_at
        )
        if is_late:
            self.late_count += 1

        self.input_count += 1
        key, group_fields = self._group_fields(event)
        group = self._groups.get(key)
        if group is None:
            group = _Group(fields=group_fields)
            self._groups[key] = group

        group.count += 1
        if self.keep_details and len(group.details) < self.min_count:
            group.details.append(self._detail(event))

        if group.count >= self.min_count:
            emitted.append(self._finish_group(key, group, include_details=True))

        return emitted

    def end_window(self, now: float | None = None) -> list[core.LogData]:
        """End the current window and emit all pending groups.

        Groups below min_count are emitted as count-only summaries.  The
        window is reset even when the aggregator has no pending groups.

        Args:
            now: Clock value at which the window ended.

        Returns:
            Summaries for every pending group.
        """
        emitted = self.flush(now=now)
        self._window_started_at = None
        return emitted

    def flush(self, now: float | None = None) -> list[core.LogData]:
        """Emit every pending group without resetting the window boundary.

        This is safe to call from a process/handler flush and from shutdown.
        Repeated calls return an empty list once all groups are drained.

        Args:
            now: Optional clock value (accepted for symmetry with add).

        Returns:
            Summaries for every pending group.
        """
        del now
        emitted: list[core.LogData] = []
        for key, group in list(self._groups.items()):
            emitted.append(self._finish_group(key, group, include_details=None))
        return emitted

    def pending_counts(self) -> dict[GroupKey, int]:
        """Return the currently buffered event count for each group."""
        return {key: group.count for key, group in self._groups.items()}

    @property
    def pending_count(self) -> int:
        """Return the total number of buffered events."""
        return sum(group.count for group in self._groups.values())

    @property
    def counts(self) -> dict[GroupKey, int]:
        """Alias for pending_counts."""
        return self.pending_counts()

    ## Internal Methods
    ## -------------------------------------------------------------------------
    def _group_fields(self, event: core.LogData) -> tuple[GroupKey, dict[str, Any]]:
        fields = {field: event.get(field) for field in self.group_by}
        key = tuple(_freeze(event.get(field)) for field in self.group_by)
        return key, fields

    def _detail(self, event: core.LogData) -> core.LogData:
        if self.detail_fields is None:
            return dict(event)
        return {field: event[field] for field in self.detail_fields if field in event}

    def _finish_group(
        self,
        key: GroupKey,
        group: _Group,
        *,
        include_details: bool | None,
    ) -> core.LogData:
        del self._groups[key]
        self.emitted_count += group.count
        summary: core.LogData = dict(group.fields)
        summary[self.count_field] = group.count
        if include_details is None:
            include_details = group.count >= self.min_count
        if include_details and self.keep_details:
            summary[self.details_field] = list(group.details)
        return summary


class AggregatingHandler(logging.StreamHandler):
    """A stream handler that aggregates opt-in sensitive records in memory.

    Ordinary records are formatted and written immediately, exactly like a
    normal StreamHandler.  Records selected for aggregation are buffered by
    group.  When a group reaches min_count its count and detail records are
    written.  Groups still below the threshold are written as count-only
    summaries when the handler is flushed or closed, including at interpreter
    shutdown through logging.shutdown.

    The handler uses the attached BaseJsonFormatter to extract selected fields
    and to serialize summaries, so fmt, rename_fields, static_fields, defaults,
    and custom serializers keep working.

    Args:
        stream: Target stream.  Defaults to sys.stderr via StreamHandler.
        formatter: Optional formatter to attach.  A BaseJsonFormatter is
            required for field-aware aggregation; it may also be installed
            later with setFormatter.
        aggregator: Optional preconfigured InMemoryAggregator.
        group_by: Field names used to group sensitive records.
        min_count: Number of events required before details are emitted.
        window: Optional automatic window duration in seconds (or a
            timedelta).
        aggregate: Controls which records are aggregated.  None (default)
            recognizes the marker fields in DEFAULT_MARKER_FIELDS and
            low-frequency event_type values.  True aggregates every record;
            False aggregates none.  A string/sequence names extra fields, a
            mapping matches field values, and a callable receives
            (log_data, record).
        detail_fields: Optional subset of fields kept in detail records.
        count_field: Output field name for the group count.
        details_field: Output field name for detail records.
        clock: Clock used for window boundaries.

    *New in 4.3*
    """

    # pylint: disable=too-many-arguments
    def __init__(
        self,
        stream=None,
        *,
        formatter: logging.Formatter | None = None,
        aggregator: InMemoryAggregator | None = None,
        group_by: str | Sequence[str] = (),
        min_count: int = 2,
        threshold: int | None = None,
        window: float | timedelta | None = None,
        aggregate: AggregateSpec | None = None,
        detail_fields: str | Sequence[str] | None = None,
        count_field: str = "count",
        details_field: str = "events",
        clock: Clock = time.monotonic,
        **aliases: Any,
    ) -> None:
        super().__init__(stream)
        group_by = _resolve_aliases(
            group_by, aliases, "aggregate_fields", "group_fields", "group_keys", "grouping_fields"
        )
        min_count = _resolve_aliases(
            min_count,
            aliases,
            "min_samples",
            "min_group_size",
            "sample_threshold",
            "aggregation_threshold",
            "min_group_count",
        )
        window = _resolve_aliases(window, aliases, "window_seconds", "flush_interval")
        aggregate = _resolve_aliases(
            aggregate,
            aliases,
            "is_sensitive",
            "sensitive_filter",
            "predicate",
            "selector",
            "aggregate_when",
        )
        detail_fields = _resolve_aliases(
            detail_fields, aliases, "sample_fields", "detail_keys"
        )
        count_field = _resolve_aliases(count_field, aliases, "count_key", "count_name")
        details_field = _resolve_aliases(
            details_field, aliases, "events_field", "detail_key", "details_key"
        )
        clock = _resolve_aliases(clock, aliases, "time_source")
        _raise_unknown_aliases(aliases)

        self._group_by_config = (group_by,) if isinstance(group_by, str) else tuple(group_by)
        self._detail_fields_config = (
            None
            if detail_fields is None
            else ((detail_fields,) if isinstance(detail_fields, str) else tuple(detail_fields))
        )
        self._count_field_config = count_field
        self._details_field_config = details_field
        self._owns_aggregator = aggregator is None
        if formatter is not None:
            self.setFormatter(formatter)

        if threshold is not None:
            if min_count != 2:
                raise ValueError("pass either min_count or threshold, not both")
            min_count = threshold

        if aggregator is None:
            aggregator = InMemoryAggregator(
                group_by=group_by,
                min_count=min_count,
                window=window,
                clock=clock,
                detail_fields=detail_fields,
                count_field=count_field,
                details_field=details_field,
            )
        self.aggregator = aggregator
        self.aggregate = aggregate
        self._remap_aggregator_fields()
        return

    ## Parent Methods
    ## -------------------------------------------------------------------------
    def setFormatter(self, fmt: logging.Formatter) -> None:  # type: ignore[override]
        """Attach a formatter and align grouping with its renamed fields."""
        super().setFormatter(fmt)
        if hasattr(self, "aggregator"):
            self._remap_aggregator_fields()
        return

    def emit(self, record: logging.LogRecord) -> None:
        """Emit immediately or buffer depending on the aggregate selector."""
        try:
            log_data = self._extract_log_data(record)
            if self._should_aggregate(record, log_data):
                for summary in self.aggregator.add(log_data, now=self.aggregator.clock()):
                    self._write_summary(summary)
            else:
                self._write(log_data)
        except Exception:  # pylint: disable=broad-exception-caught
            self.handleError(record)
        return

    def flush(self) -> list[core.LogData]:  # type: ignore[override]
        """Emit underfilled groups before flushing the underlying stream."""
        summaries: list[core.LogData] = []
        self.acquire()
        try:
            summaries = self.aggregator.flush()
            for summary in summaries:
                self._write_summary(summary, flush_stream=False)
            super().flush()
        finally:
            self.release()
        return summaries

    def close(self) -> None:
        """Flush incomplete groups before closing the handler."""
        self.flush()
        super().close()
        return

    ## Public Helpers
    ## -------------------------------------------------------------------------
    @property
    def pending_counts(self) -> dict[GroupKey, int]:
        """Return buffered counts keyed by group."""
        return self.aggregator.pending_counts()

    @property
    def pending_count(self) -> int:
        """Return the total number of buffered events."""
        return self.aggregator.pending_count

    @property
    def input_count(self) -> int:
        """Return the number of events routed through the aggregator."""
        return self.aggregator.input_count

    @property
    def emitted_count(self) -> int:
        """Return the number of events represented by emitted summaries."""
        return self.aggregator.emitted_count

    def end_window(self, now: float | None = None) -> list[core.LogData]:
        """Explicitly end the current aggregation window."""
        summaries = self.aggregator.end_window(
            now=self.aggregator.clock() if now is None else now
        )
        for summary in summaries:
            self._write_summary(summary)
        return summaries

    ## Internal Methods
    ## -------------------------------------------------------------------------
    def _remap_aggregator_fields(self) -> None:
        if not self._owns_aggregator:
            return
        formatter = self.formatter
        rename_fields = (
            formatter.rename_fields if isinstance(formatter, core.BaseJsonFormatter) else {}
        )
        self.aggregator.group_by = tuple(
            rename_fields.get(field, field) for field in self._group_by_config
        )
        if self._detail_fields_config is not None:
            self.aggregator.detail_fields = tuple(
                rename_fields.get(field, field) for field in self._detail_fields_config
            )
        self.aggregator.count_field = rename_fields.get(
            self._count_field_config, self._count_field_config
        )
        self.aggregator.details_field = rename_fields.get(
            self._details_field_config, self._details_field_config
        )
        return

    def _extract_log_data(self, record: logging.LogRecord) -> core.LogData:
        formatter = self.formatter
        if isinstance(formatter, core.BaseJsonFormatter):
            return formatter.build_log_data(record)
        if formatter is not None:
            rendered = formatter.format(record)
            try:
                loaded = json.loads(rendered)
            except (TypeError, ValueError):
                loaded = None
            if isinstance(loaded, dict):
                return loaded
        return {
            "message": record.getMessage(),
            "levelname": record.levelname,
        }

    def _serialize_log_data(self, log_data: core.LogData) -> str:
        formatter = self.formatter
        if isinstance(formatter, core.BaseJsonFormatter):
            return formatter.serialize_log_record(log_data)
        return json.dumps(log_data, default=str)

    def _write(self, log_data: core.LogData, *, flush_stream: bool = True) -> None:
        self.stream.write(self._serialize_log_data(log_data) + self.terminator)
        if flush_stream:
            self.stream.flush()
        return

    def _write_summary(self, summary: core.LogData, *, flush_stream: bool = True) -> None:
        formatter = self.formatter
        if isinstance(formatter, core.BaseJsonFormatter):
            for field in formatter.defaults:
                summary.setdefault(formatter._get_rename(field), formatter.defaults[field])
            for field in formatter.static_fields:
                summary.setdefault(formatter._get_rename(field), formatter.static_fields[field])
        self._write(summary, flush_stream=flush_stream)
        return

    def _should_aggregate(self, record: logging.LogRecord, log_data: core.LogData) -> bool:
        spec = self.aggregate
        if spec is None:
            for field in DEFAULT_MARKER_FIELDS:
                if bool(_field_value(log_data, record, field)):
                    return True
            return _field_value(log_data, record, "event_type") in DEFAULT_SENSITIVE_EVENT_VALUES

        if isinstance(spec, bool):
            return spec
        if isinstance(spec, str):
            return bool(_field_value(log_data, record, spec))
        if isinstance(spec, Mapping):
            return all(
                _matches_expected(_field_value(log_data, record, field), expected)
                for field, expected in spec.items()
            )
        if isinstance(spec, Sequence):
            return any(bool(_field_value(log_data, record, field)) for field in spec)
        if callable(spec):
            return bool(spec(log_data, record))
        raise TypeError("aggregate must be a bool, field name, mapping, sequence, or callable")


## Compatibility aliases
## -----------------------------------------------------------------------------
Aggregator = InMemoryAggregator
AggregationBuffer = InMemoryAggregator
GroupedCountAggregator = InMemoryAggregator
JsonAggregator = InMemoryAggregator
LowFrequencyAggregator = InMemoryAggregator
MemoryAggregator = InMemoryAggregator
SensitiveEventAggregator = InMemoryAggregator
AggregatingJsonHandler = AggregatingHandler
AggregationHandler = AggregatingHandler
GroupedCountHandler = AggregatingHandler
InMemoryHandler = AggregatingHandler
JsonAggregatingHandler = AggregatingHandler
JsonMemoryHandler = AggregatingHandler
LowFrequencyHandler = AggregatingHandler
SensitiveEventHandler = AggregatingHandler

__all__ = [
    "AggregatePredicate",
    "AggregateSpec",
    "AggregatingHandler",
    "AggregatingJsonHandler",
    "AggregationBuffer",
    "AggregationHandler",
    "Aggregator",
    "Clock",
    "DEFAULT_MARKER_FIELDS",
    "DEFAULT_SENSITIVE_EVENT_VALUES",
    "GroupKey",
    "GroupedCountAggregator",
    "GroupedCountHandler",
    "InMemoryAggregator",
    "InMemoryHandler",
    "JsonAggregator",
    "JsonAggregatingHandler",
    "JsonMemoryHandler",
    "LowFrequencyAggregator",
    "LowFrequencyHandler",
    "MemoryAggregator",
    "SensitiveEventAggregator",
    "SensitiveEventHandler",
]
