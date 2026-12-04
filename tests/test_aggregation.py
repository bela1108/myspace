### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from dataclasses import dataclass
import io
import json
import logging
from collections import Counter
from collections.abc import Generator
from typing import Any

## Installed
import pytest

## Application
from pythonjsonlogger.aggregation import AggregatingHandler, InMemoryAggregator
from pythonjsonlogger.json import JsonFormatter


### CONSTANTS
### ============================================================================
SHARED_FIELDS: dict[str, Any] = {
    "tenant": "acme",
    "service": "checkout",
    "region": "eu-west-1",
    "event_type": "request",
    "severity": "info",
    "user_id": "user-000",
}

PUBLIC_EVENTS: list[dict[str, Any]] = [
    {
        **SHARED_FIELDS,
        "event_type": "request",
        "user_id": f"user-{index:03d}",
        "path": f"/orders/{index}",
    }
    for index in range(20)
]

LOW_FREQUENCY_EVENTS: list[dict[str, Any]] = (
    [
        {
            **SHARED_FIELDS,
            "tenant": "acme",
            "event_type": "auth_failure",
            "severity": "warning",
            "user_id": f"user-a-{index}",
            "sensitive": True,
        }
        for index in range(3)
    ]
    + [
        {
            **SHARED_FIELDS,
            "tenant": "acme",
            "event_type": "payment_timeout",
            "severity": "error",
            "user_id": f"user-b-{index}",
            "sensitive": True,
        }
        for index in range(2)
    ]
    + [
        {
            **SHARED_FIELDS,
            "tenant": "globex",
            "event_type": "auth_failure",
            "severity": "warning",
            "user_id": f"user-c-{index}",
            "sensitive": True,
        }
        for index in range(4)
    ]
)


### SETUP
### ============================================================================
@dataclass
class AggregationEnvironment:
    """Logging environment backed by an aggregation handler."""

    logger: logging.Logger
    buffer: io.StringIO
    handler: AggregatingHandler

    def logs(self) -> list[dict[str, Any]]:
        """Parse the JSON lines currently written by the handler."""
        value = self.buffer.getvalue()
        return [json.loads(line) for line in value.splitlines() if line]


_LOGGER_COUNT = 0


@pytest.fixture
def agg_env() -> Generator[AggregationEnvironment]:
    global _LOGGER_COUNT  # pylint: disable=global-statement
    _LOGGER_COUNT += 1
    logger = logging.getLogger(f"pythonjsonlogger.tests.aggregation.{_LOGGER_COUNT}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    buffer = io.StringIO()
    formatter = JsonFormatter(
        fmt=[
            "message",
            "tenant",
            "service",
            "region",
            "event_type",
            "severity",
            "user_id",
            "path",
        ],
        rename_fields={"event_type": "event"},
        static_fields={"pipeline": "ingest"},
    )
    handler = AggregatingHandler(
        buffer,
        formatter=formatter,
        group_by=("tenant", "event_type"),
        min_count=3,
        detail_fields=("tenant", "event_type", "severity", "user_id"),
    )
    logger.addHandler(handler)
    yield AggregationEnvironment(logger=logger, buffer=buffer, handler=handler)
    logger.removeHandler(handler)
    handler.close()
    logger.setLevel(logging.NOTSET)
    buffer.close()
    return


def log_event(logger: logging.Logger, event: dict[str, Any]) -> None:
    """Log an event dictionary without mutating the fixture data."""
    logger.info(dict(event))
    return


### TESTS
### ============================================================================
def test_public_stream_is_immediate_and_low_frequency_groups_reconcile(
    agg_env: AggregationEnvironment,
) -> None:
    for event in PUBLIC_EVENTS:
        log_event(agg_env.logger, event)

    assert len(agg_env.logs()) == len(PUBLIC_EVENTS)

    for event in LOW_FREQUENCY_EVENTS:
        log_event(agg_env.logger, event)

    pre_flush = agg_env.logs()
    summaries = [line for line in pre_flush if "count" in line]
    public_lines = [line for line in pre_flush if "count" not in line]

    assert len(public_lines) == len(PUBLIC_EVENTS)
    assert sum(line["count"] for line in summaries) == 6

    agg_env.handler.flush()
    all_lines = agg_env.logs()
    summaries = [line for line in all_lines if "count" in line]
    public_lines = [line for line in all_lines if "count" not in line]

    assert len(public_lines) == len(PUBLIC_EVENTS)
    assert sum(line["count"] for line in summaries) == len(LOW_FREQUENCY_EVENTS)
    expected_groups = Counter(
        (event["tenant"], event["event_type"]) for event in LOW_FREQUENCY_EVENTS
    )
    actual_groups: Counter[tuple[str, str]] = Counter()
    for line in summaries:
        actual_groups[(line["tenant"], line["event"])] += line["count"]
    assert actual_groups == expected_groups
    assert agg_env.handler.aggregator.input_count == len(LOW_FREQUENCY_EVENTS)
    assert agg_env.handler.aggregator.emitted_count == len(LOW_FREQUENCY_EVENTS)
    assert agg_env.handler.aggregator.pending_count == 0


def test_summary_uses_formatter_field_selection_and_detail_threshold(
    agg_env: AggregationEnvironment,
) -> None:
    for event in LOW_FREQUENCY_EVENTS:
        log_event(agg_env.logger, event)
    agg_env.handler.flush()

    summaries = [line for line in agg_env.logs() if "count" in line]
    completed = [line for line in summaries if line["count"] >= 3]
    incomplete = [line for line in summaries if line["count"] < 3]

    assert completed
    assert incomplete
    assert all(line["pipeline"] == "ingest" for line in summaries)
    assert all("event" in line and "event_type" not in line for line in summaries)
    assert all(len(line["events"]) == line["count"] for line in completed)
    assert all("events" not in line for line in incomplete)
    assert all("sensitive" not in detail for line in completed for detail in line["events"])
    return


def test_window_end_and_late_records_are_not_lost() -> None:
    now = [0.0]

    def clock() -> float:
        return now[0]

    aggregator = InMemoryAggregator(
        group_by=("tenant", "event_type"),
        min_count=3,
        window=10,
        clock=clock,
    )

    emitted = aggregator.add({"tenant": "acme", "event_type": "auth_failure"}, now=0.0)
    assert emitted == []

    now[0] = 10.0
    emitted = aggregator.add({"tenant": "acme", "event_type": "auth_failure"}, now=10.0)
    assert emitted == [{"tenant": "acme", "event_type": "auth_failure", "count": 1}]
    assert aggregator.pending_count == 1

    emitted = aggregator.add(
        {"tenant": "acme", "event_type": "auth_failure"},
        now=11.0,
        timestamp=1.0,
        late=True,
    )
    assert emitted == []
    assert aggregator.late_count == 1

    emitted = aggregator.flush()
    assert emitted == [{"tenant": "acme", "event_type": "auth_failure", "count": 2}]
    assert aggregator.input_count == 3
    assert aggregator.emitted_count == 3
    return


def test_flush_closes_underfilled_groups_without_details() -> None:
    aggregator = InMemoryAggregator(group_by=("tenant",), min_count=4)
    assert aggregator.add({"tenant": "acme", "user_id": "a"}) == []
    assert aggregator.add({"tenant": "acme", "user_id": "b"}) == []
    assert aggregator.add({"tenant": "globex", "user_id": "c"}) == []

    emitted = aggregator.flush()
    assert emitted == [
        {"tenant": "acme", "count": 2},
        {"tenant": "globex", "count": 1},
    ]
    assert aggregator.pending_count == 0
    assert aggregator.input_count == aggregator.emitted_count == 3
    return


def test_close_flushes_underfilled_groups() -> None:
    buffer = io.StringIO()
    handler = AggregatingHandler(
        buffer,
        formatter=JsonFormatter(fmt=["tenant", "event_type"]),
        group_by=("tenant", "event_type"),
        min_count=5,
    )
    handler.handle(
        logging.LogRecord(
            name="test",
            level=logging.WARNING,
            pathname=__file__,
            lineno=0,
            msg={"tenant": "acme", "event_type": "auth_failure", "sensitive": True},
            args=(),
            exc_info=None,
        )
    )
    handler.close()
    output = [json.loads(line) for line in buffer.getvalue().splitlines()]
    assert output == [{"tenant": "acme", "event_type": "auth_failure", "count": 1}]
    return
