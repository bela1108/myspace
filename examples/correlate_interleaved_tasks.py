#!/usr/bin/env python3
"""Two interleaved runs of the same scheduled task, split across captures.

run-1 starts first and finishes late (its terminal record is in capture-b).
run-2 starts 30 seconds later and reaches its process event, but no terminal
record for run-2 was preserved.  Because both runs share the same task name,
a name- or time-based join would be tempted to use run-1's completion for
run-2.  This example keys on ``TaskInstanceId`` instead and reports run-2's
end as not yet evidenced.
"""

from datetime import datetime, timedelta, timezone

from Evtx.Correlation import (
    CorrelationPlan,
    EvidenceEvent,
    EvidenceSource,
    RoleSelector,
    TimeInterval,
    correlate,
)


TASK = "nightly-index"
START = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)


def event(seconds, event_id, instance_id, record_id, **extra):
    data = {"TaskName": TASK, "TaskInstanceId": instance_id}
    data.update(extra)
    return EvidenceEvent(
        timestamp=START + timedelta(seconds=seconds),
        event_id=event_id,
        data=data,
        system={
            "Provider": "Microsoft-Windows-TaskScheduler",
            "Channel": "Microsoft-Windows-TaskScheduler/Operational",
        },
        record_id=record_id,
    )


def main():
    plan = CorrelationPlan(
        roles={
            "start": RoleSelector(event_ids=[100], fields={"TaskName": TASK}),
            "process": RoleSelector(event_ids=[200], fields={"TaskName": TASK}),
            "finish": RoleSelector(event_ids=[201], fields={"TaskName": TASK}),
        },
        instance_id="TaskInstanceId",
        task_name_field="TaskName",
    )

    capture_a = EvidenceSource(
        source_id="capture-a",
        arrival_order=1,
        events=[
            event(0, 100, "run-1", "a-1001"),
            event(30, 100, "run-2", "a-1002"),
            event(60, 200, "run-1", "a-2001"),
            event(120, 200, "run-2", "a-2002"),
        ],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=4)),
            TimeInterval(START + timedelta(minutes=5, seconds=30), START + timedelta(minutes=7)),
        ],
    )
    capture_b = EvidenceSource(
        source_id="capture-b",
        arrival_order=2,
        events=[
            event(360, 201, "run-1", "b-3001", Result="Succeeded"),
        ],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=2, seconds=30)),
            TimeInterval(START + timedelta(minutes=6), START + timedelta(minutes=7)),
        ],
    )

    report = correlate([capture_a, capture_b], plan)
    print(report.render())

    run_1 = report.chain("run-1")
    run_2 = report.chain("run-2")
    assert run_1 is not None and run_1.end_proven
    assert run_2 is not None and not run_2.end_proven
    assert run_2.unproven_end is not None
    assert run_2.unproven_end.last_proven_time == START + timedelta(seconds=120)


if __name__ == "__main__":
    main()
