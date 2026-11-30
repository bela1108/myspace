import json
import shutil
from datetime import datetime, timedelta, timezone

from Evtx.Correlation import (
    CorrelationPlan,
    EvidenceEvent,
    EvidenceSource,
    RoleSelector,
    TimeInterval,
    correlate,
    load_correlation_manifest,
    load_evtx_source,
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
        system={"Provider": "TaskScheduler", "Channel": "TaskScheduler/Operational"},
        record_id=record_id,
    )


def plan(instance_id="TaskInstanceId"):
    return CorrelationPlan(
        roles={
            "start": RoleSelector(event_ids=[100], fields={"TaskName": TASK}),
            "process": RoleSelector(event_ids=[200], fields={"TaskName": TASK}),
            "finish": RoleSelector(event_ids=[201], fields={"TaskName": TASK}),
        },
        instance_id=instance_id,
        task_name_field="TaskName",
    )


def test_interleaved_instances_keep_the_unproven_end():
    capture_a = EvidenceSource(
        source_id="capture-a",
        arrival_order=1,
        events=[
            event(0, 100, "run-1", "a-1"),
            event(30, 100, "run-2", "a-2"),
            event(60, 200, "run-1", "a-3"),
            event(120, 200, "run-2", "a-4"),
        ],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=4)),
            TimeInterval(START + timedelta(minutes=5, seconds=30), START + timedelta(minutes=7)),
        ],
    )
    capture_b = EvidenceSource(
        source_id="capture-b",
        arrival_order=2,
        events=[event(360, 201, "run-1", "b-1", Result="Succeeded")],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=2, seconds=30)),
            TimeInterval(START + timedelta(minutes=6), START + timedelta(minutes=7)),
        ],
    )

    report = correlate([capture_a, capture_b], plan())

    assert [chain.instance_id for chain in report.chains] == ["run-1", "run-2"]
    run_1 = report.chain("run-1")
    run_2 = report.chain("run-2")
    assert run_1 is not None and run_1.end_proven and run_1.end_state == "proven"
    assert run_2 is not None and not run_2.end_proven and run_2.end_state == "open"
    assert run_2.missing_roles == ("finish",)
    assert run_2.unproven_end is not None
    assert run_2.unproven_end.last_proven_role == "process"
    assert run_2.unproven_end.last_proven_time == START + timedelta(seconds=120)
    assert "UNPROVEN END after process @ 2026-11-30T10:02:00Z" in report.render()
    assert json.loads(json.dumps(report.as_dict()))["instances"][1]["end_state"] == "open"


def test_completion_of_next_instance_is_not_backfilled():
    # If the engine joined by task name and chronology, run-2's finish would
    # become the earliest available terminal for run-1.  It must not.
    source = EvidenceSource(
        source_id="capture",
        events=[
            event(0, 100, "run-1", "1"),
            event(30, 100, "run-2", "2"),
            event(60, 201, "run-2", "3", Result="Succeeded"),
        ],
    )

    report = correlate([source], plan())

    run_1 = report.chain("run-1")
    run_2 = report.chain("run-2")
    assert run_1 is not None and not run_1.end_proven
    assert run_2 is not None and run_2.end_proven
    assert [observation.role for observation in run_1.observations] == ["start"]


def test_terminal_without_instance_id_stays_unattributed():
    source = EvidenceSource(
        source_id="capture",
        events=[
            event(0, 100, "run-1", "1"),
            event(60, 200, "run-1", "2"),
            event(120, 201, "", "3", Result="Succeeded"),
        ],
    )

    report = correlate([source], plan())

    run_1 = report.chain("run-1")
    assert run_1 is not None and not run_1.end_proven
    assert len(report.issues) == 1
    assert report.issues[0].reason == "missing_instance_id"
    assert "missing or empty instance id" in report.render()


def test_late_terminal_is_attached_by_instance_id_not_arrival_order():
    capture_a = EvidenceSource(
        source_id="capture-a",
        arrival_order=1,
        events=[event(0, 100, "run-1", "a-1"), event(30, 100, "run-2", "a-2")],
    )
    capture_b = EvidenceSource(
        source_id="capture-b",
        arrival_order=9,
        events=[event(60, 201, "run-1", "b-1", Result="Succeeded")],
    )

    report = correlate([capture_a, capture_b], plan())

    run_1 = report.chain("run-1")
    run_2 = report.chain("run-2")
    assert run_1 is not None and run_1.end_proven
    assert run_2 is not None and not run_2.end_proven
    finish = run_1.observations[-1]
    assert finish.source_id == "capture-b"
    assert finish.source_arrival == 9
    assert run_1.late_arrivals == (finish,)
    assert "[late-arriving result]" in report.render()


def test_out_of_order_result_placement_uses_instance_id():
    # run-1's completion is written after run-2 has already started.  Reading
    # the file in order and assigning the next completion would give run-1's
    # status to run-2.
    source = EvidenceSource(
        source_id="capture",
        events=[
            event(0, 100, "run-1", "1"),
            event(30, 100, "run-2", "2"),
            event(45, 200, "run-2", "3"),
            event(60, 201, "run-1", "4", Result="Succeeded"),
            event(90, 201, "run-2", "5", Result="Failed"),
        ],
    )

    report = correlate([source], plan())

    run_1 = report.chain("run-1")
    run_2 = report.chain("run-2")
    assert run_1 is not None and run_1.end_proven
    assert run_2 is not None and run_2.end_proven
    assert run_1.observations_for("finish")[0].record_id == "4"
    assert run_2.observations_for("finish")[0].record_id == "5"


def test_per_role_instance_identifier_aliases():
    roles = {
        "start": RoleSelector(event_ids=[100]),
        "finish": RoleSelector(event_ids=[201]),
    }
    start = EvidenceEvent(START, 100, {"RunId": "run-7"}, record_id="1")
    finish = EvidenceEvent(
        START + timedelta(seconds=10),
        201,
        {"ResultInstance": "run-7", "Result": "Succeeded"},
        record_id="2",
    )
    source = EvidenceSource("capture", [start, finish])
    correlation_plan = CorrelationPlan(
        roles=roles,
        instance_id={"start": "RunId", "finish": "ResultInstance"},
    )

    report = correlate([source], correlation_plan)

    assert len(report.chains) == 1
    assert report.chains[0].end_proven


def test_terminal_before_start_does_not_prove_the_end():
    source = EvidenceSource(
        source_id="capture",
        events=[
            event(0, 100, "run-1", "1"),
            event(-30, 201, "run-1", "2", Result="Succeeded"),
        ],
    )

    report = correlate([source], plan())

    run_1 = report.chain("run-1")
    assert run_1 is not None
    assert not run_1.end_proven
    assert run_1.end_state == "conflicted"
    assert run_1.unproven_end is not None
    assert "observed only before the start" in run_1.unproven_end.reason


def test_independent_capture_gaps_are_reported_separately():
    source_a = EvidenceSource(
        "capture-a",
        [event(0, 100, "run-1", "1")],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=4)),
            TimeInterval(START + timedelta(minutes=5, seconds=30), START + timedelta(minutes=7)),
        ],
    )
    source_b = EvidenceSource(
        "capture-b",
        [event(360, 201, "run-1", "2", Result="Succeeded")],
        coverage=[
            TimeInterval(START, START + timedelta(minutes=2, seconds=30)),
            TimeInterval(START + timedelta(minutes=6), START + timedelta(minutes=7)),
        ],
    )

    report = correlate([source_a, source_b], plan())

    gaps = {posture.source_id: posture.gaps for posture in report.sources}
    assert len(gaps["capture-a"]) == 1
    assert len(gaps["capture-b"]) == 1
    assert gaps["capture-a"][0].start == START + timedelta(minutes=4)
    assert gaps["capture-b"][0].start == START + timedelta(minutes=2, seconds=30)
    assert gaps["capture-a"] != gaps["capture-b"]


def test_load_evtx_source_extracts_system_and_event_data(data_path):
    source = load_evtx_source(
        data_path + "/system.evtx",
        source_id="system-capture",
        arrival_order=3,
    )

    assert source.source_id == "system-capture"
    assert source.arrival_order == 3
    assert source.events
    assert all(event.timestamp.tzinfo is not None for event in source.events)

    service_event = next(event for event in source.events if event.event_id == 7036)
    assert service_event.system["Provider"] == "Service Control Manager"
    assert service_event.system["Channel"] == "System"
    assert service_event.data["param1"] == "Windows Modules Installer"
    assert service_event.data["param2"] == "stopped"


def test_correlation_ignores_unrelated_records(data_path):
    source = load_evtx_source(data_path + "/security.evtx", source_id="security")
    correlation_plan = CorrelationPlan(
        roles={"start": RoleSelector(event_ids=[4624])},
        instance_id="TargetLogonId",
    )

    report = correlate([source], correlation_plan)

    assert report.chains
    assert all(chain.end_proven for chain in report.chains)
    assert all(chain.start_proven for chain in report.chains)


def test_manifest_loader_resolves_paths_and_coverage(tmp_path, data_path):
    shutil.copy(data_path + "/system.evtx", tmp_path / "capture-a.evtx")
    manifest = {
        "instance_id": "param1",
        "roles": {"start": {"event_ids": 7036, "provider": "Service Control Manager"}},
        "sources": [
            {
                "id": "capture-a",
                "path": "capture-a.evtx",
                "arrival_order": 4,
                "coverage": [["2012-03-14T04:00:00Z", "2012-03-14T05:00:00Z"]],
            }
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    sources, correlation_plan = load_correlation_manifest(manifest_path)

    assert sources[0].source_id == "capture-a"
    assert sources[0].arrival_order == 4
    assert sources[0].path == str(tmp_path / "capture-a.evtx")
    assert correlation_plan.instance_fields_for("start") == ("param1",)
    assert len(sources[0].coverage) == 1
