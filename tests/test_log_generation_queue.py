from __future__ import annotations

import json
import struct
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from log_generation_queue import (
    BootEvidence,
    EdgeKind,
    Fragment,
    FragmentKind,
    GenerationQueue,
    GenerationStatus,
    HeaderBounds,
    RecordObservation,
    build_demo_queue,
    fragment_from_evt,
    fragment_from_evtx,
    load_queue,
    main,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    import pytest


# Minimal EVT writer so generation scenarios run through the real
# dissect.eventlog EVT parser (header + records + EOF record).


def _wchar(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def _epoch(value: datetime) -> int:
    return int(value.timestamp())


def write_evt(
    path: Path,
    records: list[dict[str, Any]],
    *,
    computer: str = "TEST-PC",
    source: str = "TestApp",
    flags: int = 0,
    oldest: int | None = None,
    current: int | None = None,
) -> Path:
    header_size = 48
    blobs: list[bytes] = []
    for record in records:
        source_blob = _wchar(record.get("source", source))
        computer_blob = _wchar(record.get("computer", computer))
        strings_blob = b"".join(_wchar(text) for text in record.get("strings", []))
        data_blob = record.get("data", b"")
        prefix = source_blob + computer_blob
        string_offset = 56 + len(prefix)
        data_offset = string_offset + len(strings_blob)
        length = data_offset + len(data_blob)
        when = record["time"]
        record_header = struct.pack(
            "<IIIIIIHHHHIIIIII",
            length,
            0,
            int(record["number"]),
            _epoch(when),
            _epoch(when),
            int(record.get("event_id", 1)),
            int(record.get("event_type", 4)),
            len(record.get("strings", [])),
            int(record.get("category", 0)),
            0,
            0,
            string_offset,
            0,
            0,
            len(data_blob),
            data_offset,
        )
        blob = record_header + prefix + strings_blob + data_blob
        assert len(blob) == length
        blobs.append(blob)

    records_region = b"".join(blobs)
    start_offset = header_size
    eof_offset = start_offset + len(records_region)
    first_number = min(int(record["number"]) for record in records)
    last_number = max(int(record["number"]) for record in records)
    oldest_number = first_number if oldest is None else oldest
    current_number = last_number + 1 if current is None else current
    eof = struct.pack(
        "<IIIIIIIIII",
        40,
        0x11111111,
        0x22222222,
        0x33333333,
        0x44444444,
        start_offset,
        eof_offset,
        current_number,
        oldest_number,
        40,
    )
    file_header = struct.pack(
        "<I4sIIIIIIIIII",
        header_size,
        b"LfLe",
        1,
        1,
        start_offset,
        eof_offset,
        current_number,
        oldest_number,
        65536,
        flags,
        604800,
        header_size,
    )
    path.write_bytes(file_header + records_region + eof)
    return path


def _boot_record(number: int, when: datetime, computer: str) -> dict[str, Any]:
    return {
        "number": number,
        "time": when,
        "event_id": 6005,
        "source": "EventLog",
        "computer": computer,
        "strings": ["The Event log service was started."],
    }


def _app_record(number: int, when: datetime, computer: str, *, event_id: int = 1000) -> dict[str, Any]:
    return {
        "number": number,
        "time": when,
        "event_id": event_id + number,
        "source": "DemoApp",
        "computer": computer,
        "strings": [f"application event {number}"],
    }


def _obs(
    number: int,
    *,
    computer: str | None = None,
    when: datetime | None = None,
    event_id: int | None = None,
    provider: str = "App",
) -> RecordObservation:
    return RecordObservation(
        number=number,
        time=when,
        computer=computer,
        provider=provider,
        source_name=provider,
        event_id=event_id,
    )


# Adapter tests against the repository's shipped evidence.


def test_evt_adapter_reads_header_and_records(get_absolute_path: Callable[[str], Path]) -> None:
    fragment = fragment_from_evt(get_absolute_path("_data/TestLog.evt"), source="Application")

    assert fragment.kind is FragmentKind.EVT
    assert fragment.header is not None
    assert fragment.header.lower == 1
    assert fragment.header.next_number == 6
    assert fragment.header.dirty is False
    assert [record.number for record in fragment.records] == [1, 2, 3, 4, 5]
    assert fragment.records[0].computer == "POPSICKL-79ADD4"
    assert fragment.records[0].source_name == "TestApp"

    queue = GenerationQueue()
    queue.add(fragment)
    report = queue.rebuild()

    assert len(report.generations) == 1
    generation = report.generations[0]
    assert generation.status is GenerationStatus.CONFIRMED
    hit = queue.find_number("Application", 3)
    assert len(hit) == 1
    assert hit[0].confirmed
    assert {"record", "header"}.issubset(set(hit[0].confirmation_channels))


def test_dirty_evt_header_is_repaired_and_flagged(get_absolute_path: Callable[[str], Path]) -> None:
    fragment = fragment_from_evt(get_absolute_path("_data/TestLog-dirty.evt"), source="Application")

    assert fragment.header is not None
    assert fragment.header.dirty is True
    assert fragment.header.lower == 1
    assert fragment.header.next_number == 6
    assert len(fragment.records) == 5

    queue = GenerationQueue()
    queue.add(fragment)
    report = queue.rebuild()

    generation = report.generations[0]
    assert generation.status is GenerationStatus.PROVISIONAL
    assert any(issue.code == "header_dirty" for issue in generation.issues)


def test_evtx_adapter_reads_file_and_chunk_axes(get_absolute_path: Callable[[str], Path]) -> None:
    fragment = fragment_from_evtx(get_absolute_path("_data/TestLogX.evtx"))

    assert fragment.source == "TestLogX"
    assert fragment.kind is FragmentKind.EVTX
    assert fragment.header is not None
    assert fragment.header.next_number == 6
    assert (fragment.header.identifier_lower, fragment.header.identifier_upper) == (1, 5)
    assert (fragment.header.number_lower, fragment.header.number_upper) == (1, 5)
    assert [record.number for record in fragment.records] == [1, 2, 3, 4, 5]
    assert fragment.records[0].computer == "DESKTOP-PJOQLJS"
    assert fragment.records[0].provider == "TestAppX"
    assert isinstance(fragment.records[0].time, datetime)

    queue = GenerationQueue()
    queue.add(fragment)
    hits = queue.find_number("TestLogX", 5)
    assert len(hits) == 1
    assert hits[0].confirmed


# Headline invariant: same number + different boot evidence never merges.


def _collision_fragments() -> tuple[Fragment, Fragment]:
    old_boot = BootEvidence(
        boot_key="boot:OLD-PC:2026-01-01T00:00:00+00:00",
        boot_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        computer="OLD-PC",
        provider="EventLog",
        event_id=6005,
        origin="explicit",
    )
    new_boot = BootEvidence(
        boot_key="boot:NEW-PC:2026-06-01T00:00:00+00:00",
        boot_time=datetime(2026, 6, 1, tzinfo=timezone.utc),
        computer="NEW-PC",
        provider="EventLog",
        event_id=6005,
        origin="explicit",
    )
    old_records = [
        _obs(number, computer="OLD-PC", when=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=number))
        for number in range(1, 11)
    ]
    new_records = [
        _obs(number, computer="NEW-PC", when=datetime(2026, 6, 1, tzinfo=timezone.utc) + timedelta(minutes=number))
        for number in range(1, 11)
    ]
    header = HeaderBounds(
        kind="records",
        lower=1,
        upper=10,
        next_number=11,
        identifier_lower=1,
        identifier_upper=10,
    )
    old = Fragment(id="old-archive", source="Application", header=header, boot=old_boot, records=old_records)
    new = Fragment(id="reinstalled", source="Application", header=header, boot=new_boot, records=new_records)
    return old, new


def test_same_number_different_boot_splits_generations() -> None:
    queue = GenerationQueue()
    old, new = _collision_fragments()
    queue.add(old)
    queue.add(new)
    report = queue.rebuild()

    app_generations = queue.generations("Application")
    assert len(app_generations) == 2
    fragment_sets = {tuple(generation.fragment_ids) for generation in app_generations}
    assert fragment_sets == {("old-archive",), ("reinstalled",)}

    hits = queue.find_number("Application", 7)
    assert len(hits) == 2
    assert {hit.fragment_id for hit in hits} == {"old-archive", "reinstalled"}
    assert len({hit.generation_id for hit in hits}) == 2
    assert {hit.boot_key for hit in hits} == {
        "boot:OLD-PC:2026-01-01T00:00:00+00:00",
        "boot:NEW-PC:2026-06-01T00:00:00+00:00",
    }

    collisions = queue.collisions("Application")
    assert {collision.number for collision in collisions} == set(range(1, 11))
    number_seven = next(collision for collision in collisions if collision.number == 7)
    assert len(number_seven.generation_ids) == 2

    split_links = [link for link in report.links if link.kind is EdgeKind.REINSTALL_SPLIT]
    assert len(split_links) == 1
    assert split_links[0].confidence == "strong"

    for generation in app_generations:
        events = queue.events(generation.id)
        assert [event.number for event in events] == list(range(1, 11))
        assert all(event.generation_id == generation.id for event in events)


def test_same_number_different_boot_end_to_end_evt(tmp_path: Path) -> None:
    old_time = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    new_time = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
    old_records = [_boot_record(1, old_time, "OLD-PC")]
    old_records += [_app_record(number, old_time + timedelta(minutes=number), "OLD-PC") for number in range(2, 11)]
    new_records = [_boot_record(1, new_time, "NEW-PC")]
    new_records += [_app_record(number, new_time + timedelta(minutes=number), "NEW-PC") for number in range(2, 11)]
    write_evt(tmp_path / "old-machine.evt", old_records, computer="OLD-PC")
    write_evt(tmp_path / "reinstalled.evt", new_records, computer="NEW-PC")

    queue = GenerationQueue()
    queue.add_file(tmp_path / "old-machine.evt", source="Application")
    queue.add_file(tmp_path / "reinstalled.evt", source="Application")
    report = queue.rebuild()

    assert len(queue.generations("Application")) == 2
    hits = queue.find_number("Application", 7)
    assert len(hits) == 2
    assert len({hit.generation_id for hit in hits}) == 2
    assert all(hit.confirmed for hit in hits)
    boot_keys = {hit.boot_key for hit in hits}
    assert any("old-pc" in (key or "") for key in boot_keys)
    assert any("new-pc" in (key or "") for key in boot_keys)
    assert any("2026-01-01" in (key or "") for key in boot_keys)
    assert any("2026-06-01" in (key or "") for key in boot_keys)
    assert any(issue.code == "reinstall_boundary" for issue in report.issues)


def test_nearby_restart_overlapping_ranges_still_split() -> None:
    old = Fragment(
        id="old",
        source="Application",
        header=HeaderBounds(lower=100, upper=200, next_number=201, identifier_lower=100, identifier_upper=200),
        boot=BootEvidence(boot_key="boot:old", computer="OLD-PC"),
        records=[_obs(number) for number in range(100, 201)],
    )
    new = Fragment(
        id="new",
        source="Application",
        header=HeaderBounds(lower=190, upper=210, next_number=211, identifier_lower=190, identifier_upper=210),
        boot=BootEvidence(boot_key="boot:new", computer="NEW-PC"),
        records=[_obs(number) for number in range(190, 211)],
    )
    queue = GenerationQueue()
    queue.add(old)
    queue.add(new)
    queue.rebuild()

    assert len(queue.generations("Application")) == 2
    collisions = queue.collisions("Application")
    assert [collision.number for collision in collisions] == list(range(190, 201))
    assert len(queue.find_number("Application", 195)) == 2
    assert len(queue.find_number("Application", 150)) == 1
    assert len(queue.find_number("Application", 205)) == 1


# Same-source continuation archives must chain.


def test_same_source_continuation_archives_chain_end_to_end(tmp_path: Path) -> None:
    day_one = datetime(2026, 3, 1, tzinfo=timezone.utc)
    day_two = datetime(2026, 3, 2, tzinfo=timezone.utc)
    part_one = [_boot_record(1, day_one, "ROT-PC")]
    part_one += [_app_record(number, day_one + timedelta(minutes=number), "ROT-PC") for number in range(2, 11)]
    part_two = [_app_record(number, day_two + timedelta(minutes=number - 10), "ROT-PC") for number in range(11, 21)]
    write_evt(tmp_path / "Application-1.evt", part_one, computer="ROT-PC")
    write_evt(tmp_path / "Application.evt", part_two, computer="ROT-PC", oldest=11, current=21)

    queue = GenerationQueue()
    queue.add_file(tmp_path / "Application-1.evt", source="Application", fragment_id="rotated")
    queue.add_file(tmp_path / "Application.evt", source="Application", fragment_id="current")
    report = queue.rebuild()

    generations = queue.generations("Application")
    assert len(generations) == 1
    generation = generations[0]
    assert generation.fragment_ids == ["rotated", "current"]
    assert generation.status is GenerationStatus.CONFIRMED
    assert generation.numbers == list(range(1, 21))

    continuation = [link for link in report.links if link.kind is EdgeKind.CONTINUATION]
    assert len(continuation) == 1
    assert continuation[0].confidence == "strong"

    events = queue.events(generation.id)
    assert [event.number for event in events] == list(range(1, 21))
    hit = queue.find_number("Application", 15)
    assert len(hit) == 1
    assert hit[0].fragment_id == "current"
    assert hit[0].confirmed


def test_overlapping_captures_same_generation_merge_events() -> None:
    boot = BootEvidence(boot_key="boot:same", computer="SAME-PC")
    when = datetime(2026, 4, 1, tzinfo=timezone.utc)
    records = [
        _obs(number, computer="SAME-PC", when=when + timedelta(minutes=number), event_id=42) for number in range(8, 13)
    ]
    first = Fragment(
        id="export-a",
        source="App",
        header=HeaderBounds(lower=8, upper=12, next_number=13, identifier_lower=8, identifier_upper=12),
        boot=boot,
        records=records,
    )
    second = Fragment(
        id="export-b",
        source="App",
        header=HeaderBounds(lower=8, upper=12, next_number=13, identifier_lower=8, identifier_upper=12),
        boot=boot,
        records=list(records),
    )
    queue = GenerationQueue()
    queue.add(first)
    queue.add(second)
    queue.rebuild()

    assert len(queue.generations("App")) == 1
    hits = queue.find_number("App", 10)
    assert len(hits) == 2
    assert {hit.fragment_id for hit in hits} == {"export-a", "export-b"}
    generation = queue.generations("App")[0]
    events = queue.events(generation.id)
    number_ten = next(event for event in events if event.number == 10)
    assert number_ten.fragment_ids == ["export-a", "export-b"]
    assert "corroboration" in number_ten.confirmation_channels


# Tail-only and unresolved states, with retrieval still working.


def test_tail_only_fragment_is_provisional_but_numbers_remain_searchable() -> None:
    tail = Fragment(
        id="tail-package",
        source="Application",
        capture_scope="tail",
        header=HeaderBounds(lower=1, upper=1000, next_number=1001, identifier_lower=1, identifier_upper=1000),
        boot=BootEvidence(boot_key="boot:tail", computer="TAIL-PC"),
        records=[_obs(number) for number in range(991, 1001)],
    )
    early = Fragment(
        id="early-archive",
        source="Application",
        header=HeaderBounds(lower=1, upper=50, next_number=51, identifier_lower=1, identifier_upper=50),
        boot=BootEvidence(boot_key="boot:early", computer="EARLY-PC"),
        records=[_obs(number) for number in range(1, 51)],
    )
    queue = GenerationQueue()
    queue.add(tail)
    queue.add(early)
    report = queue.rebuild()

    assert len(queue.generations("Application")) == 2
    tail_generation = next(
        generation for generation in queue.generations("Application") if generation.fragment_ids == ["tail-package"]
    )
    assert tail_generation.status is GenerationStatus.PROVISIONAL
    assert any(issue.code == "tail_capture" for issue in tail_generation.issues)
    assert report.fragment_states["tail-package"] == "tail_only"

    hit = queue.find_number("Application", 995)
    assert len(hit) == 1
    assert hit[0].confirmed
    assert len(queue.find_number("Application", 995, confirmed_only=True)) == 1


def test_explicit_chain_with_only_number_adjacency_is_provisional() -> None:
    first = Fragment(id="a", source="App", records=[_obs(number) for number in range(1, 6)])
    second = Fragment(
        id="b",
        source="App",
        chain_after="a",
        records=[_obs(number) for number in range(6, 11)],
    )
    queue = GenerationQueue()
    queue.add(first)
    queue.add(second)
    queue.rebuild()

    generation = queue.generations("App")[0]
    assert generation.fragment_ids == ["a", "b"]
    assert generation.status is GenerationStatus.PROVISIONAL
    assert any(issue.code in {"number_gap", "range_ambiguous"} for issue in generation.issues)


# Boot detector and demo scenario.


def test_boot_detector_recognizes_windows_markers() -> None:
    from log_generation_queue import BootDetector

    detector = BootDetector()
    assert detector.is_boot_record(
        RecordObservation(number=1, provider="Microsoft-Windows-Kernel-General", event_id=12)
    )
    assert detector.is_boot_record(RecordObservation(number=2, source_name="EventLog", event_id=6005))
    assert detector.is_boot_record(RecordObservation(number=3, channel="System", event_id=6009))
    assert not detector.is_boot_record(RecordObservation(number=4, provider="DemoApp", event_id=1001))


def test_demo_queue_covers_all_headline_behaviors() -> None:
    queue = build_demo_queue()
    report = queue.rebuild()

    assert len(report.generations) == 4
    application_generations = queue.generations("Application")
    assert len(application_generations) == 3
    old = next(g for g in application_generations if g.fragment_ids == ["old-machine-archive"])
    reinstall = next(g for g in application_generations if g.fragment_ids == ["reinstalled-application"])
    assert old.id != reinstall.id

    hits = queue.find_number("Application", 7)
    assert len(hits) == 2
    assert {hit.generation_id for hit in hits} == {old.id, reinstall.id}

    rotation = queue.generations("LineBusinessApp")[0]
    assert rotation.fragment_ids == ["lineapp-rotation-1", "lineapp-rotation-2"]
    assert rotation.numbers == list(range(101, 121))
    assert len(queue.events(rotation.id)) == 20

    tail = next(g for g in application_generations if g.fragment_ids == ["tail-only-package"])
    assert tail.status is GenerationStatus.PROVISIONAL


# Manifest / CLI.


def test_manifest_and_cli_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    new_time = datetime(2026, 6, 1, tzinfo=timezone.utc)
    old_records = [_boot_record(1, old_time, "OLD-PC")] + [
        _app_record(number, old_time + timedelta(minutes=number), "OLD-PC") for number in range(2, 11)
    ]
    new_records = [_boot_record(1, new_time, "NEW-PC")] + [
        _app_record(number, new_time + timedelta(minutes=number), "NEW-PC") for number in range(2, 11)
    ]
    write_evt(tmp_path / "old.evt", old_records, computer="OLD-PC")
    write_evt(tmp_path / "new.evt", new_records, computer="NEW-PC")

    manifest = {
        "fragments": [
            {"id": "old", "source": "Application", "path": "old.evt", "collected_at": "2026-05-01T00:00:00+00:00"},
            {"id": "new", "source": "Application", "path": "new.evt", "collected_at": "2026-06-02T00:00:00+00:00"},
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    out_path = tmp_path / "report.json"

    exit_code = main(["--manifest", str(manifest_path), "--out", str(out_path)])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["generations"]

    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert len(report["generations"]) == 2
    seven = next(collision for collision in report["collisions"] if collision["number"] == 7)
    assert len(seven["generation_ids"]) == 2
    assert any(issue["code"] == "reinstall_boundary" for issue in report["issues"])


def test_manifest_chains_continue_same_source(tmp_path: Path) -> None:
    day_one = datetime(2026, 3, 1, tzinfo=timezone.utc)
    day_two = datetime(2026, 3, 2, tzinfo=timezone.utc)
    part_one = [_app_record(number, day_one + timedelta(minutes=number), "ROT-PC") for number in range(1, 11)]
    part_two = [_app_record(number, day_two + timedelta(minutes=number), "ROT-PC") for number in range(11, 21)]
    write_evt(tmp_path / "part1.evt", part_one, computer="ROT-PC")
    write_evt(tmp_path / "part2.evt", part_two, computer="ROT-PC", oldest=11, current=21)
    manifest = {
        "fragments": [
            {"id": "p1", "source": "App", "path": "part1.evt"},
            {"id": "p2", "source": "App", "path": "part2.evt"},
        ],
        "chains": [["p1", "p2"]],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    queue = load_queue(manifest_path)
    report = queue.rebuild()
    assert len(queue.generations("App")) == 1
    generation = queue.generations("App")[0]
    assert generation.fragment_ids == ["p1", "p2"]
    assert generation.numbers == list(range(1, 21))
    assert any(link.kind == "continuation" for link in report.links)


def test_package_and_root_facade_share_engine() -> None:
    from dissect.eventlog.generation import GenerationQueue as PackageQueue
    from log_generation_queue import GenerationQueue as RootQueue

    assert RootQueue is PackageQueue
