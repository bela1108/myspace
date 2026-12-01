import io
import json
from types import SimpleNamespace

import pytest

from minidump.streams.ThreadInfoListStream import DumpFlags, MINIDUMP_THREAD_INFO
from minidump.thread_correlation import (
	CaptureRegistration,
	ProcessIdentity,
	ReadOnlyCaptureBackend,
	ThreadObservation,
	compare_captures,
)


def registration(capture_id, collected_at, process, threads):
	return CaptureRegistration(
		capture_id=capture_id,
		collected_at=collected_at,
		process=process,
		threads=threads,
	)


def test_same_generation_matches_threads_by_id_and_create_time():
	process = ProcessIdentity(pid=100, create_time=1000, image_path="C:/app.exe")
	before = registration("before", 2000, process, [
		ThreadObservation(thread_id=10, create_time=1100, teb=0x1000),
		ThreadObservation(thread_id=11, create_time=1200, teb=0x2000),
	])
	after = registration("after", 2010, process, [
		ThreadObservation(thread_id=10, create_time=1100, teb=0x1000),
		ThreadObservation(
			thread_id=11,
			create_time=1200,
			exit_time=1500,
			teb=0x2000,
			dump_flags=(DumpFlags.MINIDUMP_THREAD_INFO_EXITED_THREAD,),
		),
		ThreadObservation(thread_id=12, create_time=1600, teb=0x3000),
	])

	report = compare_captures(before, after)

	assert report.process.relation == "same_generation"
	assert len(report.matched) == 2
	assert len(report.id_reuse) == 0
	assert [entry.thread.thread_id for entry in report.only_current] == [12]
	assert any("EXITED_THREAD" in item for item in report.matched[1].current.anomaly_evidence)


def test_reused_pid_and_thread_id_keep_both_generations_and_evidence():
	before = registration(
		"before",
		1000,
		ProcessIdentity(pid=100, create_time=1000),
		[ThreadObservation(
			thread_id=10,
			create_time=1100,
			teb=0x1000,
			dump_flags=(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_CONTEXT,),
		)],
	)
	after = registration(
		"after",
		2000,
		ProcessIdentity(pid=100, create_time=5000),
		[ThreadObservation(
			thread_id=10,
			create_time=5100,
			teb=0x2000,
			dump_flags=(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_TEB,),
		)],
	)

	report = compare_captures(before, after)

	assert report.process.relation == "different_generation"
	assert report.process.explicit is True
	assert len(report.id_reuse) == 1
	collision = report.id_reuse[0]
	assert collision.status == "id_reused"
	assert collision.previous.thread.thread_id == 10
	assert collision.current.thread.thread_id == 10
	assert collision.previous.thread.teb == 0x1000
	assert collision.current.thread.teb == 0x2000
	assert any("INVALID_CONTEXT" in item for item in collision.previous.anomaly_evidence)
	assert any("INVALID_TEB" in item for item in collision.current.anomaly_evidence)
	assert not any("INVALID_TEB" in item for item in collision.previous.anomaly_evidence)

	payload = json.loads(report.to_json())
	assert payload["id_reuse"][0]["previous"]["thread"]["thread_id"] == 10
	assert payload["id_reuse"][0]["current"]["thread"]["thread_id"] == 10


def test_missing_identity_fields_are_reported_as_uncertain():
	before = registration(
		"before",
		None,
		ProcessIdentity(pid=100),
		[ThreadObservation(thread_id=10, teb=0x1000)],
	)
	after = registration(
		"after",
		None,
		ProcessIdentity(pid=100),
		[ThreadObservation(thread_id=10, teb=0x1000)],
	)

	report = compare_captures(before, after)

	assert report.process.relation == "uncertain"
	assert report.uncertain is True
	assert any("process identity is incomplete" in item for item in report.uncertainties)
	assert any("thread create time" in item for item in report.uncertainties)
	assert len(report.matched) == 1
	assert report.matched[0].status == "matched_uncertain"
	assert report.matched[0].previous is not None
	assert report.matched[0].current is not None


def test_registry_compares_adjacent_captures_in_time_order():
	backend = ReadOnlyCaptureBackend()
	backend.register(registration(
		"late",
		30,
		ProcessIdentity(pid=1, create_time=1),
		[ThreadObservation(thread_id=1, create_time=2, teb=0x1)],
	))
	backend.register(registration(
		"early",
		10,
		ProcessIdentity(pid=1, create_time=1),
		[ThreadObservation(thread_id=1, create_time=2, teb=0x1)],
	))
	backend.register(registration(
		"middle",
		20,
		ProcessIdentity(pid=1, create_time=1),
		[ThreadObservation(thread_id=1, create_time=2, teb=0x1)],
	))

	reports = backend.compare_adjacent()

	assert [(report.previous.capture_id, report.current.capture_id) for report in reports] == [
		("early", "middle"),
		("middle", "late"),
	]
	assert all(report.adjacency.is_adjacent for report in reports)
	assert reports[0].adjacency.delta_seconds == 10


def test_registry_rejects_duplicate_registration_ids():
	backend = ReadOnlyCaptureBackend()
	backend.register(registration("same", 10, ProcessIdentity(1, 1), []))
	with pytest.raises(ValueError):
		backend.register(registration("same", 20, ProcessIdentity(1, 1), []))


def test_combined_dump_flags_are_preserved_by_parser():
	raw = (
		b"\x0a\x00\x00\x00"
		+ (int(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_CONTEXT)
		   | int(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_TEB)).to_bytes(4, "little")
		+ b"\x00" * 4
		+ b"\x00" * 4
		+ b"\x00" * 48
	)
	parsed = MINIDUMP_THREAD_INFO.parse(io.BytesIO(raw))
	assert parsed.ThreadId == 10
	assert int(parsed.DumpFlags) == (
		int(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_CONTEXT)
		| int(DumpFlags.MINIDUMP_THREAD_INFO_INVALID_TEB)
	)


def test_capture_from_minidump_reads_process_thread_and_exception_evidence():
	filetime = int((11644473600 + 1100) * 10000000)
	info = SimpleNamespace(
		ThreadId=10,
		CreateTime=filetime,
		ExitTime=0,
		DumpFlags=DumpFlags.MINIDUMP_THREAD_INFO_INVALID_CONTEXT,
		DumpError=0,
		ExitStatus=0,
		StartAddress=0x401000,
		Affinity=1,
	)
	exception = SimpleNamespace(
		ThreadId=10,
		ExceptionRecord=SimpleNamespace(
			ExceptionCode=SimpleNamespace(name="EXCEPTION_ACCESS_VIOLATION"),
			ExceptionAddress=0x401020,
		),
	)
	dump = SimpleNamespace(
		header=SimpleNamespace(TimeDateStamp=2000),
		misc_info=SimpleNamespace(ProcessId=100, ProcessCreateTime=1000),
		peb=SimpleNamespace(image_path="C:/app.exe"),
		threads=SimpleNamespace(threads=[SimpleNamespace(
			ThreadId=10,
			Teb=0x1000,
			SuspendCount=0,
			PriorityClass=0,
			Priority=0,
			Stack=SimpleNamespace(Rva=1, DataSize=16),
			ThreadContext=SimpleNamespace(Rva=2, DataSize=16),
		)]),
		threads_ex=None,
		thread_info=SimpleNamespace(infos=[info]),
		exception=SimpleNamespace(exception_records=[exception]),
	)

	capture = CaptureRegistration.from_minidump(dump, capture_id="registered")

	assert capture.capture_id == "registered"
	assert capture.collected_at == 2000
	assert capture.process.pid == 100
	assert capture.process.create_time == 1000
	assert capture.process.image_path == "C:/app.exe"
	assert len(capture.threads) == 1
	thread = capture.threads[0]
	assert thread.create_time == pytest.approx(1100)
	assert thread.teb == 0x1000
	assert thread.exception_code == "EXCEPTION_ACCESS_VIOLATION"
	assert thread.exception_address == 0x401020

	report = compare_captures(capture, capture)
	# compare_captures is pairwise; same ID is rejected by the registry, but the
	# direct helper still lets a caller inspect a single capture if desired.
	assert report.process.relation == "same_generation"
