#!/usr/bin/env python3
"""Read-only capture registration and adjacent thread comparison.

The module is deliberately independent of the transport that collected a
capture.  A caller can register a :class:`CaptureRegistration` directly, or
let :class:`ReadOnlyCaptureBackend` build one from a minidump file.

The important invariant is that a thread ID is *not* a process-lifetime
identity.  Windows (and the tools that collect dumps) may reuse both process
IDs and thread IDs after a restart.  Comparisons therefore first establish a
process generation from explicit process identity (PID plus process create
time, with optional boot/image evidence), and only then consider thread IDs.
When an identity field is missing the report says so instead of silently
joining two unrelated observations.
"""

import argparse
import json
import math
import os
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from minidump.streams.ThreadInfoListStream import DumpFlags


SCHEMA = "minidump.thread_correlation/1"

__all__ = [
	"SCHEMA",
	"DumpFlags",
	"ProcessIdentity",
	"ThreadObservation",
	"CaptureRegistration",
	"Adjacency",
	"ProcessComparison",
	"ThreadEntry",
	"ThreadPair",
	"ThreadComparisonReport",
	"ReadOnlyCaptureBackend",
	"CaptureBackend",
	"CaptureRegistry",
	"ThreadComparisonBackend",
	"ThreadTracker",
	"ThreadComparison",
	"compare_captures",
	"compare_minidumps",
	"compare_adjacent_captures",
	"compare_threads",
]

_FILETIME_EPOCH_DELTA = 11644473600.0
_FILETIME_TICKS_PER_SECOND = 10000000.0
_MISSING = object()


def _first(mapping: Mapping[str, Any], *names: str, default: Any = None) -> Any:
	for name in names:
		if name in mapping and mapping[name] is not None:
			return mapping[name]
	return default


def _as_int(value: Any, default: Optional[int] = None) -> Optional[int]:
	if value is None or value == "":
		return default
	if isinstance(value, bool):
		return int(value)
	if isinstance(value, int):
		return value
	if isinstance(value, float):
		if math.isnan(value) or math.isinf(value):
			return default
		return int(value)
	if isinstance(value, str):
		try:
			return int(value, 0)
		except ValueError:
			try:
				return int(value, 10)
			except ValueError:
				return default
	return default


def _as_text(value: Any) -> Optional[str]:
	if value is None:
		return None
	if isinstance(value, bytes):
		value = value.decode("utf-8", errors="replace")
	value = str(value).strip()
	return value or None


def _as_timestamp(value: Any) -> Optional[float]:
	"""Normalise a timestamp to Unix seconds.

	Minidump timestamps are usually Unix seconds, while thread info uses
	FILETIME (100 ns ticks since 1601).  A millisecond value is accepted as a
	convenience for registrations produced by an external collector.
	"""

	if value is None or value == "":
		return None
	if isinstance(value, datetime):
		if value.tzinfo is None:
			value = value.replace(tzinfo=timezone.utc)
		return value.timestamp()
	if isinstance(value, str):
		text = value.strip()
		if not text:
			return None
		try:
			value = int(text, 0)
		except ValueError:
			try:
				value = float(text)
			except ValueError:
				try:
					parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
				except ValueError:
					return None
				if parsed.tzinfo is None:
					parsed = parsed.replace(tzinfo=timezone.utc)
				return parsed.timestamp()
	if not isinstance(value, (int, float)) or isinstance(value, bool):
		return None
	if math.isnan(value) or math.isinf(value) or value == 0:
		return None
	value = float(value)
	if value >= 1e16:
		# FILETIME.  Modern values are around 1.3e17.
		return value / _FILETIME_TICKS_PER_SECOND - _FILETIME_EPOCH_DELTA
	if value >= 1e12:
		# Milliseconds since the Unix epoch.
		return value / 1000.0
	return value


def _filetime_to_unix(value: Any) -> Optional[float]:
	value = _as_int(value)
	if value is None or value == 0:
		return None
	return value / _FILETIME_TICKS_PER_SECOND - _FILETIME_EPOCH_DELTA


def _time_text(value: Optional[float]) -> str:
	return "<unknown>" if value is None else "%.6f" % value


def _flag_names(value: Any) -> Tuple[str, ...]:
	if value is None:
		return ()
	if isinstance(value, str):
		parts = value.replace("|", ",").replace(";", ",").split(",")
		return tuple(part.strip().rsplit(".", 1)[-1] for part in parts if part.strip())
	if isinstance(value, (list, tuple, set, frozenset)):
		names: List[str] = []
		for item in value:
			if isinstance(item, str):
				names.append(item)
			else:
				names.extend(_flag_names(item))
		return tuple(names)

	raw = None
	if isinstance(value, DumpFlags):
		raw = int(value)
	elif hasattr(value, "value") and isinstance(value.value, int):
		raw = int(value.value)
	else:
		raw = _as_int(value)

	if raw is None:
		return (_as_text(value) or repr(value),)
	if raw == 0:
		return ()

	names = []
	known = 0
	for member in DumpFlags:
		if raw & int(member) == int(member):
			names.append(member.name)
			known |= int(member)
	if raw & ~known:
		names.append("UNKNOWN_DUMP_FLAG_0x%08x" % (raw & ~known))
	return tuple(names)


def _unique(values: Iterable[str]) -> Tuple[str, ...]:
	seen = set()
	result = []
	for value in values:
		if value not in seen:
			seen.add(value)
			result.append(value)
	return tuple(result)


def _mapping(value: Any) -> Mapping[str, Any]:
	if value is None:
		return {}
	if isinstance(value, Mapping):
		return value
	return dict(getattr(value, "__dict__", {}))


@dataclass(frozen=True)
class ProcessIdentity:
	"""Fields that identify one process generation.

	PID alone is insufficient because it is reused.  ``create_time`` is the
	process creation timestamp (Unix seconds); ``boot_id`` and ``image_path``
	are optional supporting evidence.
	"""

	pid: Optional[int] = None
	create_time: Optional[float] = None
	image_path: Optional[str] = None
	boot_id: Optional[str] = None

	def __post_init__(self):
		object.__setattr__(self, "pid", _as_int(self.pid))
		object.__setattr__(self, "create_time", _as_timestamp(self.create_time))
		object.__setattr__(self, "image_path", _as_text(self.image_path))
		object.__setattr__(self, "boot_id", _as_text(self.boot_id))

	@classmethod
	def from_value(cls, value: Any) -> "ProcessIdentity":
		if isinstance(value, cls):
			return value
		data = _mapping(value)
		return cls(
			pid=_first(data, "pid", "process_id", "ProcessId", "ProcessID"),
			create_time=_first(
				data,
				"create_time",
				"process_create_time",
				"ProcessCreateTime",
				"started_at",
			),
			image_path=_first(
				data,
				"image_path",
				"image",
				"executable",
				"exe_path",
			),
			boot_id=_first(data, "boot_id", "boot", "machine_boot_id"),
		)

	@property
	def process_id(self) -> Optional[int]:
		return self.pid

	@property
	def process_create_time(self) -> Optional[float]:
		return self.create_time

	@property
	def explicit(self) -> bool:
		return self.pid is not None and self.create_time is not None

	is_complete = explicit

	@property
	def generation_key(self) -> Optional[Tuple[Any, ...]]:
		if not self.explicit:
			return None
		return (self.boot_id or "", self.pid, round(self.create_time, 7))

	def missing_fields(self) -> Tuple[str, ...]:
		missing = []
		if self.pid is None:
			missing.append("process.pid")
		if self.create_time is None:
			missing.append("process.create_time")
		return tuple(missing)

	def to_dict(self) -> Dict[str, Any]:
		return {
			"pid": self.pid,
			"create_time": self.create_time,
			"image_path": self.image_path,
			"boot_id": self.boot_id,
			"explicit": self.explicit,
			"generation_key": list(self.generation_key) if self.generation_key else None,
			"missing_fields": list(self.missing_fields()),
		}


@dataclass(frozen=True)
class ThreadObservation:
	"""One thread as seen in one capture.

	The fields mirror the useful parts of MINIDUMP_THREAD,
	MINIDUMP_THREAD_EX, MINIDUMP_THREAD_INFO and the exception stream.  Times
	are Unix seconds, regardless of the source representation.
	"""

	thread_id: Optional[int] = None
	create_time: Optional[float] = None
	exit_time: Optional[float] = None
	teb: Optional[int] = None
	start_address: Optional[int] = None
	suspend_count: Optional[int] = None
	priority_class: Optional[int] = None
	priority: Optional[int] = None
	stack_rva: Optional[int] = None
	stack_size: Optional[int] = None
	context_rva: Optional[int] = None
	context_size: Optional[int] = None
	dump_flags: Tuple[str, ...] = ()
	dump_error: Optional[int] = None
	exit_status: Optional[int] = None
	affinity: Optional[int] = None
	info_present: Optional[bool] = None
	source_stream: Optional[str] = None
	exception_code: Optional[str] = None
	exception_address: Optional[int] = None
	anomaly_evidence: Tuple[str, ...] = ()
	extra: Mapping[str, Any] = field(default_factory=dict)

	def __post_init__(self):
		for name in ("thread_id", "teb", "start_address", "suspend_count",
					 "priority_class", "priority", "stack_rva", "stack_size",
					 "context_rva", "context_size", "dump_error", "exit_status",
					 "affinity", "exception_address"):
			object.__setattr__(self, name, _as_int(getattr(self, name)))
		for name in ("create_time", "exit_time"):
			object.__setattr__(self, name, _as_timestamp(getattr(self, name)))
		object.__setattr__(self, "dump_flags", _flag_names(self.dump_flags))
		object.__setattr__(self, "exception_code", _as_text(self.exception_code))
		object.__setattr__(self, "source_stream", _as_text(self.source_stream))
		if self.anomaly_evidence is None:
			object.__setattr__(self, "anomaly_evidence", ())
		elif isinstance(self.anomaly_evidence, str):
			object.__setattr__(self, "anomaly_evidence", (self.anomaly_evidence,))
		else:
			object.__setattr__(self, "anomaly_evidence", tuple(str(v) for v in self.anomaly_evidence))
		object.__setattr__(self, "extra", MappingProxyType(dict(self.extra or {})))

	@classmethod
	def from_value(cls, value: Any) -> "ThreadObservation":
		if isinstance(value, cls):
			return value
		data = _mapping(value)
		flags = _first(data, "dump_flags", "DumpFlags", "flags")
		info_present = _first(data, "info_present", "has_info", default=None)
		if info_present is None:
			info_present = any(key in data for key in ("dump_flags", "DumpFlags", "create_time", "CreateTime"))
		return cls(
			thread_id=_first(data, "thread_id", "tid", "ThreadId", "id"),
			create_time=_first(data, "create_time", "CreateTime", "start_time", "created_at"),
			exit_time=_first(data, "exit_time", "ExitTime", "ended_at"),
			teb=_first(data, "teb", "Teb", "teb_address"),
			start_address=_first(data, "start_address", "StartAddress", "win32_start_address"),
			suspend_count=_first(data, "suspend_count", "SuspendCount"),
			priority_class=_first(data, "priority_class", "PriorityClass"),
			priority=_first(data, "priority", "Priority"),
			stack_rva=_first(data, "stack_rva", "StackRva"),
			stack_size=_first(data, "stack_size", "StackSize"),
			context_rva=_first(data, "context_rva", "ContextRva", "ThreadContextRva"),
			context_size=_first(data, "context_size", "ContextSize", "ThreadContextSize"),
			dump_flags=_flag_names(flags),
			dump_error=_first(data, "dump_error", "DumpError"),
			exit_status=_first(data, "exit_status", "ExitStatus"),
			affinity=_first(data, "affinity", "Affinity"),
			info_present=bool(info_present) if info_present is not None else None,
			source_stream=_first(data, "source_stream", "stream"),
			exception_code=_first(data, "exception_code", "ExceptionCode"),
			exception_address=_first(data, "exception_address", "ExceptionAddress"),
			anomaly_evidence=_first(data, "anomaly_evidence", "evidence", "anomalies", default=()),
			extra=_first(data, "extra", "metadata", default={}),
		)

	def missing_fields(self) -> Tuple[str, ...]:
		missing = []
		if self.thread_id is None:
			missing.append("thread.thread_id")
		if self.create_time is None:
			missing.append("thread.create_time")
		if self.teb is None:
			missing.append("thread.teb")
		return tuple(missing)

	def to_dict(self) -> Dict[str, Any]:
		return {
			"thread_id": self.thread_id,
			"thread_id_hex": ("0x%x" % self.thread_id) if self.thread_id is not None else None,
			"create_time": self.create_time,
			"exit_time": self.exit_time,
			"teb": self.teb,
			"teb_hex": ("0x%x" % self.teb) if self.teb is not None else None,
			"start_address": self.start_address,
			"start_address_hex": ("0x%x" % self.start_address) if self.start_address is not None else None,
			"suspend_count": self.suspend_count,
			"priority_class": self.priority_class,
			"priority": self.priority,
			"stack_rva": self.stack_rva,
			"stack_size": self.stack_size,
			"context_rva": self.context_rva,
			"context_size": self.context_size,
			"dump_flags": list(self.dump_flags),
			"dump_error": self.dump_error,
			"exit_status": self.exit_status,
			"affinity": self.affinity,
			"info_present": self.info_present,
			"source_stream": self.source_stream,
			"exception_code": self.exception_code,
			"exception_address": self.exception_address,
			"exception_address_hex": ("0x%x" % self.exception_address) if self.exception_address is not None else None,
			"anomaly_evidence": list(self.anomaly_evidence),
			"missing_fields": list(self.missing_fields()),
			"extra": dict(self.extra),
		}


@dataclass(frozen=True)
class CaptureRegistration:
	"""An immutable record of one collection."""

	capture_id: Optional[str]
	collected_at: Optional[float] = None
	process: ProcessIdentity = field(default_factory=ProcessIdentity)
	threads: Tuple[ThreadObservation, ...] = ()
	source: Optional[str] = None
	sequence: Optional[int] = None
	metadata: Mapping[str, Any] = field(default_factory=dict)

	def __post_init__(self):
		object.__setattr__(self, "capture_id", _as_text(self.capture_id))
		object.__setattr__(self, "collected_at", _as_timestamp(self.collected_at))
		object.__setattr__(self, "process", ProcessIdentity.from_value(self.process))
		object.__setattr__(self, "source", _as_text(self.source))
		object.__setattr__(self, "sequence", _as_int(self.sequence))
		object.__setattr__(self, "threads", tuple(ThreadObservation.from_value(t) for t in (self.threads or ())))
		object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata or {})))

	@classmethod
	def from_value(cls, value: Any) -> "CaptureRegistration":
		if isinstance(value, cls):
			return value
		data = _mapping(value)
		threads = _first(data, "threads", "thread_observations", "thread_list", "thread_info", default=())
		process_value = _first(data, "process", "process_identity", "process_info")
		if process_value is None:
			process_value = {
				"pid": _first(data, "pid", "process_id", "ProcessId"),
				"create_time": _first(data, "process_create_time", "ProcessCreateTime"),
				"image_path": _first(data, "image_path", "process_image"),
				"boot_id": _first(data, "boot_id", "boot"),
			}
		return cls(
			capture_id=_first(data, "capture_id", "registration_id", "collection_id", "id"),
			collected_at=_first(
				data,
				"collected_at",
				"captured_at",
				"collection_time",
				"timestamp",
				"time",
			),
			process=process_value,
			threads=tuple(threads or ()),
			source=_first(data, "source", "path", "dump_path"),
			sequence=_first(data, "sequence", "registration_index"),
			metadata=_first(data, "metadata", "labels", default={}),
		)

	@classmethod
	def from_minidump(cls, minidump_or_path: Any, capture_id: Optional[str] = None,
					  collected_at: Any = None, source: Optional[str] = None,
					  metadata: Optional[Mapping[str, Any]] = None) -> "CaptureRegistration":
		"""Build a registration from a MinidumpFile or a path to one."""

		close_after = False
		if isinstance(minidump_or_path, (str, bytes, os.PathLike)):
			from minidump.minidumpfile import MinidumpFile
			path = os.fspath(minidump_or_path)
			dump = MinidumpFile.parse(path)
			close_after = True
			if source is None:
				source = path
		else:
			dump = minidump_or_path

		try:
			if capture_id is None:
				if source:
					capture_id = os.path.basename(source)
				else:
					capture_id = "capture"
			if collected_at is None and getattr(dump, "header", None) is not None:
				collected_at = getattr(dump.header, "TimeDateStamp", None)

			misc = getattr(dump, "misc_info", None)
			process = ProcessIdentity(
				pid=getattr(misc, "ProcessId", None) if misc is not None else None,
				create_time=getattr(misc, "ProcessCreateTime", None) if misc is not None else None,
				image_path=_peb_image_path(dump),
			)

			threads = tuple(_threads_from_minidump(dump))
			return cls(
				capture_id=capture_id,
				collected_at=collected_at,
				process=process,
				threads=threads,
				source=source,
				metadata=metadata or {},
			)
		finally:
			if close_after:
				try:
					dump.file_handle.close()
				except Exception:
					pass

	def missing_fields(self) -> Tuple[str, ...]:
		missing = []
		if self.capture_id is None:
			missing.append("capture.capture_id")
		if self.collected_at is None:
			missing.append("capture.collected_at")
		missing.extend(self.process.missing_fields())
		return tuple(missing)

	@property
	def captured_at(self) -> Optional[float]:
		return self.collected_at

	@property
	def process_identity(self) -> ProcessIdentity:
		return self.process

	@property
	def thread_records(self) -> Tuple[ThreadObservation, ...]:
		return self.threads

	def to_dict(self) -> Dict[str, Any]:
		return {
			"capture_id": self.capture_id,
			"sequence": self.sequence,
			"collected_at": self.collected_at,
			"source": self.source,
			"process": self.process.to_dict(),
			"threads": [thread.to_dict() for thread in self.threads],
			"missing_fields": list(self.missing_fields()),
			"metadata": dict(self.metadata),
		}


def _peb_image_path(dump: Any) -> Optional[str]:
	try:
		peb = getattr(dump, "peb", None)
		return getattr(peb, "image_path", None) if peb is not None else None
	except Exception:
		return None


def _exception_details(dump: Any) -> Dict[int, Dict[str, Any]]:
	result: Dict[int, Dict[str, Any]] = {}
	exception = getattr(dump, "exception", None)
	for record in getattr(exception, "exception_records", ()) or ():
		tid = _as_int(getattr(record, "ThreadId", None))
		if tid is None:
			continue
		exc = getattr(record, "ExceptionRecord", None)
		if exc is None:
			continue
		code = getattr(exc, "ExceptionCode", None)
		if hasattr(code, "name"):
			code = code.name
		if code == "EXCEPTION_NONE" or code == 0:
			continue
		result[tid] = {
			"exception_code": _as_text(code),
			"exception_address": _as_int(getattr(exc, "ExceptionAddress", None)),
		}
	return result


def _threads_from_minidump(dump: Any) -> List[ThreadObservation]:
	infos_by_tid: Dict[int, List[Any]] = {}
	thread_info = getattr(dump, "thread_info", None)
	for info in getattr(thread_info, "infos", ()) or ():
		tid = _as_int(getattr(info, "ThreadId", None))
		if tid is None:
			continue
		infos_by_tid.setdefault(tid, []).append(info)

	exceptions = _exception_details(dump)
	used_info_ids = set()
	observations: List[ThreadObservation] = []

	raw_threads = []
	thread_list = getattr(dump, "threads", None)
	if thread_list is not None:
		raw_threads.extend(getattr(thread_list, "threads", ()) or ())
	thread_ex_list = getattr(dump, "threads_ex", None)
	if thread_ex_list is not None:
		for thread in getattr(thread_ex_list, "threads", ()) or ():
			if not any(_same_raw_thread(thread, existing) for existing in raw_threads):
				raw_threads.append(thread)

	for raw in raw_threads:
		tid = _as_int(getattr(raw, "ThreadId", None))
		info = _take_thread_info(infos_by_tid, tid, used_info_ids)
		stack = getattr(raw, "Stack", None)
		context = getattr(raw, "ThreadContext", None)
		exc = exceptions.get(tid, {})
		observations.append(ThreadObservation(
			thread_id=tid,
			create_time=_filetime_to_unix(getattr(info, "CreateTime", None)) if info is not None else None,
			exit_time=_filetime_to_unix(getattr(info, "ExitTime", None)) if info is not None else None,
			teb=_as_int(getattr(raw, "Teb", None)),
			start_address=_as_int(getattr(info, "StartAddress", None)) if info is not None else None,
			suspend_count=_as_int(getattr(raw, "SuspendCount", None)),
			priority_class=_as_int(getattr(raw, "PriorityClass", None)),
			priority=_as_int(getattr(raw, "Priority", None)),
			stack_rva=_as_int(getattr(stack, "Rva", None)),
			stack_size=_as_int(getattr(stack, "DataSize", None)),
			context_rva=_as_int(getattr(context, "Rva", None)),
			context_size=_as_int(getattr(context, "DataSize", None)),
			dump_flags=_flag_names(getattr(info, "DumpFlags", None)) if info is not None else (),
			dump_error=_as_int(getattr(info, "DumpError", None)) if info is not None else None,
			exit_status=_as_int(getattr(info, "ExitStatus", None)) if info is not None else None,
			affinity=_as_int(getattr(info, "Affinity", None)) if info is not None else None,
			info_present=info is not None,
			source_stream="ThreadList",
			exception_code=exc.get("exception_code"),
			exception_address=exc.get("exception_address"),
		))

	for tid, infos in infos_by_tid.items():
		for info in infos:
			if (tid, id(info)) in used_info_ids:
				continue
			exc = exceptions.get(tid, {})
			observations.append(ThreadObservation(
				thread_id=tid,
				create_time=_filetime_to_unix(getattr(info, "CreateTime", None)),
				exit_time=_filetime_to_unix(getattr(info, "ExitTime", None)),
				start_address=_as_int(getattr(info, "StartAddress", None)),
				dump_flags=_flag_names(getattr(info, "DumpFlags", None)),
				dump_error=_as_int(getattr(info, "DumpError", None)),
				exit_status=_as_int(getattr(info, "ExitStatus", None)),
				affinity=_as_int(getattr(info, "Affinity", None)),
				info_present=True,
				source_stream="ThreadInfoList",
				exception_code=exc.get("exception_code"),
				exception_address=exc.get("exception_address"),
			))

	known_tids = {thread.thread_id for thread in observations}
	for tid, exc in exceptions.items():
		if tid not in known_tids:
			observations.append(ThreadObservation(
				thread_id=tid,
				info_present=False,
				source_stream="ExceptionStream",
				exception_code=exc.get("exception_code"),
				exception_address=exc.get("exception_address"),
			))

	return observations


def _same_raw_thread(left: Any, right: Any) -> bool:
	return (
		_as_int(getattr(left, "ThreadId", None)) == _as_int(getattr(right, "ThreadId", None))
		and _as_int(getattr(left, "Teb", None)) == _as_int(getattr(right, "Teb", None))
	)


def _take_thread_info(infos_by_tid: Dict[int, List[Any]], tid: Optional[int],
					  used: set) -> Any:
	if tid is None:
		return None
	for info in infos_by_tid.get(tid, ()):
		key = (tid, id(info))
		if key not in used:
			used.add(key)
			return info
	return None


@dataclass(frozen=True)
class Adjacency:
	"""Temporal relationship between the two captures."""

	previous_index: Optional[int]
	current_index: Optional[int]
	is_adjacent: Optional[bool]
	delta_seconds: Optional[float]
	timestamps_ordered: Optional[bool]
	uncertainties: Tuple[str, ...] = ()

	@property
	def uncertain(self) -> bool:
		return self.is_adjacent is None or bool(self.uncertainties)

	def to_dict(self) -> Dict[str, Any]:
		return {
			"previous_index": self.previous_index,
			"current_index": self.current_index,
			"is_adjacent": self.is_adjacent,
			"delta_seconds": self.delta_seconds,
			"timestamps_ordered": self.timestamps_ordered,
			"uncertain": self.uncertain,
			"uncertainties": list(self.uncertainties),
		}

	def __getitem__(self, key: str) -> Any:
		return self.to_dict()[key]


@dataclass(frozen=True)
class ProcessComparison:
	relation: str
	explicit: bool
	uncertainties: Tuple[str, ...] = ()
	evidence: Tuple[str, ...] = ()

	@property
	def uncertain(self) -> bool:
		return self.relation == "uncertain" or bool(self.uncertainties)

	def to_dict(self) -> Dict[str, Any]:
		return {
			"relation": self.relation,
			"explicit": self.explicit,
			"uncertain": self.uncertain,
			"uncertainties": list(self.uncertainties),
			"evidence": list(self.evidence),
		}


@dataclass(frozen=True)
class ThreadEntry:
	side: str
	capture_id: Optional[str]
	process: ProcessIdentity
	thread: ThreadObservation
	anomaly_evidence: Tuple[str, ...] = ()
	uncertainties: Tuple[str, ...] = ()

	@property
	def tid(self) -> Optional[int]:
		return self.thread.thread_id

	@property
	def uncertain(self) -> bool:
		return bool(self.uncertainties)

	def to_dict(self) -> Dict[str, Any]:
		return {
			"side": self.side,
			"capture_id": self.capture_id,
			"process": self.process.to_dict(),
			"thread": self.thread.to_dict(),
			"anomaly_evidence": list(self.anomaly_evidence),
			"uncertain": self.uncertain,
			"uncertainties": list(self.uncertainties),
		}

	def __getitem__(self, key: str) -> Any:
		return self.to_dict()[key]


@dataclass(frozen=True)
class ThreadPair:
	status: str
	thread_id: Optional[int]
	previous: Optional[ThreadEntry]
	current: Optional[ThreadEntry]
	evidence: Tuple[str, ...] = ()
	uncertainties: Tuple[str, ...] = ()

	@property
	def is_id_reuse(self) -> bool:
		return self.status in ("id_reused", "id_reused_uncertain", "uncertain")

	@property
	def uncertain(self) -> bool:
		return "uncertain" in self.status or bool(self.uncertainties)

	@property
	def previous_thread(self) -> Optional[ThreadObservation]:
		return self.previous.thread if self.previous is not None else None

	@property
	def current_thread(self) -> Optional[ThreadObservation]:
		return self.current.thread if self.current is not None else None

	def to_dict(self) -> Dict[str, Any]:
		return {
			"status": self.status,
			"thread_id": self.thread_id,
			"thread_id_hex": ("0x%x" % self.thread_id) if self.thread_id is not None else None,
			"previous": self.previous.to_dict() if self.previous is not None else None,
			"current": self.current.to_dict() if self.current is not None else None,
			"evidence": list(self.evidence),
			"uncertain": self.uncertain,
			"uncertainties": list(self.uncertainties),
		}

	def __getitem__(self, key: str) -> Any:
		return self.to_dict()[key]


@dataclass(frozen=True)
class ThreadComparisonReport:
	previous: CaptureRegistration
	current: CaptureRegistration
	adjacency: Adjacency
	process: ProcessComparison
	matched: Tuple[ThreadPair, ...] = ()
	only_previous: Tuple[ThreadEntry, ...] = ()
	only_current: Tuple[ThreadEntry, ...] = ()
	id_reuse: Tuple[ThreadPair, ...] = ()
	uncertainties: Tuple[str, ...] = ()

	@property
	def uncertain(self) -> bool:
		return bool(self.uncertainties)

	@property
	def previous_capture(self) -> CaptureRegistration:
		return self.previous

	@property
	def current_capture(self) -> CaptureRegistration:
		return self.current

	@property
	def process_relation(self) -> str:
		return self.process.relation

	@property
	def matched_threads(self) -> Tuple[ThreadPair, ...]:
		return self.matched

	@property
	def only_in_previous(self) -> Tuple[ThreadEntry, ...]:
		return self.only_previous

	@property
	def only_in_current(self) -> Tuple[ThreadEntry, ...]:
		return self.only_current

	@property
	def id_reuse_cases(self) -> Tuple[ThreadPair, ...]:
		return self.id_reuse

	def summary(self) -> Dict[str, int]:
		return {
			"previous_threads": len(self.previous.threads),
			"current_threads": len(self.current.threads),
			"matched": len(self.matched),
			"only_previous": len(self.only_previous),
			"only_current": len(self.only_current),
			"id_reuse": len(self.id_reuse),
		}

	def to_dict(self) -> Dict[str, Any]:
		return {
			"schema": SCHEMA,
			"previous": self.previous.to_dict(),
			"current": self.current.to_dict(),
			"adjacency": self.adjacency.to_dict(),
			"process": self.process.to_dict(),
			"summary": self.summary(),
			"matched": [pair.to_dict() for pair in self.matched],
			"only_previous": [entry.to_dict() for entry in self.only_previous],
			"only_current": [entry.to_dict() for entry in self.only_current],
			# This section is intentionally separate from the only_* lists:
			# both observations are retained even though neither is the other.
			"id_reuse": [pair.to_dict() for pair in self.id_reuse],
			"uncertainties": list(self.uncertainties),
		}

	def to_json(self, indent: Optional[int] = 2) -> str:
		return json.dumps(self.to_dict(), indent=indent, sort_keys=False, default=str)

	def __getitem__(self, key: str) -> Any:
		return self.to_dict()[key]

	def format_text(self) -> str:
		lines = [
			"Thread comparison: %s -> %s" % (
				self.previous.capture_id or "<unknown>",
				self.current.capture_id or "<unknown>",
			),
			"Adjacency: %s (delta=%s)" % (
				"adjacent" if self.adjacency.is_adjacent else "not adjacent",
				"<unknown>" if self.adjacency.delta_seconds is None else "%.3fs" % self.adjacency.delta_seconds,
			),
			"Process: %s (explicit=%s)" % (self.process.relation, self.process.explicit),
		]
		counts = self.summary()
		lines.append(
			"Threads: matched=%d only_previous=%d only_current=%d id_reuse=%d"
			% (counts["matched"], counts["only_previous"], counts["only_current"], counts["id_reuse"])
		)
		for pair in self.id_reuse:
			lines.append("ID reuse %s (%s)" % (pair.to_dict()["thread_id_hex"], pair.status))
			for side, entry in (("previous", pair.previous), ("current", pair.current)):
				if entry is None:
					continue
				lines.append("  %s: create_time=%s teb=%s" % (
					side,
					_time_text(entry.thread.create_time),
					("0x%x" % entry.thread.teb) if entry.thread.teb is not None else "<unknown>",
				))
				for item in entry.anomaly_evidence:
					lines.append("    evidence: %s" % item)
				for item in entry.uncertainties:
					lines.append("    uncertain: %s" % item)
		if self.uncertainties:
			lines.append("Uncertain:")
			for item in self.uncertainties:
				lines.append("  - %s" % item)
		return "\n".join(lines)


class ReadOnlyCaptureBackend:
	"""Append-only in-memory registry with read-only comparison queries.

	Registrations are copied into immutable values and cannot be updated or
	deleted.  The class never writes to a source minidump.
	"""

	def __init__(self, captures: Iterable[Any] = ()):
		self._captures: List[CaptureRegistration] = []
		for capture in captures:
			self.register(capture)

	def __len__(self) -> int:
		return len(self._captures)

	def __iter__(self):
		return iter(tuple(self._captures))

	@property
	def captures(self) -> Tuple[CaptureRegistration, ...]:
		return tuple(self._captures)

	@property
	def registrations(self) -> Tuple[CaptureRegistration, ...]:
		return self.captures

	def register(self, capture: Any = None, **overrides: Any) -> CaptureRegistration:
		if capture is None:
			data = dict(overrides)
			registration = CaptureRegistration.from_value(data)
		elif isinstance(capture, Mapping) and overrides:
			data = dict(capture)
			data.update(overrides)
			registration = CaptureRegistration.from_value(data)
		elif not isinstance(capture, CaptureRegistration) and hasattr(capture, "header") and hasattr(capture, "threads"):
			registration = CaptureRegistration.from_minidump(capture, **overrides)
		else:
			registration = CaptureRegistration.from_value(capture)
			if overrides:
				registration = replace(
					registration,
					**{key: value for key, value in overrides.items() if hasattr(registration, key)},
				)

		if not registration.capture_id:
			registration = replace(registration, capture_id="capture-%04d" % (len(self._captures) + 1))
		if any(item.capture_id == registration.capture_id for item in self._captures):
			raise ValueError("capture_id already registered: %s" % registration.capture_id)
		if registration.sequence is None:
			registration = replace(registration, sequence=len(self._captures))
		self._captures.append(registration)
		return registration

	register_capture = register
	register_collection = register
	add_capture = register
	add_collection = register

	def register_minidump(self, path: Any, capture_id: Optional[str] = None,
						 collected_at: Any = None, **metadata: Any) -> CaptureRegistration:
		registration = CaptureRegistration.from_minidump(
			path,
			capture_id=capture_id,
			collected_at=collected_at,
			source=os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else None,
			metadata=metadata or None,
		)
		return self.register(registration)

	def get(self, capture_id: str) -> CaptureRegistration:
		for capture in self._captures:
			if capture.capture_id == capture_id:
				return capture
		raise KeyError(capture_id)

	def ordered(self) -> Tuple[CaptureRegistration, ...]:
		if self._captures and all(capture.collected_at is not None for capture in self._captures):
			return tuple(sorted(
				self._captures,
				key=lambda capture: (capture.collected_at, capture.sequence if capture.sequence is not None else 0),
			))
		return tuple(self._captures)

	def adjacent_pairs(self) -> List[Tuple[CaptureRegistration, CaptureRegistration]]:
		ordered = self.ordered()
		return list(zip(ordered, ordered[1:]))

	def compare_adjacent(self) -> List[ThreadComparisonReport]:
		return [self._compare_pair(previous, current, require_adjacent=True)
				for previous, current in self.adjacent_pairs()]

	compare_all_adjacent = compare_adjacent

	def compare(self, previous: Any, current: Any, require_adjacent: bool = False) -> ThreadComparisonReport:
		previous_reg = self.get(previous) if isinstance(previous, str) else CaptureRegistration.from_value(previous)
		current_reg = self.get(current) if isinstance(current, str) else CaptureRegistration.from_value(current)
		return self._compare_pair(previous_reg, current_reg, require_adjacent=require_adjacent)

	compare_captures = compare
	compare_pair = compare

	def compare_nearest(self, capture_id: str) -> ThreadComparisonReport:
		ordered = self.ordered()
		index = next((i for i, capture in enumerate(ordered) if capture.capture_id == capture_id), None)
		if index is None:
			raise KeyError(capture_id)
		candidates = []
		if index > 0:
			candidates.append((index - 1, ordered[index - 1]))
		if index + 1 < len(ordered):
			candidates.append((index + 1, ordered[index + 1]))
		if not candidates:
			raise ValueError("no adjacent capture for %s" % capture_id)
		current = ordered[index]
		if current.collected_at is None:
			candidate = candidates[0][1]
		else:
			candidate = min(
				candidates,
				key=lambda item: abs((item[1].collected_at or current.collected_at) - current.collected_at),
			)[1]
		if ordered.index(candidate) < index:
			return self._compare_pair(candidate, current, require_adjacent=True)
		return self._compare_pair(current, candidate, require_adjacent=True)

	def snapshot(self) -> Tuple[CaptureRegistration, ...]:
		return tuple(self._captures)

	def to_dict(self) -> Dict[str, Any]:
		return {"schema": SCHEMA, "captures": [capture.to_dict() for capture in self._captures]}

	def _compare_pair(self, previous: CaptureRegistration, current: CaptureRegistration,
					  require_adjacent: bool) -> ThreadComparisonReport:
		if previous.capture_id is not None and previous.capture_id == current.capture_id:
			raise ValueError("cannot compare a capture with itself")
		adjacency = self._adjacency(previous, current)
		if require_adjacent and adjacency.is_adjacent is not True:
			raise ValueError("captures are not adjacent in the registry")
		process_comparison = _compare_process(previous.process, current.process)
		return _build_report(previous, current, adjacency, process_comparison)

	def _adjacency(self, previous: CaptureRegistration, current: CaptureRegistration) -> Adjacency:
		ordered = self.ordered()
		index_by_id = {capture.capture_id: index for index, capture in enumerate(ordered)}
		previous_index = index_by_id.get(previous.capture_id)
		current_index = index_by_id.get(current.capture_id)
		uncertainties = []
		is_adjacent = None
		if previous_index is not None and current_index is not None:
			is_adjacent = abs(previous_index - current_index) == 1
		else:
			uncertainties.append("capture adjacency could not be established from the registry")

		delta = None
		ordered_flag = None
		if previous.collected_at is not None and current.collected_at is not None:
			delta = current.collected_at - previous.collected_at
			ordered_flag = delta >= 0
			if delta < 0:
				uncertainties.append("capture timestamps are out of order")
		else:
			uncertainties.append("one or both captures have no collection timestamp")
		if not ordered and previous.sequence is not None and current.sequence is not None:
			if current.sequence != previous.sequence + 1:
				uncertainties.append("capture registration order is not consecutive")
		return Adjacency(
			previous_index=previous_index,
			current_index=current_index,
			is_adjacent=is_adjacent,
			delta_seconds=delta,
			timestamps_ordered=ordered_flag,
			uncertainties=_unique(uncertainties),
		)


def _compare_process(previous: ProcessIdentity, current: ProcessIdentity) -> ProcessComparison:
	evidence = []
	uncertainties = []
	missing = _unique(previous.missing_fields() + current.missing_fields())
	if missing:
		uncertainties.append("process identity is incomplete: %s" % ", ".join(missing))

	if previous.pid is not None and current.pid is not None:
		evidence.append("pid %d == %d" % (previous.pid, current.pid) if previous.pid == current.pid
						else "pid %d != %d" % (previous.pid, current.pid))
	if previous.create_time is not None and current.create_time is not None:
		evidence.append(
			"process.create_time %s == %s" % (_time_text(previous.create_time), _time_text(current.create_time))
			if previous.create_time == current.create_time else
			"process.create_time %s != %s" % (_time_text(previous.create_time), _time_text(current.create_time))
		)
	if previous.boot_id is not None and current.boot_id is not None:
		evidence.append("boot_id matches" if previous.boot_id == current.boot_id else "boot_id differs")
	if previous.image_path is not None and current.image_path is not None:
		evidence.append("image_path matches" if previous.image_path == current.image_path else "image_path differs")

	if previous.pid is not None and current.pid is not None and previous.pid != current.pid:
		relation = "different_process"
	elif previous.create_time is not None and current.create_time is not None and previous.create_time != current.create_time:
		relation = "different_generation"
	elif previous.boot_id is not None and current.boot_id is not None and previous.boot_id != current.boot_id:
		relation = "different_generation"
	elif previous.explicit and current.explicit and previous.generation_key == current.generation_key:
		relation = "same_generation"
	else:
		relation = "uncertain"

	if relation == "same_generation":
		if previous.boot_id is not None and current.boot_id is not None and previous.boot_id != current.boot_id:
			relation = "different_generation"
		elif previous.image_path is not None and current.image_path is not None and previous.image_path != current.image_path:
			uncertainties.append("process image path differs despite matching pid/create_time")
	elif relation == "different_generation" and previous.pid is not None and current.pid is not None and previous.pid != current.pid:
		relation = "different_process"

	return ProcessComparison(
		relation=relation,
		explicit=previous.explicit and current.explicit,
		uncertainties=_unique(uncertainties),
		evidence=_unique(evidence),
	)


def _thread_evidence(thread: ThreadObservation, capture: CaptureRegistration) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
	anomalies = list(thread.anomaly_evidence)
	uncertainties = []

	flag_messages = {
		"MINIDUMP_THREAD_INFO_ERROR_THREAD": "thread info is a placeholder; no thread data beyond the ID",
		"MINIDUMP_THREAD_INFO_EXITED_THREAD": "thread had exited at capture time",
		"MINIDUMP_THREAD_INFO_INVALID_CONTEXT": "thread context could not be retrieved",
		"MINIDUMP_THREAD_INFO_INVALID_INFO": "thread information could not be retrieved",
		"MINIDUMP_THREAD_INFO_INVALID_TEB": "TEB could not be retrieved",
		"MINIDUMP_THREAD_INFO_WRITING_THREAD": "thread was writing the dump",
	}
	for flag in thread.dump_flags:
		anomalies.append("%s: %s" % (flag, flag_messages.get(flag, "dump flag set")))

	if thread.dump_error is not None and thread.dump_error != 0:
		anomalies.append("thread dump_error=0x%x" % thread.dump_error)
	if thread.exit_status is not None and thread.exit_status != 0:
		anomalies.append("thread exit_status=0x%x" % thread.exit_status)
	if thread.exception_code:
		address = "" if thread.exception_address is None else " at 0x%x" % thread.exception_address
		anomalies.append("exception %s%s" % (thread.exception_code, address))

	if thread.info_present is False:
		uncertainties.append("thread info stream has no entry for this thread")
	if thread.thread_id is None:
		uncertainties.append("thread ID is missing")
	if thread.create_time is None:
		uncertainties.append("thread create time is missing")
	if thread.teb is None:
		uncertainties.append("thread TEB is missing")
	if thread.stack_size is not None and thread.stack_size == 0:
		uncertainties.append("thread stack data is absent")
	if thread.context_rva is not None and thread.context_rva == 0:
		uncertainties.append("thread context is absent")

	if (thread.create_time is not None and thread.exit_time is not None
			and thread.exit_time < thread.create_time):
		anomalies.append("thread exit time precedes create time")
	if thread.create_time is not None and capture.collected_at is not None:
		if thread.create_time > capture.collected_at + 1.0:
			anomalies.append("thread create time is after capture time")
	if thread.exit_time is not None and capture.collected_at is not None:
		if thread.exit_time > capture.collected_at + 1.0:
			anomalies.append("thread exit time is after capture time")

	return _unique(anomalies), _unique(uncertainties)


def _thread_entry(side: str, capture: CaptureRegistration, thread: ThreadObservation) -> ThreadEntry:
	anomalies, uncertainties = _thread_evidence(thread, capture)
	return ThreadEntry(
		side=side,
		capture_id=capture.capture_id,
		process=capture.process,
		thread=thread,
		anomaly_evidence=anomalies,
		uncertainties=uncertainties,
	)


def _entry_sort_key(entry: ThreadEntry) -> Tuple[Any, ...]:
	thread = entry.thread
	return (
		thread.thread_id is None,
		thread.thread_id if thread.thread_id is not None else -1,
		thread.create_time is None,
		thread.create_time if thread.create_time is not None else 0.0,
		thread.teb is None,
		thread.teb if thread.teb is not None else 0,
	)


def _build_report(previous: CaptureRegistration, current: CaptureRegistration,
				  adjacency: Adjacency, process_comparison: ProcessComparison) -> ThreadComparisonReport:
	previous_entries = [_thread_entry("previous", previous, thread) for thread in previous.threads]
	current_entries = [_thread_entry("current", current, thread) for thread in current.threads]

	previous_by_tid: Dict[Optional[int], List[ThreadEntry]] = {}
	current_by_tid: Dict[Optional[int], List[ThreadEntry]] = {}
	for entry in previous_entries:
		previous_by_tid.setdefault(entry.thread.thread_id, []).append(entry)
	for entry in current_entries:
		current_by_tid.setdefault(entry.thread.thread_id, []).append(entry)

	all_tids = sorted(
		set(previous_by_tid) | set(current_by_tid),
		key=lambda tid: (tid is None, tid if tid is not None else -1),
	)
	matched: List[ThreadPair] = []
	id_reuse: List[ThreadPair] = []
	only_previous: List[ThreadEntry] = []
	only_current: List[ThreadEntry] = []

	for tid in all_tids:
		left = sorted(previous_by_tid.get(tid, []), key=_entry_sort_key)
		right = sorted(current_by_tid.get(tid, []), key=_entry_sort_key)
		used_right = set()
		for previous_entry in left:
			candidate = _best_thread_candidate(previous_entry, right, used_right, process_comparison.relation)
			if candidate is None:
				only_previous.append(previous_entry)
				continue
			used_right.add(id(candidate))
			pair = _classify_pair(previous_entry, candidate, process_comparison)
			if pair.is_id_reuse:
				id_reuse.append(pair)
			else:
				matched.append(pair)
		for current_entry in right:
			if id(current_entry) not in used_right:
				only_current.append(current_entry)

	uncertainties: List[str] = []
	uncertainties.extend(adjacency.uncertainties)
	uncertainties.extend(process_comparison.uncertainties)
	for pair in matched:
		uncertainties.extend(pair.uncertainties)
	for pair in id_reuse:
		uncertainties.extend(pair.uncertainties)
	for entry in only_previous + only_current:
		uncertainties.extend(entry.uncertainties)
	if previous.collected_at is None:
		uncertainties.append("previous capture has no collection timestamp")
	if current.collected_at is None:
		uncertainties.append("current capture has no collection timestamp")

	return ThreadComparisonReport(
		previous=previous,
		current=current,
		adjacency=adjacency,
		process=process_comparison,
		matched=tuple(sorted(matched, key=lambda pair: (pair.thread_id is None, pair.thread_id or -1))),
		only_previous=tuple(sorted(only_previous, key=_entry_sort_key)),
		only_current=tuple(sorted(only_current, key=_entry_sort_key)),
		id_reuse=tuple(sorted(id_reuse, key=lambda pair: (pair.thread_id is None, pair.thread_id or -1))),
		uncertainties=_unique(uncertainties),
	)


def _best_thread_candidate(previous_entry: ThreadEntry, candidates: Sequence[ThreadEntry],
						   used: set, process_relation: str) -> Optional[ThreadEntry]:
	available = [entry for entry in candidates if id(entry) not in used]
	if not available:
		return None

	left = previous_entry.thread
	best = None
	best_score = None
	for entry in available:
		right = entry.thread
		score = 0
		if left.create_time is not None and right.create_time is not None:
			if left.create_time == right.create_time:
				score += 100
			else:
				score -= 100
		if left.teb is not None and right.teb is not None:
			if left.teb == right.teb:
				score += 50
			else:
				score -= 50
		if left.start_address is not None and right.start_address is not None:
			if left.start_address == right.start_address:
				score += 10
		if best_score is None or score > best_score:
			best = entry
			best_score = score
	return best


def _classify_pair(previous: ThreadEntry, current: ThreadEntry,
				   process_comparison: ProcessComparison) -> ThreadPair:
	left = previous.thread
	right = current.thread
	evidence = list(process_comparison.evidence)
	uncertainties = list(process_comparison.uncertainties)
	uncertainties.extend(previous.uncertainties)
	uncertainties.extend(current.uncertainties)

	if left.create_time is not None and right.create_time is not None:
		if left.create_time == right.create_time:
			evidence.append("thread.create_time matches: %s" % _time_text(left.create_time))
		else:
			evidence.append("thread.create_time differs: %s -> %s" % (
				_time_text(left.create_time), _time_text(right.create_time)))
	else:
		uncertainties.append("thread create time unavailable for identity comparison")
	if left.teb is not None and right.teb is not None:
		if left.teb == right.teb:
			evidence.append("thread TEB matches: 0x%x" % left.teb)
		else:
			evidence.append("thread TEB differs: 0x%x -> 0x%x" % (left.teb, right.teb))
	else:
		uncertainties.append("thread TEB unavailable for identity comparison")
	if left.start_address is not None and right.start_address is not None and left.start_address != right.start_address:
		evidence.append("thread start address differs: 0x%x -> 0x%x" % (
			left.start_address, right.start_address))

	relation = process_comparison.relation
	if relation in ("different_generation", "different_process"):
		status = "id_reused"
	elif relation == "same_generation":
		if left.create_time is not None and right.create_time is not None:
			if left.create_time != right.create_time:
				status = "id_reused"
			elif left.teb is not None and right.teb is not None and left.teb != right.teb:
				status = "uncertain"
			else:
				status = "matched"
		elif left.teb is not None and right.teb is not None:
			status = "matched_uncertain" if left.teb == right.teb else "id_reused_uncertain"
		elif left.start_address is not None and right.start_address is not None and left.start_address != right.start_address:
			status = "id_reused_uncertain"
		else:
			status = "matched_uncertain"
	else:
		if left.create_time is not None and right.create_time is not None:
			status = "matched_uncertain" if left.create_time == right.create_time else "id_reused_uncertain"
		elif left.teb is not None and right.teb is not None:
			status = "matched_uncertain" if left.teb == right.teb else "id_reused_uncertain"
		else:
			status = "uncertain"

	return ThreadPair(
		status=status,
		thread_id=left.thread_id if left.thread_id is not None else right.thread_id,
		previous=previous,
		current=current,
		evidence=_unique(evidence),
		uncertainties=_unique(uncertainties),
	)


def compare_captures(previous: Any, current: Any,
					 previous_index: Optional[int] = None,
					 current_index: Optional[int] = None) -> ThreadComparisonReport:
	"""Compare two already-registered observations without a registry."""

	previous_reg = CaptureRegistration.from_value(previous)
	current_reg = CaptureRegistration.from_value(current)
	delta = None
	ordered = None
	uncertainties = []
	if previous_reg.collected_at is not None and current_reg.collected_at is not None:
		delta = current_reg.collected_at - previous_reg.collected_at
		ordered = delta >= 0
		if not ordered:
			uncertainties.append("capture timestamps are out of order")
	else:
		uncertainties.append("one or both captures have no collection timestamp")
	adjacency = Adjacency(
		previous_index=previous_index,
		current_index=current_index,
		is_adjacent=True if previous_index is None and current_index is None else
		(previous_index is not None and current_index is not None and abs(previous_index - current_index) == 1),
		delta_seconds=delta,
		timestamps_ordered=ordered,
		uncertainties=_unique(uncertainties),
	)
	return _build_report(previous_reg, current_reg, adjacency, _compare_process(previous_reg.process, current_reg.process))


def compare_minidumps(previous: Any, current: Any, **kwargs: Any) -> ThreadComparisonReport:
	return compare_captures(
		CaptureRegistration.from_minidump(previous, **kwargs),
		CaptureRegistration.from_minidump(current, **kwargs),
	)


def compare_adjacent_captures(captures: Iterable[Any]) -> List[ThreadComparisonReport]:
	return ReadOnlyCaptureBackend(captures).compare_adjacent()


# Friendly aliases for callers that use service-oriented naming.
CaptureBackend = ReadOnlyCaptureBackend
ThreadComparisonBackend = ReadOnlyCaptureBackend
ThreadComparison = ThreadComparisonReport
CaptureRegistry = ReadOnlyCaptureBackend
ThreadTracker = ReadOnlyCaptureBackend
compare_threads = compare_captures


def _load_registrations(path: str) -> List[CaptureRegistration]:
	with open(path, "r", encoding="utf-8") as handle:
		data = json.load(handle)
	if isinstance(data, Mapping):
		data = data.get("captures", [data])
	return [CaptureRegistration.from_value(item) for item in data]


def main(argv: Optional[Sequence[str]] = None) -> int:
	parser = argparse.ArgumentParser(description="Compare adjacent minidump thread captures")
	parser.add_argument("minidumps", nargs="*", help="two or more minidump files")
	parser.add_argument("--registry", help="JSON file containing capture registrations")
	parser.add_argument("--json", action="store_true", dest="as_json", help="emit JSON")
	parser.add_argument("--previous-id", help="compare this registered capture with its successor")
	args = parser.parse_args(argv)

	backend = ReadOnlyCaptureBackend()
	if args.registry:
		for registration in _load_registrations(args.registry):
			backend.register(registration)
	for path in args.minidumps:
		backend.register_minidump(path)

	if args.previous_id:
		reports = [backend.compare_nearest(args.previous_id)]
	else:
		reports = backend.compare_adjacent()

	if args.as_json:
		print(json.dumps([report.to_dict() for report in reports], indent=2, default=str))
	else:
		print("\n\n".join(report.format_text() for report in reports))
	return 0


if __name__ == "__main__":
	sys.exit(main())
