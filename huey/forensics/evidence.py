"""Evidence loading and normalization.

The recovered artefacts are not guaranteed to share one schema: signal
exports may flatten the Huey task object, schedule snapshots may use eta or
planned_at, result dumps may be JSON arrays or keyed maps, and worker logs
may be JSON lines or plain text.  This module turns every source into
immutable Fragment objects and normalizes them into Observation records.

Normalization is alias-tolerant but identity-strict: task instance identity
always comes from an explicit task id (or nested task.id), never from the
task display name.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

from huey.forensics.model import (
    EvidenceBundle,
    Fragment,
    WorkerIdentity,
    canonical_json,
    digest_value,
    parse_timestamp,
    sha256_text,
    stable_fid,
    unique_strings,
    P_CANCELED,
    P_COMPLETE,
    P_DEQUEUED,
    P_ENQUEUED,
    P_ERROR,
    P_EXECUTING,
    P_EXPIRED,
    P_INTERRUPTED,
    P_LOCKED,
    P_RATE_LIMITED,
    P_REQUEUED,
    P_RETRYING,
    P_REVOKED,
    P_REVOKE_REQUEST,
    P_SCHEDULED,
    P_TIMEOUT,
    SRC_MANIFEST,
    SRC_REVOCATIONS,
    SRC_RESULTS,
    SRC_SCHEDULE,
    SRC_SIGNALS,
    SRC_UNKNOWN,
    SRC_WORKER_LOG,
)

PathLike = Union[str, Path]

_JSON_SUFFIXES = {".json", ".jsonl"}
_TEXT_SUFFIXES = {".log", ".txt"}
_SUPPORTED_SUFFIXES = _JSON_SUFFIXES | _TEXT_SUFFIXES


PHASE_ALIASES = {
    "enqueued": P_ENQUEUED,
    "enqueue": P_ENQUEUED,
    "queued": P_ENQUEUED,
    "enqueue_task": P_ENQUEUED,
    "dequeued": P_DEQUEUED,
    "dequeue": P_DEQUEUED,
    "popped": P_DEQUEUED,
    "pop": P_DEQUEUED,
    "scheduled": P_SCHEDULED,
    "schedule": P_SCHEDULED,
    "schedule_added": P_SCHEDULED,
    "added_to_schedule": P_SCHEDULED,
    "executing": P_EXECUTING,
    "execute": P_EXECUTING,
    "execution_started": P_EXECUTING,
    "started": P_EXECUTING,
    "run_start": P_EXECUTING,
    "complete": P_COMPLETE,
    "completed": P_COMPLETE,
    "executed": P_COMPLETE,
    "success": P_COMPLETE,
    "succeeded": P_COMPLETE,
    "finished": P_COMPLETE,
    "task_complete": P_COMPLETE,
    "error": P_ERROR,
    "failed": P_ERROR,
    "failure": P_ERROR,
    "exception": P_ERROR,
    "task_error": P_ERROR,
    "retrying": P_RETRYING,
    "retry": P_RETRYING,
    "retry_scheduled": P_RETRYING,
    "retry_enqueued": P_RETRYING,
    "requeued": P_REQUEUED,
    "requeue": P_REQUEUED,
    "re-queued": P_REQUEUED,
    "re-queue": P_REQUEUED,
    "requeued_task": P_REQUEUED,
    "revoked": P_REVOKED,
    "revoke": P_REVOKED,
    "task_revoked": P_REVOKED,
    "revocation": P_REVOKE_REQUEST,
    "revoke_request": P_REVOKE_REQUEST,
    "revoke_record": P_REVOKE_REQUEST,
    "canceled": P_CANCELED,
    "cancelled": P_CANCELED,
    "cancelled_task": P_CANCELED,
    "cancel": P_CANCELED,
    "expired": P_EXPIRED,
    "expire": P_EXPIRED,
    "interrupted": P_INTERRUPTED,
    "interrupt": P_INTERRUPTED,
    "timeout": P_TIMEOUT,
    "timed_out": P_TIMEOUT,
    "timed out": P_TIMEOUT,
    "rate-limited": P_RATE_LIMITED,
    "rate_limited": P_RATE_LIMITED,
    "rate limited": P_RATE_LIMITED,
    "locked": P_LOCKED,
    "lock_held": P_LOCKED,
}

_TEXT_PHASE_KEYWORDS = (
    ("rate-limited", P_RATE_LIMITED),
    ("rate limited", P_RATE_LIMITED),
    ("rate_limited", P_RATE_LIMITED),
    ("timed out", P_TIMEOUT),
    ("timeout", P_TIMEOUT),
    ("dequeued", P_DEQUEUED),
    ("requeued", P_REQUEUED),
    ("re-queued", P_REQUEUED),
    ("requeue", P_REQUEUED),
    ("executing", P_EXECUTING),
    ("execution started", P_EXECUTING),
    ("complete", P_COMPLETE),
    ("completed", P_COMPLETE),
    ("succeeded", P_COMPLETE),
    ("enqueued", P_ENQUEUED),
    ("retrying", P_RETRYING),
    ("revoked", P_REVOKED),
    ("canceled", P_CANCELED),
    ("cancelled", P_CANCELED),
    ("expired", P_EXPIRED),
    ("interrupted", P_INTERRUPTED),
    ("locked", P_LOCKED),
    ("error", P_ERROR),
    ("failed", P_ERROR),
    ("failure", P_ERROR),
    ("scheduled", P_SCHEDULED),
)

_LOG_TS_RE = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s*(.*)$"
)
_KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"]*)\"|'([^']*)'|(\S+))")
_WORKER_PATTERN_RE = re.compile(
    r"Worker\s+([A-Za-z0-9_.-]+)\s+\(pid=(\d+)\)\s+on\s+([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_CONF_ITEM_RE = re.compile(r"CONF-\d{4}-\d{4}-\d{3}")

_ITEM_FIELD_KEYS = (
    "item_id",
    "confidential_item_id",
    "confidential_item",
    "doc_id",
    "document_id",
    "case_file_id",
    "secret_id",
    "payload_ref",
    "item_ref",
    "item",
    "record_id",
)

_TIME_KEYS = (
    "ts",
    "timestamp",
    "time",
    "event_time",
    "occurred_at",
    "logged_at",
    "at",
    "created_at",
    "recorded_at",
    "logged",
    "event_ts",
)
_PLANNED_TIME_KEYS = (
    "eta",
    "planned_at",
    "scheduled_at",
    "run_at",
    "not_before",
    "due_at",
    "planned_time",
)


def _pick(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record:
            value = record[key]
            if value is not None and value != "":
                return value
    return None


def map_phase(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().lower().replace(" ", "_")
    if text in PHASE_ALIASES:
        return PHASE_ALIASES[text]
    return PHASE_ALIASES.get(str(raw).strip().lower())


def detect_text_phase(text: str) -> Optional[str]:
    lowered = text.lower()
    for keyword, phase in _TEXT_PHASE_KEYWORDS:
        pattern = r"(?<![a-z0-9_])" + re.escape(keyword) + r"(?![a-z0-9_])"
        if re.search(pattern, lowered):
            return phase
    return None


def _iter_kv(text: str):
    for match in _KV_RE.finditer(text):
        key = match.group(1)
        if match.group(2) is not None:
            value = match.group(2)
        elif match.group(3) is not None:
            value = match.group(3)
        else:
            value = match.group(4)
        if match.group(2) is None and match.group(3) is None:
            value = value.rstrip(")];,}")
        if key == "pid":
            try:
                value = int(value)
            except (TypeError, ValueError):
                pass
        yield key, value


def parse_text_log_line(line: str) -> Optional[dict[str, Any]]:
    """Parse one plain-text worker/consumer log line into a record dict."""
    stripped = line.rstrip("\n")
    if not stripped.strip() or stripped.lstrip().startswith("#"):
        return None
    match = _LOG_TS_RE.match(stripped)
    if not match:
        kv = dict(_iter_kv(stripped))
        if not kv:
            return {"_text": stripped, "_unparsed": True}
        record = dict(kv)
        record["_text"] = stripped
        phase = detect_text_phase(stripped)
        if phase:
            record["event"] = phase
        return record

    timestamp_raw, remainder = match.groups()
    record: dict[str, Any] = {"ts": timestamp_raw, "_text": stripped}

    prefix_match = re.match(
        r"^(?:(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\s+)?"
        r"([A-Za-z0-9_.]+)\s+(.*)$",
        remainder,
        re.IGNORECASE,
    )
    message = remainder
    if prefix_match:
        level, logger, message = prefix_match.groups()
        if level:
            record["level"] = level.upper()
        if logger and (("." in logger) or logger.startswith("huey")):
            record["logger"] = logger

    for key, value in _iter_kv(message):
        record.setdefault(key, value)

    worker_match = _WORKER_PATTERN_RE.search(message)
    if worker_match:
        # The Worker banner is authoritative for identity even when the same
        # line also contains parenthesized key=value tokens.
        record["worker_id"] = worker_match.group(1)
        record["pid"] = int(worker_match.group(2))
        record["host"] = worker_match.group(3)

    phase = detect_text_phase(message)
    if phase:
        record["event"] = phase
    return record


def classify_source(source_id: str, kind_hint: Optional[str] = None) -> str:
    if kind_hint:
        return kind_hint
    name = source_id.lower()
    if name.endswith("manifest.json") or "manifest" in Path(name).name:
        return SRC_MANIFEST
    if "revoc" in name or "control" in name:
        return SRC_REVOCATIONS
    if "result" in name:
        return SRC_RESULTS
    if "schedule" in name or "sched" in name or "cron" in name:
        return SRC_SCHEDULE
    if "worker" in name or name.endswith(tuple(_TEXT_SUFFIXES)):
        return SRC_WORKER_LOG
    if "signal" in name or "audit" in name or name.endswith(".jsonl"):
        return SRC_SIGNALS
    if name.endswith(".json"):
        return SRC_SIGNALS
    return SRC_UNKNOWN


def _records_from_json_document(
    data: Any, source_id: str
) -> list[tuple[dict, int, str]]:
    entries: list[tuple[dict, int, str]] = []
    if isinstance(data, list):
        for index, item in enumerate(data):
            if isinstance(item, dict):
                entries.append((item, index, "%s#record-%d" % (source_id, index + 1)))
        return entries
    if isinstance(data, dict):
        for container_key in (
            "records",
            "events",
            "entries",
            "items",
            "signals",
            "tasks",
            "candidates",
            "rows",
            "fragments",
        ):
            container = data.get(container_key)
            if isinstance(container, list):
                for index, item in enumerate(container):
                    if isinstance(item, dict):
                        entries.append(
                            (
                                item,
                                index,
                                "%s#%s-%d" % (source_id, container_key, index + 1),
                            )
                        )
                return entries
        if data and all(isinstance(value, dict) for value in data.values()):
            for index, (key, value) in enumerate(data.items()):
                record = dict(value)
                record.setdefault("key", key)
                entries.append((record, index, "%s#key-%s" % (source_id, key)))
            return entries
        entries.append((data, 0, "%s#record-1" % source_id))
    return entries


def parse_source_text(
    text: str, source_id: str, source_kind: str
) -> list[tuple[dict[str, Any], int, str]]:
    """Return (record, seq, cite) triples for one source file."""
    stripped = text.strip()
    suffix = Path(source_id).suffix.lower()
    entries: list[tuple[dict[str, Any], int, str]] = []

    if suffix == ".json" and stripped:
        try:
            data = json.loads(stripped)
            parsed = _records_from_json_document(data, source_id)
            if parsed:
                return parsed
        except (json.JSONDecodeError, ValueError):
            pass

    seq = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        record: Optional[dict[str, Any]] = None
        if suffix in _JSON_SUFFIXES or line.lstrip().startswith(("{", "[")):
            try:
                parsed_line = json.loads(line)
                if isinstance(parsed_line, dict):
                    record = parsed_line
            except (json.JSONDecodeError, ValueError):
                record = None
        if record is None:
            record = parse_text_log_line(line)
            if record is None:
                record = {"_text": line, "_unparsed": True}
        entries.append((record, seq, "%s:L%d" % (source_id, lineno)))
        seq += 1
    return entries


def add_records(
    bundle: EvidenceBundle,
    records: list[dict[str, Any]],
    source_id: str,
    source_kind: str,
    batch_id: str,
) -> list[Fragment]:
    """Add already-parsed records (one dict per fragment) to a bundle."""
    bundle.add_batch(batch_id)
    fragments: list[Fragment] = []
    for seq, record in enumerate(records):
        digest = sha256_text(canonical_json(record))
        fid = stable_fid(batch_id, source_id, seq, digest)
        fragment = Fragment(
            fid=fid,
            source_id=source_id,
            source_kind=source_kind,
            batch_id=batch_id,
            seq=seq,
            cite="%s#record-%d" % (source_id, seq + 1),
            digest=digest,
            raw=record,
        )
        fragments.append(bundle.add_fragment(fragment))
    return fragments


def _source_id_for(file_path: Path, input_path: Path) -> str:
    try:
        if input_path.is_dir():
            return str(file_path.relative_to(input_path)).replace("\\", "/")
    except ValueError:
        pass
    return file_path.name


def load_paths_into_bundle(
    bundle: EvidenceBundle,
    paths: list[PathLike],
    batch_id: str,
    label: str = "",
    received_at: Optional[str] = None,
    kind_hint: Optional[str] = None,
) -> list[Fragment]:
    """Load files/directories into an existing bundle under one batch."""
    bundle.add_batch(batch_id, label=label, received_at=received_at)
    all_fragments: list[Fragment] = []
    files: list[tuple[Path, Path]] = []
    for raw_path in paths:
        input_path = Path(raw_path).expanduser()
        if input_path.is_dir():
            for child in sorted(input_path.rglob("*")):
                if child.is_file() and child.suffix.lower() in _SUPPORTED_SUFFIXES:
                    files.append((child, input_path))
        elif input_path.is_file():
            files.append((input_path, input_path.parent))
        else:
            raise FileNotFoundError("evidence path not found: %s" % raw_path)

    used_ids: dict[str, int] = {}
    for file_path, base in files:
        source_id = _source_id_for(file_path, base)
        if source_id in used_ids:
            used_ids[source_id] += 1
            source_id = "%s#%d" % (source_id, used_ids[source_id])
        else:
            used_ids[source_id] = 1
        source_kind = classify_source(source_id, kind_hint)
        text = file_path.read_text(encoding="utf-8", errors="replace")
        entries = parse_source_text(text, source_id, source_kind)
        for record, seq, cite in entries:
            digest = sha256_text(canonical_json(record))
            fid = stable_fid(batch_id, source_id, seq, digest)
            fragment = Fragment(
                fid=fid,
                source_id=source_id,
                source_kind=source_kind,
                batch_id=batch_id,
                seq=seq,
                cite=cite,
                digest=digest,
                raw=record,
                path=str(file_path),
            )
            all_fragments.append(bundle.add_fragment(fragment))
    return all_fragments


def load_bundle(
    paths: Union[PathLike, list[PathLike]],
    batch_id: str = "batch-1",
    label: str = "",
    received_at: Optional[str] = None,
) -> EvidenceBundle:
    """Create a bundle from one or more evidence files/directories."""
    if isinstance(paths, (str, Path)):
        paths = [paths]
    bundle = EvidenceBundle()
    load_paths_into_bundle(
        bundle, list(paths), batch_id=batch_id, label=label, received_at=received_at
    )
    return bundle


@dataclass
class Observation:
    """Normalized view of one evidence fragment."""

    fragment: Fragment
    at: Optional[Any] = None
    time_role: Optional[str] = None
    planned_at: Optional[Any] = None
    phase: Optional[str] = None
    task_id: Optional[str] = None
    task_name: Optional[str] = None
    worker: Optional[WorkerIdentity] = None
    result_key: Optional[str] = None
    result_key_inferred: bool = False
    result_digest: Optional[str] = None
    result_value: Any = None
    result_preview: Optional[str] = None
    outcome_hint: Optional[str] = None
    item_refs: list[str] = field(default_factory=list)
    parent_task_id: Optional[str] = None
    root_task_id: Optional[str] = None
    chain_id: Optional[str] = None
    revoke_key: Optional[str] = None
    revoke_once: Optional[bool] = None
    revoke_until: Optional[Any] = None
    reason: Optional[str] = None
    attempt: Optional[int] = None
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def fid(self) -> str:
        return self.fragment.fid

    @property
    def cite(self) -> str:
        return self.fragment.cite

    def worker_key(self) -> Optional[str]:
        return self.worker.key() if self.worker else None


def _coerce_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            match = re.search(r"\d+", str(value))
            return int(match.group(0)) if match else None


def normalize_worker(record: dict[str, Any]) -> Optional[WorkerIdentity]:
    nested = record.get("worker")
    nested_dict = nested if isinstance(nested, dict) else {}
    worker_id = _pick(
        record,
        "worker_id",
        "worker_name",
        "worker",
        "consumer_id",
        "consumer",
        "worker_process",
    )
    if isinstance(worker_id, dict):
        nested_dict = worker_id
        worker_id = None
    worker_id = worker_id or _pick(nested_dict, "worker_id", "name", "id")
    pid = _coerce_int(_pick(record, "pid", "process_id", "os_pid"))
    if pid is None:
        pid = _coerce_int(_pick(nested_dict, "pid", "process_id"))
    host = _pick(record, "host", "hostname", "node", "host_name", "machine")
    host = host or _pick(nested_dict, "host", "hostname", "node")
    process_name = _pick(
        record, "process", "process_name", "source_process", "process_kind"
    )
    process_name = process_name or _pick(nested_dict, "process_name", "process")
    role = _pick(record, "worker_role", "role", "consumer_role")
    if not any([worker_id, pid is not None, host, process_name, role]):
        return None
    return WorkerIdentity(
        worker_id=str(worker_id) if worker_id is not None else None,
        pid=pid,
        host=str(host) if host else None,
        process_name=str(process_name) if process_name else None,
        role=str(role) if role else None,
    )


def _outcome_hint(record: dict[str, Any], value: Any) -> Optional[str]:
    explicit = _pick(record, "outcome", "result_outcome", "status_hint")
    if explicit:
        text = str(explicit).strip().lower()
        if text in ("success", "ok", "complete", "completed"):
            return "success"
        if text in ("error", "failure", "failed", "exception"):
            return "error"
        return text
    if isinstance(value, dict):
        if (
            value.get("__huey_error__")
            or value.get("error_type")
            or value.get("exc_type")
            or value.get("exception")
        ):
            return "error"
        status = value.get("status")
        if isinstance(status, str):
            if status.lower() in ("ok", "success", "processed", "complete"):
                return "success"
            if status.lower() in ("error", "failed", "failure"):
                return "error"
    if isinstance(record.get("error_type"), str) or record.get("error_message"):
        return "error"
    return "unknown" if value is not None else None


def _extract_item_refs(record: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in _ITEM_FIELD_KEYS:
        value = record.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            refs.append(str(value))
        elif isinstance(value, dict):
            inner = (
                value.get("id")
                or value.get("item_id")
                or value.get("doc_id")
                or value.get("ref")
            )
            if inner:
                refs.append(str(inner))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, (str, int)):
                    refs.append(str(item))
                elif isinstance(item, dict):
                    inner = item.get("id") or item.get("item_id")
                    if inner:
                        refs.append(str(inner))
    blob_parts = []
    for key in (
        "args",
        "kwargs",
        "payload",
        "detail",
        "message",
        "_text",
        "error_message",
        "note",
    ):
        if key in record:
            blob_parts.append(canonical_json(record[key]))
    blob = "\n".join(blob_parts)
    refs.extend(_CONF_ITEM_RE.findall(blob))
    return unique_strings(refs)


def _correlation_id(record: dict[str, Any], *keys: str) -> Optional[str]:
    correlation = record.get("correlation")
    corr = correlation if isinstance(correlation, dict) else {}
    for key in keys:
        value = record.get(key)
        if value is None:
            value = corr.get(key)
        if isinstance(value, dict):
            value = value.get("id") or value.get("task_id")
        if value not in (None, ""):
            return str(value)
    return None


def normalize(fragment: Fragment) -> Observation:
    record = fragment.raw
    task_obj = record.get("task")
    task_dict = task_obj if isinstance(task_obj, dict) else None

    task_id = _pick(record, "task_id", "taskid", "task_uuid", "task_instance_id")
    if task_id is None and task_dict is not None:
        task_id = _pick(task_dict, "id", "task_id", "uuid")
    if (
        task_id is None
        and isinstance(task_obj, str)
        and map_phase(_pick(record, "signal", "event", "phase")) is not None
    ):
        task_id = task_obj
    if task_id is None:
        top_id = _pick(record, "id")
        if top_id and (
            _pick(record, "task_name", "name")
            or _pick(record, "signal", "event", "event_type", "phase")
            or fragment.source_kind in (SRC_SIGNALS, SRC_SCHEDULE)
        ):
            task_id = str(top_id)
    task_id = str(task_id) if task_id is not None else None

    task_name = _pick(record, "task_name", "task_function", "task", "name")
    if isinstance(task_name, dict):
        task_name = _pick(task_name, "name", "task_name")
    if task_name is None and task_dict is not None:
        task_name = _pick(task_dict, "name", "task_name", "func")
    if task_name is not None and not isinstance(task_name, str):
        task_name = str(task_name)
    if (
        task_id
        and task_name is None
        and isinstance(task_obj, str)
        and task_obj == task_id
    ):
        task_name = task_obj

    event_time_raw = _pick(record, *_TIME_KEYS)
    occurred_at = parse_timestamp(event_time_raw)
    planned_at = parse_timestamp(_pick(record, *_PLANNED_TIME_KEYS))

    phase_raw = _pick(record, "signal", "event", "event_type", "phase", "type")
    phase = map_phase(phase_raw)
    if phase is None and fragment.source_kind == SRC_SCHEDULE:
        phase = P_SCHEDULED
    if phase is None and fragment.source_kind == SRC_REVOCATIONS:
        action = str(_pick(record, "action", "operation") or "").lower()
        if action == "revoked":
            phase = P_REVOKED
        else:
            phase = P_REVOKE_REQUEST
    if phase is None and fragment.source_kind == SRC_WORKER_LOG:
        phase = detect_text_phase(str(record.get("_text") or ""))
    if phase is None and record.get("_text"):
        phase = detect_text_phase(str(record.get("_text")))

    if occurred_at is not None:
        at = occurred_at
        time_role = "observed"
    elif planned_at is not None:
        at = planned_at
        time_role = "planned"
    else:
        at = None
        time_role = None

    worker = normalize_worker(record)

    result_key = _pick(record, "result_key", "storage_result_key")
    key_inferred = False
    result_context = (
        fragment.source_kind == SRC_RESULTS
        or _pick(record, "is_result") is True
        or (
            record.get("value") is not None
            and fragment.source_kind in (SRC_RESULTS, SRC_SIGNALS, SRC_WORKER_LOG)
        )
    )
    if result_context:
        if result_key is None:
            result_key = _pick(record, "key")
        if result_key is None and task_id:
            result_key = task_id
            key_inferred = True
    result_key = str(result_key) if result_key is not None else None

    result_value = _pick(record, "value", "result", "payload", "data", "result_value")
    result_digest = _pick(
        record, "result_digest", "value_sha256", "result_sha256", "digest", "sha256"
    )
    if result_digest is None and result_value is not None:
        result_digest = digest_value(result_value)
    result_digest = str(result_digest) if result_digest is not None else None
    preview = None
    if result_value is not None:
        rendered = canonical_json(result_value)
        preview = rendered if len(rendered) <= 160 else rendered[:157] + "..."
    outcome_hint = _outcome_hint(record, result_value)

    item_refs = _extract_item_refs(record)
    parent_task_id = _correlation_id(
        record,
        "parent_task_id",
        "parent_id",
        "caused_by_task_id",
        "caused_by",
        "enqueued_by",
        "parent",
    )
    root_task_id = _correlation_id(record, "root_task_id", "root_id")
    chain_id = _correlation_id(record, "chain_id", "chain", "chain_ref")

    revoke_key = _pick(record, "revoke_key", "revocation_key")
    if revoke_key is None and phase == P_REVOKE_REQUEST and task_id:
        revoke_key = "r:" + task_id
    revoke_once = record.get("revoke_once")
    if isinstance(revoke_once, str):
        revoke_once = revoke_once.lower() in ("true", "1", "yes")
    revoke_until = parse_timestamp(_pick(record, "revoke_until"))

    attempt = _coerce_int(_pick(record, "attempt", "attempt_no", "attempt_index"))
    reason = _pick(record, "reason", "requeue_reason", "failure_reason", "note")

    extras = {
        key: record[key]
        for key in (
            "queue",
            "priority",
            "retries",
            "retry_delay",
            "error_type",
            "error_message",
            "requested_by",
            "by",
            "recorder",
            "source",
            "level",
            "logger",
            "action",
            "exported_at",
            "snapshot_at",
            "attempts",
            "max_attempts",
        )
        if key in record and not isinstance(record[key], (dict, list))
    }

    return Observation(
        fragment=fragment,
        at=at,
        time_role=time_role,
        planned_at=planned_at,
        phase=phase,
        task_id=task_id,
        task_name=task_name,
        worker=worker,
        result_key=result_key,
        result_key_inferred=key_inferred,
        result_digest=result_digest,
        result_value=result_value,
        result_preview=preview,
        outcome_hint=outcome_hint,
        item_refs=item_refs,
        parent_task_id=parent_task_id,
        root_task_id=root_task_id,
        chain_id=chain_id,
        revoke_key=str(revoke_key) if revoke_key else None,
        revoke_once=bool(revoke_once) if revoke_once is not None else None,
        revoke_until=revoke_until,
        reason=str(reason) if reason else None,
        attempt=attempt,
        extras=extras,
    )


def normalize_all(bundle: EvidenceBundle) -> list[Observation]:
    return [normalize(fragment) for fragment in bundle.fragments]
