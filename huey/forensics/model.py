"""Core data model for local Huey timeline review.

The forensic review is deliberately evidence-first.  Every conclusion is
built from immutable Fragment objects recovered from one of the surviving
artefact classes (Huey signal/audit records, the scheduling list, the
partial result store, revocation controls or worker logs).

The module is stdlib-only and additive: it never imports or monkeypatches
the running Huey machinery, so it can review exported artefacts offline.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional


SCHEMA_VERSION = "huey-timeline-review/1"

# Evidence source kinds.
SRC_SIGNALS = "signal_log"
SRC_SCHEDULE = "schedule_list"
SRC_RESULTS = "result_store"
SRC_WORKER_LOG = "worker_log"
SRC_REVOCATIONS = "revocation_registry"
SRC_MANIFEST = "manifest"
SRC_UNKNOWN = "unknown"

# Canonical lifecycle phases.  Names follow Huey signal vocabulary where a
# direct mapping exists; the extra audit phases (dequeued/requeued) cover
# queue-audit and worker-log observations that Huey does not emit as signals.
P_ENQUEUED = "enqueued"
P_DEQUEUED = "dequeued"
P_SCHEDULED = "scheduled"
P_EXECUTING = "executing"
P_COMPLETE = "complete"
P_ERROR = "error"
P_RETRYING = "retrying"
P_REQUEUED = "requeued"
P_REVOKED = "revoked"
P_CANCELED = "canceled"
P_EXPIRED = "expired"
P_INTERRUPTED = "interrupted"
P_TIMEOUT = "timeout"
P_RATE_LIMITED = "rate_limited"
P_LOCKED = "locked"
P_REVOKE_REQUEST = "revoke_request"

# Terminal / open phase groupings.
TERMINAL_SUCCESS = frozenset({P_COMPLETE})
TERMINAL_STOP = frozenset(
    {
        P_REVOKED,
        P_CANCELED,
        P_EXPIRED,
        P_ERROR,
        P_TIMEOUT,
        P_RATE_LIMITED,
        P_LOCKED,
        P_INTERRUPTED,
    }
)
TERMINAL_FAILURE = frozenset({P_ERROR, P_TIMEOUT, P_RATE_LIMITED, P_LOCKED})
WORKER_SIDE_PHASES = frozenset(
    {
        P_DEQUEUED,
        P_EXECUTING,
        P_COMPLETE,
        P_ERROR,
        P_RETRYING,
        P_REQUEUED,
        P_REVOKED,
        P_CANCELED,
        P_EXPIRED,
        P_INTERRUPTED,
        P_TIMEOUT,
        P_RATE_LIMITED,
        P_LOCKED,
    }
)

# Case execution states.  A state describes what the recovered evidence
# supports; it is never a claim about the physical world beyond the artefacts.
ST_COMPLETED = "completed"
ST_REVOKED = "revoked"
ST_CANCELED = "canceled"
ST_EXPIRED = "expired"
ST_FAILED = "failed"
ST_AWAITING_RETRY = "awaiting_retry"
ST_EXECUTION_PENDING = "execution_pending"

# Attribution verdicts for "did worker W handle confidential item I".
ATTR_PROVEN = "proven"
ATTR_DEQUEUED_ONLY = "dequeued_only"
ATTR_SAME_NAME_UNRELATED = "same_name_unrelated"
ATTR_UNPROVEN = "unproven"

# Finding epistemic statuses.
F_PROVEN = "proven"
F_PENDING = "pending"
F_AMBIGUOUS = "ambiguous"
F_EXCLUDED = "excluded"
F_RESOLVED = "resolved"

# Stable reason codes used by the engine and downstream tooling.
REASON_PLANNED_TIME_ONLY = "planned_time_is_not_completion"
REASON_DEQUEUE_REQUEUE_ONLY = "dequeue_and_requeue_without_execution"
REASON_DEQUEUE_ONLY = "dequeue_without_execution_evidence"
REASON_EXECUTING_NO_TERMINAL = "executing_without_terminal_evidence"
REASON_RESULT_ONLY = "result_candidate_without_completion_signal"
REASON_SAME_NAME_DIFFERENT_INSTANCE = "same_task_name_different_instance"
REASON_MISSING_WORKER_LOG = "short_lived_worker_log_missing"
REASON_AMBIGUOUS_RESULT_KEY = "multiple_candidates_for_result_key"
REASON_EXPLICIT_CORRELATION = "explicit_correlation_key"
REASON_PROXIMITY_ONLY = "temporal_proximity_without_correlation"

# The incident scenario uses Asia/Shanghai wall-clock timestamps.  Naive
# timestamps in imported artefacts are interpreted in this zone; aware
# timestamps are preserved and compared on the absolute timeline.
DEFAULT_TZ = timezone(timedelta(hours=8))


def parse_timestamp(
    value: Any, assume_tz: Optional[timezone] = None
) -> Optional[datetime]:
    """Parse a timestamp from JSON/log/epoch forms.

    Returns a timezone-aware datetime (naive values are assumed to use
    assume_tz, defaulting to the incident local zone).  Returns None when the
    value cannot be interpreted.
    """
    if value is None or value == "":
        return None
    tz = assume_tz or DEFAULT_TZ
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=tz)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number < 0:
            return None
        # Heuristic: epoch milliseconds are > 1e11 for the modern era.
        if number > 1e11:
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc).astimezone(tz)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        return parsed
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            parsed = datetime.strptime(text, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=tz)
            return parsed
        except ValueError:
            continue
    try:
        return parse_timestamp(float(text), tz)
    except (ValueError, TypeError):
        return None


def time_sort_key(dt: Optional[datetime]) -> float:
    if dt is None:
        return float("inf")
    return dt.timestamp()


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest_value(value: Any) -> str:
    return "sha256:" + sha256_text(canonical_json(value))


@dataclasses.dataclass(frozen=True)
class WorkerIdentity:
    """Normalized identity of a consumer/worker process."""

    worker_id: Optional[str] = None
    pid: Optional[int] = None
    host: Optional[str] = None
    process_name: Optional[str] = None
    role: Optional[str] = None

    def key(self) -> str:
        if self.worker_id:
            return "worker:" + self.worker_id
        parts = []
        if self.process_name:
            parts.append(self.process_name)
        if self.host:
            parts.append(self.host)
        if self.pid is not None:
            parts.append("pid=%s" % self.pid)
        if parts:
            return "proc:" + "/".join(parts)
        if self.host:
            return "host:" + self.host
        return "worker:unknown"

    def display(self) -> str:
        label = self.worker_id or self.process_name or "unknown-worker"
        details = []
        if self.host:
            details.append(self.host)
        if self.pid is not None:
            details.append("pid=%s" % self.pid)
        if self.role:
            details.append(self.role)
        return label + (" (" + ", ".join(details) + ")" if details else "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "pid": self.pid,
            "host": self.host,
            "process_name": self.process_name,
            "role": self.role,
            "key": self.key(),
            "display": self.display(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkerIdentity":
        return cls(
            worker_id=data.get("worker_id"),
            pid=data.get("pid"),
            host=data.get("host"),
            process_name=data.get("process_name"),
            role=data.get("role"),
        )


@dataclasses.dataclass(frozen=True)
class Fragment:
    """An immutable evidence fragment with a stable citation identity."""

    fid: str
    source_id: str
    source_kind: str
    batch_id: str
    seq: int
    cite: str
    digest: str
    raw: dict[str, Any]
    path: Optional[str] = None

    def citation(self) -> str:
        return "%s [%s]" % (self.cite, self.fid)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fid": self.fid,
            "source_id": self.source_id,
            "source_kind": self.source_kind,
            "batch_id": self.batch_id,
            "seq": self.seq,
            "cite": self.cite,
            "digest": self.digest,
            "path": self.path,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Fragment":
        return cls(
            fid=data["fid"],
            source_id=data["source_id"],
            source_kind=data["source_kind"],
            batch_id=data["batch_id"],
            seq=data["seq"],
            cite=data["cite"],
            digest=data["digest"],
            raw=data.get("raw") or {},
            path=data.get("path"),
        )


@dataclasses.dataclass
class BatchInfo:
    batch_id: str
    label: str = ""
    received_at: Optional[str] = None
    source_ids: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BatchInfo":
        return cls(
            **{
                k: data.get(k)
                for k in ("batch_id", "label", "received_at", "source_ids")
            }
        )


class EvidenceBundle:
    """Ordered, batch-aware collection of immutable evidence fragments."""

    def __init__(self) -> None:
        self.batches: dict[str, BatchInfo] = {}
        self.batch_order: list[str] = []
        self.fragments: list[Fragment] = []
        self._by_fid: dict[str, Fragment] = {}

    def add_batch(
        self, batch_id: str, label: str = "", received_at: Optional[str] = None
    ) -> BatchInfo:
        if batch_id not in self.batches:
            self.batches[batch_id] = BatchInfo(batch_id, label, received_at, [])
            self.batch_order.append(batch_id)
        info = self.batches[batch_id]
        if label:
            info.label = label
        if received_at:
            info.received_at = received_at
        return info

    def batch_rank(self, batch_id: Optional[str]) -> int:
        if batch_id in self.batch_order:
            return self.batch_order.index(batch_id)
        return len(self.batch_order)

    def add_fragment(self, fragment: Fragment) -> Fragment:
        if fragment.fid in self._by_fid:
            # The same fragment (batch/source/position/content) is idempotent.
            return self._by_fid[fragment.fid]
        self.fragments.append(fragment)
        self._by_fid[fragment.fid] = fragment
        info = self.batches.get(fragment.batch_id)
        if info is not None and fragment.source_id not in info.source_ids:
            info.source_ids.append(fragment.source_id)
        return fragment

    def get(self, fid: str) -> Optional[Fragment]:
        return self._by_fid.get(fid)

    def require(self, fid: str) -> Fragment:
        fragment = self._by_fid.get(fid)
        if fragment is None:
            raise KeyError("unknown evidence fragment: %s" % fid)
        return fragment

    def for_batch(self, batch_id: str) -> list[Fragment]:
        return [f for f in self.fragments if f.batch_id == batch_id]

    def source_kinds(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for fragment in self.fragments:
            counts[fragment.source_kind] = counts.get(fragment.source_kind, 0) + 1
        return counts

    def summary(self) -> dict[str, Any]:
        return {
            "fragment_count": len(self.fragments),
            "batch_count": len(self.batch_order),
            "batches": [self.batches[b].to_dict() for b in self.batch_order],
            "source_kind_counts": self.source_kinds(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "batch_order": list(self.batch_order),
            "batches": [self.batches[b].to_dict() for b in self.batch_order],
            "fragments": [f.to_dict() for f in self.fragments],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceBundle":
        bundle = cls()
        for batch in data.get("batches", []):
            info = BatchInfo.from_dict(batch)
            bundle.batches[info.batch_id] = info
            bundle.batch_order.append(info.batch_id)
        for item in data.get("fragments", []):
            bundle.add_fragment(Fragment.from_dict(item))
        for fragment in bundle.fragments:
            if fragment.batch_id not in bundle.batch_order:
                bundle.add_batch(fragment.batch_id)
        return bundle

    def __len__(self) -> int:
        return len(self.fragments)


def stable_fid(batch_id: str, source_id: str, seq: int, digest: str) -> str:
    raw = "%s|%s|%s|%s" % (batch_id, source_id, seq, digest)
    return "EV-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def unique_strings(values: Iterable[Any]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result
