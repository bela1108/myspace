"""Reconstruct valid record-numbering generations across EVT/EVTX fragments.

An investigator may hold several captures of one Windows log name: an old
machine archive, the same log after an operating-system reinstall (where
numbering restarts at a nearby low value), rotated continuation archives and
packages that only contain the tail of the sequence.  Record numbers are only
meaningful inside one numbering lineage, so this module keeps three evidence
layers apart:

1. **Header bounds** -- EVT ``EVENTLOGHEADER``/EOF record numbers and EVTX
   file/chunk header identifier and record-number spans.
2. **Records** -- the numbers actually present (``RecordNumber`` for EVT,
   ``EventRecordID`` for EVTX), their event times and the machine fields.
3. **Boot evidence** -- an attested or detected machine boot session
   (Kernel-General event 12 / EventLog 6005/6009, or caller supplied).

The queue enforces the forensic invariants of the reconstruction:

- The same log name and record number seen under *different* boot/machine
  evidence is a numbering collision between distinct generations.  The queue
  never stitches those fragments into one continuous event sequence.
- Continuation archives of the *same* source (rotation segments, ordered
  exports or an explicit chain declaration with compatible numbering) are
  linked into one generation.
- Reinstall boundaries, rotated chains and tail-only captures may leave
  explicit unresolved states (``PROVISIONAL``/``UNRESOLVED`` with reasons);
  indexed numbers with independent corroboration stay retrievable.
"""

from __future__ import annotations

import io
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

from dissect.eventlog.evt import Evt
from dissect.eventlog.evt.c_evt import c_evt as c_evt_struct
from dissect.eventlog.evtx import Evtx
from dissect.eventlog.evtx.c_evtx import c_evtx

__all__ = [
    "BootDetector",
    "BootEvidence",
    "EdgeKind",
    "Fragment",
    "FragmentKind",
    "FragmentState",
    "Generation",
    "GenerationQueue",
    "GenerationStatus",
    "HeaderBounds",
    "Issue",
    "IssueCode",
    "Link",
    "LogicalEvent",
    "NumberCollision",
    "NumberHit",
    "ReconstructionReport",
    "RecordObservation",
    "boot_identity_key",
    "build_demo_queue",
    "fragment_from_evt",
    "fragment_from_evtx",
    "fragment_from_manifest_entry",
    "parse_datetime",
]

# Default boot-start signatures used when the caller does not supply boot
# attestation.  EventLog 6005 is the classic "event log service started" marker;
# 6009 carries boot information; Kernel-General 12 is the modern OS-start
# event.
DEFAULT_EVENTLOG_BOOT_IDS = frozenset({6005, 6009})
DEFAULT_KERNEL_GENERAL_BOOT_IDS = frozenset({12})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def parse_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 string, epoch seconds or ``datetime`` into UTC."""
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_name(value: str | None) -> str:
    """Case-fold and collapse whitespace for source/identity comparisons."""
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value).strip()).casefold()


def boot_identity_key(
    *,
    boot_id: str | None = None,
    computer: str | None = None,
    boot_time: datetime | str | None = None,
) -> str | None:
    """Build the stable identity of a machine boot session.

    An explicit boot id wins; otherwise the identity is the combination of
    the computer name and the boot-start timestamp.
    """
    if boot_id:
        return f"id:{boot_id}"
    when = parse_datetime(boot_time) if not isinstance(boot_time, datetime) else boot_time
    parts: list[str] = []
    if computer:
        parts.append("pc:" + normalize_name(computer))
    if when is not None:
        parts.append("t:" + when.astimezone(timezone.utc).isoformat())
    return "|".join(parts) if parts else None


def _unwrap_scalar(value: Any) -> Any:
    """Resolve dissect BxmlSub wrappers to their Python value."""
    if value is None or isinstance(value, (str, bytes, dict, list, tuple, set)):
        return value
    getter = getattr(value, "get", None)
    if callable(getter):
        try:
            return getter()
        except Exception:
            return value
    return value


class FragmentKind(str, Enum):
    """How a fragment's evidence was obtained."""

    EVT = "evt"
    EVTX = "evtx"
    RECORDS = "records"


class FragmentState(str, Enum):
    """Coherence state of a single fragment's numbering evidence."""

    CONFIRMED = "confirmed"
    TAIL_ONLY = "tail_only"
    DIRTY_HEADER = "dirty_header"
    UNRESOLVED = "unresolved"


class GenerationStatus(str, Enum):
    """Resolution state of a reconstructed numbering generation."""

    CONFIRMED = "confirmed"
    PROVISIONAL = "provisional"
    UNRESOLVED = "unresolved"


class EdgeKind(str, Enum):
    """Decision taken while pairing two fragments of one source."""

    CONTINUATION = "continuation"
    OVERLAP = "overlap"
    REINSTALL_SPLIT = "reinstall_split"
    CONFLICT = "conflict"


class IssueCode(str, Enum):
    """Machine-readable reason attached to a reconstruction state."""

    REINSTALL_BOUNDARY = "reinstall_boundary"
    ROTATION_CHAIN = "rotation_chain"
    TAIL_CAPTURE = "tail_capture"
    HEADER_DIRTY = "header_dirty"
    NUMBER_GAP = "number_gap"
    BOOT_UNKNOWN = "boot_unknown"
    BOOT_CONFLICT = "boot_conflict"
    RANGE_AMBIGUOUS = "range_ambiguous"
    CHAIN_REJECTED = "chain_rejected"
    PARSE_ERROR = "parse_error"
    MULTI_BOOT = "multiple_boot_sessions"


@dataclass(frozen=True)
class BootEvidence:
    """Evidence identifying one machine boot session for a fragment."""

    boot_key: str
    boot_time: datetime | None = None
    computer: str | None = None
    provider: str | None = None
    event_id: int | None = None
    origin: str = "explicit"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BootEvidence:
        boot_time = parse_datetime(data.get("boot_time") or data.get("time"))
        boot_id = data.get("boot_id") or data.get("id")
        computer = data.get("computer") or data.get("computer_name")
        key = data.get("boot_key") or boot_identity_key(
            boot_id=boot_id,
            computer=computer,
            boot_time=boot_time,
        )
        if not key:
            raise ValueError("boot evidence requires boot_id, boot_time or computer")
        return cls(
            boot_key=str(key),
            boot_time=boot_time,
            computer=computer,
            provider=data.get("provider") or data.get("source_name"),
            event_id=data.get("event_id"),
            origin=str(data.get("origin", "manifest")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "boot_key": self.boot_key,
            "boot_time": _iso(self.boot_time),
            "computer": self.computer,
            "provider": self.provider,
            "event_id": self.event_id,
            "origin": self.origin,
        }


class BootDetector:
    """Detect boot-start evidence from parsed records using configurable rules."""

    def __init__(
        self,
        *,
        eventlog_boot_ids: frozenset[int] = DEFAULT_EVENTLOG_BOOT_IDS,
        kernel_general_boot_ids: frozenset[int] = DEFAULT_KERNEL_GENERAL_BOOT_IDS,
    ) -> None:
        self.eventlog_boot_ids = frozenset(eventlog_boot_ids)
        self.kernel_general_boot_ids = frozenset(kernel_general_boot_ids)

    def is_boot_record(self, record: RecordObservation) -> bool:
        provider = normalize_name(record.provider or record.source_name)
        event_id = record.event_id
        if event_id is None:
            return False
        return (
            (provider.endswith("kernel-general") and event_id in self.kernel_general_boot_ids)
            or (provider == "eventlog" and event_id in self.eventlog_boot_ids)
            or (normalize_name(record.channel) == "system" and event_id in self.eventlog_boot_ids)
        )

    def detect_all(self, records: Sequence[RecordObservation]) -> list[BootEvidence]:
        candidates: list[BootEvidence] = []
        for record in records:
            if not self.is_boot_record(record):
                continue
            key = boot_identity_key(computer=record.computer, boot_time=record.time)
            if key is None:
                key = f"record-boot:{record.number}:{record.event_id}"
            candidates.append(
                BootEvidence(
                    boot_key=key,
                    boot_time=record.time,
                    computer=record.computer,
                    provider=record.provider or record.source_name,
                    event_id=record.event_id,
                    origin="record",
                )
            )
        return candidates

    def detect(self, records: Sequence[RecordObservation]) -> BootEvidence | None:
        candidates = self.detect_all(records)
        if not candidates:
            return None
        dated = [candidate for candidate in candidates if candidate.boot_time is not None]
        if dated:
            return min(dated, key=lambda candidate: candidate.boot_time)  # type: ignore[arg-type]
        return candidates[0]


@dataclass
class HeaderBounds:
    """Numbering bounds read from a log file or supplied by a manifest."""

    kind: str | None = None
    lower: int | None = None
    upper: int | None = None
    next_number: int | None = None
    number_lower: int | None = None
    number_upper: int | None = None
    identifier_lower: int | None = None
    identifier_upper: int | None = None
    flags: int | None = None
    dirty: bool = False
    wrap: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    def covers(self, number: int) -> bool:
        """Whether the header declares ``number`` inside a known span."""
        intervals: list[tuple[int, int]] = []
        if self.identifier_lower is not None and self.identifier_upper is not None:
            intervals.append((self.identifier_lower, self.identifier_upper))
        if self.lower is not None and self.upper is not None:
            intervals.append((self.lower, self.upper))
        if self.lower is not None and self.next_number is not None:
            # EVT CurrentRecordNumber is the next high-water value.
            intervals.append((self.lower, self.next_number))
        return any(lower <= number <= upper for lower, upper in intervals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "lower": self.lower,
            "upper": self.upper,
            "next_number": self.next_number,
            "number_lower": self.number_lower,
            "number_upper": self.number_upper,
            "identifier_lower": self.identifier_lower,
            "identifier_upper": self.identifier_upper,
            "flags": self.flags,
            "dirty": self.dirty,
            "wrap": self.wrap,
        }


@dataclass
class RecordObservation:
    """One numbered record as observed inside a fragment."""

    number: int
    time: datetime | None = None
    computer: str | None = None
    source_name: str | None = None
    channel: str | None = None
    provider: str | None = None
    event_id: int | None = None
    ref: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "time": _iso(self.time),
            "computer": self.computer,
            "source_name": self.source_name,
            "channel": self.channel,
            "provider": self.provider,
            "event_id": self.event_id,
            "ref": self.ref,
        }


@dataclass
class Fragment:
    """One captured package (file, export slice or manifest evidence)."""

    id: str
    source: str
    kind: FragmentKind = FragmentKind.RECORDS
    path: str | Path | None = None
    collected_at: datetime | None = None
    capture_window: tuple[datetime | None, datetime | None] | None = None
    capture_scope: str | None = None
    header: HeaderBounds | None = None
    records: list[RecordObservation] = field(default_factory=list)
    boot: BootEvidence | None = None
    chain_after: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "kind": self.kind.value,
            "path": str(self.path) if self.path is not None else None,
            "collected_at": _iso(self.collected_at),
            "capture_window": [_iso(self.capture_window[0]), _iso(self.capture_window[1])]
            if self.capture_window
            else None,
            "capture_scope": self.capture_scope,
            "header": self.header.to_dict() if self.header else None,
            "record_count": len(self.records),
            "boot": self.boot.to_dict() if self.boot else None,
            "chain_after": self.chain_after,
            "parse_error": self.parse_error,
        }


@dataclass(frozen=True)
class Issue:
    """A typed reconstruction finding that can point back at a fragment."""

    code: str
    message: str
    severity: str = "warning"
    fragment_id: str | None = None
    generation_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "fragment_id": self.fragment_id,
            "generation_id": self.generation_id,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class Link:
    """A pairing decision between two fragments of the same source."""

    fragment_a: str
    fragment_b: str
    kind: EdgeKind
    confidence: str = "strong"
    reasons: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fragment_a": self.fragment_a,
            "fragment_b": self.fragment_b,
            "kind": self.kind.value,
            "confidence": self.confidence,
            "reasons": self.reasons,
            "details": self.details,
        }


@dataclass
class NumberHit:
    """One retrieval hit for a record number inside a specific generation."""

    source: str
    number: int
    fragment_id: str
    generation_id: str
    boot_key: str | None
    computer: str | None
    time: datetime | None
    confirmed: bool
    confirmation_channels: list[str]
    ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "number": self.number,
            "fragment_id": self.fragment_id,
            "generation_id": self.generation_id,
            "boot_key": self.boot_key,
            "computer": self.computer,
            "time": _iso(self.time),
            "confirmed": self.confirmed,
            "confirmation_channels": self.confirmation_channels,
            "ref": self.ref,
        }


@dataclass
class NumberCollision:
    """The same source/number resolved to multiple generations."""

    source: str
    number: int
    hits: list[NumberHit]

    @property
    def generation_ids(self) -> list[str]:
        return sorted({hit.generation_id for hit in self.hits})

    @property
    def boot_keys(self) -> list[str]:
        return sorted({hit.boot_key for hit in self.hits if hit.boot_key})

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "number": self.number,
            "generation_ids": self.generation_ids,
            "boot_keys": self.boot_keys,
            "hits": [hit.to_dict() for hit in self.hits],
        }


@dataclass
class LogicalEvent:
    """A single numbered event inside one generation, merging duplicate captures."""

    source: str
    number: int
    generation_id: str
    boot_key: str | None
    computer: str | None
    time: datetime | None
    fragment_ids: list[str]
    confirmed: bool
    confirmation_channels: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "number": self.number,
            "generation_id": self.generation_id,
            "boot_key": self.boot_key,
            "computer": self.computer,
            "time": _iso(self.time),
            "fragment_ids": self.fragment_ids,
            "confirmed": self.confirmed,
            "confirmation_channels": self.confirmation_channels,
        }


@dataclass
class Generation:
    """A valid lineage of record numbering for one log name."""

    id: str
    source: str
    status: GenerationStatus
    fragment_ids: list[str]
    numbers: list[int]
    boot_evidences: list[BootEvidence]
    links: list[Link]
    issues: list[Issue]

    @property
    def min_number(self) -> int | None:
        return self.numbers[0] if self.numbers else None

    @property
    def max_number(self) -> int | None:
        return self.numbers[-1] if self.numbers else None

    @property
    def boot_keys(self) -> list[str]:
        return sorted({boot.boot_key for boot in self.boot_evidences})

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "status": self.status.value,
            "fragment_ids": list(self.fragment_ids),
            "number_min": self.min_number,
            "number_max": self.max_number,
            "numbers": list(self.numbers),
            "boot_evidence": [boot.to_dict() for boot in self.boot_evidences],
            "boot_keys": self.boot_keys,
            "links": [link.to_dict() for link in self.links],
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass
class ReconstructionReport:
    """Complete result of rebuilding the numbering generations."""

    fragments: list[Fragment]
    generations: list[Generation]
    links: list[Link]
    collisions: list[NumberCollision]
    issues: list[Issue]
    fragment_states: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fragments": [fragment.to_dict() for fragment in self.fragments],
            "generations": [generation.to_dict() for generation in self.generations],
            "links": [link.to_dict() for link in self.links],
            "collisions": [collision.to_dict() for collision in self.collisions],
            "issues": [issue.to_dict() for issue in self.issues],
            "fragment_states": dict(self.fragment_states),
        }

    def summary(self) -> str:
        lines = [
            f"generations={len(self.generations)} collisions={len(self.collisions)} issues={len(self.issues)}",
        ]
        lines.extend(
            f"- {generation.id} source={generation.source!r} status={generation.status.value} "
            f"fragments={','.join(generation.fragment_ids)} "
            f"numbers={generation.min_number}..{generation.max_number} "
            f"boots={','.join(generation.boot_keys) or '-'}"
            for generation in self.generations
        )
        lines.extend(
            f"! collision source={collision.source!r} number={collision.number} "
            f"generations={','.join(collision.generation_ids)}"
            for collision in self.collisions[:20]
        )
        return "\n".join(lines)


@dataclass
class _Profile:
    fragment: Fragment
    numbers: list[int]
    number_set: set[int]
    time_min: datetime | None
    time_max: datetime | None
    machine: str | None
    machine_key: str | None
    boot: BootEvidence | None
    boot_candidates: list[BootEvidence]
    state: FragmentState
    issues: list[Issue]

    @property
    def min_number(self) -> int | None:
        return self.numbers[0] if self.numbers else None

    @property
    def max_number(self) -> int | None:
        return self.numbers[-1] if self.numbers else None


def fragment_from_evt(
    path: str | Path,
    *,
    fragment_id: str | None = None,
    source: str | None = None,
    collected_at: datetime | str | None = None,
    boot: BootEvidence | Mapping[str, Any] | None = None,
    chain_after: str | None = None,
    capture_scope: str | None = None,
) -> Fragment:
    """Adapt a classic EVT file to a queue fragment using dissect.eventlog."""
    path = Path(path)
    with path.open("rb") as fh:
        evt = Evt(fh)
        flags = int(evt.flags or 0)
        header = HeaderBounds(
            kind=FragmentKind.EVT.value,
            lower=int(evt.oldest_record_number),
            upper=int(evt.current_record_number),
            next_number=int(evt.current_record_number),
            flags=flags,
            dirty=bool(flags & c_evt_struct.ELF_LOGFILE_HEADER_DIRTY),
            wrap=bool(flags & c_evt_struct.ELF_LOGFILE_HEADER_WRAP),
            raw={
                "start_offset": evt.start_offset,
                "end_offset": evt.end_offset,
                "size": evt.size,
            },
        )
        records = [
            RecordObservation(
                number=int(record.RecordNumber),
                time=record.TimeWritten or record.TimeGenerated,
                computer=record.Computername,
                source_name=record.SourceName,
                provider=record.SourceName,
                event_id=int(record.EventCode) if record.EventCode is not None else None,
                ref=f"evt:{path.name}#record-{int(record.RecordNumber)}",
            )
            for record in evt
        ]
    boot_evidence = _coerce_boot(boot)
    return Fragment(
        id=fragment_id or path.name,
        source=source or path.stem,
        kind=FragmentKind.EVT,
        path=path,
        collected_at=parse_datetime(collected_at),
        capture_scope=capture_scope,
        header=header,
        records=records,
        boot=boot_evidence,
        chain_after=chain_after,
    )


def _read_evtx_chunk_spans(path: Path) -> list[Any]:
    spans: list[Any] = []
    with path.open("rb") as fh:
        file_header = c_evtx.EVTX_HEADER(fh)
        fh.seek(int(file_header.header_block_size))
        while True:
            chunk_bytes = fh.read(0x10000)
            if len(chunk_bytes) != 0x10000:
                break
            try:
                chunk = c_evtx.EVTX_CHUNK(io.BytesIO(chunk_bytes))
            except Exception:
                break
            if chunk.magic != b"ElfChnk\x00":
                break
            spans.append(chunk)
    return spans


def fragment_from_evtx(
    path: str | Path,
    *,
    fragment_id: str | None = None,
    source: str | None = None,
    collected_at: datetime | str | None = None,
    boot: BootEvidence | Mapping[str, Any] | None = None,
    chain_after: str | None = None,
    capture_scope: str | None = None,
) -> Fragment:
    """Adapt an EVTX file to a queue fragment, including file/chunk headers."""
    path = Path(path)
    spans = _read_evtx_chunk_spans(path)
    with path.open("rb") as fh:
        file_header = c_evtx.EVTX_HEADER(fh)

    identifier_lower = min((int(chunk.first_record_id) for chunk in spans), default=None)
    identifier_upper = max((int(chunk.last_record_id) for chunk in spans), default=None)
    number_lower = min((int(chunk.first_record_nr) for chunk in spans), default=None)
    number_upper = max((int(chunk.last_record_nr) for chunk in spans), default=None)
    header = HeaderBounds(
        kind=FragmentKind.EVTX.value,
        lower=identifier_lower,
        upper=identifier_upper,
        next_number=int(file_header.next_record_id),
        number_lower=number_lower,
        number_upper=number_upper,
        identifier_lower=identifier_lower,
        identifier_upper=identifier_upper,
        flags=int(file_header.flags or 0),
        raw={
            "major_version": int(file_header.major_version),
            "minor_version": int(file_header.minor_version),
            "header_block_size": int(file_header.header_block_size),
            "num_chunks": int(file_header.num_chunks),
            "chunk_count": len(spans),
        },
    )

    records: list[RecordObservation] = []
    channels: set[str] = set()
    with path.open("rb") as fh:
        for record in Evtx(fh, path=path):
            channel = _unwrap_scalar(record.get("Channel"))
            provider = _unwrap_scalar(record.get("Provider_Name"))
            computer = _unwrap_scalar(record.get("Computer"))
            event_record_id = _unwrap_scalar(record.get("EventRecordID"))
            event_id = _unwrap_scalar(record.get("EventID"))
            event_time = _unwrap_scalar(record.get("TimeCreated_SystemTime"))
            if channel:
                channels.add(str(channel))
            records.append(
                RecordObservation(
                    number=int(event_record_id),
                    time=event_time if isinstance(event_time, datetime) else parse_datetime(event_time),
                    computer=str(computer) if computer is not None else None,
                    source_name=str(provider) if provider is not None else None,
                    channel=str(channel) if channel is not None else None,
                    provider=str(provider) if provider is not None else None,
                    event_id=int(event_id) if event_id is not None else None,
                    ref=f"evtx:{path.name}#record-{event_record_id}",
                )
            )

    resolved_source = source or (next(iter(channels)) if len(channels) == 1 else path.stem)
    return Fragment(
        id=fragment_id or path.name,
        source=resolved_source,
        kind=FragmentKind.EVTX,
        path=path,
        collected_at=parse_datetime(collected_at),
        capture_scope=capture_scope,
        header=header,
        records=records,
        boot=_coerce_boot(boot),
        chain_after=chain_after,
    )


def _coerce_boot(boot: BootEvidence | Mapping[str, Any] | None) -> BootEvidence | None:
    if boot is None:
        return None
    if isinstance(boot, BootEvidence):
        return boot
    return BootEvidence.from_dict(boot)


def fragment_from_manifest_entry(entry: Mapping[str, Any], *, base_dir: Path | None = None) -> Fragment:
    """Build a fragment from a JSON manifest entry (file adapter or inline records)."""
    fragment_id = str(entry["id"])
    source = str(entry["source"])
    path_value = entry.get("path")
    boot = _coerce_boot(entry.get("boot"))
    chain_after = entry.get("chain_after")
    collected_at = parse_datetime(entry.get("collected_at"))
    capture_scope = entry.get("capture_scope")
    metadata = dict(entry.get("metadata") or {})

    if path_value:
        path = Path(path_value)
        if base_dir is not None and not path.is_absolute():
            path = base_dir / path
        kind_hint = str(entry.get("kind", "auto")).lower()
        suffix = path.suffix.lower()
        if kind_hint in {"auto", "evt", "evtx"}:
            if kind_hint == "evtx" or suffix == ".evtx":
                return fragment_from_evtx(
                    path,
                    fragment_id=fragment_id,
                    source=source,
                    collected_at=collected_at,
                    boot=boot,
                    chain_after=chain_after,
                    capture_scope=capture_scope,
                )
            return fragment_from_evt(
                path,
                fragment_id=fragment_id,
                source=source,
                collected_at=collected_at,
                boot=boot,
                chain_after=chain_after,
                capture_scope=capture_scope,
            )

    header_data = entry.get("header")
    header = HeaderBounds(**header_data) if isinstance(header_data, Mapping) else None
    records = [
        RecordObservation(
            number=int(raw_record["number"]),
            time=parse_datetime(raw_record.get("time")),
            computer=raw_record.get("computer"),
            source_name=raw_record.get("source_name"),
            channel=raw_record.get("channel"),
            provider=raw_record.get("provider"),
            event_id=raw_record.get("event_id"),
            ref=raw_record.get("ref"),
            data=dict(raw_record.get("data") or {}),
        )
        for raw_record in entry.get("records", [])
    ]
    window = entry.get("capture_window")
    capture_window = None
    if isinstance(window, (list, tuple)) and len(window) == 2:
        capture_window = (parse_datetime(window[0]), parse_datetime(window[1]))
    return Fragment(
        id=fragment_id,
        source=source,
        kind=FragmentKind.RECORDS,
        path=path_value,
        collected_at=collected_at,
        capture_window=capture_window,
        capture_scope=capture_scope,
        header=header,
        records=records,
        boot=boot,
        chain_after=chain_after,
        metadata=metadata,
    )


class GenerationQueue:
    """Ingest EVT/EVTX/evidence fragments and reconstruct numbering generations.

    The queue is append-only ingestion state; :meth:`rebuild` computes the
    deterministic generation partition and the retrievable number index.
    """

    def __init__(
        self,
        *,
        boot_detector: BootDetector | None = None,
        gap_tolerance: int = 0,
        normalize_source_names: bool = True,
    ) -> None:
        self.boot_detector = boot_detector or BootDetector()
        self.gap_tolerance = int(gap_tolerance)
        self.normalize_source_names = normalize_source_names
        self._fragments: dict[str, Fragment] = {}
        self._order: list[str] = []
        self._report: ReconstructionReport | None = None
        self._hits: list[NumberHit] = []

    def add(self, fragment: Fragment) -> Fragment:
        if fragment.id in self._fragments:
            raise ValueError(f"duplicate fragment id: {fragment.id}")
        self._fragments[fragment.id] = fragment
        self._order.append(fragment.id)
        self._invalidate()
        return fragment

    def add_file(self, path: str | Path, *, source: str | None = None, **kwargs: Any) -> Fragment:
        path = Path(path)
        if path.suffix.lower() == ".evtx":
            fragment = fragment_from_evtx(path, source=source, **kwargs)
        else:
            fragment = fragment_from_evt(path, source=source, **kwargs)
        return self.add(fragment)

    def add_manifest(self, manifest: Mapping[str, Any] | str | Path) -> list[Fragment]:
        if isinstance(manifest, (str, Path)):
            manifest_path = Path(manifest)
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            base_dir = manifest_path.parent
        else:
            data = dict(manifest)
            base_dir = Path.cwd()
        added: list[Fragment] = []
        for entry in data.get("fragments", []):
            fragment = fragment_from_manifest_entry(entry, base_dir=base_dir)
            added.append(self.add(fragment))
        for chain in data.get("chains", []):
            if not isinstance(chain, (list, tuple)) or len(chain) != 2:
                raise ValueError(f"chains entries must be [earlier_id, later_id], got {chain!r}")
            earlier_id, later_id = str(chain[0]), str(chain[1])
            if later_id in self._fragments and not self._fragments[later_id].chain_after:
                self._fragments[later_id].chain_after = earlier_id
        self._invalidate()
        return added

    def _invalidate(self) -> None:
        self._report = None
        self._hits = []

    def _source_key(self, source: str) -> str:
        return normalize_name(source) if self.normalize_source_names else source.strip()

    def rebuild(self) -> ReconstructionReport:
        profiles = {fragment_id: self._profile(self._fragments[fragment_id]) for fragment_id in self._order}
        source_display: dict[str, str] = {}
        grouped: dict[str, list[str]] = {}
        for fragment_id in self._order:
            fragment = self._fragments[fragment_id]
            key = self._source_key(fragment.source)
            source_display.setdefault(key, fragment.source)
            grouped.setdefault(key, []).append(fragment_id)

        generations: list[Generation] = []
        all_links: list[Link] = []
        report_issues: list[Issue] = []
        fragment_states: dict[str, str] = {}
        fragment_generation: dict[str, str] = {}

        for source_key, fragment_ids in grouped.items():
            display = source_display[source_key]
            source_generations, source_links, source_issues = self._cluster_source(
                display, source_key, fragment_ids, profiles
            )
            all_links.extend(source_links)
            report_issues.extend(source_issues)
            for sequence, generation in enumerate(source_generations, start=1):
                slug = re.sub(r"[^0-9A-Za-z]+", "-", display).strip("-").lower() or "log"
                generation.id = f"GEN-{slug}-{sequence:02d}"
                for fragment_id in generation.fragment_ids:
                    fragment_generation[fragment_id] = generation.id
                generations.append(generation)

        for profile in profiles.values():
            fragment_states[profile.fragment.id] = profile.state.value
            report_issues.extend(profile.issues)

        hits = self._build_hits(profiles, fragment_generation)
        self._hits = hits
        collisions = self._build_collisions(hits)
        report = ReconstructionReport(
            fragments=[self._fragments[fragment_id] for fragment_id in self._order],
            generations=generations,
            links=all_links,
            collisions=collisions,
            issues=_dedupe_issues(report_issues),
            fragment_states=fragment_states,
        )
        self._report = report
        return report

    def _profile(self, fragment: Fragment) -> _Profile:
        records = sorted(fragment.records, key=lambda record: record.number)
        numbers = [record.number for record in records]
        number_set = set(numbers)
        times = [record.time for record in records if record.time is not None]
        time_min = min(times) if times else None
        time_max = max(times) if times else None

        boot_candidates = self.boot_detector.detect_all(fragment.records)
        detected_boot = self.boot_detector.detect(fragment.records)
        boot = fragment.boot or detected_boot
        issues: list[Issue] = []

        if fragment.boot is not None and detected_boot is not None and fragment.boot.boot_key != detected_boot.boot_key:
            issues.append(
                Issue(
                    IssueCode.BOOT_CONFLICT.value,
                    "Caller supplied boot evidence disagrees with boot records in the fragment",
                    severity="warning",
                    fragment_id=fragment.id,
                    details={
                        "attested": fragment.boot.to_dict(),
                        "detected": detected_boot.to_dict(),
                    },
                )
            )
        if len({candidate.boot_key for candidate in boot_candidates}) > 1:
            issues.append(
                Issue(
                    IssueCode.MULTI_BOOT.value,
                    "Fragment contains records from multiple distinct boot sessions",
                    severity="warning",
                    fragment_id=fragment.id,
                    details={"boot_keys": sorted({c.boot_key for c in boot_candidates})},
                )
            )

        computers = [record.computer for record in records if record.computer]
        if boot is not None and boot.computer:
            machine = boot.computer
        elif computers:
            machine = max(set(computers), key=computers.count)
        else:
            machine = None
        machine_key = normalize_name(machine) or None

        state = FragmentState.CONFIRMED
        if fragment.parse_error:
            state = FragmentState.UNRESOLVED
            issues.append(
                Issue(
                    IssueCode.PARSE_ERROR.value,
                    f"Fragment could not be parsed completely: {fragment.parse_error}",
                    severity="blocking",
                    fragment_id=fragment.id,
                )
            )
        elif fragment.header is not None and fragment.header.dirty:
            state = FragmentState.DIRTY_HEADER
            issues.append(
                Issue(
                    IssueCode.HEADER_DIRTY.value,
                    "EVT header is marked dirty; bounds were repaired from the floating EOF record",
                    severity="warning",
                    fragment_id=fragment.id,
                )
            )

        tail_reason = self._tail_capture_reason(fragment, numbers)
        if tail_reason:
            state = FragmentState.TAIL_ONLY if state is FragmentState.CONFIRMED else state
            issues.append(
                Issue(
                    IssueCode.TAIL_CAPTURE.value,
                    tail_reason,
                    severity="warning",
                    fragment_id=fragment.id,
                    details={
                        "observed_min": numbers[0] if numbers else None,
                        "observed_max": numbers[-1] if numbers else None,
                        "header": fragment.header.to_dict() if fragment.header else None,
                    },
                )
            )

        if not records and not fragment.parse_error:
            state = FragmentState.UNRESOLVED
            issues.append(
                Issue(
                    IssueCode.RANGE_AMBIGUOUS.value,
                    "Fragment contains no readable records",
                    severity="blocking",
                    fragment_id=fragment.id,
                )
            )

        return _Profile(
            fragment=fragment,
            numbers=numbers,
            number_set=number_set,
            time_min=time_min,
            time_max=time_max,
            machine=machine,
            machine_key=machine_key,
            boot=boot,
            boot_candidates=boot_candidates,
            state=state,
            issues=issues,
        )

    def _tail_capture_reason(self, fragment: Fragment, numbers: list[int]) -> str | None:
        if fragment.capture_scope == "tail":
            return "Package is explicitly marked as a tail-only capture"
        if not numbers or fragment.header is None:
            return None
        header_lower = fragment.header.identifier_lower or fragment.header.lower
        if header_lower is None:
            return None
        observed_min = numbers[0]
        if observed_min - header_lower > self.gap_tolerance:
            return (
                f"Header declares numbering from {header_lower} but the fragment only "
                f"contains records from {observed_min}; the prefix is not captured"
            )
        return None

    def _cluster_source(
        self,
        display: str,
        source_key: str,
        fragment_ids: list[str],
        profiles: dict[str, _Profile],
    ) -> tuple[list[Generation], list[Link], list[Issue]]:
        parent = {fragment_id: fragment_id for fragment_id in fragment_ids}

        def find(fragment_id: str) -> str:
            root = fragment_id
            while parent[root] != root:
                root = parent[root]
            while parent[fragment_id] != fragment_id:
                parent[fragment_id], fragment_id = root, parent[fragment_id]
            return root

        def union(left: str, right: str) -> None:
            root_left, root_right = find(left), find(right)
            if root_left != root_right:
                parent[root_right] = root_left

        links: list[Link] = []
        issues: list[Issue] = []
        pair_decisions: dict[tuple[str, str], tuple[EdgeKind, str, list[str], dict[str, Any]]] = {}

        for index, left_id in enumerate(fragment_ids):
            for right_id in fragment_ids[index + 1 :]:
                decision = self._decide_pair(profiles[left_id], profiles[right_id])
                if decision is None:
                    continue
                kind, confidence, reasons, details = decision
                link = Link(left_id, right_id, kind, confidence, reasons, details)
                links.append(link)
                pair_decisions[(left_id, right_id)] = decision
                requested = (
                    profiles[left_id].fragment.chain_after == right_id
                    or profiles[right_id].fragment.chain_after == left_id
                )
                if requested and kind in {EdgeKind.REINSTALL_SPLIT, EdgeKind.CONFLICT}:
                    issues.append(
                        Issue(
                            IssueCode.CHAIN_REJECTED.value,
                            f"Requested continuation between {left_id} and {right_id} is vetoed by "
                            "incompatible numbering/boot evidence; fragments stay separate",
                            severity="warning",
                            details={"fragments": [left_id, right_id], "decision": kind.value},
                        )
                    )
                if kind in {EdgeKind.CONTINUATION, EdgeKind.OVERLAP} and confidence != "rejected":
                    union(left_id, right_id)
                if kind is EdgeKind.REINSTALL_SPLIT:
                    issues.append(
                        Issue(
                            IssueCode.REINSTALL_BOUNDARY.value,
                            f"Same record numbers in {left_id} and {right_id} have different boot "
                            "evidence; the fragments are distinct numbering generations",
                            severity="info",
                            details={
                                "source": display,
                                "fragments": [left_id, right_id],
                                "shared_numbers": details.get("shared_numbers", []),
                                "boot_keys": details.get("boot_keys", []),
                            },
                        )
                    )

        groups: dict[str, list[str]] = {}
        for fragment_id in fragment_ids:
            groups.setdefault(find(fragment_id), []).append(fragment_id)

        generations: list[Generation] = []
        for group_ids in groups.values():
            group_set = set(group_ids)
            group_links = [link for link in links if link.fragment_a in group_set and link.fragment_b in group_set]
            generation_issues: list[Issue] = []
            status = GenerationStatus.CONFIRMED
            boot_evidences: dict[str, BootEvidence] = {}
            all_numbers: set[int] = set()
            for fragment_id in group_ids:
                profile = profiles[fragment_id]
                all_numbers.update(profile.number_set)
                if profile.boot is not None:
                    boot_evidences.setdefault(profile.boot.boot_key, profile.boot)
                if profile.state is FragmentState.UNRESOLVED:
                    status = GenerationStatus.UNRESOLVED
                elif (
                    profile.state in {FragmentState.TAIL_ONLY, FragmentState.DIRTY_HEADER}
                    and status is GenerationStatus.CONFIRMED
                ):
                    status = GenerationStatus.PROVISIONAL
            for link in group_links:
                if link.kind is EdgeKind.CONTINUATION and link.confidence == "inferred":
                    gap = int(link.details.get("gap", 0) or 0)
                    generation_issues.append(
                        Issue(
                            IssueCode.NUMBER_GAP.value if gap > self.gap_tolerance else IssueCode.RANGE_AMBIGUOUS.value,
                            "Continuation edge is inferred from ordered ranges rather than "
                            "header/explicit chain evidence",
                            severity="warning",
                            details={"fragments": [link.fragment_a, link.fragment_b], **link.details},
                        )
                    )
                    if status is GenerationStatus.CONFIRMED:
                        status = GenerationStatus.PROVISIONAL
            generation_issues.extend(
                Issue(
                    issue.code,
                    issue.message,
                    severity=issue.severity,
                    fragment_id=issue.fragment_id,
                    details=issue.details,
                )
                for fragment_id in group_ids
                for issue in profiles[fragment_id].issues
            )
            generation = Generation(
                id="",
                source=display,
                status=status,
                fragment_ids=list(group_ids),
                numbers=sorted(all_numbers),
                boot_evidences=list(boot_evidences.values()),
                links=group_links,
                issues=_dedupe_issues(generation_issues),
            )
            generations.append(generation)
        return generations, links, issues

    def _decide_pair(self, left: _Profile, right: _Profile) -> tuple[EdgeKind, str, list[str], dict[str, Any]] | None:
        shared = left.number_set & right.number_set
        boot_left = left.boot.boot_key if left.boot else None
        boot_right = right.boot.boot_key if right.boot else None
        machine_left = left.machine_key
        machine_right = right.machine_key

        if shared and boot_left and boot_right and boot_left != boot_right:
            return (
                EdgeKind.REINSTALL_SPLIT,
                "strong",
                [
                    f"shared number(s) {self._preview(sorted(shared))} occur under different boot "
                    f"evidence: {boot_left} != {boot_right}",
                ],
                {"shared_numbers": sorted(shared), "boot_keys": [boot_left, boot_right]},
            )

        if shared and machine_left and machine_right and machine_left != machine_right:
            return (
                EdgeKind.CONFLICT,
                "strong",
                [
                    f"shared number(s) {self._preview(sorted(shared))} occur on different computers: "
                    f"{machine_left} != {machine_right}",
                ],
                {"shared_numbers": sorted(shared), "machine_keys": [machine_left, machine_right]},
            )

        requested = left.fragment.chain_after == right.fragment.id or right.fragment.chain_after == left.fragment.id

        if shared:
            mismatched = self._fingerprint_mismatches(left, right, shared)
            if mismatched:
                return (
                    EdgeKind.CONFLICT,
                    "inferred",
                    ["shared record numbers carry incompatible timestamps/identity content"],
                    {"mismatched_numbers": mismatched[:20]},
                )
            reasons = [f"{len(shared)} overlapping number(s) with compatible lineage identity"]
            if requested:
                reasons.append("explicit chain declaration agrees with the overlap")
            return EdgeKind.OVERLAP, "strong", reasons, {"shared_numbers": sorted(shared)}

        order = self._range_order(left, right)
        if order is None:
            return None
        earlier, later = order
        gap = later.min_number - earlier.max_number - 1
        record_adjacent = later.min_number == earlier.max_number + 1 and gap <= self.gap_tolerance
        header_link = self._header_link(earlier, later)
        time_order = self._time_order_ok(earlier, later)
        time_evidence = earlier.time_max is not None and later.time_min is not None
        time_signal = bool(time_order and time_evidence)
        identity_compatible = self._identity_compatible(left, right)
        identity_evidence = bool(
            (left.boot is not None or left.machine_key is not None)
            and (right.boot is not None or right.machine_key is not None)
        )
        identity_signal = bool(identity_compatible and identity_evidence)
        signal_count = sum((record_adjacent, header_link, time_signal, identity_signal))
        details = {
            "gap": gap,
            "record_adjacent": record_adjacent,
            "header_link": header_link,
            "time_order": time_order,
            "time_evidence": time_evidence,
            "identity_compatible": identity_compatible,
            "identity_evidence": identity_evidence,
            "signal_count": signal_count,
        }

        if requested:
            if not identity_compatible and not (record_adjacent or header_link):
                return (
                    EdgeKind.CONFLICT,
                    "rejected",
                    ["explicit continuation conflicts with machine/boot identity and numbering bounds"],
                    details,
                )
            confidence = "strong" if signal_count >= 3 else "inferred"
            return (
                EdgeKind.CONTINUATION,
                confidence,
                [
                    f"explicit continuation chain; gap={gap}; record_adjacent={record_adjacent}; "
                    f"header_link={header_link}; time_order={time_order}; "
                    f"identity_compatible={identity_compatible}; signals={signal_count}/4",
                ],
                details,
            )

        if record_adjacent or header_link:
            return (
                EdgeKind.CONTINUATION,
                "strong" if signal_count == 4 else "inferred",
                [
                    f"ordered disjoint ranges gap={gap}; record_adjacent={record_adjacent}; "
                    f"header_link={header_link}; time_order={time_order}; "
                    f"identity_compatible={identity_compatible}; signals={signal_count}/4",
                ],
                details,
            )

        return None

    @staticmethod
    def _preview(numbers: Sequence[int], limit: int = 8) -> list[int]:
        return list(numbers[:limit]) + (["..."] if len(numbers) > limit else [])  # type: ignore[return-value]

    @staticmethod
    def _range_order(left: _Profile, right: _Profile) -> tuple[_Profile, _Profile] | None:
        if left.min_number is None or left.max_number is None:
            return None
        if right.min_number is None or right.max_number is None:
            return None
        if left.max_number < right.min_number:
            return left, right
        if right.max_number < left.min_number:
            return right, left
        return None

    @staticmethod
    def _header_link(earlier: _Profile, later: _Profile) -> bool:
        """Whether header high-water/lower bounds line up across fragments."""
        early_header = earlier.fragment.header
        later_header = later.fragment.header
        if early_header is None or later_header is None:
            return False
        early_next = early_header.next_number or early_header.upper
        later_lower = later_header.identifier_lower or later_header.lower
        if early_next is None or later_lower is None:
            return False
        return abs(int(early_next) - int(later_lower)) <= 1

    @staticmethod
    def _time_order_ok(earlier: _Profile, later: _Profile) -> bool:
        if earlier.time_max is None or later.time_min is None:
            return True
        return earlier.time_max <= later.time_min

    @staticmethod
    def _identity_compatible(left: _Profile, right: _Profile) -> bool:
        boot_conflict = left.boot is not None and right.boot is not None and left.boot.boot_key != right.boot.boot_key
        machine_conflict = (
            left.machine_key is not None and right.machine_key is not None and left.machine_key != right.machine_key
        )
        return not (boot_conflict or machine_conflict)

    @staticmethod
    def _fingerprint_mismatches(left: _Profile, right: _Profile, shared: set[int]) -> list[int]:
        left_records = {record.number: record for record in left.fragment.records}
        right_records = {record.number: record for record in right.fragment.records}
        mismatched: list[int] = []
        for number in sorted(shared):
            first = left_records.get(number)
            second = right_records.get(number)
            if first is None or second is None:
                continue
            if (
                first.event_id != second.event_id
                or (first.time is not None and second.time is not None and first.time != second.time)
                or normalize_name(first.computer) != normalize_name(second.computer)
            ):
                mismatched.append(number)
        return mismatched

    def _build_hits(
        self,
        profiles: dict[str, _Profile],
        fragment_generation: dict[str, str],
    ) -> list[NumberHit]:
        generation_numbers: dict[str, dict[int, set[str]]] = {}
        for fragment_id, generation_id in fragment_generation.items():
            profile = profiles[fragment_id]
            bucket = generation_numbers.setdefault(generation_id, {})
            for number in profile.number_set:
                bucket.setdefault(number, set()).add(fragment_id)

        hits: list[NumberHit] = []
        for fragment_id in self._order:
            profile = profiles[fragment_id]
            generation_id = fragment_generation[fragment_id]
            records_by_number = {record.number: record for record in profile.fragment.records}
            for number in profile.numbers:
                record = records_by_number.get(number)
                channels = ["record"]
                if profile.fragment.header is not None and profile.fragment.header.covers(number):
                    channels.append("header")
                if len(generation_numbers.get(generation_id, {}).get(number, set())) > 1:
                    channels.append("corroboration")
                confirmed = len(set(channels)) >= 2
                hits.append(
                    NumberHit(
                        source=profile.fragment.source,
                        number=number,
                        fragment_id=fragment_id,
                        generation_id=generation_id,
                        boot_key=profile.boot.boot_key if profile.boot else None,
                        computer=profile.machine,
                        time=record.time if record else None,
                        confirmed=confirmed,
                        confirmation_channels=channels,
                        ref=record.ref if record else None,
                    )
                )
        return hits

    @staticmethod
    def _build_collisions(hits: Sequence[NumberHit]) -> list[NumberCollision]:
        grouped: dict[tuple[str, int], list[NumberHit]] = {}
        for hit in hits:
            grouped.setdefault((normalize_name(hit.source), hit.number), []).append(hit)
        collisions: list[NumberCollision] = []
        for (_source_key, number), group in grouped.items():
            generation_ids = {hit.generation_id for hit in group}
            if len(generation_ids) > 1:
                source_display = group[0].source
                collisions.append(NumberCollision(source=source_display, number=number, hits=list(group)))
        collisions.sort(key=lambda collision: (normalize_name(collision.source), collision.number))
        return collisions

    def _ensure_built(self) -> ReconstructionReport:
        if self._report is None:
            self.rebuild()
        assert self._report is not None
        return self._report

    def generations(self, source: str | None = None) -> list[Generation]:
        report = self._ensure_built()
        if source is None:
            return list(report.generations)
        key = normalize_name(source)
        return [generation for generation in report.generations if normalize_name(generation.source) == key]

    def find_number(self, source: str, number: int, *, confirmed_only: bool = False) -> list[NumberHit]:
        """Return every retrieval hit for ``source``/``number`` across generations.

        Same numbers in different generations are all returned; callers use
        ``generation_id``/``boot_key`` to keep them apart.
        """
        self._ensure_built()
        key = normalize_name(source)
        hits = [hit for hit in self._hits if normalize_name(hit.source) == key and hit.number == number]
        if confirmed_only:
            hits = [hit for hit in hits if hit.confirmed]
        return hits

    def collisions(self, source: str | None = None) -> list[NumberCollision]:
        report = self._ensure_built()
        if source is None:
            return list(report.collisions)
        key = normalize_name(source)
        return [collision for collision in report.collisions if normalize_name(collision.source) == key]

    def events(self, generation_id: str) -> list[LogicalEvent]:
        """Return the merged ordered logical events of one generation."""
        self._ensure_built()
        groups: dict[int, list[NumberHit]] = {}
        for hit in self._hits:
            if hit.generation_id == generation_id:
                groups.setdefault(hit.number, []).append(hit)
        events: list[LogicalEvent] = []
        for number in sorted(groups):
            group = groups[number]
            channels = sorted({channel for hit in group for channel in hit.confirmation_channels})
            times = [hit.time for hit in group if hit.time is not None]
            computers = [hit.computer for hit in group if hit.computer]
            events.append(
                LogicalEvent(
                    source=group[0].source,
                    number=number,
                    generation_id=generation_id,
                    boot_key=next((hit.boot_key for hit in group if hit.boot_key), None),
                    computer=max(set(computers), key=computers.count) if computers else None,
                    time=min(times) if times else None,
                    fragment_ids=sorted({hit.fragment_id for hit in group}),
                    confirmed=all(hit.confirmed for hit in group),
                    confirmation_channels=channels,
                )
            )
        return events

    def report_dict(self) -> dict[str, Any]:
        return self._ensure_built().to_dict()


def _dedupe_issues(issues: Sequence[Issue]) -> list[Issue]:
    seen: set[tuple[Any, ...]] = set()
    result: list[Issue] = []
    for issue in issues:
        details_key = json.dumps(issue.details, sort_keys=True, default=str)
        key = (
            issue.code,
            issue.message,
            issue.fragment_id,
            issue.generation_id,
            details_key,
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(issue)
    return result


def build_demo_queue() -> GenerationQueue:
    """Build the headline scenario: reinstall collision, continuation chain, tail."""
    queue = GenerationQueue(gap_tolerance=0)
    old_boot = BootEvidence(
        boot_key="demo:old-pc:2026-01-01T00:00:00+00:00",
        boot_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        computer="OLD-PC",
        provider="EventLog",
        event_id=6005,
        origin="explicit",
    )
    new_boot = BootEvidence(
        boot_key="demo:new-pc:2026-06-01T00:00:00+00:00",
        boot_time=datetime(2026, 6, 1, tzinfo=timezone.utc),
        computer="NEW-PC",
        provider="EventLog",
        event_id=6005,
        origin="explicit",
    )
    tail_boot = BootEvidence(
        boot_key="demo:tail-pc:2026-07-01T00:00:00+00:00",
        boot_time=datetime(2026, 7, 1, tzinfo=timezone.utc),
        computer="TAIL-PC",
        origin="explicit",
    )

    def app_records(
        start: int, count: int, day: datetime, computer: str, provider: str = "DemoApp"
    ) -> list[RecordObservation]:
        return [
            RecordObservation(
                number=start + offset,
                time=day + timedelta(minutes=offset + 1),
                computer=computer,
                provider=provider,
                source_name=provider,
                event_id=1000 + start + offset,
            )
            for offset in range(count)
        ]

    queue.add(
        Fragment(
            id="old-machine-archive",
            source="Application",
            kind=FragmentKind.RECORDS,
            collected_at=datetime(2026, 5, 1, tzinfo=timezone.utc),
            header=HeaderBounds(
                kind="records", lower=1, upper=12, next_number=13, identifier_lower=1, identifier_upper=12
            ),
            boot=old_boot,
            records=app_records(1, 12, datetime(2026, 1, 1, tzinfo=timezone.utc), "OLD-PC"),
        )
    )
    queue.add(
        Fragment(
            id="reinstalled-application",
            source="Application",
            kind=FragmentKind.RECORDS,
            collected_at=datetime(2026, 6, 2, tzinfo=timezone.utc),
            header=HeaderBounds(
                kind="records", lower=1, upper=12, next_number=13, identifier_lower=1, identifier_upper=12
            ),
            boot=new_boot,
            records=app_records(1, 12, datetime(2026, 6, 1, tzinfo=timezone.utc), "NEW-PC"),
        )
    )
    queue.add(
        Fragment(
            id="lineapp-rotation-1",
            source="LineBusinessApp",
            kind=FragmentKind.RECORDS,
            header=HeaderBounds(
                kind="records", lower=101, upper=110, next_number=111, identifier_lower=101, identifier_upper=110
            ),
            boot=BootEvidence(boot_key="demo:rot-pc:same-lineage", computer="ROT-PC", origin="explicit"),
            records=app_records(101, 10, datetime(2026, 3, 1, tzinfo=timezone.utc), "ROT-PC"),
        )
    )
    queue.add(
        Fragment(
            id="lineapp-rotation-2",
            source="LineBusinessApp",
            kind=FragmentKind.RECORDS,
            chain_after="lineapp-rotation-1",
            header=HeaderBounds(
                kind="records", lower=111, upper=120, next_number=121, identifier_lower=111, identifier_upper=120
            ),
            records=app_records(111, 10, datetime(2026, 3, 2, tzinfo=timezone.utc), "ROT-PC"),
        )
    )
    queue.add(
        Fragment(
            id="tail-only-package",
            source="Application",
            kind=FragmentKind.RECORDS,
            capture_scope="tail",
            header=HeaderBounds(
                kind="records", lower=1, upper=1000, next_number=1001, identifier_lower=1, identifier_upper=1000
            ),
            boot=tail_boot,
            records=app_records(991, 10, datetime(2026, 7, 1, tzinfo=timezone.utc), "TAIL-PC"),
        )
    )
    return queue
