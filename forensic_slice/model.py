"""Core identity and report models for offline forensic slice queries.

The central invariant is that every slice and every record inside a slice can
be traced back to a collection point, explicit boundaries and the original
record location in the source capture.  The models here are intentionally
JSON-serializable so reports and provenance sidecars can be archived.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PIPELINE_VERSION = "forensic-slice-pipeline/1.0.0"

SCHEMA_MANIFEST = "forensic-collection-manifest/1"
SCHEMA_SLICE_IDENTITY = "forensic-slice-identity/1"
SCHEMA_SLICE_REPORT = "forensic-slice-report/1"
SCHEMA_PROVENANCE_MAP = "forensic-provenance-map/1"

#: Collection-point attribution provenance levels.
ATTEST_MANIFEST = "manifest"
ATTEST_CLI_MAPPING = "cli-mapping"
ATTEST_NONE = "unattested"

ROLE_PRIMARY = "primary"
ROLE_MIRROR = "mirror"
ROLE_UNKNOWN = "unknown"
ROLE_STITCHED = "stitched"

POINT_UNATTESTED = None


def utc_iso(epoch_seconds: Optional[float]) -> Optional[str]:
    """Format an epoch timestamp as a UTC ISO-8601 string with milliseconds."""
    if epoch_seconds is None:
        return None
    moment = datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Deterministic canonical JSON bytes used for fingerprints/hash ids."""
    return json.dumps(
        _convert(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def fingerprint(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def _convert(value: Any) -> Any:
    if isinstance(value, JsonModel):
        return value.to_dict()
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _convert(getattr(value, f.name))
            for f in dataclasses.fields(value)
            if not f.metadata.get("serialize", False)
        }
    if isinstance(value, dict):
        return {str(k): _convert(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_convert(v) for v in value]
    if isinstance(value, bytes):
        return {"__bytes_sha256__": sha256_hex(value), "length": len(value)}
    return value


class JsonModel:
    """Base class giving dataclasses a deterministic ``to_dict`` method."""

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for item in dataclasses.fields(self):
            if item.metadata.get("serialize", False):
                continue
            result[item.name] = _convert(getattr(self, item.name))
        result.update(self.extra_json())
        return result

    def extra_json(self) -> dict[str, Any]:
        return {}


@dataclass
class TimeBoundary(JsonModel):
    """A half-open time window ``[start, end)`` unless ``end_inclusive``."""

    start: Optional[float] = None
    end: Optional[float] = None
    end_inclusive: bool = False

    def contains(self, timestamp: float) -> bool:
        if self.start is not None and timestamp < self.start:
            return False
        if self.end is not None:
            if self.end_inclusive:
                if timestamp > self.end:
                    return False
            elif timestamp >= self.end:
                return False
        return True

    def extra_json(self) -> dict[str, Any]:
        return {"start_iso": utc_iso(self.start), "end_iso": utc_iso(self.end)}


@dataclass
class SampleSpec(JsonModel):
    """Deterministic sampling specification applied inside each slice.

    Modes:
      * ``all`` -- keep every candidate record;
      * ``head`` -- keep the first ``n`` records in canonical order;
      * ``systematic`` -- evenly spaced ``n`` records;
      * ``random`` -- seeded uniform sample of ``n`` records;
      * ``fraction`` -- seeded random sample of ``ceil(fraction * N)``.
    """

    mode: str = "all"
    n: Optional[int] = None
    fraction: Optional[float] = None
    seed: int = 20261206

    @classmethod
    def parse(cls, text: Optional[str]) -> "SampleSpec":
        if not text:
            return cls(mode="all")
        text = text.strip()
        if text in ("all", "none"):
            return cls(mode="all")
        parts = [part.strip() for part in text.split(":")]
        mode = parts[0].lower()
        if mode == "head":
            return cls(mode="head", n=int(parts[1]))
        if mode == "systematic":
            return cls(mode="systematic", n=int(parts[1]))
        if mode == "random":
            n = int(parts[1])
            seed = int(parts[2]) if len(parts) > 2 else 20261206
            return cls(mode="random", n=n, seed=seed)
        if mode == "fraction":
            fraction = float(parts[1])
            if not 0.0 < fraction <= 1.0:
                raise ValueError("sample fraction must be in (0, 1]")
            seed = int(parts[2]) if len(parts) > 2 else 20261206
            return cls(mode="fraction", fraction=fraction, seed=seed)
        raise ValueError(
            f"unknown sample spec {text!r}; expected all|head:N|"
            "systematic:N|random:N[:SEED]|fraction:F[:SEED]"
        )


@dataclass
class QuerySpec(JsonModel):
    """Parameters of an offline forensic slice query."""

    session_id: Optional[str] = None
    session_ids: Optional[list[str]] = None
    collection_points: Optional[list[str]] = None
    time_start: Optional[float] = None
    time_end: Optional[float] = None
    end_inclusive: bool = False
    hosts: Optional[list[str]] = None
    ports: Optional[list[int]] = None
    protocols: Optional[list[str]] = None
    payload_contains: Optional[str] = None
    payload_regex: Optional[str] = None
    session_regex: Optional[str] = None
    sample: SampleSpec = field(default_factory=SampleSpec)
    include_unattested: bool = True
    dedupe_confirmed_mirrors: bool = False
    order: str = "time-location"

    def time_boundary(self) -> TimeBoundary:
        return TimeBoundary(
            start=self.time_start,
            end=self.time_end,
            end_inclusive=self.end_inclusive,
        )

    def requested_sessions(self) -> list[str]:
        values: list[str] = []
        if self.session_id:
            values.append(self.session_id)
        if self.session_ids:
            values.extend(self.session_ids)
        seen: set[str] = set()
        unique: list[str] = []
        for value in values:
            if value not in seen:
                seen.add(value)
                unique.append(value)
        return unique


@dataclass
class RecordLocation(JsonModel):
    """Original record position inside a capture.

    ``record_index`` is the 1-based ordinal of the packet record in the
    original pcap savefile (the nth record after the 24-byte global header).
    ``record_offset`` is the byte offset of that record's 16-byte record
    header in the file.  For records read from a naive concatenation,
    ``physical_*`` coordinates locate the segment inside the stitched blob
    while the primary fields describe the matched original recording.
    """

    source_id: str
    source_path: str
    record_index: int
    record_offset: int
    source_sha256: Optional[str] = None
    linktype: Optional[int] = None
    byteorder: Optional[str] = None
    segment_index: Optional[int] = None
    segment_start: Optional[int] = None
    physical_source_path: Optional[str] = None
    physical_offset: Optional[int] = None
    physical_segment_index: Optional[int] = None
    physical_segment_start: Optional[int] = None
    canonical_source_id: Optional[str] = None

    def location_key(self) -> str:
        segment = f"#seg{self.segment_index}" if self.segment_index is not None else ""
        key = f"{self.source_id}{segment}:rec{self.record_index}@off{self.record_offset}"
        if self.physical_source_path is not None:
            container = Path(self.physical_source_path).name
            physical_segment = (
                f"#seg{self.physical_segment_index}"
                if self.physical_segment_index is not None
                else ""
            )
            key += (
                f"|in-{container}{physical_segment}"
                f"@phys{self.physical_offset if self.physical_offset is not None else '?'}"
            )
        return key


@dataclass
class Provenance(JsonModel):
    """Attested origin of a record.  ``collection_point`` is the authoritative
    slice dimension; ``None`` means the source carries no reliable collection
    note and no explicit operator mapping was supplied."""

    collection_point: Optional[str]
    attestation: str = ATTEST_NONE
    collection_point_label: Optional[str] = None
    capture_id: Optional[str] = None
    capture_group: Optional[str] = None
    source_id: Optional[str] = None
    copy_role: str = ROLE_UNKNOWN
    mirror_of: Optional[str] = None
    mirror_verified: bool = False
    custody_note: Optional[str] = None

    @property
    def attested(self) -> bool:
        return self.collection_point is not None and self.attestation != ATTEST_NONE


@dataclass
class FlowEndpoint(JsonModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

    def canonical_key(self) -> Optional[tuple]:
        if not self.src_ip or not self.dst_ip or self.protocol is None:
            return None
        left = (self.src_ip, self.src_port or 0)
        right = (self.dst_ip, self.dst_port or 0)
        endpoints = sorted([left, right])
        return (self.protocol, endpoints[0], endpoints[1])


@dataclass
class ForensicRecord(JsonModel):
    record_id: str
    timestamp: float
    location: RecordLocation
    provenance: Provenance
    flow: Optional[FlowEndpoint] = None
    session_id: Optional[str] = None
    session_extractor: Optional[str] = None
    session_attribution: Optional[str] = None  # payload-marker | flow-expansion
    payload_sha256: Optional[str] = None
    payload_length: int = 0
    payload_preview: str = ""
    frame_sha256: Optional[str] = None
    selection_rank: Optional[int] = None
    frame: bytes = field(default=b"", metadata={"serialize": False})
    record_header_raw: bytes = field(default=b"", metadata={"serialize": False})

    def extra_json(self) -> dict[str, Any]:
        return {"timestamp_iso": utc_iso(self.timestamp)}


@dataclass
class TimeSpan(JsonModel):
    start: Optional[float] = None
    end: Optional[float] = None

    def extra_json(self) -> dict[str, Any]:
        return {"start_iso": utc_iso(self.start), "end_iso": utc_iso(self.end)}


@dataclass
class SliceBoundary(JsonModel):
    query_window: TimeBoundary = field(default_factory=TimeBoundary)
    candidate_span: TimeSpan = field(default_factory=TimeSpan)
    result_span: TimeSpan = field(default_factory=TimeSpan)
    candidate_record_count: int = 0
    selected_record_count: int = 0
    record_index_ranges: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SliceIdentity(JsonModel):
    schema: str
    slice_id: str
    pipeline_version: str
    collection_point: Optional[str]
    collection_point_label: Optional[str]
    attested: bool
    session_id: Optional[str]
    capture_group: Optional[str]
    query_fingerprint: str
    boundary: SliceBoundary
    source_ids: list[str] = field(default_factory=list)
    location_keys: list[str] = field(default_factory=list)
    identity_statement: str = (
        "Slice identity binds collection_point + boundary + original record "
        "locations; provenance survives concatenation, filtering and sampling."
    )


@dataclass
class Slice(JsonModel):
    identity: SliceIdentity
    records: list[ForensicRecord] = field(default_factory=list)
    lineage: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Ambiguity(JsonModel):
    kind: str
    session_id: Optional[str]
    message: str
    unique_source_inferred: bool = False
    candidates: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MirrorAssociation(JsonModel):
    mirror_source_id: str
    mirror_path: str
    origin_source_id: Optional[str]
    origin_capture_id: Optional[str]
    declared_relation: Optional[str]
    manifest_attested: bool
    hash_verified: bool
    content_match: bool
    verified: bool
    detail: str = ""


@dataclass
class LineageStage(JsonModel):
    stage: str
    input_count: int
    output_count: int
    note: str = ""


@dataclass
class SourceSummary(JsonModel):
    source_id: str
    path: str
    role: str
    collection_point: Optional[str]
    attestation: str
    capture_id: Optional[str]
    sha256: Optional[str]
    sha256_declared: Optional[str]
    hash_matches_manifest: Optional[bool]
    record_count: int
    segment_count: int = 1
    custody_note: Optional[str] = None


@dataclass
class SliceReport(JsonModel):
    schema: str
    pipeline_version: str
    generated_at: str
    query: QuerySpec
    query_fingerprint: str
    rule_statements: list[str]
    sources: list[SourceSummary]
    slices: list[Slice]
    ambiguities: list[Ambiguity]
    mirror_associations: list[MirrorAssociation]
    lineage: list[LineageStage]
    warnings: list[str]

    def slice_by_key(self, collection_point: Optional[str], session_id: Optional[str]) -> Optional[Slice]:
        for slice_item in self.slices:
            identity = slice_item.identity
            if identity.collection_point == collection_point and identity.session_id == session_id:
                return slice_item
        return None
