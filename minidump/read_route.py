#!/usr/bin/env python3
#
# Provable read-route construction for partially collected minidump evidence.
#
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from minidump.common_structs import hexdump
from minidump.constants import MINIDUMP_STREAM_TYPE

SCHEMA_VERSION = "1.0"
TOOL_NAME = "minidump.read_route"
EXCEPTION_RECORD_STREAM_SIZE = 168

BT = chr(96)
NL = chr(10)
FENCE = BT * 3


def c(text: Any) -> str:
    """Wrap a value as an inline Markdown code span without literal backticks."""
    return BT + str(text) + BT


def md_cell(value: Any) -> str:
    return str(value).replace("|", chr(92) + "|")


class StepStatus:
    SUPPORTED = "supported"
    PARTIAL = "partial"
    CONFLICT = "conflict"
    MISSING = "missing"
    DENIED = "denied"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


class CallPathStatus:
    NOT_ESTABLISHED = "not_established"
    FRAGMENTS_AVAILABLE = "fragments_available"


class Agreement:
    IDENTICAL = "identical"
    CONFLICT = "conflict"


SCOPE_COLLECTION = "collection"
SCOPE_EXTERNAL = "external"

_ARCH_NAMES = {
    0: "x86", 3: "x86", 4: "x86",
    5: "arm", 6: "ia64", 9: "amd64", 12: "arm64", 0xFFFF: "unknown",
}

# Offsets of general registers inside an AMD64 CONTEXT blob (WinNT layout).
_AMD64_CONTEXT_FLAGS_OFFSET = 0x30
_AMD64_RSP_OFFSET = 0x98
_AMD64_RBP_OFFSET = 0xA0
_AMD64_RIP_OFFSET = 0xF8


def as_int(value: Any) -> Optional[int]:
    """Parse an address/count given as int, decimal string or 0x hex string."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text == "":
            return None
        if text.lower().startswith("0x"):
            return int(text, 16)
        try:
            return int(text, 0)
        except ValueError:
            return int(text)
    return int(value)


def hex_addr(value: Optional[int]) -> str:
    return "0x%x" % value if value is not None else "<unknown>"


@dataclass(frozen=True)
class AddressRange:
    """Half-open virtual address interval [start, end)."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError("invalid address range: %r" % (self,))

    @property
    def length(self) -> int:
        return self.end - self.start

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def __contains__(self, address: object) -> bool:
        return isinstance(address, int) and self.start <= address < self.end

    def intersect(self, other: "AddressRange") -> Optional["AddressRange"]:
        start = max(self.start, other.start)
        end = min(self.end, other.end)
        if start < end:
            return AddressRange(start, end)
        return None

    def overlaps(self, other: "AddressRange") -> bool:
        return self.intersect(other) is not None

    def to_dict(self) -> Dict[str, Any]:
        return {"start": self.start, "end": self.end,
                "start_hex": hex_addr(self.start), "end_hex": hex_addr(self.end),
                "length": self.length}


def subtract_ranges(requested: AddressRange, accounted: Sequence[AddressRange]) -> List[AddressRange]:
    """Return the parts of requested not covered by any accounted range."""
    pieces: List[AddressRange] = [requested]
    for covered in accounted:
        next_pieces: List[AddressRange] = []
        for piece in pieces:
            overlap = piece.intersect(covered)
            if overlap is None:
                next_pieces.append(piece)
                continue
            if piece.start < overlap.start:
                next_pieces.append(AddressRange(piece.start, overlap.start))
            if overlap.end < piece.end:
                next_pieces.append(AddressRange(overlap.end, piece.end))
        pieces = next_pieces
    return pieces


@dataclass
class SourceRecord:
    """A piece of evidence that can back address reads."""

    source_id: str
    kind: str
    scope: str
    origin: str
    collection_id: Optional[str] = None
    path: Optional[str] = None
    thread_id: Optional[int] = None
    captured_at: Optional[str] = None
    sha256: Optional[str] = None
    preserved: bool = False
    permission: str = "case_collection"
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ByteFragment:
    """Exact bytes read from one source over one address interval."""

    address: int
    source_id: str
    data: bytes
    role: str = "memory"
    file_offset: Optional[int] = None
    preservation_verified: Optional[bool] = None

    @property
    def length(self) -> int:
        return len(self.data)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "address_hex": hex_addr(self.address),
            "length": len(self.data),
            "source_id": self.source_id,
            "role": self.role,
            "file_offset": self.file_offset,
            "sha256": self.digest,
            "hex": self.data.hex(),
            "preservation_verified": self.preservation_verified,
        }


@dataclass
class Gap:
    """A required fact or byte range the board cannot support yet."""

    needed_for: str
    reason: str
    required_action: str
    address: Optional[int] = None
    size: Optional[int] = None
    severity: str = "required"

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ModuleAttribution:
    name: str
    base: int
    end: int
    address: int
    relative_offset: int
    module_source: str

    def to_dict(self) -> Dict[str, Any]:
        data = dict(self.__dict__)
        data["base_hex"] = hex_addr(self.base)
        data["end_hex"] = hex_addr(self.end)
        data["address_hex"] = hex_addr(self.address)
        data["relative_offset_hex"] = hex_addr(self.relative_offset)
        return data


@dataclass
class ContextSnapshot:
    arch: str
    source: str
    rip: Optional[int] = None
    rsp: Optional[int] = None
    rbp: Optional[int] = None
    context_flags: Optional[int] = None
    parse_ok: bool = False
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = dict(self.__dict__)
        for key in ("rip", "rsp", "rbp", "context_flags"):
            data[key + "_hex"] = hex_addr(getattr(self, key))
        return data


@dataclass
class KnownExceptionLocation:
    thread_id: Optional[int]
    record_index: int
    stream_rva: Optional[int]
    record_file_offset: Optional[int]
    code_raw: Optional[int]
    code_name: str
    exception_address: Optional[int]
    exception_flags: Optional[int]
    exception_parameters: List[int]
    context: Optional[ContextSnapshot]
    thread_context: Optional[ContextSnapshot]
    context_crosscheck: str
    module: Optional[ModuleAttribution]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "thread_id": self.thread_id,
            "record_index": self.record_index,
            "stream_rva": self.stream_rva,
            "stream_rva_hex": hex_addr(self.stream_rva),
            "record_file_offset": self.record_file_offset,
            "record_file_offset_hex": hex_addr(self.record_file_offset),
            "code_raw": self.code_raw,
            "code_raw_hex": hex_addr(self.code_raw),
            "code_name": self.code_name,
            "exception_address": self.exception_address,
            "exception_address_hex": hex_addr(self.exception_address),
            "exception_flags": self.exception_flags,
            "exception_parameters": self.exception_parameters,
            "context": self.context.to_dict() if self.context else None,
            "thread_context": self.thread_context.to_dict() if self.thread_context else None,
            "context_crosscheck": self.context_crosscheck,
            "module": self.module.to_dict() if self.module else None,
        }


@dataclass
class RouteStep:
    order: int
    stage: str
    status: str
    title: str
    detail: str = ""
    facts: Dict[str, Any] = field(default_factory=dict)
    source_ids: List[str] = field(default_factory=list)
    fragments: List[ByteFragment] = field(default_factory=list)
    gaps: List[Gap] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "order": self.order,
            "stage": self.stage,
            "status": self.status,
            "title": self.title,
            "detail": self.detail,
            "facts": self.facts,
            "source_ids": self.source_ids,
            "fragments": [fragment.to_dict() for fragment in self.fragments],
            "gaps": [gap.to_dict() for gap in self.gaps],
        }


@dataclass
class OverlapGroup:
    start: int
    end: int
    agreement: str
    source_ids: List[str]
    attestations: List[Dict[str, Any]]
    independent_sources: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "start_hex": hex_addr(self.start),
            "end_hex": hex_addr(self.end),
            "length": self.end - self.start,
            "agreement": self.agreement,
            "source_ids": self.source_ids,
            "independent_sources": self.independent_sources,
            "attestations": self.attestations,
        }


@dataclass
class CandidateReturnAddress:
    slot_address: int
    value: int
    module_name: str
    module_source: str
    relative_offset: int
    source_id: str
    fragment_digest: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "slot_address": self.slot_address,
            "slot_address_hex": hex_addr(self.slot_address),
            "value": self.value,
            "value_hex": hex_addr(self.value),
            "module_name": self.module_name,
            "module_source": self.module_source,
            "relative_offset": self.relative_offset,
            "relative_offset_hex": hex_addr(self.relative_offset),
            "source_id": self.source_id,
            "fragment_digest": self.fragment_digest,
            "confidence": "raw_candidate_not_unwound",
        }


@dataclass
class CallPathAssessment:
    status: str
    reason: str
    policy: str
    cited_fragments: List[ByteFragment] = field(default_factory=list)
    return_address_candidates: List[CandidateReturnAddress] = field(default_factory=list)
    complete_call_path: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "policy": self.policy,
            "complete_call_path": self.complete_call_path,
            "cited_fragments": [fragment.to_dict() for fragment in self.cited_fragments],
            "return_address_candidates": [candidate.to_dict() for candidate in self.return_address_candidates],
        }


@dataclass
class CustodyGrant:
    """Preservation/permission record gating external evidence."""

    grant_id: str = ""
    authorized_by: str = ""
    issued_at: Optional[str] = None
    purpose: str = "forensic_read_route"
    source_ids: List[str] = field(default_factory=list)
    ranges: List[AddressRange] = field(default_factory=list)
    preservation_hashes: Dict[str, str] = field(default_factory=dict)
    note: str = ""

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "CustodyGrant":
        data = data or {}
        ranges: List[AddressRange] = []
        for item in data.get("ranges", []) or []:
            if isinstance(item, AddressRange):
                ranges.append(item)
            elif isinstance(item, dict):
                ranges.append(AddressRange(as_int(item.get("start")), as_int(item.get("end"))))
            else:
                ranges.append(AddressRange(as_int(item[0]), as_int(item[1])))
        hashes = {str(key): str(value).lower() for key, value in (data.get("preservation_hashes") or {}).items()}
        return cls(
            grant_id=str(data.get("grant_id", "") or ""),
            authorized_by=str(data.get("authorized_by", "") or ""),
            issued_at=data.get("issued_at"),
            purpose=str(data.get("purpose", "forensic_read_route") or "forensic_read_route"),
            source_ids=[str(source_id) for source_id in (data.get("source_ids") or data.get("sources") or [])],
            ranges=ranges,
            preservation_hashes=hashes,
            note=str(data.get("note", "") or ""),
        )

    @classmethod
    def from_json(cls, path: str) -> "CustodyGrant":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def covers(self, source_id: str, start: int, end: int) -> bool:
        if source_id not in self.source_ids and "*" not in self.source_ids:
            return False
        return any(interval.start <= start and end <= interval.end for interval in self.ranges)

    def verify_hash(self, source_id: str, data: bytes) -> Optional[bool]:
        expected = self.preservation_hashes.get(source_id)
        if expected is None:
            return None
        return hashlib.sha256(data).hexdigest() == expected

    def summary(self) -> Dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "authorized_by": self.authorized_by,
            "issued_at": self.issued_at,
            "purpose": self.purpose,
            "source_ids": list(self.source_ids),
            "ranges": [interval.to_dict() for interval in self.ranges],
            "preservation_hashes": dict(self.preservation_hashes),
            "note": self.note,
        }


@dataclass
class ExternalEvidence:
    """A memory/stack segment held as a separate evidence piece."""

    source_id: str
    base_address: int
    data: bytes
    label: str = ""
    collection_id: Optional[str] = None
    thread_id: Optional[int] = None
    captured_at: Optional[str] = None
    path: Optional[str] = None
    same_source_attestation: bool = False

    @classmethod
    def from_file(cls, path: str, base_address: Any, source_id: Optional[str] = None,
                  **metadata: Any) -> "ExternalEvidence":
        with open(path, "rb") as handle:
            data = handle.read()
        return cls(
            source_id=source_id or ("external:" + os.path.basename(path)),
            base_address=as_int(base_address),
            data=data,
            path=path,
            **metadata,
        )

    def range(self) -> AddressRange:
        return AddressRange(self.base_address, self.base_address + len(self.data))

    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


@dataclass
class ReadRouteReport:
    schema_version: str
    tool: str
    case_id: str
    generated_at: str
    board_present: bool
    collection_id: Optional[str]
    case_notes: List[str]
    known_exception: Optional[KnownExceptionLocation]
    sources: List[SourceRecord]
    steps: List[RouteStep]
    overlaps: List[OverlapGroup]
    gaps: List[Gap]
    call_path: CallPathAssessment
    grant: Optional[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "case_id": self.case_id,
            "generated_at": self.generated_at,
            "board_present": self.board_present,
            "collection_id": self.collection_id,
            "case_notes": list(self.case_notes),
            "known_exception": self.known_exception.to_dict() if self.known_exception else None,
            "sources": [source.to_dict() for source in self.sources],
            "steps": [step.to_dict() for step in self.steps],
            "overlaps": [group.to_dict() for group in self.overlaps],
            "gaps": [gap.to_dict() for gap in self.gaps],
            "call_path": self.call_path.to_dict(),
            "grant": self.grant,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def write_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(self.to_json())

    def render_markdown(self) -> str:
        return render_report_markdown(self)

    def write_markdown(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(self.render_markdown())


class _CatalogEntry:
    def __init__(self, source: SourceRecord, interval: AddressRange,
                 reader: Callable[[int, int], bytes],
                 offset_for: Optional[Callable[[int], Optional[int]]] = None):
        self.source = source
        self.interval = interval
        self._reader = reader
        self._offset_for = offset_for

    def read(self, address: int, size: int) -> bytes:
        return self._reader(address, size)

    def file_offset(self, address: int) -> Optional[int]:
        if self._offset_for is None:
            return None
        return self._offset_for(address)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _arch_name(arch_value: Any) -> str:
    value = getattr(arch_value, "value", arch_value)
    try:
        value = int(value)
    except (TypeError, ValueError):
        return "unknown"
    return _ARCH_NAMES.get(value, "unknown")


def _find_stream_rva(mf: Any, stream_type: MINIDUMP_STREAM_TYPE) -> Optional[int]:
    for directory in getattr(mf, "directories", []) or []:
        if directory.StreamType == stream_type:
            return directory.Location.Rva
    return None


def _read_file_slice(file_handle: Any, offset: int, size: int) -> bytes:
    position = file_handle.tell()
    try:
        file_handle.seek(offset, 0)
        return file_handle.read(size)
    finally:
        file_handle.seek(position, 0)


def _snapshot_from_location(mf: Any, location: Any, arch: str, source: str) -> Optional[ContextSnapshot]:
    if location is None or getattr(location, "Rva", None) is None:
        return None
    data_size = getattr(location, "DataSize", 0) or 0
    read_size = max(data_size, _AMD64_RIP_OFFSET + 8) if arch == "amd64" else max(data_size, 256)
    try:
        mf.file_handle.seek(location.Rva)
        blob = mf.file_handle.read(read_size)
    except Exception as exc:
        return ContextSnapshot(arch=arch, source=source, parse_ok=False,
                               note="context read failed: %s" % exc)
    if arch == "amd64" and len(blob) >= _AMD64_RIP_OFFSET + 8:
        flags = int.from_bytes(blob[_AMD64_CONTEXT_FLAGS_OFFSET:_AMD64_CONTEXT_FLAGS_OFFSET + 4], "little")
        rsp = int.from_bytes(blob[_AMD64_RSP_OFFSET:_AMD64_RSP_OFFSET + 8], "little")
        rbp = int.from_bytes(blob[_AMD64_RBP_OFFSET:_AMD64_RBP_OFFSET + 8], "little")
        rip = int.from_bytes(blob[_AMD64_RIP_OFFSET:_AMD64_RIP_OFFSET + 8], "little")
        return ContextSnapshot(arch=arch, source=source, rip=rip, rsp=rsp, rbp=rbp,
                               context_flags=flags, parse_ok=True,
                               note="register offsets read from CONTEXT blob at RVA %s" % hex_addr(location.Rva))
    return ContextSnapshot(arch=arch, source=source, parse_ok=False,
                           note="unsupported or truncated context layout for arch %s" % arch)


def _module_at(mf: Any, address: int) -> Optional[ModuleAttribution]:
    if address is None:
        return None
    module_lists = []
    if getattr(mf, "modules", None) is not None:
        module_lists.append(("ModuleListStream", mf.modules.modules))
    if getattr(mf, "unloaded_modules", None) is not None:
        module_lists.append(("UnloadedModuleListStream", mf.unloaded_modules.modules))
    for module_source, modules in module_lists:
        for module in modules or []:
            base = getattr(module, "baseaddress", None)
            end = getattr(module, "endaddress", None)
            if base is None or end is None:
                continue
            if base <= address < end:
                return ModuleAttribution(
                    name=getattr(module, "name", "<unknown>") or "<unknown>",
                    base=base, end=end, address=address,
                    relative_offset=address - base, module_source=module_source)
    return None


def _permission_for(source: SourceRecord, interval: AddressRange,
                    grant: Optional[CustodyGrant]) -> Tuple[bool, str]:
    if source.scope == SCOPE_COLLECTION:
        return True, "case_collection_source"
    if grant is None:
        return False, "missing_custody_grant"
    if grant.covers(source.source_id, interval.start, interval.end):
        return True, "grant_authorized"
    return False, "outside_granted_ranges"


def _read_window(catalog: Sequence[_CatalogEntry], address: int, size: int, purpose: str,
                 grant: Optional[CustodyGrant]) -> Tuple[List[ByteFragment], List[Gap]]:
    fragments: List[ByteFragment] = []
    gaps: List[Gap] = []
    if size <= 0:
        return fragments, gaps
    requested = AddressRange(address, address + size)
    accounted: List[AddressRange] = []
    for entry in catalog:
        overlap = requested.intersect(entry.interval)
        if overlap is None:
            continue
        allowed, reason = _permission_for(entry.source, overlap, grant)
        accounted.append(overlap)
        if not allowed:
            action = ("提供覆盖 %s-%s 的保全许可（来源 %s）" % (
                hex_addr(overlap.start), hex_addr(overlap.end), entry.source.source_id)
                if reason == "missing_custody_grant"
                else "在保全许可批准的地址范围内读取，或补充该范围的授权")
            gaps.append(Gap(needed_for=purpose, reason=reason, required_action=action,
                             address=overlap.start, size=overlap.length, severity="required"))
            continue
        try:
            data = entry.read(overlap.start, overlap.length)
        except Exception as exc:
            gaps.append(Gap(needed_for=purpose, reason="memory_read_error:%s" % exc,
                            required_action="核对 minidump 段 RVA/长度与文件完整性",
                            address=overlap.start, size=overlap.length))
            continue
        if len(data) < overlap.length:
            gaps.append(Gap(needed_for=purpose, reason="short_read",
                            required_action="补齐该地址区间的实际采集字节",
                            address=overlap.start + len(data), size=overlap.length - len(data)))
        fragments.append(ByteFragment(
            address=overlap.start, source_id=entry.source.source_id, data=data[:overlap.length],
            role=purpose, file_offset=entry.file_offset(overlap.start),
            preservation_verified=(grant.verify_hash(entry.source.source_id, data[:overlap.length])
                                   if grant is not None and entry.source.scope == SCOPE_EXTERNAL else None),
        ))
    for missing in subtract_ranges(requested, accounted):
        gaps.append(Gap(needed_for=purpose, reason="not_present_in_any_source",
                        required_action="在本次采集或获准的同源证物中补齐该地址区间",
                        address=missing.start, size=missing.length, severity="required"))
    return fragments, gaps


def _read_status(requested_size: int, fragments: Sequence[ByteFragment], gaps: Sequence[Gap]) -> str:
    read_bytes = sum(fragment.length for fragment in fragments)
    if read_bytes <= 0:
        return StepStatus.MISSING
    if read_bytes < requested_size or any(
            gap.reason in ("not_present_in_any_source", "short_read") for gap in gaps):
        return StepStatus.PARTIAL
    return StepStatus.SUPPORTED


def _build_overlap_groups(fragments: Sequence[ByteFragment]) -> List[OverlapGroup]:
    endpoint_set = set()
    for fragment in fragments:
        endpoint_set.add(fragment.address)
        endpoint_set.add(fragment.address + fragment.length)
    endpoints = sorted(endpoint_set)
    groups: List[OverlapGroup] = []
    for left, right in zip(endpoints, endpoints[1:]):
        if right <= left:
            continue
        covering = [f for f in fragments if f.address <= left and f.address + f.length >= right]
        sources = sorted({f.source_id for f in covering})
        if len(sources) < 2:
            continue
        attestations: List[Dict[str, Any]] = []
        bytes_by_source: Dict[str, bytes] = {}
        for source_id in sources:
            pieces = []
            for fragment in covering:
                if fragment.source_id != source_id:
                    continue
                slice_start = max(left, fragment.address)
                slice_end = min(right, fragment.address + fragment.length)
                if slice_end > slice_start:
                    pieces.append(fragment.data[slice_start - fragment.address:slice_end - fragment.address])
            data = b"".join(pieces)
            bytes_by_source[source_id] = data
            attestations.append({
                "source_id": source_id,
                "address_hex": hex_addr(left),
                "length": right - left,
                "sha256": hashlib.sha256(data).hexdigest(),
                "hex": data.hex(),
            })
        digests = {hashlib.sha256(data).hexdigest() for data in bytes_by_source.values()}
        agreement = Agreement.IDENTICAL if len(digests) == 1 else Agreement.CONFLICT
        if groups and groups[-1].end == left and groups[-1].source_ids == sources:
            previous = groups[-1]
            merged = []
            for attestation in previous.attestations:
                new_attestation = next(a for a in attestations if a["source_id"] == attestation["source_id"])
                merged_data = bytes.fromhex(attestation["hex"]) + bytes.fromhex(new_attestation["hex"])
                merged.append({
                    "source_id": attestation["source_id"],
                    "address_hex": hex_addr(previous.start),
                    "length": previous.end - previous.start + (right - left),
                    "sha256": hashlib.sha256(merged_data).hexdigest(),
                    "hex": merged_data.hex(),
                })
            previous.end = right
            previous.attestations = merged
            previous.agreement = Agreement.IDENTICAL if len({a["sha256"] for a in merged}) == 1 else Agreement.CONFLICT
        else:
            groups.append(OverlapGroup(start=left, end=right, agreement=agreement,
                                       source_ids=sources, attestations=attestations))
    return groups


def _same_source_gate(evidence: ExternalEvidence, collection_id: Optional[str],
                      grant: Optional[CustodyGrant]) -> Tuple[bool, str]:
    if collection_id and evidence.collection_id and evidence.collection_id == collection_id:
        return True, "collection_id_match"
    if evidence.same_source_attestation and grant is not None:
        verified = grant.verify_hash(evidence.source_id, evidence.data)
        if verified is True:
            return True, "attestation_with_preserved_hash"
    if not evidence.collection_id:
        return False, "artifact_collection_identity_missing"
    return False, "collection_id_mismatch"


def _scan_return_candidates(fragments: Sequence[ByteFragment], mf: Any, limit: int = 64) -> List[CandidateReturnAddress]:
    candidates: List[CandidateReturnAddress] = []
    seen = set()
    arch = _arch_name(getattr(getattr(mf, "sysinfo", None), "ProcessorArchitecture", None))
    ptr_size = 8 if arch == "amd64" else 4
    for fragment in fragments:
        data = fragment.data
        if ptr_size == 8:
            first_offset = (8 - (fragment.address % 8)) % 8
            offsets = range(first_offset, len(data) - 7, 8)
        else:
            offsets = range(0, len(data) - 3, 4)
        for offset in offsets:
            value = int.from_bytes(data[offset:offset + ptr_size], "little")
            attribution = _module_at(mf, value)
            if attribution is None:
                continue
            slot = fragment.address + offset
            key = (slot, value, fragment.source_id)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(CandidateReturnAddress(
                slot_address=slot, value=value, module_name=attribution.name,
                module_source=attribution.module_source, relative_offset=attribution.relative_offset,
                source_id=fragment.source_id, fragment_digest=fragment.digest))
            if len(candidates) >= limit:
                return candidates
    return candidates


def _canonical_completion_gaps() -> List[Gap]:
    return [
        Gap(needed_for="本次采集 minidump 容器", reason="board_empty",
             required_action="挂载本次调度服务采集的 minidump 文件，使异常流/线程流/内存流可被解析"),
        Gap(needed_for="ExceptionStream", reason="missing_exception_stream",
             required_action="提供含 ExceptionStream 的转储：异常线程 ID、ExceptionCode、ExceptionAddress 及流内 ThreadContext"),
        Gap(needed_for="ThreadListStream 与上下文", reason="missing_thread_context",
             required_action="提供异常线程的 Thread 记录、Stack 内存描述符与 AMD64 CONTEXT（RIP/RSP/RBP）"),
        Gap(needed_for="异常指令内存", reason="missing_instruction_bytes",
             required_action="提供覆盖 ExceptionAddress 的 MemoryList/Memory64 段字节，用于回读异常指令"),
        Gap(needed_for="栈段落另一块证物", reason="missing_separate_stack_evidence",
             required_action="提供另一块证物中的栈段原始字节、基址/长度、source_id 与采集时间/进程/线程标识"),
        Gap(needed_for="保全许可", reason="missing_custody_grant",
             required_action="提供保全/移交许可：授权来源、批准地址范围、授权人与编号、证物哈希保全记录"),
        Gap(needed_for="同源关系", reason="same_source_unverified",
             required_action="证明栈段与 minidump 属同一采集（collection_id 一致，或带保全哈希的同源 attestation 且线程/时间吻合）"),
    ]


def _empty_board_report(case_id: str, collection_id: Optional[str],
                         external: Sequence[ExternalEvidence], grant: Optional[CustodyGrant],
                         case_notes: Sequence[str], generated_at: str) -> ReadRouteReport:
    sources: List[SourceRecord] = []
    for evidence in external:
        verified = grant.verify_hash(evidence.source_id, evidence.data) if grant is not None else None
        if grant is None:
            permission = "external_awaiting_grant"
        elif grant.covers(evidence.source_id, evidence.base_address, evidence.range().end):
            permission = "grant_authorized"
        else:
            permission = "outside_granted_ranges"
        sources.append(SourceRecord(
            source_id=evidence.source_id, kind=evidence.label or "external_memory_evidence",
            scope=SCOPE_EXTERNAL,
            origin="外部证物 base=%s len=0x%x path=%s" % (
                hex_addr(evidence.base_address), len(evidence.data), evidence.path or "<bytes>"),
            collection_id=evidence.collection_id, path=evidence.path, thread_id=evidence.thread_id,
            captured_at=evidence.captured_at, sha256=evidence.digest(),
            preserved=verified is True, permission=permission,
            note="板上未加载 minidump，外部证物缺少异常锚点，不能独立建立读取路线"))
    step = RouteStep(
        order=1, stage="board_inventory", status=StepStatus.MISSING,
        title="证物板清点：没有可解析的本次采集 minidump",
        detail=("当前工作板只提供分析工具（minidump 库源码），没有本次采集的转储、栈段落证物或保全许可；"
                "按取证纪律只交付已知异常位置的登记槽位与需要补齐的范围。"),
        facts={"minidump_loaded": False, "external_evidence_count": len(external),
               "grant_present": grant is not None, "collection_id": collection_id},
        source_ids=[source.source_id for source in sources])
    call_path = CallPathAssessment(
        status=CallPathStatus.NOT_ESTABLISHED,
        reason="板上没有来自本次采集的栈段，也没有可核验的同源补强栈内容；不得输出完整调用路径。",
        policy="仅在本次采集栈段或通过同源闸门的补强片段存在时引用确切字节片段；本工具不做符号化展开。")
    return ReadRouteReport(
        schema_version=SCHEMA_VERSION, tool=TOOL_NAME, case_id=case_id, generated_at=generated_at,
        board_present=False, collection_id=collection_id, case_notes=list(case_notes),
        known_exception=None, sources=sources, steps=[step], overlaps=[],
        gaps=_canonical_completion_gaps(), call_path=call_path,
        grant=grant.summary() if grant is not None else None)


def build_read_route(mf: Any = None, *,
                     external: Optional[Sequence[ExternalEvidence]] = None,
                     grant: Optional[CustodyGrant] = None,
                     collection_id: Optional[str] = None,
                     case_id: str = "",
                     case_notes: Optional[Sequence[str]] = None,
                     instruction_bytes: int = 16,
                     stack_window: int = 256,
                     scan_bytes: int = 8192,
                     target_thread_id: Optional[int] = None,
                     exception_index: int = 0,
                     generated_at: Optional[str] = None) -> ReadRouteReport:
    """Build the source-attested read route for a parsed minidump.

    mf is a MinidumpFile (or None for the empty-board delivery). external lists
    separate evidence pieces (for example the stack segment held by another
    party); grant gates those pieces. Returns a ReadRouteReport.
    """
    generated_at = generated_at or _now()
    notes = list(case_notes or [])
    if external is None:
        external_list: List[ExternalEvidence] = []
    elif isinstance(external, ExternalEvidence):
        external_list = [external]
    else:
        external_list = list(external)
    if grant is not None and not isinstance(grant, CustodyGrant):
        grant = CustodyGrant.from_dict(grant)
    if mf is None:
        return _empty_board_report(case_id, collection_id, external_list, grant, notes, generated_at)
    return _build_from_dump(
        mf, external_list, grant, collection_id, case_id, notes,
        instruction_bytes, stack_window, scan_bytes, target_thread_id,
        exception_index, generated_at)


def _build_from_dump(mf, external_list, grant, collection_id, case_id, notes,
                     instruction_bytes, stack_window, scan_bytes, target_thread_id,
                     exception_index, generated_at) -> ReadRouteReport:
    sources: List[SourceRecord] = []
    catalog: List[_CatalogEntry] = []
    steps: List[RouteStep] = []
    gaps: List[Gap] = []
    overlap_fragments: List[ByteFragment] = []
    external_by_id: Dict[str, ExternalEvidence] = {ev.source_id: ev for ev in external_list}

    def add_step(**kwargs: Any) -> RouteStep:
        step = RouteStep(order=len(steps) + 1, **kwargs)
        steps.append(step)
        return step

    arch_value = getattr(getattr(mf, "sysinfo", None), "ProcessorArchitecture", None)
    arch_value = getattr(arch_value, "value", arch_value)
    arch = _arch_name(arch_value)
    dump_path = getattr(mf, "filename", None) or ""
    dump_digest = None
    if dump_path and os.path.isfile(dump_path):
        try:
            digest = hashlib.sha256()
            with open(dump_path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            dump_digest = digest.hexdigest()
        except OSError:
            dump_digest = None
    sources.append(SourceRecord(
        source_id="dump:minidump", kind="minidump_file", scope=SCOPE_COLLECTION,
        origin="本次采集 minidump " + (dump_path or "<in-memory buffer>"),
        collection_id=collection_id, path=dump_path or None, sha256=dump_digest,
        preserved=dump_digest is not None, permission="case_collection"))

    if getattr(mf, "memory_segments", None) is not None:
        for index, segment in enumerate(mf.memory_segments.memory_segments):
            source_id = "dump:memory-list:%d" % index
            source = SourceRecord(
                source_id=source_id, kind="memory_list_stream", scope=SCOPE_COLLECTION,
                origin="MemoryListStream[%d] VA=%s size=0x%x file_rva=0x%x" % (
                    index, hex_addr(segment.start_virtual_address), segment.size, segment.start_file_address),
                collection_id=collection_id)
            sources.append(source)
            catalog.append(_CatalogEntry(
                source, AddressRange(segment.start_virtual_address, segment.end_virtual_address),
                lambda address, size, seg=segment: seg.read(address, size, mf.file_handle),
                lambda address, seg=segment: seg.start_file_address + (address - seg.start_virtual_address)))

    if getattr(mf, "memory_segments_64", None) is not None:
        for index, segment in enumerate(mf.memory_segments_64.memory_segments):
            source_id = "dump:memory64-list:%d" % index
            source = SourceRecord(
                source_id=source_id, kind="memory64_list_stream", scope=SCOPE_COLLECTION,
                origin="Memory64ListStream[%d] VA=%s size=0x%x file_rva=0x%x" % (
                    index, hex_addr(segment.start_virtual_address), segment.size, segment.start_file_address),
                collection_id=collection_id)
            sources.append(source)
            catalog.append(_CatalogEntry(
                source, AddressRange(segment.start_virtual_address, segment.end_virtual_address),
                lambda address, size, seg=segment: seg.read(address, size, mf.file_handle),
                lambda address, seg=segment: seg.start_file_address + (address - seg.start_virtual_address)))

    thread_by_id: Dict[int, Any] = {}
    if getattr(mf, "threads", None) is not None:
        for thread in mf.threads.threads:
            thread_id = thread.ThreadId
            thread_by_id[thread_id] = thread
            stack = getattr(thread, "Stack", None)
            if stack is not None and getattr(stack, "DataSize", 0):
                source_id = "dump:thread-%s:stack-descriptor" % thread_id
                source = SourceRecord(
                    source_id=source_id, kind="thread_stack_descriptor", scope=SCOPE_COLLECTION,
                    origin="ThreadList thread %s Stack descriptor VA=%s size=0x%x file_rva=0x%x" % (
                        thread_id, hex_addr(stack.StartOfMemoryRange), stack.DataSize, stack.Rva),
                    collection_id=collection_id, thread_id=thread_id)
                sources.append(source)
                start = stack.StartOfMemoryRange
                rva = stack.Rva
                catalog.append(_CatalogEntry(
                    source, AddressRange(start, start + stack.DataSize),
                    lambda address, size, rva=rva, start=start: _read_file_slice(
                        mf.file_handle, rva + (address - start), size),
                    lambda address, rva=rva, start=start: rva + (address - start)))

    for evidence in external_list:
        verified = grant.verify_hash(evidence.source_id, evidence.data) if grant is not None else None
        if grant is None:
            permission = "external_awaiting_grant"
        elif grant.covers(evidence.source_id, evidence.base_address, evidence.range().end):
            permission = "grant_authorized"
        else:
            permission = "outside_granted_ranges"
        sources.append(SourceRecord(
            source_id=evidence.source_id, kind=evidence.label or "external_memory_evidence",
            scope=SCOPE_EXTERNAL,
            origin="独立证物 %s base=%s len=0x%x path=%s" % (
                evidence.label or evidence.source_id, hex_addr(evidence.base_address),
                len(evidence.data), evidence.path or "<bytes>"),
            collection_id=evidence.collection_id, path=evidence.path, thread_id=evidence.thread_id,
            captured_at=evidence.captured_at, sha256=evidence.digest(),
            preserved=verified is True, permission=permission,
            note="same_source_attestation=%s" % evidence.same_source_attestation))
        catalog.append(_CatalogEntry(
            sources[-1], evidence.range(),
            lambda address, size, ev=evidence: ev.data[address - ev.base_address:address - ev.base_address + size],
            lambda address, ev=evidence: address - ev.base_address))

    exception_records = mf.exception.exception_records if getattr(mf, "exception", None) is not None else []
    add_step(
        stage="board_inventory", status=StepStatus.SUPPORTED if exception_records else StepStatus.MISSING,
        title="证物板与流清点",
        detail="登记本次采集可用的流、线程、内存段与外部证物，确定读取路线的锚点。",
        facts={
            "minidump_loaded": True,
            "arch": arch,
            "exception_records": len(exception_records),
            "threads": len(thread_by_id),
            "memory_list_segments": len(mf.memory_segments.memory_segments) if getattr(mf, "memory_segments", None) else 0,
            "memory64_segments": len(mf.memory_segments_64.memory_segments) if getattr(mf, "memory_segments_64", None) else 0,
            "modules": len(mf.modules.modules) if getattr(mf, "modules", None) else 0,
            "external_evidence_count": len(external_list),
            "grant_present": grant is not None,
            "collection_id": collection_id,
        },
        source_ids=["dump:minidump"])

    if not exception_records:
        gap = Gap(needed_for="ExceptionStream", reason="exception_stream_absent_or_empty",
                  required_action="提供包含 ExceptionStream 的 minidump 以确定异常线程与异常地址")
        gaps.append(gap)
        add_step(stage="exception_stream", status=StepStatus.MISSING,
                 title="异常流定位失败", detail="ExceptionStream 缺失或不含异常记录，读取路线没有异常锚点。",
                 gaps=[gap])
        call_path = CallPathAssessment(
            status=CallPathStatus.NOT_ESTABLISHED,
            reason="无异常流即无法把栈内容绑定到异常线程；不输出调用路径。",
            policy="缺少本次采集栈段时不输出完整调用路径。")
        return ReadRouteReport(SCHEMA_VERSION, TOOL_NAME, case_id, generated_at, True, collection_id,
                               notes, None, sources, steps, [], gaps, call_path,
                               grant.summary() if grant is not None else None)

    if target_thread_id is not None:
        matching = [index for index, record in enumerate(exception_records)
                    if record.ThreadId == target_thread_id]
        if matching:
            exception_index = matching[0]
    exception_index = exception_index if 0 <= exception_index < len(exception_records) else 0
    mes = exception_records[exception_index]
    er = mes.ExceptionRecord
    stream_rva = _find_stream_rva(mf, MINIDUMP_STREAM_TYPE.ExceptionStream)
    record_offset = (stream_rva + 8 + exception_index * EXCEPTION_RECORD_STREAM_SIZE) if stream_rva is not None else None
    code_name = getattr(er.ExceptionCode, "name", None) or ("0x%x" % er.ExceptionCode_raw)
    add_step(
        stage="exception_stream", status=StepStatus.SUPPORTED,
        title="异常流定位异常记录",
        detail="ExceptionStream 第 %d 条定长记录（每条 %d 字节）给出异常线程、异常码与异常指令地址。" % (
            exception_index + 1, EXCEPTION_RECORD_STREAM_SIZE),
        facts={
            "stream_rva": stream_rva, "stream_rva_hex": hex_addr(stream_rva),
            "record_file_offset": record_offset, "record_file_offset_hex": hex_addr(record_offset),
            "record_size": EXCEPTION_RECORD_STREAM_SIZE,
            "thread_id": mes.ThreadId,
            "exception_code_raw": er.ExceptionCode_raw, "exception_code": code_name,
            "exception_address": er.ExceptionAddress, "exception_address_hex": hex_addr(er.ExceptionAddress),
            "exception_flags": er.ExceptionFlags,
            "number_parameters": er.NumberParameters,
            "exception_information": er.ExceptionInformation,
        },
        source_ids=["dump:minidump"])

    thread = thread_by_id.get(mes.ThreadId)
    thread_gaps: List[Gap] = []
    if thread is None:
        thread_gaps.append(Gap(
            needed_for="ThreadListStream thread %s" % mes.ThreadId,
            reason="exception_thread_not_in_thread_list",
            required_action="补齐包含异常线程的 ThreadListStream 与其上下文/栈描述符"))
        gaps.extend(thread_gaps)
    add_step(
        stage="exception_thread",
        status=StepStatus.SUPPORTED if thread is not None else StepStatus.MISSING,
        title="异常线程绑定",
        detail=("异常流 ThreadId=%s 在 ThreadListStream 的 %d 个关键线程中 %s。" % (
            mes.ThreadId, len(thread_by_id), "找到对应线程" if thread is not None else "未找到对应线程")),
        facts={"exception_thread_id": mes.ThreadId, "thread_list_count": len(thread_by_id),
               "matched": thread is not None,
               "teb": getattr(thread, "Teb", None) if thread is not None else None},
        source_ids=(["dump:thread-%s:stack-descriptor" % mes.ThreadId] if thread is not None else []),
        gaps=thread_gaps)

    exception_context = _snapshot_from_location(mf, mes.ThreadContext, arch, "exception_stream")
    thread_context: Optional[ContextSnapshot] = None
    if thread is not None:
        context_object = getattr(thread, "ContextObject", None)
        if context_object is not None and getattr(context_object, "Rip", None) is not None:
            thread_context = ContextSnapshot(
                arch=arch, source="thread_list",
                rip=getattr(context_object, "Rip", None), rsp=getattr(context_object, "Rsp", None),
                rbp=getattr(context_object, "Rbp", None),
                context_flags=getattr(context_object, "ContextFlags", None), parse_ok=True,
                note="ContextObject parsed by MinidumpFile from thread ThreadContext")
        else:
            thread_context = _snapshot_from_location(mf, thread.ThreadContext, arch, "thread_list")

    rip_values = [ctx.rip for ctx in (exception_context, thread_context) if ctx and ctx.rip]
    if rip_values and er.ExceptionAddress is not None:
        crosscheck = "diverge" if any(rip != er.ExceptionAddress for rip in rip_values) else "match"
    elif rip_values:
        crosscheck = "match"
    else:
        crosscheck = "unavailable"
    context_status = (StepStatus.CONFLICT if crosscheck == "diverge"
                      else StepStatus.SUPPORTED if crosscheck == "match"
                      else StepStatus.PARTIAL)
    pair_facts: Dict[str, Any] = {"crosscheck": crosscheck}
    if exception_context and thread_context:
        pair_facts["exception_ctx_rip"] = exception_context.rip
        pair_facts["thread_ctx_rip"] = thread_context.rip
        pair_facts["rip_agreement"] = exception_context.rip == thread_context.rip
        pair_facts["rsp_agreement"] = exception_context.rsp == thread_context.rsp
    add_step(stage="thread_context", status=context_status,
             title="线程上下文读取与交叉核对",
             detail="异常流自带上下文与线程流上下文分别读取 RIP/RSP/RBP，并与 ExceptionAddress 核对；不一致时保留冲突事实，不擅自择一。",
             facts=pair_facts, source_ids=["dump:minidump"])

    module_attribution = _module_at(mf, er.ExceptionAddress)
    if module_attribution is None:
        gaps.append(Gap(needed_for="module_attribution", reason="no_module_range_covers_exception_address",
                        required_action="提供 ModuleListStream/UnloadedModuleListStream 以做模块与相对偏移归属",
                        address=er.ExceptionAddress, severity="optional"))
    known = KnownExceptionLocation(
        thread_id=mes.ThreadId, record_index=exception_index, stream_rva=stream_rva,
        record_file_offset=record_offset, code_raw=er.ExceptionCode_raw, code_name=code_name,
        exception_address=er.ExceptionAddress, exception_flags=er.ExceptionFlags,
        exception_parameters=list(er.ExceptionInformation),
        context=exception_context, thread_context=thread_context,
        context_crosscheck=crosscheck, module=module_attribution)
    add_step(stage="exception_location", status=StepStatus.SUPPORTED,
             title="已知异常位置（可证锚点）",
             detail="异常指令位置由异常记录地址、上下文 RIP 与模块区间三方对照得到。",
             facts=known.to_dict(),
             source_ids=["dump:minidump"] + (["module-list"] if module_attribution else []))

    instruction_fragments, instruction_gaps = _read_window(
        catalog, er.ExceptionAddress, instruction_bytes, "exception_instruction", grant)
    gaps.extend(instruction_gaps)
    overlap_fragments.extend(instruction_fragments)
    add_step(
        stage="instruction_bytes",
        status=_read_status(instruction_bytes, instruction_fragments, instruction_gaps),
        title="异常指令字节回读（内存读取结果）",
        detail="按 ExceptionAddress 在已登记内存段中回读指令字节，逐段保留来源与摘要；跨段缺口如实列出。",
        facts={"requested_bytes": instruction_bytes,
               "read_bytes": sum(fragment.length for fragment in instruction_fragments),
               "fragment_sources": sorted({f.source_id for f in instruction_fragments})},
        source_ids=sorted({f.source_id for f in instruction_fragments}),
        fragments=instruction_fragments, gaps=instruction_gaps)

    rsp = None
    for ctx in (exception_context, thread_context):
        if ctx and ctx.rsp:
            rsp = ctx.rsp
            break
    stack_facts: Dict[str, Any] = {"rsp": rsp, "rsp_hex": hex_addr(rsp)}
    stack_descriptor_range: Optional[AddressRange] = None
    if thread is not None and getattr(thread, "Stack", None) is not None and thread.Stack.DataSize:
        stack_descriptor_range = AddressRange(thread.Stack.StartOfMemoryRange,
                                             thread.Stack.StartOfMemoryRange + thread.Stack.DataSize)
        stack_facts["stack_descriptor"] = stack_descriptor_range.to_dict()

    stack_cite_fragments: List[ByteFragment] = []
    stack_cite_gaps: List[Gap] = []
    stack_scan_fragments: List[ByteFragment] = []
    stack_scan_gaps: List[Gap] = []
    if rsp is not None:
        if stack_descriptor_range and rsp in stack_descriptor_range:
            cite_size = min(stack_window, stack_descriptor_range.end - rsp)
        else:
            cite_size = stack_window
        stack_cite_fragments, stack_cite_gaps = _read_window(
            catalog, rsp, cite_size or stack_window, "stack_window", grant)
        gaps.extend(stack_cite_gaps)
        overlap_fragments.extend(stack_cite_fragments)
        scan_end_hint = stack_descriptor_range.end if stack_descriptor_range and rsp in stack_descriptor_range else rsp + scan_bytes
        scan_size = max(0, min(scan_bytes, scan_end_hint - rsp)) or scan_bytes
        stack_scan_fragments, stack_scan_gaps = _read_window(
            catalog, rsp, scan_size, "stack_scan", grant)
        gaps.extend(stack_scan_gaps)
    else:
        gaps.append(Gap(needed_for="stack_window", reason="context_rsp_unavailable",
                        required_action="提供可解析的异常线程 CONTEXT 以确定 RSP", severity="required"))

    source_by_id = {source.source_id: source for source in sources}
    admitted_cite: List[ByteFragment] = []
    admitted_scan: List[ByteFragment] = []
    same_source_external: List[str] = []
    independent_external: List[str] = []
    gate_facts: Dict[str, Any] = {}

    def classify(fragment: ByteFragment, admitted_bucket: List[ByteFragment]) -> None:
        source = source_by_id.get(fragment.source_id)
        if source is None:
            return
        if source.scope == SCOPE_COLLECTION:
            admitted_bucket.append(fragment)
            return
        evidence = external_by_id.get(fragment.source_id)
        if evidence is None:
            return
        same_source, gate_reason = _same_source_gate(evidence, collection_id, grant)
        preservation_ok = True
        if grant is not None and grant.preservation_hashes.get(fragment.source_id):
            preservation_ok = grant.verify_hash(fragment.source_id, evidence.data) is not False
        gate_facts[fragment.source_id] = gate_reason
        if same_source and preservation_ok:
            same_source_external.append(fragment.source_id)
            fragment.role = "stack_fragment_same_source"
            admitted_bucket.append(fragment)
        else:
            if same_source and not preservation_ok:
                gate_facts[fragment.source_id] = "preservation_hash_mismatch"
            independent_external.append(fragment.source_id)

    for fragment in stack_cite_fragments:
        classify(fragment, admitted_cite)
    for fragment in stack_scan_fragments:
        classify(fragment, admitted_scan)
    stack_facts["same_source_gate"] = gate_facts

    collection_stack_bytes = sum(
        f.length for f in stack_cite_fragments
        if source_by_id.get(f.source_id) and source_by_id[f.source_id].scope == SCOPE_COLLECTION)
    stack_status = StepStatus.SUPPORTED if admitted_cite else StepStatus.MISSING
    if admitted_cite and stack_cite_gaps:
        stack_status = StepStatus.PARTIAL
    add_step(
        stage="stack_route", status=stack_status,
        title="栈区间与栈段落读取路线",
        detail="从上下文 RSP 出发读取局部栈窗口与候选扫描区；本次采集自身的栈段直接采信，另一块证物的栈段只有通过同源闸门并在保全许可内才作为同源补强片段引用。",
        facts={**stack_facts,
               "collection_stack_bytes": collection_stack_bytes,
               "same_source_external_sources": sorted(set(same_source_external)),
               "independent_external_sources": sorted(set(independent_external)),
               "cited_fragment_count": len(admitted_cite)},
        source_ids=sorted({f.source_id for f in stack_cite_fragments}),
        fragments=stack_cite_fragments, gaps=stack_cite_gaps)

    overlap_groups = _build_overlap_groups(overlap_fragments)
    conflict_groups = [group for group in overlap_groups if group.agreement == Agreement.CONFLICT]
    overlap_status = (StepStatus.CONFLICT if conflict_groups
                      else StepStatus.SUPPORTED if overlap_groups else StepStatus.NOT_APPLICABLE)
    add_step(
        stage="address_overlap", status=overlap_status,
        title="地址重叠与同址独立证物核对",
        detail="对异常指令窗口与栈窗口中被多个来源覆盖的区间逐段比较字节；即使字节一致，各来源仍保留独立 attestation，不合并证物身份。",
        facts={"overlap_groups": len(overlap_groups), "conflict_groups": len(conflict_groups)},
        source_ids=sorted({source_id for group in overlap_groups for source_id in group.source_ids}))

    if external_list:
        hash_mismatch = []
        for evidence in external_list:
            if grant is not None and grant.preservation_hashes.get(evidence.source_id):
                if grant.verify_hash(evidence.source_id, evidence.data) is False:
                    hash_mismatch.append(evidence.source_id)
                    gaps.append(Gap(needed_for="preservation_hash", reason="preservation_hash_mismatch",
                                    required_action="重新核对保全哈希与证物字节，不得直接引用该证物",
                                    severity="required"))
        denied_sources = [source.source_id for source in sources
                          if source.scope == SCOPE_EXTERNAL
                          and source.permission in ("external_awaiting_grant", "outside_granted_ranges")]
        custody_status = (StepStatus.CONFLICT if hash_mismatch
                          else StepStatus.DENIED if denied_sources
                          else StepStatus.SUPPORTED)
        custody_detail = ("外部证物均在保全许可与哈希保全记录内核验通过。" if custody_status == StepStatus.SUPPORTED
                          else "存在未获许可、超出批准范围或哈希不符的外部证物，相关字节不予采信。")
    else:
        custody_status = StepStatus.NOT_APPLICABLE
        custody_detail = "本次未接入外部证物；minidump 主采集按案件原始证据登记来源与文件摘要。"
    add_step(stage="custody_grant", status=custody_status,
             title="保全许可与来源核验", detail=custody_detail,
             facts={"grant": grant.summary() if grant is not None else None,
                    "external_sources": [source.to_dict() for source in sources if source.scope == SCOPE_EXTERNAL]},
             source_ids=[source.source_id for source in sources if source.scope == SCOPE_EXTERNAL])

    if admitted_cite:
        candidates = _scan_return_candidates(admitted_scan or admitted_cite, mf)
        call_path = CallPathAssessment(
            status=CallPathStatus.FRAGMENTS_AVAILABLE,
            reason=("已在同源范围内读到局部栈内容（本次采集栈段 %d 字节；同源补强来源 %s）；"
                    "报告只引用确切字节片段与原始候选返回地址。" % (
                collection_stack_bytes, sorted(set(same_source_external)) or "无")),
            policy="片段引用必须带 source_id 与地址；候选返回地址仅为栈内落在模块区间的原始 qword，未经展开/符号化，不构成完整调用路径。",
            cited_fragments=admitted_cite, return_address_candidates=candidates)
    else:
        reason = "本次采集未提供可读取的栈段"
        if independent_external:
            reason += "；另有外部栈证物但未通过同源闸门（%s），只能作为独立证物列示" % sorted(set(independent_external))
        reason += "；按纪律不输出调用路径。"
        call_path = CallPathAssessment(
            status=CallPathStatus.NOT_ESTABLISHED, reason=reason,
            policy="仅在本次采集栈段或通过同源闸门的补强片段存在时引用确切片段；本工具不生成完整调用路径。")

    return ReadRouteReport(
        schema_version=SCHEMA_VERSION, tool=TOOL_NAME, case_id=case_id, generated_at=generated_at,
        board_present=True, collection_id=collection_id, case_notes=notes, known_exception=known,
        sources=sources, steps=steps, overlaps=overlap_groups, gaps=gaps, call_path=call_path,
        grant=grant.summary() if grant is not None else None)


def load_route_manifest(path: str) -> Tuple[Optional[str], List[ExternalEvidence], Optional[CustodyGrant], Dict[str, Any]]:
    """Load a route manifest JSON describing artifacts and optional inline grant."""
    with open(path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    base_dir = os.path.dirname(os.path.abspath(path))
    artifacts: List[ExternalEvidence] = []
    for item in manifest.get("artifacts", []) or []:
        artifact_path = item.get("path")
        if artifact_path and not os.path.isabs(artifact_path):
            artifact_path = os.path.join(base_dir, artifact_path)
        if not artifact_path:
            raise ValueError("manifest artifact %s requires a path" % item.get("source_id"))
        with open(artifact_path, "rb") as handle:
            data = handle.read()
        artifacts.append(ExternalEvidence(
            source_id=str(item["source_id"]),
            base_address=as_int(item.get("base_address", 0)),
            data=data,
            label=item.get("label", ""),
            collection_id=item.get("collection_id"),
            thread_id=as_int(item.get("thread_id")),
            captured_at=item.get("captured_at"),
            path=artifact_path,
            same_source_attestation=bool(item.get("same_source_attestation", False)),
        ))
    grant_data = manifest.get("grant")
    grant = CustodyGrant.from_dict(grant_data) if grant_data else None
    return manifest.get("collection_id"), artifacts, grant, manifest


def _render_fragment_block(fragment: ByteFragment) -> str:
    header = "- %s @ %s 长度 %d sha256 %s" % (
        c(fragment.source_id), c(hex_addr(fragment.address)), fragment.length, c(fragment.digest))
    if fragment.file_offset is not None:
        header += " 文件偏移 " + c(hex_addr(fragment.file_offset))
    return header + NL + NL + FENCE + "text" + NL + hexdump(fragment.data, start=fragment.address) + NL + FENCE


def render_report_markdown(report: ReadRouteReport) -> str:
    lines: List[str] = []
    lines.append("# 调度服务 minidump 可证读取路线报告")
    lines.append("")
    lines.append("- 案件编号：" + c(report.case_id or "<未提供>"))
    lines.append("- 工具：" + c(report.tool + " schema " + report.schema_version))
    lines.append("- 生成时间：%s" % report.generated_at)
    lines.append("- 采集同源标识：" + c(report.collection_id or "<未提供>"))
    lines.append("- 证物板状态：%s" % ("已加载本次采集 minidump" if report.board_present else "板上没有可解析的本次采集证据"))
    for note in report.case_notes:
        lines.append("- 案件说明：%s" % note)
    lines.append("")

    status_counts: Dict[str, int] = {}
    for step in report.steps:
        status_counts[step.status] = status_counts.get(step.status, 0) + 1
    lines.append("## 1. 结论摘要")
    lines.append("")
    if report.known_exception is not None:
        known = report.known_exception
        module_text = ("%s + %s（%s）" % (known.module.name, hex_addr(known.module.relative_offset),
                                          known.module.module_source)) if known.module else "无模块区间归属（待补模块流）"
        lines.append("- 已知异常位置：线程 " + c(known.thread_id) + "，异常码 " + c(known.code_name + "（" + hex_addr(known.code_raw) + "）") +
                     "，异常指令地址 " + c(hex_addr(known.exception_address)) + "；模块归属：%s。" % module_text)
        lines.append("- 上下文交叉核对：" + c(known.context_crosscheck) + "。")
    else:
        lines.append("- 已知异常位置：**板上无本次采集 minidump，异常线程 ID / 异常码 / 异常指令地址均无证据可填，登记为待补槽位**。题面仅定性说明“有一个线程的异常指令可见”，不得据此填写数值。")
    lines.append("- 读取路线步骤状态：%s。" % ", ".join(c("%s×%d" % (status, count)) for status, count in sorted(status_counts.items())))
    lines.append("- 地址重叠组：%d（冲突 %d）。" % (
        len(report.overlaps), sum(1 for group in report.overlaps if group.agreement == Agreement.CONFLICT)))
    lines.append("- 调用路径：" + c(report.call_path.status) + "——%s" % report.call_path.reason)
    lines.append("- 缺口/待补范围：%d 项。" % len(report.gaps))
    lines.append("")

    lines.append("## 2. 已知异常位置")
    lines.append("")
    if report.known_exception is not None:
        known = report.known_exception
        rows = [
            ("异常流记录", "第 %d 条（流 RVA %s，记录文件偏移 %s，定长 %d 字节）" % (
                known.record_index + 1, hex_addr(known.stream_rva), hex_addr(known.record_file_offset),
                EXCEPTION_RECORD_STREAM_SIZE)),
            ("异常线程 ID", str(known.thread_id)),
            ("异常码", "%s（%s）" % (known.code_name, hex_addr(known.code_raw))),
            ("异常指令地址 ExceptionAddress", hex_addr(known.exception_address)),
            ("异常标志", hex_addr(known.exception_flags)),
            ("异常参数", ", ".join(hex_addr(value) for value in known.exception_parameters) or "<none>"),
        ]
        if known.context:
            rows.append(("异常流上下文", "%s RIP=%s RSP=%s RBP=%s（parse_ok=%s）" % (
                known.context.arch, hex_addr(known.context.rip), hex_addr(known.context.rsp),
                hex_addr(known.context.rbp), known.context.parse_ok)))
        if known.thread_context:
            rows.append(("线程流上下文", "%s RIP=%s RSP=%s RBP=%s（parse_ok=%s）" % (
                known.thread_context.arch, hex_addr(known.thread_context.rip), hex_addr(known.thread_context.rsp),
                hex_addr(known.thread_context.rbp), known.thread_context.parse_ok)))
        rows.append(("上下文核对", known.context_crosscheck))
        if known.module:
            rows.append(("模块归属", "%s base=%s relative=%s via %s" % (
                known.module.name, hex_addr(known.module.base), hex_addr(known.module.relative_offset),
                known.module.module_source)))
        lines.append("| 字段 | 可证值 |")
        lines.append("| --- | --- |")
        for key, value in rows:
            lines.append("| %s | %s |" % (md_cell(key), md_cell(value)))
    else:
        lines.append("无异常流可解析。取得 minidump 后，本节将按“ExceptionStream.ThreadId → ExceptionRecord.ExceptionAddress → 流内/线程上下文 RIP/RSP → 内存段回读”的顺序填列。")
    lines.append("")

    lines.append("## 3. 可证读取路线（异常流 → 线程上下文 → 内存读取）")
    lines.append("")
    for step in report.steps:
        lines.append("### 步骤 %d · %s — %s" % (step.order, step.stage, c(step.status)))
        lines.append("")
        lines.append("**%s**" % step.title)
        if step.detail:
            lines.append("")
            lines.append(step.detail)
        if step.facts:
            lines.append("")
            lines.append("| 事实 | 值 |")
            lines.append("| --- | --- |")
            for key, value in step.facts.items():
                if key in ("grant", "external_sources"):
                    rendered = json.dumps(value, ensure_ascii=False)
                elif isinstance(value, str):
                    rendered = value
                else:
                    rendered = json.dumps(value, ensure_ascii=False, default=str)
                lines.append("| %s | %s |" % (md_cell(key), md_cell(rendered[:800])))
        if step.source_ids:
            lines.append("")
            lines.append("证据来源：%s" % ", ".join(c(sid) for sid in step.source_ids))
        for fragment in step.fragments:
            lines.append("")
            lines.append(_render_fragment_block(fragment))
        for gap in step.gaps:
            lines.append("")
            lines.append("> 缺口（%s）：%s —— %s" % (gap.severity, gap.reason, gap.required_action))
        lines.append("")

    lines.append("## 4. 地址重叠与同址独立证物")
    lines.append("")
    if not report.overlaps:
        lines.append("本次路线窗口内没有发现被两个及以上来源覆盖的地址区间。")
    for group in report.overlaps:
        lines.append("- 区间 %s–%s（长度 %d）：一致性 %s；独立来源 %s（来源身份不合并）。" % (
            hex_addr(group.start), hex_addr(group.end), group.end - group.start,
            c(group.agreement), ", ".join(c(sid) for sid in group.source_ids)))
        for attestation in group.attestations:
            hex_text = attestation["hex"]
            if len(hex_text) > 128:
                hex_text = hex_text[:128] + "…"
            lines.append("  - %s sha256 %s：%s" % (
                c(attestation["source_id"]), c(attestation["sha256"]), c(hex_text)))
    lines.append("")

    lines.append("## 5. 保全许可与来源核验")
    lines.append("")
    if report.grant:
        lines.append("保全许可 %s，授权人 %s，签发时间 %s，用途 %s。" % (
            c(report.grant.get("grant_id") or "<未编号>"),
            c(report.grant.get("authorized_by") or "<未署名>"),
            c(report.grant.get("issued_at") or "<未提供>"),
            c(report.grant.get("purpose"))))
        if report.grant.get("note"):
            lines.append("")
            lines.append("备注：%s" % report.grant["note"])
    else:
        lines.append("本次未提供保全许可文件；外部证物的字节不会被读取，仅登记其来源与待授权状态。")
    lines.append("")
    lines.append("| 来源 | 类型 | 采集同源 | 权限 | 保全哈希 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for source in report.sources:
        hash_text = (source.sha256[:16] + "…") if source.sha256 else "<none>"
        lines.append("| %s | %s | %s | %s | %s |" % (
            c(source.source_id), md_cell(source.kind), c(source.collection_id or "<未声明>"),
            c(source.permission), c(hash_text)))
    lines.append("")

    lines.append("## 6. 缺口与需要补齐的范围")
    lines.append("")
    if not report.gaps:
        lines.append("路线所需范围均有证据支持，无登记缺口。")
    lines.append("")
    lines.append("| 优先级 | 用途 | 地址/大小 | 原因 | 补齐动作 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for gap in report.gaps:
        location = hex_addr(gap.address) if gap.address is not None else "-"
        if gap.size is not None:
            location += " / 0x%x" % gap.size
        lines.append("| %s | %s | %s | %s | %s |" % (
            gap.severity, md_cell(gap.needed_for), md_cell(location), md_cell(gap.reason),
            md_cell(gap.required_action)))
    lines.append("")

    lines.append("## 7. 栈片段引用与调用路径策略")
    lines.append("")
    lines.append("调用路径状态：%s。" % c(report.call_path.status))
    lines.append(report.call_path.reason)
    lines.append("")
    lines.append("策略：%s" % report.call_path.policy)
    lines.append("")
    if report.call_path.cited_fragments:
        lines.append("### 可引用的确切栈片段（同源范围内）")
        for fragment in report.call_path.cited_fragments:
            lines.append("")
            lines.append(_render_fragment_block(fragment))
        lines.append("")
        if report.call_path.return_address_candidates:
            lines.append("### 原始返回地址候选（未展开，不等于调用栈帧）")
            lines.append("")
            lines.append("| 栈槽地址 | 候选值 | 模块 | 相对偏移 | 来源 |")
            lines.append("| --- | --- | --- | --- | --- |")
            for candidate in report.call_path.return_address_candidates:
                candidate_dict = candidate.to_dict()
                lines.append("| %s | %s | %s | %s | %s |" % (
                    c(candidate_dict["slot_address_hex"]), c(candidate_dict["value_hex"]),
                    md_cell(candidate.module_name), c(candidate_dict["relative_offset_hex"]),
                    c(candidate.source_id)))
            lines.append("")
    else:
        lines.append("没有可引用的同源栈片段；**本报告不输出任何完整调用路径或帧序列**。")
        lines.append("")

    lines.append("## 8. 证据来源清单")
    lines.append("")
    lines.append("| source_id | 类型 | 归属 | collection_id | sha256 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for source in report.sources:
        hash_text = (source.sha256[:24] + "…") if source.sha256 else "-"
        lines.append("| %s | %s | %s | %s | %s |" % (
            c(source.source_id), md_cell(source.kind), source.scope,
            c(source.collection_id or "-"), c(hash_text)))
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("取证纪律：所有字节均来自登记来源的实际读取；未采集或未授权的区间记为缺口，不补零、不推测；"
                 "同址多证物分别列示；无本次采集栈段（或同源补强未成立）时不输出完整调用路径。")
    lines.append("")
    return NL.join(lines)
