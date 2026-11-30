"""Merged evidence views for independent EVTX sampling sheets.

Two audit groups may sample the same EVTX period, with the same sampling rule,
without necessarily landing on the same original record.  This module keeps the
selection responsibility and the record provenance separate from the event
content so that a report can distinguish:

* a reliable intersection: multiple groups selected the same original record;
* a potential duplicate: different groups selected different records whose
  event content is identical or very similar.

A record's identity is the SHA-256 digest of the raw EVTX record bytes.  File
names and paths are provenance only, so byte-identical copies of the same
record resolve to the same original.  A chunk must pass both its header and
data checksum before a selection can participate in a reliable intersection.
"""

import argparse
import csv
import difflib
import hashlib
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import Evtx.Evtx as evtx

VIEW_SCHEMA = "evtx-merged-evidence-view/v1"
SHEET_SCHEMA = "evtx-sampling-sheet/v1"
RESTORE_SCHEMA = "evtx-restored-evidence/v1"
SEAL_ALGORITHM = "sha256"


class EvidenceError(Exception):
    """Base error for evidence merging."""


class SheetIntegrityError(EvidenceError):
    """Raised when a sheet claims to be sealed but its seal does not verify."""


class SourceResolutionError(EvidenceError):
    """Raised when a sampling sheet names a source that cannot be resolved."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _digest_value(value: Any) -> Optional[str]:
    if isinstance(value, str):
        text = value.strip()
        if text.lower().startswith("sha256:"):
            text = text.split(":", 1)[1]
        return text.lower() or None
    if isinstance(value, Mapping):
        for key in ("digest", "sha256", "value", "hash"):
            if key in value:
                return _digest_value(value[key])
    return None


def seal_sheet(sheet: Mapping[str, Any], *, wrap: bool = True) -> Dict[str, Any]:
    """Return a sealed copy of a sampling-sheet payload.

    With ``wrap=True`` the result is ``{"payload": ..., "seal": ...}``.  With
    ``wrap=False`` the seal is stored next to the payload fields.
    """

    payload = dict(sheet)
    payload.pop("seal", None)
    digest = sha256_bytes(_canonical_json(payload).encode("utf-8"))
    seal = {"algorithm": SEAL_ALGORITHM, "digest": digest}
    if wrap:
        return {"payload": payload, "seal": seal}
    sealed = dict(payload)
    sealed["seal"] = seal
    return sealed


def seal_digest(sheet: Mapping[str, Any]) -> str:
    return sha256_bytes(_canonical_json(dict(sheet)).encode("utf-8"))


def verify_sheet_seal(document: Mapping[str, Any]) -> Tuple[bool, Optional[str]]:
    """Verify a sheet document, returning ``(valid, error_message)``.

    A document without a seal is not an error here; callers that require
    sealed sheets should treat ``sealed=False`` as a failure.  A document that
    carries a seal but does not match it is always an error.
    """

    if "payload" in document and isinstance(document.get("payload"), Mapping):
        payload = dict(document["payload"])
        seal = document.get("seal")
    else:
        payload = dict(document)
        seal = payload.pop("seal", None)

    if seal is None:
        return True, None

    expected = _digest_value(seal)
    actual = seal_digest(payload)
    if expected != actual:
        return False, "seal mismatch: expected {}, calculated {}".format(expected, actual)
    return True, None


def _sheet_payload(document: Mapping[str, Any]) -> Dict[str, Any]:
    if "payload" in document and isinstance(document.get("payload"), Mapping):
        return dict(document["payload"])
    payload = dict(document)
    payload.pop("seal", None)
    return payload


def _sheet_has_seal(document: Mapping[str, Any]) -> bool:
    if document.get("seal") is not None:
        return True
    return bool(_sheet_payload(document).get("sealed"))


def _has_explicit_seal(document: Mapping[str, Any]) -> bool:
    return document.get("seal") is not None


@dataclass
class SamplingSheet:
    path: str
    payload: Dict[str, Any]
    sealed: bool
    seal_valid: Optional[bool]
    seal_error: Optional[str] = None

    @property
    def sheet_id(self) -> str:
        return str(self.payload.get("sheet_id") or self.payload.get("id") or os.path.basename(self.path))

    @property
    def group(self) -> str:
        responsibility = self.payload.get("responsibility")
        if isinstance(responsibility, Mapping) and responsibility.get("group"):
            return str(responsibility["group"])
        for key in ("group", "team", "audit_group"):
            if self.payload.get(key) is not None:
                return str(self.payload[key])
        return "unknown"

    @property
    def rule(self) -> Any:
        for key in ("sampling_rule", "rule", "criteria"):
            if key in self.payload:
                return self.payload[key]
        return None

    def selections(self) -> List[Dict[str, Any]]:
        value = self.payload.get("selections")
        if value is None:
            value = self.payload.get("records")
        if value is None:
            value = self.payload.get("samples")
        if value is None:
            value = self.payload.get("items")
        if isinstance(value, Mapping):
            value = [value]
        if not isinstance(value, list):
            return []
        result = []
        for item in value:
            if isinstance(item, Mapping):
                result.append(dict(item))
            elif isinstance(item, int):
                result.append({"record_number": item})
        return result

    def default_source(self) -> Any:
        direct = (
            self.payload.get("source")
            or self.payload.get("evtx")
            or self.payload.get("evtx_path")
            or self.payload.get("source_path")
        )
        if direct:
            return direct
        provenance = self.payload.get("provenance")
        if isinstance(provenance, Mapping):
            return provenance.get("source") or provenance.get("evtx") or provenance.get("path")
        return None


def _load_csv_sheet(path: str) -> SamplingSheet:
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise EvidenceError("empty sampling sheet: {}".format(path))
    first = rows[0]
    group = first.get("group") or first.get("team") or "unknown"
    sheet_id = first.get("sheet_id") or os.path.splitext(os.path.basename(path))[0]
    selections = []
    for index, row in enumerate(rows, 1):
        selection = {key: value for key, value in row.items() if value not in (None, "")}
        selection.setdefault("selection_id", "{}-{:03d}".format(group, index))
        selections.append(selection)
    payload = {
        "schema": SHEET_SCHEMA,
        "sheet_id": sheet_id,
        "group": group,
        "selections": selections,
    }
    return SamplingSheet(path=os.path.abspath(path), payload=payload, sealed=False, seal_valid=None)


def load_sampling_sheet(path: str, *, verify: bool = True) -> SamplingSheet:
    """Load a JSON or CSV sampling sheet.

    JSON sheets may be sealed either as a wrapper (``payload`` + ``seal``) or
    with a top-level ``seal`` field.  CSV sheets cannot carry a seal.
    """

    absolute = os.path.abspath(path)
    if absolute.lower().endswith(".csv"):
        return _load_csv_sheet(absolute)

    with open(absolute, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, list):
        document = {"schema": SHEET_SCHEMA, "sheet_id": os.path.basename(path), "selections": document}
    if not isinstance(document, Mapping):
        raise EvidenceError("sampling sheet must be a JSON object or array: {}".format(path))

    has_seal = _sheet_has_seal(document)
    valid, error = verify_sheet_seal(document)
    if has_seal and not _has_explicit_seal(document):
        valid, error = False, "sheet claims to be sealed but has no seal value"
    if verify and not valid:
        raise SheetIntegrityError("{}: {}".format(path, error))
    payload = _sheet_payload(document)
    payload.setdefault("schema", SHEET_SCHEMA)
    return SamplingSheet(
        path=absolute,
        payload=payload,
        sealed=has_seal,
        seal_valid=(valid if has_seal else None),
        seal_error=error,
    )


def _coerce_sheet(value: Any, *, verify: bool = True) -> SamplingSheet:
    if isinstance(value, SamplingSheet):
        return value
    if isinstance(value, (str, bytes, os.PathLike)):
        return load_sampling_sheet(os.fspath(value), verify=verify)
    if isinstance(value, Mapping):
        document = dict(value)
        has_seal = _sheet_has_seal(document)
        valid, error = verify_sheet_seal(document)
        if has_seal and not _has_explicit_seal(document):
            valid, error = False, "sheet claims to be sealed but has no seal value"
        if verify and not valid:
            raise SheetIntegrityError(error or "seal mismatch")
        payload = _sheet_payload(document)
        payload.setdefault("schema", SHEET_SCHEMA)
        return SamplingSheet(
            path=str(payload.get("sheet_id") or "<memory>"),
            payload=payload,
            sealed=has_seal,
            seal_valid=(valid if has_seal else None),
            seal_error=error,
        )
    raise TypeError("unsupported sampling sheet: {!r}".format(value))


def _as_sequence(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, os.PathLike, Mapping, SamplingSheet)):
        return [value]
    return list(value)


def _as_source_sequence(value: Any) -> List[Any]:
    if isinstance(value, Mapping):
        return list(value.values())
    return _as_sequence(value)


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        try:
            return int(text, 10)
        except ValueError:
            return None


def _same_number(left: Any, right: Any) -> bool:
    left_int = _as_int(left)
    right_int = _as_int(right)
    if left_int is not None and right_int is not None:
        return left_int == right_int
    return str(left).strip().lower() == str(right).strip().lower()


def _record_number(entry: Mapping[str, Any]) -> Optional[int]:
    for key in ("record_number", "record_num", "record_id", "event_record_id", "record"):
        value = entry.get(key)
        if isinstance(value, Mapping):
            value = value.get("number") or value.get("record_number") or value.get("id")
        number = _as_int(value)
        if number is not None:
            return number
    provenance = entry.get("provenance")
    if isinstance(provenance, Mapping):
        value = provenance.get("record") or provenance.get("record_number")
        if isinstance(value, Mapping):
            value = value.get("number") or value.get("record_number") or value.get("id")
        number = _as_int(value)
        if number is not None:
            return number
    return None


def _source_request(entry: Mapping[str, Any]) -> Optional[str]:
    for key in ("source", "evtx", "evtx_path", "file", "path", "source_path"):
        value = entry.get(key)
        if isinstance(value, Mapping):
            value = value.get("path") or value.get("file") or value.get("name")
        if value:
            return str(value)
    provenance = entry.get("provenance")
    if isinstance(provenance, Mapping):
        return _source_request(provenance)
    return None


def _claimed_hash(entry: Mapping[str, Any]) -> Optional[str]:
    for key in ("record_sha256", "sha256", "digest", "record_hash"):
        value = entry.get(key)
        if value:
            return _digest_value(value)
    record = entry.get("record")
    if isinstance(record, Mapping):
        for key in ("sha256", "digest", "hash", "record_sha256"):
            if record.get(key):
                return _digest_value(record[key])
    provenance = entry.get("provenance")
    if isinstance(provenance, Mapping):
        return _claimed_hash(provenance)
    return None


def _claimed_chunk(entry: Mapping[str, Any]) -> Dict[str, Any]:
    value = entry.get("chunk") or entry.get("chunk_ref")
    if isinstance(value, Mapping) and value:
        return dict(value)
    provenance = entry.get("provenance")
    if isinstance(provenance, Mapping):
        from_provenance = _claimed_chunk(provenance)
        if from_provenance:
            return from_provenance
    result = {}
    for key in ("chunk_index", "chunk_offset", "chunk_first_record_number", "chunk_last_record_number"):
        if key in entry:
            result[key.replace("chunk_", "", 1)] = entry[key]
    for key in ("chunk_header_checksum", "chunk_data_checksum", "chunk_confirmed"):
        if key in entry:
            result[key.replace("chunk_", "", 1)] = entry[key]
    return result


def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _canonical_element(element: Any) -> str:
    name = _local_name(element.tag)
    if not name or name == "EventRecordID":
        return ""
    if name == "TimeCreated":
        return "<TimeCreated/>"
    attributes = []
    for key in sorted(element.attrib):
        attribute_name = _local_name(key)
        attribute_value = " ".join(str(element.attrib[key]).split())
        attributes.append("{}={!r}".format(attribute_name, attribute_value))
    attribute_text = "".join(" " + value for value in attributes)
    text = " ".join((element.text or "").split())
    children = "".join(_canonical_element(child) for child in list(element))
    return "<{}{}>{}{}</{}>".format(name, attribute_text, text, children, name)


def normalize_event_content(xml_text: str) -> Tuple[str, str]:
    """Return ``(content_text, event_key)`` for similarity comparisons.

    ``EventRecordID`` and the concrete ``TimeCreated`` value are deliberately
    excluded: two records that differ only in their ledger id and timestamp can
    still be the same event content written twice.  The event key (provider,
    event id, channel, computer) limits fuzzy matching to the same event class.
    """

    try:
        import xml.etree.ElementTree as ET

        root = ET.fromstring(xml_text)
        content = _canonical_element(root)
        provider = ""
        event_id = ""
        channel = ""
        computer = ""
        for element in root.iter():
            name = _local_name(element.tag)
            if name == "Provider" and not provider:
                provider = str(element.attrib.get("Name", ""))
            elif name == "EventID" and not event_id:
                event_id = " ".join((element.text or "").split())
            elif name == "Channel" and not channel:
                channel = " ".join((element.text or "").split())
            elif name == "Computer" and not computer:
                computer = " ".join((element.text or "").split())
        event_key = "|".join([provider, event_id, channel, computer])
        return content, event_key
    except Exception:
        text = re.sub(r"<EventRecordID\b[^>]*>.*?</EventRecordID>", "", xml_text, flags=re.DOTALL)
        text = re.sub(r"<TimeCreated\b[^>]*/>", "<TimeCreated/>", text)
        text = re.sub(r">\s+<", "><", text)
        text = " ".join(text.split())
        return text, ""


def _timestamp_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            pass
    return str(value)


@dataclass
class SourceRecord:
    source_path: str
    source_sha256: str
    source_size: int
    file_header_confirmed: bool
    chunk_index: int
    chunk_offset: int
    chunk_first_record_number: int
    chunk_last_record_number: int
    chunk_header_confirmed: bool
    chunk_data_confirmed: bool
    chunk_header_checksum: Optional[int]
    chunk_data_checksum: Optional[int]
    record_number: int
    record_offset: int
    record_relative_offset: int
    record_size: int
    record_hash_ok: bool
    record_sha256: str
    timestamp: Optional[str]
    raw: bytes = field(repr=False)

    @property
    def chunk_confirmed(self) -> bool:
        return bool(self.chunk_header_confirmed and self.chunk_data_confirmed)

    @property
    def confirmed(self) -> bool:
        return bool(self.file_header_confirmed and self.chunk_confirmed and self.record_hash_ok)

    @property
    def record_key(self) -> str:
        return "sha256:" + self.record_sha256

    @property
    def chunk_key(self) -> str:
        return "{}:{}:{}".format(self.chunk_offset, self.chunk_first_record_number, self.chunk_last_record_number)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": {
                "path": self.source_path,
                "sha256": self.source_sha256,
                "size": self.source_size,
                "file_header_confirmed": self.file_header_confirmed,
            },
            "chunk": {
                "index": self.chunk_index,
                "offset": self.chunk_offset,
                "first_record_number": self.chunk_first_record_number,
                "last_record_number": self.chunk_last_record_number,
                "header_confirmed": self.chunk_header_confirmed,
                "data_confirmed": self.chunk_data_confirmed,
                "confirmed": self.chunk_confirmed,
                "header_checksum": self.chunk_header_checksum,
                "data_checksum": self.chunk_data_checksum,
            },
            "record": {
                "number": self.record_number,
                "offset": self.record_offset,
                "relative_offset": self.record_relative_offset,
                "size": self.record_size,
                "sha256": self.record_sha256,
                "timestamp": self.timestamp,
                "structure_confirmed": self.record_hash_ok,
            },
            "record_key": self.record_key,
            "chunk_key": self.chunk_key,
        }


class SourceIndex:
    """A verified, queryable index of one EVTX source."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        self.sha256 = sha256_file(self.path)
        self.size = os.path.getsize(self.path)
        self.header: Dict[str, Any] = {}
        self.chunks: List[Dict[str, Any]] = []
        self.records: Dict[int, List[SourceRecord]] = {}
        self._content_cache: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        with evtx.Evtx(self.path) as log:
            file_header = log.get_file_header()
            try:
                header_confirmed = bool(file_header.verify())
            except Exception:
                header_confirmed = False
            self.header = {
                "magic": _safe_call(file_header.check_magic),
                "confirmed": header_confirmed,
                "major_version": _safe_call(file_header.major_version),
                "minor_version": _safe_call(file_header.minor_version),
                "chunk_count": _safe_call(file_header.chunk_count),
                "current_chunk_number": _safe_call(file_header.current_chunk_number),
                "next_record_number": _safe_call(file_header.next_record_number),
                "checksum": _safe_call(file_header.checksum),
                "calculated_checksum": _safe_call(file_header.calculate_checksum),
            }
            for chunk_index, chunk in enumerate(log.chunks()):
                header_confirmed_chunk = False
                data_confirmed_chunk = False
                try:
                    header_confirmed_chunk = chunk.calculate_header_checksum() == chunk.header_checksum()
                except Exception:
                    pass
                try:
                    data_confirmed_chunk = chunk.calculate_data_checksum() == chunk.data_checksum()
                except Exception:
                    pass
                chunk_info = {
                    "index": chunk_index,
                    "offset": chunk.offset(),
                    "first_record_number": _safe_call(chunk.log_first_record_number),
                    "last_record_number": _safe_call(chunk.log_last_record_number),
                    "file_first_record_number": _safe_call(chunk.file_first_record_number),
                    "file_last_record_number": _safe_call(chunk.file_last_record_number),
                    "header_confirmed": bool(header_confirmed_chunk),
                    "data_confirmed": bool(data_confirmed_chunk),
                    "confirmed": bool(header_confirmed_chunk and data_confirmed_chunk),
                    "header_checksum": _safe_call(chunk.header_checksum),
                    "data_checksum": _safe_call(chunk.data_checksum),
                    "record_count": 0,
                }
                try:
                    records = list(chunk.records())
                except Exception:
                    records = []
                chunk_info["record_count"] = len(records)
                self.chunks.append(chunk_info)
                for record in records:
                    try:
                        raw = record.data()
                        record_number = int(record.record_num())
                        size = int(record.size())
                        record_offset = int(record.offset())
                        record_hash_ok = bool(record.verify()) and int(record.magic()) == 0x00002A2A
                        timestamp = _timestamp_text(record.timestamp())
                    except Exception:
                        continue
                    source_record = SourceRecord(
                        source_path=self.path,
                        source_sha256=self.sha256,
                        source_size=self.size,
                        file_header_confirmed=header_confirmed,
                        chunk_index=chunk_index,
                        chunk_offset=chunk.offset(),
                        chunk_first_record_number=_as_int(chunk_info["first_record_number"]) or 0,
                        chunk_last_record_number=_as_int(chunk_info["last_record_number"]) or 0,
                        chunk_header_confirmed=bool(header_confirmed_chunk),
                        chunk_data_confirmed=bool(data_confirmed_chunk),
                        chunk_header_checksum=_as_int(chunk_info["header_checksum"]),
                        chunk_data_checksum=_as_int(chunk_info["data_checksum"]),
                        record_number=record_number,
                        record_offset=record_offset,
                        record_relative_offset=record_offset - chunk.offset(),
                        record_size=size,
                        record_hash_ok=record_hash_ok,
                        record_sha256=sha256_bytes(raw),
                        timestamp=timestamp,
                        raw=raw,
                    )
                    self.records.setdefault(record_number, []).append(source_record)

    def get(self, record_number: int) -> Optional[SourceRecord]:
        values = self.records.get(record_number)
        if not values:
            return None
        return values[0]

    def content(self, record: SourceRecord) -> Dict[str, Any]:
        if record.record_key in self._content_cache:
            return self._content_cache[record.record_key]
        xml_text = None
        try:
            with evtx.Evtx(self.path) as log:
                evtx_record = log.get_record(record.record_number)
                if evtx_record is not None:
                    xml_text = evtx_record.xml()
        except Exception:
            xml_text = None
        if xml_text is None:
            normalized = record.raw.hex()
            event_key = ""
        else:
            normalized, event_key = normalize_event_content(xml_text)
        result = {
            "xml": xml_text,
            "normalized": normalized,
            "content_key": sha256_bytes(normalized.encode("utf-8")),
            "event_key": event_key,
        }
        self._content_cache[record.record_key] = result
        return result

    def summary(self) -> Dict[str, Any]:
        confirmed = sum(1 for chunk in self.chunks if chunk["confirmed"])
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "header": self.header,
            "chunks": self.chunks,
            "confirmed_chunk_count": confirmed,
            "unconfirmed_chunk_count": len(self.chunks) - confirmed,
            "record_count": sum(len(values) for values in self.records.values()),
        }


class EvidenceReport(dict):
    """A normal dict report that also offers convenience query methods."""

    def to_dict(self) -> Dict[str, Any]:
        return dict(self)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self, indent=indent, sort_keys=False, ensure_ascii=False)

    def query(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return query_evidence_view(self, **kwargs)


def _safe_call(function: Any) -> Any:
    try:
        return function()
    except Exception:
        return None


@dataclass
class Selection:
    sheet: SamplingSheet
    entry: Dict[str, Any]
    index: int
    group: str
    selection_id: str
    responsibility: Dict[str, Any]
    source_requested: Optional[str]
    record_number: Optional[int]
    claimed_hash: Optional[str]
    claimed_chunk: Dict[str, Any]
    source: Optional[SourceIndex] = None
    record: Optional[SourceRecord] = None
    status: str = "unresolved"
    problems: List[str] = field(default_factory=list)

    @property
    def confirmed(self) -> bool:
        return self.status == "confirmed"

    def to_dict(self) -> Dict[str, Any]:
        value = {
            "sheet_id": self.sheet.sheet_id,
            "sheet_path": self.sheet.path,
            "sheet_sealed": self.sheet.sealed,
            "sheet_seal_valid": self.sheet.seal_valid,
            "selection_id": self.selection_id,
            "group": self.group,
            "responsibility": self.responsibility,
            "status": self.status,
            "verified": self.confirmed,
            "source_requested": self.source_requested,
            "record_number": self.record_number,
            "claimed_record_sha256": self.claimed_hash,
            "problems": list(self.problems),
        }
        if self.record is not None:
            value.update(self.record.to_dict())
            value["source"]["requested"] = self.source_requested
            value["source"]["path"] = self.record.source_path
        elif self.source is not None:
            value["source"] = {
                "requested": self.source_requested,
                "path": self.source.path,
                "sha256": self.source.sha256,
            }
        return value


def _entry_group(entry: Mapping[str, Any], sheet: SamplingSheet) -> str:
    responsibility = entry.get("responsibility")
    if isinstance(responsibility, Mapping) and responsibility.get("group"):
        return str(responsibility["group"])
    for key in ("group", "team", "audit_group"):
        if entry.get(key) is not None:
            return str(entry[key])
    return sheet.group


def _entry_responsibility(entry: Mapping[str, Any], sheet: SamplingSheet, group: str) -> Dict[str, Any]:
    value = entry.get("responsibility")
    if isinstance(value, Mapping):
        responsibility = dict(value)
    elif value:
        responsibility = {"auditor": str(value)}
    else:
        responsibility = {}
    responsibility.setdefault("group", group)
    responsibility.setdefault("sheet_id", sheet.sheet_id)
    for key in ("auditor", "analyst", "owner", "selected_by"):
        if entry.get(key) is not None and key not in responsibility:
            responsibility[key] = entry[key]
    if sheet.payload.get("auditor") is not None:
        responsibility.setdefault("auditor", sheet.payload["auditor"])
    return responsibility


def _resolve_source(
    requested: Optional[str],
    sheet: SamplingSheet,
    supplied: Sequence[str],
    evtx_dir: Optional[str],
) -> Optional[str]:
    if not requested:
        return None
    candidates: List[str] = []
    path = os.path.expanduser(str(requested))
    if os.path.isabs(path):
        candidates.append(path)
    else:
        candidates.append(os.path.join(os.path.dirname(sheet.path), path))
        if evtx_dir:
            candidates.append(os.path.join(evtx_dir, path))
        candidates.append(os.path.join(os.getcwd(), path))
    basename = os.path.basename(path)
    for candidate in supplied:
        if os.path.basename(candidate) == basename:
            candidates.append(candidate)
    if evtx_dir:
        candidates.append(os.path.join(evtx_dir, basename))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


def _check_claimed_chunk(record: SourceRecord, claimed: Mapping[str, Any]) -> List[str]:
    problems: List[str] = []
    aliases = {
        "index": record.chunk_index,
        "offset": record.chunk_offset,
        "first_record_number": record.chunk_first_record_number,
        "last_record_number": record.chunk_last_record_number,
        "header_checksum": record.chunk_header_checksum,
        "data_checksum": record.chunk_data_checksum,
    }
    for key, actual in aliases.items():
        if key not in claimed:
            continue
        if not _same_number(claimed[key], actual):
            problems.append("chunk {} mismatch: sheet={} source={}".format(key, claimed[key], actual))
    if claimed.get("confirmed") is True and not record.chunk_confirmed:
        problems.append("chunk claimed confirmed but source checksum verification failed")
    return problems


def _build_selections(
    sheets: Sequence[SamplingSheet],
    supplied_sources: Sequence[str],
    evtx_dir: Optional[str],
    source_cache: Dict[str, SourceIndex],
) -> List[Selection]:
    selections: List[Selection] = []
    for sheet in sheets:
        sheet_source = _source_request({"source": sheet.default_source()}) if sheet.default_source() else None
        for index, entry in enumerate(sheet.selections(), 1):
            group = _entry_group(entry, sheet)
            selection_id = str(
                entry.get("selection_id")
                or entry.get("sample_id")
                or entry.get("id")
                or "{}-{:03d}".format(group, index)
            )
            requested = _source_request(entry) or sheet_source
            selection = Selection(
                sheet=sheet,
                entry=entry,
                index=index,
                group=group,
                selection_id=selection_id,
                responsibility=_entry_responsibility(entry, sheet, group),
                source_requested=requested,
                record_number=_record_number(entry),
                claimed_hash=_claimed_hash(entry),
                claimed_chunk=_claimed_chunk(entry),
            )
            if selection.record_number is None:
                selection.problems.append("selection has no record number")
                selections.append(selection)
                continue
            resolved_path = _resolve_source(requested, sheet, supplied_sources, evtx_dir)
            if resolved_path is None:
                selection.problems.append("source could not be resolved: {!r}".format(requested))
                selections.append(selection)
                continue
            try:
                source = source_cache.get(resolved_path)
                if source is None:
                    source = SourceIndex(resolved_path)
                    source_cache[resolved_path] = source
            except Exception as error:
                selection.problems.append("source could not be indexed: {}".format(error))
                selections.append(selection)
                continue
            selection.source = source
            record = source.get(selection.record_number)
            if record is None:
                selection.problems.append("record {} not found in source".format(selection.record_number))
                selections.append(selection)
                continue
            selection.record = record
            if len(source.records.get(selection.record_number, [])) > 1:
                selection.problems.append("record number appears more than once in source; first occurrence used")
            if selection.claimed_hash and selection.claimed_hash != record.record_sha256:
                selection.problems.append(
                    "record sha256 mismatch: sheet={} source={}".format(selection.claimed_hash, record.record_sha256)
                )
            selection.problems.extend(_check_claimed_chunk(record, selection.claimed_chunk))
            if not record.file_header_confirmed:
                selection.problems.append("EVTX file header checksum verification failed")
            if not record.chunk_confirmed:
                selection.problems.append("chunk checksum verification failed")
            if not record.record_hash_ok:
                selection.problems.append("record structure verification failed")
            if (
                not record.file_header_confirmed
                or not record.chunk_confirmed
                or not record.record_hash_ok
                or any("mismatch" in problem for problem in selection.problems)
            ):
                selection.status = "unconfirmed"
            else:
                selection.status = "confirmed"
            selections.append(selection)
    return selections


def _record_summary(record: SourceRecord) -> Dict[str, Any]:
    value = record.to_dict()
    return {
        "record_key": value["record_key"],
        "source": value["source"],
        "chunk": value["chunk"],
        "number": value["record"]["number"],
        "offset": value["record"]["offset"],
        "relative_offset": value["record"]["relative_offset"],
        "size": value["record"]["size"],
        "sha256": value["record"]["sha256"],
        "timestamp": value["record"]["timestamp"],
        "structure_confirmed": value["record"]["structure_confirmed"],
        "chunk_key": value["chunk_key"],
    }


def _unique_provenances(records: Sequence[SourceRecord]) -> List[Dict[str, Any]]:
    seen = set()
    result = []
    for record in records:
        key = (record.source_path, record.chunk_offset, record.record_offset, record.record_sha256)
        if key in seen:
            continue
        seen.add(key)
        result.append(record.to_dict())
    return result


def _selection_refs(selections: Sequence[Selection]) -> List[Dict[str, Any]]:
    return [selection.to_dict() for selection in selections]


def _identity_entry(
    prefix: str,
    classification: str,
    relationship: str,
    record: SourceRecord,
    selections: Sequence[Selection],
) -> Dict[str, Any]:
    groups = sorted({selection.group for selection in selections})
    confirmed_count = sum(1 for selection in selections if selection.confirmed)
    return {
        "id": prefix,
        "classification": classification,
        "relationship": relationship,
        "same_original_record": True,
        "reliable": classification == "reliable_intersection",
        "record_key": record.record_key,
        "record": _record_summary(record),
        "groups": groups,
        "group_count": len(groups),
        "selection_count": len(selections),
        "confirmed_selection_count": confirmed_count,
        "provenances": _unique_provenances(
            [selection.record for selection in selections if selection.record is not None]
        ),
        "selections": _selection_refs(selections),
        "warnings": sorted({problem for selection in selections for problem in selection.problems}),
    }


def _section_sort_key(entry: Mapping[str, Any]) -> Tuple[int, int, str]:
    record = entry.get("record") or {}
    number = _as_int(record.get("number") if isinstance(record, Mapping) else None)
    return (_as_int(entry.get("group_count")) or 0, number if number is not None else 0, str(entry.get("id")))


def _build_identity_sections(
    selections: Sequence[Selection],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    resolved = [selection for selection in selections if selection.record is not None]
    by_identity: Dict[str, List[Selection]] = {}
    for selection in resolved:
        by_identity.setdefault(selection.record.record_key, []).append(selection)

    reliable: List[Dict[str, Any]] = []
    unconfirmed: List[Dict[str, Any]] = []
    within_group: List[Dict[str, Any]] = []
    unique: List[Dict[str, Any]] = []
    for identity, values in sorted(by_identity.items(), key=lambda item: min(s.record.record_number for s in item[1])):
        record = values[0].record
        groups = sorted({selection.group for selection in values})
        all_confirmed = all(selection.confirmed for selection in values)
        if len(values) >= 2 and len(groups) >= 2:
            classification = "reliable_intersection" if all_confirmed else "unconfirmed_intersection"
            relationship = "same_record_multi_group"
            entry = _identity_entry(
                "I-{:04d}".format(len(reliable) + len(unconfirmed) + 1),
                classification,
                relationship,
                record,
                values,
            )
            (reliable if all_confirmed else unconfirmed).append(entry)
        elif len(values) >= 2:
            entry = _identity_entry(
                "W-{:04d}".format(len(within_group) + 1),
                "within_group_repeat",
                "multiple_selections_same_record_same_group",
                record,
                values,
            )
            entry["reliable"] = False
            within_group.append(entry)
        else:
            entry = _identity_entry(
                "U-{:04d}".format(len(unique) + 1),
                "unique_selection",
                "single_group_single_record",
                record,
                values,
            )
            entry["reliable"] = False
            unique.append(entry)

    for section in (reliable, unconfirmed, within_group, unique):
        section.sort(key=_section_sort_key)
    return reliable, unconfirmed, within_group, unique


class _UnionFind:
    def __init__(self, values: Iterable[str]):
        self.parent = {value: value for value in values}

    def find(self, value: str) -> str:
        while self.parent[value] != value:
            self.parent[value] = self.parent[self.parent[value]]
            value = self.parent[value]
        return value

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


def _build_potential_duplicates(
    selections: Sequence[Selection],
    source_cache: Mapping[str, SourceIndex],
    similarity_threshold: float,
) -> List[Dict[str, Any]]:
    resolved = [selection for selection in selections if selection.record is not None]
    by_identity: Dict[str, List[Selection]] = {}
    for selection in resolved:
        by_identity.setdefault(selection.record.record_key, []).append(selection)
    if len(by_identity) < 2:
        return []

    content: Dict[str, Dict[str, Any]] = {}
    for identity, values in by_identity.items():
        record = values[0].record
        source = source_cache.get(record.source_path)
        if source is None:
            continue
        content[identity] = source.content(record)

    buckets: Dict[str, List[str]] = {}
    for identity, value in content.items():
        buckets.setdefault(str(value.get("event_key") or ""), []).append(identity)

    union = _UnionFind(list(by_identity))
    pair_details: Dict[Tuple[str, str], float] = {}
    for bucket in buckets.values():
        for left_index, left in enumerate(bucket):
            for right in bucket[left_index + 1 :]:
                left_groups = {selection.group for selection in by_identity[left]}
                right_groups = {selection.group for selection in by_identity[right]}
                if not (left_groups | right_groups) - (left_groups & right_groups):
                    continue
                if len(left_groups | right_groups) < 2:
                    continue
                left_content = content[left]
                right_content = content[right]
                if left_content["content_key"] == right_content["content_key"]:
                    ratio = 1.0
                else:
                    ratio = difflib.SequenceMatcher(
                        None,
                        left_content["normalized"],
                        right_content["normalized"],
                        autojunk=False,
                    ).ratio()
                if ratio >= similarity_threshold:
                    union.union(left, right)
                    pair_details[tuple(sorted((left, right)))] = ratio

    clusters: Dict[str, List[str]] = {}
    for identity in by_identity:
        clusters.setdefault(union.find(identity), []).append(identity)

    duplicates: List[Dict[str, Any]] = []
    for identities in clusters.values():
        if len(identities) < 2:
            continue
        groups = sorted({selection.group for identity in identities for selection in by_identity[identity]})
        if len(groups) < 2:
            continue
        ratios = [ratio for (left, right), ratio in pair_details.items() if left in identities and right in identities]
        if not ratios:
            continue
        instances = []
        for identity in sorted(identities, key=lambda value: by_identity[value][0].record.record_number):
            values = by_identity[identity]
            record = values[0].record
            instances.append(
                {
                    "record_key": identity,
                    "record": _record_summary(record),
                    "groups": sorted({selection.group for selection in values}),
                    "selection_count": len(values),
                    "provenances": _unique_provenances(
                        [selection.record for selection in values if selection.record is not None]
                    ),
                    "selections": _selection_refs(values),
                }
            )
        all_content_identical = (
            len({content[identity]["content_key"] for identity in identities if identity in content}) == 1
        )
        duplicates.append(
            {
                "id": "D-{:04d}".format(len(duplicates) + 1),
                "classification": "potential_duplicate",
                "relationship": "similar_distinct_records",
                "same_original_record": False,
                "reliable": False,
                "reason": (
                    "distinct records have identical normalized event content"
                    if all_content_identical
                    else "distinct records have highly similar event content"
                ),
                "groups": groups,
                "group_count": len(groups),
                "record_count": len(identities),
                "similarity_threshold": similarity_threshold,
                "similarity": {
                    "min": round(min(ratios), 6),
                    "max": round(max(ratios), 6),
                    "mean": round(sum(ratios) / len(ratios), 6),
                },
                "record_keys": sorted(identities),
                "instances": instances,
                "records": instances,
                "selections": [selection for instance in instances for selection in instance["selections"]],
                "warnings": sorted(
                    {
                        problem
                        for identity in identities
                        for selection in by_identity[identity]
                        for problem in selection.problems
                    }
                ),
            }
        )
    duplicates.sort(key=lambda entry: (entry["record_count"], entry["id"]))
    return duplicates


def _rule_summary(sheets: Sequence[SamplingSheet]) -> Dict[str, Any]:
    rule_hashes = []
    rules = []
    for sheet in sheets:
        rule = sheet.rule
        rules.append({"sheet_id": sheet.sheet_id, "group": sheet.group, "rule": rule})
        if rule is not None:
            rule_hashes.append(sha256_bytes(_canonical_json(rule).encode("utf-8")))
    consistent = None
    if rule_hashes:
        consistent = len(set(rule_hashes)) == 1 and len(rule_hashes) == len(sheets)
    return {
        "consistent": consistent,
        "sheets": rules,
        "rule_hashes": rule_hashes,
    }


def _collect_record_refs_by_key(report: Mapping[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    result: Dict[str, List[Dict[str, Any]]] = {}
    for section in ("reliable_intersection", "unconfirmed_intersection", "within_group_repeats", "unique_selections"):
        for entry in report.get(section, []):
            result.setdefault(entry["record_key"], []).extend(entry.get("selections", []))
    for entry in report.get("potential_duplicates", []):
        for instance in entry.get("instances", []):
            result.setdefault(instance["record_key"], []).extend(instance.get("selections", []))
    return result


def build_merged_evidence_view(
    sheets: Sequence[Any],
    *,
    source_paths: Optional[Sequence[str]] = None,
    evtx_paths: Optional[Sequence[str]] = None,
    evtx_dir: Optional[str] = None,
    similarity_threshold: float = 0.98,
    require_sealed: bool = False,
    allow_missing_sources: bool = True,
    generated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a queryable merged evidence view from sampling sheets.

    ``sheets`` may contain paths, ``SamplingSheet`` objects, or sheet mappings.
    A record can enter ``reliable_intersection`` only when at least two groups
    reference the same raw-record digest and every contributing chunk/record is
    verified.  Different record digests with identical or highly similar event
    content are reported under ``potential_duplicates`` instead.
    """

    loaded = [_coerce_sheet(value) for value in _as_sequence(sheets)]
    if require_sealed:
        for sheet in loaded:
            if not sheet.sealed or sheet.seal_valid is not True:
                raise SheetIntegrityError("sheet is not sealed or seal did not verify: {}".format(sheet.path))

    supplied = [os.path.abspath(path) for path in _as_source_sequence(source_paths) + _as_source_sequence(evtx_paths)]
    source_cache: Dict[str, SourceIndex] = {}
    selections = _build_selections(loaded, supplied, evtx_dir, source_cache)

    if not allow_missing_sources:
        missing = [selection for selection in selections if selection.record is None]
        if missing:
            raise SourceResolutionError("{} selection(s) could not be resolved to a source record".format(len(missing)))

    reliable, unconfirmed, within_group, unique = _build_identity_sections(selections)
    duplicates = _build_potential_duplicates(selections, source_cache, similarity_threshold)
    duplicate_keys = {key for entry in duplicates for key in entry["record_keys"]}
    unique = [entry for entry in unique if entry["record_key"] not in duplicate_keys]
    for index, entry in enumerate(unique, 1):
        entry["id"] = "U-{:04d}".format(index)
    unresolved = [selection.to_dict() for selection in selections if selection.record is None]
    rule_summary = _rule_summary(loaded)

    warnings: List[str] = []
    if rule_summary["consistent"] is False:
        warnings.append("sampling rules differ between sheets")
    if unresolved:
        warnings.append("{} selection(s) could not be resolved".format(len(unresolved)))
    if unconfirmed:
        warnings.append("{} identity group(s) could not be confirmed by chunk checksums".format(len(unconfirmed)))
    for sheet in loaded:
        if sheet.sealed and sheet.seal_valid is False:
            warnings.append("sheet seal invalid: {}".format(sheet.sheet_id))
        if not sheet.sealed:
            warnings.append("sheet is not sealed: {}".format(sheet.sheet_id))

    source_summaries = {path: source.summary() for path, source in sorted(source_cache.items())}
    confirmed_chunks = sum(summary["confirmed_chunk_count"] for summary in source_summaries.values())
    unconfirmed_chunks = sum(summary["unconfirmed_chunk_count"] for summary in source_summaries.values())

    report = {
        "schema": VIEW_SCHEMA,
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "similarity_threshold": similarity_threshold,
        "sheets": [
            {
                "path": sheet.path,
                "sheet_id": sheet.sheet_id,
                "group": sheet.group,
                "schema": sheet.payload.get("schema"),
                "sealed": sheet.sealed,
                "seal_valid": sheet.seal_valid,
                "seal_error": sheet.seal_error,
                "selection_count": len(sheet.selections()),
                "rule": sheet.rule,
            }
            for sheet in loaded
        ],
        "sampling_rule": rule_summary,
        "sources": source_summaries,
        "confirmed_chunks": confirmed_chunks,
        "unconfirmed_chunks": unconfirmed_chunks,
        "reliable_intersection": reliable,
        "unconfirmed_intersection": unconfirmed,
        "potential_duplicates": duplicates,
        "within_group_repeats": within_group,
        "unique_selections": unique,
        "unresolved_selections": unresolved,
        "counts": {
            "sheets": len(loaded),
            "selections": len(selections),
            "resolved_selections": len(selections) - len(unresolved),
            "unresolved_selections": len(unresolved),
            "confirmed_chunks": confirmed_chunks,
            "unconfirmed_chunks": unconfirmed_chunks,
            "reliable_intersection_groups": len(reliable),
            "reliable_intersection_records": len({entry["record_key"] for entry in reliable}),
            "reliable_intersection_selections": sum(entry["selection_count"] for entry in reliable),
            "unconfirmed_intersection_groups": len(unconfirmed),
            "unconfirmed_intersection_records": len({entry["record_key"] for entry in unconfirmed}),
            "potential_duplicate_groups": len(duplicates),
            "potential_duplicate_records": sum(entry["record_count"] for entry in duplicates),
            "potential_duplicate_selections": sum(
                instance["selection_count"] for entry in duplicates for instance in entry["instances"]
            ),
            "within_group_repeat_groups": len(within_group),
            "within_group_repeat_selections": sum(entry["selection_count"] for entry in within_group),
            "unique_records": len(unique),
            "unique_selections": sum(entry["selection_count"] for entry in unique),
        },
        "warnings": warnings,
    }
    return EvidenceReport(report)


merge_evidence = build_merged_evidence_view
merge_sampling_sheets = build_merged_evidence_view
merge_evidence_views = build_merged_evidence_view
build_evidence_view = build_merged_evidence_view
load_sheet = load_sampling_sheet
seal = seal_sheet


class MergedEvidenceView:
    """Thin query wrapper around a merged-evidence report."""

    def __init__(self, report: Mapping[str, Any]):
        self.report = dict(report)

    @classmethod
    def from_sheets(cls, sheets: Sequence[Any], **kwargs: Any) -> "MergedEvidenceView":
        return cls(build_merged_evidence_view(sheets, **kwargs))

    def to_dict(self) -> Dict[str, Any]:
        return self.report

    def __getitem__(self, key: str) -> Any:
        return self.report[key]

    def __iter__(self):
        return iter(self.report)

    def __len__(self) -> int:
        return len(self.report)

    def get(self, key: str, default: Any = None) -> Any:
        return self.report.get(key, default)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.report, indent=indent, sort_keys=False, ensure_ascii=False)

    def query(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return query_evidence_view(self.report, **kwargs)


EvidenceView = MergedEvidenceView
EvidenceMerger = MergedEvidenceView
MergedEvidence = MergedEvidenceView


_SECTION_ALIASES = {
    "reliable": "reliable_intersection",
    "intersection": "reliable_intersection",
    "same_record": "reliable_intersection",
    "unconfirmed": "unconfirmed_intersection",
    "duplicate": "potential_duplicates",
    "duplicates": "potential_duplicates",
    "potential": "potential_duplicates",
    "similar": "potential_duplicates",
    "within_group": "within_group_repeats",
    "repeat": "within_group_repeats",
    "unique": "unique_selections",
    "unresolved": "unresolved_selections",
}


def query_evidence_view(
    report: Mapping[str, Any],
    *,
    classification: Optional[Any] = None,
    section: Optional[Any] = None,
    group: Optional[str] = None,
    record_number: Optional[int] = None,
    source: Optional[str] = None,
    contains: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter sections of a merged evidence report.

    ``classification`` accepts a section name or an alias such as ``reliable``,
    ``potential``, ``unique``, or ``unresolved``.  A list of values is allowed.
    """

    if classification is None:
        classification = section
    if classification is None:
        sections = [
            "reliable_intersection",
            "unconfirmed_intersection",
            "potential_duplicates",
            "within_group_repeats",
            "unique_selections",
            "unresolved_selections",
        ]
    else:
        values = classification if isinstance(classification, (list, tuple, set)) else [classification]
        sections = []
        for value in values:
            name = str(value).strip().lower().replace("-", "_")
            section = _SECTION_ALIASES.get(name, name)
            if section not in sections:
                sections.append(section)

    results: List[Dict[str, Any]] = []
    wanted_record = _as_int(record_number)
    for section in sections:
        for entry in report.get(section, []):
            candidate = dict(entry)
            candidate["section"] = section
            matches = True
            if group is not None:
                entry_groups = set(candidate.get("groups") or [])
                if candidate.get("group"):
                    entry_groups.add(candidate["group"])
                for selection in candidate.get("selections", []):
                    if selection.get("group"):
                        entry_groups.add(selection["group"])
                matches = group in entry_groups
            if matches and wanted_record is not None:
                numbers = []
                for key in ("record", "records"):
                    value = candidate.get(key)
                    if isinstance(value, Mapping):
                        numbers.append(_as_int(value.get("number")))
                for selection in candidate.get("selections", []):
                    numbers.append(_as_int(selection.get("record_number")))
                for instance in candidate.get("instances", []):
                    numbers.append(_as_int(instance.get("record", {}).get("number")))
                matches = wanted_record in [number for number in numbers if number is not None]
            if matches and source is not None:
                matches = source in _canonical_json(candidate)
            if matches and contains is not None:
                matches = contains.lower() in _canonical_json(candidate).lower()
            if matches:
                results.append(candidate)
    return results


def restore_evidence(
    report: Mapping[str, Any],
    out_dir: str,
    *,
    source_indexes: Optional[Mapping[str, SourceIndex]] = None,
    include_xml: bool = True,
    generated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Restore each unique selected record and preserve every source reference.

    A record selected by both groups is written once, but its manifest item
    contains the selections from both groups.  Distinct similar records are
    written separately.
    """

    os.makedirs(out_dir, exist_ok=True)
    indexes: Dict[str, SourceIndex] = dict(source_indexes or {})
    for path in report.get("sources", {}):
        if path not in indexes and os.path.isfile(path):
            try:
                indexes[path] = SourceIndex(path)
            except Exception:
                continue

    records: Dict[str, SourceRecord] = {}
    for section in ("reliable_intersection", "unconfirmed_intersection", "within_group_repeats", "unique_selections"):
        for entry in report.get(section, []):
            record_ref = entry.get("record") or {}
            source_path = (record_ref.get("source") or {}).get("path")
            record_number = record_ref.get("number")
            source = indexes.get(source_path) if source_path else None
            if source is None or record_number is None:
                continue
            record = source.get(int(record_number))
            if record is not None and record.record_key == entry.get("record_key"):
                records[record.record_key] = record
    for entry in report.get("potential_duplicates", []):
        for instance in entry.get("instances", []):
            record_ref = instance.get("record") or {}
            source_path = (record_ref.get("source") or {}).get("path")
            record_number = record_ref.get("number")
            source = indexes.get(source_path) if source_path else None
            if source is None or record_number is None:
                continue
            record = source.get(int(record_number))
            if record is not None and record.record_key == instance.get("record_key"):
                records[record.record_key] = record

    refs = _collect_record_refs_by_key(report)
    items = []
    for record_key, record in sorted(records.items(), key=lambda item: (item[1].record_number, item[1].record_sha256)):
        filename = "record-{:08d}-{}.evtxrec".format(record.record_number, record.record_sha256[:16])
        path = os.path.join(out_dir, filename)
        with open(path, "wb") as handle:
            handle.write(record.raw)
        item = {
            "record_key": record_key,
            "record": _record_summary(record),
            "path": path,
            "size": len(record.raw),
            "selections": refs.get(record_key, []),
        }
        if include_xml:
            source = indexes.get(record.source_path)
            content = source.content(record) if source is not None else None
            if content and content.get("xml"):
                xml_path = os.path.join(out_dir, filename + ".xml")
                with open(xml_path, "w", encoding="utf-8") as handle:
                    handle.write(content["xml"])
                item["xml_path"] = xml_path
        items.append(item)

    manifest = {
        "schema": RESTORE_SCHEMA,
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "out_dir": os.path.abspath(out_dir),
        "items": items,
        "counts": {
            "restored_records": len(items),
            "selection_references": sum(len(item["selections"]) for item in items),
        },
    }
    manifest_path = os.path.join(out_dir, "restore-manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    manifest["manifest_path"] = manifest_path
    return manifest


restore_records = restore_evidence


def write_sqlite_view(report: Mapping[str, Any], path: str) -> str:
    """Write a small SQLite query surface for a merged evidence report."""

    if os.path.exists(path):
        os.unlink(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE selections (section TEXT, entry_id TEXT, record_key TEXT, group_name TEXT, "
            "sheet_id TEXT, selection_id TEXT, source TEXT, record_number INTEGER, record_sha256 TEXT, "
            "chunk_confirmed INTEGER, status TEXT, refs_json TEXT)"
        )
        rows = []
        for section in (
            "reliable_intersection",
            "unconfirmed_intersection",
            "potential_duplicates",
            "within_group_repeats",
            "unique_selections",
        ):
            for entry in report.get(section, []):
                for selection in entry.get("selections", []):
                    record = selection.get("record") or {}
                    chunk = selection.get("chunk") or {}
                    rows.append(
                        (
                            section,
                            entry.get("id"),
                            entry.get("record_key") or selection.get("record_key"),
                            selection.get("group"),
                            selection.get("sheet_id"),
                            selection.get("selection_id"),
                            (selection.get("source") or {}).get("path"),
                            _as_int(record.get("number")),
                            record.get("sha256"),
                            1 if chunk.get("confirmed") else 0,
                            selection.get("status"),
                            json.dumps(selection, sort_keys=True, ensure_ascii=False),
                        )
                    )
        connection.executemany("INSERT INTO selections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        connection.execute(
            "CREATE VIEW merged_evidence AS SELECT section, entry_id, record_key, group_name, record_number, "
            "record_sha256, chunk_confirmed, status FROM selections"
        )
        connection.commit()
    finally:
        connection.close()
    return os.path.abspath(path)


def format_text_report(report: Mapping[str, Any]) -> str:
    counts = report.get("counts", {})
    lines = ["EVTX MERGED EVIDENCE VIEW", "=========================="]
    lines.append("sheets: {}".format(counts.get("sheets", 0)))
    for sheet in report.get("sheets", []):
        seal = (
            "sealed/valid"
            if sheet.get("sealed") and sheet.get("seal_valid")
            else ("sealed/INVALID" if sheet.get("sealed") else "unsealed")
        )
        lines.append(
            "  {} group={} {} selections={}".format(
                sheet.get("sheet_id"), sheet.get("group"), seal, sheet.get("selection_count")
            )
        )
    rule = report.get("sampling_rule", {})
    lines.append("sampling rule consistent: {}".format(rule.get("consistent")))
    lines.append(
        "chunks: {} confirmed, {} unconfirmed".format(
            report.get("confirmed_chunks", 0), report.get("unconfirmed_chunks", 0)
        )
    )
    lines.append("")
    lines.append(
        "RELIABLE INTERSECTION - multiple groups sampled the SAME original record: {}".format(
            counts.get("reliable_intersection_groups", 0)
        )
    )
    for entry in report.get("reliable_intersection", []):
        record = entry["record"]
        lines.append(
            "  [{}] record {} sha256={} groups={} selections={}".format(
                entry["id"],
                record["number"],
                record["sha256"][:20],
                ",".join(entry["groups"]),
                entry["selection_count"],
            )
        )
        for selection in entry.get("selections", []):
            lines.append(
                "      {} {}: {} ({})".format(
                    selection.get("group"),
                    selection.get("selection_id"),
                    selection.get("source_requested"),
                    selection.get("status"),
                )
            )
    if not report.get("reliable_intersection"):
        lines.append("  none")
    lines.append("")
    lines.append(
        "POTENTIAL DUPLICATES - groups sampled SIMILAR but DISTINCT records: {}".format(
            counts.get("potential_duplicate_groups", 0)
        )
    )
    for entry in report.get("potential_duplicates", []):
        lines.append(
            "  [{}] {} records, groups={}, similarity={}".format(
                entry["id"], entry["record_count"], ",".join(entry["groups"]), entry["similarity"]["mean"]
            )
        )
        for instance in entry.get("instances", []):
            record = instance["record"]
            lines.append(
                "      record {} sha256={} selected by {}".format(
                    record["number"], record["sha256"][:20], ",".join(instance["groups"])
                )
            )
        lines.append("      -> distinct record identities; NOT a reliable intersection")
    if not report.get("potential_duplicates"):
        lines.append("  none")
    lines.append("")
    if report.get("unconfirmed_intersection"):
        lines.append(
            "UNCONFIRMED INTERSECTION - same record claim, checksum evidence incomplete: {}".format(
                len(report["unconfirmed_intersection"])
            )
        )
        for entry in report["unconfirmed_intersection"]:
            record = entry["record"]
            lines.append("  [{}] record {} groups={}".format(entry["id"], record["number"], ",".join(entry["groups"])))
        lines.append("")
    if report.get("within_group_repeats"):
        lines.append("WITHIN-GROUP REPEATS: {}".format(len(report["within_group_repeats"])))
        for entry in report["within_group_repeats"]:
            record = entry["record"]
            lines.append(
                "  [{}] record {} group={} selections={}".format(
                    entry["id"], record["number"], entry["groups"][0], entry["selection_count"]
                )
            )
        lines.append("")
    if report.get("unique_selections"):
        lines.append("UNIQUE SELECTIONS: {}".format(len(report["unique_selections"])))
        for entry in report["unique_selections"]:
            record = entry["record"]
            lines.append("  [{}] record {} group={}".format(entry["id"], record["number"], entry["groups"][0]))
        lines.append("")
    if report.get("unresolved_selections"):
        lines.append("UNRESOLVED SELECTIONS: {}".format(len(report["unresolved_selections"])))
        for selection in report["unresolved_selections"]:
            lines.append(
                "  {} {} record={} problems={}".format(
                    selection.get("group"),
                    selection.get("selection_id"),
                    selection.get("record_number"),
                    "; ".join(selection.get("problems", [])),
                )
            )
        lines.append("")
    if report.get("warnings"):
        lines.append("WARNINGS:")
        for warning in report["warnings"]:
            lines.append("  - {}".format(warning))
    return "\n".join(lines).rstrip() + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Merge independent EVTX sampling sheets into a provenance-aware evidence view."
    )
    parser.add_argument("sheets", nargs="*", help="Sampling sheet JSON or CSV files")
    parser.add_argument("--sheet", action="append", default=[], dest="extra_sheets", help="Additional sampling sheet")
    parser.add_argument(
        "--source", "--evtx", action="append", default=[], dest="source", help="EVTX source path or basename match"
    )
    parser.add_argument("--evtx-dir", help="Directory searched for relative EVTX source names")
    parser.add_argument(
        "--similarity-threshold", type=float, default=0.98, help="Minimum normalized content similarity"
    )
    parser.add_argument("--require-sealed", action="store_true", help="Fail unless every sheet has a valid seal")
    parser.add_argument("--strict-resolution", action="store_true", help="Fail if any selection cannot be resolved")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Report format")
    parser.add_argument("--json", action="store_true", help="Alias for --format json")
    parser.add_argument("--json-out", "--output", dest="json_out", help="Write the JSON report to this path")
    parser.add_argument("--restore-dir", help="Restore unique records and their reference manifest here")
    parser.add_argument("--no-xml", action="store_true", help="Do not write XML copies when restoring")
    parser.add_argument("--sqlite", help="Write a SQLite query surface to this path")
    parser.add_argument(
        "--classification", action="append", help="Filter report sections (reliable, potential, unique, ...)"
    )
    parser.add_argument("--group", help="Filter by audit group")
    parser.add_argument("--record-number", type=int, help="Filter by EVTX record number")
    parser.add_argument("--source-filter", help="Filter by source path substring")
    parser.add_argument("--contains", help="Filter by text contained in the entry")
    args = parser.parse_args(argv)
    if args.json:
        args.format = "json"

    sheet_paths = list(args.sheets) + list(args.extra_sheets)
    if not sheet_paths:
        parser.error("at least one sampling sheet is required")
    if not 0.0 <= args.similarity_threshold <= 1.0:
        parser.error("--similarity-threshold must be between 0 and 1")
    try:
        report = build_merged_evidence_view(
            sheet_paths,
            source_paths=args.source,
            evtx_dir=args.evtx_dir,
            similarity_threshold=args.similarity_threshold,
            require_sealed=args.require_sealed,
            allow_missing_sources=not args.strict_resolution,
        )
    except EvidenceError as error:
        parser.error(str(error))

    if any((args.classification, args.group, args.record_number is not None, args.source_filter, args.contains)):
        matches = query_evidence_view(
            report,
            classification=args.classification,
            group=args.group,
            record_number=args.record_number,
            source=args.source_filter,
            contains=args.contains,
        )
    else:
        matches = None

    manifest = None
    if args.restore_dir:
        manifest = restore_evidence(report, args.restore_dir, include_xml=not args.no_xml)
        report["restore"] = manifest
    if args.sqlite:
        report["sqlite_path"] = write_sqlite_view(report, args.sqlite)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")

    if matches is not None:
        payload: Any = matches
    else:
        payload = report
    if args.format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif matches is not None:
        print(json.dumps(matches, indent=2, ensure_ascii=False))
    else:
        print(format_text_report(report), end="")
        if manifest is not None:
            print(
                "restored records: {} (manifest: {})".format(
                    manifest["counts"]["restored_records"], manifest["manifest_path"]
                )
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
