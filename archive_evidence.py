"""Streaming, byte-accurate evidence records for XML archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.parsers import expat

COMPLETE = "complete"
PENDING_REVIEW = "pending_review"

DEFAULT_CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_EXTRA_BYTES = 2 * 1024 * 1024

DEFAULT_RECORD_TAG = "record"
DEFAULT_LABEL_TAGS = ("label", "title", "name")
DEFAULT_EVIDENCE_TAGS = ("evidence", "proof", "attachment")
DEFAULT_ID_ATTRIBUTES = ("id", "record-id", "record_id", "key", "xml:id")
DEFAULT_ID_TAGS = ("id", "record-id", "record_id", "key")

CR = chr(13)
LF = chr(10)
CRLF = CR + LF


class ArchiveEvidenceError(ValueError):
    """Base class for archive evidence scanning and verification errors."""


class ByteRangeError(ArchiveEvidenceError):
    """A reference range cannot be read back from the original source."""


@dataclass(frozen=True, slots=True)
class ByteSpan:
    """A half-open interval [start, end) in original source bytes."""

    start: int
    end: int
    encoding: str = "utf-8"

    def __post_init__(self) -> None:
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise TypeError("ByteSpan offsets must be integers")
        if self.start < 0 or self.end < self.start:
            raise ValueError("ByteSpan requires 0 <= start <= end")

    @property
    def length(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "encoding": self.encoding,
        }


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    """A tagged evidence node and its exact original byte interval."""

    role: str
    name: str
    span: ByteSpan
    text: str | None = None
    attributes: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "name": self.name,
            "span": self.span.to_dict(),
            "text": self.text,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class ArchiveRecord:
    """One complete or pending archive record."""

    status: str
    identity: str | None
    record_id: str | None
    label: str | None
    text: str | None
    span: ByteSpan
    references: list[EvidenceReference] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)
    content_fingerprint: str = ""
    reason: str | None = None
    kind: str = "record"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "status": self.status,
            "identity": self.identity,
            "record_id": self.record_id,
            "label": self.label,
            "text": self.text,
            "span": self.span.to_dict(),
            "content_fingerprint": self.content_fingerprint,
            "reason": self.reason,
            "attributes": dict(self.attributes),
            "references": [reference.to_dict() for reference in self.references],
        }


@dataclass(frozen=True, slots=True)
class SpanVerification:
    """The bytes and decoded text returned for one span."""

    span: ByteSpan
    raw: bytes
    decoded: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "span": self.span.to_dict(),
            "sha256": self.sha256,
            "bytes": len(self.raw),
        }


@dataclass(frozen=True, slots=True)
class RecordVerification:
    """Verification result for a record and all of its references."""

    record: ArchiveRecord
    record_span: SpanVerification
    references: list[SpanVerification]

    @property
    def bytes_verified(self) -> int:
        return len(self.record_span.raw) + sum(
            len(check.raw) for check in self.references
        )


@dataclass(frozen=True, slots=True)
class ReplaySummary:
    """Streaming replay counters and the encoding-independent archive key."""

    source: str
    chunk_size: int
    max_extra_bytes: int
    complete_records: int
    pending_records: int
    references_checked: int
    ranges_verified: int
    bytes_verified: int
    archive_fingerprint: str
    status: str
    source_bytes: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "source_bytes": self.source_bytes,
            "chunk_size": self.chunk_size,
            "max_extra_bytes": self.max_extra_bytes,
            "complete_records": self.complete_records,
            "pending_records": self.pending_records,
            "references_checked": self.references_checked,
            "ranges_verified": self.ranges_verified,
            "bytes_verified": self.bytes_verified,
            "archive_fingerprint": self.archive_fingerprint,
            "status": self.status,
            "error": self.error,
        }


def detect_encoding_prefix(prefix: bytes) -> str | None:
    """Return the source encoding represented by a leading BOM."""

    if len(prefix) >= 4 and prefix.startswith(
        (bytes((0xFF, 0xFE, 0x00, 0x00)), bytes((0x00, 0x00, 0xFE, 0xFF)))
    ):
        if prefix[:4] == bytes((0xFF, 0xFE, 0x00, 0x00)):
            return "utf-32-le-bom"
        return "utf-32-be-bom"
    if prefix.startswith(bytes((0xEF, 0xBB, 0xBF))):
        return "utf-8-bom"
    if prefix.startswith(bytes((0xFF, 0xFE))):
        return "utf-16-le-bom"
    if prefix.startswith(bytes((0xFE, 0xFF))):
        return "utf-16-be-bom"
    return None


def fragment_codec(encoding: str) -> str:
    """Codec used to measure encoded XML markup without emitting a BOM."""

    return {
        "utf-8-bom": "utf-8",
        "utf-16-le-bom": "utf-16-le",
        "utf-16-be-bom": "utf-16-be",
        "utf-32-le-bom": "utf-32-le",
        "utf-32-be-bom": "utf-32-be",
    }.get(encoding, "utf-8")


def decode_codec(encoding: str) -> str:
    """Codec used when reading a byte span back for inspection."""

    return {
        "utf-8-bom": "utf-8-sig",
        "utf-16-le-bom": "utf-16-le",
        "utf-16-be-bom": "utf-16-be",
        "utf-32-le-bom": "utf-32-le",
        "utf-32-be-bom": "utf-32-be",
    }.get(encoding, encoding or "utf-8")


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class ByteSource:
    def iter_chunks(self, chunk_size: int) -> Iterator[bytes]:
        raise NotImplementedError

    def read_span(self, span: ByteSpan) -> bytes:
        raise NotImplementedError

    @property
    def size(self) -> int | None:
        return None


class PathByteSource(ByteSource):
    def __init__(self, source: str | os.PathLike[str]):
        self.path = os.fspath(source)

    @property
    def size(self) -> int:
        return os.path.getsize(self.path)

    def iter_chunks(self, chunk_size: int) -> Iterator[bytes]:
        descriptor = os.open(self.path, os.O_RDONLY)
        try:
            while True:
                chunk = os.read(descriptor, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            os.close(descriptor)

    def read_span(self, span: ByteSpan) -> bytes:
        with open(self.path, "rb") as handle:
            handle.seek(span.start)
            raw = handle.read(span.length)
        if len(raw) != span.length:
            raise ByteRangeError(
                f"span {span.start}:{span.end} is outside {self.path!r} "
                f"(read {len(raw)} of {span.length} bytes)"
            )
        return raw


class BytesByteSource(ByteSource):
    def __init__(self, source: bytes | bytearray | memoryview):
        self.data = memoryview(source)

    @property
    def size(self) -> int:
        return len(self.data)

    def iter_chunks(self, chunk_size: int) -> Iterator[bytes]:
        for start in range(0, len(self.data), chunk_size):
            yield bytes(self.data[start : start + chunk_size])

    def read_span(self, span: ByteSpan) -> bytes:
        if span.end > len(self.data):
            raise ByteRangeError(
                f"span {span.start}:{span.end} is outside a {len(self.data)} byte source"
            )
        return bytes(self.data[span.start : span.end])


class FileLikeByteSource(ByteSource):
    def __init__(self, handle: Any):
        self.handle = handle

    def iter_chunks(self, chunk_size: int) -> Iterator[bytes]:
        while True:
            chunk = self.handle.read(chunk_size)
            if not chunk:
                break
            if isinstance(chunk, str):
                raise TypeError("binary file-like source is required; got text chunks")
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError(f"unsupported chunk type: {type(chunk).__name__}")
            yield bytes(chunk)

    def read_span(self, span: ByteSpan) -> bytes:
        if not hasattr(self.handle, "seek") or not hasattr(self.handle, "read"):
            raise ByteRangeError("file-like source is not seekable")
        self.handle.seek(span.start)
        raw = self.handle.read(span.length)
        if isinstance(raw, str):
            raise TypeError("binary file-like source is required for byte spans")
        raw = bytes(raw)
        if len(raw) != span.length:
            raise ByteRangeError(
                f"span {span.start}:{span.end} could not be read completely "
                f"({len(raw)} of {span.length} bytes)"
            )
        return raw


class IterableByteSource(ByteSource):
    def __init__(self, chunks: Iterable[bytes]):
        self.chunks = chunks

    def iter_chunks(self, chunk_size: int) -> Iterator[bytes]:
        for chunk in self.chunks:
            if isinstance(chunk, str):
                raise TypeError("binary chunk iterable is required; got text chunks")
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError(f"unsupported chunk type: {type(chunk).__name__}")
            yield bytes(chunk)

    def read_span(self, span: ByteSpan) -> bytes:
        raise ByteRangeError("a chunk iterable cannot be re-read for span verification")


def as_byte_source(source: Any) -> ByteSource:
    """Adapt paths, bytes, binary files, and chunk iterables."""

    if isinstance(source, ByteSource):
        return source
    if isinstance(source, os.PathLike):
        return PathByteSource(source)
    if isinstance(source, str):
        return BytesByteSource(source.encode("utf-8"))
    if isinstance(source, (bytes, bytearray, memoryview)):
        return BytesByteSource(source)
    if hasattr(source, "read"):
        return FileLikeByteSource(source)
    if isinstance(source, Iterable):
        return IterableByteSource(source)
    raise TypeError(f"unsupported archive source: {type(source).__name__}")


@dataclass
class RecordState:
    name: str
    start: int
    attrs: dict[str, str]
    encoding: str
    record_id: str | None
    label: str | None = None
    references: list[EvidenceReference] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


@dataclass
class Frame:
    name: str
    start: int
    attrs: dict[str, str]
    record: RecordState | None = None
    text_parts: list[str] = field(default_factory=list)


class TagStartMatcher:
    """Bounded matcher for a record opening tag split across chunks."""

    def __init__(self, tag_name: str) -> None:
        self.tag_name = tag_name
        self.codec = "utf-8"
        self.needle = f"<{tag_name}".encode(self.codec)
        self.tail = b""
        self.tail_start = 0
        self.latest_match: int | None = None
        self.last_reported = -1

    def set_encoding(self, encoding: str) -> None:
        codec = fragment_codec(encoding)
        if codec == self.codec:
            return
        self.codec = codec
        self.needle = f"<{self.tag_name}".encode(codec)
        self.tail = b""
        self.tail_start = 0

    def feed(self, part: bytes, part_start: int) -> None:
        data = self.tail + part
        data_start = self.tail_start
        search_position = 0
        while True:
            match_position = data.find(self.needle, search_position)
            if match_position < 0:
                break
            absolute_position = data_start + match_position
            if absolute_position > self.last_reported:
                self.latest_match = absolute_position
                self.last_reported = absolute_position
            search_position = match_position + 1

        keep = min(len(data), max(0, len(self.needle) - 1))
        self.tail = data[len(data) - keep :] if keep else b""
        self.tail_start = part_start + len(part) - len(self.tail)


class ArchiveEvidenceScanner:
    """Incrementally scan chunks while retaining only the latest complete record."""

    def __init__(
        self,
        *,
        record_tag: str = DEFAULT_RECORD_TAG,
        label_tags: Iterable[str] = DEFAULT_LABEL_TAGS,
        evidence_tags: Iterable[str] = DEFAULT_EVIDENCE_TAGS,
        id_attributes: Iterable[str] = DEFAULT_ID_ATTRIBUTES,
        id_tags: Iterable[str] = DEFAULT_ID_TAGS,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_extra_bytes: int = DEFAULT_MAX_EXTRA_BYTES,
        strip_whitespace: bool = True,
    ) -> None:
        if not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")
        if not isinstance(max_extra_bytes, int) or max_extra_bytes <= 0:
            raise ValueError("max_extra_bytes must be a positive integer")
        if chunk_size > max_extra_bytes:
            raise ValueError("chunk_size must not exceed max_extra_bytes")

        self.record_tag = record_tag
        self.label_tags = tuple(label_tags)
        self.evidence_tags = tuple(evidence_tags)
        self.id_attributes = tuple(id_attributes)
        self.id_tags = tuple(id_tags)
        self.chunk_size = chunk_size
        self.max_extra_bytes = max_extra_bytes
        self.strip_whitespace = strip_whitespace

        self.parser = expat.ParserCreate()
        self.parser.ordered_attributes = True
        self.parser.buffer_text = True
        self.parser.StartElementHandler = self.start_element
        self.parser.EndElementHandler = self.end_element
        self.parser.CharacterDataHandler = self.characters
        self.parser.EntityDeclHandler = self.forbid_entities

        self.stack: list[Frame] = []
        self.completed_events: list[ArchiveRecord] = []
        self.head = bytearray()
        self.tag_matcher = TagStartMatcher(record_tag)
        self.archive_hasher = hashlib.sha256(
            b"xmltodict-archive-evidence-v1" + LF.encode("ascii")
        )

        self.bytes_fed = 0
        self.peak_parser_chunk_bytes = 0
        self.last_complete: ArchiveRecord | None = None
        self.pending: ArchiveRecord | None = None
        self.parse_error: Exception | None = None
        self.failed = False
        self.finished = False

    @property
    def source_encoding(self) -> str:
        return detect_encoding_prefix(bytes(self.head)) or "utf-8"

    @property
    def archive_fingerprint(self) -> str:
        return self.archive_hasher.hexdigest()

    @staticmethod
    def forbid_entities(*_args: Any, **_kwargs: Any) -> None:
        raise ArchiveEvidenceError("XML entity expansion is disabled")

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[ArchiveRecord]:
        """Feed one input chunk and return records completed by this call."""

        if self.finished:
            raise RuntimeError("scanner is already finished")
        if self.failed:
            return []
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError("scanner chunks must be binary")

        view = memoryview(chunk)
        if len(self.head) < 4:
            prefix_size = min(4 - len(self.head), len(view))
            self.head.extend(bytes(view[:prefix_size]))
        self.tag_matcher.set_encoding(self.source_encoding)

        for offset in range(0, len(view), self.chunk_size):
            part = bytes(view[offset : offset + self.chunk_size])
            part_start = self.bytes_fed
            self.bytes_fed += len(part)
            self.peak_parser_chunk_bytes = max(self.peak_parser_chunk_bytes, len(part))
            self.tag_matcher.feed(part, part_start)
            try:
                self.parser.Parse(part, False)
            except expat.ExpatError as exc:
                self.capture_error(exc)
                break

        completed = self.completed_events
        self.completed_events = []
        return completed

    def finish(self) -> ArchiveRecord | None:
        """Flush Expat and report a trailing incomplete record as pending."""

        if self.finished:
            return self.pending
        self.finished = True

        if not self.failed:
            try:
                self.parser.Parse(b"", True)
            except expat.ExpatError as exc:
                self.capture_error(exc)

        return self.pending

    def capture_error(self, error: expat.ExpatError) -> None:
        self.failed = True
        self.parse_error = error
        self.pending = self.build_pending(error)

    def start_element(self, name: str, attributes: Any) -> None:
        position = self.parser.CurrentByteIndex
        attrs = self.attributes_to_dict(attributes)
        active_record = next(
            (
                frame.record
                for frame in reversed(self.stack)
                if frame.record is not None
            ),
            None,
        )

        record_state = active_record
        if name == self.record_tag:
            record_id = self.first_attribute(attrs, self.id_attributes)
            record_state = RecordState(
                name=name,
                start=position,
                attrs=attrs,
                encoding=self.source_encoding,
                record_id=record_id,
            )

        self.stack.append(
            Frame(
                name=name,
                start=position,
                attrs=attrs,
                record=record_state,
            )
        )

    def characters(self, data: str) -> None:
        if self.stack and self.stack[-1].record is not None:
            self.stack[-1].text_parts.append(data)

    def end_element(self, name: str) -> None:
        frame = self.stack.pop()
        close_start = self.parser.CurrentByteIndex
        encoding = self.source_encoding
        closing_length = len(f"</{frame.name}>".encode(fragment_codec(encoding)))
        span = ByteSpan(frame.start, close_start + closing_length, encoding)
        text = self.normalize_text("".join(frame.text_parts))

        if frame.record is None:
            return

        state = frame.record
        if name in self.id_tags and state.record_id is None and text:
            state.record_id = text

        if name != state.name:
            reference = EvidenceReference(
                role=self.role_for(name),
                name=name,
                span=span,
                text=text,
                attributes=dict(frame.attrs),
            )
            state.references.append(reference)
            if name in self.label_tags and state.label is None:
                state.label = text
            if name in self.evidence_tags:
                state.evidence.append(text or "")
            parent = self.stack[-1] if self.stack else None
            if parent is not None and parent.record is state:
                parent.text_parts.append(text)
            return

        fingerprint_payload = {
            "record": state.name,
            "attributes": state.attrs,
            "record_id": state.record_id,
            "label": state.label,
            "evidence": state.evidence,
            "text": text,
            "elements": [
                {
                    "role": reference.role,
                    "name": reference.name,
                    "text": reference.text,
                    "attributes": reference.attributes,
                }
                for reference in state.references
            ],
        }
        fingerprint = hashlib.sha256(canonical_json(fingerprint_payload)).hexdigest()
        identity = state.record_id or f"content:{fingerprint}"
        record = ArchiveRecord(
            status=COMPLETE,
            identity=identity,
            record_id=state.record_id,
            label=state.label,
            text=text,
            span=span,
            references=list(state.references),
            attributes=dict(state.attrs),
            content_fingerprint=fingerprint,
        )
        self.completed_events.append(record)
        self.last_complete = record
        self.archive_hasher.update(identity.encode("utf-8"))
        self.archive_hasher.update(bytes([0]))
        self.archive_hasher.update(fingerprint.encode("ascii"))
        self.archive_hasher.update(LF.encode("ascii"))

    def build_pending(self, error: Exception) -> ArchiveRecord | None:
        frame = next(
            (frame for frame in reversed(self.stack) if frame.record is not None),
            None,
        )
        if frame is None or frame.record is None:
            return self.build_lexical_pending(error)

        state = frame.record
        end = max(state.start, self.bytes_fed)
        reason = f"{type(error).__name__}: {error}"
        return ArchiveRecord(
            status=PENDING_REVIEW,
            identity=state.record_id,
            record_id=state.record_id,
            label=state.label,
            text=None,
            span=ByteSpan(state.start, end, self.source_encoding),
            references=list(state.references),
            attributes=dict(state.attrs),
            content_fingerprint="",
            reason=reason,
        )

    def build_lexical_pending(self, error: Exception) -> ArchiveRecord | None:
        after_last_complete = (
            0 if self.last_complete is None else self.last_complete.span.end
        )
        candidates = [
            self.tag_matcher.latest_match,
        ]
        valid_candidates = [
            candidate
            for candidate in candidates
            if candidate is not None
            and after_last_complete <= candidate < self.bytes_fed
        ]
        if not valid_candidates:
            return None
        candidate = max(valid_candidates)
        reason = f"{type(error).__name__}: {error}"
        return ArchiveRecord(
            status=PENDING_REVIEW,
            identity=None,
            record_id=None,
            label=None,
            text=None,
            span=ByteSpan(candidate, self.bytes_fed, self.source_encoding),
            references=[],
            attributes={},
            content_fingerprint="",
            reason=reason,
        )

    def role_for(self, name: str) -> str:
        if name in self.label_tags:
            return "label"
        if name in self.evidence_tags:
            return "evidence"
        if name in self.id_tags:
            return "identity"
        return "field"

    def normalize_text(self, text: str) -> str:
        text = text.replace(CRLF, LF).replace(CR, LF)
        if self.strip_whitespace:
            return text.strip()
        return text

    @staticmethod
    def attributes_to_dict(attributes: Any) -> dict[str, str]:
        if isinstance(attributes, dict):
            return {str(key): str(value) for key, value in attributes.items()}
        if isinstance(attributes, (list, tuple)):
            return {
                str(attributes[index]): str(attributes[index + 1])
                for index in range(0, len(attributes) - 1, 2)
            }
        return {str(key): str(value) for key, value in attributes.items()}

    @staticmethod
    def first_attribute(attrs: dict[str, str], names: Iterable[str]) -> str | None:
        for name in names:
            value = attrs.get(name)
            if value:
                return value
        return None


def iter_archive_records(
    source: Any, **scanner_options: Any
) -> Iterator[ArchiveRecord]:
    """Yield records from a path, bytes, binary file, or chunk iterable."""

    byte_source = as_byte_source(source)
    scanner = ArchiveEvidenceScanner(**scanner_options)
    for chunk in byte_source.iter_chunks(scanner.chunk_size):
        yield from scanner.feed(chunk)
        if scanner.failed:
            break
    pending = scanner.finish()
    if pending is not None:
        yield pending


def scan_archive(source: Any, **scanner_options: Any) -> list[ArchiveRecord]:
    """Collect a small archive's records; large files should use the iterator."""

    return list(iter_archive_records(source, **scanner_options))


def scan_archive_file(
    path: str | os.PathLike[str], **scanner_options: Any
) -> list[ArchiveRecord]:
    return scan_archive(Path(path), **scanner_options)


def read_byte_span(source: Any, span: ByteSpan) -> bytes:
    return as_byte_source(source).read_span(span)


def verify_byte_span(source: Any, span: ByteSpan) -> SpanVerification:
    byte_source = as_byte_source(source)
    raw = byte_source.read_span(span)
    decoded = raw.decode(decode_codec(span.encoding), errors="strict")
    return SpanVerification(
        span=span,
        raw=raw,
        decoded=decoded,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def verify_archive_record(source: Any, record: ArchiveRecord) -> RecordVerification:
    """Read every reference span back from the original source."""

    byte_source = as_byte_source(source)
    reference_checks = [
        verify_byte_span(byte_source, reference.span) for reference in record.references
    ]
    record_check = verify_byte_span(byte_source, record.span)
    return RecordVerification(
        record=record,
        record_span=record_check,
        references=reference_checks,
    )


def replay_archive(
    source: Any,
    *,
    verify_ranges: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_extra_bytes: int = DEFAULT_MAX_EXTRA_BYTES,
    **scanner_options: Any,
) -> ReplaySummary:
    """Stream an archive and optionally verify every emitted byte range."""

    byte_source = as_byte_source(source)
    scanner = ArchiveEvidenceScanner(
        chunk_size=chunk_size,
        max_extra_bytes=max_extra_bytes,
        **scanner_options,
    )

    complete_records = 0
    pending_records = 0
    references_checked = 0
    ranges_verified = 0
    bytes_verified = 0

    def verify_record(record: ArchiveRecord) -> None:
        nonlocal references_checked, ranges_verified, bytes_verified
        verification = verify_archive_record(byte_source, record)
        references_checked += len(record.references)
        ranges_verified += len(record.references) + 1
        bytes_verified += len(verification.record_span.raw)
        bytes_verified += sum(len(check.raw) for check in verification.references)

    for chunk in byte_source.iter_chunks(scanner.chunk_size):
        for record in scanner.feed(chunk):
            if record.status == COMPLETE:
                complete_records += 1
                if verify_ranges:
                    verify_record(record)
            else:
                pending_records += 1
                if verify_ranges:
                    verify_record(record)
        if scanner.failed:
            break

    pending = scanner.finish()
    if pending is not None:
        pending_records += 1
        if verify_ranges:
            verify_record(pending)

    status = (
        COMPLETE if scanner.parse_error is None and pending is None else PENDING_REVIEW
    )
    source_name = getattr(byte_source, "path", None) or "<stream>"
    return ReplaySummary(
        source=os.fspath(source_name),
        chunk_size=scanner.chunk_size,
        max_extra_bytes=scanner.max_extra_bytes,
        complete_records=complete_records,
        pending_records=pending_records,
        references_checked=references_checked,
        ranges_verified=ranges_verified,
        bytes_verified=bytes_verified,
        archive_fingerprint=scanner.archive_fingerprint,
        status=status,
        source_bytes=byte_source.size,
        error=str(scanner.parse_error) if scanner.parse_error else None,
    )


def replay_archive_file(path: str | os.PathLike[str], **options: Any) -> ReplaySummary:
    return replay_archive(Path(path), **options)


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archive_evidence",
        description="Stream XML archive records with original byte ranges.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="emit records as JSON Lines")
    scan_parser.add_argument("path")
    scan_parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    scan_parser.add_argument(
        "--max-extra-bytes", type=int, default=DEFAULT_MAX_EXTRA_BYTES
    )

    replay_parser = subparsers.add_parser("replay", help="replay and verify an archive")
    replay_parser.add_argument("path")
    replay_parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    replay_parser.add_argument(
        "--max-extra-bytes", type=int, default=DEFAULT_MAX_EXTRA_BYTES
    )
    replay_parser.add_argument("--no-verify", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_cli_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        for record in iter_archive_records(
            Path(args.path),
            chunk_size=args.chunk_size,
            max_extra_bytes=args.max_extra_bytes,
        ):
            print(json.dumps(record.to_dict(), ensure_ascii=False))
        return 0

    summary = replay_archive_file(
        args.path,
        chunk_size=args.chunk_size,
        max_extra_bytes=args.max_extra_bytes,
        verify_ranges=not args.no_verify,
    )
    print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
    return 0 if summary.status == COMPLETE else 2


if __name__ == "__main__":
    raise SystemExit(main())
