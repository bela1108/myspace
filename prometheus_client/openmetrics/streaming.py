"""Byte-oriented streaming audit for truncated OpenMetrics input.

The auditor frames binary input on LF boundaries.  A complete line is parsed
and sealed immediately.  A final fragment without an LF is retained as pending
only; its sample and exemplar are never returned as accepted series.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Iterator
from typing import BinaryIO, NamedTuple, Optional, Union

from ..parser import (
    _is_character_escaped,
    _next_unquoted_char,
    _split_quoted,
    _unquote_unescape,
)
from ..samples import Sample
from ..validation import _is_valid_legacy_metric_name
from .parser import _parse_nh_sample, _parse_sample, _unescape_help

__all__ = [
    "FamilyAttribution",
    "SealedSeries",
    "StreamDiagnostic",
    "PendingSeries",
    "StreamAuditSummary",
    "OpenMetricsStreamAuditor",
    "iter_openmetrics_series",
    "collect_openmetrics_audit",
    "OpenMetricsAudit",
]

ByteChunk = Union[bytes, bytearray, memoryview, str]
StreamSource = Union[bytes, bytearray, memoryview, BinaryIO, Iterable[ByteChunk]]

_METRIC_SUFFIXES = {
    "counter": ("_total", "_created"),
    "summary": ("", "_count", "_sum", "_created"),
    "histogram": ("_count", "_sum", "_bucket", "_created"),
    "gaugehistogram": ("_gcount", "_gsum", "_bucket"),
    "info": ("_info",),
    "stateset": ("",),
}
_HISTOGRAM_SUFFIXES = ("_count", "_sum", "_bucket", "_created")


class FamilyAttribution(NamedTuple):
    name: str = ""
    metric_type: str = "unknown"
    documentation: str = ""
    unit: str = ""


class SealedSeries(NamedTuple):
    sequence: int
    line_number: int
    start_offset: int
    end_offset: int
    raw_line: str
    sample: Sample
    attribution: FamilyAttribution
    digest: str


class StreamDiagnostic(NamedTuple):
    code: str
    message: str
    byte_offset: int
    line_number: int
    line_start: int
    line_end: int


class PendingSeries(NamedTuple):
    line_number: int
    start_offset: int
    end_offset: int
    fragment: bytes
    text: Optional[str]
    attribution: FamilyAttribution
    reason: str
    error_offset: int
    message: str


class StreamAuditSummary(NamedTuple):
    bytes_read: int
    line_count: int
    sealed_count: int
    eof_seen: bool
    pending: Optional[PendingSeries]
    diagnostics: tuple[StreamDiagnostic, ...]


class OpenMetricsAudit(NamedTuple):
    accepted: tuple[SealedSeries, ...]
    summary: StreamAuditSummary


def _coerce_bytes(chunk: ByteChunk) -> bytes:
    if isinstance(chunk, str):
        return chunk.encode("utf-8")
    return bytes(chunk)


def _unclosed_quote_position(text: str) -> int:
    in_quotes = False
    quote_start = -1
    for index, char in enumerate(text):
        if char == '"' and not _is_character_escaped(text, index):
            if in_quotes:
                in_quotes = False
                quote_start = -1
            else:
                in_quotes = True
                quote_start = index
    return quote_start if in_quotes else -1


def _classify_truncated_fragment(text: str) -> Optional[tuple[str, str]]:
    hash_position = _next_unquoted_char(text, "#")
    if hash_position >= 0:
        tail = text[hash_position:]
        quote_position = _unclosed_quote_position(tail)
        if quote_position >= 0:
            return "incomplete_exemplar_label", "exemplar label quote is not closed"
        brace_position = tail.find("{")
        if brace_position >= 0:
            closing_position = _next_unquoted_char(tail, "}", brace_position)
            if closing_position == -1:
                return "incomplete_exemplar_labels", "exemplar label braces are not closed"
            after_labels = tail[closing_position + 1 :]
            if not after_labels.strip():
                return "incomplete_exemplar_value", "exemplar value is missing"

    quote_position = _unclosed_quote_position(text)
    if quote_position >= 0:
        return "unterminated_label_quote", "quoted label value is not closed"

    trailing_backslashes = len(text) - len(text.rstrip("\\"))
    if trailing_backslashes % 2 == 1:
        return "incomplete_label_escape", "label escape sequence is incomplete"

    if text.startswith("#") and len(text.split(" ", 3)) < 4:
        return "incomplete_metadata", "metadata line is incomplete"

    return None


def _belongs_to_family(
    sample: Sample,
    attribution: FamilyAttribution,
    native_histogram: bool,
) -> bool:
    if native_histogram and attribution.metric_type == "histogram":
        return True
    if not attribution.name:
        return False
    suffixes = _METRIC_SUFFIXES.get(attribution.metric_type, ("",))
    return any(sample.name == attribution.name + suffix for suffix in suffixes)


class OpenMetricsStreamAuditor:
    """Incrementally seal complete OpenMetrics series from a byte stream.

    Feed arbitrary byte fragments with feed.  The returned list contains only
    series whose LF-terminated line has just become complete.  Call finish
    after the one-way source ends to obtain the pending tail and diagnostics.
    """

    def __init__(self, *, digest_lines: bool = True) -> None:
        self._buffer = bytearray()
        self._buffer_base = 0
        self._bytes_read = 0
        self._line_count = 0
        self._sealed_count = 0
        self._eof_seen = False
        self._attribution = FamilyAttribution()
        self._diagnostics: list[StreamDiagnostic] = []
        self._pending: Optional[PendingSeries] = None
        self._summary: Optional[StreamAuditSummary] = None
        self._digest_lines = digest_lines

    @property
    def sealed_count(self) -> int:
        return self._sealed_count

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    @property
    def attribution(self) -> FamilyAttribution:
        return self._attribution

    @property
    def diagnostics(self) -> tuple[StreamDiagnostic, ...]:
        return tuple(self._diagnostics)

    @property
    def pending(self) -> Optional[PendingSeries]:
        return self._pending

    @property
    def summary(self) -> Optional[StreamAuditSummary]:
        return self._summary

    def feed(self, chunk: ByteChunk) -> list[SealedSeries]:
        if self._summary is not None:
            raise RuntimeError("auditor has already been finished")

        data = _coerce_bytes(chunk)
        self._bytes_read += len(data)
        self._buffer.extend(data)

        sealed: list[SealedSeries] = []
        relative_start = 0
        while True:
            newline_position = self._buffer.find(b"\n", relative_start)
            if newline_position == -1:
                break

            line_start = self._buffer_base + relative_start
            line_end = self._buffer_base + newline_position + 1
            line_bytes = bytes(self._buffer[relative_start:newline_position])
            self._line_count += 1
            self._process_line(
                line_bytes, line_start, line_end, sealed,
            )
            relative_start = newline_position + 1

        if relative_start:
            del self._buffer[:relative_start]
            self._buffer_base += relative_start

        return sealed

    def iter_source(
        self,
        source: StreamSource,
        chunk_size: int = 4096,
    ) -> Iterator[SealedSeries]:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")

        if isinstance(source, (bytes, bytearray, memoryview)):
            raw_source = bytes(source)

            def byte_chunks() -> Iterator[ByteChunk]:
                for start in range(0, len(raw_source), chunk_size):
                    yield raw_source[start : start + chunk_size]

            chunks = byte_chunks()
        elif hasattr(source, "read"):
            def read_chunks() -> Iterator[ByteChunk]:
                while True:
                    chunk = source.read(chunk_size)
                    if not chunk:
                        return
                    yield chunk

            chunks = read_chunks()
        else:
            chunks = source

        for chunk in chunks:
            yield from self.feed(chunk)

        self.finish()

    def finish(self) -> StreamAuditSummary:
        if self._summary is not None:
            return self._summary

        if self._buffer:
            self._line_count += 1
            start_offset = self._buffer_base
            end_offset = self._bytes_read
            fragment = bytes(self._buffer)
            self._pending = self._build_pending(
                fragment, start_offset, end_offset,
            )
            self._diagnostics.append(
                StreamDiagnostic(
                    code=self._pending.reason,
                    message=self._pending.message,
                    byte_offset=self._pending.error_offset,
                    line_number=self._pending.line_number,
                    line_start=self._pending.start_offset,
                    line_end=self._pending.end_offset,
                ),
            )
        elif not self._eof_seen:
            self._diagnostics.append(
                StreamDiagnostic(
                    code="missing_eof_marker",
                    message="stream ended without an OpenMetrics # EOF marker",
                    byte_offset=self._bytes_read,
                    line_number=self._line_count,
                    line_start=self._bytes_read,
                    line_end=self._bytes_read,
                ),
            )

        self._summary = StreamAuditSummary(
            bytes_read=self._bytes_read,
            line_count=self._line_count,
            sealed_count=self._sealed_count,
            eof_seen=self._eof_seen,
            pending=self._pending,
            diagnostics=tuple(self._diagnostics),
        )
        return self._summary

    def _add_diagnostic(
        self,
        code: str,
        message: str,
        offset: int,
        line_start: int,
        line_end: int,
    ) -> None:
        self._diagnostics.append(
            StreamDiagnostic(
                code=code,
                message=message,
                byte_offset=offset,
                line_number=self._line_count,
                line_start=line_start,
                line_end=line_end,
            ),
        )

    def _process_line(
        self,
        line_bytes: bytes,
        line_start: int,
        line_end: int,
        sealed: list[SealedSeries],
    ) -> None:
        try:
            line = line_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            self._add_diagnostic(
                "invalid_utf8",
                f"invalid UTF-8 sequence: {exc.reason}",
                line_start + exc.start,
                line_start,
                line_end,
            )
            return

        if line.endswith("\r"):
            line = line[:-1]

        if not line:
            self._add_diagnostic(
                "blank_line", "OpenMetrics lines must not be blank",
                line_start, line_start, line_end,
            )
            return

        if line == "# EOF":
            self._eof_seen = True
            return

        if line.startswith("#"):
            self._process_metadata(line, line_start, line_end)
            return

        self._process_sample(line, line_bytes, line_start, line_end, sealed)

    def _process_metadata(
        self, line: str, line_start: int, line_end: int,
    ) -> None:
        try:
            parts = _split_quoted(line, " ", 3)
            if len(parts) < 4:
                raise ValueError("metadata line has too few fields")

            candidate_name, quoted = _unquote_unescape(parts[2])
            if not quoted and not _is_valid_legacy_metric_name(candidate_name):
                raise ValueError("invalid metric name")

            kind = parts[1]
            attribution = self._attribution
            if candidate_name != attribution.name:
                attribution = FamilyAttribution(name=candidate_name)

            if kind == "HELP":
                attribution = attribution._replace(
                    documentation=_unescape_help(parts[3]),
                )
            elif kind == "TYPE":
                if parts[3] == "untyped":
                    raise ValueError("invalid TYPE for OpenMetrics metric")
                attribution = attribution._replace(metric_type=parts[3])
            elif kind == "UNIT":
                attribution = attribution._replace(unit=parts[3])
            else:
                raise ValueError(f"unknown metadata kind: {kind}")

            self._attribution = attribution
        except ValueError as exc:
            self._add_diagnostic(
                "invalid_metadata", str(exc), line_start, line_start, line_end,
            )

    def _process_sample(
        self,
        line: str,
        line_bytes: bytes,
        line_start: int,
        line_end: int,
        sealed: list[SealedSeries],
    ) -> None:
        native_histogram = False
        try:
            if self._attribution.metric_type == "histogram":
                sample = _parse_nh_sample(line, _HISTOGRAM_SUFFIXES)
                if sample is None:
                    sample = _parse_sample(line)
                else:
                    native_histogram = True
            else:
                sample = _parse_sample(line)
        except ValueError as exc:
            self._add_diagnostic(
                "invalid_sample",
                str(exc),
                line_start,
                line_start,
                line_end,
            )
            return

        attribution = self._attribution
        if not _belongs_to_family(sample, attribution, native_histogram):
            attribution = FamilyAttribution(name=sample.name)
            self._attribution = attribution

        self._sealed_count += 1
        digest = ""
        if self._digest_lines:
            digest = hashlib.sha256(line.encode("utf-8")).hexdigest()

        sealed.append(
            SealedSeries(
                sequence=self._sealed_count,
                line_number=self._line_count,
                start_offset=line_start,
                end_offset=line_end,
                raw_line=line,
                sample=sample,
                attribution=attribution,
                digest=digest,
            ),
        )

    def _build_pending(
        self, fragment: bytes, start_offset: int, end_offset: int,
    ) -> PendingSeries:
        try:
            text = fragment.decode("utf-8")
        except UnicodeDecodeError as exc:
            return PendingSeries(
                line_number=self._line_count,
                start_offset=start_offset,
                end_offset=end_offset,
                fragment=fragment,
                text=None,
                attribution=self._attribution,
                reason="invalid_utf8_truncation",
                error_offset=start_offset + exc.start,
                message=f"truncated UTF-8 sequence: {exc.reason}",
            )

        classification = _classify_truncated_fragment(text)
        if classification is None:
            reason = "unterminated_record"
            message = "record is not followed by a line boundary"
        else:
            reason, detail = classification
            message = f"{detail} at byte offset {end_offset}"

        return PendingSeries(
            line_number=self._line_count,
            start_offset=start_offset,
            end_offset=end_offset,
            fragment=fragment,
            text=text,
            attribution=self._attribution,
            reason=reason,
            error_offset=end_offset,
            message=message,
        )


def iter_openmetrics_series(
    source: StreamSource,
    chunk_size: int = 4096,
) -> Iterator[SealedSeries]:
    """Yield sealed series from a byte stream without retaining the input."""
    auditor = OpenMetricsStreamAuditor()
    yield from auditor.iter_source(source, chunk_size)


def collect_openmetrics_audit(
    source: StreamSource,
    chunk_size: int = 4096,
) -> OpenMetricsAudit:
    """Collect sealed series and the terminal pending/diagnostic report.

    Prefer OpenMetricsStreamAuditor or iter_openmetrics_series for the
    50,000-series streaming case; this helper retains returned records for
    callers that need one audit object.
    """
    auditor = OpenMetricsStreamAuditor()
    accepted = tuple(auditor.iter_source(source, chunk_size))
    summary = auditor.summary
    assert summary is not None
    return OpenMetricsAudit(accepted=accepted, summary=summary)
