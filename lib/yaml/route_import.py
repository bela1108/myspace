"""Bounded streaming inspection for model-routing YAML keys."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from .error import YAMLError
from .loader import SafeLoader
from .nodes import MappingNode, ScalarNode, SequenceNode

__all__ = [
    "DocumentFramer",
    "DocumentFrame",
    "DocumentReport",
    "KeyReport",
    "RouteEntry",
    "RoutingStreamImporter",
    "RouteImportService",
    "YAMLRouteImporter",
    "SourcePosition",
    "ChunkEventStream",
    "analyze_document",
    "inspect_document",
    "inspect_route_stream",
    "iter_route_reports",
    "iter_chunk_events",
    "chunk_events",
    "main",
]

ChunkLike = Union[bytes, bytearray, memoryview, str]
_UNRESOLVED = object()
_MARKER_CANDIDATE = re.compile(rb"(?:^|\n)(---|\.\.\.)(?=[ \t]|\r|\n|$)")
_LINE_BREAKS = re.compile(rb"\r\n|\r|\n")


def json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    return repr(value)


def as_bytes(chunk: ChunkLike) -> bytes:
    if isinstance(chunk, str):
        return chunk.encode("utf-8")
    if isinstance(chunk, (bytes, bytearray, memoryview)):
        return bytes(chunk)
    raise TypeError("YAML chunks must be bytes or str")


@dataclass(frozen=True)
class SourcePosition:
    """One-based line/column and zero-based character/byte offsets."""

    line: int
    column: int
    offset: int
    byte_offset: int

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class KeyReport:
    document_index: int
    raw: str
    value: Any
    tag: str
    python_type: str
    identity: str
    style: Optional[str]
    quoted: bool
    explicit_tag: bool
    path: Tuple[Any, ...]
    start: SourcePosition
    end: SourcePosition
    construction_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["value"] = json_safe(self.value)
        data["path"] = list(self.path)
        data["start"] = self.start.to_dict()
        data["end"] = self.end.to_dict()
        return data


@dataclass
class RouteEntry:
    path: Tuple[Any, ...]
    key: KeyReport
    value: Any
    value_tag: str
    value_style: Optional[str]
    value_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": list(self.path),
            "key": self.key.to_dict(),
            "value": json_safe(self.value),
            "value_tag": self.value_tag,
            "value_style": self.value_style,
            "value_error": self.value_error,
        }


@dataclass
class DocumentReport:
    index: int
    status: str
    keys: List[KeyReport]
    entries: List[RouteEntry]
    error: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "keys": [key.to_dict() for key in self.keys],
            "entries": [entry.to_dict() for entry in self.entries],
            "error": self.error,
        }


@dataclass(frozen=True)
class DocumentFrame:
    data: bytes
    byte_offset: int
    char_offset: int
    line_offset: int


class DocumentFramer:
    """Split a byte YAML stream at line-start document markers."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._byte_base = 0
        self._char_base = 0
        self._line_base = 0

    def feed(self, chunk: ChunkLike) -> List[DocumentFrame]:
        self._buffer.extend(as_bytes(chunk))
        frames: List[DocumentFrame] = []
        consumed = 0

        for match in _MARKER_CANDIDATE.finditer(bytes(self._buffer)):
            marker_start = match.start(1)
            line_end = _line_break_end(self._buffer, match.end(1))
            if line_end is None:
                continue

            if match.group(1) == b"---":
                if marker_start > consumed:
                    frame = self._make_frame(consumed, marker_start)
                    if frame is not None:
                        frames.append(frame)
                consumed = marker_start
            else:
                frame = self._make_frame(consumed, line_end)
                if frame is not None:
                    frames.append(frame)
                consumed = line_end

        self._compact(consumed)
        return frames

    def finish(self) -> List[DocumentFrame]:
        frames: List[DocumentFrame] = []
        if self._buffer:
            frame = self._make_frame(0, len(self._buffer))
            if frame is not None:
                frames.append(frame)
        self._reset()
        return frames

    def _make_frame(self, start: int, end: int) -> Optional[DocumentFrame]:
        data = bytes(self._buffer[start:end])
        if not data.strip():
            return None
        prefix = bytes(self._buffer[:start])
        return DocumentFrame(
            data=data,
            byte_offset=self._byte_base + start,
            char_offset=self._char_base + len(prefix.decode("utf-8", errors="replace")),
            line_offset=self._line_base + len(_LINE_BREAKS.findall(prefix)),
        )

    def _compact(self, consumed: int) -> None:
        if not consumed:
            return
        removed = bytes(self._buffer[:consumed])
        self._byte_base += consumed
        self._char_base += len(removed.decode("utf-8", errors="replace"))
        self._line_base += len(_LINE_BREAKS.findall(removed))
        del self._buffer[:consumed]

    def _reset(self) -> None:
        self._buffer.clear()
        self._byte_base = 0
        self._char_base = 0
        self._line_base = 0


def _line_break_end(buffer: bytearray, position: int) -> Optional[int]:
    for ending in (b"\r\n", b"\n", b"\r"):
        index = buffer.find(ending, position)
        if index != -1:
            return index + len(ending)
    return None


class _AuditSafeLoader(SafeLoader):
    """SafeLoader which remembers the event carrying each scalar node."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.audit_scalar_events: Dict[int, Any] = {}

    def compose_scalar_node(self, anchor: Optional[str]) -> ScalarNode:
        event = self.get_event()
        tag = event.tag
        if tag is None or tag == "!":
            tag = self.resolve(ScalarNode, event.value, event.implicit)
        node = ScalarNode(
            tag,
            event.value,
            event.start_mark,
            event.end_mark,
            style=event.style,
        )
        if anchor is not None:
            self.anchors[anchor] = node
        self.audit_scalar_events[id(node)] = event
        return node


def _byte_offset(text: str, char_offset: int) -> int:
    return len(text[: max(0, char_offset)].encode("utf-8"))


def _position(
    mark: Any,
    text: str,
    *,
    char_base: int,
    line_base: int,
    byte_base: int,
) -> SourcePosition:
    return SourcePosition(
        line=line_base + mark.line + 1,
        column=mark.column + 1,
        offset=char_base + mark.index,
        byte_offset=byte_base + _byte_offset(text, mark.index),
    )


def _identity_token(tag: str, value: Any, raw: str) -> str:
    if value is _UNRESOLVED:
        return f"{tag}\u0000raw={raw!r}"
    try:
        rendered = json.dumps(
            json_safe(value),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        rendered = repr(value)
    return f"{tag}\u0000{rendered}"


def _build_key_report(
    key_node: ScalarNode,
    loader: Any,
    path: Tuple[Any, ...],
    text: str,
    bases: Tuple[int, int, int],
    document_index: int,
) -> KeyReport:
    byte_base, char_base, line_base = bases
    event = getattr(loader, "audit_scalar_events", {}).get(id(key_node))
    explicit_tag = event is not None and event.tag is not None

    construction_error: Optional[str] = None
    constructed: Any = _UNRESOLVED
    try:
        constructed = loader.construct_object(key_node)
    except Exception as exc:
        construction_error = f"{type(exc).__name__}: {exc}"

    if constructed is _UNRESOLVED:
        value: Any = None
        python_type = "unresolved"
    else:
        value = constructed
        python_type = type(constructed).__name__

    start_position = _position(
        key_node.start_mark,
        text,
        char_base=char_base,
        line_base=line_base,
        byte_base=byte_base,
    )
    end_position = _position(
        key_node.end_mark,
        text,
        char_base=char_base,
        line_base=line_base,
        byte_base=byte_base,
    )
    style = key_node.style or "plain"
    return KeyReport(
        document_index=document_index,
        raw=key_node.value,
        value=value,
        tag=key_node.tag,
        python_type=python_type,
        identity=_identity_token(key_node.tag, constructed, key_node.value),
        style=style,
        quoted=style in ('"', "'"),
        explicit_tag=explicit_tag,
        path=tuple(path),
        start=start_position,
        end=end_position,
        construction_error=construction_error,
    )


def _build_entry(
    key_report: KeyReport,
    value_node: Any,
    loader: Any,
    path: Tuple[Any, ...],
) -> RouteEntry:
    value_error: Optional[str] = None
    constructed: Any = _UNRESOLVED
    try:
        constructed = loader.construct_object(value_node)
    except Exception as exc:
        value_error = f"{type(exc).__name__}: {exc}"

    return RouteEntry(
        path=tuple(path),
        key=key_report,
        value=None if constructed is _UNRESOLVED else constructed,
        value_tag=getattr(value_node, "tag", None),
        value_style=getattr(value_node, "style", None),
        value_error=value_error,
    )


def _walk_nodes(
    node: Any,
    path: Tuple[Any, ...],
    keys: List[KeyReport],
    entries: List[RouteEntry],
    loader: Any,
    text: str,
    bases: Tuple[int, int, int],
    document_index: int,
) -> None:
    if isinstance(node, MappingNode):
        for key_node, value_node in node.value:
            if isinstance(key_node, ScalarNode):
                key_report = _build_key_report(
                    key_node,
                    loader,
                    path,
                    text,
                    bases,
                    document_index,
                )
                keys.append(key_report)
                entries.append(_build_entry(key_report, value_node, loader, path))
                value_path = path + (key_node.value,)
                _walk_nodes(
                    value_node,
                    value_path,
                    keys,
                    entries,
                    loader,
                    text,
                    bases,
                    document_index,
                )
            else:
                _walk_nodes(
                    key_node,
                    path + ("<complex-key>",),
                    keys,
                    entries,
                    loader,
                    text,
                    bases,
                    document_index,
                )
                _walk_nodes(
                    value_node,
                    path + ("<value>",),
                    keys,
                    entries,
                    loader,
                    text,
                    bases,
                    document_index,
                )
    elif isinstance(node, SequenceNode):
        for index, item in enumerate(node.value):
            _walk_nodes(
                item,
                path + (index,),
                keys,
                entries,
                loader,
                text,
                bases,
                document_index,
            )


def _error_report(
    exc: YAMLError,
    text: str,
    bases: Tuple[int, int, int],
    document_index: int,
) -> DocumentReport:
    byte_base, char_base, line_base = bases
    info: Dict[str, Any] = {
        "type": type(exc).__name__,
        "message": str(exc),
    }
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    if mark is not None:
        try:
            info["position"] = _position(
                mark,
                text,
                char_base=char_base,
                line_base=line_base,
                byte_base=byte_base,
            ).to_dict()
        except Exception:
            pass
    return DocumentReport(document_index, "error", [], [], info)


def analyze_document(
    source: Union[ChunkLike, DocumentFrame],
    *,
    document_index: int = 0,
    frame: Optional[DocumentFrame] = None,
    Loader: type = SafeLoader,
) -> DocumentReport:
    """Analyze one complete YAML document and return all key identities."""
    if frame is not None:
        source = frame

    bases = (0, 0, 0)
    if isinstance(source, DocumentFrame):
        frame = source
        parse_source: Any = frame.data
        text = frame.data.decode("utf-8", errors="replace")
        bases = (frame.byte_offset, frame.char_offset, frame.line_offset)
    elif isinstance(source, str):
        parse_source = source
        text = source
    else:
        parse_source = as_bytes(source)
        text = parse_source.decode("utf-8", errors="replace")

    loader: Any = None
    try:
        loader_cls = _AuditSafeLoader if Loader is SafeLoader else Loader
        loader = loader_cls(parse_source)
        if not loader.check_node():
            return DocumentReport(document_index, "empty", [], [], None)
        root = loader.get_node()
        keys: List[KeyReport] = []
        entries: List[RouteEntry] = []
        _walk_nodes(
            root,
            (),
            keys,
            entries,
            loader,
            text,
            bases,
            document_index,
        )
        return DocumentReport(document_index, "ok", keys, entries, None)
    except YAMLError as exc:
        return _error_report(exc, text, bases, document_index)
    finally:
        if loader is not None:
            loader.dispose()


def inspect_document(source: ChunkLike, **kwargs: Any) -> DocumentReport:
    return analyze_document(source, document_index=0, **kwargs)


def iter_route_reports(
    chunks: Iterable[ChunkLike],
    *,
    Loader: type = SafeLoader,
) -> Iterator[DocumentReport]:
    """Consume byte/str chunks and yield one report per framed document."""
    if isinstance(chunks, (str, bytes, bytearray, memoryview)):
        chunks = [chunks]

    framer = DocumentFramer()
    document_index = 0
    for chunk in chunks:
        for frame in framer.feed(chunk):
            yield analyze_document(
                frame,
                document_index=document_index,
                Loader=Loader,
            )
            document_index += 1
    for frame in framer.finish():
        yield analyze_document(
            frame,
            document_index=document_index,
            Loader=Loader,
        )
        document_index += 1


def inspect_route_stream(
    source: ChunkLike,
    *,
    Loader: type = SafeLoader,
) -> List[DocumentReport]:
    """Parse a complete YAML stream while isolating invalid documents."""
    return list(iter_route_reports([source], Loader=Loader))


class RoutingStreamImporter:
    """Push chunks into a bounded stream and receive completed documents."""

    def __init__(self, *, Loader: type = SafeLoader) -> None:
        self.Loader = Loader
        self.framer = DocumentFramer()
        self.document_count = 0

    def feed(self, chunk: ChunkLike) -> List[DocumentReport]:
        reports: List[DocumentReport] = []
        for frame in self.framer.feed(chunk):
            reports.append(
                analyze_document(
                    frame,
                    document_index=self.document_count,
                    Loader=self.Loader,
                )
            )
            self.document_count += 1
        return reports

    def finish(self) -> List[DocumentReport]:
        reports: List[DocumentReport] = []
        for frame in self.framer.finish():
            reports.append(
                analyze_document(
                    frame,
                    document_index=self.document_count,
                    Loader=self.Loader,
                )
            )
            self.document_count += 1
        return reports

    def consume(self, chunks: Iterable[ChunkLike]) -> Iterator[DocumentReport]:
        for chunk in chunks:
            yield from self.feed(chunk)
        yield from self.finish()


RouteImportService = RoutingStreamImporter
YAMLRouteImporter = RoutingStreamImporter


class ChunkEventStream:
    """File-like adapter which returns caller-supplied chunks to PyYAML."""

    def __init__(
        self,
        chunks: Iterable[ChunkLike],
        name: str = "<byte string>",
    ) -> None:
        self._chunks = iter(chunks)
        self._pending = b""
        self.name = name

    def read(self, size: int = -1) -> bytes:
        if self._pending:
            data = self._pending
            self._pending = b""
        else:
            try:
                chunk = next(self._chunks)
            except StopIteration:
                return b""
            data = as_bytes(chunk)

        if isinstance(size, int) and size >= 0 and len(data) > size:
            self._pending = data[size:]
            data = data[:size]
        return data


def iter_chunk_events(
    chunks: Iterable[ChunkLike],
    *,
    Loader: type = SafeLoader,
) -> Iterator[Any]:
    """Yield PyYAML events from chunks with the same marks as one read."""
    if isinstance(chunks, (str, bytes, bytearray, memoryview)):
        chunks = [chunks]

    stream = ChunkEventStream(chunks)
    loader = Loader(stream)
    try:
        while loader.check_event():
            yield loader.get_event()
    finally:
        loader.dispose()


def chunk_events(
    chunks: Iterable[ChunkLike],
    *,
    Loader: type = SafeLoader,
) -> List[Any]:
    return list(iter_chunk_events(chunks, Loader=Loader))


def main(argv: Optional[List[str]] = None) -> int:
    """Read a YAML byte stream in <=103-byte reads and emit JSONL reports."""
    if argv is not None:
        raise SystemExit("route_import does not accept command-line arguments")

    importer = RoutingStreamImporter()
    output = sys.stdout
    while True:
        chunk = sys.stdin.buffer.read(103)
        if not chunk:
            break
        for report in importer.feed(chunk):
            output.write(
                json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True)
            )
            output.write("\n")
    for report in importer.finish():
        output.write(json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True))
        output.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
