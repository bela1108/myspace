"""Incremental JSON patch generation for streamed text.

The cumulative JSON parser re-parses the entire accumulated document after every
chunk. That is convenient for small payloads, but it is quadratic in the stream
length and it publishes intermediate scalar values that later change. In
particular, a partial number such as `1` may become `1e-7`, so consumers that
count the first observed value can disagree even when the final documents match.

This module decodes JSON once, in a single forward pass, and emits JSON Patch
operations as values become available. Numbers are held back until a delimiter
seals them (or the stream ends), so each number is committed exactly once. Other
values keep the progressive behavior users expect from streaming text parsers.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

_JSON_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")

_WHITESPACE = frozenset(" \t\r\n")
_NUMBER_CHARS = frozenset("0123456789+-.eE")
_LITERAL_VALUES: dict[str, Any] = {"true": True, "false": False, "null": None}

_ROOT = 0
_EXPECT_VALUE = 1
_OBJECT_KEY = 2
_OBJECT_COLON = 3
_OBJECT_COMMA = 4
_ARRAY_VALUE = 5
_ARRAY_COMMA = 6
_STRING = 7
_NUMBER = 8
_LITERAL = 9
_DONE = 10


def _pointer(path: tuple[str | int, ...]) -> str:
    """Render a path tuple as an RFC 6901 JSON Pointer."""
    return "".join(
        "/" + str(part).replace("~", "~0").replace("/", "~1") for part in path
    )


def _decode_string_fragment(raw: list[str]) -> str:
    """Decode the complete prefix of a JSON string that is still in progress."""
    text = "".join(raw)
    # A raw newline is not valid inside JSON strings, but streamed model output
    # frequently contains one. Escape it the same way partial parsing does.
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    while True:
        try:
            return json.loads(f'"{text}"', strict=False)
        except json.JSONDecodeError:
            if not text:
                return ""
            # The tail is an incomplete escape or unicode escape. Drop one
            # character and retry; this runs only at a chunk boundary.
            text = text[:-1]


@dataclass
class _Frame:
    kind: str
    value: dict[str, Any] | list[Any]
    path: tuple[str | int, ...]
    key: str | None = None


@dataclass
class _Placement:
    """Where a just-started value lives in the document."""

    op: str
    path: tuple[str | int, ...]
    root: bool = False
    parent: _Frame | None = None
    key: str | None = None
    index: int | None = None


@dataclass
class _StringScan:
    is_key: bool
    raw: list[str] = field(default_factory=list)
    placement: _Placement | None = None
    last_preview: str = ""
    parent: _Frame | None = None
    escaped: bool = False


@dataclass(frozen=True)
class JsonStreamPatchEvent:
    """A patch operation plus whether the value it carries is final."""

    op: str
    """The JSON Patch operation type."""

    path: str
    """The JSON Pointer path targeted by the operation."""

    value: Any
    """The value carried by the operation."""

    committed: bool
    """Whether the value is sealed or is still a retractable preview."""

    def as_patch(self, *, mark_preview: bool = True) -> dict[str, Any]:
        """Return the operation as a JSON Patch dictionary.

        Args:
            mark_preview: Add a `preview` member when the value is not final.
                JSON Patch consumers ignore unknown members; consumers that care
                can use it to retract a preview before applying later patches.

        Returns:
            A JSON Patch operation dictionary.
        """
        patch: dict[str, Any] = {"op": self.op, "path": self.path, "value": self.value}
        if mark_preview and not self.committed:
            patch["preview"] = True
        return patch


class JsonStreamPatchParser:
    """Incrementally turn streamed JSON text into JSON Patch operations.

    The parser is deliberately single-pass: it retains only the current value
    being scanned and the document built so far, never the full source text.
    Numbers are committed only when a delimiter or end-of-stream seals them.

    Args:
        previews: Whether :meth:`feed_events` should include retractable
            previews. Numeric previews are only exposed through event feeds and
            are always marked `committed=False`; plain patch feeds wait for a
            delimiter before reporting a number. :meth:`feed` continues to
            return progressive string and container patches for compatibility
            with streamed output.
    """

    def __init__(self, *, previews: bool = False) -> None:
        """Create a parser.

        Args:
            previews: Whether event feeds include retractable previews.
        """
        self._previews = previews
        self._state = _ROOT
        self._root: Any = None
        self._root_started = False
        self._prefix_has_text = False
        self._stack: list[_Frame] = []
        self._string: _StringScan | None = None
        self._number: list[str] | None = None
        self._number_preview: Any = None
        self._literal: list[str] | None = None
        self._literal_target: str | None = None
        self._collect_events = False
        self._patches: list[dict[str, Any]] = []
        self._events: list[JsonStreamPatchEvent] = []
        self._finished = False

    @property
    def document(self) -> Any:
        """The document assembled so far, including retractable previews."""
        return self._root

    @property
    def is_complete(self) -> bool:
        """Whether the root value has been fully sealed."""
        return self._root_started and self._state == _DONE

    @property
    def is_started(self) -> bool:
        """Whether a JSON root value has been found in the stream."""
        return self._root_started

    def feed(self, chunk: str) -> list[dict[str, Any]]:
        """Consume a text chunk and return JSON Patch operations.

        Numbers are only reported once a delimiter seals them. String and
        container values retain the progressive updates expected by existing
        streaming consumers.

        Args:
            chunk: The next piece of JSON text.

        Returns:
            JSON Patch operations for values that became known or changed.
        """
        return self._feed(chunk, events=False)

    def feed_events(self, chunk: str) -> list[JsonStreamPatchEvent]:
        """Consume a text chunk and return operations with commit state.

        Args:
            chunk: The next piece of JSON text.

        Returns:
            Patch events, including retractable previews when enabled.
        """
        self._feed(chunk, events=True)
        return self._take_events()

    def finish(self) -> list[dict[str, Any]]:
        """Seal the stream and return the remaining final patch operations.

        Returns:
            JSON Patch operations produced while sealing the stream.
        """
        self._seal()
        return self._take_patches()

    def finish_events(self) -> list[JsonStreamPatchEvent]:
        """Seal the stream and return the remaining patch events.

        Returns:
            Patch events produced while sealing the stream, including previews
            when enabled.
        """
        self._collect_events = True
        self._seal()
        return self._take_events()

    def _feed(self, chunk: str, *, events: bool) -> list[dict[str, Any]]:
        if self._finished:
            return []
        self._collect_events = events
        self._patches = []
        self._events = []
        for char in chunk:
            self._consume(char)
        self._refresh_string_preview()
        return self._take_patches()

    def _seal(self) -> None:
        if self._finished:
            return
        if self._string is not None:
            self._finish_string(eof=True)
        elif self._number is not None:
            self._finish_number()
        elif self._literal is not None:
            self._finish_literal()
        self._finished = True

    def _take_patches(self) -> list[dict[str, Any]]:
        patches, self._patches = self._patches, []
        return patches

    def _take_events(self) -> list[JsonStreamPatchEvent]:
        events, self._events = self._events, []
        return events

    def _emit(
        self,
        op: str,
        path: tuple[str | int, ...],
        value: Any,
        *,
        committed: bool,
    ) -> None:
        pointer = _pointer(path)
        # Containers are emitted while still empty and then mutated in place as
        # their children arrive. Snapshot them so earlier patches stay valid.
        emitted = copy.deepcopy(value) if isinstance(value, (dict, list)) else value
        if self._collect_events:
            self._events.append(
                JsonStreamPatchEvent(
                    op=op, path=pointer, value=emitted, committed=committed
                )
            )
        elif committed or not self._previews:
            self._patches.append({"op": op, "path": pointer, "value": emitted})

    def _place_value(self, value: Any) -> _Placement:
        if not self._stack:
            self._root = value
            self._root_started = True
            return _Placement(op="replace", path=(), root=True)
        frame = self._stack[-1]
        if frame.kind == "object":
            key = frame.key
            if key is None:
                msg = "object value has no key"
                raise ValueError(msg)
            op = "replace" if key in frame.value else "add"
            frame.value[key] = value
            child_path = (*frame.path, key)
            return _Placement(op=op, path=child_path, parent=frame, key=key)
        index = len(frame.value)
        frame.value.append(value)
        child_path = (*frame.path, index)
        return _Placement(op="add", path=child_path, parent=frame, index=index)

    def _set_placement(self, placement: _Placement, value: Any) -> None:
        if placement.root:
            self._root = value
        elif placement.parent is not None:
            if placement.parent.kind == "object":
                if placement.key is not None:
                    placement.parent.value[placement.key] = value
            elif placement.index is not None:
                placement.parent.value[placement.index] = value

    def _after_value_state(self) -> int:
        if not self._stack:
            return _DONE
        return _OBJECT_COMMA if self._stack[-1].kind == "object" else _ARRAY_COMMA

    def _consume(self, char: str) -> None:
        state = self._state
        if state == _DONE:
            return
        if state == _ROOT:
            self._consume_root(char)
        elif state == _EXPECT_VALUE:
            self._consume_value(char)
        elif state == _OBJECT_KEY:
            self._consume_object_key(char)
        elif state == _OBJECT_COLON:
            if char in _WHITESPACE:
                return
            if char == ":":
                self._state = _EXPECT_VALUE
            else:
                self._state = _OBJECT_COMMA
        elif state == _OBJECT_COMMA:
            self._consume_comma_or_end(char, closer="}", next_state=_OBJECT_KEY)
        elif state == _ARRAY_VALUE:
            if char in _WHITESPACE:
                return
            if char == "]":
                self._close_container("]")
            else:
                self._consume_value(char)
        elif state == _ARRAY_COMMA:
            self._consume_comma_or_end(char, closer="]", next_state=_ARRAY_VALUE)
        elif state == _STRING:
            self._consume_string(char)
        elif state == _NUMBER:
            self._consume_number(char)
        elif state == _LITERAL:
            self._consume_literal(char)

    def _consume_root(self, char: str) -> None:
        if char in _WHITESPACE:
            return
        if char in "{[":
            self._consume_value(char)
            return
        if not self._prefix_has_text and (char == '"' or char in "-0123456789tfn"):
            self._consume_value(char)
            return
        self._prefix_has_text = True

    def _consume_value(self, char: str) -> None:
        if char in _WHITESPACE:
            return
        if char == "{":
            self._open_container("object")
        elif char == "[":
            self._open_container("array")
        elif char == '"':
            self._start_string(is_key=False)
        elif char == "-" or char.isdigit():
            self._start_number(char)
        elif char in "tfn":
            self._start_literal(char)
        else:
            self._state = self._after_value_state()

    def _open_container(self, kind: str) -> None:
        value: dict[str, Any] | list[Any] = {} if kind == "object" else []
        placement = self._place_value(value)
        self._emit(placement.op, placement.path, value, committed=False)
        self._stack.append(_Frame(kind=kind, value=value, path=placement.path))
        self._state = _OBJECT_KEY if kind == "object" else _ARRAY_VALUE

    def _close_container(self, char: str) -> None:
        if not self._stack:
            self._state = _DONE
            return
        frame = self._stack[-1]
        expected = "}" if frame.kind == "object" else "]"
        if char != expected:
            return
        self._stack.pop()
        if self._collect_events and not frame.value:
            self._emit("replace", frame.path, frame.value, committed=True)
        self._state = self._after_value_state()

    def _consume_object_key(self, char: str) -> None:
        if char in _WHITESPACE:
            return
        if char == '"':
            self._start_string(is_key=True)
        elif char == "}":
            self._close_container("}")

    def _consume_comma_or_end(self, char: str, *, closer: str, next_state: int) -> None:
        if char in _WHITESPACE:
            return
        if char == ",":
            self._state = next_state
        elif char == closer:
            self._close_container(closer)

    def _start_string(self, *, is_key: bool) -> None:
        parent = self._stack[-1] if self._stack else None
        placement: _Placement | None = None
        if not is_key:
            placement = self._place_value("")
            self._emit(placement.op, placement.path, "", committed=False)
        self._string = _StringScan(
            is_key=is_key,
            placement=placement,
            last_preview="",
            parent=parent,
        )
        self._state = _STRING

    def _consume_string(self, char: str) -> None:
        scan = self._string
        if scan is None:
            return
        if scan.escaped:
            scan.raw.append(char)
            scan.escaped = False
        elif char == "\\":
            scan.raw.append(char)
            scan.escaped = True
        elif char == '"':
            self._finish_string(eof=False)
        else:
            scan.raw.append(char)

    def _refresh_string_preview(self) -> None:
        scan = self._string
        if scan is None or scan.is_key or scan.placement is None:
            return
        current = _decode_string_fragment(scan.raw)
        if current == scan.last_preview:
            return
        self._set_placement(scan.placement, current)
        self._emit("replace", scan.placement.path, current, committed=False)
        scan.last_preview = current

    def _finish_string(self, *, eof: bool) -> None:
        scan = self._string
        if scan is None:
            return
        current = _decode_string_fragment(scan.raw)
        self._string = None
        if scan.is_key:
            if scan.parent is not None:
                scan.parent.key = current
            self._state = _OBJECT_COLON
            return
        if scan.placement is not None:
            self._set_placement(scan.placement, current)
            if self._collect_events or current != scan.last_preview:
                self._emit("replace", scan.placement.path, current, committed=True)
        self._state = self._after_value_state()
        if eof:
            self._state = _DONE if not self._stack else self._state

    def _start_number(self, char: str) -> None:
        self._number = [char]
        self._number_preview = None
        self._state = _NUMBER
        self._emit_number_preview()

    def _consume_number(self, char: str) -> None:
        number = self._number
        if number is None:
            return
        if char in _NUMBER_CHARS:
            number.append(char)
            self._emit_number_preview()
            return
        self._finish_number()
        self._consume(char)

    def _finish_number(self) -> None:
        number = self._number
        if number is None:
            return
        token = "".join(number)
        self._number = None
        if _JSON_NUMBER_RE.fullmatch(token):
            value = json.loads(token)
            placement = self._place_value(value)
            self._set_placement(placement, value)
            self._emit(placement.op, placement.path, value, committed=True)
        self._number_preview = None
        self._state = self._after_value_state()

    def _emit_number_preview(self) -> None:
        """Report a retractable preview of the number collected so far."""
        if not self._previews or not self._collect_events or self._number is None:
            return
        token = "".join(self._number)
        value = _partial_number_value(token)
        if value is None or value == self._number_preview:
            return
        self._number_preview = value
        placement = self._preview_placement()
        self._emit(placement.op, placement.path, value, committed=False)

    def _preview_placement(self) -> _Placement:
        if not self._stack:
            return _Placement(op="replace", path=(), root=True)
        frame = self._stack[-1]
        if frame.kind == "object":
            key = frame.key
            if key is None:
                return _Placement(op="add", path=(*frame.path, ""))
            op = "replace" if key in frame.value else "add"
            return _Placement(op=op, path=(*frame.path, key), parent=frame, key=key)
        index = len(frame.value)
        return _Placement(
            op="add", path=(*frame.path, index), parent=frame, index=index
        )

    def _start_literal(self, char: str) -> None:
        self._literal = [char]
        self._literal_target = _literal_target(char)
        self._state = _LITERAL

    def _consume_literal(self, char: str) -> None:
        literal = self._literal
        target = self._literal_target
        if literal is None or target is None:
            return
        candidate = "".join(literal) + char
        if target.startswith(candidate):
            literal.append(char)
            if candidate == target:
                self._finish_literal()
            return
        self._literal = None
        self._literal_target = None
        self._state = self._after_value_state()
        self._consume(char)

    def _finish_literal(self) -> None:
        literal = self._literal
        target = self._literal_target
        if literal is None or target is None:
            return
        token = "".join(literal)
        self._literal = None
        self._literal_target = None
        if token == target:
            value = _LITERAL_VALUES[token]
            placement = self._place_value(value)
            self._emit(placement.op, placement.path, value, committed=True)
        self._state = self._after_value_state()


def _literal_target(char: str) -> str | None:
    for target in _LITERAL_VALUES:
        if target.startswith(char):
            return target
    return None


def _partial_number_value(token: str) -> int | float | None:
    """Return the longest complete numeric prefix of a number token.

    `-0` is represented as `-0.0` so a preview keeps the sign that the
    eventual float (for example `-0.0`) will have.
    """
    for end in range(len(token), 0, -1):
        candidate = token[:end]
        if _JSON_NUMBER_RE.fullmatch(candidate):
            if candidate == "-0":
                return -0.0
            value = json.loads(candidate)
            if isinstance(value, (int, float)):
                return value
    return None


def stream_json_patches(
    chunks: Iterable[str], *, previews: bool = False
) -> Iterator[dict[str, Any]]:
    """Yield JSON Patch operations for an iterable of streamed text chunks.

    Args:
        chunks: An iterable of text chunks.
        previews: Whether to include retractable preview operations. Preview
            operations carry an extra `preview` member that JSON Patch
            consumers can ignore or use to retract the value.

    Yields:
        JSON Patch operation dictionaries.
    """
    parser = JsonStreamPatchParser(previews=previews)
    for chunk in chunks:
        if previews:
            for event in parser.feed_events(chunk):
                yield event.as_patch()
        else:
            yield from parser.feed(chunk)
    if previews:
        for event in parser.finish_events():
            yield event.as_patch()
    else:
        yield from parser.finish()


# Friendly aliases for callers that prefer a different noun order.
StreamingJsonPatchParser = JsonStreamPatchParser
JsonPatchStream = JsonStreamPatchParser
JsonStreamParser = JsonStreamPatchParser


__all__ = [
    "JsonPatchStream",
    "JsonStreamParser",
    "JsonStreamPatchEvent",
    "JsonStreamPatchParser",
    "StreamingJsonPatchParser",
    "stream_json_patches",
]
