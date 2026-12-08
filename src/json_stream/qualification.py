"""Order-independent qualification gates for streaming approval records.

The parser in this module is intentionally incremental at byte granularity.
Large string values are forwarded through bounded buffers and optionally
spilled to a private temporary file, so a six MiB explanation placed before
or after a qualification field does not force the gate to materialise the
whole record.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple, Union


ALLOWED = "allowed"
DENIED = "denied"
PENDING = "pending"

IDENTITY_KEYS = (
    "id",
    "record_id",
    "approval_id",
    "case_id",
    "scope_id",
    "request_id",
    "batch_id",
    "seq",
    "index",
)

QUALIFICATION_KEYS = (
    "qualification",
    "qualification_status",
    "qualified",
    "is_qualified",
    "eligibility",
    "eligible",
    "authorization",
    "authorisation",
    "authorized",
    "authorised",
    "approval",
    "approved",
    "approval_status",
    "grant",
    "granted",
    "permission",
    "permitted",
    "consent",
    "ok",
)

CONTENT_KEYS = (
    "explanation",
    "explanations",
    "notice",
    "notices",
    "description",
    "descriptions",
    "body",
    "statement",
    "statements",
    "details",
    "detail",
    "reason",
    "reasons",
    "note",
    "notes",
    "summary",
    "content",
    "text",
    "message",
)

SAFE_METADATA_KEYS = IDENTITY_KEYS + (
    "public",
    "public_score",
    "score",
    "title",
    "schema_version",
    "version",
    "source",
    "source_id",
    "created_at",
    "updated_at",
    "committed_at",
)

PRIVATE_KEYS = (
    "private",
    "internal",
    "reviewer_only",
    "review_notes",
    "internal_notes",
    "secret",
    "secrets",
    "credentials",
    "access_token",
    "authorization_token",
)

_ALLOWED_WORDS = {
    "true",
    "1",
    "yes",
    "y",
    "ok",
    "pass",
    "passed",
    "approved",
    "allow",
    "allowed",
    "grant",
    "granted",
    "qualified",
    "eligible",
    "authorized",
    "authorised",
    "formal",
    "confirmed",
    "verified",
}
_DENIED_WORDS = {
    "false",
    "0",
    "no",
    "n",
    "rejected",
    "reject",
    "denied",
    "deny",
    "refused",
    "forbidden",
    "unauthorized",
    "unauthorised",
    "unqualified",
    "ineligible",
    "not_qualified",
    "revoked",
    "expired",
}
_PENDING_WORDS = {
    "pending",
    "review",
    "reviewing",
    "in_review",
    "manual",
    "unknown",
    "uncertain",
    "waiting",
    "missing",
    "incomplete",
    "provisional",
    "conditional",
    "needs_evidence",
}

Source = Union[Iterable[Union[bytes, str]], bytes, str, Any]


@dataclass(frozen=True)
class QualificationPolicy:
    qualification_keys: Tuple[str, ...] = QUALIFICATION_KEYS
    content_keys: Tuple[str, ...] = CONTENT_KEYS
    metadata_keys: Tuple[str, ...] = SAFE_METADATA_KEYS
    private_keys: Tuple[str, ...] = PRIVATE_KEYS
    inline_limit: int = 65536
    string_flush_chars: int = 8192
    spool_directory: Optional[str] = None
    require_formal_evidence: bool = False


@dataclass(frozen=True)
class Decision:
    status: str
    reasons: Tuple[str, ...] = ()
    value: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "reasons": list(self.reasons),
            "value": self.value,
        }


class SpilledText:
    """A bounded-memory text field backed by a private spool file."""

    def __init__(self, directory: Optional[str] = None, max_size: int = 65536) -> None:
        self._file = tempfile.SpooledTemporaryFile(max_size=max_size, mode="w+b", dir=directory)
        self.size = 0
        self._digest = hashlib.sha256()

    def write_text(self, text: str) -> None:
        data = text.encode("utf-8")
        self._file.write(data)
        self.size += len(data)
        self._digest.update(data)

    def finish(self) -> None:
        self._file.seek(0)

    @property
    def sha256(self) -> str:
        return self._digest.hexdigest()

    def read_text(self) -> str:
        self._file.seek(0)
        return self._file.read().decode("utf-8")

    def iter_bytes(self, chunk_size: int = 65536) -> Iterator[bytes]:
        self._file.seek(0)
        while True:
            chunk = self._file.read(chunk_size)
            if not chunk:
                break
            yield chunk

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "SpilledText":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<SpilledText {self.size} bytes sha256={self.sha256[:12]}>"


class _FieldBuffer:
    def __init__(self, key: str, policy: QualificationPolicy) -> None:
        self.key = key
        self.policy = policy
        self._parts: List[str] = []
        self._chars = 0
        self.spill: Optional[SpilledText] = None

    def write(self, text: str) -> None:
        if self.spill is not None:
            self.spill.write_text(text)
            return
        self._parts.append(text)
        self._chars += len(text)
        if self._chars > self.policy.inline_limit:
            self.spill = SpilledText(self.policy.spool_directory, self.policy.inline_limit)
            for part in self._parts:
                self.spill.write_text(part)
            self._parts.clear()

    def finish(self) -> Union[str, SpilledText]:
        if self.spill is not None:
            self.spill.finish()
            return self.spill
        return "".join(self._parts)

    def close(self) -> None:
        if self.spill is not None:
            self.spill.close()


@dataclass
class PublicRecord:
    index: int
    status: str
    reasons: Tuple[str, ...]
    source_order: Tuple[str, ...]
    visible_fields: Dict[str, Any]
    withheld_fields: Tuple[str, ...] = ()
    record_id: Optional[Union[str, int]] = None
    truncated: bool = False
    error: Optional[str] = None
    qualification: Any = None

    def read_field(self, key: str) -> Any:
        value = self.visible_fields[key]
        if isinstance(value, SpilledText):
            return value.read_text()
        return value

    def iter_field_bytes(self, key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        value = self.visible_fields[key]
        if isinstance(value, SpilledText):
            yield from value.iter_bytes(chunk_size)
        else:
            yield str(value).encode("utf-8")

    def to_dict(self, materialize_large: bool = False) -> Dict[str, Any]:
        fields: Dict[str, Any] = {}
        for key, value in self.visible_fields.items():
            if isinstance(value, SpilledText):
                if materialize_large:
                    fields[key] = value.read_text()
                else:
                    fields[key] = {
                        "type": "streamed_text",
                        "bytes": value.size,
                        "sha256": value.sha256,
                    }
            else:
                fields[key] = value
        return {
            "index": self.index,
            "record_id": self.record_id,
            "status": self.status,
            "reasons": list(self.reasons),
            "source_order": list(self.source_order),
            "visible_fields": fields,
            "withheld_fields": list(self.withheld_fields),
            "truncated": self.truncated,
            "error": self.error,
            "qualification": self.qualification,
        }

    def close(self) -> None:
        for value in self.visible_fields.values():
            if isinstance(value, SpilledText):
                value.close()


def classify_qualification_value(value: Any, policy: Optional[QualificationPolicy] = None) -> Decision:
    policy = policy or QualificationPolicy()
    if value is None:
        return Decision(PENDING, ("missing_qualification",), None)
    if isinstance(value, bool):
        status = ALLOWED if value else DENIED
        return Decision(status, (f"qualification_{status}",), value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value == 1:
            return Decision(ALLOWED, ("qualification_allowed",), value)
        if value == 0:
            return Decision(DENIED, ("qualification_denied",), value)
        return Decision(PENDING, ("unknown_qualification_value",), value)
    if isinstance(value, str):
        token = value.strip().lower().replace("-", "_").replace(" ", "_")
        if token in _ALLOWED_WORDS:
            return Decision(ALLOWED, ("qualification_allowed",), value)
        if token in _DENIED_WORDS:
            return Decision(DENIED, ("qualification_denied",), value)
        if token in _PENDING_WORDS:
            return Decision(PENDING, ("qualification_under_review",), value)
        return Decision(PENDING, ("unknown_qualification_value",), value)
    if isinstance(value, Mapping):
        for key in (
            "qualification",
            "qualification_status",
            "status",
            "state",
            "decision",
            "result",
            "verdict",
            "approval",
        ):
            if key in value:
                decision = classify_qualification_value(value[key], policy)
                formal = value.get("formal", value.get("official", value.get("verified")))
                if decision.status == ALLOWED and formal is False:
                    return Decision(PENDING, ("qualification_not_formal",), value)
                if decision.status == ALLOWED and policy.require_formal_evidence and not _has_evidence(value):
                    return Decision(PENDING, ("missing_formal_evidence",), value)
                return decision
        if "qualified" in value:
            return classify_qualification_value(value["qualified"], policy)
        if policy.require_formal_evidence and not _has_evidence(value):
            return Decision(PENDING, ("missing_formal_evidence",), value)
        return Decision(PENDING, ("unknown_qualification_value",), value)
    if isinstance(value, (list, tuple)):
        decisions = [classify_qualification_value(item, policy) for item in value]
        statuses = {item.status for item in decisions}
        reasons = tuple(dict.fromkeys(reason for item in decisions for reason in item.reasons))
        if ALLOWED in statuses and DENIED in statuses:
            return Decision(PENDING, ("conflicting_qualification",) + reasons, value)
        if PENDING in statuses:
            return Decision(PENDING, reasons or ("qualification_under_review",), value)
        if statuses == {ALLOWED}:
            return Decision(ALLOWED, reasons or ("qualification_allowed",), value)
        if statuses == {DENIED}:
            return Decision(DENIED, reasons or ("qualification_denied",), value)
    return Decision(PENDING, ("unknown_qualification_value",), value)


def _has_evidence(value: Mapping[str, Any]) -> bool:
    return any(
        value.get(key) not in (None, False, "", [], {})
        for key in ("evidence", "proof", "certificate", "credential", "evidence_id", "certificate_id", "source")
    )


def evaluate_qualifications(observations: List[Tuple[str, Any]], policy: QualificationPolicy) -> Decision:
    if not observations:
        return Decision(PENDING, ("missing_qualification",), None)
    decisions = [classify_qualification_value(value, policy) for _, value in observations]
    statuses = [decision.status for decision in decisions]
    reasons = tuple(dict.fromkeys(reason for decision in decisions for reason in decision.reasons))
    if ALLOWED in statuses and DENIED in statuses:
        return Decision(PENDING, ("conflicting_qualification",) + reasons, observations)
    if PENDING in statuses:
        return Decision(PENDING, reasons or ("qualification_under_review",), observations)
    if all(status == ALLOWED for status in statuses):
        return Decision(ALLOWED, reasons or ("qualification_allowed",), observations)
    return Decision(DENIED, reasons or ("qualification_denied",), observations)


class _DraftRecord:
    def __init__(self, index: int) -> None:
        self.index = index
        self.order: List[str] = []
        self.fields: Dict[str, Any] = {}
        self.buffers: Dict[str, _FieldBuffer] = {}
        self.observations: List[Tuple[str, Any]] = []

    def add_scalar(self, key: str, value: Any, policy: QualificationPolicy) -> None:
        if key not in self.fields and key not in self.buffers:
            self.order.append(key)
        self.fields[key] = value
        if key in policy.qualification_keys:
            self.observations.append((key, value))

    def buffer_for(self, key: str, policy: QualificationPolicy) -> _FieldBuffer:
        if key not in self.buffers:
            self.buffers[key] = _FieldBuffer(key, policy)
            if key not in self.order:
                self.order.append(key)
        return self.buffers[key]

    def finish_string(self, key: str, policy: QualificationPolicy) -> None:
        buffer = self.buffers.pop(key, None)
        if buffer is None:
            return
        value = buffer.finish()
        self.fields[key] = value
        if key in policy.qualification_keys:
            self.observations.append((key, value))


def _record_id(draft: _DraftRecord) -> Optional[Union[str, int]]:
    for key in IDENTITY_KEYS:
        value = draft.fields.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and value != "":
            return value
    return None


def build_public_record(
    draft: _DraftRecord, policy: QualificationPolicy, *, truncated: bool = False, error: Optional[str] = None
) -> PublicRecord:
    for key in list(draft.buffers):
        draft.finish_string(key, policy)

    decision = evaluate_qualifications(draft.observations, policy)
    status = PENDING if truncated else decision.status
    reasons = list(decision.reasons)
    if truncated:
        reasons.append("input_closed_before_record_complete")
    if error:
        reasons.append("parser_error")

    visible: Dict[str, Any] = {}
    withheld: List[str] = []
    metadata_keys = set(policy.metadata_keys) | set(policy.qualification_keys)

    for key in draft.order:
        value = draft.fields.get(key)
        if status == ALLOWED:
            if key in policy.private_keys:
                withheld.append(key)
                if isinstance(value, SpilledText):
                    value.close()
                continue
            visible[key] = value
            continue

        if key in metadata_keys and not isinstance(value, SpilledText):
            visible[key] = value
        else:
            withheld.append(key)
            if isinstance(value, SpilledText):
                value.close()

    visible_sorted = {key: visible[key] for key in sorted(visible)}
    return PublicRecord(
        index=draft.index,
        status=status,
        reasons=tuple(dict.fromkeys(reasons)),
        source_order=tuple(draft.order),
        visible_fields=visible_sorted,
        withheld_fields=tuple(withheld),
        record_id=_record_id(draft),
        truncated=truncated,
        error=error,
        qualification=decision.value,
    )


class _JSONEventParser:
    """Small chunk-boundary-safe JSON event parser for flat approval records."""

    def __init__(self, string_flush_chars: int = 8192) -> None:
        self.string_flush_chars = string_flush_chars
        self.state = "ws"
        self.stack: List[Dict[str, Any]] = []
        self.events: List[Tuple[Any, ...]] = []
        self.key_chars: List[str] = []
        self.string_chars: List[str] = []
        self.string_path: Tuple[Union[str, int], ...] = ()
        self.string_is_key = False
        self.decoder: Optional[codecs.IncrementalDecoder] = None
        self.token = bytearray()
        self.scalar_path: Tuple[Union[str, int], ...] = ()
        self.unicode_hex = ""
        self.surrogate_high: Optional[int] = None

    def feed(self, chunk: Union[bytes, str]) -> List[Tuple[Any, ...]]:
        self.events = []
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        for byte in chunk:
            self._byte(byte)
        return self.events

    def finish(self) -> List[Tuple[Any, ...]]:
        self.events = []
        if self.state in ("number", "literal"):
            self._complete_scalar()
        if self.state in (
            "key_string",
            "value_string",
            "string_escape",
            "unicode_hex",
            "unicode_surrogate_escape",
            "unicode_surrogate_u",
            "unicode_surrogate_hex",
        ):
            raise ValueError("Unterminated JSON string at end of input")
        if self.stack:
            kind = self.stack[-1]["kind"]
            raise ValueError(f"Unterminated JSON {kind} at end of input")
        if self.decoder is not None:
            self.decoder.decode(b"", final=True)
        return self.events

    def _emit(self, event: Tuple[Any, ...]) -> None:
        self.events.append(event)

    def _value_path(self) -> Tuple[Union[str, int], ...]:
        if not self.stack:
            return ()
        frame = self.stack[-1]
        if frame["kind"] == "object":
            key = frame.get("pending_key")
            return frame["path"] + ((key,) if key is not None else ())
        return frame["path"] + (frame["index"],)

    def _byte(self, byte: int) -> None:
        state = self.state
        if state == "ws":
            self._ws_byte(byte)
        elif state in ("key_string", "value_string"):
            self._string_byte(byte)
        elif state == "string_escape":
            self._escape_byte(byte)
        elif state == "unicode_hex":
            self._unicode_hex_byte(byte, low=False)
        elif state == "unicode_surrogate_escape":
            if byte != ord("\\"):
                raise ValueError("Expected escape before UTF-16 surrogate pair")
            self.state = "unicode_surrogate_u"
        elif state == "unicode_surrogate_u":
            if byte != ord("u"):
                raise ValueError("Expected unicode escape for UTF-16 surrogate pair")
            self.unicode_hex = ""
            self.state = "unicode_surrogate_hex"
        elif state == "unicode_surrogate_hex":
            self._unicode_hex_byte(byte, low=True)
        elif state in ("number", "literal"):
            self._token_byte(byte)
        else:
            raise ValueError(f"Unexpected parser state {state}")

    def _ws_byte(self, byte: int) -> None:
        if byte in (32, 9, 10, 13):
            return
        if byte == ord("{"):
            self._open_container("object")
        elif byte == ord("["):
            self._open_container("array")
        elif byte == ord("}"):
            self._close_container("object")
        elif byte == ord("]"):
            self._close_container("array")
        elif byte == ord(":"):
            if not self.stack or self.stack[-1]["kind"] != "object" or self.stack[-1].get("pending_key") is None:
                raise ValueError("Unexpected colon in JSON object")
            self.stack[-1]["expect"] = "value"
        elif byte == ord(","):
            if not self.stack:
                raise ValueError("Unexpected comma outside JSON container")
            frame = self.stack[-1]
            if frame["kind"] == "object":
                frame["expect"] = "key"
                frame["pending_key"] = None
            elif frame["expect"] != "value":
                raise ValueError("Unexpected comma in JSON array")
        elif byte == ord('"'):
            self._start_string()
        elif 48 <= byte <= 57 or byte == ord("-"):
            self.scalar_path = self._value_path()
            self.token = bytearray([byte])
            self.state = "number"
        elif byte in (ord("t"), ord("f"), ord("n")):
            self.scalar_path = self._value_path()
            self.token = bytearray([byte])
            self.state = "literal"
        else:
            raise ValueError(f"Invalid JSON byte {byte!r}")

    def _open_container(self, kind: str) -> None:
        path = self._value_path()
        self._emit((f"{kind}_start", path))
        if kind == "object":
            frame = {"kind": kind, "path": path, "expect": "key", "pending_key": None}
        else:
            frame = {"kind": kind, "path": path, "expect": "value", "index": 0}
        self.stack.append(frame)

    def _close_container(self, kind: str) -> None:
        if not self.stack or self.stack[-1]["kind"] != kind:
            raise ValueError(f"Unmatched closing {kind}")
        frame = self.stack.pop()
        self._emit((f"{kind}_end", frame["path"]))
        if self.stack:
            parent = self.stack[-1]
            if parent["kind"] == "object":
                parent["expect"] = "separator"
                parent["pending_key"] = None
            else:
                parent["index"] += 1

    def _start_string(self) -> None:
        frame = self.stack[-1] if self.stack else None
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        if frame is not None and frame["kind"] == "object" and frame["expect"] == "key":
            self.string_is_key = True
            self.key_chars = []
            self.state = "key_string"
        else:
            self.string_is_key = False
            self.string_path = self._value_path()
            self.string_chars = []
            self.state = "value_string"

    def _append_string_char(self, char: str) -> None:
        if self.string_is_key:
            self.key_chars.append(char)
            return
        self.string_chars.append(char)
        if len(self.string_chars) >= self.string_flush_chars:
            text = "".join(self.string_chars)
            self.string_chars.clear()
            self._emit(("string_chunk", self.string_path, text, False))

    def _string_byte(self, byte: int) -> None:
        if byte == ord('"'):
            if self.decoder is not None:
                self.decoder.decode(b"", final=True)
            if self.string_is_key:
                if not self.stack or self.stack[-1]["kind"] != "object":
                    raise ValueError("JSON key outside object")
                key = "".join(self.key_chars)
                self.stack[-1]["pending_key"] = key
                self.stack[-1]["expect"] = "colon"
                self._emit(("key", self.stack[-1]["path"], key))
            else:
                text = "".join(self.string_chars)
                if text:
                    self._emit(("string_chunk", self.string_path, text, True))
                else:
                    self._emit(("string_chunk", self.string_path, "", True))
                self._mark_value_complete()
            self.state = "ws"
            return
        if byte == ord("\\"):
            self.state = "string_escape"
            return
        assert self.decoder is not None
        if byte < 0x80:
            self._append_string_char(chr(byte))
            return
        try:
            chars = self.decoder.decode(bytes((byte,)))
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid UTF-8 in JSON string") from exc
        for char in chars:
            self._append_string_char(char)

    def _escape_byte(self, byte: int) -> None:
        simple = {
            ord('"'): '"',
            ord("\\"): "\\",
            ord("/"): "/",
            ord("b"): "\b",
            ord("f"): "\f",
            ord("n"): "\n",
            ord("r"): "\r",
            ord("t"): "\t",
        }
        if byte in simple:
            self._append_string_char(simple[byte])
            self.state = "key_string" if self.string_is_key else "value_string"
        elif byte == ord("u"):
            self.unicode_hex = ""
            self.state = "unicode_hex"
        else:
            raise ValueError(f"Invalid JSON string escape byte {byte!r}")

    def _unicode_hex_byte(self, byte: int, low: bool) -> None:
        char = chr(byte)
        if char not in "0123456789abcdefABCDEF":
            raise ValueError("Invalid Unicode escape")
        self.unicode_hex += char
        if len(self.unicode_hex) != 4:
            return
        code_point = int(self.unicode_hex, 16)
        self.unicode_hex = ""
        if low:
            if self.surrogate_high is None or not 0xDC00 <= code_point <= 0xDFFF:
                raise ValueError("Invalid UTF-16 surrogate pair")
            combined = 0x10000 + ((self.surrogate_high - 0xD800) << 10) + (code_point - 0xDC00)
            self.surrogate_high = None
            self._append_string_char(chr(combined))
            self.state = "key_string" if self.string_is_key else "value_string"
            return
        if 0xD800 <= code_point <= 0xDBFF:
            self.surrogate_high = code_point
            self.state = "unicode_surrogate_escape"
        elif 0xDC00 <= code_point <= 0xDFFF:
            raise ValueError("Unpaired low UTF-16 surrogate")
        else:
            self._append_string_char(chr(code_point))
            self.state = "key_string" if self.string_is_key else "value_string"

    def _token_byte(self, byte: int) -> None:
        if self._is_delimiter(byte):
            self._complete_scalar()
            self._byte(byte)
        else:
            self.token.append(byte)

    @staticmethod
    def _is_delimiter(byte: int) -> bool:
        return byte in (32, 9, 10, 13) or byte in b"{}[],:"

    def _complete_scalar(self) -> None:
        raw = bytes(self.token).decode("utf-8")
        if self.state == "number":
            value = json.loads(raw)
        elif raw == "true":
            value = True
        elif raw == "false":
            value = False
        elif raw == "null":
            value = None
        else:
            raise ValueError(f"Invalid JSON literal {raw!r}")
        self._emit(("scalar", self.scalar_path, value))
        self.state = "ws"
        self._mark_value_complete()

    def _mark_value_complete(self) -> None:
        if not self.stack:
            return
        frame = self.stack[-1]
        if frame["kind"] == "object":
            frame["expect"] = "separator"
            frame["pending_key"] = None
        else:
            frame["index"] += 1


class _RecordCollector:
    def __init__(self, policy: QualificationPolicy) -> None:
        self.policy = policy
        self.index = 0
        self.current: Optional[_DraftRecord] = None
        self.nodes: Dict[Tuple[Any, ...], Any] = {}
        self.nested_strings: Dict[Tuple[Any, ...], List[str]] = {}

    def handle(self, event: Tuple[Any, ...]) -> Optional[PublicRecord]:
        kind = event[0]
        if kind == "object_start" and event[1] == ():
            self.current = _DraftRecord(self.index)
            self.index += 1
            self.nodes = {}
            self.nested_strings = {}
            return None
        if kind == "object_end" and event[1] == () and self.current is not None:
            draft = self.current
            self.current = None
            self.nodes = {}
            self.nested_strings = {}
            return build_public_record(draft, self.policy)
        if self.current is None:
            return None
        if kind in ("object_start", "array_start") and event[1] != ():
            node: Any = {} if kind == "object_start" else []
            self._attach_path(event[1], node)
            self.nodes[event[1]] = node
            return None
        if kind == "scalar" and len(event[1]) == 1:
            self.current.add_scalar(event[1][0], event[2], self.policy)
            return None
        if kind == "scalar":
            self._attach_path(event[1], event[2])
            return None
        if kind == "string_chunk":
            _, path, text, final = event
            if len(path) == 1:
                key = path[0]
                buffer = self.current.buffer_for(key, self.policy)
                buffer.write(text)
                if final:
                    self.current.finish_string(key, self.policy)
            else:
                parts = self.nested_strings.setdefault(path, [])
                parts.append(text)
                if final:
                    value = "".join(parts)
                    del self.nested_strings[path]
                    self._attach_path(path, value)
        return None

    def _attach_path(self, path: Tuple[Any, ...], value: Any) -> None:
        if self.current is None:
            return
        if len(path) == 1:
            self.current.add_scalar(path[0], value, self.policy)
            return
        parent_path = path[:-1]
        key = path[-1]
        parent = self.nodes.get(parent_path)
        if isinstance(parent, dict):
            parent[key] = value
        elif isinstance(parent, list) and isinstance(key, int):
            while len(parent) <= key:
                parent.append(None)
            parent[key] = value

    def finish_partial(self, error: str) -> Optional[PublicRecord]:
        if self.current is None:
            return None
        draft = self.current
        self.current = None
        for buffer in draft.buffers.values():
            buffer.close()
        return build_public_record(draft, self.policy, truncated=True, error=error)


def _source_chunks(source: Source, block_size: int) -> Iterator[Union[bytes, str]]:
    if hasattr(source, "read"):
        while True:
            chunk = source.read(block_size)
            if not chunk:
                break
            yield chunk
    elif isinstance(source, (bytes, bytearray)):
        yield bytes(source)
    else:
        for chunk in source:
            yield chunk


def qualify_stream(
    source: Source, policy: Optional[QualificationPolicy] = None, *, block_size: int = 16384
) -> Iterator[PublicRecord]:
    """Yield one order-independent public record per top-level JSON object."""
    policy = policy or QualificationPolicy()
    parser = _JSONEventParser(policy.string_flush_chars)
    collector = _RecordCollector(policy)
    try:
        for chunk in _source_chunks(source, block_size):
            for event in parser.feed(chunk):
                record = collector.handle(event)
                if record is not None:
                    yield record
        for event in parser.finish():
            record = collector.handle(event)
            if record is not None:
                yield record
    except ValueError as exc:
        record = collector.finish_partial(str(exc))
        if record is not None:
            yield record


def qualify_scope(source: Source, policy: Optional[QualificationPolicy] = None) -> PublicRecord:
    records = list(qualify_stream(source, policy))
    if not records:
        raise ValueError("No JSON approval record found")
    return records[0]


def qualify_scopes(scopes: Iterable[Source], policy: Optional[QualificationPolicy] = None) -> Iterator[PublicRecord]:
    """Process independent confirmation scopes; one failure cannot stop the next."""
    policy = policy or QualificationPolicy()
    for index, scope in enumerate(scopes):
        try:
            yield qualify_scope(scope, policy)
        except Exception as exc:  # noqa: BLE001 - scope boundary is the recovery unit
            yield PublicRecord(
                index=index,
                status=PENDING,
                reasons=("scope_processing_failed",),
                source_order=(),
                visible_fields={},
                withheld_fields=(),
                truncated=True,
                error=f"{type(exc).__name__}: {exc}",
            )


def qualify_records(
    records: Iterable[Mapping[str, Any]], policy: Optional[QualificationPolicy] = None
) -> Iterator[PublicRecord]:
    """Project already decoded mappings using the same order-independent rules."""
    policy = policy or QualificationPolicy()
    for index, record in enumerate(records):
        draft = _DraftRecord(index)
        for key, value in record.items():
            draft.add_scalar(key, value, policy)
        yield build_public_record(draft, policy)
