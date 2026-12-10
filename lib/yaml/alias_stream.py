"""Traceable, copy-on-write consumption of YAML alias references.

PyYAML's normal alias resolution intentionally preserves object identity.
That is correct for YAML's alias semantics, but a streaming configuration
client often needs one mutable working copy per observed alias while retaining
the link back to the single anchor occurrence in the source document.

This optional layer provides:

* AliasProvenance coordinates for the actual anchor and each alias occurrence.
* CowDict and CowList shallow-root copies with lazy recursive copy-on-write.
* AliasStream event-by-event consumption with tenant/segment lifecycles.
* Confirmation receipts that freeze and digest the value at confirmation time.
"""

from __future__ import annotations

import collections
import copy
import datetime
import hashlib
import hmac
import itertools
import json
import types
from typing import Any, Iterable, Iterator, NamedTuple, Optional

from .dumper import Dumper, SafeDumper
from .events import (
    AliasEvent,
    DocumentEndEvent,
    DocumentStartEvent,
    NodeEvent,
    StreamEndEvent,
)
from .loader import SafeLoader

__all__ = [
    "ALIAS_STREAM_OPEN",
    "SEGMENT_OPEN",
    "SEGMENT_SEALED",
    "SEGMENT_FAILED",
    "SEGMENT_CLOSED",
    "RECORD_LIVE",
    "RECORD_CREATED",
    "RECORD_DELIVERED",
    "RECORD_CONFIRMED",
    "AliasStreamError",
    "AliasProvenance",
    "AnchorBinding",
    "Confirmation",
    "AliasRecord",
    "CowDict",
    "CowList",
    "ChunkIterableReader",
    "AliasStream",
    "iter_alias_records",
    "materialize_reference",
    "to_plain",
    "freeze_value",
    "canonical_json",
]

ALIAS_STREAM_OPEN = "open"
SEGMENT_OPEN = "open"
SEGMENT_SEALED = "sealed"
SEGMENT_FAILED = "failed"
SEGMENT_CLOSED = "closed"
RECORD_LIVE = "live"
RECORD_CREATED = "created"
RECORD_DELIVERED = "delivered"
RECORD_CONFIRMED = "confirmed"

_STREAM_SEQUENCE = itertools.count(1)
_SEGMENT_SEQUENCE = itertools.count(1)


class AliasStreamError(Exception):
    """Raised when an alias stream cannot establish or resolve lineage."""


class AliasProvenance(NamedTuple):
    """Immutable coordinates for one alias occurrence."""

    anchor_id: str
    anchor_name: str
    tenant: str
    segment_id: str
    document_index: int
    occurrence: int
    alias_index: int
    alias_line: int
    alias_column: int
    anchor_index: int
    anchor_line: int
    anchor_column: int
    source_name: Optional[str]


class ChunkIterableReader:
    """File-like reader that presents an iterable of input chunks as bytes."""

    def __init__(self, chunks: Iterable[Any]):
        self._chunks = iter(chunks)
        self._buffer = b""
        self.name = "<chunk-iterable>"

    @staticmethod
    def _encode_chunk(chunk: Any) -> bytes:
        if isinstance(chunk, str):
            return chunk.encode("utf-8")
        if isinstance(chunk, bytes):
            return chunk
        if isinstance(chunk, bytearray):
            return bytes(chunk)
        raise TypeError(
            "input chunks must be str or bytes, not %r" % type(chunk).__name__
        )

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks = [self._buffer]
            self._buffer = b""
            for chunk in self._chunks:
                chunks.append(self._encode_chunk(chunk))
            return b"".join(chunks)

        while len(self._buffer) < size:
            try:
                chunk = next(self._chunks)
            except StopIteration:
                break
            self._buffer += self._encode_chunk(chunk)

        result = self._buffer[:size]
        self._buffer = self._buffer[size:]
        return result


def _wrap_cow_child(value: Any) -> Any:
    if isinstance(value, (CowDict, CowList)):
        return value
    if isinstance(value, dict):
        return CowDict(value)
    if isinstance(value, list):
        return CowList(value)
    return value


class CowDict(dict):
    """A dict root with lazy copy-on-write handling for nested containers."""

    __slots__ = ("provenance",)

    def __init__(
        self,
        source: Any = (),
        *,
        provenance: Optional[AliasProvenance] = None,
    ):
        super().__init__(source)
        self.provenance = provenance

    def __getitem__(self, key: Any) -> Any:
        value = dict.__getitem__(self, key)
        wrapped = _wrap_cow_child(value)
        if wrapped is not value:
            dict.__setitem__(self, key, wrapped)
        return wrapped

    def get(self, key: Any, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def items(self):
        for key in dict.keys(self):
            yield key, self[key]

    def values(self):
        for key in dict.keys(self):
            yield self[key]

    def __iter__(self):
        return dict.__iter__(self)

    def __len__(self) -> int:
        return dict.__len__(self)

    def __contains__(self, key: Any) -> bool:
        return dict.__contains__(self, key)

    def update(self, other: Any = (), **kwargs: Any) -> None:
        if hasattr(other, "items"):
            for key, value in other.items():
                self[key] = value
        else:
            for key, value in other:
                self[key] = value
        for key, value in kwargs.items():
            self[key] = value

    def setdefault(self, key: Any, default: Any = None) -> Any:
        if dict.__contains__(self, key):
            return self[key]
        self[key] = default
        return default


class CowList(list):
    """A list root with lazy copy-on-write handling for nested containers."""

    __slots__ = ("provenance",)

    def __init__(
        self,
        source: Any = (),
        *,
        provenance: Optional[AliasProvenance] = None,
    ):
        super().__init__(source)
        self.provenance = provenance

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return CowList(list.__getitem__(self, index))
        value = list.__getitem__(self, index)
        wrapped = _wrap_cow_child(value)
        if wrapped is not value:
            list.__setitem__(self, index, wrapped)
        return wrapped

    def __iter__(self):
        for index in range(list.__len__(self)):
            yield self[index]

    def __len__(self) -> int:
        return list.__len__(self)


SafeDumper.add_representer(CowDict, SafeDumper.represent_dict)
SafeDumper.add_representer(CowList, SafeDumper.represent_list)
Dumper.add_representer(CowDict, Dumper.represent_dict)
Dumper.add_representer(CowList, Dumper.represent_list)


def materialize_reference(
    value: Any, provenance: Optional[AliasProvenance] = None
) -> Any:
    """Create one lightweight working root for an alias occurrence."""

    if isinstance(value, dict):
        return CowDict(value, provenance=provenance)
    if isinstance(value, list):
        return CowList(value, provenance=provenance)
    return value


def to_plain(value: Any) -> Any:
    """Recursively convert COW and immutable views to plain Python data."""

    if isinstance(value, collections.abc.Mapping):
        return {key: to_plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_plain(item) for item in value]
    if isinstance(value, set):
        return {to_plain(item) for item in value}
    return copy.deepcopy(value)


def freeze_value(value: Any) -> Any:
    """Return a recursively read-only representation of plain YAML data."""

    if isinstance(value, collections.abc.Mapping):
        return types.MappingProxyType(
            {key: freeze_value(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return tuple(freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(freeze_value(item) for item in value)
    return value


def _json_default(value: Any) -> Any:
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    if isinstance(value, bytes):
        return hashlib.sha256(value).hexdigest()
    if isinstance(value, collections.abc.Mapping):
        return dict(value)
    if isinstance(value, collections.abc.Sequence) and not isinstance(
        value, (str, bytes)
    ):
        return list(value)
    if isinstance(value, set):
        return sorted(value, key=repr)
    return str(value)


def canonical_json(value: Any) -> str:
    """Return a stable JSON representation used by confirmation digests."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
    )


class AnchorBinding:
    """The shared source anchor identified by one YAML anchor event."""

    __slots__ = (
        "anchor_id",
        "name",
        "tenant",
        "segment_id",
        "document_index",
        "anchor_index",
        "anchor_line",
        "anchor_column",
        "source_name",
        "node",
        "template",
        "occurrence_count",
        "state",
    )

    def __init__(
        self,
        *,
        anchor_id: str,
        name: str,
        tenant: str,
        segment_id: str,
        document_index: int,
        anchor_index: int,
        anchor_line: int,
        anchor_column: int,
        source_name: Optional[str],
        node: Any,
    ):
        self.anchor_id = anchor_id
        self.name = name
        self.tenant = tenant
        self.segment_id = segment_id
        self.document_index = document_index
        self.anchor_index = anchor_index
        self.anchor_line = anchor_line
        self.anchor_column = anchor_column
        self.source_name = source_name
        self.node = node
        self.template = None
        self.occurrence_count = 0
        self.state = SEGMENT_OPEN

    def ensure_template(self, loader: Any) -> Any:
        if self.template is None:
            self.template = construct_shared_template(loader, self.node)
        return self.template


class DocumentScope:
    """Anchor namespace for one YAML document."""

    __slots__ = ("index", "state", "anchors")

    def __init__(self, index: int):
        self.index = index
        self.state = SEGMENT_OPEN
        self.anchors = {}

    def seal(self) -> None:
        self.state = SEGMENT_SEALED

    def fail(self) -> None:
        self.state = SEGMENT_FAILED


class SegmentScope:
    """Lifecycle namespace for one input segmentation and tenant."""

    __slots__ = (
        "uid",
        "segment_id",
        "tenant",
        "state",
        "documents",
        "alias_count",
        "error",
    )

    def __init__(self, uid: str, segment_id: str, tenant: str):
        self.uid = uid
        self.segment_id = segment_id
        self.tenant = tenant
        self.state = SEGMENT_OPEN
        self.documents = {}
        self.alias_count = 0
        self.error = None

    def add_document(self, index: int) -> DocumentScope:
        document = DocumentScope(index)
        self.documents[index] = document
        return document

    def seal(self) -> None:
        self.state = SEGMENT_SEALED
        for document in self.documents.values():
            if document.state == SEGMENT_OPEN:
                document.seal()

    def fail(self, error: BaseException) -> None:
        self.state = SEGMENT_FAILED
        self.error = error
        for document in self.documents.values():
            if document.state == SEGMENT_OPEN:
                document.fail()

    def close(self) -> None:
        self.state = SEGMENT_CLOSED
        for document in self.documents.values():
            if document.state == SEGMENT_OPEN:
                document.state = SEGMENT_CLOSED


class AnchorRegistry:
    """Registry of segment/tenant/document-scoped anchor bindings."""

    def __init__(self):
        self.segments = {}

    def open_segment(self, segment_id: str, tenant: str) -> SegmentScope:
        uid = "segment-%d" % next(_SEGMENT_SEQUENCE)
        segment = SegmentScope(uid, segment_id, tenant)
        self.segments[uid] = segment
        return segment


def _drain_state_generators(loader: Any) -> None:
    while loader.state_generators:
        generators = loader.state_generators
        loader.state_generators = []
        for generator in generators:
            for _value in generator:
                pass


def construct_shared_template(loader: Any, node: Any) -> Any:
    """Construct an anchored node once and finish constructor generators."""

    template = loader.construct_object(node)
    _drain_state_generators(loader)
    return template


class Confirmation:
    """Immutable publication receipt for a record at confirmation time."""

    __slots__ = (
        "receipt_id",
        "record_id",
        "sequence",
        "provenance",
        "conditions",
        "value",
        "canonical",
        "digest",
        "confirmed_at",
    )

    def __init__(
        self,
        *,
        receipt_id: str,
        record_id: str,
        sequence: int,
        provenance: AliasProvenance,
        conditions: Any,
        value: Any,
        canonical: str,
        digest: str,
        confirmed_at: str,
    ):
        self.receipt_id = receipt_id
        self.record_id = record_id
        self.sequence = sequence
        self.provenance = provenance
        self.conditions = conditions
        self.value = value
        self.canonical = canonical
        self.digest = digest
        self.confirmed_at = confirmed_at

    def verify(self) -> bool:
        payload = {"value": to_plain(self.value), "conditions": self.conditions}
        expected = canonical_json(payload)
        expected_digest = hashlib.sha256(expected.encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected_digest, self.digest)

    def replay(self) -> Any:
        """Return a fresh mutable plain-Python copy of the confirmed value."""

        return to_plain(self.value)

    def audit(self) -> dict:
        return {
            "receipt_id": self.receipt_id,
            "record_id": self.record_id,
            "sequence": self.sequence,
            "provenance": self.provenance._asdict(),
            "conditions": copy.deepcopy(self.conditions),
            "digest": self.digest,
            "confirmed_at": self.confirmed_at,
            "canonical": self.canonical,
            "verify": self.verify(),
        }

    def __repr__(self) -> str:
        return "Confirmation(receipt_id=%r, digest=%r, verified=%s)" % (
            self.receipt_id,
            self.digest[:12],
            self.verify(),
        )


class AliasRecord:
    """One delivered alias occurrence with an isolated COW value."""

    __slots__ = (
        "record_id",
        "sequence",
        "provenance",
        "value",
        "state",
        "confirmations",
        "_stream",
    )

    def __init__(
        self,
        *,
        record_id: str,
        sequence: int,
        provenance: AliasProvenance,
        value: Any,
        stream: "AliasStream",
    ):
        self.record_id = record_id
        self.sequence = sequence
        self.provenance = provenance
        self.value = value
        self.state = RECORD_CREATED
        self.confirmations = []
        self._stream = stream

    def confirm(
        self, conditions: Any = None, *, confirmed_at: Optional[str] = None
    ) -> Confirmation:
        return self._stream.confirm(
            self, conditions=conditions, confirmed_at=confirmed_at
        )

    @property
    def confirmation(self) -> Optional[Confirmation]:
        return self.confirmations[-1] if self.confirmations else None

    def __repr__(self) -> str:
        return "AliasRecord(sequence=%d, anchor_id=%r, state=%r)" % (
            self.sequence,
            self.provenance.anchor_id,
            self.state,
        )


class _TrackingComposer:
    alias_observer = None
    anchor_observer = None

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(AliasEvent):
            event = self.get_event()
            target = self.anchors[event.anchor]
            if self.alias_observer is not None:
                self.alias_observer(event, target)
            return target

        start_event = self.peek_event()
        anchor = getattr(start_event, "anchor", None)
        if anchor is not None and self.anchor_observer is not None:
            self.anchor_observer(start_event, None)
        node = super().compose_node(parent, index)
        if anchor is not None and self.anchor_observer is not None:
            self.anchor_observer(start_event, node)
        return node


def _as_source_reader(source: Any) -> Any:
    if isinstance(source, (str, bytes)):
        return source
    if hasattr(source, "read"):
        return source
    if isinstance(source, Iterable):
        return ChunkIterableReader(source)
    raise TypeError("unsupported YAML source: %r" % type(source).__name__)


def _create_tracking_loader(Loader: type, source: Any) -> Any:
    if not isinstance(Loader, type) or not hasattr(Loader, "compose_node"):
        raise AliasStreamError(
            "AliasStream requires a pure-Python Loader subclass with Composer "
            "support; use yaml.SafeLoader or a Python Loader subclass"
        )

    class TrackingLoader(_TrackingComposer, Loader):
        pass

    return TrackingLoader(source)


def _mark_coordinates(mark: Any) -> tuple:
    if mark is None:
        return 0, 0, 0
    return int(mark.index), int(mark.line) + 1, int(mark.column) + 1


class AliasStream:
    """Consume alias occurrences with traceable segment and record lifetimes."""

    def __init__(
        self,
        source: Any = None,
        *,
        tenant: str = "default",
        segment_id: Optional[str] = None,
        Loader: type = SafeLoader,
    ):
        self.stream_id = "alias-stream-%d" % next(_STREAM_SEQUENCE)
        self.tenant = tenant
        self.segment_id = segment_id or "segment-%d" % next(_SEGMENT_SEQUENCE)
        self.Loader = Loader
        self.registry = AnchorRegistry()
        self.confirmations = []
        self.state = ALIAS_STREAM_OPEN
        self._active_generator = None
        if source is not None:
            self._active_generator = self.consume(
                source, tenant=tenant, segment_id=self.segment_id
            )

    def __iter__(self):
        if self._active_generator is None:
            raise AliasStreamError(
                "call AliasStream.consume(source) before iterating"
            )
        return self._active_generator

    def consume(
        self,
        source: Any,
        *,
        tenant: Optional[str] = None,
        segment_id: Optional[str] = None,
        source_name: Optional[str] = None,
    ) -> Iterator[AliasRecord]:
        generator = self._consume(
            source,
            self.tenant if tenant is None else tenant,
            self.segment_id if segment_id is None else segment_id,
            source_name,
        )
        self._active_generator = generator
        return generator

    def confirm(
        self,
        record: AliasRecord,
        conditions: Any = None,
        *,
        confirmed_at: Optional[str] = None,
    ) -> Confirmation:
        if not isinstance(record, AliasRecord):
            raise TypeError("confirm() expects an AliasRecord")
        if record._stream is not self:
            raise AliasStreamError("record belongs to another AliasStream")

        snapshot = to_plain(record.value)
        frozen = freeze_value(snapshot)
        stored_conditions = copy.deepcopy(conditions) if conditions is not None else {}
        payload = {"value": snapshot, "conditions": stored_conditions}
        canonical = canonical_json(payload)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if confirmed_at is None:
            confirmed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        receipt = Confirmation(
            receipt_id="confirmation-%d" % (len(self.confirmations) + 1),
            record_id=record.record_id,
            sequence=record.sequence,
            provenance=record.provenance,
            conditions=stored_conditions,
            value=frozen,
            canonical=canonical,
            digest=digest,
            confirmed_at=confirmed_at,
        )
        record.confirmations.append(receipt)
        record.state = RECORD_CONFIRMED
        self.confirmations.append(receipt)
        return receipt

    def close(self) -> None:
        self.state = "closed"
        generator = self._active_generator
        if generator is not None:
            generator.close()

    def __enter__(self) -> "AliasStream":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def _consume(
        self,
        source: Any,
        tenant: str,
        segment_id: str,
        source_name: Optional[str] = None,
    ) -> Iterator[AliasRecord]:
        source_reader = _as_source_reader(source)
        loader = _create_tracking_loader(self.Loader, source_reader)
        if source_name is None:
            detected_name = getattr(loader, "name", None)
            if detected_name in (
                "<unicode string>",
                "<byte string>",
                "<file>",
                "<chunk-iterable>",
            ):
                source_name = None
            else:
                source_name = detected_name
        pending = collections.deque()
        record_sequence = 0
        segment = self.registry.open_segment(segment_id, tenant)
        document = None

        def emit_alias(event: AliasEvent, target_node: Any) -> None:
            nonlocal record_sequence
            if document is None:
                raise AliasStreamError("alias event encountered outside a document")
            binding = document.anchors.get(event.anchor)
            if binding is None and target_node is not None:
                for candidate in document.anchors.values():
                    if candidate.node is target_node:
                        binding = candidate
                        break
            if binding is None:
                raise AliasStreamError("found unresolved alias %r" % event.anchor)
            if binding.node is None:
                binding.node = target_node

            record_sequence += 1
            occurrence = binding.occurrence_count + 1
            binding.occurrence_count = occurrence
            segment.alias_count += 1
            alias_index, alias_line, alias_column = _mark_coordinates(
                event.start_mark
            )
            provenance = AliasProvenance(
                anchor_id=binding.anchor_id,
                anchor_name=binding.name,
                tenant=binding.tenant,
                segment_id=binding.segment_id,
                document_index=binding.document_index,
                occurrence=occurrence,
                alias_index=alias_index,
                alias_line=alias_line,
                alias_column=alias_column,
                anchor_index=binding.anchor_index,
                anchor_line=binding.anchor_line,
                anchor_column=binding.anchor_column,
                source_name=binding.source_name,
            )
            template = binding.ensure_template(loader)
            value = materialize_reference(template, provenance=provenance)
            record = AliasRecord(
                record_id="%s:record-%d" % (self.stream_id, record_sequence),
                sequence=record_sequence,
                provenance=provenance,
                value=value,
                stream=self,
            )
            pending.append(record)

        def observe_anchor(event: NodeEvent, node: Any) -> None:
            if document is None:
                raise AliasStreamError("anchor event encountered outside a document")
            existing = document.anchors.get(event.anchor)
            if existing is not None:
                if node is not None:
                    existing.node = node
                return
            anchor_index, anchor_line, anchor_column = _mark_coordinates(
                event.start_mark
            )
            anchor_id = "%s::%s::doc-%d::%s" % (
                segment.tenant,
                segment.segment_id,
                document.index,
                event.anchor,
            )
            binding = AnchorBinding(
                anchor_id=anchor_id,
                name=event.anchor,
                tenant=segment.tenant,
                segment_id=segment.segment_id,
                document_index=document.index,
                anchor_index=anchor_index,
                anchor_line=anchor_line,
                anchor_column=anchor_column,
                source_name=source_name,
                node=node,
            )
            document.anchors[event.anchor] = binding

        loader.alias_observer = emit_alias
        loader.anchor_observer = observe_anchor

        try:
            loader.get_event()
            while True:
                event = loader.peek_event()

                if isinstance(event, StreamEndEvent):
                    loader.get_event()
                    break

                if isinstance(event, DocumentStartEvent):
                    loader.get_event()
                    document = segment.add_document(len(segment.documents))
                    loader.anchors.clear()
                    continue

                if isinstance(event, DocumentEndEvent):
                    loader.get_event()
                    if document is not None:
                        document.seal()
                    loader.anchors.clear()
                    document = None
                    continue

                if document is None:
                    raise AliasStreamError("YAML event encountered before document start")

                if isinstance(event, AliasEvent):
                    alias_event = loader.get_event()
                    target_node = loader.anchors.get(alias_event.anchor)
                    if target_node is None:
                        raise AliasStreamError(
                            "found undefined alias %r" % alias_event.anchor
                        )
                    emit_alias(alias_event, target_node)
                elif isinstance(event, NodeEvent) and event.anchor is not None:
                    loader.compose_node(None, None)
                else:
                    loader.get_event()

                while pending:
                    record = pending.popleft()
                    record.state = RECORD_DELIVERED
                    yield record
        except GeneratorExit:
            segment.close()
            raise
        except Exception as exc:
            segment.fail(exc)
            raise
        else:
            segment.seal()
        finally:
            loader.dispose()


def iter_alias_records(
    source: Any,
    *,
    tenant: str = "default",
    segment_id: Optional[str] = None,
    Loader: type = SafeLoader,
    source_name: Optional[str] = None,
) -> Iterator[AliasRecord]:
    """Iterate alias occurrences from one YAML source segment."""

    stream = AliasStream(Loader=Loader)
    return stream.consume(
        source,
        tenant=tenant,
        segment_id=segment_id,
        source_name=source_name,
    )
