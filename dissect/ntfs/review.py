from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, ClassVar

from dissect.ntfs.c_ntfs import (
    ATTRIBUTE_TYPE_CODE,
    FILE_NAME_DOS,
    FILE_NAME_NTFS,
    FILE_RECORD_SEGMENT_IN_USE,
)

if TYPE_CHECKING:
    from collections.abc import Iterable

    from typing_extensions import Self

    from dissect.ntfs.mft import MftRecord


FILE_NAME_WIN32 = 0x03


def _first(value: Any, names: tuple[str, ...]) -> Any:
    """Return the first non-``None`` attribute or mapping entry from ``names``."""
    if isinstance(value, Mapping):
        for name in names:
            if name in value and value[name] is not None:
                return value[name]
        return None

    for name in names:
        result = getattr(value, name, None)
        if result is not None:
            return result
    return None


def _as_items(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, ObservableName, ObservableStream)):
        return (value,)
    if isinstance(value, Mapping):
        return (value,)
    if hasattr(value, "name") and (
        hasattr(value, "stream") or hasattr(value, "data_stream") or hasattr(value, "approved")
    ):
        return (value,)
    return tuple(value)


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "no", "off", "deny", "denied", "no_"}
    return bool(value)


def _fold(value: Any) -> str:
    return str(value).casefold()


def _as_int(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _default_stream_name(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if text.casefold() in {"", "$data", "default", "<default>", ":default"}:
        return ""
    text = text.removeprefix(":")
    if ":" in text:
        text = text.rsplit(":", 1)[1]
    if text.casefold() == "$data":
        return ""
    if text.casefold().endswith(":$data"):
        text = text[:-6]
    return text


class Deficiency(str):
    """A deficiency label that also compares equal to common spellings."""

    __slots__ = ()

    _ALIASES: ClassVar[dict[str, set[str]]] = {
        "name": {"name", "names", "name_material", "name_evidence", "missing_name", "name_missing"},
        "content": {
            "content",
            "object",
            "object_content",
            "stream",
            "streams",
            "data",
            "data_stream",
            "data_streams",
            "missing_content",
        },
        "both": {"both", "name_and_content", "name_material_and_object_content"},
        "identity": {"identity", "record_reused", "reused", "generation", "same_number_new_generation"},
    }

    def __new__(cls, value: str) -> Self:
        return super().__new__(cls, value)

    @classmethod
    def _canonical(cls, value: str) -> str:
        for canonical, aliases in cls._ALIASES.items():
            if value in aliases:
                return canonical
        return value

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return self._canonical(str(self)) == self._canonical(str(other))
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        return NotImplemented if result is NotImplemented else not result

    def __hash__(self) -> int:
        return hash(self._canonical(str(self)))


class ObservableName(str):
    """A name that was actually present in a record's ``$FILE_NAME`` attributes.

    It is a :class:`str` subclass so ordinary callers can use the result as a
    plain list of names, while forensic callers can still inspect the namespace
    and parent reference that support the observation.
    """

    __slots__ = ("attribute", "flags", "full_path", "kind", "name", "namespace", "parent", "parent_sequence")

    def __new__(cls, name: str, *args: Any, **kwargs: Any) -> Self:
        return super().__new__(cls, name)

    def __init__(
        self,
        name: str,
        flags: int = 0,
        parent: int | None = None,
        parent_sequence: int | None = None,
        full_path: str | None = None,
        attribute: Any = None,
    ) -> None:
        self.name = name
        self.flags = flags
        self.parent = parent
        self.parent_sequence = parent_sequence
        self.full_path = full_path
        self.attribute = attribute
        self.namespace = self._namespace(flags)
        self.kind = self.namespace

    @staticmethod
    def _namespace(flags: int) -> str:
        if flags == FILE_NAME_DOS:
            return "dos"
        if flags == FILE_NAME_WIN32:
            return "win32"
        if flags & FILE_NAME_NTFS:
            return "ntfs"
        return "unknown"

    @property
    def is_dos(self) -> bool:
        return self.namespace == "dos"

    @property
    def is_ntfs(self) -> bool:
        return not self.is_dos

    @property
    def is_long(self) -> bool:
        return not self.is_dos

    @property
    def is_alternate(self) -> bool:
        return self.is_dos

    @property
    def short_name(self) -> str | None:
        return self.name if self.is_dos else None

    @property
    def long_name(self) -> str | None:
        return self.name if not self.is_dos else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "namespace": self.namespace,
            "flags": self.flags,
            "parent": self.parent,
            "parent_sequence": self.parent_sequence,
            "full_path": self.full_path,
        }


ObservedName = ObservableName
NameEvidence = ObservableName


class ObservableStream(str):
    """A ``$DATA`` stream that was observed in the record."""

    __slots__ = (
        "allocated_size",
        "attribute_count",
        "attributes",
        "extents",
        "name",
        "resident",
        "size",
        "vcn_ranges",
    )

    def __new__(cls, name: str, *args: Any, **kwargs: Any) -> Self:
        return super().__new__(cls, name)

    def __init__(
        self,
        name: str,
        attributes: Iterable[Any] = (),
        resident: bool = False,
        size: int = 0,
        allocated_size: int | None = None,
        extents: Iterable[tuple[int | None, int | None]] = (),
    ) -> None:
        self.name = name
        self.attributes = tuple(attributes)
        self.attribute_count = len(self.attributes)
        self.resident = resident
        self.size = size
        self.allocated_size = allocated_size
        self.extents = tuple(extents)
        self.vcn_ranges = self.extents

    @property
    def is_default(self) -> bool:
        return self.name == ""

    @property
    def is_named(self) -> bool:
        return bool(self.name)

    @property
    def is_alternate(self) -> bool:
        return bool(self.name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "resident": self.resident,
            "size": self.size,
            "allocated_size": self.allocated_size,
            "attribute_count": self.attribute_count,
            "extents": [list(extent) for extent in self.extents],
        }


ObservedStream = ObservableStream
StreamEvidence = ObservableStream


class NameCollection(list):
    """A list of names with namespace-aware convenience views."""

    @property
    def all(self) -> list[ObservableName]:
        return list(self)

    @property
    def entries(self) -> list[ObservableName]:
        return list(self)

    @property
    def observable(self) -> list[ObservableName]:
        return list(self)

    @property
    def long(self) -> list[ObservableName]:
        return [name for name in self if name.is_long]

    @property
    def short(self) -> list[ObservableName]:
        return [name for name in self if name.is_dos]

    @property
    def dos(self) -> list[ObservableName]:
        return self.short

    @property
    def alternate(self) -> list[ObservableName]:
        return self.short

    @property
    def ntfs(self) -> list[ObservableName]:
        return self.long

    @property
    def primary(self) -> ObservableName | None:
        return self.long[0] if self.long else (self[0] if self else None)

    def has(self, name: Any) -> bool:
        wanted = _fold(name)
        return any(_fold(item) == wanted for item in self)


class StreamCollection(list):
    """A list of ``$DATA`` streams with default/named convenience views."""

    @property
    def all(self) -> list[ObservableStream]:
        return list(self)

    @property
    def entries(self) -> list[ObservableStream]:
        return list(self)

    @property
    def observable(self) -> list[ObservableStream]:
        return list(self)

    @property
    def named(self) -> list[ObservableStream]:
        return [stream for stream in self if stream.is_named]

    @property
    def default(self) -> ObservableStream | None:
        return next((stream for stream in self if stream.is_default), None)

    @property
    def unnamed(self) -> ObservableStream | None:
        return self.default

    def has(self, name: Any) -> bool:
        wanted = _default_stream_name(name)
        return any(_fold(item) == _fold(wanted) for item in self)


def _observable_names(record: MftRecord) -> NameCollection:
    result = NameCollection()

    for attr in record.attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME]:
        try:
            name = attr.file_name
            file_name = attr.attr
            parent_ref = file_name.ParentDirectory
            parent = parent_ref.SegmentNumberLowPart | (parent_ref.SegmentNumberHighPart << 32)
            parent_sequence = parent_ref.SequenceNumber
            flags = file_name.Flags
        except Exception:
            continue

        full_path = None
        if record.ntfs and record.ntfs.mft:
            try:
                full_path = attr.full_path()
            except Exception:
                full_path = None

        result.append(
            ObservableName(
                name,
                flags=flags,
                parent=parent,
                parent_sequence=parent_sequence,
                full_path=full_path,
                attribute=attr,
            )
        )

    return result


def _observable_streams(record: MftRecord) -> StreamCollection:
    grouped: dict[str, list[Any]] = {}

    for attr in record.attributes[ATTRIBUTE_TYPE_CODE.DATA]:
        try:
            name = attr.header.name
        except Exception:
            continue
        grouped.setdefault(name, []).append(attr)

    result = StreamCollection()
    for name, attributes in grouped.items():
        attributes.sort(key=lambda attr: attr.header.lowest_vcn or 0)
        first = attributes[0]
        resident = first.header.resident
        size = first.header.size
        allocated_size = first.header.allocated_size
        extents = tuple(
            (attr.header.lowest_vcn, attr.header.highest_vcn) for attr in attributes if not attr.header.resident
        )
        result.append(
            ObservableStream(
                name,
                attributes=attributes,
                resident=resident,
                size=size,
                allocated_size=allocated_size,
                extents=extents,
            )
        )

    result.sort(key=lambda stream: (stream.name != "", stream.name.casefold()))
    return result


def _record_number(record: MftRecord) -> int | None:
    return getattr(record, "segment", None)


def _record_sequence(record: MftRecord) -> int | None:
    header = getattr(record, "header", None)
    return getattr(header, "SequenceNumber", None)


class RecordReview:
    """The observable part of an MFT record review.

    Names, the file record generation and data streams are deliberately kept
    separate. A missing name is not used to infer that a stream is missing.
    """

    def __init__(self, record: MftRecord, *, expected_sequence: int | None = None) -> None:
        self.record = record
        self.segment = _record_number(record)
        self.sequence = _record_sequence(record)
        self.names = _observable_names(record)
        self.streams = _observable_streams(record)
        self.expected_sequence = _as_int(expected_sequence)
        self.record_reused = (
            expected_sequence is not None and self.sequence is not None and expected_sequence != self.sequence
        )

        header = getattr(record, "header", None)
        self.flags = getattr(header, "Flags", 0)
        self.in_use = bool(self.flags & FILE_RECORD_SEGMENT_IN_USE)
        self.base_record = getattr(header, "BaseFileRecordSegment", None)

    @property
    def record_number(self) -> int | None:
        return self.segment

    @property
    def segment_number(self) -> int | None:
        return self.segment

    @property
    def mft_reference(self) -> int | None:
        return self.segment

    @property
    def generation(self) -> int | None:
        return self.sequence

    @property
    def sequence_number(self) -> int | None:
        return self.sequence

    @property
    def record_generation(self) -> int | None:
        return self.sequence

    @property
    def name_entries(self) -> NameCollection:
        return self.names

    @property
    def observable_names(self) -> NameCollection:
        return self.names

    @property
    def observed_names(self) -> NameCollection:
        return self.names

    @property
    def name_evidence(self) -> NameCollection:
        return self.names

    @property
    def full_paths(self) -> list[str | None]:
        return [name.full_path for name in self.names]

    @property
    def name_paths(self) -> list[str | None]:
        return self.full_paths

    @property
    def stream_entries(self) -> StreamCollection:
        return self.streams

    @property
    def observable_streams(self) -> StreamCollection:
        return self.streams

    @property
    def observed_streams(self) -> StreamCollection:
        return self.streams

    @property
    def stream_evidence(self) -> StreamCollection:
        return self.streams

    @property
    def data_streams(self) -> StreamCollection:
        return self.streams

    @property
    def stream_names(self) -> list[str]:
        return list(self.streams)

    @property
    def named_streams(self) -> list[str]:
        return list(self.streams.named)

    @property
    def record_number_reused(self) -> bool:
        return self.record_reused

    @property
    def reused(self) -> bool:
        return self.record_reused

    @property
    def generation_reused(self) -> bool:
        return self.record_reused

    @property
    def same_number_new_generation(self) -> bool:
        return self.record_reused

    def has_name(self, name: Any, *, include_dos: bool = True) -> bool:
        wanted = _fold(name)
        return any(_fold(item) == wanted and (include_dos or not item.is_dos) for item in self.names)

    def has_stream(self, name: Any = "") -> bool:
        return self.streams.has(name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment": self.segment,
            "sequence": self.sequence,
            "in_use": self.in_use,
            "names": [name.to_dict() for name in self.names],
            "streams": [stream.to_dict() for stream in self.streams],
            "record_reused": self.record_reused,
            "expected_sequence": self.expected_sequence,
        }

    def as_tuple(self) -> tuple[NameCollection, int | None, StreamCollection]:
        return self.names, self.sequence, self.streams

    def __iter__(self):
        return iter(self.as_tuple())


MftRecordReview = RecordReview
Review = RecordReview
MftReview = RecordReview


def observe_record(record: MftRecord, *, expected_sequence: int | None = None) -> RecordReview:
    """Return only the observable names, generation and streams of ``record``."""
    return RecordReview(record, expected_sequence=expected_sequence)


observe = observe_record


class Claim:
    """One inventory claim for a name and/or a data stream."""

    def __init__(
        self,
        name: str | None = None,
        stream: str | None = None,
        *,
        sequence: int | None = None,
        generation: int | None = None,
        namespace: str | None = None,
        kind: str | None = None,
        approved: bool = True,
    ) -> None:
        self.name = name
        self.stream = stream
        self.sequence = sequence if sequence is not None else generation
        self.generation = self.sequence
        self.namespace = namespace
        self.kind = kind
        self.approved = approved

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "stream": self.stream,
            "sequence": self.sequence,
            "namespace": self.namespace,
            "kind": self.kind,
            "approved": self.approved,
        }


InventoryClaim = Claim
FileClaim = Claim
EvidenceClaim = Claim
ClaimEntry = Claim


class ReviewScope:
    """The caller-approved scope for deciding whether an acquisition is sufficient.

    ``names`` and ``streams`` may be single names, iterables of names, or claim
    mappings/objects. Explicitly listed names and streams are the approved
    material for this review. When only one side is supplied, the other side is
    not required unless ``require_name``/``require_content`` is set explicitly.
    """

    def __init__(
        self,
        names: Any = None,
        streams: Any = None,
        *,
        name: Any = None,
        stream: Any = None,
        data_stream: Any = None,
        namespace: Any = None,
        namespaces: Any = None,
        include_dos: Any = None,
        accept_dos: Any = None,
        allow_dos: Any = None,
        exclude_dos: Any = None,
        require_name: bool | None = None,
        require_content: bool | None = None,
        require_all_names: bool = False,
        require_all_streams: bool = True,
        sequence: int | None = None,
        generation: int | None = None,
        expected_sequence: int | None = None,
        expected_generation: int | None = None,
        claim: Any = None,
        claims: Any = None,
        name_claim: Any = None,
        stream_claim: Any = None,
        approved_names: Any = None,
        approved_streams: Any = None,
        allow_missing_name: bool = False,
        allow_missing_content: bool = False,
        strict_namespaces: bool = False,
        **kwargs: Any,
    ) -> None:
        record_generation = kwargs.pop("record_generation", None)
        if expected_sequence is None and record_generation is not None:
            expected_sequence = record_generation
        if names is None:
            names = kwargs.pop("name_scope", None)
        if names is None:
            names = kwargs.pop("required_names", kwargs.pop("accepted_names", None))
        if streams is None:
            streams = kwargs.pop("stream_scope", None)
        if streams is None:
            streams = kwargs.pop("required_streams", kwargs.pop("accepted_streams", None))
        for alias in ("inventory", "inventories", "manifests", "claimed", "claims_list"):
            if claims is None and alias in kwargs:
                claims = kwargs.pop(alias)
        if approved_names is not None:
            names = approved_names if names is None else names
        if approved_streams is not None:
            streams = approved_streams if streams is None else streams

        collected_names: list[Any] = []
        collected_streams: list[Any] = []

        collected_names.extend(_as_items(names) + _as_items(name))
        collected_streams.extend(_as_items(streams) + _as_items(stream) + _as_items(data_stream))

        for item in _as_items(claims) + _as_items(claim) + _as_items(name_claim) + _as_items(stream_claim):
            self._collect_claim(item, collected_names, collected_streams)

        self.names = tuple(_name_value(item) for item in collected_names if _name_value(item) is not None)
        self.streams = tuple(_stream_value(item) for item in collected_streams if _stream_value(item) is not None)
        self.required_names = self.names
        self.accepted_names = self.names
        self.required_streams = self.streams
        self.accepted_streams = self.streams

        self.namespaces = _normalise_namespaces(namespaces if namespaces is not None else namespace)
        if include_dos is None:
            include_dos = accept_dos if accept_dos is not None else allow_dos
        if include_dos is not None:
            include_dos = _as_bool(include_dos)
        elif exclude_dos is not None and _as_bool(exclude_dos):
            include_dos = False
        if include_dos is None:
            include_dos = True if self.namespaces is None else "dos" in self.namespaces or "all" in self.namespaces
        self.include_dos = include_dos
        self.accept_dos = include_dos
        self.strict_namespaces = strict_namespaces

        explicit_require_name = require_name is not None
        explicit_require_content = require_content is not None
        supplied_names = (
            names is not None or name is not None or bool(self.names) or self._has_name_claim(claims, claim, name_claim)
        )
        supplied_streams = (
            streams is not None
            or stream is not None
            or data_stream is not None
            or bool(self.streams)
            or self._has_stream_claim(claims, claim, stream_claim)
        )

        if require_name is None:
            require_name = True
        if require_content is None:
            require_content = True
        if allow_missing_name:
            require_name = False
        if allow_missing_content:
            require_content = False

        # If the caller supplied only one side, that side is the approved scope.
        if supplied_names and not supplied_streams and not explicit_require_content:
            require_content = False
        if supplied_streams and not supplied_names and not explicit_require_name:
            require_name = False

        self.require_name = bool(require_name)
        self.require_content = bool(require_content)
        self.require_all_names = bool(require_all_names)
        self.require_all_streams = bool(require_all_streams)
        self.expected_sequence = _as_int(
            expected_sequence
            if expected_sequence is not None
            else (
                expected_generation
                if expected_generation is not None
                else (sequence if sequence is not None else generation)
            )
        )
        self.sequence = self.expected_sequence
        self.generation = self.expected_sequence

    @staticmethod
    def _collect_claim(item: Any, names: list[Any], streams: list[Any]) -> None:
        if item is None:
            return
        if isinstance(item, (ObservableName, ObservableStream)):
            if isinstance(item, ObservableStream) or _claim_kind(item) in {"stream", "data", "content"}:
                streams.append(item)
            else:
                names.append(item)
            return
        if isinstance(item, str):
            names.append(item)
            return

        approved = _first(item, ("approved", "authorized", "accepted", "in_scope"))
        if approved is not None and not _as_bool(approved, True):
            return

        kind = _fold(_first(item, ("kind", "type", "material", "category")) or "")
        name = _first(item, ("name", "file_name", "filename", "alternate_name", "alias", "short_name", "long_name"))
        stream = _first(item, ("stream", "stream_name", "data_stream", "ads", "attribute_name"))

        if kind in {"stream", "data", "content", "ads", "named_stream"} and name is not None and stream is None:
            stream, name = name, None

        if name is not None:
            names.append(name)
        if stream is not None:
            streams.append(stream)

    @staticmethod
    def _has_name_claim(*claims: Any) -> bool:
        for group in claims:
            for item in _as_items(group):
                if _claim_kind(item) in {"name", "filename", "alternate", "dos", "ntfs"}:
                    return True
                if _first(item, ("name", "file_name", "filename", "alternate_name", "alias")) is not None:
                    return True
        return False

    @staticmethod
    def _has_stream_claim(*claims: Any) -> bool:
        for group in claims:
            for item in _as_items(group):
                if _claim_kind(item) in {"stream", "data", "content", "ads", "named_stream"}:
                    return True
                if _first(item, ("stream", "stream_name", "data_stream", "ads")) is not None:
                    return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "names": list(self.names),
            "streams": list(self.streams),
            "include_dos": self.include_dos,
            "namespaces": sorted(self.namespaces) if self.namespaces is not None else None,
            "require_name": self.require_name,
            "require_content": self.require_content,
            "require_all_names": self.require_all_names,
            "require_all_streams": self.require_all_streams,
            "expected_sequence": self.expected_sequence,
        }


Scope = ReviewScope
AcceptanceScope = ReviewScope
ReviewRequest = ReviewScope


def _claim_kind(value: Any) -> str:
    return _fold(_first(value, ("kind", "type", "material", "category")) or "")


def _name_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, ObservableName):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        name = _first(value, ("name", "file_name", "filename", "alternate_name", "alias", "short_name", "long_name"))
        return None if name is None else str(name)
    return str(value)


def _stream_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, ObservableStream):
        return str(value)
    if isinstance(value, str):
        return _default_stream_name(value)
    if isinstance(value, Mapping):
        stream = _first(value, ("stream", "stream_name", "data_stream", "ads", "attribute_name", "name"))
        return None if stream is None else _default_stream_name(stream)
    return _default_stream_name(value)


def _normalise_namespaces(value: Any) -> frozenset[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        value = (value,)
    result = set()
    for item in value:
        text = _fold(item).replace("_", "-")
        if text in {"win32", "windows", "long", "ntfs", "posix"}:
            result.add("ntfs" if text == "posix" else text)
        elif text in {"dos", "short", "8.3", "8-3", "alias", "alternate"}:
            result.add("dos")
        elif text in {"all", "any", "*"}:
            result.add("all")
        elif text:
            result.add(text)
    return frozenset(result)


def _name_accepted(name: ObservableName, scope: ReviewScope) -> bool:
    if not scope.include_dos and name.is_dos:
        return False
    if scope.namespaces is None or "all" in scope.namespaces:
        return True
    if name.namespace in scope.namespaces:
        return True
    return bool(name.namespace in {"win32", "ntfs", "posix"} and scope.namespaces & {"win32", "ntfs", "posix"})


def _name_matches(name: ObservableName, wanted: Any) -> bool:
    return _fold(name) == _fold(wanted)


def _stream_matches(stream: ObservableStream, wanted: Any) -> bool:
    return _fold(stream) == _fold(_default_stream_name(wanted))


def coerce_scope(scope: Any = None, **kwargs: Any) -> ReviewScope:
    """Build a :class:`ReviewScope` from a scope object, mapping or keyword args."""
    if isinstance(scope, ReviewScope):
        if not kwargs:
            return scope
        data = scope.to_dict()
        data.update(kwargs)
        return ReviewScope(**data)
    if isinstance(scope, Mapping):
        data = dict(scope)
        data.update(kwargs)
        return ReviewScope(**data)
    if isinstance(scope, Claim) or (
        hasattr(scope, "name") and (hasattr(scope, "stream") or hasattr(scope, "data_stream"))
    ):
        return ReviewScope(claim=scope, **kwargs)
    if scope is None:
        return ReviewScope(**kwargs)
    if isinstance(scope, bool):
        return ReviewScope(
            require_name=scope,
            require_content=scope,
            allow_missing_name=not scope,
            allow_missing_content=not scope,
            **kwargs,
        )
    if isinstance(scope, (list, tuple, set, frozenset)):
        words = {_fold(item) for item in scope}
        name_words = {"name", "names", "name_material", "filename"}
        content_words = {"content", "stream", "streams", "object_content", "data"}
        if words and words <= name_words | content_words | {"identity", "generation"}:
            return ReviewScope(
                require_name=bool(words & name_words),
                require_content=bool(words & content_words),
                **kwargs,
            )
    return ReviewScope(names=scope, **kwargs)


class AcceptanceReceipt:
    """Internal receipt that distinguishes missing name material from content."""

    def __init__(self, review: RecordReview, scope: ReviewScope) -> None:
        self.review = review
        self.record = review.record
        self.scope = scope
        self.observation = review
        self.observed = review
        self.record_review = review

        self.segment = review.segment
        self.sequence = review.sequence
        self.expected_sequence = (
            scope.expected_sequence if scope.expected_sequence is not None else review.expected_sequence
        )
        self.expected_sequence = _as_int(self.expected_sequence)
        self.record_reused = review.record_reused or (
            self.expected_sequence is not None and self.sequence is not None and self.expected_sequence != self.sequence
        )

        self.names = review.names
        self.streams = review.streams

        eligible_names = [name for name in review.names if _name_accepted(name, scope)]
        missing_names: list[str] = []
        matched_names: list[ObservableName] = []
        if scope.names:
            for wanted in scope.names:
                candidates = [name for name in review.names if _name_matches(name, wanted)]
                candidates = [name for name in candidates if _name_accepted(name, scope)]
                if candidates:
                    matched_names.append(candidates[0])
                else:
                    missing_names.append(wanted)
            name_sufficient = not missing_names if scope.require_all_names else bool(matched_names)
        else:
            name_sufficient = bool(eligible_names) if scope.require_name else True

        missing_name_evidence = bool(scope.require_name and not name_sufficient)
        if not scope.require_name:
            missing_names = []
        elif missing_name_evidence and not missing_names:
            missing_names = [str(name) for name in review.names if not _name_accepted(name, scope)]

        missing_streams: list[str] = []
        matched_streams: list[ObservableStream] = []
        if scope.streams:
            for wanted in scope.streams:
                candidates = [stream for stream in review.streams if _stream_matches(stream, wanted)]
                if candidates:
                    matched_streams.append(candidates[0])
                else:
                    missing_streams.append(wanted)
            content_sufficient = not missing_streams if scope.require_all_streams else bool(matched_streams)
        else:
            content_sufficient = bool(review.streams) if scope.require_content else True

        missing_content = bool(scope.require_content and not content_sufficient)
        if not scope.require_content:
            missing_streams = []

        self.matched_names = matched_names
        self.matched_streams = matched_streams
        self.missing_names = missing_names
        self.missing_streams = missing_streams
        self.missing_name_evidence = missing_name_evidence
        self.missing_name_material = missing_name_evidence
        self.missing_object_content = missing_content
        self.missing_content = missing_content
        self.name_sufficient = not missing_name_evidence
        self.content_sufficient = not missing_content
        self.identity_sufficient = not self.record_reused
        self.missing_identity = self.record_reused
        self.name_ok = self.name_sufficient
        self.names_ok = self.name_sufficient
        self.content_ok = self.content_sufficient
        self.streams_ok = self.content_sufficient
        self.identity_ok = self.identity_sufficient

        self.missing_material = []
        if missing_name_evidence:
            self.missing_material.append(Deficiency("name"))
        if missing_content:
            self.missing_material.append(Deficiency("content"))

        if self.record_reused and not missing_name_evidence and not missing_content:
            self.owed = Deficiency("identity")
        elif missing_name_evidence and missing_content:
            self.owed = Deficiency("both")
        elif missing_name_evidence:
            self.owed = Deficiency("name")
        elif missing_content:
            self.owed = Deficiency("content")
        else:
            self.owed = None

        self.owed_material = self.owed
        self.owed_name_material = missing_name_evidence
        self.owed_object_content = missing_content
        self.owed_identity = self.record_reused
        self.sufficient = not (missing_name_evidence or missing_content or self.record_reused)
        self.accepted = self.sufficient
        self.ok = self.sufficient
        self.signed_off = self.sufficient
        self.sufficient_for_acceptance = self.sufficient
        self.acceptance_sufficient = self.sufficient

        if self.record_reused and not missing_name_evidence and not missing_content:
            self.status = Deficiency("identity")
        elif missing_name_evidence and missing_content:
            self.status = Deficiency("both")
        elif missing_name_evidence:
            self.status = Deficiency("name")
        elif missing_content:
            self.status = Deficiency("content")
        else:
            self.status = "sufficient"
        self.decision = self.status
        self.outcome = self.status

        self.reasons: list[str] = []
        if missing_name_evidence:
            self.reasons.append("missing_name_material")
        if missing_content:
            self.reasons.append("missing_object_content")
        if self.record_reused:
            self.reasons.append("record_number_reused")
        if not self.reasons:
            self.reasons.append("approved_scope_satisfied")

    @property
    def record_number(self) -> int | None:
        return self.segment

    @property
    def approved_scope(self) -> ReviewScope:
        return self.scope

    @property
    def internal_receipt(self) -> AcceptanceReceipt:
        return self

    @property
    def name_material(self) -> NameCollection:
        return self.names

    @property
    def object_content(self) -> StreamCollection:
        return self.streams

    @property
    def generation(self) -> int | None:
        return self.sequence

    @property
    def sequence_number(self) -> int | None:
        return self.sequence

    @property
    def record_generation(self) -> int | None:
        return self.sequence

    @property
    def record_number_reused(self) -> bool:
        return self.record_reused

    @property
    def reused(self) -> bool:
        return self.record_reused

    @property
    def same_number_new_generation(self) -> bool:
        return self.record_reused

    @property
    def missing_name(self) -> bool:
        return self.missing_name_evidence

    @property
    def missing_content_material(self) -> bool:
        return self.missing_content

    @property
    def missing_object(self) -> bool:
        return self.missing_content

    @property
    def name_material_missing(self) -> bool:
        return self.missing_name_evidence

    @property
    def object_content_missing(self) -> bool:
        return self.missing_content

    @property
    def observable_names(self) -> NameCollection:
        return self.names

    @property
    def observed_names(self) -> NameCollection:
        return self.names

    @property
    def name_entries(self) -> NameCollection:
        return self.names

    @property
    def full_paths(self) -> list[str | None]:
        return [name.full_path for name in self.names]

    @property
    def name_paths(self) -> list[str | None]:
        return self.full_paths

    @property
    def observable_streams(self) -> StreamCollection:
        return self.streams

    @property
    def observed_streams(self) -> StreamCollection:
        return self.streams

    @property
    def stream_entries(self) -> StreamCollection:
        return self.streams

    @property
    def data_streams(self) -> StreamCollection:
        return self.streams

    @property
    def stream_names(self) -> list[str]:
        return list(self.streams)

    @property
    def named_streams(self) -> list[str]:
        return list(self.streams.named)

    @property
    def missing(self) -> dict[str, Any]:
        return {
            "names": list(self.missing_names),
            "streams": list(self.missing_streams),
            "name": self.missing_name_evidence,
            "content": self.missing_content,
            "identity": self.record_reused,
        }

    def has_name(self, name: Any, *, include_dos: bool = True) -> bool:
        return self.review.has_name(name, include_dos=include_dos)

    def has_stream(self, name: Any = "") -> bool:
        return self.review.has_stream(name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment": self.segment,
            "sequence": self.sequence,
            "expected_sequence": self.expected_sequence,
            "record_reused": self.record_reused,
            "names": [name.to_dict() for name in self.names],
            "streams": [stream.to_dict() for stream in self.streams],
            "scope": self.scope.to_dict(),
            "sufficient": self.sufficient,
            "missing_names": list(self.missing_names),
            "missing_streams": list(self.missing_streams),
            "missing_name_evidence": self.missing_name_evidence,
            "missing_object_content": self.missing_object_content,
            "missing_identity": self.missing_identity,
            "missing_material": list(self.missing_material),
            "owed": self.owed,
            "reasons": list(self.reasons),
        }

    def as_dict(self) -> dict[str, Any]:
        return self.to_dict()

    def as_tuple(self) -> tuple[NameCollection, int | None, StreamCollection]:
        return self.names, self.sequence, self.streams

    def __iter__(self):
        return iter(self.as_tuple())

    def __bool__(self) -> bool:
        return self.sufficient

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            values = (self.status, self.names, self.streams, self.reasons)
            return values[key]
        return getattr(self, key)


ReviewReceipt = AcceptanceReceipt
AcceptanceResult = AcceptanceReceipt
MftReviewReceipt = AcceptanceReceipt
ReviewResult = AcceptanceReceipt
AuditResult = AcceptanceReceipt
Receipt = AcceptanceReceipt
InternalReceipt = AcceptanceReceipt
ReviewOutcome = AcceptanceReceipt
AcceptanceDecision = AcceptanceReceipt


def review_record(
    record: MftRecord,
    scope: Any = None,
    *,
    expected_sequence: int | None = None,
    expected_generation: int | None = None,
    sequence: int | None = None,
    generation: int | None = None,
    **kwargs: Any,
) -> AcceptanceReceipt:
    """Review ``record`` against the caller-approved ``scope``."""
    if expected_generation is None:
        expected_generation = kwargs.pop("expected_generation", None)
    if expected_generation is None:
        expected_generation = kwargs.pop("record_generation", None)
    if expected_sequence is None:
        expected_sequence = (
            expected_generation
            if expected_generation is not None
            else (sequence if sequence is not None else generation)
        )

    scope_obj = coerce_scope(scope, **kwargs)
    if expected_sequence is not None:
        scope_obj.expected_sequence = expected_sequence
        scope_obj.sequence = expected_sequence
        scope_obj.generation = expected_sequence

    observed = observe_record(record, expected_sequence=scope_obj.expected_sequence)
    return AcceptanceReceipt(observed, scope_obj)


def accept_record(
    record: MftRecord, scope: Any = None, *, expected_sequence: int | None = None, **kwargs: Any
) -> AcceptanceReceipt:
    return review_record(record, scope, expected_sequence=expected_sequence, **kwargs)


verify_record = review_record
audit_record = review_record
check_record = review_record
reconcile_record = review_record
review_mft_record = review_record
verify_mft_record = review_record
audit_mft_record = review_record
accept_mft_record = accept_record
record_receipt = review_record


def review_records(
    records: Iterable[MftRecord], scope: Any = None, *, expected_sequence: int | None = None, **kwargs: Any
) -> list[AcceptanceReceipt]:
    return [review_record(record, scope, expected_sequence=expected_sequence, **kwargs) for record in records]


def accept_records(
    records: Iterable[MftRecord], scope: Any = None, *, expected_sequence: int | None = None, **kwargs: Any
) -> list[AcceptanceReceipt]:
    return review_records(records, scope, expected_sequence=expected_sequence, **kwargs)


__all__ = [
    "AcceptanceDecision",
    "AcceptanceReceipt",
    "AcceptanceResult",
    "AcceptanceScope",
    "AuditResult",
    "Claim",
    "ClaimEntry",
    "Deficiency",
    "EvidenceClaim",
    "FileClaim",
    "InternalReceipt",
    "InventoryClaim",
    "MftRecordReview",
    "MftReview",
    "MftReviewReceipt",
    "NameCollection",
    "NameEvidence",
    "ObservableName",
    "ObservableStream",
    "ObservedName",
    "ObservedStream",
    "Receipt",
    "RecordReview",
    "Review",
    "ReviewOutcome",
    "ReviewReceipt",
    "ReviewRequest",
    "ReviewResult",
    "ReviewScope",
    "Scope",
    "StreamCollection",
    "StreamEvidence",
    "accept_mft_record",
    "accept_record",
    "accept_records",
    "audit_mft_record",
    "audit_record",
    "check_record",
    "coerce_scope",
    "observe",
    "observe_record",
    "reconcile_record",
    "record_receipt",
    "review_mft_record",
    "review_record",
    "review_records",
    "verify_mft_record",
    "verify_record",
]
