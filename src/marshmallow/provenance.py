"""Field-origin (provenance) tracking for deserialization.

Marshmallow schemas routinely normalize input: ``pre_load`` hooks add
internal fields, ``load_default`` supplies values, and ``Constant`` fields
replace whatever the client sent.  In a compliance context it is often not
enough to know *what* a value is; the loader must also know *where it came
from* before the value may be persisted.

This module provides an optional, declarative provenance layer:

* :class:`Source` describes the origin of a loaded value: ``input``,
  ``constant`` or ``derived``.
* :class:`FieldSource` is the full record attached to a loaded field.  It
  keeps the declared field name, the external ``data_key``, the final
  internal key and, when a hook renamed a key, the original external key.
* :class:`SourcedDict` is a normal ``dict`` whose ``sources`` attribute maps
  final keys to :class:`FieldSource` records.
* :class:`SourcedValue` lets a normalization hook tag a value explicitly
  when the default classification is not precise enough.

Provenance tracking is opt-in.  Use ``Schema.Meta.track_sources = True`` or
``schema.load(data, return_sources=True)`` to receive a :class:`SourcedDict`.
Per-field policies via ``Field(allowed_sources=...)`` are always enforced,
even when sources are not returned.
"""

from __future__ import annotations

import dataclasses
import enum
import typing
from collections.abc import Iterable, Mapping


class Source(str, enum.Enum):
    """Origin of a value produced by ``Schema.load``.

    ``INPUT`` values were present in the payload submitted to the loader.
    ``CONSTANT`` values were supplied internally, for example by a
    ``pre_load`` hook, a ``load_default`` or a ``Constant`` field.  ``DERIVED``
    values were computed from other loaded fields.

    Members are strings so they can be used in configuration and serialized
    without a separate step.
    """

    INPUT = "input"
    CONSTANT = "constant"
    DERIVED = "derived"

    @classmethod
    def coerce(cls, value: Source | str) -> Source:
        """Return *value* as a :class:`Source`.

        Strings are matched case-insensitively.
        """
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls(value.strip().lower())
            except ValueError as error:
                allowed = ", ".join(repr(member.value) for member in cls)
                raise ValueError(
                    f"Unknown field source {value!r}. Expected one of {allowed}."
                ) from error
        raise TypeError(
            f"Field source must be a Source or string, not {type(value).__name__}."
        )

    def __str__(self) -> str:
        return self.value


#: Alias used by type annotations and user code.
SourceLike = Source | str


@dataclasses.dataclass(frozen=True)
class FieldSource:
    """Provenance record for one field in a loaded result.

    :param source: The origin of the value.
    :param name: The field name declared on the schema.
    :param key: The final key in the internal (loaded) representation.
    :param data_key: The external key accepted by ``load``.
    :param origin: The original external key when a normalization hook
        renamed the value.  For a plain input value this is the same as
        ``data_key``.
    """

    source: Source
    name: str | None = None
    key: str | None = None
    data_key: str | None = None
    origin: str | None = None

    def bind(
        self,
        *,
        name: str | None = None,
        key: str | None = None,
        data_key: str | None = None,
        origin: str | None = None,
    ) -> FieldSource:
        """Return a copy with the supplied location metadata filled in.

        Values passed as ``None`` leave the existing value untouched.
        """
        return dataclasses.replace(
            self,
            name=self.name if name is None else name,
            key=self.key if key is None else key,
            data_key=self.data_key if data_key is None else data_key,
            origin=self.origin if origin is None else origin,
        )

    @property
    def is_input(self) -> bool:
        """Whether this value came from the submitted payload."""
        return self.source is Source.INPUT

    def describe(self) -> str:
        """Human-readable one-line summary, useful in diagnostics."""
        parts = [f"source={self.source.value}"]
        if self.key is not None:
            parts.append(f"field={self.key!r}")
        if self.origin is not None and self.origin != self.data_key:
            parts.append(f"original_key={self.origin!r}")
        if self.data_key is not None:
            parts.append(f"data_key={self.data_key!r}")
        return ", ".join(parts)


class SourcedValue:
    """Wrapper used by normalization hooks to declare a value's origin.

    Example::

        from marshmallow.provenance import Source, SourcedValue


        @pre_load
        def normalize(self, data, **kwargs):
            data["risk_level"] = SourcedValue("low", Source.DERIVED)
            return data

    The schema unwraps the value before field deserialization and records
    the declared source.  Plain values added by a ``pre_load`` hook default
    to :attr:`Source.CONSTANT`; values added after deserialization (by a
    ``post_load`` hook) default to :attr:`Source.DERIVED`.
    """

    __slots__ = ("source", "value")

    def __init__(self, value: typing.Any, source: SourceLike = Source.CONSTANT):
        self.value = value
        self.source = Source.coerce(source)

    def __repr__(self) -> str:
        return f"<SourcedValue source={self.source.value!r} value={self.value!r}>"


class SourcedDict(dict):
    """A ``dict`` that additionally carries field provenance.

    ``sources`` maps final internal keys to :class:`FieldSource` instances.
    Nested values loaded from a :class:`Nested` field are themselves
    :class:`SourcedDict` instances, so provenance is available at every level.

    Because this is a real ``dict`` subclass, existing code that treats the
    result as a mapping keeps working.
    """

    def __init__(
        self,
        *args: typing.Any,
        sources: Mapping[str, FieldSource] | None = None,
        **kwargs: typing.Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.sources: dict[str, FieldSource] = dict(sources or {})

    def source_of(self, key: str) -> FieldSource | None:
        """Return provenance for *key*, or ``None`` if it is not recorded."""
        return self.sources.get(key)

    def source_for(self, key: str) -> Source | None:
        """Return the :class:`Source` for *key*, or ``None``."""
        provenance = self.sources.get(key)
        return provenance.source if provenance is not None else None

    def provenance(self) -> dict[str, FieldSource]:
        """Return a copy of the provenance mapping."""
        return dict(self.sources)

    def iter_sources(self) -> typing.Iterator[tuple[str, FieldSource]]:
        """Iterate over ``(key, FieldSource)`` pairs."""
        return iter(self.sources.items())

    def set_sourced(
        self,
        key: str,
        value: typing.Any,
        source: SourceLike = Source.CONSTANT,
        *,
        origin: str | None = None,
    ) -> None:
        """Store *value* and record it as coming from *source*.

        Convenience for hooks that already work with a :class:`SourcedDict`.
        """
        self[key] = value
        self.sources[key] = FieldSource(
            Source.coerce(source), key=key, origin=origin or key
        )


def normalize_allowed_sources(
    allowed_sources: SourceLike | Iterable[SourceLike] | None,
) -> frozenset[Source] | None:
    """Normalize a field-level allowed-sources declaration.

    ``None`` means unrestricted.  A single member or string is accepted, as
    is any iterable of members/strings.  An empty collection means that no
    source is acceptable.
    """
    if allowed_sources is None:
        return None
    if isinstance(allowed_sources, (str, Source)):
        return frozenset((Source.coerce(allowed_sources),))
    if not isinstance(allowed_sources, Iterable):
        raise TypeError(
            "allowed_sources must be None, a Source, a string, or an iterable "
            "of those values."
        )
    return frozenset(Source.coerce(source) for source in allowed_sources)


def _same_value(left: typing.Any, right: typing.Any) -> bool:
    """Best-effort value identity used to follow renamed keys."""
    if left is right:
        return True
    try:
        equal = left == right
    except Exception:  # noqa: BLE001 - exotic values may not support equality
        return False
    if isinstance(equal, bool):
        return equal
    try:
        return bool(equal)
    except Exception:  # noqa: BLE001
        return False


class SourceTracker:
    """Resolve origins for keys after normalization hooks ran.

    The tracker compares a pre-hook snapshot with the data that will actually
    be deserialized.  Keys present before are input keys.  If a key disappeared
    and the same value appears under a new name, the rename inherits the old
    key's origin.  Other new keys are internally injected.

    This object is private API.  It exists so that renaming input keys in
    ``pre_load`` does not silently turn client data into "internal" data.
    """

    def __init__(
        self,
        original: Mapping[str, typing.Any] | None,
        processed: Mapping[str, typing.Any] | None,
        *,
        default_source: SourceLike = Source.INPUT,
        injected_source: SourceLike = Source.CONSTANT,
        base_sources: Mapping[str, FieldSource] | None = None,
    ) -> None:
        self.original = dict(original or {})
        self.processed = dict(processed or {})
        self.default_source = Source.coerce(default_source)
        self.injected_source = Source.coerce(injected_source)
        self.base_sources = dict(base_sources or {})
        self._removed = [
            (key, value)
            for key, value in self.original.items()
            if key not in self.processed
        ]

    def resolve(self, key: str, value: typing.Any) -> FieldSource:
        """Return the origin of *key*/*value* in the processed mapping."""
        if key in self.base_sources:
            return self.base_sources[key]
        if key in self.original:
            return FieldSource(self.default_source, origin=key)
        for old_key, old_value in self._removed:
            if _same_value(old_value, value):
                inherited = self.base_sources.get(
                    old_key, FieldSource(self.default_source, origin=old_key)
                )
                return inherited.bind(origin=old_key)
        return FieldSource(self.injected_source)


__all__ = [
    "FieldSource",
    "Source",
    "SourceLike",
    "SourcedDict",
    "SourcedValue",
    "normalize_allowed_sources",
]
