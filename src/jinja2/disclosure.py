"""Opt-in disclosure accounting for rendered template output.

A template can render notification previews in many small pieces.  A caller
may want to show only a limited number of *sensitive sources* while still
rendering ordinary text around them.  This module provides the runtime side
of that policy; :class:`~jinja2.compiler.DisclosureCodeGenerator` supplies the
compiler hook that routes dynamic output through :class:`DisclosureSession`.

The feature is entirely opt-in.  An :class:`~jinja2.Environment` without a
``disclosure`` policy compiles and renders exactly as before.

Values can be marked sensitive in two ways:

* wrap them explicitly with :class:`Sensitive`; nesting preserves the source
  path, so repeated reads from the same object share one accounting entry;
* declare field names with :class:`DisclosureMeter` (``sensitive_fields``) or
  a ``classify`` callback.  The runtime wraps those values during lookup and
  the compiler also passes the expression path to the meter.

Each rendering gets a fresh :class:`DisclosureSession`.  Consequently two
renders using the same environment never share a count, and the synchronous
and asynchronous entry points start from the same state.
"""

from __future__ import annotations

import re
import typing as t
from contextvars import ContextVar

from markupsafe import escape
from markupsafe import Markup

from .exceptions import SecurityError

if t.TYPE_CHECKING:
    from .runtime import Context


Hashable = t.Hashable


class DisclosureLimitExceeded(SecurityError):
    """Raised when a policy uses ``after_limit="raise"`` and a new sensitive
    source would exceed the configured limit.

    The exception deliberately does not include the rendered value.
    """

    def __init__(
        self,
        limit: int | None,
        count: int,
        source: t.Any = None,
        source_path: str | None = None,
    ) -> None:
        self.limit = limit
        self.count = count
        self.source = source
        self.source_path = source_path
        where = f" at {source_path!r}" if source_path else ""
        super().__init__(
            f"disclosure limit of {limit} sensitive source(s) exceeded{where};"
            f" {count} source(s) were already approved."
        )


class DisclosureChunk(str):
    """A string chunk that still remembers which sensitive source produced it.

    It is used as a safety net for values that reach ``generate``/``concat``
    without passing through the compiler helper, for example when an older
    template was compiled before the policy was enabled.  It behaves like a
    normal string everywhere else.
    """

    __slots__ = ("source_key", "stop", "escaped")

    def __new__(
        cls,
        value: str,
        source_key: Hashable | None = None,
        stop: bool = False,
        escaped: bool = False,
    ) -> DisclosureChunk:
        self = super().__new__(cls, value)
        self.source_key = source_key
        self.stop = stop
        self.escaped = escaped
        return self


class Sensitive:
    """Transparent proxy marking a value as a sensitive disclosure source.

    ``source`` is an optional caller-defined stable token.  Two wrappers with
    the same token are treated as repeated displays of the same source;
    distinct tokens are counted separately.  If ``source`` is omitted, the
    wrapper's identity is the token, so reusing the same wrapper is a repeat
    while creating a new wrapper is a different source.

    Attribute and item access derive a source path from the parent, so
    ``user.ssn`` read twice is one source, while ``user.ssn`` and
    ``user.phone`` are two.
    """

    __slots__ = ("_value", "source", "_source_key")

    def __init__(self, value: t.Any, source: t.Any = None) -> None:
        object.__setattr__(self, "_value", value)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "_source_key", _make_source_key(source, self))

    def _derived_value(self, value: t.Any, part: t.Any) -> Sensitive:
        return Sensitive(value, source=(self._source_key, part))

    @property
    def value(self) -> t.Any:
        return self._value

    def __repr__(self) -> str:
        return "<Sensitive>"

    def __str__(self) -> str:
        return DisclosureChunk(str(self._value), self._source_key)

    def __bytes__(self) -> bytes:
        return bytes(self._value)

    def __format__(self, format_spec: str) -> str:
        return format(self._value, format_spec)

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)

    def __contains__(self, item: t.Any) -> bool:
        return item in self._value

    def __iter__(self) -> t.Iterator[t.Any]:
        for index, item in enumerate(self._value):
            yield self._derived_value(item, index)

    def __getattr__(self, name: str) -> t.Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return self._derived_value(getattr(self._value, name), name)

    def __getitem__(self, key: t.Any) -> t.Any:
        return self._derived_value(self._value[key], key)

    def __call__(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        return Sensitive(self._value(*args, **kwargs), source=self._source_key)

    def __eq__(self, other: t.Any) -> bool:
        return self._value == _unwrap(other)

    def __ne__(self, other: t.Any) -> bool:
        return self._value != _unwrap(other)

    def __lt__(self, other: t.Any) -> bool:
        return self._value < _unwrap(other)

    def __le__(self, other: t.Any) -> bool:
        return self._value <= _unwrap(other)

    def __gt__(self, other: t.Any) -> bool:
        return self._value > _unwrap(other)

    def __ge__(self, other: t.Any) -> bool:
        return self._value >= _unwrap(other)

    def __hash__(self) -> int:
        return hash(self._value)

    def _binary(self, other: t.Any, op: t.Callable[[t.Any, t.Any], t.Any]) -> Sensitive:
        other_value = _unwrap(other)
        if isinstance(other, Sensitive):
            source: t.Any = ("combine", self._source_key, other._source_key)
        else:
            source = self._source_key
        return Sensitive(op(self._value, other_value), source=source)

    def _rbinary(
        self, other: t.Any, op: t.Callable[[t.Any, t.Any], t.Any]
    ) -> Sensitive:
        source: t.Any = self._source_key
        if isinstance(other, Sensitive):
            source = ("combine", other._source_key, self._source_key)
            other = other._value
        return Sensitive(op(other, self._value), source=source)

    def __add__(self, other: t.Any) -> Sensitive:
        return self._binary(other, lambda a, b: a + b)

    def __radd__(self, other: t.Any) -> Sensitive:
        return self._rbinary(other, lambda a, b: a + b)

    def __sub__(self, other: t.Any) -> Sensitive:
        return self._binary(other, lambda a, b: a - b)

    def __rsub__(self, other: t.Any) -> Sensitive:
        return self._rbinary(other, lambda a, b: a - b)

    def __mul__(self, other: t.Any) -> Sensitive:
        return self._binary(other, lambda a, b: a * b)

    def __rmul__(self, other: t.Any) -> Sensitive:
        return self._rbinary(other, lambda a, b: a * b)

    def __truediv__(self, other: t.Any) -> Sensitive:
        return self._binary(other, lambda a, b: a / b)

    def __rtruediv__(self, other: t.Any) -> Sensitive:
        return self._rbinary(other, lambda a, b: a / b)

    def __mod__(self, other: t.Any) -> Sensitive:
        return self._binary(other, lambda a, b: a % b)

    def __rmod__(self, other: t.Any) -> Sensitive:
        return self._rbinary(other, lambda a, b: a % b)


def _unwrap(value: t.Any) -> t.Any:
    if isinstance(value, Sensitive):
        return value._value
    return value


def _make_source_key(source: t.Any, owner: t.Any) -> Hashable:
    if source is None:
        return ("object", id(owner))
    try:
        hash(source)
    except TypeError:
        return ("repr", repr(source))
    return ("source", source)


def _value_identity(value: t.Any) -> Hashable:
    """Return a stable token for a value during one rendering.

    Object identity distinguishes separate loop values that happen to be
    equal.  Primitive immutable values are kept alive by the render context,
    so their identity is stable for the duration of a render as well.
    """

    return id(value)


def _is_undefined(value: t.Any) -> bool:
    """Avoid wrapping Jinja's Undefined without importing runtime here."""

    return getattr(type(value), "_fail_with_undefined_error", None) is not None


_FIELD_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class DisclosureMeter:
    """Caller-defined disclosure policy.

    :param limit: maximum number of *distinct* sensitive sources that may
        be shown.  ``None`` means no numeric limit (still useful for repeated
        source accounting).
    :param after_limit: what to do when a new sensitive source is denied:
        ``"continue"`` (default) keeps rendering ordinary text, ``"truncate"``
        stops after emitting the boundary once, and ``"raise"`` raises
        :class:`DisclosureLimitExceeded`.
    :param boundary: text emitted at the first denied source.  A callable is
        invoked without arguments.  The default is an empty string.
    :param sensitive_fields: names/paths that should be treated as sensitive,
        in addition to explicit :class:`Sensitive` wrappers.  Matching is done
        against the expression path and its identifier tokens, so declaring
        ``"ssn"`` covers ``user.ssn`` and ``user.ssn|upper``.
    :param classify: optional ``callable(value, source_path)`` returning a
        truthy value for sensitive data.  It is consulted after explicit
        wrappers and the ``sensitive_fields`` check.
    :param count_repeats: if true, every display of a sensitive source counts;
        the default counts a repeated display only once.
    """

    def __init__(
        self,
        limit: int | None = None,
        *,
        after_limit: str = "continue",
        boundary: str | t.Callable[[], str] = "",
        sensitive_fields: t.Iterable[str] = (),
        classify: t.Callable[[t.Any, str], t.Any] | None = None,
        count_repeats: bool = False,
    ) -> None:
        if after_limit not in {"continue", "truncate", "raise"}:
            raise ValueError("after_limit must be 'continue', 'truncate', or 'raise'")
        if limit is not None and limit < 0:
            raise ValueError("limit must be non-negative or None")
        self.limit = limit
        self.after_limit = after_limit
        self.boundary = boundary
        self.sensitive_fields = frozenset(sensitive_fields)
        self.classify = classify
        self.count_repeats = count_repeats

    def new_session(self) -> DisclosureSession:
        return DisclosureSession(self)

    def is_sensitive(self, value: t.Any, source_path: str) -> bool:
        if source_path and self.sensitive_fields:
            tokens = set(_FIELD_TOKEN.findall(source_path))
            if tokens & self.sensitive_fields:
                return True
            if source_path in self.sensitive_fields:
                return True
        if self.classify is not None:
            return bool(self.classify(value, source_path))
        return False

    def source_key(self, value: t.Any, source_path: str) -> Hashable:
        return ("expression", source_path, _value_identity(value))

    def allow(self, source_key: Hashable, session: DisclosureSession) -> bool:
        if not self.count_repeats and source_key in session.seen:
            return True
        if self.limit is None:
            return True
        return session.count < self.limit

    def boundary_text(self) -> str:
        if callable(self.boundary):
            return str(self.boundary())
        return str(self.boundary)

    def wrap_lookup(self, value: t.Any, name: str) -> t.Any:
        """Return a marked value for a context lookup, if it is sensitive."""

        if isinstance(value, Sensitive) or _is_undefined(value):
            return value
        if self.is_sensitive(value, name):
            return Sensitive(value, source=("lookup", name))
        return value

    def wrap_attribute(self, value: t.Any, parent: t.Any, name: str) -> t.Any:
        """Mark an attribute/item result using the parent's identity."""

        if isinstance(value, Sensitive) or _is_undefined(value):
            return value
        if self.is_sensitive(value, name):
            return Sensitive(value, source=("attribute", id(parent), name))
        return value


#: Backwards-friendly alias for callers that use the word "policy".
DisclosurePolicy = DisclosureMeter


class DisclosureSession:
    """Per-render accounting state shared by sync and async rendering."""

    def __init__(self, meter: DisclosureMeter) -> None:
        self.meter = meter
        self.seen: set[Hashable] = set()
        self.count = 0
        self.exhausted = False
        self.truncated = False
        self._boundary_sent = False

    def reveal(self, value: t.Any, source_path: str = "<output>") -> t.Any:
        """Return a value to render after applying the disclosure policy.

        Sensitive values are replaced with the underlying value when approved,
        or with the boundary text (possibly empty) when denied.  Non-sensitive
        values pass through unchanged.
        """

        if isinstance(value, DisclosureChunk):
            if value.source_key is None:
                return value
            return self._reveal_sensitive(
                str.__str__(value), value.source_key, source_path
            )

        if isinstance(value, Sensitive):
            return self._reveal_sensitive(value._value, value._source_key, source_path)

        if self.meter.is_sensitive(value, source_path):
            key = self.meter.source_key(value, source_path)
            return self._reveal_sensitive(value, key, source_path)

        return value

    def _reveal_sensitive(self, value: t.Any, key: Hashable, source_path: str) -> t.Any:
        if key in self.seen and not self.meter.count_repeats:
            return value

        if self.meter.allow(key, self):
            self.seen.add(key)
            self.count += 1
            return value

        self.exhausted = True

        if self.meter.after_limit == "raise":
            raise DisclosureLimitExceeded(
                self.meter.limit, self.count, source_path=source_path
            )

        if self._boundary_sent:
            return ""

        self._boundary_sent = True
        boundary = self.meter.boundary_text()

        if self.meter.after_limit == "truncate":
            self.truncated = True
            return DisclosureChunk(boundary, stop=True)

        return boundary

    def concat(self, seq: t.Iterable[t.Any]) -> str:
        """Join generated fragments, stopping exactly after the boundary."""

        parts: list[str] = []

        for part in seq:
            if isinstance(part, Sensitive) or (
                isinstance(part, DisclosureChunk) and part.source_key is not None
            ):
                part = self.reveal(part, "<concat>")

            parts.append(str(part))

            if isinstance(part, DisclosureChunk) and part.stop:
                return DisclosureChunk("".join(parts), stop=True, escaped=part.escaped)

        return "".join(parts)

    def finalize_chunk(self, chunk: t.Any) -> t.Any:
        """Process one item yielded by ``generate``."""

        if isinstance(chunk, Sensitive) or (
            isinstance(chunk, DisclosureChunk) and chunk.source_key is not None
        ):
            return str(self.reveal(chunk, "<stream>"))
        return chunk


_current_session: ContextVar[DisclosureSession | None] = ContextVar(
    "jinja2_disclosure_session", default=None
)


def get_current_session() -> DisclosureSession | None:
    return _current_session.get()


def set_current_session(session: DisclosureSession | None) -> t.Any:
    return _current_session.set(session)


def reset_current_session(token: t.Any) -> None:
    _current_session.reset(token)


def render_value(context: Context, value: t.Any, source_path: str) -> str:
    """Runtime helper emitted by :class:`DisclosureCodeGenerator`.

    The helper applies the active policy first, then performs the exact
    escaping/string conversion the compiler would normally do.  Boundary
    chunks are returned as :class:`DisclosureChunk` so stream wrappers can
    stop on the correct fragment.
    """

    session = context.disclosure_session

    if session is not None:
        value = session.reveal(value, source_path)
        if isinstance(value, DisclosureChunk) and value.source_key is not None:
            value = str.__str__(value)

    stop = isinstance(value, DisclosureChunk) and value.stop
    already_escaped = isinstance(value, DisclosureChunk) and value.escaped

    if context.eval_ctx.autoescape:
        text = str.__str__(value) if already_escaped else str(escape(value))
    else:
        text = str.__str__(value) if isinstance(value, DisclosureChunk) else str(value)

    if stop:
        return DisclosureChunk(
            text, stop=True, escaped=bool(context.eval_ctx.autoescape)
        )
    return text


def concat_for_context(context: Context, seq: t.Iterable[t.Any]) -> str:
    """Runtime helper used in place of ``environment.concat`` for a render."""

    session = context.disclosure_session
    if session is None:
        return context.environment.concat(seq)
    return session.concat(seq)


def concat_values(context: Context, seq: t.Iterable[t.Any]) -> str:
    """Join the operands of a ``~`` expression with disclosure awareness."""

    session = context.disclosure_session
    autoescape = context.eval_ctx.autoescape
    parts: list[t.Any] = []
    stop = False
    boundary_escaped = False

    for part in seq:
        if session is not None and (
            isinstance(part, Sensitive)
            or (isinstance(part, DisclosureChunk) and part.source_key is not None)
        ):
            part = session.reveal(part, "<concat>")

        if isinstance(part, DisclosureChunk) and part.stop:
            stop = True
            boundary_escaped = part.escaped

        if autoescape and not boundary_escaped:
            parts.append(escape(part))
        else:
            parts.append(str(part))

        if stop:
            break

    if autoescape:
        text = str(Markup("").join(parts))
    else:
        text = "".join(str(part) for part in parts)

    if stop:
        return DisclosureChunk(text, stop=True, escaped=autoescape)
    return text
