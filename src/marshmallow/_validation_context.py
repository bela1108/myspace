"""Private runtime support for field-scoped validation lookups."""

from __future__ import annotations

import contextvars
import typing

try:
    from types import EllipsisType
except ImportError:  # Python<3.10
    EllipsisType = type(Ellipsis)  # type: ignore[misc]

_DefaultT = typing.TypeVar("_DefaultT")
LookupCallable = typing.Callable[[typing.Any], typing.Any]

_CURRENT_FIELD_VALIDATION_CONTEXT: contextvars.ContextVar[
    FieldValidationContext | None
] = contextvars.ContextVar("field_validation_context", default=None)


class FieldValidationContext:
    """Lookup capability available for one field validation call."""

    def __init__(
        self,
        *,
        field_name: str,
        data_key: str,
        index: int | None,
        lookup: LookupCallable | None,
    ) -> None:
        self.field_name = field_name
        self.data_key = data_key
        self.index = index
        self._lookup = lookup
        self._active = False
        self._sealed = False
        self._token: contextvars.Token[FieldValidationContext | None] | None = None

    @property
    def has_query(self) -> bool:
        """Whether an explicit lookup was configured for this field."""
        return self._lookup is not None

    def query(
        self, value: typing.Any, default: _DefaultT | EllipsisType = ...
    ) -> typing.Any | _DefaultT:
        """Query the lookup configured for the current field."""
        if not self._active:
            if default is not ...:
                return default
            raise LookupError(
                "Validation context is only available during field validation."
            )
        if self._lookup is None:
            if default is not ...:
                return default
            raise LookupError(
                f"No validation lookup was configured for field {self.field_name!r}."
            )
        return self._lookup(value)

    def __enter__(self) -> FieldValidationContext:
        if self._sealed:
            raise LookupError(
                "Validation context cannot be reused after field validation."
            )
        self._active = True
        self._token = _CURRENT_FIELD_VALIDATION_CONTEXT.set(self)
        return self

    def __exit__(self, *args: object) -> None:
        self._active = False
        self._sealed = True
        _CURRENT_FIELD_VALIDATION_CONTEXT.reset(
            typing.cast(
                "contextvars.Token[FieldValidationContext | None]", self._token
            )
        )


class ValidationContext:
    """Access point for the currently active field validation context."""

    @classmethod
    def get(
        cls, default: _DefaultT | EllipsisType = ...
    ) -> FieldValidationContext | _DefaultT:
        """Return the current field context, or ``default`` if none is active."""
        current = _CURRENT_FIELD_VALIDATION_CONTEXT.get()
        if current is None:
            if default is not ...:
                return default
            raise LookupError("No field validation context is active.")
        return current


class _LoadValidationContext:
    """Private lookup mapping carried through one load operation."""

    def __init__(
        self,
        lookups: typing.Mapping[str, LookupCallable] | None,
        *,
        path: tuple[str, ...] = (),
    ) -> None:
        self._lookups = dict(lookups) if lookups is not None else {}
        self._path = path

    def field_context(
        self, field: typing.Any, *, index: int | None = None
    ) -> FieldValidationContext:
        field_name = typing.cast("str", field.name)
        dotted_name = ".".join((*self._path, field_name))
        lookup = self._lookups.get(dotted_name)
        if lookup is None and self._path:
            lookup = self._lookups.get(field_name)
        return FieldValidationContext(
            field_name=field_name,
            data_key=field.data_key if field.data_key is not None else field_name,
            index=index,
            lookup=lookup,
        )

    def nested(self, field: typing.Any) -> _LoadValidationContext:
        return _LoadValidationContext(
            self._lookups,
            path=(*self._path, typing.cast("str", field.name)),
        )
