"""
requests.hooks
~~~~~~~~~~~~~~

This module provides the capabilities for the Requests hooks system.

Available hooks:

``response``:
    The response generated from a Request.

``observe_response``:
    A read-only view of selected response metadata.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from .structures import CaseInsensitiveDict

if TYPE_CHECKING:
    from . import _types as _t
    from .models import Response

OBSERVABLE_RESPONSE_FIELDS = frozenset(
    {
        "status_code",
        "reason",
        "headers",
        "url",
        "encoding",
        "elapsed",
        "is_redirect",
        "is_permanent_redirect",
    }
)

HOOKS: list[str] = ["response", "observe_response"]


def default_hooks() -> dict[str, list[Any]]:
    hooks: dict[str, list[Any]] = {event: [] for event in HOOKS}
    return hooks


if TYPE_CHECKING:
    HookList = Iterable[_t.HookType] | _t.HookType


class _ReadOnlyHeaders(Mapping[str, str]):
    __slots__ = ("_store",)

    def __init__(self, headers: Mapping[str, str]) -> None:
        store: dict[str, tuple[str, str]] = {}
        for key, value in headers.items():
            store[key.lower()] = (key, value)
        object.__setattr__(self, "_store", store)

    def __getitem__(self, key: str) -> str:
        return self._store[key.lower()][1]

    def __iter__(self) -> Iterator[str]:
        return iter(cased_key for cased_key, _ in self._store.values())

    def __len__(self) -> int:
        return len(self._store)


class ResponseView(Mapping[str, object]):
    """Read-only response metadata selected for observation hooks."""

    __slots__ = ("_fields",)

    def __init__(self, response: Response, fields: Sequence[str] | str) -> None:
        if isinstance(fields, str):
            selected_fields = (fields,)
        else:
            selected_fields = tuple(dict.fromkeys(fields))

        if not selected_fields:
            raise ValueError("At least one response field must be selected")

        unknown_fields = sorted(set(selected_fields) - OBSERVABLE_RESPONSE_FIELDS)
        if unknown_fields:
            raise ValueError(
                f"Unsupported response fields: {', '.join(unknown_fields)}"
            )

        values: dict[str, object] = {}
        for field in selected_fields:
            value = getattr(response, field)
            if field == "headers":
                value = _ReadOnlyHeaders(CaseInsensitiveDict(value))
            values[field] = value

        object.__setattr__(self, "_fields", values)

    def __getattr__(self, name: str) -> object:
        try:
            return self._fields[name]
        except KeyError:
            raise AttributeError(
                f"'{type(self).__name__}' object has no attribute '{name}'"
            ) from None

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ResponseView does not support attribute assignment")

    def __getitem__(self, key: str) -> object:
        try:
            return self._fields[key]
        except KeyError:
            raise KeyError(key) from None

    def __iter__(self) -> Iterator[str]:
        return iter(self._fields)

    def __len__(self) -> int:
        return len(self._fields)

    def __repr__(self) -> str:
        return f"ResponseView({dict(self._fields)!r})"


def observe_response(
    fields: Sequence[str] | str, callback: Callable[[ResponseView], Any]
) -> Callable[[Response], None]:
    """Create an observation hook that only receives selected response fields."""

    def observation_hook(response: Response) -> None:
        callback(ResponseView(response, fields))

    observation_hook.__name__ = callback.__name__
    observation_hook.__doc__ = callback.__doc__
    return observation_hook


def response_observer(
    fields: Sequence[str] | str, callback: Callable[[ResponseView], Any]
) -> Callable[[Response], None]:
    """Alias for :func:`observe_response`."""
    return observe_response(fields, callback)


def _as_hook_list(
    hook_list: HookList,
) -> list[_t.HookType]:
    if isinstance(hook_list, Callable):
        return [hook_list]
    return list(hook_list)


def _dispatch_observation_hooks(
    hooks: _t.HooksInputType | None, response: Response
) -> None:
    observation_hooks = (hooks or {}).get("observe_response")
    if not observation_hooks:
        return

    for observation_hook in _as_hook_list(observation_hooks):
        observation_hook(response)


def dispatch_hook(
    key: str,
    hooks: _t.HooksInputType | None,
    hook_data: Response,
    **kwargs: Any,
) -> Response:
    """Dispatches a hook dictionary on a given piece of data."""
    hooks_dict = hooks or {}
    if key == "observe_response":
        _dispatch_observation_hooks(hooks_dict, hook_data)
        return hook_data

    hook_list: HookList | None = hooks_dict.get(key)
    if hook_list:
        for hook in _as_hook_list(hook_list):
            _hook_data = hook(hook_data, **kwargs)
            if _hook_data is not None:
                hook_data = _hook_data

    if key == "response":
        _dispatch_observation_hooks(hooks, hook_data)
    return hook_data
