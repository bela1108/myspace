"""
requests.hooks
~~~~~~~~~~~~~~

This module provides the capabilities for the Requests hooks system.

Available hooks:

``response``:
    The response generated from a Request.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from . import _types as _t
    from .models import Response

HOOKS: list[str] = ["response"]


@dataclass(frozen=True)
class ResponseHookCommand:
    pass


@dataclass(frozen=True)
class BorrowStream(ResponseHookCommand):
    pass


@dataclass(frozen=True)
class TakeOverStream(ResponseHookCommand):
    pass


@dataclass(frozen=True)
class ReplaceResponse(ResponseHookCommand):
    response: Response
    take_ownership: bool = False


@dataclass(frozen=True)
class ReplaceResponseFailed(ResponseHookCommand):
    error: BaseException
    response: Response | None = None
    take_ownership: bool = False


class ResponseHookLifecycle:
    def __init__(self, response: Response) -> None:
        self._response: Response | None = response
        self._raw = response.raw
        self._framework_owns_stream = True

    @property
    def response(self) -> Response:
        if self._response is None:
            raise RuntimeError("The response hook stream is no longer active")
        return self._response

    @property
    def framework_owns_stream(self) -> bool:
        return self._framework_owns_stream

    def borrow(self) -> BorrowStream:
        return BorrowStream()

    def take_over(self) -> TakeOverStream:
        self._require_active_stream()
        self._framework_owns_stream = False
        return TakeOverStream()

    def stream(self, chunk_size: int = 1, decode_content: bool = True) -> Iterable[Any]:
        self._require_active_stream()
        if hasattr(self._raw, "stream"):
            return self._raw.stream(chunk_size, decode_content=decode_content)

        def read_stream() -> Iterator[Any]:
            while True:
                chunk = self._raw.read(chunk_size)
                if not chunk:
                    break
                yield chunk

        return read_stream()

    def replace(
        self,
        response: Response,
        *,
        take_ownership: bool = False,
    ) -> ReplaceResponse:
        return ReplaceResponse(
            response=response,
            take_ownership=take_ownership,
        )

    def replace_failed(
        self,
        error: BaseException,
        *,
        response: Response | None = None,
        take_ownership: bool = False,
    ) -> ReplaceResponseFailed:
        return ReplaceResponseFailed(
            error=error,
            response=response,
            take_ownership=take_ownership,
        )

    def apply(self, command: ResponseHookCommand) -> Response:
        if isinstance(command, BorrowStream):
            return self.response

        if isinstance(command, TakeOverStream):
            self.take_over()
            return self.response

        if isinstance(command, ReplaceResponse):
            return self._replace(
                command.response,
                take_ownership=command.take_ownership,
            )

        if isinstance(command, ReplaceResponseFailed):
            self._replace_failed(
                command.error,
                response=command.response,
                take_ownership=command.take_ownership,
            )

        raise TypeError(f"Unknown response hook command: {type(command)!r}")

    def close_owned_stream(self) -> None:
        if self._framework_owns_stream:
            self._close_current_stream()

    def adopt_response(self, response: Any) -> Response:
        response = self._as_response(response)
        self._response = response
        self._raw = response.raw
        self._framework_owns_stream = True
        return response

    def _as_response(self, value: Any) -> Response:
        if not hasattr(value, "raw"):
            raise TypeError("Replacement value must be a Response")
        return cast("Response", value)

    def _replace(
        self,
        response: Response,
        *,
        take_ownership: bool,
    ) -> Response:
        response = self._as_response(response)

        if self._framework_owns_stream:
            self._close_current_stream()

        self._response = response
        self._raw = response.raw
        self._framework_owns_stream = not take_ownership
        return response

    def _replace_failed(
        self,
        error: BaseException,
        *,
        response: Response | None,
        take_ownership: bool,
    ) -> None:
        if self._framework_owns_stream:
            self._close_current_stream()

        if response is not None:
            response = self._as_response(response)
            if not take_ownership:
                response.close()

        raise error

    def _close_current_stream(self) -> None:
        if self._raw is not None:
            current_response = self._response
            assert current_response is not None
            current_response.close()
        self._raw = None
        self._response = None
        self._framework_owns_stream = False

    def _require_active_stream(self) -> None:
        if self._raw is None:
            raise RuntimeError("The response hook stream is no longer active")


def default_hooks() -> dict[str, list[_t.HookType]]:
    return {event: [] for event in HOOKS}


def _hook_accepts_lifecycle(hook: _t.HookType) -> bool:
    try:
        parameters = inspect.signature(hook).parameters
    except (TypeError, ValueError):
        return False

    return "lifecycle" in parameters


def _is_unsupported_lifecycle_kwarg(error: TypeError) -> bool:
    message = str(error)
    return "lifecycle" in message and (
        "unexpected keyword argument" in message
        or "got an unexpected keyword argument" in message
    )


# TODO: response is the only one


def dispatch_hook(
    key: str,
    hooks: _t.HooksInputType | None,
    hook_data: Response,
    **kwargs: Any,
) -> Response:
    """Dispatches a hook dictionary on a given piece of data."""
    hooks_dict = hooks or {}
    hook_list: Iterable[_t.HookType] | _t.HookType | None = hooks_dict.get(key)
    if hook_list:
        if isinstance(hook_list, Callable):
            hook_list = [hook_list]
        lifecycle = (
            ResponseHookLifecycle(hook_data) if hasattr(hook_data, "raw") else None
        )
        for hook in hook_list:
            try:
                if lifecycle is not None and _hook_accepts_lifecycle(hook):
                    try:
                        _hook_data = hook(hook_data, lifecycle=lifecycle, **kwargs)
                    except TypeError as exc:
                        if not _is_unsupported_lifecycle_kwarg(exc):
                            raise
                        _hook_data = hook(hook_data, **kwargs)
                else:
                    _hook_data = hook(hook_data, **kwargs)
            except BaseException:
                if lifecycle is not None:
                    lifecycle.close_owned_stream()
                raise

            if isinstance(_hook_data, ResponseHookCommand):
                assert lifecycle is not None
                hook_data = lifecycle.apply(_hook_data)
            elif lifecycle is not None and hasattr(_hook_data, "raw"):
                hook_data = lifecycle.adopt_response(_hook_data)
            elif _hook_data is not None:
                hook_data = _hook_data
    return hook_data
