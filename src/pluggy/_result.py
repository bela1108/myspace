"""
Hook wrapper "result" utilities.
"""

from __future__ import annotations

from collections.abc import Callable
from types import TracebackType
from typing import cast
from typing import final
from typing import Generic
from typing import TypeAlias
from typing import TypeVar


_ExcInfo: TypeAlias = tuple[type[BaseException], BaseException, TracebackType | None]
ResultType = TypeVar("ResultType")


def _copy_public(value: object) -> object:
    """Copy built-in containers so an observer cannot mutate the live result."""
    # Use type(), not isinstance(): an impostor can claim a container type
    # through __class__ (e.g. Mock(spec=dict)) without being iterable.
    cls = type(value)
    try:
        if issubclass(cls, list):
            return [_copy_public(item) for item in value]
        if issubclass(cls, dict):
            return {key: _copy_public(item) for key, item in value.items()}
        if issubclass(cls, set):
            return {_copy_public(item) for item in value}
        if issubclass(cls, frozenset):
            return frozenset(_copy_public(item) for item in value)
        if issubclass(cls, tuple):
            return tuple(_copy_public(item) for item in value)
    except Exception:
        # A broken container subclass must not turn observation into an error.
        pass
    return value


class HookCallError(Exception):
    """Hook was called incorrectly."""


@final
class Result(Generic[ResultType]):
    """An object used to inspect and set the result in a :ref:`hook wrapper
    <hookwrappers>`."""

    __slots__ = ("_exception", "_result", "_traceback")

    def __init__(
        self,
        result: ResultType | None,
        exception: BaseException | None,
    ) -> None:
        """:meta private:"""
        self._result = result
        self._exception = exception
        # Exception __traceback__ is mutable, this keeps the original.
        self._traceback = exception.__traceback__ if exception is not None else None

    @property
    def excinfo(self) -> _ExcInfo | None:
        """:meta private:"""
        exc = self._exception
        if exc is None:
            return None
        else:
            return (type(exc), exc, self._traceback)

    @property
    def exception(self) -> BaseException | None:
        """:meta private:"""
        return self._exception

    @classmethod
    def from_call(cls, func: Callable[[], ResultType]) -> Result[ResultType]:
        """:meta private:"""
        __tracebackhide__ = True
        result = exception = None
        try:
            result = func()
        except BaseException as exc:
            exception = exc
        return cls(result, exception)

    def copy(self) -> Result[ResultType]:
        """Return an isolated public snapshot of this outcome.

        The snapshot has the same result and exception as this object, but
        calling :meth:`force_result` or :meth:`force_exception` on it does not
        change this object.  Built-in containers in the result are copied
        recursively, so an in-place list or dict change by an observer cannot
        change the live result either.

        Hook wrappers receive the live :class:`Result` and can still modify
        the outcome.  Monitoring callbacks receive a snapshot, so they can
        inspect the outcome without gaining the same write permission.
        """
        return type(self)(cast(ResultType, _copy_public(self._result)), self._exception)

    @property
    def is_success(self) -> bool:
        """Whether the hook call completed without an exception."""
        return self._exception is None

    @property
    def is_error(self) -> bool:
        """Whether the hook call completed with an exception."""
        return self._exception is not None

    @property
    def public(self) -> dict[str, object]:
        """A stable, payload-free summary of the outcome.

        Statistics and logging callbacks usually need to know whether a call
        completed and what kind of value it produced, not the business payload
        itself.  Two calls with the same completion status and result shape
        return equal summaries even when their payloads carry different case
        numbers.  Hook wrappers still use the live result through
        :meth:`get_result` or :meth:`force_result`.
        """
        exception = self._exception
        if exception is not None:
            return {"status": "error", "exception_type": type(exception).__name__}
        result = self._result
        summary: dict[str, object] = {
            "status": "ok",
            "result_type": type(result).__name__,
        }
        # type(), not isinstance(): see _copy_public for impostor classes.
        if issubclass(type(result), (list, tuple, set, frozenset, dict)):
            try:
                summary["result_size"] = len(result)
            except Exception:
                pass
        return summary

    def force_result(self, result: ResultType) -> None:
        """Force the result(s) to ``result``.

        If the hook was marked as a ``firstresult`` a single value should
        be set, otherwise set a (modified) list of results. Any exceptions
        found during invocation will be deleted.

        This overrides any previous result or exception.
        """
        self._result = result
        self._exception = None
        self._traceback = None

    def force_exception(self, exception: BaseException) -> None:
        """Force the result to fail with ``exception``.

        This overrides any previous result or exception.

        .. versionadded:: 1.1.0
        """
        self._result = None
        self._exception = exception
        self._traceback = exception.__traceback__ if exception is not None else None

    def get_result(self) -> ResultType:
        """Get the result(s) for this hook call.

        If the hook was marked as a ``firstresult`` only a single value
        will be returned, otherwise a list of results.
        """
        __tracebackhide__ = True
        exc = self._exception
        tb = self._traceback
        if exc is None:
            return cast(ResultType, self._result)
        else:
            raise exc.with_traceback(tb)


# Historical name (pluggy<=1.2), kept for backward compatibility.
_Result = Result
