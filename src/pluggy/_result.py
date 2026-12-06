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

from ._review import _ResultReviewState
from ._review import ResultReview


_ExcInfo: TypeAlias = tuple[type[BaseException], BaseException, TracebackType | None]
ResultType = TypeVar("ResultType")


class HookCallError(Exception):
    """Hook was called incorrectly."""


@final
class Result(Generic[ResultType]):
    """An object used to inspect and set the result in a :ref:`hook wrapper
    <hookwrappers>`."""

    __slots__ = ("_exception", "_result", "_review_state", "_traceback")

    def __init__(
        self,
        result: ResultType | None,
        exception: BaseException | None,
        review_state: _ResultReviewState | None = None,
    ) -> None:
        """:meta private:"""
        self._result = result
        self._exception = exception
        self._review_state = review_state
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

    def force_result(self, result: ResultType) -> None:
        """Force the result(s) to ``result``.

        If the hook was marked as a ``firstresult`` a single value should
        be set, otherwise set a (modified) list of results. Any exceptions
        found during invocation will be deleted.

        This overrides any previous result or exception.
        """
        if self._review_state is not None:
            self._review_state.invalidate()
        self._result = result
        self._exception = None
        self._traceback = None

    def force_exception(self, exception: BaseException) -> None:
        """Force the result to fail with ``exception``.

        This overrides any previous result or exception.

        .. versionadded:: 1.1.0
        """
        if self._review_state is not None:
            self._review_state.invalidate()
        self._result = None
        self._exception = exception
        self._traceback = exception.__traceback__ if exception is not None else None

    def approve(self) -> ResultReview | None:
        """Mark the current result as reviewed for this hook call.

        The returned review is tied to the current result object and a
        snapshot of its observable contents.  If a later wrapper replaces or
        modifies that object without calling :meth:`approve` again (or the
        equivalent :func:`pluggy.approve_result`), the hook call raises
        :class:`pluggy.ResultReviewError` instead of returning the changed
        result.

        Calling :meth:`force_result` invalidates an existing review; the new
        result must be reviewed explicitly as well.  :meth:`force_exception`
        also invalidates the review and publication stops with the exception.

        .. versionadded:: 1.8.0
        """
        if self._review_state is None:
            return None
        return self._review_state.approve(self._result)

    def review(self) -> ResultReview | None:
        """Alias for :meth:`approve`."""
        return self.approve()

    def recheck(self) -> ResultReview | None:
        """Alias for :meth:`approve`, for reviewing a legitimate later edit."""
        return self.approve()

    def register_review(self) -> ResultReview | None:
        """Alias for :meth:`approve`."""
        return self.approve()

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
