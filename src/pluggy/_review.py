"""
Result review tracking for hook calls.

A hook run can report that its current result was reviewed (for example, a
publishing plugin approving the contents of a key package).  When the hook
call finishes, Pluggy can then verify that the object handed back to the
caller is still the object that was reviewed, and that its observable
contents did not change in the meantime.

The tracking is opt-in: a result is only verified after an explicit review.
Unreviewed hook calls keep their historical behaviour.
"""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from contextvars import ContextVar
from typing import Any
from typing import final


_Atom = (str, bytes, int, float, complex, bool, type(None))
_MAX_DEPTH = 64
_MAX_ITEMS = 100_000


class ResultReviewError(RuntimeError):
    """Raised when a hook result changed after it was reviewed.

    The exception is raised by the hook call machinery after all wrappers have
    finished.  A caller therefore never receives a result which no longer
    corresponds to the object that was reviewed.
    """


def _snapshot(
    value: object, *, _seen: set[int] | None = None, _depth: int = 0
) -> object:
    """Return a stable, hashable representation of ``value``.

    Only observable state is included.  This deliberately does not execute
    user-defined ``__eq__``, ``__hash__`` or ``__repr__`` implementations, so a
    review can be compared without invoking arbitrary plugin code again.
    """
    if isinstance(value, _Atom):
        return (type(value).__name__, value)

    if _depth >= _MAX_DEPTH:
        return ("depth", id(value))

    seen = _seen if _seen is not None else set()
    if id(value) in seen:
        return ("cycle", id(value))
    seen.add(id(value))

    try:
        if isinstance(value, Mapping):
            entries = [
                (
                    _snapshot(k, _seen=seen, _depth=_depth + 1),
                    _snapshot(v, _seen=seen, _depth=_depth + 1),
                )
                for k, v in value.items()
            ]
            entries.sort(key=lambda item: repr(item[0]))
            return (
                "mapping",
                type(value).__name__,
                id(value),
                tuple(entries[:_MAX_ITEMS]),
            )

        if isinstance(value, AbstractSet):
            entries = [_snapshot(item, _seen=seen, _depth=_depth + 1) for item in value]
            entries.sort(key=repr)
            return ("set", type(value).__name__, id(value), tuple(entries[:_MAX_ITEMS]))

        if isinstance(value, (list, tuple)):
            entries = tuple(
                _snapshot(item, _seen=seen, _depth=_depth + 1)
                for item in value[:_MAX_ITEMS]
            )
            return ("sequence", type(value).__name__, id(value), entries)

        attributes: list[tuple[str, object]] = []
        dictionary: dict[str, Any] | None
        try:
            dictionary = vars(value)
        except Exception:
            dictionary = None
        if dictionary is not None:
            attributes.extend(
                (name, _snapshot(item, _seen=seen, _depth=_depth + 1))
                for name, item in dictionary.items()
            )

        for cls in type(value).__mro__:
            slots = getattr(cls, "__slots__", ())
            if isinstance(slots, str):
                slots = (slots,)
            for name in slots:
                if name in {"__dict__", "__weakref__"}:
                    continue
                try:
                    item = getattr(value, name)
                except Exception:
                    continue
                attributes.append(
                    (name, _snapshot(item, _seen=seen, _depth=_depth + 1))
                )

        if attributes:
            attributes.sort(key=lambda item: item[0])
            return (
                "object",
                type(value).__module__,
                type(value).__qualname__,
                id(value),
                tuple(attributes[:_MAX_ITEMS]),
            )

        return ("opaque", type(value).__module__, type(value).__qualname__, id(value))
    finally:
        seen.discard(id(value))


@final
class ResultReview:
    """A record of a hook result that was explicitly reviewed.

    The record binds both the object identity and a snapshot of its observable
    contents at review time.  :meth:`matches` can be used to check another
    value against the same review.
    """

    __slots__ = ("_fingerprint", "_result")

    def __init__(self, result: object) -> None:
        """:meta private:"""
        self._result = result
        self._fingerprint = _snapshot(result)

    @property
    def result(self) -> object:
        """The exact object which was reviewed."""
        return self._result

    def matches(self, result: object) -> bool:
        """Whether ``result`` is the reviewed object and still has the same contents."""
        if result is not self._result:
            return False
        try:
            return self._fingerprint == _snapshot(result)
        except Exception:
            return False

    def __repr__(self) -> str:
        return f"<ResultReview {type(self._result).__name__} at {id(self._result):#x}>"


@final
class _ResultReviewState:
    """Per-hook-call mutable review state."""

    __slots__ = ("_latest", "_stale")

    def __init__(self) -> None:
        self._latest: ResultReview | None = None
        self._stale = False

    def approve(self, result: object) -> ResultReview:
        review = ResultReview(result)
        self._latest = review
        self._stale = False
        return review

    def invalidate(self) -> None:
        # Keep the last review as a barrier.  The final outcome must either
        # still match it, or be explicitly approved again.
        if self._latest is not None:
            self._stale = True

    def bind_container(self, result: object) -> None:
        """Promote an item-level review to the final result container.

        A non-``firstresult`` hook builds its result list after the
        implementations run.  If an implementation reviewed one of those
        items, bind that review to the complete list before wrappers run.
        """
        review = self._latest
        if review is None or result is review.result:
            return
        if isinstance(result, (list, tuple)) and any(
            item is review.result for item in result
        ):
            self._latest = ResultReview(result)
            self._stale = False

    def verify(self, result: object) -> None:
        review = self._latest
        if review is None:
            return
        suffix = (
            " (the previous review was invalidated by a result override)"
            if self._stale
            else ""
        )
        if result is not review.result:
            raise ResultReviewError(
                "hook result was replaced after review: "
                f"reviewed {type(review.result).__name__}, "
                f"got {type(result).__name__}"
                f"{suffix}"
            )
        try:
            fingerprint = _snapshot(result)
        except Exception as exc:
            raise ResultReviewError(
                "hook result could not be re-checked after review: "
                f"{type(result).__name__}"
            ) from exc
        if review._fingerprint != fingerprint:  # noqa: SLF001
            raise ResultReviewError(
                "hook result was modified after review: "
                f"{type(result).__name__} no longer matches the reviewed contents"
                f"{suffix}"
            )


_current_review_state: ContextVar[_ResultReviewState | None] = ContextVar(
    "pluggy_result_review_state", default=None
)


def approve_result(result: object) -> ResultReview:
    """Mark ``result`` as reviewed for the current hook call.

    A wrapper can call this after changing a result in a way which has itself
    been reviewed.  The last review wins; later changes invalidate it again.
    When called outside a hook call, a standalone :class:`ResultReview` is
    returned without registering it with a caller.  Use :class:`ResultReview`
    directly if a standalone record is wanted while a different hook call is
    active.

    :returns:
        The :class:`ResultReview` record.
    """
    state = _current_review_state.get()
    if state is None:
        return ResultReview(result)
    return state.approve(result)


review_result = approve_result
register_result_review = approve_result
recheck_result = approve_result


__all__ = [
    "ResultReview",
    "ResultReviewError",
    "approve_result",
    "recheck_result",
    "register_result_review",
    "review_result",
]
