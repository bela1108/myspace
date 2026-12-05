from __future__ import annotations

import inspect
import threading
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Generic, TypeVar, cast

T = TypeVar("T")


class LeasePoolClosed(RuntimeError):
    """The pool is closed and will not hand out any more handles."""


class RotationInProgress(RuntimeError):
    """A candidate is already being validated for this pool."""


class RotationState(StrEnum):
    """The rotation state that may be exposed by a health check."""

    IDLE = "idle"
    PENDING = "pending"
    FAILED = "failed"
    CLOSED = "closed"


class RotationOutcome(StrEnum):
    """The result of a single rotation attempt."""

    INSTALLED = "installed"
    FAILED = "failed"
    CLOSED = "closed"


@dataclass(frozen=True)
class FailedCandidate(Generic[T]):
    """A rejected candidate retained for private operator investigation."""

    candidate: T
    error: BaseException


@dataclass
class _Slot(Generic[T]):
    handle: T
    approved: bool
    leases: int = 0
    retiring: bool = False
    close_started: bool = False
    error: BaseException | None = None


class Lease(Generic[T]):
    """A single borrow of the pool's currently approved handle.

    A lease can be entered synchronously or asynchronously. It increments the
    handle's borrow count on entry and decrements it exactly once on exit. A
    retired handle is closed when its last lease ends.
    """

    def __init__(self, pool: LeasePool[T], slot: _Slot[T]) -> None:
        self._pool = pool
        self._slot = slot
        self._entered = False
        self._released = False

    def __enter__(self) -> T:
        if self._entered:
            raise RuntimeError("A lease cannot be entered more than once.")
        self._entered = True
        return cast(T, self._slot.handle)

    def __exit__(self, *_: Any) -> None:
        if not self._released:
            self._released = True
            self._pool._release(self._slot)

    async def __aenter__(self) -> T:
        if self._entered:
            raise RuntimeError("A lease cannot be entered more than once.")
        self._entered = True
        return cast(T, self._slot.handle)

    async def __aexit__(self, *_: Any) -> None:
        if not self._released:
            self._released = True
            await self._pool._arelease(self._slot)


class LeasePool(Generic[T]):
    """Coordinate install, per-request borrowing, rotation, and closing.

    Only an approved handle can be borrowed. A candidate is kept in a separate
    pending slot while it is validated, so requests racing with a rotation keep
    using the old approved handle. The old handle is retired exactly once after
    its final outstanding lease has been released.
    """

    def __init__(
        self,
        handle: T,
        *,
        close: Callable[[T], Awaitable[None] | None] | None = None,
    ) -> None:
        self._closer = close or _default_close
        self._lock = threading.RLock()
        self._current: _Slot[T] | None = _Slot(handle, approved=True)
        self._pending: _Slot[T] | None = None
        self._failed: list[_Slot[T]] = []
        self._rotation = RotationState.IDLE
        self._closed = False

    def borrow(self) -> Lease[T]:
        """Return a lease for the currently approved handle.

        Borrowing never observes a pending or failed candidate. If the pool has
        no approved handle, or is closed, the call fails before any lease is
        created.
        """

        with self._lock:
            if self._closed:
                raise LeasePoolClosed("Cannot borrow a handle from a closed pool.")
            slot = self._current
            if slot is None or not slot.approved:
                raise LeasePoolClosed("No approved handle is available.")
            slot.leases += 1
        return Lease(self, slot)

    def install(self, handle: T) -> None:
        """Install a trusted, already approved handle.

        This is intended for startup or administrative replacement. Untrusted
        candidates must go through :meth:`rotate` so that they are validated
        before becoming available to requests.
        """

        with self._lock:
            self._ensure_open()
            if self._pending is not None:
                raise RotationInProgress("Cannot install while a candidate is being validated.")
            if self._current is not None and self._current.handle is handle:
                return
            new_slot = _Slot(handle, approved=True)
            old = self._current
            self._current = new_slot
            self._rotation = RotationState.IDLE
            should_close = self._retire(old) if old is not None else False
        if should_close and old is not None:
            self._close_slot(old)

    async def rotate(
        self,
        candidate: T,
        validate: Callable[[T], bool | Awaitable[bool] | None] | None = None,
    ) -> RotationOutcome:
        """Validate a candidate and install it only after approval.

        Validation runs against a private pending slot. If validation fails or
        is cancelled, the candidate is retained in :attr:`failed_candidates`
        for operators and never becomes visible to borrowers.
        """

        with self._lock:
            self._ensure_open()
            if self._pending is not None:
                raise RotationInProgress("A rotation is already in progress.")
            pending = _Slot(candidate, approved=False)
            self._pending = pending
            self._rotation = RotationState.PENDING

        try:
            if validate is not None:
                result = validate(candidate)
                if inspect.isawaitable(result):
                    result = await cast(Awaitable[bool | None], result)
                if result is False:
                    raise ValueError("The candidate was not approved.")
        except BaseException as exc:
            with self._lock:
                self._pending = None
                pending.approved = False
                pending.error = exc
                self._failed.append(pending)
                self._rotation = RotationState.FAILED
            if not isinstance(exc, Exception):
                raise
            return RotationOutcome.FAILED

        close_pending = False
        should_close = False
        old: _Slot[T] | None = None
        with self._lock:
            if self._closed:
                self._pending = None
                pending.retiring = True
                close_pending = pending.leases == 0
            else:
                self._pending = None
                pending.approved = True
                old = self._current
                self._current = pending
                self._rotation = RotationState.IDLE
                should_close = self._retire(old) if old is not None else False
        if close_pending:
            await self._aclose_slot(pending)
            return RotationOutcome.CLOSED
        if should_close and old is not None:
            await self._aclose_slot(old)
        return RotationOutcome.INSTALLED

    def acknowledge_failures(self) -> None:
        """Close and forget rejected candidates after operator review."""

        with self._lock:
            failed = self._failed
            self._failed = []
            if self._rotation is RotationState.FAILED:
                self._rotation = RotationState.IDLE
            for slot in failed:
                slot.retiring = True
        for slot in failed:
            if slot.leases == 0:
                self._close_slot(slot)

    @property
    def failed_candidates(self) -> tuple[FailedCandidate[T], ...]:
        """Return rejected candidates for private, operator-only inspection."""

        with self._lock:
            return tuple(FailedCandidate(slot.handle, slot.error or RuntimeError("Rejected")) for slot in self._failed)

    def health(self) -> dict[str, str | bool]:
        """Return a path-free availability summary suitable for a public route."""

        with self._lock:
            if self._closed:
                return {"status": "unavailable", "available": False, "rotation": RotationState.CLOSED.value}
            available = self._current is not None and self._current.approved
            return {
                "status": "ok" if available else "unavailable",
                "available": available,
                "rotation": self._rotation.value,
            }

    def close(self) -> None:
        """Close the pool and every managed handle, at most once per handle."""

        for slot in self._close_slots():
            if slot.leases == 0:
                self._close_slot(slot)

    async def aclose(self) -> None:
        """Asynchronously close the pool and every managed handle."""

        for slot in self._close_slots():
            if slot.leases == 0:
                await self._aclose_slot(slot)

    def _ensure_open(self) -> None:
        if self._closed:
            raise LeasePoolClosed("The handle pool is closed.")

    def _retire(self, slot: _Slot[T]) -> bool:
        slot.retiring = True
        return slot.leases == 0 and not slot.close_started

    def _release(self, slot: _Slot[T]) -> None:
        should_close = False
        with self._lock:
            slot.leases -= 1
            if slot.leases < 0:  # pragma: no cover - defensive programming
                raise RuntimeError("A lease was released more than once.")
            if slot.retiring and slot.leases == 0:
                should_close = True
        if should_close:
            self._close_slot(slot)

    async def _arelease(self, slot: _Slot[T]) -> None:
        should_close = False
        with self._lock:
            slot.leases -= 1
            if slot.leases < 0:  # pragma: no cover - defensive programming
                raise RuntimeError("A lease was released more than once.")
            if slot.retiring and slot.leases == 0:
                should_close = True
        if should_close:
            await self._aclose_slot(slot)

    def _close_slots(self) -> Iterator[_Slot[T]]:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._rotation = RotationState.CLOSED
            slots = [slot for slot in (self._current, self._pending, *self._failed) if slot is not None]
            self._current = None
            self._pending = None
            self._failed = []
            for slot in slots:
                slot.retiring = True
        yield from slots

    def _close_slot(self, slot: _Slot[T]) -> None:
        with self._lock:
            if slot.close_started:
                return
            slot.close_started = True
        result = self._closer(slot.handle)
        if inspect.isawaitable(result):
            close = getattr(result, "close", None)
            if close is not None:
                close()
            raise RuntimeError("This handle has an asynchronous close method; use an async lease or aclose().")

    async def _aclose_slot(self, slot: _Slot[T]) -> None:
        with self._lock:
            if slot.close_started:
                return
            slot.close_started = True
        result = self._closer(slot.handle)
        if inspect.isawaitable(result):
            await cast(Awaitable[None], result)


def _default_close(handle: Any) -> None:
    closer = getattr(handle, "close", None)
    if closer is None:
        raise TypeError("Handles must provide close(), or LeasePool must receive a close callback.")
    closer()
