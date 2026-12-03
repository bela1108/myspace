'''
Explicit ownership contract for reading tenant compliance packages.

The archival service reads one JSON *package* per tenant through ijson's
streaming ``items``/``parse`` APIs, in both synchronous and asynchronous
flavours.  ijson itself never closes the input reader it is handed (its
generators only drive ``read`` calls), so this module makes the ownership of
that reader explicit and centralises the shutdown protocol.  Every terminal
path -- normal completion, application early stop, external cancellation and
parser errors -- releases the ijson parser resources and closes the input
exactly according to the ownership contract.

Ownership contract
------------------

``InputOwnership.CALLER``
    The caller owns the input reader.  The session never calls ``close()`` or
    ``aclose()`` on it; the caller closes it (typically from its own
    ``finally`` block).  The ijson parser generator/iterator is still closed
    deterministically by the session.

``InputOwnership.SESSION`` (default)
    The session takes ownership of the reader.  It closes the reader exactly
    once on every exit path, including cancellation and parse errors.
    Repeated ``close()``/``aclose()`` calls and context-manager exits are
    idempotent.

Each tenant run creates a fresh ijson parser and fresh per-run accumulators.
No parser generator or session state is shared between tenants, so a cancelled
tenant can never carry parser state into the next tenant's package.
'''

from __future__ import annotations

import asyncio
import enum
import inspect
import io
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable

from ijson.adapters import IterReader
from ijson.compat import bytes_reader
from ijson.common import JSONError
from ijson.utils import sendable_list

__all__ = [
    "InputOwnership",
    "StopReason",
    "ArchiveCancelled",
    "CancelToken",
    "ArchiveOutcome",
    "RecordSink",
    "TenantArchiveSession",
    "ArchiveService",
    "read_tenant_package",
    "aread_tenant_package",
]


class InputOwnership(enum.Enum):
    '''Who is responsible for closing the underlying input reader.'''

    CALLER = "caller"
    """The calling code keeps ownership and closes the reader itself."""

    SESSION = "session"
    """The archive session owns the reader and closes it exactly once."""


class StopReason(enum.Enum):
    '''Why a tenant package run terminated.'''

    COMPLETED = "completed"
    """The whole package was consumed and parsed successfully."""

    EARLY_STOP = "early_stop"
    """The application stopped after a complete record (predicate/request)."""

    CANCELLED = "cancelled"
    """The run was cancelled externally (token, reader signal or task cancel)."""

    PARSE_ERROR = "parse_error"
    """ijson raised a ``JSONError`` (including ``IncompleteJSONError``)."""


class ArchiveCancelled(Exception):
    '''Raised by a cancellation-aware reader/token to abort a package run.'''


class CancelToken:
    '''Cooperative cancellation flag checked at record boundaries.

    Readers may also inspect ``cancelled`` themselves and raise
    :class:`ArchiveCancelled` from their ``read`` method to cancel while the
    parser is parked inside a read.
    '''

    def __init__(self) -> None:
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def raise_if_cancelled(self) -> None:
        if self._cancelled:
            raise ArchiveCancelled("tenant package read was cancelled")


@runtime_checkable
class RecordSink(Protocol):
    '''A downstream processor receiving complete records as they are parsed.'''

    def handle(self, record: Any) -> Any:
        ...


RecordHandler = Callable[[Any], Any]


@dataclass
class ArchiveOutcome:
    '''Result of driving a tenant package run to its terminal state.'''

    tenant_id: str
    mode: str
    reason: StopReason
    records: list[Any] = field(default_factory=list)
    last_complete: Any = None
    event_count: int = 0
    last_event: tuple[Any, ...] | None = None
    error: BaseException | None = None
    source_closed_by_session: bool = False

    @property
    def completed(self) -> bool:
        return self.reason is StopReason.COMPLETED

    @property
    def stopped_early(self) -> bool:
        return self.reason is StopReason.EARLY_STOP

    @property
    def cancelled(self) -> bool:
        return self.reason is StopReason.CANCELLED

    @property
    def parse_failed(self) -> bool:
        return self.reason is StopReason.PARSE_ERROR

    def raise_if_parse_error(self) -> None:
        '''Re-raise the captured parse error, if the run failed parsing.'''
        if self.reason is StopReason.PARSE_ERROR and self.error is not None:
            raise self.error


def _dispatch_sync(sink: RecordHandler | RecordSink | None, record: Any) -> None:
    if sink is None:
        return
    handle = getattr(sink, "handle", None)
    if callable(handle):
        result = handle(record)
    else:
        result = sink(record)
    if inspect.isawaitable(result):
        raise TypeError(
            "an async record sink was passed to a synchronous run; "
            "use TenantArchiveSession.arun_items/arun_events instead"
        )


async def _dispatch_async(sink: RecordHandler | RecordSink | None, record: Any) -> None:
    if sink is None:
        return
    handle = getattr(sink, "handle", None)
    if callable(handle):
        result = handle(record)
    else:
        result = sink(record)
    if inspect.isawaitable(result):
        await result


def _close_sync_parser(parser: Any) -> None:
    close = getattr(parser, "close", None)
    if callable(close):
        # Parser-close failures must not prevent the input ownership cleanup.
        try:
            close()
        except Exception:
            pass


async def _aclose_async_parser(parser: Any) -> None:
    aclose = getattr(parser, "aclose", None)
    if callable(aclose):
        result = aclose()
        if inspect.isawaitable(result):
            await result
    # The pure-Python async iterator exposes its primed coroutine pipeline as
    # ``coro``; closing it deterministically finalises the parser coroutines.
    pipeline = getattr(parser, "coro", None)
    close = getattr(pipeline, "close", None)
    if callable(close):
        try:
            close()
        except BaseException:
            pass


def _close_sync_source(source: Any) -> None:
    close = getattr(source, "close", None)
    if callable(close):
        close()


def _sync_reader(source: Any) -> Any:
    '''Adapt a supported sync source to a binary ``read(size)`` reader.

    File-like objects are used as-is (with text readers decoded through
    ijson's UTF-8 adaptation); raw bytes/str and byte iterables are wrapped.
    The ownership close still targets the original ``source``.
    '''
    if hasattr(source, "read"):
        return bytes_reader(source)
    if isinstance(source, (bytes, bytearray, memoryview)):
        return io.BytesIO(bytes(source))
    if isinstance(source, str):
        return io.StringIO(source)
    if hasattr(source, "__iter__"):
        return IterReader(source)
    raise TypeError(f"unsupported archive source type: {type(source).__name__}")


async def _aclose_async_source(source: Any) -> None:
    aclose = getattr(source, "aclose", None)
    if callable(aclose):
        result = aclose()
        if inspect.isawaitable(result):
            await result
        return
    close = getattr(source, "close", None)
    if callable(close):
        close()


class TenantArchiveSession:
    '''A single-tenant, single-package read with an explicit ownership contract.

    Create one session per tenant package (or use :class:`ArchiveService` which
    creates a fresh session for every tenant).  The session accumulates the
    complete records observed so far (``records``/``last_complete``) and the
    last parsing event (``event_count``/``last_event``); these survive
    cancellation and parse errors, so already-received data can still be
    forwarded to another processor.
    '''

    def __init__(
        self,
        tenant_id: Any,
        source: Any,
        *,
        prefix: str = "item",
        ownership: InputOwnership | str = InputOwnership.SESSION,
        backend: Any = None,
        buf_size: int = 64 * 1024,
    ) -> None:
        self.tenant_id = str(tenant_id)
        self.source = source
        self.prefix = prefix
        self.ownership = InputOwnership(ownership)
        self.backend = backend
        self.buf_size = buf_size

        self.records: list[Any] = []
        self.last_complete: Any = None
        self.event_count = 0
        self.last_event: tuple[Any, ...] | None = None
        self.outcome: ArchiveOutcome | None = None

        self._stop_requested = False
        self._source_close_started = False
        self._active_parser: Any = None
        self._active_async_parser: Any = None

    def request_stop(self) -> None:
        '''Ask a running ``run_items``/``run_events`` to stop after this record.'''
        self._stop_requested = True

    def _api(self, name: str) -> Callable[..., Any]:
        if self.backend is not None:
            return getattr(self.backend, name)
        import ijson

        return getattr(ijson, name)

    def _close_source_if_owned(self) -> bool:
        if self.ownership is not InputOwnership.SESSION:
            return False
        if self._source_close_started:
            return True
        # Mark before invoking so a raising close() still yields exactly one
        # close attempt and idempotent session shutdown.
        self._source_close_started = True
        _close_sync_source(self.source)
        return True

    async def _aclose_source_if_owned(self) -> bool:
        if self.ownership is not InputOwnership.SESSION:
            return False
        if self._source_close_started:
            return True
        self._source_close_started = True
        await _aclose_async_source(self.source)
        return True

    def close(self) -> None:
        '''Deterministic synchronous shutdown (idempotent).'''
        parser = self._active_parser
        if parser is not None:
            _close_sync_parser(parser)
            self._active_parser = None
        self._close_source_if_owned()

    async def aclose(self) -> None:
        '''Deterministic asynchronous shutdown (idempotent).'''
        parser = self._active_async_parser
        if parser is not None:
            await _aclose_async_parser(parser)
            self._active_async_parser = None
        await self._aclose_source_if_owned()

    def __enter__(self) -> "TenantArchiveSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        self.close()
        return False

    async def __aenter__(self) -> "TenantArchiveSession":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        await self.aclose()
        return False

    # ------------------------------------------------------------------
    # Managed streaming views.  Every view creates a fresh ijson parser and
    # runs the full ownership cleanup in its finally block.
    # ------------------------------------------------------------------

    def iter_items(self, prefix: str | None = None):
        '''Yield complete items under ``prefix`` with contract cleanup.

        The ijson items coroutine pipeline is driven directly so the session
        holds the outermost pipeline generator and closes it deterministically
        (with finalization errors contained) on every exit path.
        '''
        effective_prefix = self.prefix if prefix is None else prefix
        sink = sendable_list()
        pipeline = self._api("items_coro")(sink, effective_prefix)
        self._active_parser = pipeline
        reader = _sync_reader(self.source)
        try:
            while True:
                chunk = reader.read(self.buf_size)
                try:
                    pipeline.send(chunk)
                except StopIteration:
                    pass
                except Exception:
                    # ijson flushes records completed in the failing chunk
                    # before letting the parse error surface.
                    for record in sink:
                        self.records.append(record)
                        self.last_complete = record
                        yield record
                    sink.clear()
                    raise
                for record in sink:
                    self.records.append(record)
                    self.last_complete = record
                    yield record
                sink.clear()
                if not chunk:
                    break
        finally:
            _close_sync_parser(pipeline)
            self._active_parser = None
            self._close_source_if_owned()

    def iter_events(self):
        '''Yield ``(prefix, event, value)`` tuples with contract cleanup.

        Drives the ijson parse coroutine pipeline directly, mirroring
        :meth:`iter_items`.
        '''
        sink = sendable_list()
        pipeline = self._api("parse_coro")(sink)
        self._active_parser = pipeline
        reader = _sync_reader(self.source)
        try:
            while True:
                chunk = reader.read(self.buf_size)
                try:
                    pipeline.send(chunk)
                except StopIteration:
                    pass
                except Exception:
                    for event in sink:
                        self.event_count += 1
                        self.last_event = event
                        yield event
                    sink.clear()
                    raise
                for event in sink:
                    self.event_count += 1
                    self.last_event = event
                    yield event
                sink.clear()
                if not chunk:
                    break
        finally:
            _close_sync_parser(pipeline)
            self._active_parser = None
            self._close_source_if_owned()

    async def aiter_items(self, prefix: str | None = None):
        '''Async counterpart of :meth:`iter_items`.'''
        effective_prefix = self.prefix if prefix is None else prefix
        parser = self._api("items_async")(
            self.source, effective_prefix, buf_size=self.buf_size
        )
        self._active_async_parser = parser
        try:
            async for record in parser:
                self.records.append(record)
                self.last_complete = record
                yield record
        finally:
            await _aclose_async_parser(parser)
            self._active_async_parser = None
            await self._aclose_source_if_owned()

    async def aiter_events(self):
        '''Async counterpart of :meth:`iter_events`.'''
        parser = self._api("parse_async")(self.source, buf_size=self.buf_size)
        self._active_async_parser = parser
        try:
            async for event in parser:
                self.event_count += 1
                self.last_event = event
                yield event
        finally:
            await _aclose_async_parser(parser)
            self._active_async_parser = None
            await self._aclose_source_if_owned()

    # ------------------------------------------------------------------
    # High-level drivers: consume a view, forward records to a sink and
    # classify the termination into an :class:`ArchiveOutcome`.
    # ------------------------------------------------------------------

    def _populate_outcome(self, outcome: ArchiveOutcome) -> ArchiveOutcome:
        outcome.records = list(self.records)
        outcome.last_complete = self.last_complete
        outcome.event_count = self.event_count
        outcome.last_event = self.last_event
        outcome.source_closed_by_session = (
            self.ownership is InputOwnership.SESSION
            and self._source_close_started
        )
        self.outcome = outcome
        return outcome

    def run_items(
        self,
        *,
        sink: RecordHandler | RecordSink | None = None,
        should_stop: Callable[[Any], bool] | None = None,
        token: CancelToken | None = None,
    ) -> ArchiveOutcome:
        '''Consume all items, forwarding each complete record to ``sink``.

        Termination is classified as completed / early_stop / cancelled /
        parse_error.  Records completed before the terminating event are
        retained on the session and in the returned outcome and have already
        been delivered to ``sink``.
        '''
        outcome = ArchiveOutcome(self.tenant_id, "items", StopReason.COMPLETED)
        stream = self.iter_items()
        try:
            for record in stream:
                _dispatch_sync(sink, record)
                if self._stop_requested or (
                    should_stop is not None and should_stop(record)
                ):
                    outcome.reason = StopReason.EARLY_STOP
                    break
                if token is not None:
                    token.raise_if_cancelled()
        except ArchiveCancelled as exc:
            outcome.reason = StopReason.CANCELLED
            outcome.error = exc
        except JSONError as exc:
            outcome.reason = StopReason.PARSE_ERROR
            outcome.error = exc
        finally:
            stream.close()
            self._populate_outcome(outcome)
        return outcome

    def run_events(
        self,
        *,
        should_stop: Callable[[tuple[Any, ...]], bool] | None = None,
        token: CancelToken | None = None,
    ) -> ArchiveOutcome:
        '''Consume parsing events with the same ownership/termination contract.'''
        outcome = ArchiveOutcome(self.tenant_id, "events", StopReason.COMPLETED)
        stream = self.iter_events()
        try:
            for event in stream:
                if should_stop is not None and should_stop(event):
                    outcome.reason = StopReason.EARLY_STOP
                    break
                if token is not None:
                    token.raise_if_cancelled()
        except ArchiveCancelled as exc:
            outcome.reason = StopReason.CANCELLED
            outcome.error = exc
        except JSONError as exc:
            outcome.reason = StopReason.PARSE_ERROR
            outcome.error = exc
        finally:
            stream.close()
            self._populate_outcome(outcome)
        return outcome

    async def arun_items(
        self,
        *,
        sink: RecordHandler | RecordSink | None = None,
        should_stop: Callable[[Any], bool] | None = None,
        token: CancelToken | None = None,
    ) -> ArchiveOutcome:
        '''Async version of :meth:`run_items`.

        A real ``asyncio.CancelledError`` is recorded as a cancellation on the
        session outcome and then re-raised so cooperative task cancellation
        is not swallowed; cleanup still runs in the stream's finally block.
        '''
        outcome = ArchiveOutcome(self.tenant_id, "items", StopReason.COMPLETED)
        stream = self.aiter_items()
        try:
            async for record in stream:
                await _dispatch_async(sink, record)
                if self._stop_requested or (
                    should_stop is not None and should_stop(record)
                ):
                    outcome.reason = StopReason.EARLY_STOP
                    break
                if token is not None:
                    token.raise_if_cancelled()
        except ArchiveCancelled as exc:
            outcome.reason = StopReason.CANCELLED
            outcome.error = exc
        except JSONError as exc:
            outcome.reason = StopReason.PARSE_ERROR
            outcome.error = exc
        except asyncio.CancelledError:
            outcome.reason = StopReason.CANCELLED
            self._populate_outcome(outcome)
            raise
        finally:
            await stream.aclose()
            self._populate_outcome(outcome)
        return outcome

    async def arun_events(
        self,
        *,
        should_stop: Callable[[tuple[Any, ...]], bool] | None = None,
        token: CancelToken | None = None,
    ) -> ArchiveOutcome:
        '''Async version of :meth:`run_events`.'''
        outcome = ArchiveOutcome(self.tenant_id, "events", StopReason.COMPLETED)
        stream = self.aiter_events()
        try:
            async for event in stream:
                if should_stop is not None and should_stop(event):
                    outcome.reason = StopReason.EARLY_STOP
                    break
                if token is not None:
                    token.raise_if_cancelled()
        except ArchiveCancelled as exc:
            outcome.reason = StopReason.CANCELLED
            outcome.error = exc
        except JSONError as exc:
            outcome.reason = StopReason.PARSE_ERROR
            outcome.error = exc
        except asyncio.CancelledError:
            outcome.reason = StopReason.CANCELLED
            self._populate_outcome(outcome)
            raise
        finally:
            await stream.aclose()
            self._populate_outcome(outcome)
        return outcome


class ArchiveService:
    '''Stateless factory for per-tenant archive sessions.

    The service keeps only default configuration; every ``session``/``read``
    call builds a brand-new :class:`TenantArchiveSession` with its own parser
    and accumulators, so one tenant's cancelled or partial read can never leak
    into another tenant.
    '''

    def __init__(
        self,
        *,
        prefix: str = "item",
        ownership: InputOwnership | str = InputOwnership.SESSION,
        backend: Any = None,
        buf_size: int = 64 * 1024,
    ) -> None:
        self.prefix = prefix
        self.ownership = InputOwnership(ownership)
        self.backend = backend
        self.buf_size = buf_size

    def session(self, tenant_id: Any, source: Any, **overrides: Any) -> TenantArchiveSession:
        options: dict[str, Any] = {
            "prefix": self.prefix,
            "ownership": self.ownership,
            "backend": self.backend,
            "buf_size": self.buf_size,
        }
        options.update(overrides)
        return TenantArchiveSession(tenant_id, source, **options)

    def read_tenant(
        self,
        tenant_id: Any,
        source: Any,
        *,
        sink: RecordHandler | RecordSink | None = None,
        should_stop: Callable[[Any], bool] | None = None,
        token: CancelToken | None = None,
        **session_overrides: Any,
    ) -> ArchiveOutcome:
        session = self.session(tenant_id, source, **session_overrides)
        return session.run_items(sink=sink, should_stop=should_stop, token=token)

    async def aread_tenant(
        self,
        tenant_id: Any,
        source: Any,
        *,
        sink: RecordHandler | RecordSink | None = None,
        should_stop: Callable[[Any], bool] | None = None,
        token: CancelToken | None = None,
        **session_overrides: Any,
    ) -> ArchiveOutcome:
        session = self.session(tenant_id, source, **session_overrides)
        return await session.arun_items(
            sink=sink, should_stop=should_stop, token=token
        )


def read_tenant_package(
    tenant_id: Any,
    source: Any,
    *,
    prefix: str = "item",
    ownership: InputOwnership | str = InputOwnership.SESSION,
    sink: RecordHandler | RecordSink | None = None,
    should_stop: Callable[[Any], bool] | None = None,
    token: CancelToken | None = None,
    backend: Any = None,
) -> ArchiveOutcome:
    '''Convenience one-shot synchronous read of one tenant package.'''
    session = TenantArchiveSession(
        tenant_id,
        source,
        prefix=prefix,
        ownership=ownership,
        backend=backend,
    )
    return session.run_items(sink=sink, should_stop=should_stop, token=token)


async def aread_tenant_package(
    tenant_id: Any,
    source: Any,
    *,
    prefix: str = "item",
    ownership: InputOwnership | str = InputOwnership.SESSION,
    sink: RecordHandler | RecordSink | None = None,
    should_stop: Callable[[Any], bool] | None = None,
    token: CancelToken | None = None,
    backend: Any = None,
) -> ArchiveOutcome:
    '''Convenience one-shot asynchronous read of one tenant package.'''
    session = TenantArchiveSession(
        tenant_id,
        source,
        prefix=prefix,
        ownership=ownership,
        backend=backend,
    )
    return await session.arun_items(sink=sink, should_stop=should_stop, token=token)
