from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any

import anyio

from starlette._utils import is_async_callable
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class AuditStage(StrEnum):
    """The lifecycle stage at which a request finished."""

    SUCCESS = "success"
    COMPLETE = "complete"
    COMPLETED = "completed"
    ERROR_RESPONSE = "error_response"
    ERROR = "error"
    ERROR_PAGE = "error_page"
    CLIENT_DISCONNECT = "client_disconnect"
    DISCONNECT = "disconnect"
    CLIENT_DISCONNECTED = "client_disconnected"
    SEND = "send"
    SEND_FAILED = "send_failed"
    SEND_ERROR = "send_error"
    BACKGROUND = "background"
    BACKGROUND_FAILED = "background_failed"
    BACKGROUND_ERROR = "background_error"
    RESPONSE = "response"
    RESPONSE_ERROR = "response_error"
    APP_ERROR = "app_error"


class _StageValue(str):
    """A stage string that also compares equal to its documented aliases."""

    __slots__ = ("_aliases",)

    def __new__(cls, value: str, *aliases: str) -> _StageValue:
        stage = str.__new__(cls, value)
        stage._aliases = frozenset((value, *aliases))
        return stage

    @property
    def value(self) -> str:
        return self

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Enum):
            other = other.value
        if isinstance(other, str):
            return str(other) in self._aliases
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        if result is NotImplemented:
            return result  # type: ignore[return-value]
        return not result

    __hash__ = str.__hash__


def _stage(value: str, *aliases: str) -> _StageValue:
    return _StageValue(value, *aliases)


STAGE_SUCCESS = _stage("success", "complete", "completed", "ok")
STAGE_ERROR_RESPONSE = _stage("error_response", "error", "error_page")
STAGE_CLIENT_DISCONNECT = _stage("client_disconnect", "disconnect", "client_disconnected")
STAGE_SEND = _stage("send", "send_error", "send_failed")
STAGE_BACKGROUND = _stage("background", "background_error", "background_failed")
STAGE_RESPONSE = _stage("response", "response_error", "app_error", "streaming")


def _clip(value: object, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    if len(text) > limit:
        return text[:limit]
    return text


def _body_length(body: object) -> int:
    if body is None:
        return 0
    if isinstance(body, memoryview):
        return body.nbytes
    try:
        return len(body)  # type: ignore[arg-type]
    except TypeError:  # pragma: no cover - invalid ASGI body types are rejected by servers.
        return 0


def _is_cancellation(exc: BaseException) -> bool:
    return isinstance(exc, anyio.get_cancelled_exc_class())


@dataclass(eq=False)
class AuditFailure:
    """A send or background failure observed while handling one request."""

    stage: str
    bytes: int = 0
    error_type: str | None = None
    error_message: str | None = None
    message_type: str | None = None
    exception: BaseException | None = field(default=None, repr=False, compare=False)

    @property
    def attempted_bytes(self) -> int:
        return self.bytes

    @property
    def bytes_attempted(self) -> int:
        return self.bytes

    @property
    def attempted(self) -> int:
        return self.bytes

    @property
    def type(self) -> str | None:
        return self.error_type

    @property
    def message(self) -> str | None:
        return self.error_message

    @property
    def error(self) -> str | None:
        return self.error_message

    @property
    def phase(self) -> str:
        return self.stage

    def _mapping(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "phase": self.stage,
            "bytes": self.bytes,
            "attempted_bytes": self.bytes,
            "bytes_attempted": self.bytes,
            "attempted": self.bytes,
            "error_type": self.error_type,
            "type": self.error_type,
            "error_message": self.error_message,
            "error": self.error_message,
            "message": self.error_message,
            "message_type": self.message_type,
            "exception": self.exception,
        }

    def __getitem__(self, key: str) -> Any:
        try:
            return self._mapping()[key]
        except KeyError:
            raise KeyError(key) from None

    def get(self, key: str, default: Any = None) -> Any:
        return self._mapping().get(key, default)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, AuditFailure):
            return (
                self.stage,
                self.bytes,
                self.error_type,
                self.error_message,
                self.message_type,
            ) == (
                other.stage,
                other.bytes,
                other.error_type,
                other.error_message,
                other.message_type,
            )
        if isinstance(other, Mapping):
            return all(self.get(str(key), _MISSING) == value for key, value in other.items())
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]


@dataclass(eq=False)
class AuditRecord:
    """The final, immutable-by-convention report delivered to the callback."""

    status_code: int | None
    bytes_sent: int
    stage: str
    context: dict[str, Any]
    failures: list[AuditFailure]
    response_started: bool
    response_complete: bool
    client_disconnected: bool
    exception: BaseException | None = field(default=None, repr=False, compare=False)

    @property
    def status(self) -> int | None:
        return self.status_code

    @property
    def bytes(self) -> int:
        return self.bytes_sent

    @property
    def delivered_bytes(self) -> int:
        return self.bytes_sent

    @property
    def sent_bytes(self) -> int:
        return self.bytes_sent

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent

    @property
    def outcome(self) -> str:
        return self.stage

    @property
    def phase(self) -> str:
        return self.stage

    @property
    def final_stage(self) -> str:
        return self.stage

    @property
    def failure_stage(self) -> str | None:
        return self.failures[-1].stage if self.failures else None

    @property
    def failure(self) -> AuditFailure | None:
        return self.failures[-1] if self.failures else None

    @property
    def failed_send(self) -> AuditFailure | None:
        sends = self.failed_sends
        return sends[0] if sends else None

    @property
    def failed_sends(self) -> list[AuditFailure]:
        return [failure for failure in self.failures if failure.stage == "send"]

    @property
    def failed_background_tasks(self) -> list[AuditFailure]:
        return [failure for failure in self.failures if failure.stage == "background"]

    @property
    def errors(self) -> list[AuditFailure]:
        return self.failures

    @property
    def error(self) -> BaseException | None:
        return self.exception

    @property
    def error_type(self) -> str | None:
        if self.exception is None:
            return None
        return type(self.exception).__name__

    def as_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "status": self.status_code,
            "bytes_sent": self.bytes_sent,
            "bytes": self.bytes_sent,
            "delivered_bytes": self.bytes_sent,
            "sent_bytes": self.bytes_sent,
            "stage": self.stage,
            "phase": self.stage,
            "outcome": self.stage,
            "final_stage": self.stage,
            "failure_stage": self.failure_stage,
            "context": self.context,
            "failures": self.failures,
            "failure": self.failure,
            "failed_send": self.failed_send,
            "failed_sends": self.failed_sends,
            "failed_background_tasks": self.failed_background_tasks,
            "response_started": self.response_started,
            "response_complete": self.response_complete,
            "client_disconnected": self.client_disconnected,
            "exception": self.exception,
            "error": self.exception,
        }

    def __getitem__(self, key: str) -> Any:
        try:
            return self.as_dict()[key]
        except KeyError:
            raise KeyError(key) from None

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, AuditRecord):
            return (
                self.status_code,
                self.bytes_sent,
                self.stage,
                self.context,
                self.failures,
                self.response_started,
                self.response_complete,
                self.client_disconnected,
            ) == (
                other.status_code,
                other.bytes_sent,
                other.stage,
                other.context,
                other.failures,
                other.response_started,
                other.response_complete,
                other.client_disconnected,
            )
        if isinstance(other, Mapping):
            return all(self.get(str(key), _MISSING) == value for key, value in other.items())
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]


class _Missing:
    __slots__ = ()


_MISSING = _Missing()


class RequestAuditMiddleware:
    """Record status, confirmed response bytes and the final request stage.

    The middleware counts a body only after the wrapped ``send`` call returns
    successfully. A failed ``send`` is recorded separately and its attempted
    body bytes are never added to ``bytes_sent``.

    The callback is invoked exactly once, after the application coroutine has
    finished (including its background task). It may be synchronous or
    asynchronous and receives an :class:`AuditRecord`.
    """

    def __init__(
        self,
        app: ASGIApp,
        callback: Callable[[AuditRecord], Awaitable[None] | None] | None = None,
        *,
        on_record: Callable[[AuditRecord], Awaitable[None] | None] | None = None,
        on_complete: Callable[[AuditRecord], Awaitable[None] | None] | None = None,
        reporter: Callable[[AuditRecord], Awaitable[None] | None] | None = None,
        record_callback: Callable[[AuditRecord], Awaitable[None] | None] | None = None,
        context: Mapping[str, Any] | None = None,
        max_context_length: int = 256,
    ) -> None:
        callbacks = [callback, on_record, on_complete, reporter, record_callback]
        selected = [item for item in callbacks if item is not None]
        if not selected:
            raise TypeError("RequestAuditMiddleware requires a callback")
        if len(selected) > 1:
            raise TypeError("RequestAuditMiddleware accepts only one callback")
        if max_context_length < 0:
            raise ValueError("max_context_length must be non-negative")

        self.app = app
        self.callback = selected[0]
        self.context = dict(context or {})
        self.max_context_length = max_context_length

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        recorder = RequestAuditRecorder(
            self.app,
            callback=self.callback,
            context=self.context,
            max_context_length=self.max_context_length,
            scope=scope,
        )
        await recorder(scope, receive, send)


class RequestAuditRecorder:
    """A single-request recorder used by :class:`RequestAuditMiddleware`."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        callback: Callable[[AuditRecord], Awaitable[None] | None],
        context: Mapping[str, Any] | None = None,
        max_context_length: int = 256,
        scope: Scope,
    ) -> None:
        self.app = app
        self.callback = callback
        self.extra_context = context or {}
        self.max_context_length = max_context_length
        self.scope = scope
        self.inside_starlette = "app" in scope

        self.status_code: int | None = None
        self.bytes_sent = 0
        self.response_started = False
        self.response_complete = False
        self.client_disconnected = False
        self.send_failure: AuditFailure | None = None
        self.failures: list[AuditFailure] = []
        self._sealed = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.app(scope, self._wrap_receive(receive), self._wrap_send(send))
        except BaseException as exc:
            try:
                await self.seal(exc)
            except BaseException:
                # The application failure, not the audit callback failure, is
                # the response semantics that must be preserved.
                pass
            raise
        else:
            await self.seal(None)

    def _wrap_receive(self, receive: Receive) -> Receive:
        async def wrapped_receive() -> Message:
            message = await receive()
            if message.get("type") == "http.disconnect":
                self.client_disconnected = True
            return message

        return wrapped_receive

    def _wrap_send(self, send: Send) -> Send:
        async def wrapped_send(message: Message) -> None:
            message_type = message.get("type")
            if message_type == "http.response.start" and not self.response_started:
                status = message.get("status")
                self.status_code = status if isinstance(status, int) else None
                self.response_started = True

            try:
                await send(message)
            except BaseException as exc:
                attempted = 0
                if message_type == "http.response.body":
                    attempted = _body_length(message.get("body", b""))
                failure = self._make_failure(STAGE_SEND, attempted, message_type, exc)
                self.failures.append(failure)
                if self.send_failure is None:
                    self.send_failure = failure
                if isinstance(exc, (OSError, ClientDisconnect, anyio.BrokenResourceError)):
                    self.client_disconnected = True
                raise

            if message_type == "http.response.body":
                self.bytes_sent += _body_length(message.get("body", b""))
                if not message.get("more_body", False):
                    self.response_complete = True
            elif message_type == "http.response.pathsend":
                # The ASGI server owns the file bytes. There is no body value to
                # confirm here, so only the completion of the transfer is known.
                self.response_complete = True

        return wrapped_send

    def _make_failure(
        self,
        stage: str,
        attempted_bytes: int,
        message_type: str | None,
        exc: BaseException,
    ) -> AuditFailure:
        return AuditFailure(
            stage=stage,
            bytes=attempted_bytes,
            error_type=type(exc).__name__,
            error_message=_clip(exc, self.max_context_length),
            message_type=message_type,
            exception=exc,
        )

    def _is_background_failure(self, exc: BaseException) -> bool:
        return self._exception_has_frame(exc, "starlette/background.py")

    def _is_server_error_reraisal(self, exc: BaseException) -> bool:
        return self._exception_has_frame(exc, "starlette/middleware/errors.py")

    def _exception_has_frame(self, exc: BaseException, suffix: str) -> bool:
        traceback = exc.__traceback__
        while traceback is not None:
            filename = traceback.tb_frame.f_code.co_filename.replace("\\", "/")
            if filename.endswith(suffix):
                return True
            traceback = traceback.tb_next
        return False

    def _final_stage(self, exc: BaseException | None) -> _StageValue:
        if self.send_failure is not None:
            if self.client_disconnected or isinstance(exc, ClientDisconnect):
                # The failing send is still a send failure, but the request also
                # carries the client-initiated departure fact.
                return _stage(
                    "send",
                    "send_error",
                    "send_failed",
                    "client_disconnect",
                    "disconnect",
                    "client_disconnected",
                )
            return STAGE_SEND

        if self.client_disconnected or isinstance(exc, ClientDisconnect):
            self.client_disconnected = True
            return STAGE_CLIENT_DISCONNECT

        if exc is not None and self.response_started and not self.response_complete and _is_cancellation(exc):
            self.client_disconnected = True
            return STAGE_CLIENT_DISCONNECT

        if exc is not None:
            if self._is_background_failure(exc):
                return STAGE_BACKGROUND
            if self.response_complete and not self._is_server_error_reraisal(exc):
                return STAGE_BACKGROUND
            if self.status_code is not None and self.status_code >= 400:
                return STAGE_ERROR_RESPONSE
            if not self.response_started:
                return STAGE_ERROR_RESPONSE if self.inside_starlette else STAGE_RESPONSE
            if not self.response_complete:
                return STAGE_RESPONSE

        if self.status_code is not None and self.status_code >= 400:
            return STAGE_ERROR_RESPONSE
        if self.response_started and self.response_complete:
            return STAGE_SUCCESS
        if self.response_started:
            return STAGE_RESPONSE
        return STAGE_RESPONSE

    def _build_context(self) -> dict[str, Any]:
        context: dict[str, Any] = {}
        for key in ("method", "path"):
            value = _clip(self.scope.get(key), self.max_context_length)
            if value is not None:
                context[key] = value

        for key, value in self.extra_context.items():
            context[str(key)] = _clip(value, self.max_context_length)

        return context

    def _build_record(self, stage: str, exc: BaseException | None) -> AuditRecord:
        return AuditRecord(
            status_code=self.status_code,
            bytes_sent=self.bytes_sent,
            stage=stage,
            context=self._build_context(),
            failures=list(self.failures),
            response_started=self.response_started,
            response_complete=self.response_complete,
            client_disconnected=self.client_disconnected,
            exception=exc,
        )

    async def seal(self, exc: BaseException | None) -> None:
        """Finalize and deliver the report once, even if called repeatedly."""
        if self._sealed:
            return
        self._sealed = True

        stage = self._final_stage(exc)
        already_recorded = self.send_failure is not None and exc is self.send_failure.exception
        if exc is not None and not already_recorded:
            if stage == STAGE_BACKGROUND:
                self.failures.append(self._make_failure(STAGE_BACKGROUND, 0, None, exc))
            elif stage == STAGE_RESPONSE:
                self.failures.append(self._make_failure(STAGE_RESPONSE, 0, None, exc))

        record = self._build_record(stage, exc)
        await self._invoke_callback(record)

    async def _invoke_callback(self, record: AuditRecord) -> None:
        callback: Callable[..., Any] = self.callback
        args, kwargs = self._callback_arguments(callback, record)
        with anyio.CancelScope(shield=True):
            if is_async_callable(callback):
                await callback(*args, **kwargs)
            else:
                callback(*args, **kwargs)

    def _callback_arguments(
        self,
        callback: Callable[..., Any],
        record: AuditRecord,
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        try:
            signature = inspect.signature(callback)
        except (TypeError, ValueError):  # pragma: no cover - builtins without signatures.
            return (record,), {}

        parameters = list(signature.parameters.values())
        positional = [
            parameter
            for parameter in parameters
            if parameter.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        if len(positional) == 1:
            return (record,), {}
        if not positional:
            keyword = next(
                (
                    parameter
                    for parameter in parameters
                    if parameter.kind == inspect.Parameter.KEYWORD_ONLY
                    and parameter.name in {"record", "report", "audit", "result"}
                ),
                None,
            )
            if keyword is not None:
                return (), {keyword.name: record}
            return (record,), {}

        mapping = record.as_dict()
        mapping["scope"] = self.scope
        for key in ("record", "report", "audit", "result", "event"):
            mapping[key] = record
        for parameter in positional:
            if parameter.name not in mapping:
                return (record,), {}
        return tuple(mapping[parameter.name] for parameter in positional), {}


# Friendly aliases for callers that describe the concern differently.
AuditMiddleware = RequestAuditMiddleware
RequestRecorderMiddleware = RequestAuditMiddleware
ResponseAuditMiddleware = RequestAuditMiddleware
ResponseRecorderMiddleware = RequestAuditMiddleware
AuditRecorderMiddleware = RequestAuditMiddleware
RequestResponseRecorderMiddleware = RequestAuditMiddleware
RecordingMiddleware = RequestAuditMiddleware
RecordAuditMiddleware = RequestAuditMiddleware
RequestResponseAuditMiddleware = RequestAuditMiddleware
RequestAudit = RequestAuditMiddleware

AuditReport = AuditRecord
RequestAuditRecord = AuditRecord
RequestRecord = AuditRecord
AuditEvent = AuditRecord
Failure = AuditFailure
RequestAuditFailure = AuditFailure
AuditRecorder = RequestAuditRecorder
RequestRecorder = RequestAuditRecorder
ResponseRecorder = RequestAuditRecorder
Recorder = RequestAuditRecorder
Stage = AuditStage

__all__ = [
    "AuditEvent",
    "AuditFailure",
    "AuditMiddleware",
    "AuditRecorder",
    "AuditRecord",
    "AuditRecorderMiddleware",
    "AuditReport",
    "AuditStage",
    "Failure",
    "RequestAuditMiddleware",
    "RequestAuditRecord",
    "RequestAuditFailure",
    "RequestAuditRecorder",
    "RequestAudit",
    "RequestRecord",
    "RequestRecorderMiddleware",
    "RequestRecorder",
    "RequestResponseAuditMiddleware",
    "RequestResponseRecorderMiddleware",
    "Recorder",
    "RecordAuditMiddleware",
    "RecordingMiddleware",
    "ResponseAuditMiddleware",
    "ResponseRecorder",
    "ResponseRecorderMiddleware",
    "Stage",
]
