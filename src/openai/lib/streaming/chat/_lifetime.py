from __future__ import annotations

from typing import Any, Literal
from dataclasses import field, dataclass
from collections.abc import Mapping, Iterable, Iterator, AsyncIterable, AsyncIterator

from ._types import ParsedChatCompletionSnapshot
from ...._types import Omit, omit
from ...._utils import is_given
from ...._compat import parse_obj
from ._completions import ChatCompletionStreamState
from ...._streaming import SSEDecoder, ServerSentEvent
from ....types.chat import ChatCompletionChunk
from ....types.completion_usage import CompletionUsage

ChatMessageLifetimeStatus = Literal["pending", "completed", "incomplete"]
ChatMessageLifetimeEventKind = Literal["chunk", "completed", "usage", "incomplete"]


@dataclass(frozen=True, slots=True)
class ChatMessageLifetime:
    """The accumulated state of one chat completion ID on a reused stream."""

    id: str
    order: int
    status: ChatMessageLifetimeStatus
    snapshot: ParsedChatCompletionSnapshot
    usage: CompletionUsage | None
    finish_reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChatMessageLifetimeEvent:
    """One routed chunk or message lifecycle transition."""

    kind: ChatMessageLifetimeEventKind
    message_id: str
    order: int
    snapshot: ParsedChatCompletionSnapshot
    chunk: ChatCompletionChunk | None = None
    usage: CompletionUsage | None = None


@dataclass(slots=True)
class _MessageLifetimeState:
    message_id: str
    order: int
    state: ChatCompletionStreamState[Any]
    status: ChatMessageLifetimeStatus = "pending"
    seen_choice_indexes: set[int] = field(default_factory=set)
    finished_choice_indexes: set[int] = field(default_factory=set)
    finish_reasons: list[str] = field(default_factory=list)
    usage: CompletionUsage | None = None


class ChatMessageLifetimeTracker:
    """Route Chat Completion SSE chunks by response ID and track each message.

    A single byte stream may contain consecutive recordings or requests that share
    a connection. Each response ID gets its own accumulator, so terminal chunks,
    delayed usage frames, and interleaved messages cannot be merged into another
    message's result.
    """

    def __init__(
        self,
        *,
        input_tools: Iterable[Any] | Omit = omit,
        response_format: Any | Omit = omit,
    ) -> None:
        self._input_tools: list[Any] | Omit = list(input_tools) if is_given(input_tools) else omit
        self._response_format = response_format
        self._messages: dict[str, _MessageLifetimeState] = {}
        self._next_order = 0
        self._last_message_id: str | None = None

    @property
    def messages(self) -> tuple[ChatMessageLifetime, ...]:
        """Return records for all messages seen so far, in first-seen order."""
        return tuple(self._record(message) for message in self._messages.values())

    def records(self) -> tuple[ChatMessageLifetime, ...]:
        """Return all current message records."""
        return self.messages

    def handle_sse(self, event: ServerSentEvent) -> list[ChatMessageLifetimeEvent]:
        """Route one decoded SSE event and return the resulting lifetime events."""
        if event.data.lstrip().startswith("[DONE]"):
            return self._handle_done()

        body = event.json()
        if not isinstance(body, Mapping):
            raise ValueError("Chat completion SSE data must be a JSON object")

        message_id = body.get("id")
        if not isinstance(message_id, str) or not message_id:
            raise ValueError("Chat completion SSE event is missing a string 'id' field")

        chunk = parse_obj(ChatCompletionChunk, body)
        return self.handle_chunk(chunk)

    def handle_chunk(self, chunk: ChatCompletionChunk) -> list[ChatMessageLifetimeEvent]:
        """Accumulate one parsed Chat Completion chunk under its response ID."""
        message = self._messages.get(chunk.id)
        if message is None:
            message = _MessageLifetimeState(
                message_id=chunk.id,
                order=self._next_order,
                state=ChatCompletionStreamState(
                    input_tools=self._input_tools,
                    response_format=self._response_format,
                ),
            )
            self._next_order += 1
            self._messages[chunk.id] = message

        self._last_message_id = chunk.id
        message.state.handle_chunk(chunk)
        snapshot = message.state.current_completion_snapshot

        if chunk.usage is not None:
            message.usage = chunk.usage
        if message.usage is not None:
            snapshot.usage = message.usage

        for choice in chunk.choices:
            message.seen_choice_indexes.add(choice.index)
            finish_reason = choice.finish_reason
            if finish_reason is not None:
                message.finished_choice_indexes.add(choice.index)
                if finish_reason not in message.finish_reasons:
                    message.finish_reasons.append(finish_reason)

        events = [self._event(message, "chunk", chunk=chunk)]

        if chunk.usage is not None:
            events.append(self._event(message, "usage", chunk=chunk, usage=message.usage))

        if (
            message.status == "pending"
            and message.finished_choice_indexes
            and message.finished_choice_indexes >= message.seen_choice_indexes
        ):
            message.status = "completed"
            events.append(self._event(message, "completed", chunk=chunk, usage=message.usage))

        return events

    def finish(self) -> list[ChatMessageLifetimeEvent]:
        """Mark messages without a terminal choice or DONE as incomplete at EOF."""
        events: list[ChatMessageLifetimeEvent] = []
        for message in self._messages.values():
            if message.status == "pending":
                message.status = "incomplete"
                events.append(self._event(message, "incomplete"))
        return events

    def _handle_done(self) -> list[ChatMessageLifetimeEvent]:
        if self._last_message_id is None:
            return []

        message = self._messages[self._last_message_id]
        if message.status != "pending":
            return []

        message.status = "completed"
        return [self._event(message, "completed")]

    def _event(
        self,
        message: _MessageLifetimeState,
        kind: ChatMessageLifetimeEventKind,
        *,
        chunk: ChatCompletionChunk | None = None,
        usage: CompletionUsage | None = None,
    ) -> ChatMessageLifetimeEvent:
        return ChatMessageLifetimeEvent(
            kind=kind,
            message_id=message.message_id,
            order=message.order,
            snapshot=message.state.current_completion_snapshot,
            chunk=chunk,
            usage=message.usage if usage is None else usage,
        )

    def _record(self, message: _MessageLifetimeState) -> ChatMessageLifetime:
        return ChatMessageLifetime(
            id=message.message_id,
            order=message.order,
            status=message.status,
            snapshot=message.state.current_completion_snapshot,
            usage=message.usage,
            finish_reasons=tuple(message.finish_reasons),
        )


def iter_chat_message_lifetime_events(
    chunks: Iterable[bytes],
    *,
    input_tools: Iterable[Any] | Omit = omit,
    response_format: Any | Omit = omit,
) -> Iterator[ChatMessageLifetimeEvent]:
    """Decode a synchronous byte stream and yield ownership-routed events."""
    tracker = ChatMessageLifetimeTracker(
        input_tools=input_tools,
        response_format=response_format,
    )
    decoder = SSEDecoder()

    for sse in decoder.iter_bytes(iter(chunks)):
        yield from tracker.handle_sse(sse)

    yield from tracker.finish()


async def aiter_chat_message_lifetime_events(
    chunks: AsyncIterable[bytes],
    *,
    input_tools: Iterable[Any] | Omit = omit,
    response_format: Any | Omit = omit,
) -> AsyncIterator[ChatMessageLifetimeEvent]:
    """Decode an asynchronous byte stream and yield ownership-routed events."""
    tracker = ChatMessageLifetimeTracker(
        input_tools=input_tools,
        response_format=response_format,
    )
    decoder = SSEDecoder()

    async for sse in decoder.aiter_bytes(chunks):
        for event in tracker.handle_sse(sse):
            yield event

    for event in tracker.finish():
        yield event


def replay_chat_message_lifetimes(
    chunks: Iterable[bytes],
    *,
    input_tools: Iterable[Any] | Omit = omit,
    response_format: Any | Omit = omit,
) -> tuple[ChatMessageLifetime, ...]:
    """Consume a synchronous byte stream and return all per-message records."""
    tracker = ChatMessageLifetimeTracker(
        input_tools=input_tools,
        response_format=response_format,
    )
    decoder = SSEDecoder()

    for sse in decoder.iter_bytes(iter(chunks)):
        tracker.handle_sse(sse)

    tracker.finish()
    return tracker.records()


async def areplay_chat_message_lifetimes(
    chunks: AsyncIterable[bytes],
    *,
    input_tools: Iterable[Any] | Omit = omit,
    response_format: Any | Omit = omit,
) -> tuple[ChatMessageLifetime, ...]:
    """Consume an asynchronous byte stream and return all per-message records."""
    tracker = ChatMessageLifetimeTracker(
        input_tools=input_tools,
        response_format=response_format,
    )
    decoder = SSEDecoder()

    async for sse in decoder.aiter_bytes(chunks):
        tracker.handle_sse(sse)

    tracker.finish()
    return tracker.records()
