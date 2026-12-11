"""Shared forward-only MCAP stream with independent topic subscriptions.

A single non-seekable MCAP source can be registered by several topic subscribers.
The multiplexer pulls records lazily and keeps only the small per-subscription
backlog needed to route records in file order. Slow subscribers are bounded;
once their retained window cannot cover a sequence jump, a contiguous gap is
reported and consumption resumes at the oldest record still available.
"""

from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass
from io import BytesIO
from typing import (
    Deque,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Union,
)

from .exceptions import EndOfFile, McapError
from .records import Channel, Message
from .stream_reader import StreamReader

DEFAULT_LAG_LIMIT = 64
DEFAULT_BUFFERED_MESSAGES = 64


@dataclass(frozen=True)
class SequenceGap:
    """A contiguous range of per-topic sequence numbers that cannot be delivered."""

    topic: str
    start: int
    end: int
    resume_sequence: Optional[int] = None
    lag_messages: int = 0

    @property
    def missing_count(self) -> int:
        return max(0, self.end - self.start + 1)

    def __str__(self) -> str:
        resume = ""
        if self.resume_sequence is not None:
            resume = f"; resuming at sequence {self.resume_sequence}"
        return (
            f"topic {self.topic!r} has a contiguous sequence gap "
            f"{self.start}..{self.end} ({self.missing_count} message(s))"
            f" after {self.lag_messages} unconsumed message(s){resume}"
        )


class SequenceGapError(McapError):
    """Raised when a subscription reaches an explicit contiguous sequence gap."""

    def __init__(self, gap: SequenceGap):
        self.gap = gap
        super().__init__(str(gap))


@dataclass(frozen=True)
class SubscriptionMessage:
    """A MCAP message delivered to a topic subscription."""

    topic: str
    record: Message

    @property
    def channel_id(self) -> int:
        return self.record.channel_id

    @property
    def sequence(self) -> int:
        return self.record.sequence

    @property
    def log_time(self) -> int:
        return self.record.log_time

    @property
    def publish_time(self) -> int:
        return self.record.publish_time

    @property
    def data(self) -> bytes:
        return self.record.data


class _ExactReadStream:
    """Return exactly requested bytes even when a cut stream returns short reads."""

    def __init__(self, stream: object):
        self._stream = stream

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            return self._stream.read()  # type: ignore[attr-defined]
        if size == 0:
            return b""

        chunks: List[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = self._stream.read(remaining)  # type: ignore[attr-defined]
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)

        if len(chunks) == 1:
            return chunks[0]
        return b"".join(chunks)


class TopicSubscription(Iterator[SubscriptionMessage]):
    """An ordered, topic-filtered cursor over one shared stream."""

    def __init__(
        self,
        owner: "SharedTopicStream",
        topic: str,
        *,
        max_buffered_messages: int = DEFAULT_BUFFERED_MESSAGES,
        lag_limit: int = DEFAULT_LAG_LIMIT,
    ):
        if max_buffered_messages < 1:
            raise ValueError("max_buffered_messages must be at least 1")
        if lag_limit < 1:
            raise ValueError("lag_limit must be at least 1")

        self._owner = owner
        self.topic = topic
        self._max_buffered_messages = max_buffered_messages
        self._lag_limit = lag_limit
        self._messages: Deque[SubscriptionMessage] = deque()
        self._buffered_bytes = 0
        self._first_sequence: Optional[int] = None
        self._last_sequence: Optional[int] = None
        self._lag_messages = 0
        self._gap_reported_for: Optional[int] = None
        self._eof = False
        self._closed = False

    @property
    def pending_count(self) -> int:
        return len(self._messages)

    @property
    def buffered_bytes(self) -> int:
        return self._buffered_bytes

    @property
    def eof(self) -> bool:
        return self._eof and not self._messages

    @property
    def lag_limit(self) -> int:
        return self._lag_limit

    def __iter__(self) -> "TopicSubscription":
        return self

    def __next__(self) -> SubscriptionMessage:
        event = self.poll_event()
        if isinstance(event, SequenceGap):
            raise SequenceGapError(event)
        return event

    def next_message(self) -> SubscriptionMessage:
        """Return the next message, raising SequenceGapError for a gap."""
        return next(self)

    def read(self) -> SubscriptionMessage:
        """File-like alias for next_message."""
        return self.next_message()

    def poll_event(self) -> Union[SubscriptionMessage, SequenceGap]:
        """Return the next message or an explicit SequenceGap report.

        A gap is returned once. The following call returns the oldest message
        still retained by this subscription.
        """
        while True:
            if self._closed:
                raise StopIteration

            if self._messages:
                oldest = self._messages[0]
                gap = self._sequence_gap(oldest)
                if gap is not None:
                    self._gap_reported_for = oldest.sequence
                    return gap

                message = self._messages.popleft()
                self._buffered_bytes -= len(message.data)
                self._last_sequence = message.sequence
                self._lag_messages = len(self._messages)
                self._gap_reported_for = None
                return message

            if self._eof:
                raise StopIteration

            self._owner._pump_for(self)

    def close(self) -> None:
        self._closed = True
        self._messages.clear()
        self._buffered_bytes = 0

    def _offer(self, record: Message) -> None:
        if self._first_sequence is None:
            self._first_sequence = record.sequence
        message = SubscriptionMessage(self.topic, record)
        self._messages.append(message)
        self._buffered_bytes += len(record.data)
        self._lag_messages += 1

        # Bound resident state even when this subscription is not polled.
        while len(self._messages) > self._max_buffered_messages:
            removed = self._messages.popleft()
            self._buffered_bytes -= len(removed.data)

    def _mark_eof(self) -> None:
        self._eof = True

    def _sequence_gap(self, oldest: SubscriptionMessage) -> Optional[SequenceGap]:
        if self._last_sequence is None:
            expected = self._first_sequence
        else:
            expected = self._last_sequence + 1

        if expected is None:
            return None

        if oldest.sequence <= expected:
            # Duplicate or out-of-order records are not a forward sequence gap.
            return None

        if self._gap_reported_for == oldest.sequence:
            return None

        return SequenceGap(
            topic=self.topic,
            start=expected,
            end=oldest.sequence - 1,
            resume_sequence=oldest.sequence,
            lag_messages=self._lag_messages,
        )


class SharedTopicStream:
    """Multiplex one forward-only MCAP stream across topic subscriptions.

    :param source: A binary file-like object, bytes, a path, or an existing
        StreamReader.
    :param validate_crcs: Passed through to StreamReader; CRC failures remain
        CRCValidationError, distinct from truncation.
    :param max_buffered_messages: Maximum retained messages per slow subscription.
        The default window is the required 64-message lag boundary.
    :param lag_limit: Number of unconsumed own-topic messages that marks the
        slow-consumer boundary.
    """

    def __init__(
        self,
        source: Union[StreamReader, bytes, str, object],
        *,
        validate_crcs: bool = False,
        skip_magic: bool = False,
        record_size_limit: Optional[int] = 4 * 2**30,
        max_buffered_messages: int = DEFAULT_BUFFERED_MESSAGES,
        lag_limit: int = DEFAULT_LAG_LIMIT,
    ):
        self._max_buffered_messages = max_buffered_messages
        self._lag_limit = lag_limit
        self._subscriptions: List[TopicSubscription] = []
        self._subscriptions_by_topic: Dict[str, List[TopicSubscription]] = {}
        self._channel_topics: Dict[int, str] = {}
        self._eof = False
        self._closed = False

        if isinstance(source, StreamReader):
            self._reader = source
        elif isinstance(source, bytes):
            self._reader = StreamReader(
                BytesIO(source),
                skip_magic=skip_magic,
                validate_crcs=validate_crcs,
                record_size_limit=record_size_limit,
            )
        elif isinstance(source, str):
            self._reader = StreamReader(
                source,
                skip_magic=skip_magic,
                validate_crcs=validate_crcs,
                record_size_limit=record_size_limit,
            )
        else:
            self._reader = StreamReader(
                _ExactReadStream(source),  # type: ignore[arg-type]
                skip_magic=skip_magic,
                validate_crcs=validate_crcs,
                record_size_limit=record_size_limit,
            )

        self._records: Iterator[object] = iter(self._reader.records)

    def register_topic(
        self,
        topic: str,
        *,
        max_buffered_messages: Optional[int] = None,
        lag_limit: Optional[int] = None,
    ) -> TopicSubscription:
        """Register a topic before any subscription starts pulling records."""
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")

        subscription = TopicSubscription(
            self,
            topic,
            max_buffered_messages=(
                self._max_buffered_messages
                if max_buffered_messages is None
                else max_buffered_messages
            ),
            lag_limit=self._lag_limit if lag_limit is None else lag_limit,
        )
        self._subscriptions.append(subscription)
        self._subscriptions_by_topic.setdefault(topic, []).append(subscription)
        return subscription

    def register(
        self,
        topic: str,
        *,
        max_buffered_messages: Optional[int] = None,
        lag_limit: Optional[int] = None,
    ) -> TopicSubscription:
        """Alias for register_topic."""
        return self.register_topic(
            topic,
            max_buffered_messages=max_buffered_messages,
            lag_limit=lag_limit,
        )

    def subscribe(
        self, topics: Union[str, Iterable[str]]
    ) -> Union[TopicSubscription, List[TopicSubscription]]:
        """Register one topic or one independent subscription per topic."""
        if isinstance(topics, str):
            return self.register_topic(topics)
        return [self.register_topic(topic) for topic in topics]

    @property
    def subscriptions(self) -> List[TopicSubscription]:
        return list(self._subscriptions)

    @property
    def eof(self) -> bool:
        return self._eof

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for subscription in self._subscriptions:
            subscription.close()

    def __enter__(self) -> "SharedTopicStream":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def _pump_for(self, subscription: TopicSubscription) -> None:
        while not subscription._messages:
            if self._eof:
                subscription._mark_eof()
                return

            try:
                record = next(self._records)
            except StopIteration:
                self._eof = True
                for registered in self._subscriptions:
                    registered._mark_eof()
                return
            except struct.error as exc:
                raise EndOfFile("truncated or malformed MCAP record prefix") from exc

            self._dispatch(record)

    def _dispatch(self, record: object) -> None:
        if isinstance(record, Channel):
            self._channel_topics[record.id] = record.topic
            return

        if isinstance(record, Message):
            topic = self._channel_topics.get(record.channel_id)
            if topic is None:
                raise McapError(
                    f"message record references unknown channel id {record.channel_id}"
                )

            for subscription in self._subscriptions_by_topic.get(topic, ()):
                subscription._offer(record)


__all__ = [
    "DEFAULT_LAG_LIMIT",
    "DEFAULT_BUFFERED_MESSAGES",
    "SequenceGap",
    "SequenceGapError",
    "SubscriptionMessage",
    "SharedTopicStream",
    "TopicSubscription",
]
