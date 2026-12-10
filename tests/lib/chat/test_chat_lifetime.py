from __future__ import annotations

import json
import tracemalloc
from typing import Any
from collections.abc import AsyncIterator

import httpx2
import pytest

from openai.lib.streaming.chat import (
    ChatMessageLifetimeEvent,
    replay_chat_message_lifetimes,
    areplay_chat_message_lifetimes,
    iter_chat_message_lifetime_events,
    aiter_chat_message_lifetime_events,
)


def chat_chunk(
    message_id: str,
    *,
    content: str | None = None,
    finish_reason: str | None = None,
    usage: dict[str, int] | None = None,
    index: int = 0,
    role: str | None = "assistant",
    choices: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if choices is None:
        delta: dict[str, Any] = {}
        if role is not None:
            delta["role"] = role
        if content is not None:
            delta["content"] = content
        choices = [
            {
                "index": index,
                "delta": delta,
                "finish_reason": finish_reason,
                "logprobs": None,
            }
        ]

    chunk: dict[str, Any] = {
        "id": message_id,
        "object": "chat.completion.chunk",
        "created": 1_760_000_000,
        "model": "synthetic-chat",
        "choices": choices,
    }
    if usage is not None:
        chunk["usage"] = usage
    return chunk


def token_usage(prompt_tokens: int, completion_tokens: int) -> dict[str, int]:
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }


def sse_frame(data: dict[str, Any], *, crlf: bool = False) -> bytes:
    line_ending = b"\r\n" if crlf else b"\n"
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return b"data: " + payload + line_ending + line_ending


def encode(events: list[dict[str, Any]], *, crlf: bool = False) -> bytes:
    return b"".join(sse_frame(event, crlf=crlf) for event in events)


def fragment(raw: bytes, width: int) -> list[bytes]:
    return [raw[index : index + width] for index in range(0, len(raw), width)]


async def async_byte_iter(chunks: list[bytes]) -> AsyncIterator[bytes]:
    for chunk in chunks:
        yield chunk


def event_signature(events: list[ChatMessageLifetimeEvent]) -> list[tuple[Any, ...]]:
    return [
        (
            event.kind,
            event.message_id,
            event.order,
            event.snapshot.id,
            event.snapshot.choices[0].message.content if event.snapshot.choices else None,
            event.snapshot.usage.to_dict() if event.snapshot.usage is not None else None,
            event.usage.to_dict() if event.usage is not None else None,
            event.chunk.to_dict() if event.chunk is not None else None,
        )
        for event in events
    ]


def test_two_messages_keep_terminal_and_usage_ownership() -> None:
    events = [
        chat_chunk("first", content="初"),
        chat_chunk("first", content="答"),
        chat_chunk("first", content="已完", finish_reason="stop"),
        chat_chunk("second", content="另"),
        chat_chunk("first", choices=[], usage=token_usage(4, 7)),
        chat_chunk("second", content="一条"),
        chat_chunk("second", content="完", finish_reason="stop"),
        chat_chunk("second", choices=[], usage=token_usage(8, 9)),
        chat_chunk("first", content=" late"),
    ]
    raw = encode(events)

    records = replay_chat_message_lifetimes(fragment(raw, 19))

    assert [record.id for record in records] == ["first", "second"]
    first, second = records

    assert first.status == "completed"
    assert second.status == "completed"
    assert first.finish_reasons == ("stop",)
    assert second.finish_reasons == ("stop",)
    assert first.snapshot.choices[0].message.content == "初答已完 late"
    assert second.snapshot.choices[0].message.content == "另一条完"
    assert first.usage is not None and first.usage.total_tokens == 11
    assert second.usage is not None and second.usage.total_tokens == 17
    assert first.snapshot.usage is not None and first.snapshot.usage.total_tokens == 11
    assert second.snapshot.usage is not None and second.snapshot.usage.total_tokens == 17

    lifetime_events = list(iter_chat_message_lifetime_events(fragment(raw, 19)))
    completed = [event for event in lifetime_events if event.kind == "completed"]
    assert [(event.message_id, event.order) for event in completed] == [("first", 0), ("second", 1)]

    first_completed_at = next(
        index
        for index, event in enumerate(lifetime_events)
        if event.kind == "completed" and event.message_id == "first"
    )
    assert all(event.message_id != "second" for event in lifetime_events[:first_completed_at])

    usage_events = [event for event in lifetime_events if event.kind == "usage"]
    assert [(event.message_id, event.usage.total_tokens if event.usage else None) for event in usage_events] == [
        ("first", 11),
        ("second", 17),
    ]


def test_missing_terminal_is_reported_incomplete_without_merging() -> None:
    raw = encode(
        [
            chat_chunk("open", content="还在生成"),
            chat_chunk("done", content="完成", finish_reason="stop"),
            chat_chunk("done", choices=[], usage=token_usage(1, 2)),
        ]
    )

    records = replay_chat_message_lifetimes(fragment(raw, 7))
    by_id = {record.id: record for record in records}

    assert by_id["open"].status == "incomplete"
    assert by_id["open"].snapshot.choices[0].message.content == "还在生成"
    assert by_id["open"].usage is None
    assert by_id["done"].status == "completed"
    assert by_id["done"].snapshot.choices[0].message.content == "完成"
    assert by_id["done"].usage is not None and by_id["done"].usage.total_tokens == 3

    events = list(iter_chat_message_lifetime_events(fragment(raw, 7)))
    assert [event.kind for event in events if event.message_id == "open" and event.kind == "incomplete"] == [
        "incomplete"
    ]


def test_interleaved_queue_order_completes_by_original_message() -> None:
    raw = encode(
        [
            chat_chunk("first", content="A"),
            chat_chunk("second", content="B"),
            chat_chunk("first", content="a"),
            chat_chunk("second", content="b"),
            chat_chunk("second", content="B-end", finish_reason="stop"),
            chat_chunk("first", content="A-end", finish_reason="stop"),
            chat_chunk("second", choices=[], usage=token_usage(8, 9)),
            chat_chunk("first", choices=[], usage=token_usage(4, 7)),
        ]
    )

    events = list(iter_chat_message_lifetime_events(fragment(raw, 13)))
    completed = [(event.message_id, event.order) for event in events if event.kind == "completed"]
    assert completed == [("second", 1), ("first", 0)]

    records = replay_chat_message_lifetimes(fragment(raw, 13))
    assert [record.id for record in records] == ["first", "second"]
    by_id = {record.id: record for record in records}
    assert by_id["first"].status == "completed"
    assert by_id["second"].status == "completed"
    assert by_id["first"].snapshot.choices[0].message.content == "AaA-end"
    assert by_id["second"].snapshot.choices[0].message.content == "BbB-end"
    assert by_id["first"].usage is not None and by_id["first"].usage.total_tokens == 11
    assert by_id["second"].usage is not None and by_id["second"].usage.total_tokens == 17


def test_done_sentinel_completes_last_active_message() -> None:
    raw = encode([chat_chunk("sentinel", content="末尾")]) + b"data: [DONE]\n\n"

    records = replay_chat_message_lifetimes(fragment(raw, 13))
    assert len(records) == 1
    assert records[0].id == "sentinel"
    assert records[0].status == "completed"
    assert records[0].snapshot.choices[0].message.content == "末尾"


@pytest.mark.asyncio
async def test_sync_and_async_agree_at_every_byte_split() -> None:
    raw = encode(
        [
            chat_chunk("first", content="初答"),
            chat_chunk("first", content="已完", finish_reason="stop"),
            chat_chunk("first", choices=[], usage=token_usage(4, 7)),
            chat_chunk("second", content="后继内容"),
            chat_chunk("second", content="结束", finish_reason="stop"),
            chat_chunk("second", choices=[], usage=token_usage(8, 9)),
        ],
        crlf=True,
    )

    for split in range(len(raw) + 1):
        split_chunks = [raw[:split], raw[split:]]
        sync_events = list(iter_chat_message_lifetime_events(split_chunks))
        async_events = [event async for event in aiter_chat_message_lifetime_events(async_byte_iter(split_chunks))]
        assert event_signature(sync_events) == event_signature(async_events)

    sync_records = replay_chat_message_lifetimes(fragment(raw, 17))
    async_records = await areplay_chat_message_lifetimes(async_byte_iter(fragment(raw, 17)))
    assert [record.id for record in async_records] == [record.id for record in sync_records]
    assert [record.status for record in async_records] == [record.status for record in sync_records]
    assert [record.snapshot.choices[0].message.content for record in async_records] == [
        record.snapshot.choices[0].message.content for record in sync_records
    ]


async def test_580_short_events_with_two_message_handoffs() -> None:
    events: list[dict[str, Any]] = []

    for index in range(20):
        events.append(chat_chunk("chatcmpl-first", content=f"F{index:02d}"))
    events.append(chat_chunk("chatcmpl-first", content="F-end", finish_reason="stop"))
    events.append(chat_chunk("chatcmpl-first", choices=[], usage=token_usage(4, 7)))

    for index in range(556):
        events.append(chat_chunk("chatcmpl-second", content=f"S{index:03d}"))
    events.append(chat_chunk("chatcmpl-second", content="S-end", finish_reason="stop"))
    events.append(chat_chunk("chatcmpl-second", choices=[], usage=token_usage(8, 9)))

    assert len(events) == 580
    raw = encode(events)
    expected_first = "".join(f"F{index:02d}" for index in range(20)) + "F-end"
    expected_second = "".join(f"S{index:03d}" for index in range(556)) + "S-end"

    for width in (19, 107):
        records = replay_chat_message_lifetimes(fragment(raw, width))
        assert [record.id for record in records] == ["chatcmpl-first", "chatcmpl-second"]
        first, second = records
        assert first.status == "completed" and second.status == "completed"
        assert first.snapshot.choices[0].message.content == expected_first
        assert second.snapshot.choices[0].message.content == expected_second
        assert first.usage is not None and first.usage.total_tokens == 11
        assert second.usage is not None and second.usage.total_tokens == 17

    lifetime_events = list(iter_chat_message_lifetime_events(fragment(raw, 107)))
    assert sum(event.kind == "chunk" for event in lifetime_events) == 580
    assert sum(event.kind == "completed" for event in lifetime_events) == 2
    assert sum(event.kind == "usage" for event in lifetime_events) == 2
    assert not [event for event in lifetime_events if event.kind == "incomplete"]

    async_records = await areplay_chat_message_lifetimes(async_byte_iter(fragment(raw, 107)))
    assert [(record.id, record.status) for record in async_records] == [
        ("chatcmpl-first", "completed"),
        ("chatcmpl-second", "completed"),
    ]
    assert async_records[0].snapshot.choices[0].message.content == expected_first
    assert async_records[1].snapshot.choices[0].message.content == expected_second


def test_accepts_httpx_sync_byte_stream() -> None:
    raw = encode([chat_chunk("http-first", content="sync")])
    response = httpx2.Response(200, content=raw)

    records = replay_chat_message_lifetimes(response.iter_bytes())

    assert len(records) == 1
    assert records[0].id == "http-first"
    assert records[0].snapshot.choices[0].message.content == "sync"


async def test_accepts_httpx_async_byte_stream() -> None:
    raw = encode([chat_chunk("http-second", content="async")])
    response = httpx2.Response(200, content=raw)

    records = await areplay_chat_message_lifetimes(response.aiter_bytes())

    assert len(records) == 1
    assert records[0].id == "http-second"
    assert records[0].snapshot.choices[0].message.content == "async"


def test_580_event_tracker_peak_extra_state_is_bounded() -> None:
    events = []
    for index in range(20):
        events.append(chat_chunk("chatcmpl-first", content=f"F{index:02d}"))
    events.append(chat_chunk("chatcmpl-first", content="F-end", finish_reason="stop"))
    events.append(chat_chunk("chatcmpl-first", choices=[], usage=token_usage(4, 7)))
    for index in range(556):
        events.append(chat_chunk("chatcmpl-second", content=f"S{index:03d}"))
    events.append(chat_chunk("chatcmpl-second", content="S-end", finish_reason="stop"))
    events.append(chat_chunk("chatcmpl-second", choices=[], usage=token_usage(8, 9)))
    raw = encode(events)

    tracemalloc.start()
    try:
        records = replay_chat_message_lifetimes(fragment(raw, 19))
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(records) == 2
    assert peak_bytes < 1024 * 1024
