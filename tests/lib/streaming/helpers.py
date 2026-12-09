from __future__ import annotations

import os
import json
import base64
import random
from typing import Any, TypeVar, Iterator
from typing_extensions import AsyncIterator

_T = TypeVar("_T")


def load_fixture(fixture_name: str) -> str:
    """Load a fixture file from the fixtures directory."""
    current_dir = os.path.dirname(os.path.abspath(__file__))
    fixtures_dir = os.path.join(current_dir, "fixtures")
    with open(os.path.join(fixtures_dir, fixture_name), "r") as f:
        return f.read()


def get_response(fixture_name: str) -> Iterator[bytes]:
    """Convert a fixture file into a stream of bytes for testing."""
    content = load_fixture(fixture_name)
    for line in content.splitlines():
        yield line.encode() + b"\n"


async def to_async_iter(iter: Iterator[_T]) -> AsyncIterator[_T]:
    """Convert a synchronous iterator to an asynchronous one."""
    for event in iter:
        yield event


def sse_frame(event: dict[str, Any]) -> bytes:
    return (
        b"event: "
        + event["type"].encode("utf-8")
        + b"\r\ndata: "
        + json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        + b"\r\n\r\n"
    )


def encode_sse(events: list[dict[str, Any]]) -> bytes:
    return b"".join(sse_frame(event) for event in events)


def legal_base64_signature(*, payload_bytes: int = 48_000, seed: int = 20261210) -> str:
    rng = random.Random(seed)
    return base64.urlsafe_b64encode(rng.randbytes(payload_bytes)).decode("ascii").rstrip("=")


def split_into_fragments(text: str, fragment_count: int, *, seed: int = 20261210) -> list[str]:
    if fragment_count == 1:
        return [text]
    rng = random.Random(seed)
    cuts = sorted(rng.sample(range(1, len(text)), fragment_count - 1))
    boundaries = [0, *cuts, len(text)]
    return [text[start:end] for start, end in zip(boundaries, boundaries[1:], strict=False)]


def signature_stream_events(
    fragments: list[str],
    *,
    fragment_metadata: bool = False,
    replay_sequences: tuple[int, ...] = (),
    body_prefix: str = "正文",
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = [
        {
            "type": "message_start",
            "message": {
                "id": "msg_signature_fragments",
                "type": "message",
                "role": "assistant",
                "model": "claude-sonnet-5-5",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 12, "output_tokens": 0},
            },
        },
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "thinking", "thinking": "", "signature": ""},
        },
        {
            "type": "content_block_start",
            "index": 1,
            "content_block": {"type": "text", "text": ""},
        },
    ]

    for sequence, fragment in enumerate(fragments):
        signature_delta: dict[str, Any] = {"type": "signature_delta", "signature": fragment}
        if fragment_metadata:
            signature_delta["sequence"] = sequence
            signature_delta["fragment_count"] = len(fragments)
        events.append(
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": signature_delta,
            }
        )
        events.append(
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "text_delta", "text": f"{body_prefix}-{sequence:04d}-"},
            }
        )

    for sequence in replay_sequences:
        events.append(
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {
                    "type": "signature_delta",
                    "signature": fragments[sequence],
                    "sequence": sequence,
                    "fragment_count": len(fragments),
                },
            }
        )

    events.extend(
        [
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_stop", "index": 1},
            {
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                "usage": {"output_tokens": len(fragments)},
            },
            {"type": "message_stop"},
        ]
    )
    return events
