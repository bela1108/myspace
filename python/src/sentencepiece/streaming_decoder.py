"""Compatibility module for the incremental SentencePiece decoder."""

from .streaming import (
    DEFAULT_MAX_PENDING_PIECES,
    IncrementalDecoder,
    IncrementalDetokenizer,
    StreamChunk,
    StreamDecoder,
    StreamingChunkList,
    StreamingDecoder,
    StreamingDetokenizer,
    StreamingSentencePieceDecoder,
    stream_decode,
    stream_decode_text,
)

__all__ = [
    "DEFAULT_MAX_PENDING_PIECES",
    "IncrementalDecoder",
    "IncrementalDetokenizer",
    "StreamChunk",
    "StreamDecoder",
    "StreamingChunkList",
    "StreamingDecoder",
    "StreamingDetokenizer",
    "StreamingSentencePieceDecoder",
    "stream_decode",
    "stream_decode_text",
]
