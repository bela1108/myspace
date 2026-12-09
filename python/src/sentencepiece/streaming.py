"""Incremental decoding of SentencePiece IDs.

The decoder keeps only the small unresolved suffix of a byte-fallback run.
Every delivered chunk is an ordinary string while also carrying the input
ID interval and output offset needed by streaming consumers.
"""

from __future__ import annotations

import operator
from typing import Any, Iterator

SPACE_SYMBOL = "▁"
REPLACEMENT_CHARACTER = "�"
DEFAULT_UNKNOWN_SURFACE = " ⁇ "
DEFAULT_MAX_PENDING_PIECES = 64


class StreamChunk(str):
    """A decoded text delta with its source and cumulative output range."""

    __slots__ = (
        "start",
        "end",
        "id_start",
        "id_end",
        "ids",
        "pieces",
        "kind",
        "piece_offsets",
    )

    def __new__(
        cls,
        text: str,
        *,
        start: int,
        end: int,
        id_start: int,
        id_end: int,
        ids: tuple[int, ...] | list[int],
        pieces: tuple[str, ...] | list[str],
        kind: str,
        piece_offsets: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
    ) -> "StreamChunk":
        chunk = str.__new__(cls, text)
        chunk.start = start
        chunk.end = end
        chunk.id_start = id_start
        chunk.id_end = id_end
        chunk.ids = tuple(ids)
        chunk.pieces = tuple(pieces)
        chunk.kind = kind
        chunk.piece_offsets = tuple(piece_offsets)
        return chunk

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": str(self),
            "start": self.start,
            "end": self.end,
            "id_start": self.id_start,
            "id_end": self.id_end,
            "ids": list(self.ids),
            "pieces": list(self.pieces),
            "kind": self.kind,
            "piece_offsets": list(self.piece_offsets),
        }

    @property
    def token_ids(self) -> tuple[int, ...]:
        return self.ids

    @property
    def output_span(self) -> tuple[int, int]:
        return (self.start, self.end)

    @property
    def input_span(self) -> tuple[int, int]:
        return (self.id_start, self.id_end)


class StreamingChunkList(list):
    """List of StreamChunk objects with convenient text access."""

    @property
    def text(self) -> str:
        return "".join(str(chunk) for chunk in self)

    def __str__(self) -> str:
        return self.text

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return self.text == other
        return list.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __add__(self, other: object) -> Any:
        if isinstance(other, str):
            return self.text + other
        return list.__add__(self, other)

    def __radd__(self, other: object) -> str:
        if isinstance(other, str):
            return other + self.text
        return NotImplemented

    def to_dicts(self) -> list[dict[str, Any]]:
        return [chunk.to_dict() for chunk in self]


def _utf8_prefix_unit(data: bytes) -> tuple[bool | None, int | None, int]:
    """Mirror SentencePiece's UTF-8 scanner for one prefix unit.

    Returns status True for a valid complete character, False for an invalid
    byte that consumes one byte, and None when a multi-byte sequence needs
    more input.
    """
    first = data[0]

    if first < 0x80:
        return True, first, 1

    if 0xC2 <= first <= 0xDF:
        expected = 2
    elif 0xE0 <= first <= 0xEF:
        expected = 3
    elif 0xF0 <= first <= 0xF4:
        expected = 4
    else:
        return False, None, 1

    if len(data) < expected:
        return None, None, expected

    trails = data[1:expected]
    if not all(0x80 <= byte <= 0xBF for byte in trails):
        return False, None, 1

    if expected == 2:
        codepoint = ((first & 0x1F) << 6) | (data[1] & 0x3F)
        valid = codepoint >= 0x80
    elif expected == 3:
        codepoint = ((first & 0x0F) << 12) | ((data[1] & 0x3F) << 6) | (data[2] & 0x3F)
        valid = codepoint >= 0x0800 and (
            codepoint < 0xD800 or 0xE000 <= codepoint <= 0x10FFFF
        )
    else:
        codepoint = (
            ((first & 0x07) << 18)
            | ((data[1] & 0x3F) << 12)
            | ((data[2] & 0x3F) << 6)
            | (data[3] & 0x3F)
        )
        valid = codepoint >= 0x10000 and (
            codepoint < 0xD800 or 0xE000 <= codepoint <= 0x10FFFF
        )

    return (True, codepoint, expected) if valid else (False, None, 1)


class StreamingDecoder:
    """Stateful, segment-by-segment SentencePiece ID decoder.

    Feed arbitrary contiguous ID batches with add_ids and call finish at the
    end of a generation. The concatenation of all emitted chunk texts equals
    processor.decode(all_ids) for the supported decoding rules.
    """

    def __init__(
        self,
        processor: Any | None = None,
        *,
        model_file: str | bytes | None = None,
        model_proto: bytes | bytearray | memoryview | None = None,
        max_pending_pieces: int = DEFAULT_MAX_PENDING_PIECES,
        unknown_surface: str | None = None,
        strip_leading_space: bool | None = None,
        remove_extra_whitespaces: bool | None = None,
    ) -> None:
        if processor is None:
            from . import SentencePieceProcessor

            processor = SentencePieceProcessor(
                model_file=model_file,
                model_proto=bytes(model_proto) if model_proto is not None else None,
            )
        elif model_file is not None or model_proto is not None:
            raise ValueError(
                "Pass either an existing processor or model_file/model_proto, not both."
            )

        self._processor = processor
        self._piece_size = int(processor.GetPieceSize())
        if not isinstance(max_pending_pieces, int) or max_pending_pieces <= 0:
            raise ValueError("max_pending_pieces must be a positive integer.")
        self.max_pending_pieces = max_pending_pieces

        self._type_cache: dict[int, tuple[bool, bool, bool]] = {}
        metadata = self._get_cached_metadata(processor)
        self._apply_metadata(metadata)
        self._native = None

        if strip_leading_space is not None:
            self._bos_space_enabled = bool(strip_leading_space)
        if remove_extra_whitespaces is not None:
            self._remove_extra_whitespaces = bool(remove_extra_whitespaces)
        if unknown_surface is not None:
            self._unknown_surface = unknown_surface

        self._native = self._create_native_backend()
        self.reset()

    def _create_native_backend(self) -> Any | None:
        if self._piece_strings is None:
            return None
        try:
            from . import _streaming_native

            config_cache_attr = "_sentencepiece_streaming_native_configs"
            configs = getattr(self._processor, config_cache_attr, None)
            if not isinstance(configs, dict):
                configs = {}
                try:
                    setattr(self._processor, config_cache_attr, configs)
                except Exception:
                    pass

            config_key = (
                self._bos_space_enabled,
                self._remove_extra_whitespaces,
                self._unknown_surface,
            )
            config = configs.get(config_key)
            if config is None:
                config = _streaming_native.StreamingConfig(
                    self._piece_size,
                    list(self._piece_strings),
                    sorted(self._byte_ids),
                    sorted(self._control_ids),
                    sorted(self._unknown_ids),
                    self._bos_space_enabled,
                    self._remove_extra_whitespaces,
                    self._unknown_surface,
                )
                configs[config_key] = config

            return _streaming_native.StreamingDecoder(config)
        except Exception:
            return None

    def _consume_native_record(self, record: dict[str, Any]) -> StreamingChunkList:
        chunk = StreamChunk(
            record["text"],
            start=record["start"],
            end=record["end"],
            id_start=record["id_start"],
            id_end=record["id_end"],
            ids=tuple(record["ids"]),
            pieces=tuple(record["pieces"]),
            kind=record["kind"],
            piece_offsets=tuple(record["piece_offsets"]),
        )
        self._chunks.append(chunk)
        result = StreamingChunkList()
        result.append(chunk)
        return result

    def _consume_native_records(self, records: Any) -> StreamingChunkList:
        result = StreamingChunkList()
        for record in records:
            result.extend(self._consume_native_record(record))
        return result

    @staticmethod
    def _coalesce_chunks(chunks: StreamingChunkList) -> StreamingChunkList:
        if not chunks:
            return StreamingChunkList()
        if len(chunks) == 1:
            return chunks
        kinds = {chunk.kind for chunk in chunks}
        kind = next(iter(kinds)) if len(kinds) == 1 else "segment"
        merged = StreamChunk(
            "".join(str(chunk) for chunk in chunks),
            start=chunks[0].start,
            end=chunks[-1].end,
            id_start=chunks[0].id_start,
            id_end=chunks[-1].id_end,
            ids=tuple(token_id for chunk in chunks for token_id in chunk.ids),
            pieces=tuple(piece for chunk in chunks for piece in chunk.pieces),
            kind=kind,
            piece_offsets=tuple(
                offset for chunk in chunks for offset in chunk.piece_offsets
            ),
        )
        return StreamingChunkList([merged])

    @staticmethod
    def _get_cached_metadata(processor: Any) -> dict[str, Any]:
        cache_attr = "_sentencepiece_streaming_metadata"
        try:
            cached = getattr(processor, cache_attr, None)
        except Exception:
            cached = None
        if cached is not None:
            return cached

        metadata = StreamingDecoder._build_model_metadata(processor)
        try:
            setattr(processor, cache_attr, metadata)
        except Exception:
            pass
        return metadata

    @staticmethod
    def _build_model_metadata(processor: Any) -> dict[str, Any]:
        metadata: dict[str, Any] = {
            "loaded": False,
            "piece_strings": None,
            "byte_ids": frozenset(),
            "control_ids": frozenset(),
            "unknown_ids": frozenset(),
            "bos_space_enabled": True,
            "remove_extra_whitespaces": False,
            "unknown_surface": DEFAULT_UNKNOWN_SURFACE,
        }
        try:
            serialized = processor.serialized_model_proto()
            from .sentencepiece_model_pb2 import ModelProto

            model = ModelProto()
            model.ParseFromString(bytes(serialized))
            pieces = model.pieces
            piece_strings = [piece.piece for piece in pieces]
            byte_ids = frozenset(
                index
                for index, piece in enumerate(pieces)
                if piece.type == ModelProto.SentencePiece.BYTE
            )
            control_ids = frozenset(
                index
                for index, piece in enumerate(pieces)
                if piece.type == ModelProto.SentencePiece.CONTROL
            )
            unknown_ids = frozenset(
                index
                for index, piece in enumerate(pieces)
                if piece.type == ModelProto.SentencePiece.UNKNOWN
            )
            normalizer = model.normalizer_spec
            bos_space_enabled = bool(
                normalizer.add_dummy_prefix or normalizer.remove_extra_whitespaces
            )
            remove_extra_whitespaces = bool(normalizer.remove_extra_whitespaces)
            unknown_surface = DEFAULT_UNKNOWN_SURFACE
            if model.trainer_spec.HasField("unk_surface"):
                unknown_surface = model.trainer_spec.unk_surface
            metadata.update(
                {
                    "loaded": True,
                    "piece_strings": piece_strings,
                    "byte_ids": byte_ids,
                    "control_ids": control_ids,
                    "unknown_ids": unknown_ids,
                    "bos_space_enabled": bos_space_enabled,
                    "remove_extra_whitespaces": remove_extra_whitespaces,
                    "unknown_surface": unknown_surface,
                }
            )
        except Exception:
            pass
        return metadata

    def _apply_metadata(self, metadata: dict[str, Any]) -> None:
        self._metadata_loaded = bool(metadata["loaded"])
        self._piece_strings = metadata["piece_strings"]
        self._byte_ids = metadata["byte_ids"]
        self._control_ids = metadata["control_ids"]
        self._unknown_ids = metadata["unknown_ids"]
        self._bos_space_enabled = metadata["bos_space_enabled"]
        self._remove_extra_whitespaces = metadata["remove_extra_whitespaces"]
        self._unknown_surface = metadata["unknown_surface"]

    def _load_model_metadata(self) -> None:
        metadata = self._get_cached_metadata(self._processor)
        self._apply_metadata(metadata)

    def reset(self) -> None:
        """Clear sequence state while retaining loaded model metadata."""
        self._input_count = 0
        self._output_length = 0
        self._text = ""
        self._bos_whitespace_pending = True
        self._finished = False
        self._byte_pending: list[list[Any]] = []
        self._mappings: list[dict[str, Any]] = []
        self._chunks: list[StreamChunk] = []
        if self._native is not None:
            self._native.reset()

    @property
    def text(self) -> str:
        """All decoded text delivered so far, in order."""
        if self._native is not None:
            return self._native.text
        return self._text

    @property
    def consumed_input_count(self) -> int:
        if self._native is not None:
            return self._native.consumed_input_count
        return self._input_count

    @property
    def finished(self) -> bool:
        return self._finished

    @property
    def pending_piece_count(self) -> int:
        """Number of byte-fallback pieces still awaiting UTF-8 completion."""
        if self._native is not None:
            return self._native.pending_piece_count
        return len(self._byte_pending)

    @property
    def pending_count(self) -> int:
        return self.pending_piece_count

    @property
    def pending_size(self) -> int:
        return self.pending_piece_count

    @property
    def pending_ids(self) -> tuple[int, ...]:
        if self._native is not None:
            return tuple(self._native.pending_ids)
        return tuple(entry[2] for entry in self._byte_pending)

    @property
    def pending(self) -> tuple[int, ...]:
        return self.pending_ids

    @property
    def chunks(self) -> tuple[StreamChunk, ...]:
        return tuple(self._chunks)

    def offset_mapping(self) -> dict[str, Any]:
        """Return the same mapping shape as the one-shot offset mapping."""
        if self._native is not None:
            return self._native.offset_mapping()
        return {
            "text": self._text,
            "ids": [mapping["id"] for mapping in self._mappings],
            "pieces": [mapping["piece"] for mapping in self._mappings],
            "offsets": [
                (mapping["start"], mapping["end"]) for mapping in self._mappings
            ],
        }

    get_offset_mapping = offset_mapping

    def __enter__(self) -> "StreamingDecoder":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if exc_type is None and not self._finished:
            self.finish()
        return False

    def _coerce_ids(self, ids: Any) -> list[int]:
        if ids is None:
            return []
        if isinstance(ids, (str, bytes, bytearray, memoryview)):
            raise TypeError(
                "StreamingDecoder expects integer token IDs; use a piece-based "
                "decoder for string pieces."
            )
        if isinstance(ids, int) and not isinstance(ids, bool):
            return [ids]

        if isinstance(ids, list):
            return ids
        if isinstance(ids, tuple):
            return list(ids)

        try:
            iterator = iter(ids)
        except TypeError as exc:
            raise TypeError(
                "ids must be an integer or an iterable of integers."
            ) from exc

        result: list[int] = []
        for value in iterator:
            try:
                result.append(operator.index(value))
            except TypeError as exc:
                raise TypeError("All token IDs must be integers.") from exc
        return result

    def _validate_ids(self, ids: list[int]) -> None:
        for token_id in ids:
            if token_id < 0 or token_id >= self._piece_size:
                raise IndexError(f"Invalid id: {token_id}")

    def _piece_text(self, token_id: int) -> str:
        if self._piece_strings is not None:
            return self._piece_strings[token_id]
        return self._processor.IdToPiece(token_id)

    def _type_flags(self, token_id: int) -> tuple[bool, bool, bool]:
        if self._metadata_loaded:
            return (
                token_id in self._byte_ids,
                token_id in self._control_ids,
                token_id in self._unknown_ids,
            )

        cached = self._type_cache.get(token_id)
        if cached is None:
            cached = (
                bool(self._processor.IsByte(token_id)),
                bool(self._processor.IsControl(token_id)),
                bool(self._processor.IsUnknown(token_id)),
            )
            self._type_cache[token_id] = cached
        return cached

    @staticmethod
    def _byte_value(piece: str) -> int:
        return int(piece[3:5], 16)

    def _append_mapping(
        self,
        input_index: int,
        token_id: int,
        piece: str,
        start: int,
        end: int,
    ) -> None:
        self._mappings.append(
            {
                "input_index": input_index,
                "id": token_id,
                "piece": piece,
                "start": start,
                "end": end,
            }
        )

    def _append_text(self, text: str) -> int:
        start = self._output_length
        self._text += text
        self._output_length += len(text)
        return start

    def _add_chunk(
        self,
        result: StreamingChunkList,
        *,
        text: str,
        start: int,
        end: int,
        id_start: int,
        id_end: int,
        ids: tuple[int, ...] | list[int],
        pieces: tuple[str, ...] | list[str],
        kind: str,
        piece_offsets: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
    ) -> StreamChunk:
        chunk = StreamChunk(
            text,
            start=start,
            end=end,
            id_start=id_start,
            id_end=id_end,
            ids=ids,
            pieces=pieces,
            kind=kind,
            piece_offsets=piece_offsets,
        )
        self._chunks.append(chunk)
        result.append(chunk)
        return chunk

    def _emit_byte_replacement(
        self, entry: list[Any], result: StreamingChunkList
    ) -> None:
        _, input_index, token_id, piece = entry
        start = self._append_text(REPLACEMENT_CHARACTER)
        end = self._output_length
        self._append_mapping(input_index, token_id, piece, start, end)
        self._add_chunk(
            result,
            text=REPLACEMENT_CHARACTER,
            start=start,
            end=end,
            id_start=input_index,
            id_end=input_index + 1,
            ids=[token_id],
            pieces=[piece],
            kind="byte_replacement",
            piece_offsets=[(start, end)],
        )

    def _process_byte_queue(self, result: StreamingChunkList, force: bool) -> None:
        pending = self._byte_pending
        while pending:
            data = bytes(entry[0] for entry in pending)
            status, codepoint, length = _utf8_prefix_unit(data)

            if status is None:
                if not force:
                    break
                self._emit_byte_replacement(pending[0], result)
                del pending[0]
                continue

            if status is False:
                self._emit_byte_replacement(pending[0], result)
                del pending[0]
                continue

            character = chr(codepoint)  # type: ignore[arg-type]
            start = self._append_text(character)
            end = self._output_length
            unit = pending[:length]
            piece_offsets: list[tuple[int, int]] = []

            for offset_in_unit, entry in enumerate(unit):
                _, input_index, token_id, piece = entry
                mapping_end = end if offset_in_unit == length - 1 else start
                piece_offsets.append((start, mapping_end))
                self._append_mapping(input_index, token_id, piece, start, mapping_end)

            self._add_chunk(
                result,
                text=character,
                start=start,
                end=end,
                id_start=unit[0][1],
                id_end=unit[-1][1] + 1,
                ids=[entry[2] for entry in unit],
                pieces=[entry[3] for entry in unit],
                kind="byte_fallback",
                piece_offsets=piece_offsets,
            )
            del pending[:length]

    def _decode_regular_piece(self, piece: str) -> tuple[str, bool]:
        remaining = piece
        has_bos_space = False

        if self._bos_space_enabled and self._bos_whitespace_pending:
            if remaining.startswith(SPACE_SYMBOL):
                remaining = remaining[len(SPACE_SYMBOL) :]
                has_bos_space = True
                if self._remove_extra_whitespaces:
                    has_bos_space = False

        if remaining.startswith(SPACE_SYMBOL):
            remaining = " " + remaining[len(SPACE_SYMBOL) :]

        return remaining.replace(SPACE_SYMBOL, " "), has_bos_space

    def _process_id(self, token_id: int, result: StreamingChunkList) -> None:
        input_index = self._input_count
        piece = self._piece_text(token_id)
        is_byte, is_control, is_unknown = self._type_flags(token_id)

        if is_byte:
            byte_value = self._byte_value(piece)
            self._byte_pending.append([byte_value, input_index, token_id, piece])
            self._process_byte_queue(result, force=False)
            self._input_count += 1
            return

        self._process_byte_queue(result, force=True)
        if self._output_length > 0:
            self._bos_whitespace_pending = False

        if is_control:
            self._append_mapping(
                input_index, token_id, piece, self._output_length, self._output_length
            )
            self._input_count += 1
            return

        start = self._output_length
        if is_unknown:
            text = self._unknown_surface
            has_bos_space = False
            kind = "unknown"
        else:
            text, has_bos_space = self._decode_regular_piece(piece)
            kind = "piece"

        self._append_text(text)
        end = self._output_length
        self._append_mapping(input_index, token_id, piece, start, end)

        if text:
            self._add_chunk(
                result,
                text=text,
                start=start,
                end=end,
                id_start=input_index,
                id_end=input_index + 1,
                ids=[token_id],
                pieces=[piece],
                kind=kind,
                piece_offsets=[(start, end)],
            )

        if has_bos_space or self._output_length > 0:
            self._bos_whitespace_pending = False

        self._input_count += 1

    def add_ids(self, ids: Any, *, detailed: bool = False) -> StreamingChunkList:
        """Feed one arbitrary contiguous batch of integer IDs.

        By default, all text produced by this batch is coalesced into one
        segment chunk. Pass detailed=True for one chunk per decoding event.
        Incomplete byte-fallback suffixes remain buffered until more IDs or
        finish.
        """
        if self._finished:
            raise RuntimeError(
                "StreamingDecoder is finished; call reset() to reuse it."
            )
        token_ids = self._coerce_ids(ids)
        self._validate_ids(token_ids)
        if self._native is not None:
            if detailed:
                return self._consume_native_records(self._native.add_ids(token_ids))
            record = self._native.add_delta(token_ids)
            if record is None:
                return StreamingChunkList()
            return self._consume_native_record(record)
        result = StreamingChunkList()
        for token_id in token_ids:
            self._process_id(token_id, result)
        return result if detailed else self._coalesce_chunks(result)

    add_tokens = add_ids
    push_ids = add_ids
    feed_ids = add_ids
    update = add_ids
    add = add_ids
    push = add_ids
    feed = add_ids

    def decode(self, ids: Any, *, detailed: bool = False) -> StreamingChunkList:
        return self.add_ids(ids, detailed=detailed)

    Decode = decode

    def flush(self) -> StreamingChunkList:
        """Emit any byte units that have become complete without ending."""
        result = StreamingChunkList()
        if self._native is not None:
            return self._consume_native_records(self._native.flush())
        self._process_byte_queue(result, force=False)
        return result

    def finish(self, *, detailed: bool = False) -> StreamingChunkList:
        """Flush the trailing incomplete byte run and mark the sequence done."""
        if self._finished:
            return StreamingChunkList()
        self._finished = True
        result = StreamingChunkList()
        if self._native is not None:
            if detailed:
                return self._consume_native_records(self._native.finish())
            record = self._native.finish_delta()
            if record is None:
                return StreamingChunkList()
            return self._consume_native_record(record)
        self._process_byte_queue(result, force=True)
        return result if detailed else self._coalesce_chunks(result)

    finalize = finish
    close = finish
    eof = finish


StreamingSentencePieceDecoder = StreamingDecoder
StreamDecoder = StreamingDecoder
IncrementalDecoder = StreamingDecoder
StreamingDetokenizer = StreamingDecoder
IncrementalDetokenizer = StreamingDecoder


def stream_decode(
    processor: Any,
    segments: Any,
    *,
    max_pending_pieces: int = DEFAULT_MAX_PENDING_PIECES,
    **kwargs: Any,
) -> Iterator[StreamChunk]:
    """Yield chunks while feeding flat IDs or a sequence of ID batches."""
    decoder = StreamingDecoder(
        processor,
        max_pending_pieces=max_pending_pieces,
        **kwargs,
    )
    for segment in segments:
        yield from decoder.add_ids(segment)
    yield from decoder.finish()


def stream_decode_text(processor: Any, segments: Any, **kwargs: Any) -> str:
    return "".join(str(chunk) for chunk in stream_decode(processor, segments, **kwargs))


__all__ = [
    "StreamChunk",
    "StreamingChunkList",
    "StreamingDecoder",
    "StreamingSentencePieceDecoder",
    "StreamDecoder",
    "IncrementalDecoder",
    "StreamingDetokenizer",
    "IncrementalDetokenizer",
    "stream_decode",
    "stream_decode_text",
    "DEFAULT_MAX_PENDING_PIECES",
]
