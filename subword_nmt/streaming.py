#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Incremental, coordinate-aware BPE streaming.

The streamer keeps the word and line-ending convention used by
subword_nmt.apply_bpe.BPE: only ASCII spaces separate words, while tabs and
UTF-8 whitespace such as NBSP remain inside a word. CR, CRLF and LF are
preserved as line breaks. Chunk boundaries may fall inside a UTF-8 sequence
or between CR and LF without changing the result.
"""

from __future__ import unicode_literals

import codecs
import os
import re
from dataclasses import dataclass
from typing import Iterator, List, Optional

try:  # pragma: no cover - package import
    from .apply_bpe import BPE
except ImportError:  # pragma: no cover - direct script/test import
    from apply_bpe import BPE


ASCII_SPACE = " "
CARRIAGE_RETURN = "\r"
LINE_FEED = "\n"
LEADING_EDGE = (ASCII_SPACE, CARRIAGE_RETURN)


def _coerce_bpe(bpe):
    if hasattr(bpe, "segment_tokens"):
        return bpe
    if isinstance(bpe, os.PathLike):
        bpe = os.fspath(bpe)
    if isinstance(bpe, str):
        bpe = codecs.open(bpe, "r", encoding="utf-8")
    return BPE(bpe)


@dataclass(frozen=True)
class StreamToken(object):
    """One emitted BPE piece, formatting space, or preserved whitespace run."""

    kind: str
    text: str
    start: int
    end: int
    line: int
    column: int
    byte_start: int
    byte_end: int
    source: Optional[str] = None
    word_index: int = -1
    piece_index: int = -1
    synthetic: bool = False


@dataclass(frozen=True)
class StreamResult(object):
    text: str
    tokens: List[StreamToken]

    @property
    def subword_tokens(self):
        return [token for token in self.tokens if token.kind == "subword"]

    @property
    def whitespace_tokens(self):
        return [
            token for token in self.tokens
            if token.kind in ("whitespace", "line_break")
        ]


class StreamingTokenizer(object):
    """Stateful tokenizer with a bounded current-word buffer."""

    def __init__(self, bpe, dropout=0.0):
        self.bpe = _coerce_bpe(bpe)
        self.dropout = dropout
        self._decoder = None
        self.reset()

    def reset(self):
        self.char_pos = 0
        self.byte_pos = 0
        self.line = 1
        self.column = 0
        self.word_index = 0
        self._decoder = None
        self._phase = "lead"
        self._lead_text = ""
        self._lead_start = 0
        self._lead_byte_start = 0
        self._lead_line = 1
        self._lead_column = 0
        self._word = ""
        self._word_start = 0
        self._word_byte_start = 0
        self._word_line = 1
        self._word_column = 0
        self._extra_space_count = 0
        self._extra_space_start = 0
        self._extra_space_byte_start = 0
        self._extra_space_line = 1
        self._extra_space_column = 0
        self._pending_cr_count = 0
        self._cr_start = 0
        self._cr_byte_start = 0
        self._cr_line = 1
        self._cr_column = 0
        self._finished = False
        return self

    @property
    def pending_word(self):
        return self._word

    @property
    def pending_buffer_size(self):
        return len(self._word) + self._extra_space_count + self._pending_cr_count

    def feed(self, chunk):
        if isinstance(chunk, (bytes, bytearray)):
            return self.feed_bytes(chunk)
        if not isinstance(chunk, str):
            raise TypeError("text chunks must be str; use feed_bytes() for bytes")
        if self._finished:
            raise RuntimeError("StreamingTokenizer is finished; create a new instance")
        events = []
        for char in chunk:
            if self._pending_cr_count and char not in (CARRIAGE_RETURN, LINE_FEED):
                self._flush_pending_cr(events)

            start_char = self.char_pos
            start_byte = self.byte_pos
            start_line = self.line
            start_column = self.column

            self._handle_char(
                char, start_char, start_byte, start_line, start_column, events
            )

            self.char_pos += 1
            self.byte_pos += len(char.encode("utf-8"))
            if char == LINE_FEED:
                self.line += 1
                self.column = 0
            else:
                self.column += 1
        return events

    def feed_bytes(self, chunk):
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("byte chunks must be bytes or bytearray")
        if self._decoder is None:
            self._decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        text = self._decoder.decode(bytes(chunk), final=False)
        return self.feed(text)

    def finish(self):
        if self._finished:
            return []
        events = []
        if self._decoder is not None:
            tail = self._decoder.decode(b"", final=True)
            if tail:
                events.extend(self.feed(tail))
        self._finish_state(events)
        self._finished = True
        return events

    def update(self, chunk):
        return self.feed(chunk)

    def flush(self):
        return self.finish()

    def _finish_state(self, events):
        if self._pending_cr_count:
            self._emit_cr_break(
                events, self._pending_cr_count, self._cr_start,
                self._cr_byte_start, self._cr_line, self._cr_column,
            )
        if self._phase == "lead" and self._lead_text:
            self._emit_whitespace(
                events, "whitespace", self._lead_text,
                self._lead_start, self._lead_start + len(self._lead_text),
                self._lead_line, self._lead_column,
                self._lead_byte_start,
                self._lead_byte_start + len(self._lead_text.encode("utf-8")),
            )
        elif self._word:
            self._emit_word(
                events, self._word, self._word_start, self._word_byte_start,
                self._word_line, self._word_column,
            )
        if self._extra_space_count:
            spaces = ASCII_SPACE * self._extra_space_count
            self._emit_whitespace(
                events, "whitespace", spaces,
                self._extra_space_start,
                self._extra_space_start + self._extra_space_count,
                self._extra_space_line, self._extra_space_column,
                self._extra_space_byte_start,
                self._extra_space_byte_start + self._extra_space_count,
            )

    def _handle_char(self, char, pos, byte_pos, line, column, events):
        if char == LINE_FEED:
            self._handle_line_feed(pos, byte_pos, line, column, events)
            return

        if char == CARRIAGE_RETURN:
            self._handle_carriage_return(pos, byte_pos, line, column, events)
            return

        if self._phase == "lead":
            if char in LEADING_EDGE:
                if not self._lead_text:
                    self._lead_start = pos
                    self._lead_byte_start = byte_pos
                    self._lead_line = line
                    self._lead_column = column
                self._lead_text += char
                return
            self._flush_lead(events)

        if char == ASCII_SPACE:
            self._handle_space(pos, byte_pos, line, column, events)
            return

        if self._extra_space_count:
            self._extra_space_count = 0
        if not self._word:
            self._word_start = pos
            self._word_byte_start = byte_pos
            self._word_line = line
            self._word_column = column
            self._phase = "core"
        self._word += char

    def _handle_line_feed(self, pos, byte_pos, line, column, events):
        if self._pending_cr_count:
            count = self._pending_cr_count
            ending = CARRIAGE_RETURN * count + LINE_FEED
            self._emit_whitespace(
                events, "line_break", ending,
                self._cr_start, pos + 1,
                self._cr_line, self._cr_column,
                self._cr_byte_start, byte_pos + 1,
            )
            self._pending_cr_count = 0
            self._reset_line_state()
            return

        if self._phase == "lead":
            ending = self._lead_text + LINE_FEED
            self._emit_whitespace(
                events, "line_break", ending,
                self._lead_start, pos + 1,
                self._lead_line, self._lead_column,
                self._lead_byte_start, byte_pos + 1,
            )
            self._reset_line_state()
            return

        if self._word:
            self._emit_word(
                events, self._word, self._word_start, self._word_byte_start,
                self._word_line, self._word_column,
            )
            self._word = ""

        if self._extra_space_count:
            spaces = ASCII_SPACE * self._extra_space_count
            self._emit_whitespace(
                events, "whitespace", spaces,
                self._extra_space_start,
                self._extra_space_start + self._extra_space_count,
                self._extra_space_line, self._extra_space_column,
                self._extra_space_byte_start,
                self._extra_space_byte_start + self._extra_space_count,
            )
            self._extra_space_count = 0

        self._emit_whitespace(
            events, "line_break", LINE_FEED, pos, pos + 1,
            line, column, byte_pos, byte_pos + 1,
        )
        self._reset_line_state()

    def _handle_carriage_return(self, pos, byte_pos, line, column, events):
        if self._phase == "lead":
            if not self._lead_text:
                self._lead_start = pos
                self._lead_byte_start = byte_pos
                self._lead_line = line
                self._lead_column = column
            self._lead_text += CARRIAGE_RETURN
            return

        if self._word:
            self._emit_word(
                events, self._word, self._word_start, self._word_byte_start,
                self._word_line, self._word_column,
            )
            self._word = ""

        if self._extra_space_count:
            spaces = ASCII_SPACE * self._extra_space_count
            self._emit_whitespace(
                events, "whitespace", spaces,
                self._extra_space_start,
                self._extra_space_start + self._extra_space_count,
                self._extra_space_line, self._extra_space_column,
                self._extra_space_byte_start,
                self._extra_space_byte_start + self._extra_space_count,
            )
            self._extra_space_count = 0

        if self._pending_cr_count == 0:
            self._cr_start = pos
            self._cr_byte_start = byte_pos
            self._cr_line = line
            self._cr_column = column
        self._pending_cr_count += 1

    def _handle_space(self, pos, byte_pos, line, column, events):
        if self._phase == "lead":
            if not self._lead_text:
                self._lead_start = pos
                self._lead_byte_start = byte_pos
                self._lead_line = line
                self._lead_column = column
            self._lead_text += ASCII_SPACE
            return

        if self._word:
            self._emit_word(
                events, self._word, self._word_start, self._word_byte_start,
                self._word_line, self._word_column,
            )
            self._word = ""
            self._emit_whitespace(
                events, "space", ASCII_SPACE, pos, pos + 1,
                line, column, byte_pos, byte_pos + 1,
            )
            self._extra_space_count = 0
            self._phase = "gap"
            return

        if self._extra_space_count == 0:
            self._extra_space_start = pos
            self._extra_space_byte_start = byte_pos
            self._extra_space_line = line
            self._extra_space_column = column
        self._extra_space_count += 1

    def _flush_lead(self, events):
        text = self._lead_text
        if text:
            self._emit_whitespace(
                events, "whitespace", text,
                self._lead_start, self._lead_start + len(text),
                self._lead_line, self._lead_column,
                self._lead_byte_start,
                self._lead_byte_start + len(text.encode("utf-8")),
            )
        self._lead_text = ""
        self._phase = "core"

    def _flush_pending_cr(self, events):
        count = self._pending_cr_count
        self._emit_cr_break(
            events, count, self._cr_start, self._cr_byte_start,
            self._cr_line, self._cr_column,
        )
        self._pending_cr_count = 0
        self.line += count
        self.column = 0
        self._reset_line_state()

    def _emit_cr_break(self, events, count, start, byte_start, line, column):
        text = CARRIAGE_RETURN * count
        self._emit_whitespace(
            events, "line_break", text, start, start + count,
            line, column, byte_start, byte_start + count,
        )

    def _reset_line_state(self):
        self._phase = "lead"
        self._lead_text = ""
        self._word = ""
        self._extra_space_count = 0
        self._pending_cr_count = 0

    def _emit_word(self, events, word, start, byte_start, line, column):
        pieces = self.bpe.segment_tokens([word], self.dropout)
        cursor = 0
        byte_cursor = 0
        for index, piece in enumerate(pieces):
            if index:
                events.append(StreamToken(
                    kind="space", text=ASCII_SPACE,
                    start=start + cursor, end=start + cursor,
                    line=line, column=column + cursor,
                    byte_start=byte_start + byte_cursor,
                    byte_end=byte_start + byte_cursor,
                    synthetic=True,
                ))

            source = piece
            separator = self.bpe.separator
            if index < len(pieces) - 1 and separator and piece.endswith(separator):
                source = piece[:-len(separator)]

            source_length = len(source)
            source_byte_length = len(source.encode("utf-8"))
            events.append(StreamToken(
                kind="subword", text=piece, source=source,
                start=start + cursor, end=start + cursor + source_length,
                line=line, column=column + cursor,
                byte_start=byte_start + byte_cursor,
                byte_end=byte_start + byte_cursor + source_byte_length,
                word_index=self.word_index, piece_index=index,
            ))
            cursor += source_length
            byte_cursor += source_byte_length
        self.word_index += 1

    @staticmethod
    def _emit_whitespace(events, kind, text, start, end, line, column,
                          byte_start, byte_end, synthetic=False):
        events.append(StreamToken(
            kind=kind, text=text, start=start, end=end, line=line, column=column,
            byte_start=byte_start, byte_end=byte_end, source=text,
            synthetic=synthetic,
        ))


class _BatchTextEncoder(object):
    """Fast chunk scanner that retains only the trailing unfinished unit."""

    _UNIT_RE = re.compile(r"\r\n|\r|\n| +|[^\r\n ]+")

    def __init__(self, bpe, dropout=0.0):
        self.bpe = _coerce_bpe(bpe)
        self.dropout = dropout
        self._decoder = None
        self._format_cache = getattr(self.bpe, "_stream_format_cache", None)
        if self._format_cache is None:
            self._format_cache = {}
            try:
                self.bpe._stream_format_cache = self._format_cache
            except AttributeError:
                pass
        self.reset()

    def reset(self):
        self._buffer = ""
        self._line_has_word = False
        self._extra_spaces = 0
        self._finished = False
        self._decoder = None
        return self

    def feed(self, chunk):
        if isinstance(chunk, (bytes, bytearray)):
            if self._decoder is None:
                self._decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
            chunk = self._decoder.decode(bytes(chunk), final=False)

        self._buffer += chunk
        output = []
        if LINE_FEED in self._buffer:
            line_parts = self._buffer.split(LINE_FEED)
            first_line = line_parts[0]
            if self._extra_spaces:
                if first_line.startswith(CARRIAGE_RETURN):
                    output.append(ASCII_SPACE * self._extra_spaces)
                self._extra_spaces = 0

            first_buffer = first_line
            if self._line_has_word and first_buffer.startswith(ASCII_SPACE):
                leading_spaces = re.match(r" +", first_buffer).group(0)
                remainder = first_buffer[len(leading_spaces):]
                if remainder and not remainder.startswith(CARRIAGE_RETURN):
                    output.append(ASCII_SPACE)
                    first_buffer = remainder

            output.append(
                self.bpe.process_line(first_buffer + LINE_FEED, self.dropout)
            )
            for line_part in line_parts[1:-1]:
                output.append(
                    self.bpe.process_line(line_part + LINE_FEED, self.dropout)
                )

            self._buffer = line_parts[-1]
            self._line_has_word = False

        matches = list(self._UNIT_RE.finditer(self._buffer))
        retain_start = None

        for match in matches:
            text = match.group(0)
            at_end = match.end() == len(self._buffer)
            is_trailing_partial = (
                at_end
                and (text[0] == ASCII_SPACE or text[0] not in (CARRIAGE_RETURN, LINE_FEED)
                     or text == CARRIAGE_RETURN)
            )
            if is_trailing_partial:
                retain_start = match.start()
                break
            self._emit_unit(text, output)

        if retain_start is not None:
            self._buffer = self._buffer[retain_start:]
        else:
            self._buffer = ""
        return "".join(output)

    def finish(self):
        if self._finished:
            return ""
        self._finished = True
        output = []
        if self._decoder is not None:
            tail = self._decoder.decode(b"", final=True)
            if tail:
                output.append(self.feed(tail))

        for match in self._UNIT_RE.finditer(self._buffer):
            self._emit_unit(match.group(0), output)
        self._buffer = ""
        if self._extra_spaces:
            output.append(ASCII_SPACE * self._extra_spaces)
            self._extra_spaces = 0
        return "".join(output)

    def _emit_unit(self, text, output):
        if text in (CARRIAGE_RETURN + LINE_FEED, CARRIAGE_RETURN, LINE_FEED):
            if self._extra_spaces:
                output.append(ASCII_SPACE * self._extra_spaces)
                self._extra_spaces = 0
            output.append(text)
            self._line_has_word = False
            return

        if text[0] == ASCII_SPACE:
            if self._line_has_word:
                output.append(ASCII_SPACE)
                if len(text) > 1:
                    self._extra_spaces += len(text) - 1
            else:
                output.append(text)
            return

        if self._extra_spaces:
            self._extra_spaces = 0
        if self.dropout:
            encoded = self.bpe.segment_tokens([text], self.dropout)
            output.append(ASCII_SPACE.join(encoded))
            return
        formatted = self._format_cache.get(text)
        if formatted is None:
            encoded = self.bpe.segment_tokens([text], 0)
            formatted = ASCII_SPACE.join(encoded)
            self._format_cache[text] = formatted
        output.append(formatted)
        self._line_has_word = True


class StreamingBPE(object):
    """Output-oriented wrapper returning incremental encoded text chunks."""

    def __init__(self, bpe=None, codes=None, dropout=0.0, **kwargs):
        if bpe is None:
            if codes is None:
                raise TypeError("StreamingBPE requires a BPE instance or codes file")
            bpe = BPE(codes, **kwargs)
        else:
            bpe = _coerce_bpe(bpe)
        self.tokenizer = StreamingTokenizer(bpe, dropout=dropout)
        self.encoder = _BatchTextEncoder(bpe, dropout=dropout)
        self.bpe = bpe
        self.dropout = dropout

    def feed(self, chunk):
        return self.encoder.feed(chunk)

    def finish(self):
        return self.encoder.finish()

    def feed_tokens(self, chunk):
        if isinstance(chunk, (bytes, bytearray)):
            return self.tokenizer.feed_bytes(chunk)
        return self.tokenizer.feed(chunk)

    def finish_tokens(self):
        return self.tokenizer.finish()

    def update(self, chunk):
        return self.feed(chunk)

    def flush(self):
        return self.finish()

    def reset(self):
        self.tokenizer.reset()
        self.encoder.reset()
        return self


def tokenize_stream(bpe, chunks, dropout=0.0):
    """Consume str or UTF-8 bytes chunks and return a StreamResult."""

    tokenizer = StreamingTokenizer(bpe, dropout=dropout)
    tokens = []
    for chunk in chunks:
        if isinstance(chunk, (bytes, bytearray)):
            tokens.extend(tokenizer.feed_bytes(chunk))
        else:
            tokens.extend(tokenizer.feed(chunk))
    tokens.extend(tokenizer.finish())
    return StreamResult("".join(token.text for token in tokens), tokens)


def tokenize_text(bpe, text, dropout=0.0):
    return tokenize_stream(bpe, [text], dropout=dropout)


def stream_bpe(bpe, chunks, dropout=0.0) -> Iterator[str]:
    """Yield encoded output fragments for an iterable of input chunks."""

    encoder = StreamingBPE(bpe=bpe, dropout=dropout)
    for chunk in chunks:
        output = encoder.feed(chunk)
        if output:
            yield output
    tail = encoder.finish()
    if tail:
        yield tail


def encode_text(bpe, text, dropout=0.0):
    return tokenize_text(bpe, text, dropout=dropout).text


def stream_file(bpe, filename, chunk_size=65536, dropout=0.0, binary=False):
    """Stream a UTF-8 text file in bounded chunks and yield output text."""

    encoder = StreamingBPE(bpe=bpe, dropout=dropout)
    if binary:
        with open(filename, "rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                yield encoder.feed(chunk)
    else:
        with codecs.open(filename, "r", encoding="utf-8") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                yield encoder.feed(chunk)
    tail = encoder.finish()
    if tail:
        yield tail


StreamingBPETokenizer = StreamingTokenizer
StreamBPETokenizer = StreamingTokenizer
StreamEncoder = StreamingBPE
StreamSegmenter = StreamingTokenizer
stream_tokens = tokenize_stream
