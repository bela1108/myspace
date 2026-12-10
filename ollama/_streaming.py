from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any

from ollama._types import ResponseError

__all__ = [
  'NDJSONRecord',
  'NDJSONRecordFramer',
  'StreamRecordError',
  'aiter_ndjson_records',
  'is_keepalive_line',
  'iter_ndjson_records',
  'parse_ndjson_record',
]


@dataclass(frozen=True)
class NDJSONRecord:
  text: str
  line_number: int
  record_number: int
  byte_offset: int
  byte_length: int

  @property
  def is_keepalive(self) -> bool:
    return is_keepalive_line(self.text)


class StreamRecordError(ResponseError):
  """A stream record cannot be decoded or does not match the NDJSON contract."""

  def __init__(
    self,
    message: str,
    *,
    record: NDJSONRecord | None = None,
    line_number: int | None = None,
    record_number: int | None = None,
    byte_offset: int | None = None,
  ) -> None:
    super().__init__(message)
    self.record = record
    self.line_number = record.line_number if record is not None else line_number
    self.record_number = record.record_number if record is not None else record_number
    self.byte_offset = record.byte_offset if record is not None else byte_offset


def is_keepalive_line(line: str) -> bool:
  """Return whether a physical line is an empty control frame or SSE comment."""
  stripped = line.strip()
  return not stripped or stripped.startswith(':')


class NDJSONRecordFramer:
  """Incrementally split UTF-8 NDJSON bytes on LF/CRLF boundaries.

  The framer keeps only the incomplete line. Multibyte characters and record
  boundaries may therefore be split across arbitrary transport chunks without
  buffering the complete stream.
  """

  def __init__(self) -> None:
    self._buffer = bytearray()
    self._offset = 0
    self._line_number = 0
    self._record_number = 0
    self._finished = False

  def feed(self, chunk: bytes) -> Iterator[NDJSONRecord]:
    if self._finished:
      raise RuntimeError('NDJSON record framer has already been finished')
    if chunk:
      self._buffer.extend(chunk)

    while True:
      newline_index = self._buffer.find(b'\n')
      if newline_index == -1:
        break

      line_bytes = bytes(self._buffer[:newline_index])
      byte_offset = self._offset
      byte_length = newline_index + 1
      if line_bytes.endswith(b'\r'):
        line_bytes = line_bytes[:-1]

      self._line_number += 1
      self._offset += byte_length
      del self._buffer[: newline_index + 1]

      text = line_bytes.decode('utf-8-sig')
      record_number = 0
      if not is_keepalive_line(text):
        self._record_number += 1
        record_number = self._record_number

      yield NDJSONRecord(
        text=text,
        line_number=self._line_number,
        record_number=record_number,
        byte_offset=byte_offset,
        byte_length=byte_length,
      )

  def finish(self) -> Iterator[NDJSONRecord]:
    if self._finished:
      return
    self._finished = True

    if not self._buffer:
      return

    line_bytes = bytes(self._buffer)
    byte_offset = self._offset
    byte_length = len(line_bytes)
    if line_bytes.endswith(b'\r'):
      line_bytes = line_bytes[:-1]

    self._line_number += 1
    self._offset += byte_length
    self._buffer.clear()

    text = line_bytes.decode('utf-8-sig')
    record_number = 0
    if not is_keepalive_line(text):
      self._record_number += 1
      record_number = self._record_number

    yield NDJSONRecord(
      text=text,
      line_number=self._line_number,
      record_number=record_number,
      byte_offset=byte_offset,
      byte_length=byte_length,
    )


def iter_ndjson_records(chunks: Iterator[bytes]) -> Iterator[NDJSONRecord]:
  framer = NDJSONRecordFramer()
  for chunk in chunks:
    yield from framer.feed(chunk)
  yield from framer.finish()


async def aiter_ndjson_records(chunks: AsyncIterator[bytes]) -> AsyncIterator[NDJSONRecord]:
  framer = NDJSONRecordFramer()
  async for chunk in chunks:
    for record in framer.feed(chunk):
      yield record
  for record in framer.finish():
    yield record


def parse_ndjson_record(record: NDJSONRecord) -> dict[str, Any]:
  location = f'line {record.line_number} (record {record.record_number}, byte offset {record.byte_offset})'
  try:
    payload = json.loads(record.text)
  except json.JSONDecodeError as exc:
    raise StreamRecordError(
      f'Invalid NDJSON record at {location}: {exc.msg}',
      record=record,
    ) from exc

  if not isinstance(payload, dict):
    raise StreamRecordError(
      f'Invalid NDJSON record at {location}: expected a JSON object, got {type(payload).__name__}',
      record=record,
    )

  return payload
