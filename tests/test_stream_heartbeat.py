import json
import tracemalloc
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest

from ollama import AsyncClient, Client
from ollama._streaming import NDJSONRecordFramer, StreamRecordError, iter_ndjson_records

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
  return 'asyncio'


def ndjson(payload: dict[str, Any]) -> bytes:
  return json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'


class SyncChunkStream(httpx.SyncByteStream):
  def __init__(self, data: bytes, chunk_size: int) -> None:
    self.data = data
    self.chunk_size = chunk_size
    self.reads = 0
    self.closes = 0

  def __iter__(self) -> Iterator[bytes]:
    for start in range(0, len(self.data), self.chunk_size):
      self.reads += 1
      yield self.data[start : start + self.chunk_size]

  def close(self) -> None:
    self.closes += 1


class AsyncChunkStream(httpx.AsyncByteStream):
  def __init__(self, data: bytes, chunk_size: int) -> None:
    self.data = data
    self.chunk_size = chunk_size
    self.reads = 0
    self.closes = 0

  async def __aiter__(self) -> AsyncIterator[bytes]:
    for start in range(0, len(self.data), self.chunk_size):
      self.reads += 1
      yield self.data[start : start + self.chunk_size]

  async def aclose(self) -> None:
    self.closes += 1


def chat_frame(content: str | None = None, **message: Any) -> bytes:
  payload: dict[str, Any] = {'model': 'offline', 'done': False}
  payload['message'] = {'role': 'assistant', 'content': content, **message}
  return ndjson(payload)


def done_frame(content: str) -> bytes:
  return ndjson({'model': 'offline', 'done': True, 'message': {'role': 'assistant', 'content': content}})


def generate_frame(response: str = '', *, done: bool = False) -> bytes:
  return ndjson({'model': 'offline', 'done': done, 'response': response})


def project_events(events: list[Any]) -> list[tuple[Any, ...]]:
  projected: list[tuple[Any, ...]] = []
  for event in events:
    if event.message.content is not None:
      projected.append(('text', event.message.content))
    for tool_call in event.message.tool_calls or []:
      projected.append(
        (
          'tool',
          tool_call.function.name,
          dict(tool_call.function.arguments),
        )
      )
    if event.done is True:
      projected.append(('done', True))
  return projected


RICH_TEXT = '第一句\n\n段落结尾 😀'
TOOL_ARGUMENTS = {'city': '巴黎', 'note': '第一行\n第二行'}


def rich_stream() -> tuple[bytes, int, list[tuple[Any, ...]]]:
  control_prefix = b'\n' + b'\r\n' + b'  \t\r\n' + b': keepalive\n'
  first_text = chat_frame(RICH_TEXT)
  frames = [
    control_prefix,
    first_text,
    b'\r\n' * 12,
    chat_frame('工具前正文'),
    b': ping\n',
    chat_frame(
      tool_calls=[
        {
          'id': 'call-1',
          'function': {'index': 0, 'name': 'lookup', 'arguments': TOOL_ARGUMENTS},
        }
      ],
    ),
    b'\n' * 7,
    chat_frame('工具后正文'),
    done_frame('完成'),
  ]
  raw = b''.join(frames)
  first_text_end = len(control_prefix) + len(first_text)
  expected = [
    ('text', RICH_TEXT),
    ('text', '工具前正文'),
    ('tool', 'lookup', TOOL_ARGUMENTS),
    ('text', '工具后正文'),
    ('text', '完成'),
    ('done', True),
  ]
  return raw, first_text_end, expected


@pytest.mark.parametrize('chunk_size', [1, 2, 3, 5, 8, 13, 31, 64, 127, 153])
def test_sync_heartbeat_frames_are_equivalent_at_every_chunk_size(chunk_size: int) -> None:
  raw, first_text_end, expected = rich_stream()
  stream = SyncChunkStream(raw, chunk_size)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream, headers={'content-type': 'application/x-ndjson'}))
  client = Client('http://stream.test', transport=transport)

  events: list[Any] = []
  first_event_reads: int | None = None
  response = client.chat('dummy', messages=[{'role': 'user', 'content': 'hi'}], stream=True)
  try:
    for event in response:
      if not events:
        first_event_reads = stream.reads
      events.append(event)
  finally:
    client.close()

  assert project_events(events) == expected
  expected_first_reads = (first_text_end + chunk_size - 1) // chunk_size
  assert first_event_reads == expected_first_reads
  assert stream.closes == 1


def test_early_consumer_close_closes_transport_once() -> None:
  raw, _, _ = rich_stream()
  stream = SyncChunkStream(raw, 17)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream, headers={'content-type': 'application/x-ndjson'}))
  client = Client('http://stream.test', transport=transport)
  response = client.chat('dummy', messages=[{'role': 'user', 'content': 'hi'}], stream=True)

  first_event = next(response)
  assert first_event.message.content == RICH_TEXT
  response.close()

  assert stream.closes == 1
  client.close()


async def test_async_heartbeat_stream_preserves_order_and_closes_once() -> None:
  raw, _, expected = rich_stream()
  stream = AsyncChunkStream(raw, 7)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream, headers={'content-type': 'application/x-ndjson'}))
  client = AsyncClient('http://stream.test', transport=transport)

  events: list[Any] = []
  try:
    response = await client.chat('dummy', messages=[{'role': 'user', 'content': 'hi'}], stream=True)
    async for event in response:
      events.append(event)
  finally:
    await client.close()

  assert project_events(events) == expected
  assert stream.closes == 1


def test_framer_distinguishes_physical_blank_lines_from_embedded_text_newlines() -> None:
  record_line = ndjson({'content': 'a\n\nb'})
  whole = list(iter_ndjson_records(iter([record_line])))

  framer = NDJSONRecordFramer()
  split: list[Any] = []
  for byte in record_line:
    split.extend(framer.feed(bytes([byte])))
  split.extend(framer.finish())

  assert [record.text for record in split] == [record.text for record in whole]
  assert split[0].is_keepalive is False
  assert json.loads(split[0].text)['content'] == 'a\n\nb'

  blank_records = list(iter_ndjson_records(iter([b'\n\r\n  \t\r\n'])))
  assert [record.line_number for record in blank_records] == [1, 2, 3]
  assert all(record.is_keepalive for record in blank_records)

  final_record = list(iter_ndjson_records(iter([b'{"ok":true}'])))
  assert len(final_record) == 1
  assert final_record[0].text == '{"ok":true}'
  assert final_record[0].line_number == 1
  assert final_record[0].byte_offset == 0


@pytest.mark.parametrize('chunk_size', [1, 4, 153])
def test_bad_record_reports_location_and_keeps_previous_results(chunk_size: int) -> None:
  first_frame = chat_frame('已经交付的有效结果')
  controls = b'\n\r\n'
  bad_frame = b'{"model":"offline","message":{'
  final_frame = done_frame('不应到达')
  raw = first_frame + controls + bad_frame + final_frame
  bad_offset = len(first_frame) + len(controls)
  stream = SyncChunkStream(raw, chunk_size)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream))
  client = Client('http://stream.test', transport=transport)

  response = client.chat('dummy', messages=[], stream=True)
  first_event = next(response)
  assert first_event.message.content == '已经交付的有效结果'

  with pytest.raises(StreamRecordError, match=f'line 4.*byte offset {bad_offset}') as exc_info:
    list(response)

  error = exc_info.value
  assert error.line_number == 4
  assert error.record_number == 2
  assert error.byte_offset == bad_offset
  assert isinstance(error.__cause__, json.JSONDecodeError)
  assert stream.closes == 1
  client.close()


async def test_async_bad_record_reports_location() -> None:
  first_frame = chat_frame('异步已交付')
  raw = first_frame + b'\n' + b'{broken' + done_frame('尾部')
  bad_offset = len(first_frame) + 1
  stream = AsyncChunkStream(raw, 5)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream))
  client = AsyncClient('http://stream.test', transport=transport)

  response = await client.chat('dummy', messages=[], stream=True)
  first_event = await response.__anext__()
  assert first_event.message.content == '异步已交付'

  with pytest.raises(StreamRecordError, match=f'line 3.*byte offset {bad_offset}'):
    async for _ in response:
      pass

  assert stream.closes == 1
  await client.close()


def test_70k_heartbeat_stream_meets_memory_budget_and_first_read_latency() -> None:
  first_frame = generate_frame('可见')
  tail_frame = generate_frame('尾巴', done=True)
  raw = b''.join([b'\r\n', first_frame, b'\r\n' * 35_000, tail_frame])
  assert len(raw) == 70_107

  stream = SyncChunkStream(raw, 153)
  transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream, headers={'content-type': 'application/x-ndjson'}))
  client = Client('http://stream.test', transport=transport)
  events: list[Any] = []
  first_event_reads: int | None = None

  tracemalloc.start()
  try:
    response = client.generate('dummy', stream=True)
    for event in response:
      if not events:
        first_event_reads = stream.reads
      events.append(event)
    _, peak_bytes = tracemalloc.get_traced_memory()
  finally:
    tracemalloc.stop()
    client.close()

  assert [event.response for event in events] == ['可见', '尾巴']
  assert [event.done for event in events] == [False, True]
  assert first_event_reads == 1
  assert stream.reads == 459
  assert stream.closes == 1
  assert peak_bytes < 512 * 1024
