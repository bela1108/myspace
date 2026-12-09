import asyncio
import json
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ollama import AsyncClient, Client
from ollama._tool_calls import ToolCallAssemblyError, ToolCallStreamMerger


class SyncChunkStream(httpx.SyncByteStream):
  def __init__(self, raw: bytes, chunk_size: int) -> None:
    self.raw = raw
    self.chunk_size = chunk_size
    self.bytes_yielded = 0

  def __iter__(self):
    for start in range(0, len(self.raw), self.chunk_size):
      chunk = self.raw[start : start + self.chunk_size]
      self.bytes_yielded += len(chunk)
      yield chunk


class AsyncChunkStream(httpx.AsyncByteStream):
  def __init__(self, raw: bytes, chunk_size: int) -> None:
    self.raw = raw
    self.chunk_size = chunk_size

  async def __aiter__(self):
    for start in range(0, len(self.raw), self.chunk_size):
      yield self.raw[start : start + self.chunk_size]


def text_frame(content: str = '', **message_extra: Any) -> Dict[str, Any]:
  message: Dict[str, Any] = {'role': 'assistant', 'content': content}
  message.update(message_extra)
  return {'model': 'offline-relay', 'done': False, 'message': message}


def tool_frame(call_id: str, call_index: int, name: str, fragment: str) -> Dict[str, Any]:
  return text_frame(
    tool_calls=[
      {'id': call_id, 'function': {'index': call_index, 'name': name, 'arguments': fragment}},
    ],
  )


def done_frame() -> Dict[str, Any]:
  return {'model': 'offline-relay', 'done': True, 'done_reason': 'stop', 'message': {'role': 'assistant'}}


def encode_frames(frames: List[Dict[str, Any]]) -> bytes:
  return b''.join(json.dumps(frame, ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n' for frame in frames)


def project_response(response: Any) -> Dict[str, Any]:
  return {
    'content': response.message.content,
    'thinking': response.message.thinking,
    'done': response.done,
    'tool_calls': [{'name': call.function.name, 'arguments': dict(call.function.arguments)} for call in response.message.tool_calls or []],
  }


def mock_transport(stream: httpx.ByteStream) -> httpx.MockTransport:
  return httpx.MockTransport(
    lambda request: httpx.Response(200, stream=stream, headers={'content-type': 'application/x-ndjson'}),
  )


def drain_sync(
  raw: bytes,
  chunk_size: int,
) -> Tuple[List[Dict[str, Any]], Optional[BaseException], SyncChunkStream]:
  stream = SyncChunkStream(raw, chunk_size)
  client = Client('http://offline.test', transport=mock_transport(stream))
  events: List[Dict[str, Any]] = []
  error: Optional[BaseException] = None
  try:
    response_stream = client.chat('offline', stream=True)
    for response in response_stream:
      events.append(project_response(response))
  except Exception as exc:
    error = exc
  finally:
    client.close()
  return events, error, stream


async def drain_async(
  raw: bytes,
  chunk_size: int,
) -> Tuple[List[Dict[str, Any]], Optional[BaseException]]:
  stream = AsyncChunkStream(raw, chunk_size)
  client = AsyncClient('http://offline.test', transport=mock_transport(stream))
  events: List[Dict[str, Any]] = []
  error: Optional[BaseException] = None
  try:
    response_stream = await client.chat('offline', stream=True)
    async for response in response_stream:
      events.append(project_response(response))
  except Exception as exc:
    error = exc
  finally:
    await client.close()
  return events, error


def split_into_fragments(text: str, fragment_count: int = 64) -> List[str]:
  fragment_size = (len(text) + fragment_count - 1) // fragment_count
  return [text[start : start + fragment_size] for start in range(0, len(text), fragment_size)]


def build_large_interleaved_fixture() -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
  arguments_a = {'call': 'A', 'tool': 'same_name', 'padding': 'a' * 60_000, 'index': 0}
  arguments_b = {'call': 'B', 'tool': 'same_name', 'padding': 'b' * 60_000, 'index': 1}
  encoded_a = json.dumps(arguments_a, ensure_ascii=False, separators=(',', ':'))
  encoded_b = json.dumps(arguments_b, ensure_ascii=False, separators=(',', ':'))
  fragments_a = split_into_fragments(encoded_a)
  fragments_b = split_into_fragments(encoded_b)

  frames = [text_frame('好')]
  for fragment_a, fragment_b in zip(fragments_a, fragments_b, strict=True):
    frames.append(tool_frame('call-A', 0, 'same_name', fragment_a))
    frames.append(tool_frame('call-B', 1, 'same_name', fragment_b))
  frames.extend(text_frame(f'普通文本-{index:04d}') for index in range(2_000))
  frames.append(done_frame())
  return frames, arguments_a, arguments_b


def test_interleaved_64k_arguments_have_identical_byte_and_chunk_events() -> None:
  frames, arguments_a, arguments_b = build_large_interleaved_fixture()
  encoded_a = json.dumps(arguments_a, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
  encoded_b = json.dumps(arguments_b, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
  assert len(encoded_a) <= 64 * 1024
  assert len(encoded_b) <= 64 * 1024

  raw = encode_frames(frames)
  byte_events, byte_error, _ = drain_sync(raw, 1)
  chunk_events, chunk_error, chunk_stream = drain_sync(raw, 83)

  assert byte_error is None
  assert chunk_error is None
  assert byte_events == chunk_events
  assert chunk_stream.bytes_yielded == len(raw)

  tool_events = [event for event in chunk_events if event['tool_calls']]
  assert len(tool_events) == 2
  assert [event['tool_calls'][0]['arguments']['call'] for event in tool_events] == ['A', 'B']
  assert tool_events[0]['tool_calls'][0]['arguments'] == arguments_a
  assert tool_events[1]['tool_calls'][0]['arguments'] == arguments_b
  assert all(event['tool_calls'][0]['name'] == 'same_name' for event in tool_events)

  tail_texts = [event['content'] for event in chunk_events if isinstance(event['content'], str) and event['content'].startswith('普通文本-')]
  assert len(tail_texts) == 2_000
  assert tail_texts[0] == '普通文本-0000'
  assert tail_texts[-1] == '普通文本-1999'
  assert chunk_events[0]['content'] == '好'
  assert chunk_events[-1]['done'] is True


def test_async_client_preserves_interleaved_call_order() -> None:
  frames = [
    text_frame('好'),
    tool_frame('call-a', 0, 'check', '{"name":"甲'),
    tool_frame('call-b', 1, 'check', '{"name":'),
    tool_frame('call-a', 0, 'check', '","q":3}'),
    tool_frame('call-b', 1, 'check', '"乙"}'),
    *[text_frame('尾部文本') for _ in range(10)],
    done_frame(),
  ]
  events, error = asyncio.run(drain_async(encode_frames(frames), 83))

  assert error is None
  tool_arguments = [call['arguments'] for event in events for call in event['tool_calls']]
  assert tool_arguments == [{'name': '甲', 'q': 3}, {'name': '乙'}]
  assert sum(event['content'] == '尾部文本' for event in events) == 10
  assert events[0]['content'] == '好'
  assert events[-1]['done'] is True


def test_broken_call_is_identified_and_complete_call_and_tail_continue() -> None:
  frames = [
    text_frame('好'),
    tool_frame('good-call', 0, 'check', '{"city":"'),
    tool_frame('bad-call', 1, 'check', '{"city":'),
    tool_frame('good-call', 0, 'check', '巴黎"}'),
    tool_frame('bad-call', 1, 'check', '"x":}'),
    *[text_frame(f'后续普通文本-{index:04d}') for index in range(2_000)],
    done_frame(),
  ]
  events, error, _ = drain_sync(encode_frames(frames), 83)

  assert isinstance(error, ToolCallAssemblyError)
  assert error.issues[0].call_id == 'bad-call'
  error_text = str(error)
  assert 'bad-call' in error_text
  assert 'index=1' in error_text
  assert "function='check'" in error_text

  tool_events = [event for event in events if event['tool_calls']]
  assert len(tool_events) == 1
  assert tool_events[0]['tool_calls'][0]['arguments'] == {'city': '巴黎'}

  tail_texts = [event['content'] for event in events if isinstance(event['content'], str) and event['content'].startswith('后续普通文本-')]
  assert len(tail_texts) == 2_000
  assert tail_texts[0] == '后续普通文本-0000'
  assert tail_texts[-1] == '后续普通文本-1999'
  assert events[0]['content'] == '好'
  assert events[-1]['done'] is True


def test_merger_routes_fragments_by_identity_and_reports_missing_finish() -> None:
  merger = ToolCallStreamMerger()
  assert (
    merger.accept_tool_call(
      {'id': 'same-call', 'function': {'name': 'check', 'arguments': '{"value":'}},
    )
    == []
  )
  assembled = merger.accept_tool_call(
    {'id': 'same-call', 'function': {'name': 'check', 'arguments': '1}'}},
  )
  assert len(assembled) == 1
  assert assembled[0].arguments == {'value': 1}
  assert merger.finish() == ()

  incomplete = ToolCallStreamMerger()
  incomplete.accept_tool_call(
    {'id': 'missing-call', 'function': {'index': 7, 'name': 'check', 'arguments': '{'}},
  )
  issues = incomplete.finish()
  assert len(issues) == 1
  described = issues[0].describe()
  assert 'missing-call' in described
  assert 'index=7' in described
  assert "function='check'" in described
