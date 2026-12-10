import json
import sys

import httpx
import pytest

from ollama import AsyncClient, Client
from ollama.progress import (
  LayerProgressTracker,
  ProgressNotReadyError,
  ProgressParseError,
  ProgressStreamReplayer,
  iter_progress_chunk_snapshots,
  replay_progress_chunks,
  replay_progress_chunks_async,
  replay_progress_events,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
  return 'asyncio'


DIGEST_A = 'sha256:' + 'a' * 64
DIGEST_B = 'sha256:' + 'b' * 64
DIGEST_C = 'sha256:' + 'c' * 64
DIGEST_D = 'sha256:' + 'd' * 64


def digest_id(index: int) -> str:
  return f'sha256:{index:064x}'


def layer_event(digest: str, completed: int, total: int = 5, status: str = 'downloading', **extra):
  return {
    'status': status,
    'digest': digest,
    'completed': completed,
    'total': total,
    **extra,
  }


def success_event():
  return {'status': 'success'}


def encode_records(records) -> bytes:
  return b''.join(json.dumps(record, separators=(',', ':')).encode('utf-8') + b'\n' for record in records)


def chunk_bytes(raw: bytes, width: int) -> list[bytes]:
  return [raw[index : index + width] for index in range(0, len(raw), width)]


def basic_records():
  return [
    layer_event(DIGEST_A, 1),
    layer_event(DIGEST_B, 1),
    layer_event(DIGEST_A, 5),
    layer_event(DIGEST_B, 5),
    layer_event(DIGEST_A, 5),
    layer_event(DIGEST_B, 5),
    layer_event(DIGEST_A, 1),
    success_event(),
  ]


def test_duplicate_confirmations_and_late_lower_values_do_not_add_progress():
  snapshot = replay_progress_events(
    basic_records(),
    model='demo-model',
    declared_layers=[DIGEST_A, DIGEST_B],
  )

  assert snapshot.record_count == 8
  assert snapshot.ready is True
  assert snapshot.consistent is True
  assert snapshot.completed == 10
  assert snapshot.total == 10
  assert snapshot.available_layers == (DIGEST_A, DIGEST_B)
  assert snapshot.failed_layers == ()
  assert snapshot.missing_layers == ()

  layer_a = snapshot.layers[DIGEST_A]
  layer_b = snapshot.layers[DIGEST_B]
  assert layer_a.completed == 5
  assert layer_b.completed == 5
  assert layer_a.available is True
  assert layer_b.available is True
  assert layer_a.duplicate_count == 1
  assert layer_b.duplicate_count == 1
  assert layer_a.regression_count == 1
  assert layer_b.regression_count == 0

  assert snapshot.version is not None
  assert snapshot.version.model == 'demo-model'
  assert snapshot.version.layers == (DIGEST_A, DIGEST_B)
  assert snapshot.version.version_id.startswith('sha256:')


@pytest.mark.parametrize('width', [1, 2, 3, 7, 16, 47, 128])
def test_all_chunk_cuts_produce_same_reconciled_snapshot(width):
  records = [
    layer_event(DIGEST_A, 1),
    layer_event(DIGEST_B, 2),
    layer_event(DIGEST_C, 3),
    layer_event(DIGEST_A, 3),
    layer_event(DIGEST_B, 5),
    layer_event(DIGEST_C, 5),
    layer_event(DIGEST_A, 5),
    layer_event(DIGEST_C, 5),
    b'\r\n',
    success_event(),
  ]
  raw = encode_records([record for record in records if isinstance(record, dict)])
  raw += b'\r\n'

  declared = [DIGEST_A, DIGEST_B, DIGEST_C]
  reference = replay_progress_chunks([raw], declared_layers=declared)
  chunked = replay_progress_chunks(chunk_bytes(raw, width), declared_layers=declared)
  assert chunked == reference

  text = raw.decode('utf-8')
  text_chunks = [text[index : index + width] for index in range(0, len(text), width)]
  text_chunked = replay_progress_chunks(text_chunks, declared_layers=declared)
  assert text_chunked == reference


def test_specific_cuts_inside_digest_and_status_fields_are_equivalent():
  records = basic_records()
  raw = encode_records(records)
  declared = [DIGEST_A, DIGEST_B]
  reference = replay_progress_chunks([raw], declared_layers=declared)

  digest_cut = raw.find(DIGEST_A.encode('utf-8')) + 21
  status_cut = raw.find(b'"status":"downloading"') + 12
  cuts = sorted({digest_cut, status_cut, len(raw) // 2})
  chunks = []
  previous = 0
  for cut in cuts:
    chunks.append(raw[previous:cut])
    previous = cut
  chunks.append(raw[previous:])

  snapshot = replay_progress_chunks(chunks, declared_layers=declared)
  assert snapshot == reference
  assert snapshot.completed == 10


def test_early_completed_layer_is_visible_before_final_network_read():
  records = [
    layer_event(DIGEST_A, 1),
    layer_event(DIGEST_B, 1),
    layer_event(DIGEST_A, 5),
    layer_event(DIGEST_B, 5),
    success_event(),
  ]
  raw = encode_records(records)
  replayer = ProgressStreamReplayer(declared_layers=[DIGEST_A, DIGEST_B])

  saw_a_before_model_end = False
  first_a_snapshot = None
  for chunk in chunk_bytes(raw, 11):
    snapshot = replayer.feed_chunk(chunk)
    layer_a = snapshot.layers.get(DIGEST_A)
    if first_a_snapshot is None and layer_a is not None and layer_a.available and not snapshot.model_finished:
      first_a_snapshot = snapshot
      saw_a_before_model_end = True
      layer_b = snapshot.layers.get(DIGEST_B)
      assert layer_b is None or layer_b.available is False

  assert saw_a_before_model_end is True
  final = replayer.finish()
  assert final.ready is True
  assert final.version is not None

  streamed_snapshots = list(iter_progress_chunk_snapshots(chunk_bytes(raw, 13), declared_layers=[DIGEST_A, DIGEST_B]))
  early = next(snapshot for snapshot in streamed_snapshots if snapshot.layers[DIGEST_A].available)
  assert early.model_finished is False
  assert streamed_snapshots[-1].ready is True


def test_layer_failure_can_be_traced_to_source_location_and_blocks_version():
  failed_digest = DIGEST_D
  records = [
    layer_event(DIGEST_A, 5),
    layer_event(failed_digest, 1),
    {
      'status': 'error',
      'digest': failed_digest,
      'completed': 1,
      'total': 5,
      'error': 'checksum mismatch',
    },
  ]

  raw = b''
  failure_offset = None
  failure_index = None
  for index, record in enumerate(records):
    line = json.dumps(record, separators=(',', ':')).encode('utf-8') + b'\n'
    if record.get('status') == 'error':
      failure_offset = len(raw)
      failure_index = index
    raw += line

  replayer = ProgressStreamReplayer(declared_layers=[DIGEST_A, failed_digest])
  for chunk in chunk_bytes(raw, 1):
    replayer.feed_chunk(chunk)
  snapshot = replayer.finish()

  assert snapshot.failed_layers == (failed_digest,)
  assert snapshot.version is None
  failure = snapshot.layers[failed_digest].failure
  assert failure is not None
  assert failure.message == 'checksum mismatch'
  assert failure.source.record_index == failure_index
  assert failure.source.line_number == failure_index + 1
  assert failure.source.byte_offset == failure_offset

  with pytest.raises(ProgressNotReadyError) as exc_info:
    replayer.tracker.require_version()
  assert exc_info.value.snapshot.failed_layers == (failed_digest,)
  assert 'failed layers' in str(exc_info.value)


def test_malformed_frame_reports_offset_and_preserves_previous_layer_state():
  valid_raw = encode_records([layer_event(DIGEST_A, 5)])
  bad_line = b'{"status": "broken"\n'
  bad_offset = len(valid_raw)
  replayer = ProgressStreamReplayer(declared_layers=[DIGEST_A])

  with pytest.raises(ProgressParseError) as exc_info:
    replayer.feed_chunk(valid_raw + bad_line)

  assert exc_info.value.location is not None
  assert exc_info.value.location.byte_offset == bad_offset
  assert exc_info.value.location.line_number == 2
  assert replayer.tracker.snapshot().layers[DIGEST_A].available is True


def test_ready_requires_model_end_and_all_declared_layers():
  tracker = LayerProgressTracker(declared_layers=[DIGEST_A, DIGEST_B, DIGEST_C])
  tracker.apply(layer_event(DIGEST_A, 5))
  tracker.apply(layer_event(DIGEST_B, 5))
  snapshot = tracker.snapshot()
  assert snapshot.ready is False
  assert snapshot.missing_layers == (DIGEST_C,)
  with pytest.raises(ProgressNotReadyError, match='missing declared layers'):
    tracker.require_version()

  tracker.apply(success_event())
  assert tracker.snapshot().ready is False
  with pytest.raises(ProgressNotReadyError, match='missing declared layers'):
    tracker.require_version()

  tracker = LayerProgressTracker(declared_layers=[DIGEST_A, DIGEST_B])
  tracker.apply(layer_event(DIGEST_A, 5))
  tracker.apply(success_event())
  assert tracker.snapshot().ready is False
  tracker.apply(layer_event(DIGEST_B, 5))
  snapshot = tracker.snapshot()
  assert snapshot.ready is True
  assert snapshot.version is not None
  assert snapshot.version.layers == (DIGEST_A, DIGEST_B)


def test_2000_records_replay_without_state_growth_with_old_messages():
  layer_ids = [digest_id(index) for index in range(8)]
  records = []

  for _ in range(62):
    for completed in [1, 3, 5, 5]:
      for digest in layer_ids:
        records.append(layer_event(digest, completed))

  for index in range(15):
    records.append(layer_event(layer_ids[index % len(layer_ids)], 5))
  records.append(success_event())
  assert len(records) == 2000

  raw = encode_records(records)
  replayer = ProgressStreamReplayer(declared_layers=layer_ids)
  for chunk in chunk_bytes(raw, 47):
    replayer.feed_chunk(chunk)
  snapshot = replayer.finish()

  assert snapshot.record_count == 2000
  assert snapshot.ready is True
  assert snapshot.completed == 40
  assert len(snapshot.layers) == 8
  assert all(layer.available for layer in snapshot.layers.values())

  tracker = LayerProgressTracker(declared_layers=layer_ids)
  for record in records:
    tracker.apply(record)
  layer_dict_size_after_2000 = sys.getsizeof(tracker._layers)

  for _ in range(9):
    for record in records:
      tracker.apply(record)

  assert len(tracker._layers) == 8
  assert sys.getsizeof(tracker._layers) == layer_dict_size_after_2000
  assert not any('history' in name or name == 'records' for name in vars(tracker))


def test_client_pull_events_feed_tracker_with_sync_client():
  raw = encode_records(basic_records())
  declared = [DIGEST_A, DIGEST_B]

  def handler(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=raw, headers={'content-type': 'application/x-ndjson'})

  client = Client('http://offline.invalid', transport=httpx.MockTransport(handler))
  try:
    events = list(client.pull('demo-model', stream=True))
    snapshot = replay_progress_events(events, model='demo-model', declared_layers=declared)
  finally:
    client.close()

  assert [event.status for event in events] == [
    'downloading',
    'downloading',
    'downloading',
    'downloading',
    'downloading',
    'downloading',
    'downloading',
    'success',
  ]
  assert snapshot.ready is True
  assert snapshot.completed == 10
  assert snapshot.version is not None


async def test_async_client_pull_events_and_async_chunks_match():
  records = basic_records()
  raw = encode_records(records)
  declared = [DIGEST_A, DIGEST_B]

  def handler(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=raw, headers={'content-type': 'application/x-ndjson'})

  client = AsyncClient('http://offline.invalid', transport=httpx.MockTransport(handler))
  try:
    stream = await client.pull('demo-model', stream=True)
    events = [event async for event in stream]
  finally:
    await client.close()

  client_snapshot = replay_progress_events(events, model='demo-model', declared_layers=declared)

  async def chunks():
    for chunk in chunk_bytes(raw, 31):
      yield chunk

  chunk_snapshot = await replay_progress_chunks_async(chunks(), declared_layers=declared)
  assert client_snapshot.ready is True
  assert chunk_snapshot.ready is True
  assert chunk_snapshot.completed == client_snapshot.completed == 10
  assert chunk_snapshot.version is not None
