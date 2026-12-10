from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Optional, Union

__all__ = [
  'LayerFailure',
  'LayerProgress',
  'LayerProgressTracker',
  'NDJSONChunkDecoder',
  'NDJSONFrame',
  'ProgressNotReadyError',
  'ProgressParseError',
  'ProgressReplayer',
  'ProgressSnapshot',
  'ProgressStreamError',
  'ProgressStreamReplayer',
  'SourceLocation',
  'SwitchableVersion',
  'event_to_mapping',
  'iter_progress_chunk_snapshots',
  'iter_progress_chunk_snapshots_async',
  'iter_progress_snapshots',
  'replay_progress_chunks',
  'replay_progress_chunks_async',
  'replay_progress_events',
]

Chunk = Union[str, bytes, bytearray]
Event = Union[Mapping[str, Any], Any]

MODEL_FINISHED_STATUSES = {
  'success',
  'succeeded',
  'completed',
  'complete',
  'done',
  'ready',
}

LAYER_AVAILABLE_STATUSES = {
  'success',
  'succeeded',
  'completed',
  'complete',
  'available',
  'ready',
  'installed',
  'written',
}

FAILURE_STATUSES = {
  'error',
  'errored',
  'failed',
  'failure',
}


class ProgressStreamError(Exception):
  """Base class for progress replay failures."""


class ProgressParseError(ProgressStreamError):
  """A complete NDJSON frame is not a valid JSON object."""

  def __init__(self, message: str, *, location: Optional['SourceLocation'] = None) -> None:
    super().__init__(message)
    self.location = location


class ProgressNotReadyError(ProgressStreamError):
  """The model-level end and layer states do not yet agree."""

  def __init__(self, message: str, *, snapshot: 'ProgressSnapshot') -> None:
    super().__init__(message)
    self.snapshot = snapshot


@dataclass(frozen=True)
class SourceLocation:
  """Zero-based logical record position and optional physical byte range."""

  record_index: int
  line_number: Optional[int] = None
  byte_offset: Optional[int] = None
  byte_length: Optional[int] = None


@dataclass(frozen=True)
class NDJSONFrame:
  """One physical NDJSON line after transport chunk reassembly."""

  text: str
  line_number: int
  record_index: int
  byte_offset: int
  byte_length: int
  blank: bool = False


@dataclass(frozen=True)
class LayerFailure:
  """The source record that caused one weight layer to fail."""

  layer_id: str
  message: str
  status: Optional[str]
  source: SourceLocation


@dataclass(frozen=True)
class LayerProgress:
  """Reconciled state for one content-addressed model layer."""

  digest: str
  status: Optional[str] = None
  completed: int = 0
  total: Optional[int] = None
  available: bool = False
  failed: bool = False
  failure: Optional[LayerFailure] = None
  record_count: int = 0
  last_record_index: int = -1
  completion_record_index: Optional[int] = None
  source: Optional[SourceLocation] = None
  completion_source: Optional[SourceLocation] = None
  duplicate_count: int = 0
  regression_count: int = 0
  last_regression_source: Optional[SourceLocation] = None


@dataclass(frozen=True)
class SwitchableVersion:
  """A version that passed model-level and layer-level reconciliation."""

  model: Optional[str]
  version_id: str
  layers: tuple[str, ...]
  source: Optional[SourceLocation] = None

  @property
  def digest(self) -> str:
    return self.version_id


@dataclass(frozen=True)
class ProgressSnapshot:
  """Immutable view of the bounded reconciliation state."""

  model: Optional[str]
  model_status: Optional[str]
  model_finished: bool
  record_count: int
  declared_layers: tuple[str, ...]
  layers: Mapping[str, LayerProgress]
  completed: int
  total: Optional[int]
  available_layers: tuple[str, ...]
  failed_layers: tuple[str, ...]
  missing_layers: tuple[str, ...]
  unexpected_layers: tuple[str, ...]
  ready: bool
  consistent: bool
  version: Optional[SwitchableVersion]
  model_error: Optional[str]


@dataclass
class _LayerState:
  digest: str
  status: Optional[str] = None
  completed: int = 0
  total: Optional[int] = None
  available: bool = False
  failed: bool = False
  failure: Optional[LayerFailure] = None
  record_count: int = 0
  last_record_index: int = -1
  completion_record_index: Optional[int] = None
  source: Optional[SourceLocation] = None
  completion_source: Optional[SourceLocation] = None
  signature: tuple[Any, ...] = ()
  duplicate_count: int = 0
  regression_count: int = 0
  last_regression_source: Optional[SourceLocation] = None


def _identifier(value: Any) -> Optional[str]:
  if value is None:
    return None
  if isinstance(value, str):
    value = value.strip()
    return value or None
  return str(value)


def _status_key(status: Any) -> str:
  return status.strip().lower() if isinstance(status, str) else ''


def _nonnegative_int(value: Any) -> Optional[int]:
  if isinstance(value, bool):
    return None
  if isinstance(value, int):
    return value if value >= 0 else None
  if isinstance(value, float) and value.is_integer():
    return int(value)
  if isinstance(value, str):
    with contextlib.suppress(ValueError, TypeError):
      parsed = int(value.strip())
      return parsed if parsed >= 0 else None
  return None


def event_to_mapping(event: Event) -> dict[str, Any]:
  """Normalize dictionaries, Pydantic models and client response objects."""
  if isinstance(event, Mapping):
    return dict(event)
  if hasattr(event, 'model_dump') and callable(event.model_dump):
    return dict(event.model_dump(exclude_none=True))
  if hasattr(event, 'get') and callable(event.get):
    return dict(event)
  if hasattr(event, '__dict__'):
    return {key: value for key, value in vars(event).items() if not key.startswith('_')}
  raise TypeError(f'Unsupported progress event type: {type(event).__name__}')


class NDJSONChunkDecoder:
  """Incrementally reassemble NDJSON lines from arbitrary chunk boundaries.

  Only the unfinished physical line is retained. Global byte offsets and line
  numbers are independent of transport chunk boundaries.
  """

  def __init__(self) -> None:
    self._buffer = bytearray()
    self._byte_offset = 0
    self._line_number = 0
    self._record_count = 0
    self._finished = False

  def feed(self, chunk: Chunk) -> list[NDJSONFrame]:
    if self._finished:
      raise RuntimeError('NDJSON chunk decoder has already been finished')
    if isinstance(chunk, str):
      chunk = chunk.encode('utf-8')
    elif isinstance(chunk, bytearray):
      chunk = bytes(chunk)
    elif not isinstance(chunk, bytes):
      raise TypeError(f'Unsupported chunk type: {type(chunk).__name__}')

    self._buffer.extend(chunk)
    frames: list[NDJSONFrame] = []

    while True:
      newline_index = self._buffer.find(b'\n')
      if newline_index == -1:
        break

      physical_line = bytes(self._buffer[:newline_index])
      byte_offset = self._byte_offset
      byte_length = newline_index + 1
      line_bytes = physical_line[:-1] if physical_line.endswith(b'\r') else physical_line

      self._line_number += 1
      self._byte_offset += byte_length
      del self._buffer[: newline_index + 1]

      text = line_bytes.decode('utf-8')
      blank = not text.strip()
      if blank:
        record_index = -1
      else:
        self._record_count += 1
        record_index = self._record_count - 1

      frames.append(
        NDJSONFrame(
          text=text,
          line_number=self._line_number,
          record_index=record_index,
          byte_offset=byte_offset,
          byte_length=byte_length,
          blank=blank,
        )
      )

    return frames

  def finish(self) -> list[NDJSONFrame]:
    if self._finished:
      return []
    self._finished = True

    if not self._buffer:
      return []

    physical_line = bytes(self._buffer)
    byte_offset = self._byte_offset
    byte_length = len(physical_line)
    line_bytes = physical_line[:-1] if physical_line.endswith(b'\r') else physical_line

    self._line_number += 1
    self._byte_offset += byte_length
    self._buffer.clear()

    text = line_bytes.decode('utf-8')
    blank = not text.strip()
    if blank:
      record_index = -1
    else:
      self._record_count += 1
      record_index = self._record_count - 1

    return [
      NDJSONFrame(
        text=text,
        line_number=self._line_number,
        record_index=record_index,
        byte_offset=byte_offset,
        byte_length=byte_length,
        blank=blank,
      )
    ]


def parse_ndjson_frame(frame: NDJSONFrame) -> dict[str, Any]:
  location = SourceLocation(
    record_index=frame.record_index,
    line_number=frame.line_number,
    byte_offset=frame.byte_offset,
    byte_length=frame.byte_length,
  )
  if frame.blank:
    raise ProgressParseError(f'Blank NDJSON frame at line {frame.line_number}', location=location)

  try:
    payload = json.loads(frame.text)
  except json.JSONDecodeError as exc:
    raise ProgressParseError(
      f'Invalid NDJSON record at line {frame.line_number}, record {frame.record_index + 1}, byte offset {frame.byte_offset}: {exc.msg}',
      location=location,
    ) from exc

  if not isinstance(payload, dict):
    raise ProgressParseError(
      f'NDJSON record at line {frame.line_number} must be a JSON object, got {type(payload).__name__}',
      location=location,
    )
  return payload


class LayerProgressTracker:
  """Reduce interleaved pull records to bounded per-layer reconciliation state."""

  def __init__(
    self,
    model: Optional[str] = None,
    declared_layers: Optional[Sequence[str]] = None,
    *,
    strict_declared: bool = False,
  ) -> None:
    self.model = model
    self._declared = tuple(dict.fromkeys(identifier for value in declared_layers or () if (identifier := _identifier(value)) is not None))
    self._layers: dict[str, _LayerState] = {}
    self._model_status: Optional[str] = None
    self._model_finished = False
    self._model_error: Optional[str] = None
    self._record_count = 0
    self._last_source: Optional[SourceLocation] = None
    self._strict_declared = strict_declared
    self._ended = False

  @property
  def declared_layers(self) -> tuple[str, ...]:
    return self._declared

  def declare_layers(self, layers: Sequence[str]) -> tuple[str, ...]:
    identifiers = tuple(identifier for value in layers if (identifier := _identifier(value)) is not None)
    self._declared = tuple(dict.fromkeys((*self._declared, *identifiers)))
    return self._declared

  def record(self, event: Event, source: Optional[SourceLocation] = None) -> None:
    payload = event_to_mapping(event)
    record_index = self._record_count if source is None else source.record_index
    location = source or SourceLocation(record_index=record_index)
    self._record_count += 1
    self._last_source = location

    if self.model is None:
      model = payload.get('model')
      if isinstance(model, str) and model.strip():
        self.model = model.strip()

    self._ingest_declared_layers(payload)

    status = payload.get('status')
    status = status if isinstance(status, str) else None
    status_key = _status_key(status)
    error = payload.get('error')
    error = error if isinstance(error, str) else (str(error) if error is not None else None)
    done = payload.get('done') is True

    digest_value = payload.get('digest')
    if digest_value is None:
      digest_value = payload.get('layer_digest')
    if digest_value is None:
      digest_value = payload.get('layer')
    digest = _identifier(digest_value)

    if digest is not None:
      self._apply_layer(
        digest=digest,
        payload=payload,
        status=status,
        status_key=status_key,
        error=error,
        location=location,
      )

    if status is not None:
      self._model_status = status
    if done or (status_key in MODEL_FINISHED_STATUSES and digest is None):
      self._model_finished = True
    if error is not None and digest is None:
      self._model_error = error
    if status_key in FAILURE_STATUSES and digest is None and self._model_error is None:
      self._model_error = error or status or 'model stream failed'

  def apply(self, event: Event, source: Optional[SourceLocation] = None) -> ProgressSnapshot:
    self.record(event, source)
    return self.snapshot()

  def finish(self) -> ProgressSnapshot:
    self._ended = True
    return self.snapshot()

  def snapshot(self) -> ProgressSnapshot:
    return self._build_snapshot()

  def require_version(self) -> SwitchableVersion:
    snapshot = self.snapshot()
    if snapshot.version is not None:
      return snapshot.version

    reasons: list[str] = []
    if not snapshot.model_finished:
      reasons.append('model-level end is not confirmed')
    if snapshot.model_error:
      reasons.append(f'model error: {snapshot.model_error}')
    if snapshot.failed_layers:
      reasons.append('failed layers: ' + ', '.join(snapshot.failed_layers))
    if snapshot.missing_layers:
      reasons.append('missing declared layers: ' + ', '.join(snapshot.missing_layers))
    unavailable = [layer.digest for layer in snapshot.layers.values() if not layer.available and not layer.failed and (not snapshot.declared_layers or layer.digest in snapshot.declared_layers)]
    if unavailable:
      reasons.append('incomplete layers: ' + ', '.join(unavailable))

    raise ProgressNotReadyError(
      'Model version is not switchable: ' + ('; '.join(reasons) or 'state is incomplete'),
      snapshot=snapshot,
    )

  def _ingest_declared_layers(self, payload: dict[str, Any]) -> None:
    declaration = payload.get('layers')
    if declaration is None and isinstance(payload.get('manifest'), Mapping):
      declaration = payload['manifest'].get('layers')
    if not isinstance(declaration, Sequence) or isinstance(declaration, (str, bytes, bytearray)):
      return

    identifiers: list[str] = []
    for item in declaration:
      if isinstance(item, Mapping):
        item = item.get('digest') or item.get('id') or item.get('name')
      identifier = _identifier(item)
      if identifier is not None:
        identifiers.append(identifier)
    if identifiers:
      self.declare_layers(identifiers)

  def _apply_layer(
    self,
    *,
    digest: str,
    payload: dict[str, Any],
    status: Optional[str],
    status_key: str,
    error: Optional[str],
    location: SourceLocation,
  ) -> None:
    state = self._layers.get(digest)
    if state is None:
      state = _LayerState(digest=digest)
      self._layers[digest] = state

    state.record_count += 1
    state.last_record_index = location.record_index
    state.source = location
    if status is not None:
      state.status = status

    completed = _nonnegative_int(payload.get('completed'))
    total = _nonnegative_int(payload.get('total'))
    signature = (status_key, completed, total, bool(error))
    is_duplicate = signature == state.signature
    state.signature = signature

    if is_duplicate:
      state.duplicate_count += 1
    else:
      if completed is not None:
        if completed < state.completed:
          state.regression_count += 1
          state.last_regression_source = location
        elif completed > state.completed:
          state.completed = completed
      if total is not None and (state.total is None or total > state.total):
        state.total = total

    layer_failed = bool(error) or status_key in FAILURE_STATUSES or payload.get('failed') is True
    if layer_failed and not state.failed:
      state.failed = True
      state.failure = LayerFailure(
        layer_id=digest,
        message=error or status or 'layer progress failed',
        status=status,
        source=location,
      )

    reached_total = state.total is not None and state.total > 0 and state.completed >= state.total
    terminal_status = status_key in LAYER_AVAILABLE_STATUSES
    if (reached_total or terminal_status) and not state.failed:
      if reached_total and state.total is not None:
        state.completed = max(state.completed, state.total)
      if not state.available:
        state.available = True
        state.completion_record_index = location.record_index
        state.completion_source = location

  def _public_layer(self, state: _LayerState) -> LayerProgress:
    return LayerProgress(
      digest=state.digest,
      status=state.status,
      completed=state.completed,
      total=state.total,
      available=state.available,
      failed=state.failed,
      failure=state.failure,
      record_count=state.record_count,
      last_record_index=state.last_record_index,
      completion_record_index=state.completion_record_index,
      source=state.source,
      completion_source=state.completion_source,
      duplicate_count=state.duplicate_count,
      regression_count=state.regression_count,
      last_regression_source=state.last_regression_source,
    )

  def _build_snapshot(self) -> ProgressSnapshot:
    layers = {digest: self._public_layer(state) for digest, state in self._layers.items()}
    declared = self._declared
    required_ids = declared or tuple(self._layers)

    missing = tuple(digest for digest in declared if digest not in self._layers)
    failed = tuple(digest for digest, state in self._layers.items() if state.failed)
    available = tuple(digest for digest in required_ids if digest in self._layers and layers[digest].available and not layers[digest].failed)
    unexpected = tuple(digest for digest in self._layers if declared and digest not in declared)

    completed = sum(state.completed for state in self._layers.values())
    totals = [state.total for state in self._layers.values() if state.total is not None]
    total = sum(totals) if totals else None

    layers_complete = not missing and all(digest in self._layers and self._layers[digest].available and not self._layers[digest].failed for digest in required_ids)
    declaration_matches = not declared or (not missing and (not self._strict_declared or not unexpected))
    ready = self._model_finished and self._model_error is None and not failed and layers_complete and declaration_matches

    version: Optional[SwitchableVersion] = None
    if ready:
      version_layers = tuple(digest for digest in declared if digest in self._layers) if declared else tuple(self._layers)
      material = json.dumps(
        {'model': self.model, 'layers': list(version_layers)},
        ensure_ascii=False,
        sort_keys=True,
        separators=(',', ':'),
      ).encode('utf-8')
      version_id = 'sha256:' + hashlib.sha256(material).hexdigest()
      version = SwitchableVersion(
        model=self.model,
        version_id=version_id,
        layers=version_layers,
        source=self._last_source,
      )

    return ProgressSnapshot(
      model=self.model,
      model_status=self._model_status,
      model_finished=self._model_finished,
      record_count=self._record_count,
      declared_layers=declared,
      layers=MappingProxyType(layers),
      completed=completed,
      total=total,
      available_layers=available,
      failed_layers=failed,
      missing_layers=missing,
      unexpected_layers=unexpected,
      ready=ready,
      consistent=ready,
      version=version,
      model_error=self._model_error,
    )


class ProgressStreamReplayer:
  """Combine arbitrary-chunk NDJSON framing with layer reconciliation."""

  def __init__(
    self,
    tracker: Optional[LayerProgressTracker] = None,
    *,
    model: Optional[str] = None,
    declared_layers: Optional[Sequence[str]] = None,
    strict_declared: bool = False,
  ) -> None:
    self.decoder = NDJSONChunkDecoder()
    self.tracker = tracker or LayerProgressTracker(
      model=model,
      declared_layers=declared_layers,
      strict_declared=strict_declared,
    )

  def _record_frame(self, frame: NDJSONFrame) -> None:
    if frame.blank:
      return
    payload = parse_ndjson_frame(frame)
    source = SourceLocation(
      record_index=frame.record_index,
      line_number=frame.line_number,
      byte_offset=frame.byte_offset,
      byte_length=frame.byte_length,
    )
    self.tracker.record(payload, source)

  def process_chunk(self, chunk: Chunk) -> None:
    for frame in self.decoder.feed(chunk):
      self._record_frame(frame)

  def feed_chunk(self, chunk: Chunk) -> ProgressSnapshot:
    self.process_chunk(chunk)
    return self.tracker.snapshot()

  def finish(self) -> ProgressSnapshot:
    for frame in self.decoder.finish():
      self._record_frame(frame)
    return self.tracker.finish()


ProgressReplayer = ProgressStreamReplayer


def replay_progress_events(
  events: Iterator[Event] | Sequence[Event],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> ProgressSnapshot:
  """Replay already parsed progress records and return the final snapshot."""
  tracker = LayerProgressTracker(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  for event in events:
    tracker.record(event)
  return tracker.finish()


def iter_progress_snapshots(
  events: Iterator[Event] | Sequence[Event],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> Iterator[ProgressSnapshot]:
  """Yield a snapshot after every parsed progress event."""
  tracker = LayerProgressTracker(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  for event in events:
    yield tracker.apply(event)


def replay_progress_chunks(
  chunks: Iterator[Chunk] | Sequence[Chunk],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> ProgressSnapshot:
  """Replay raw NDJSON transport chunks with arbitrary boundaries."""
  replayer = ProgressStreamReplayer(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  for chunk in chunks:
    replayer.process_chunk(chunk)
  return replayer.finish()


def iter_progress_chunk_snapshots(
  chunks: Iterator[Chunk] | Sequence[Chunk],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> Iterator[ProgressSnapshot]:
  """Yield a snapshot after each complete NDJSON record in raw chunks."""
  replayer = ProgressStreamReplayer(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  for chunk in chunks:
    for frame in replayer.decoder.feed(chunk):
      if frame.blank:
        continue
      payload = parse_ndjson_frame(frame)
      source = SourceLocation(
        record_index=frame.record_index,
        line_number=frame.line_number,
        byte_offset=frame.byte_offset,
        byte_length=frame.byte_length,
      )
      yield replayer.tracker.apply(payload, source)
  for frame in replayer.decoder.finish():
    if frame.blank:
      continue
    payload = parse_ndjson_frame(frame)
    source = SourceLocation(
      record_index=frame.record_index,
      line_number=frame.line_number,
      byte_offset=frame.byte_offset,
      byte_length=frame.byte_length,
    )
    yield replayer.tracker.apply(payload, source)


async def replay_progress_chunks_async(
  chunks: AsyncIterator[Chunk],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> ProgressSnapshot:
  replayer = ProgressStreamReplayer(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  async for chunk in chunks:
    replayer.process_chunk(chunk)
  return replayer.finish()


async def iter_progress_chunk_snapshots_async(
  chunks: AsyncIterator[Chunk],
  *,
  model: Optional[str] = None,
  declared_layers: Optional[Sequence[str]] = None,
  strict_declared: bool = False,
) -> AsyncIterator[ProgressSnapshot]:
  replayer = ProgressStreamReplayer(
    model=model,
    declared_layers=declared_layers,
    strict_declared=strict_declared,
  )
  async for chunk in chunks:
    for frame in replayer.decoder.feed(chunk):
      if frame.blank:
        continue
      payload = parse_ndjson_frame(frame)
      source = SourceLocation(
        record_index=frame.record_index,
        line_number=frame.line_number,
        byte_offset=frame.byte_offset,
        byte_length=frame.byte_length,
      )
      yield replayer.tracker.apply(payload, source)
  for frame in replayer.decoder.finish():
    if frame.blank:
      continue
    payload = parse_ndjson_frame(frame)
    source = SourceLocation(
      record_index=frame.record_index,
      line_number=frame.line_number,
      byte_offset=frame.byte_offset,
      byte_length=frame.byte_length,
    )
    yield replayer.tracker.apply(payload, source)
