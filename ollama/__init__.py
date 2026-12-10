from ollama._client import AsyncClient, Client
from ollama._types import (
  ChatResponse,
  EmbeddingsResponse,
  EmbedResponse,
  GenerateResponse,
  Image,
  ListResponse,
  Message,
  Options,
  ProcessResponse,
  ProgressResponse,
  RequestError,
  ResponseError,
  ShowResponse,
  StatusResponse,
  SystemOneAnswer,
  SystemOneChoiceAnswer,
  SystemOneChoiceQuestion,
  SystemOneContent,
  SystemOneNoulAnswer,
  SystemOneNoulQuestion,
  SystemOneQuestion,
  SystemOneRequest,
  SystemOneResponse,
  SystemOneScoreAnswer,
  SystemOneScoreQuestion,
  SystemOneUsage,
  Tool,
  WebFetchResponse,
  WebSearchResponse,
)
from ollama.progress import (
  LayerFailure,
  LayerProgress,
  LayerProgressTracker,
  NDJSONChunkDecoder,
  NDJSONFrame,
  ProgressNotReadyError,
  ProgressParseError,
  ProgressReplayer,
  ProgressSnapshot,
  ProgressStreamReplayer,
  SourceLocation,
  SwitchableVersion,
  event_to_mapping,
  iter_progress_chunk_snapshots,
  iter_progress_chunk_snapshots_async,
  iter_progress_snapshots,
  replay_progress_chunks,
  replay_progress_chunks_async,
  replay_progress_events,
)

__all__ = [
  'AsyncClient',
  'ChatResponse',
  'Client',
  'EmbedResponse',
  'EmbeddingsResponse',
  'GenerateResponse',
  'Image',
  'LayerFailure',
  'LayerProgress',
  'LayerProgressTracker',
  'ListResponse',
  'Message',
  'NDJSONChunkDecoder',
  'NDJSONFrame',
  'Options',
  'ProcessResponse',
  'ProgressNotReadyError',
  'ProgressParseError',
  'ProgressReplayer',
  'ProgressResponse',
  'ProgressSnapshot',
  'ProgressStreamReplayer',
  'RequestError',
  'ResponseError',
  'ShowResponse',
  'SourceLocation',
  'StatusResponse',
  'SwitchableVersion',
  'SystemOneAnswer',
  'SystemOneChoiceAnswer',
  'SystemOneChoiceQuestion',
  'SystemOneContent',
  'SystemOneNoulAnswer',
  'SystemOneNoulQuestion',
  'SystemOneQuestion',
  'SystemOneRequest',
  'SystemOneResponse',
  'SystemOneScoreAnswer',
  'SystemOneScoreQuestion',
  'SystemOneUsage',
  'Tool',
  'WebFetchResponse',
  'WebSearchResponse',
  'event_to_mapping',
  'iter_progress_chunk_snapshots',
  'iter_progress_chunk_snapshots_async',
  'iter_progress_snapshots',
  'replay_progress_chunks',
  'replay_progress_chunks_async',
  'replay_progress_events',
]

_client = Client()

generate = _client.generate
chat = _client.chat
embed = _client.embed
embeddings = _client.embeddings
pull = _client.pull
push = _client.push
create = _client.create
delete = _client.delete
list = _client.list
copy = _client.copy
show = _client.show
ps = _client.ps
web_search = _client.web_search
web_fetch = _client.web_fetch
systemone = _client.systemone
